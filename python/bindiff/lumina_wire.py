"""Local IDA 9.4 Lumina push/pull transport.

Only use on a trusted machine. Loopback is not user authentication. The
store receives no connection details, paths, addresses or hello fields.
Native metadata is opaque, prefixed with the packed size and blob length.
"""

from contextlib import nullcontext
import sqlite3
import socketserver
import struct
import threading

_LIMIT = 16 << 20
_HEADER = struct.Struct(">IB")


def _pack(n):
    if n < 0 or n >= 0x20000000:
        return b"\xff" + (n & 0xFFFFFFFF).to_bytes(4, "big")
    if n < 128:
        return bytes([n])
    if n < 0x4000:
        return (0x8000 | n).to_bytes(2, "big")
    return (0xC0000000 | n).to_bytes(4, "big")


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        start = self.pos
        self.pos += size
        if self.pos > len(self.data):
            raise ValueError("short packet")
        return self.data[start : self.pos]

    def number(self):
        b = self.take(1)[0]
        if b < 128:
            return b
        if b < 192:
            return (b & 63) << 8 | self.take(1)[0]
        if b < 224:
            return (b & 31) << 24 | int.from_bytes(self.take(3), "big")
        return int.from_bytes(self.take(4), "big")

    def items(self):
        count = self.number()
        if count > 100000:
            raise ValueError("batch too large")
        return range(count)

    def string(self):
        end = self.data.index(0, self.pos, self.pos + 4097)
        return self.take(end - self.pos + 1)[:-1]

    def key(self):
        kind = self.number()
        value = self.take(self.number())
        return value.hex() if kind == 1 and len(value) == 16 and any(value) else None

    def finish(self):
        if self.pos != len(self.data):
            raise ValueError("unexpected trailing data")


def _push(store, reader):
    flags = reader.number()
    reader.string()  # database
    reader.string()  # input
    reader.take(16)
    reader.string()  # hostname
    rows = []
    for _ in reader.items():
        name = reader.string().decode()
        if not name.isprintable() or len(name) > 1024:
            raise ValueError("invalid name")
        start = reader.pos
        reader.number()
        reader.take(reader.number())
        raw = reader.data[start : reader.pos]
        rows.append((reader.key(), name, raw))
    if reader.number() != len(rows):
        raise ValueError("address count mismatch")
    for _ in rows:
        if not (reader.number() | reader.number()):
            raise ValueError("invalid address")
    reader.finish()

    answer = bytearray(_pack(len(rows)))
    for key, name, raw in rows:
        if not key:
            answer.extend(_pack(-3))
            continue
        old = store.pull(key)
        if old is None or not flags & 2:
            store.push(key, name, raw)
        answer.extend(_pack(int(old is None)))
    return bytes(answer)


def _pull(store, reader):
    reader.number()
    for _ in reader.items():
        reader.number()
    keys = [reader.key() for _ in reader.items()]
    reader.finish()
    codes = bytearray(_pack(len(keys)))
    results = bytearray()
    hits = 0
    for key in keys:
        record = store.pull(key) if key else None
        if record is None:
            codes.extend(_pack(-2 if key else -3))
            continue
        name, raw = record
        codes.append(0)
        results.extend(name.encode() + b"\0" + raw + b"\0")  # popularity unknown
        if len(results) > _LIMIT:
            raise ValueError("response too large")
        hits += 1
    return bytes(codes + _pack(hits) + results)


class _Handler(socketserver.StreamRequestHandler):
    timeout = 15

    def send(self, kind, payload):
        self.wfile.write(_HEADER.pack(len(payload), kind) + payload)

    def receive(self, limit):
        header = self.rfile.read(_HEADER.size)
        if len(header) != _HEADER.size:
            raise EOFError
        length, kind = _HEADER.unpack(header)
        if length > limit:
            raise ValueError("frame too large")
        data = self.rfile.read(length)
        if len(data) != length:
            raise EOFError
        return kind, data

    def handle(self):
        try:
            kind, hello = self.receive(65536)
            if kind != 13 or len(hello) < 9 or hello[0] not in (5, 6):
                raise ValueError("expected hello")
            fields = _Reader(hello)
            fields.number()
            # Skip the opaque client identifier and conversion field.
            fields.take(fields.number() + 6)
            fields.number()
            del fields, hello
            self.send(49, bytes(8))
            while True:
                kind, data = self.receive(_LIMIT)
                if kind not in (14, 16):
                    self.send(11, _pack(-1) + b"Unsupported request\0")
                    continue
                action = _pull if kind == 14 else _push
                store = self.server.store
                batch = (
                    store.batch(action is _push)
                    if hasattr(store, "batch")
                    else nullcontext(store)
                )
                with batch as session:
                    response = action(session, _Reader(data))
                self.send(kind + 1, response)
        except (EOFError, OSError):
            return
        except (ValueError, sqlite3.Error):
            self.send(11, _pack(-1) + b"Invalid request\0")


class _LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, store, port):
        self.store = store
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(("127.0.0.1", port), _Handler)

    def process_request(self, request, client_address):
        if self.slots.acquire(False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def serve(store, port=31244):
    """Serve native push and pull until interrupted."""
    with _LocalServer(store, port) as server:
        server.serve_forever()
