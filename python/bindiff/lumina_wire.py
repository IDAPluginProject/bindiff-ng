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
import time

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


class _Failure(ValueError):
    """Only fixed protocol messages may be sent back to the client."""


def _push(store, reader):
    flags = reader.number()
    if not reader.string():
        raise _Failure("Bad IDB")
    if not reader.string():
        raise _Failure("Bad input file path")
    reader.take(16)
    if not reader.string():
        raise _Failure("Bad hostname")
    rows = []
    for _ in reader.items():
        name = reader.string()
        if not name.isascii() or len(name) > 1024:
            raise _Failure("Invalid metadata")
        name = name.decode()
        start = reader.pos
        reader.number()
        chunks = _Reader(reader.take(reader.number()))
        while chunks.pos < len(chunks.data):
            if not 1 <= chunks.number() <= 12:
                raise _Failure("Invalid metadata")
            chunks.take(chunks.number())
        raw = reader.data[start : reader.pos]
        rows.append((reader.key(), name, raw))
    if reader.number() != len(rows):
        raise _Failure("Bad addresses count")
    for _ in rows:
        if not (reader.number() | reader.number()):
            raise _Failure("Invalid metadata")
    reader.finish()

    answer = bytearray(_pack(len(rows)))
    for key, name, raw in rows:
        if not key:
            answer.extend(_pack(-3))
            continue
        old = getattr(store, "head", store.pull)(key)
        if old is None or not flags & 2:
            store.push(key, name, raw)
        answer.extend(_pack(int(old is None)))
    return bytes(answer)


def _pull(store, reader, readonly=False):
    increment = not reader.number() & 2 and not readonly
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
        freq = store.frequency(key, increment) if hasattr(store, "frequency") else 0
        results.extend(name.encode() + b"\0" + raw + _pack(freq))
        if len(results) > _LIMIT:
            raise ValueError("response too large")
        hits += 1
    return bytes(codes + _pack(hits) + results)


def _dq(value):
    return _pack(value & 0xFFFFFFFF) + _pack(value >> 32)


def _histories(store, reader):
    keys = [reader.key() for _ in reader.items()]
    details = reader.number() & 2
    reader.finish()
    indexes = bytearray(_pack(len(keys)))
    histories = bytearray()
    count = 0
    for key in keys:
        entries = bytearray()
        length = 0
        for ts, name, raw in store.history(key) if key else ():
            metadata = _Reader(raw)
            metadata.number()
            entries.extend(bytes(4) + name.encode() + b"\0")
            entries.extend(raw[metadata.pos :] if details else b"\0")
            entries.extend(_dq(ts) + bytes(2))
            length += 1
            if len(entries) + len(histories) > _LIMIT:
                raise ValueError("response too large")
        if length:
            count += 1
            histories.extend(_pack(length) + entries)
        indexes.extend(_pack(count if length else 0))
    return bytes(indexes + _pack(count) + histories + bytes(2))


def _popular(store, reader):
    limit = min(reader.number(), 100)
    reader.finish()
    rows = list(store.popular(limit))
    result = bytearray(_pack(len(rows)))
    for key, freq in rows:
        name, raw = store.head(key)
        result.extend(name.encode() + b"\0" + raw + b"\0\x10" + bytes.fromhex(key))
        # Empty host, filename, fingerprint and packed BADADDR.
        result.extend(_pack(freq) + bytes(20))
        if len(result) > _LIMIT:
            raise ValueError("response too large")
    return bytes(result)


def _delete(store, reader):
    flags = reader.number()
    if flags not in (0, 8):
        raise _Failure("Unsupported deletion mode")
    if any(reader.number() for _ in range(8)):
        raise _Failure("Unsupported filters")
    keys = {reader.take(16).hex() for _ in reader.items()}
    if not keys or any(reader.number() for _ in range(3)):
        raise _Failure("Unsupported filters")
    reader.finish()
    return _pack(sum(store.remove_native(key, flags & 8) for key in keys))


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
            if kind != 13:
                raise ValueError("expected hello")
            fields = _Reader(hello)
            version = fields.number()
            if version > 6:
                raise _Failure(f"This server doesn't support version {version}")
            fields.take(fields.number())
            readonly = fields.take(6) == b"\xff" * 4 + bytes(2)
            fields.number()
            if fields.pos < len(hello) and fields.string() not in (b"", b"guest"):
                raise _Failure("Invalid username")
            del fields, hello
            features = bytes([2 if self.server.allow_deletes and not readonly else 0])
            if version <= 4:
                self.send(10, b"")
            else:
                self.send(49, bytes(7) + features)
            while True:
                kind, data = self.receive(_LIMIT)
                try:
                    if kind == 24 and features == b"\0" or kind == 16 and readonly:
                        raise _Failure("Unknown command")
                    action = {
                        14: _pull,
                        16: _push,
                        18: _popular,
                        24: _delete,
                        47: _histories,
                    }.get(kind)
                    store = self.server.store
                    batch = (
                        store.batch(kind in (14, 16, 24))
                        if hasattr(store, "batch")
                        else nullcontext(store)
                    )
                    with batch as session:
                        if kind == 43:
                            now = _dq(int(time.time()))
                            response = (
                                b"\x01local\0"
                                + bytes(5)
                                + now
                                + b"\0"
                                + now
                                + b"00:00:00:00:00:00\0BinDiff-NG\0"
                                + _dq(self.server.started)
                                + now
                            )
                        elif kind == 45:
                            total, revisions = session.stats()
                            response = (
                                b"\x01\0\0\0global\0"
                                + bytes(3)
                                + features
                                + _dq(total)
                                + _dq(revisions) * 2
                                + bytes(4)
                            )
                        elif kind == 14:
                            response = _pull(session, _Reader(data), readonly)
                        elif action:
                            response = action(session, _Reader(data))
                        else:
                            raise _Failure(f"Unhandled packet type: {kind}")
                        if len(response) > _LIMIT:
                            raise _Failure("Response too large")
                    self.send(kind + 1, response)
                except _Failure as exc:
                    self.send(11, _pack(-1) + str(exc).encode() + b"\0")
        except _Failure as exc:
            self.send(11, _pack(-1) + str(exc).encode() + b"\0")
        except (EOFError, OSError):
            return
        except (ValueError, sqlite3.Error):
            self.send(11, _pack(-1) + b"Invalid request\0")


class _LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, store, port, *, allow_deletes=False):
        self.allow_deletes = allow_deletes
        self.started = int(time.time())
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
