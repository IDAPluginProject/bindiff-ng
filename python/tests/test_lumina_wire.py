"""Native push/pull framing tests with fabricated metadata and no IDA runtime."""

import socket
import threading

import pytest

from bindiff.lumina_wire import _HEADER, _LocalServer, _pack, _Reader, _push

KEY = bytes(range(16))
PATTERN = b"\x01\x10" + KEY
RAW = b"\x30\x03\x04\x01x"
PUSH = (
    b"\0example.idb\0example\0"
    + bytes(16)
    + b"host\0\x01square\0"
    + RAW
    + PATTERN
    + b"\x01\x11\0"
)


class Store(dict):
    pull = dict.get

    def push(self, key, name, raw):
        self[key] = name, raw


@pytest.mark.parametrize(
    "value", [0, 127, 128, 16383, 16384, 0x1FFFFFFF, 0x20000000, -3]
)
def test_widths(value):
    reader = _Reader(_pack(value))
    assert reader.number() == value & 0xFFFFFFFF
    reader.finish()


def test_no_write_before_full_validation():
    store = Store()
    for size in range(len(PUSH)):
        with pytest.raises(ValueError):
            _push(store, _Reader(PUSH[:size]))
    assert not store


def test_preserve_existing():
    store = Store()
    _push(store, _Reader(PUSH))
    changed = b"\x02" + PUSH[1:].replace(b"square", b"sum")
    assert _push(store, _Reader(changed)) == b"\x01\x00"
    assert store == {KEY.hex(): ("square", RAW)}


def test_native_session():
    store = Store()
    with _LocalServer(store, 0) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            assert server.server_address[0] == "127.0.0.1"
            with (
                socket.create_connection(server.server_address, timeout=2) as sock,
                sock.makefile("rb") as fp,
            ):

                def exchange(op, data):
                    sock.sendall(_HEADER.pack(len(data), op) + data)
                    size, reply = _HEADER.unpack(fp.read(_HEADER.size))
                    return reply, fp.read(size)

                assert exchange(13, b"\x06" + bytes(8)) == (49, bytes(8))
                assert exchange(16, PUSH) == (17, b"\x01\x01")
                query = (
                    b"\0\0\x03" + PATTERN + b"\x01\x10" + bytes([1]) * 16 + b"\x02\0"
                )
                expected = (
                    b"\x03\x00" + _pack(-2) + _pack(-3) + b"\x01square\0" + RAW + b"\0"
                )
                assert exchange(14, query) == (15, expected)
                assert exchange(24, b"")[0] == 11
                assert store == {KEY.hex(): ("square", RAW)}
        finally:
            server.shutdown()
            worker.join()


def test_sqlite_protocol(tmp_path):
    from bindiff.lumina_store import Store as Repository

    path = tmp_path / "wire.sqlite"
    store = Repository(path)
    with _LocalServer(store, 0, allow_deletes=True) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            with (
                socket.create_connection(server.server_address, timeout=3) as sock,
                sock.makefile("rb") as fp,
            ):

                def exchange(kind, data=b"", expected=None):
                    sock.sendall(_HEADER.pack(len(data), kind) + data)
                    size, reply = _HEADER.unpack(fp.read(_HEADER.size))
                    assert reply == (expected or kind + 1)
                    return fp.read(size)

                assert (
                    exchange(13, b"\x06" + bytes(8) + b"guest\0\0", 49)
                    == bytes(7) + b"\x02"
                )
                assert exchange(43).startswith(b"\x01local\0")
                assert exchange(45).startswith(b"\x01\0\0\0global\0")
                assert (
                    exchange(99, expected=11)
                    == _pack(-1) + b"Unhandled packet type: 99\0"
                )
                for original, replacement, message in [
                    (b"example.idb", b"", b"Bad IDB"),
                    (b"host", b"", b"Bad hostname"),
                    (b"square", b"\x80", b"Invalid metadata"),
                    (RAW, b"\x30\x03\x0d\x01x", b"Invalid metadata"),
                    (b"\x01\x11\0", b"\x01\0\0", b"Invalid metadata"),
                ]:
                    assert (
                        exchange(16, PUSH.replace(original, replacement), 11)
                        == _pack(-1) + message + b"\0"
                    )
                assert exchange(16, PUSH) == b"\x01\x01"
                row = b"square\0" + RAW
                assert (
                    exchange(14, b"\0\0\x02" + PATTERN * 2)
                    == b"\x02\0\0\x02" + row + b"\0" + row + b"\x01"
                )
                for flags in [2, 2, 0]:
                    assert (
                        exchange(14, bytes([flags, 0, 1]) + PATTERN)
                        == b"\x01\0\x01" + row + b"\x02"
                    )
                assert exchange(
                    18, _pack(101)
                ) == b"\x01" + row + b"\0\x10" + KEY + b"\x03" + bytes(20)
                assert exchange(16, PUSH.replace(b"square", b"sum")) == b"\x01\0"
                assert (
                    exchange(14, b"\0\0\x01" + PATTERN) == b"\x01" + _pack(-2) + b"\0"
                )
                for details in [0, 2]:
                    history = exchange(47, b"\x02\0\0" + PATTERN + bytes([details]))
                    assert history.startswith(
                        b"\x02\0\x01\x01\x02" + bytes(4) + b"sum\0"
                    )
                    assert history.count(RAW[1:]) == details
                    assert history.endswith(bytes(4))
                undo = b"\x08" + bytes(8) + b"\x01" + KEY + bytes(3)
                for mode in (1, 9, 256):
                    error = exchange(24, _pack(mode) + undo[1:], 11)
                    assert b"Unsupported deletion mode" in error
                    assert exchange(47, b"\x02\0\0" + PATTERN + b"\x02") == history
                assert exchange(24, undo) == b"\x01"
                assert exchange(14, b"\0\0\x01" + PATTERN) == (
                    b"\x01\0\x01square\0" + RAW + b"\x03"
                )
                assert exchange(24, undo) == b"\x01"
                assert exchange(24, undo) == b"\0"
        finally:
            server.shutdown()
            worker.join()
    with Repository(path).batch(False) as session:
        assert session.head(KEY.hex()) is None


@pytest.mark.parametrize(
    "hello, expected",
    [
        (b"\x07" + bytes(8), b"This server doesn't support version 7"),
        (b"\x06", b"Invalid request"),
        (b"\x06" + bytes(8) + b"other\0\0", b"Invalid username"),
        (b"\x06\0" + bytes([255]) * 4 + bytes(3), None),
    ],
)
def test_session_restrictions(hello, expected):
    store = Store()
    with _LocalServer(store, 0, allow_deletes=True) as server:
        worker = threading.Thread(target=server.handle_request)
        worker.start()
        with (
            socket.create_connection(server.server_address, timeout=2) as sock,
            sock.makefile("rb") as fp,
        ):
            sock.sendall(_HEADER.pack(len(hello), 13) + hello)
            if expected is None:
                assert fp.read(13) == _HEADER.pack(8, 49) + bytes(8)
                sock.sendall(_HEADER.pack(len(PUSH), 16) + PUSH)
                expected = b"Unknown command"
            size, kind = _HEADER.unpack(fp.read(5))
            assert kind == 11
            assert fp.read(size) == _pack(-1) + expected + b"\0"
        worker.join()
        assert not store


def test_live_native_payloads(tmp_path):
    from bindiff.lumina_store import Store as Repository

    path = tmp_path / "store"
    key = KEY.hex()
    store = Repository(path)
    store.push(key, "square", RAW)
    store.push(key, "square", RAW)
    assert store.pull(key) == ("square", RAW)
    other = RAW[:-1] + b"y"
    store.push(key, "square", other)
    assert Repository(path).pull(key) is None
    with store.batch(True) as session:
        assert session.remove_native(key, last=True)
        assert session.pull(key) == ("square", RAW)
        assert session.remove_native(key, last=False)
    assert Repository(path).pull(key) is None
    store.push(key, "sum", other)
    assert Repository(path).pull(key) == ("sum", other)
