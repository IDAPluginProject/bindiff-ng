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
