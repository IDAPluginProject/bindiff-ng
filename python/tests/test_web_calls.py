"""Caller and callee edges from both Insider exports."""
from pathlib import Path

import pytest

from bindiff.server import BinDiffService
from bindiff.web_calls import calls_request
from bindiff.web_review import review_request


@pytest.mark.requires_extension
def test_calls(tmp_path):
    service = BinDiffService(tmp_path)
    fixtures = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    pair = {side: service.upload((fixtures / f"insider_{compiler}.BinExport").read_bytes())
            for side, compiler in (("primary", "gcc"), ("secondary", "lcc"))}
    service.diff(*pair.values())
    graph = calls_request(service, dict(pair, side="primary", address="0x405610"))
    center = graph["center"]
    assert center["primary"]["name"] == "_main"
    assert center["secondary"]["address"] == "0x404884"
    assert calls_request(service, dict(pair, match=center["id"])) == graph
    for side, caller, count in (("primary", "0x401100", 6), ("secondary", "0x4011cb", 4)):
        assert [row[side]["address"] for row in graph["callers"] if row[side]] == [caller]
        assert sum(bool(row[side]) for row in graph["callees"]) == count
    shared = next(row for row in graph["callees"] if row["primary"] and row["secondary"])
    assert center in calls_request(service, dict(pair, match=shared["id"]))["callers"]
    single = next(row for row in graph["callers"] if not row["id"] and row["primary"])
    sub = calls_request(service, dict(pair, side="primary", address=single["primary"]["address"]))
    assert sub["center"] == single
    assert all(row["secondary"] is None for row in sub["callees"])
    with pytest.raises(FileNotFoundError):
        calls_request(service, dict(pair, match=999999))
    for invalid in ({"match": True}, {"match": 0}, {"side": "other", "address": "0x405610"}):
        with pytest.raises(ValueError):
            calls_request(service, {**pair, **invalid})

    review_request(service, dict(pair, action="remove", revision=0, match=shared["id"]))
    edited = calls_request(service, dict(pair, match=center["id"]))
    assert shared not in edited["callees"]
    for side in pair:
        assert any(row[side] == shared[side] and row["id"] is None for row in edited["callees"])
    review_request(service, dict(pair, action="undo", revision=1))
    assert calls_request(service, dict(pair, match=center["id"])) == graph


def test_neighbors_reuse_export_until_replaced(tmp_path, monkeypatch):
    import os
    from bindiff.binexport import _load_pb2
    from bindiff.web_calls import _neighbors

    proto = _load_pb2().BinExport2()
    graph = proto.call_graph
    graph.vertex.add(address=1)
    graph.vertex.add(address=2)
    for _ in range(2):
        graph.edge.add(source_vertex_index=0, target_vertex_index=1)
    path = tmp_path / "calls.BinExport"
    path.write_bytes(proto.SerializeToString())
    from bindiff import web_calls
    original = web_calls.read_binexport_bytes
    reads = []

    def read(file):
        reads.append(file)
        return original(file)

    monkeypatch.setattr(web_calls, "read_binexport_bytes", read)
    assert _neighbors(path, 1)[1:] == (set(), {2})
    assert _neighbors(path, 2)[1:] == ({1}, set())
    assert reads == [path]
    replacement = tmp_path / "new"
    graph.vertex[1].address = 3
    replacement.write_bytes(proto.SerializeToString())
    os.utime(replacement, ns=(0, path.stat().st_mtime_ns))
    replacement.replace(path)
    assert _neighbors(path, 1)[2] == {3}
    assert reads == [path, path]


def test_large_neighbor_lookup_preserves_unsigned_addresses():
    import sqlite3
    from bindiff.database import BinDiffDatabase
    from bindiff.web_calls import _neighbor_ids

    with BinDiffDatabase(sqlite3.connect(":memory:"), ":memory:", False) as db:
        db._connection.execute("CREATE TABLE function (id INTEGER, address2 INTEGER)")
        db._connection.executemany("INSERT INTO function VALUES (?, ?)",
                                   ((i, -i) for i in range(1, 1201)))
        expected = {2**64 - i: i for i in range(1, 1201)}
        assert _neighbor_ids(db, "secondary", expected) == expected
