"""Caller and callee edges from both Insider exports."""
from pathlib import Path

import pytest

from bindiff.server import BinDiffService
from bindiff.web_calls import calls_request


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
