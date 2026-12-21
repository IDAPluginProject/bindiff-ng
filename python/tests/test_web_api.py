"""Browser contract using real HTTP and the two shipped insider exports."""
import json
import threading
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

import pytest

from bindiff.server import BinDiffService, make_server


@pytest.fixture
def request_web(tmp_path):
    server = make_server(BinDiffService(tmp_path), workbench=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,))
    thread.start()

    def send(path, body=None, **headers):
        conn = HTTPConnection(*server.server_address, timeout=10)
        try:
            if isinstance(body, dict):
                body = json.dumps(body)
                headers["Content-Type"] = "application/json"
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            payload = response.read()
            if response.getheader("Content-Type").startswith("application/json"):
                payload = json.loads(payload)
            return response.status, payload
        finally:
            conn.close()

    try:
        yield send
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_origin_and_paths(request_web):
    assert request_web("/upload", b"x", Origin="https://example.org")[0] == 403
    assert request_web("/health", Host="example.org")[0] == 403
    assert request_web("/assets/../server.py")[0] == 404
    assert request_web("/upload", b"bad")[0] == 400
    assert request_web("/api/compare", {"primary": "../p", "secondary": "s"})[0] == 400
    assert request_web("/functions/../../x")[0] == 400


def test_only_local(tmp_path):
    with pytest.raises(ValueError):
        make_server(BinDiffService(tmp_path), host="0.0.0.0", workbench=True)


@pytest.mark.requires_extension
def test_compare_and_graph(request_web, monkeypatch):
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    pair = {}
    for side, compiler in (("primary", "gcc"), ("secondary", "lcc")):
        data = (fixture / f"insider_{compiler}.BinExport").read_bytes()
        status, response = request_web("/upload", data)
        assert status == 200, response
        pair[side] = response["id"]
    status, result = request_web("/api/compare", pair)
    assert status == 200, result
    assert len(result["matches"]) == 105
    assert request_web("/api/compare", pair)[1]["cached"]
    row = next(m for m in result["matches"] if m["name_secondary"] == "_xor")
    assert row["address_primary"].startswith("0x")
    path = "/api/graph?" + urlencode(pair)
    from bindiff.database import BinDiffDatabase
    monkeypatch.setattr(BinDiffDatabase, "matches", lambda *_: pytest.fail("Full table scan"))
    status, graph = request_web(path + "&match=" + str(row["id"]))
    assert status == 200, graph
    assert graph["pairs"]
    assert sum(n for _, n in graph["evidence"]["blocks"]) == len(graph["pairs"])
    assert graph["primary"]["blocks"][0]["lines"][0]["address"].startswith("0x")
    assert request_web(path + "&match=987654")[0] == 404


def test_static_assets(request_web, monkeypatch, tmp_path):
    from bindiff import web_api

    monkeypatch.setattr(web_api, "__file__", str(tmp_path / "web_api.py"))
    assets = tmp_path / "web" / "assets"
    assets.mkdir(parents=True)
    (assets.parent / "index.html").write_bytes(b"workbench")
    (assets / "index-H12_a.js").write_bytes(b"app")
    assert request_web("/")[1] == b"workbench"
    assert request_web("/assets/index-H12_a.js?v=1")[1] == b"app"
    assert request_web("/assets/missing.js")[0] == 404


@pytest.mark.parametrize("length", ["-1", "invalid", str(2**31)])
def test_bad_lengths(request_web, length):
    status, error = request_web("/upload", b"", **{"Content-Length": length})
    assert status in (400, 413)
    assert "length" in error["error"].lower()


@pytest.mark.requires_extension
def test_settings_cache_and_graph(request_web):
    status, settings = request_web("/api/settings")
    assert status == 200
    assert set(settings["presets"]) == {"Default", "Experimental"}
    pair = {}
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    for side, compiler in (("primary", "gcc"), ("secondary", "lcc")):
        data = (fixture / f"insider_{compiler}.BinExport").read_bytes()
        pair[side] = request_web("/upload", data)[1]["id"]
    options = settings["presets"]["Experimental"]
    steps = options["function_matching"]
    similarity = next(s for s in steps if s["name"] == "function: code similarity")
    similarity["forward_subgroups"] = False
    for invalid in ([], steps * 2, [dict(similarity, confidence=2)],
                    [dict(similarity, forward_subgroups=1)],
                    [dict(similarity, name="function: feature unknown/v1")]):
        body = dict(pair, options=dict(options, function_matching=invalid))
        assert request_web("/api/compare", body)[0] == 400

    def compare():
        status, result = request_web("/api/compare", dict(pair, options=options))
        assert status == 200, result
        return result

    result = compare()
    assert not result["cached"] and compare()["cached"]
    row = next(m for m in result["matches"] if m["name_secondary"] == "_xor")
    path = "/api/graph?" + urlencode(dict(pair, match=row["id"]))
    assert request_web(path)[0] == 404
    assert request_web(path + "&config_id=../")[0] == 400
    assert request_web(path + "&config_id=" + result["config_id"])[0] == 200
    steps.reverse()
    reordered = compare()
    assert not reordered["cached"] and reordered["config_id"] != result["config_id"]
    similarity["forward_subgroups"] = True
    assert not compare()["cached"]
    options["function_matching"] = [next(s for s in steps if s["name"] == "function: name hash matching")]
    assert len(compare()["matches"]) == 66
    default = request_web("/api/compare", pair)[1]
    assert not default["cached"] and len(default["matches"]) == 105
    assert request_web("/api/compare", dict(pair, options=None))[1]["cached"]


@pytest.mark.parametrize("disconnect", [BrokenPipeError, ConnectionResetError])
def test_cancelled_graph_response(disconnect):
    from bindiff.web_api import WorkbenchRoutes

    class Disconnected:
        def _send_json(self, payload, status):
            raise disconnect()

    class Handler(WorkbenchRoutes, Disconnected):
        pass

    handler = Handler()
    handler._send_json({"pairs": []})
    assert handler.close_connection


@pytest.mark.requires_extension
def test_review_and_runtime_are_separate(request_web):
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    pair = {side: request_web("/upload", (fixture / f"insider_{compiler}.BinExport").read_bytes())[1]["id"]
            for side, compiler in (("primary", "gcc"), ("secondary", "lcc"))}
    assert request_web("/api/stats", pair)[0] == 404
    result = request_web("/api/compare", pair)[1]
    code, stats = request_web("/api/stats", pair)
    assert code == 200
    functions = [s for s in stats["steps"] if s["level"] == "function"]
    assert sum(s["matches"] for s in functions) == len(result["matches"])
    assert any(s["level"] == "block" for s in stats["steps"])
    assert any(s["calls"] and s["time"] > 0 for s in functions)
    assert any(s["downstream"] for s in stats["steps"])
    assert request_web("/api/stats", dict(pair, config_id="../invalid"))[0] == 400
    assert request_web("/api/stats", dict(pair, config_id="f"*64))[0] == 404

    match = next(m["id"] for m in result["matches"] if m["name_secondary"] == "_xor")
    target = dict(pair, match=match)
    sync = dict(target, client="browser", session="3"*32)
    graph = "/api/graph?" + urlencode(target)
    baseline = request_web(graph)[1]
    assert request_web("/api/review", dict(target, action="remove", revision=0))[0] == 200
    edited = request_web("/api/compare", pair)[1]
    assert edited["reviewed"] and len(edited["matches"]) == len(result["matches"])-1
    assert edited["unmatched_primary"] == result["unmatched_primary"]+1
    assert request_web(graph)[0] == 404
    assert request_web("/api/calls", target)[0] == 404
    assert request_web("/api/sync", sync)[0] == 400
    assert request_web("/api/stats", pair)[1] == stats
    assert request_web("/api/review", dict(pair, action="undo", revision=1))[0] == 200
    restored = request_web(graph)[1]
    history = restored["evidence"].pop("history")
    assert [action for action, _ in history] == ["remove", "undo:remove"]
    assert baseline["evidence"].pop("history") == []
    assert restored == baseline
    assert request_web("/api/calls", target)[0] == 200
    assert request_web("/api/sync", sync)[0] == 200


def test_legacy_missing_timings_are_not_zero():
    from bindiff.web_api import _runtime

    old = Path(__file__).resolve().parents[2] / "fixtures/insider/insider_gcc_vs_insider_lcc.BinDiff"
    steps = _runtime(old)["steps"]
    assert steps and any(s["matches"] for s in steps)
    assert all(s["time"] is None and s["calls"] is None and s["downstream"] is None for s in steps)


@pytest.mark.requires_extension
def test_browser_reads_each_export_once_and_skips_legacy_payload(request_web, monkeypatch):
    from bindiff import web_review

    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    pair = {side: request_web("/upload", (fixture / f"insider_{compiler}.BinExport").read_bytes())[1]["id"]
            for side, compiler in (("primary", "gcc"), ("secondary", "lcc"))}
    legacy = request_web("/diff", pair)[1]
    reads = []
    original = web_review.read_functions

    def count(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(web_review, "read_functions", count)
    monkeypatch.setattr(BinDiffService, "_read_result",
                        lambda *args: pytest.fail("Duplicate legacy payload"))
    for _ in range(3):
        status, result = request_web("/api/compare", pair)
        assert status == 200 and result["cached"]
        assert len(result["matches"]) == len(legacy["matches"])
        for side in ("primary", "secondary"):
            assert result["unmatched_" + side] == len(legacy["unmatched_" + side])
    for _ in range(2):
        status, remaining = request_web("/api/review", dict(pair, action="list"))
        assert status == 200
        assert len(remaining["primary"]) == result["unmatched_primary"]
        assert len(remaining["secondary"]) == result["unmatched_secondary"]
    assert len(reads) == len(set(reads)) == 2


def test_match_ambiguity_is_optional_and_pair_specific():
    import sqlite3
    from bindiff.database import BinDiffDatabase
    from bindiff.web_api import _ambiguities

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE function(id, address1, address2, algorithm);
        CREATE TABLE functionalgorithm(id,name);
        INSERT INTO functionalgorithm VALUES(1,'function: call graph neighbour assignment');
        INSERT INTO function VALUES (1,-1,20,1),(2,11,21,1),(3,12,22,1);
    """)
    database = BinDiffDatabase(db, ":memory:", False)
    assert _ambiguities(database) == {}
    db.executescript("""
        CREATE TABLE match_ambiguity(address1,address2,via,eligible_other_left,eligible_other_right);
        INSERT INTO match_ambiguity VALUES (-1,20,'exact+topology',3,0),
            (11,21,'direct',0,0),(12,23,'exact',1,1);
    """)
    assert _ambiguities(database) == {
        1: dict(via='exact+topology', eligible_other_left=3, eligible_other_right=0),
        2: dict(via='direct', eligible_other_left=0, eligible_other_right=0),
    }
    db.close()
