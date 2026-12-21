"""A standalone result contains current matches, never the local undo log."""
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from shutil import copyfile
import sqlite3
from threading import Thread

import pytest

from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService, make_server
from bindiff.web_review import review_request, reviewed_path


@pytest.fixture
def comparison(tmp_path, insider_pair, monkeypatch):
    service = BinDiffService(tmp_path)
    pair = {side: service.upload(path.read_bytes())
            for side, path in zip(("primary", "secondary"), insider_pair)}
    original = service.database_for(*pair.values())
    if os.environ.get("SUPERLITE_REAL") == "1":
        service.diff(*pair.values())
    else:
        # Removing and restoring a match need no unmatched candidate list.
        monkeypatch.setattr("bindiff.web_review.read_functions", lambda path: [])
        copyfile(insider_pair[0].with_name("insider_gcc_vs_insider_lcc.BinDiff"), original)
    with make_server(service, workbench=True) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()

        def download(status=200, **fields):
            with closing(HTTPConnection(*server.server_address, timeout=10)) as conn:
                conn.request("POST", "/api/download", json.dumps(dict(pair, **fields)),
                             {"Content-Type": "application/json"})
                response = conn.getresponse()
                data = response.read()
                assert response.status == status, data[:200]
                if status != 200:
                    return
                disposition = response.getheader("Content-Disposition")
                assert disposition == 'attachment; filename="comparison.BinDiff"'
                assert response.getheader("Cache-Control") == "no-store"
                assert int(response.getheader("Content-Length")) == len(data)
                result = tmp_path / "comparison.BinDiff"
                result.write_bytes(data)
                return result

        try:
            yield service, pair, original, download
        finally:
            server.shutdown()
            thread.join()


def test_download_original_and_config_isolation(comparison):
    _, _, original, download = comparison
    download(400, config_id="../example")
    download(404, config_id="f" * 64)
    with BinDiffDatabase.open(str(original)) as db, BinDiffDatabase.open(str(download())) as saved:
        assert saved.files() == db.files()
        assert saved.metadata() == db.metadata()
        assert saved.matches() == db.matches()
        assert saved.instruction_matches() == db.instruction_matches()


def test_download_committed_review_without_private_undo(comparison):
    service, pair, original, download = comparison
    before = original.read_bytes()
    with BinDiffDatabase.open(str(original)) as db:
        row = db.find_match(primary=0x4045D0)
        files, metadata, count = db.files(), db.metadata(), len(db)
    review_request(service, dict(pair, action="remove", match=row.id, revision=0))
    reviewed = reviewed_path(original)
    with closing(sqlite3.connect(reviewed)) as writer:
        # Include committed changes still in the WAL, exclude pending edits, and
        # leave a recognizable secret in freed pages on the source database.
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("PRAGMA secure_delete=OFF")
        writer.execute("INSERT INTO review_undo VALUES (2,'remove',?,?)",
                       (row.id, "private note" * 5000))
        writer.execute("DELETE FROM review_undo WHERE step=2")
        writer.execute("INSERT INTO review_undo VALUES (2,'remove',?,?)",
                       (row.id, "private undo data"))
        writer.execute("UPDATE metadata SET description='reviewed'")
        writer.commit()
        writer.execute("DELETE FROM function")
        result = download()
        writer.rollback()
        assert writer.execute("SELECT count(*) FROM review_undo").fetchone() == (2,)
    assert b"private" not in result.read_bytes()
    assert b"review_undo" not in result.read_bytes()
    with BinDiffDatabase.open(str(result)) as saved:
        assert saved.files() == files
        assert saved.metadata().description == "reviewed"
        assert saved.metadata().similarity == metadata.similarity
        assert len(saved) == count - 1 and not saved.match_by_id(row.id)
        sql = saved._connection
        assert [tuple(r) for r in sql.execute("SELECT action,address1,address2 FROM review_history")] == [
            ("remove", row.address_primary, row.address_secondary)]
        assert sql.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert sql.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    assert original.read_bytes() == before
    review_request(service, dict(pair, action="undo", revision=1))
    with BinDiffDatabase.open(str(download())) as restored:
        assert restored.match_by_id(row.id) == row
        assert restored.match_evidence(row.id)["history"][-1][0] == "undo:remove"
        assert len(restored.basic_block_matches(row.id)) == row.basic_blocks == 7
        assert len(restored.instruction_matches(row.id)) == row.instructions == 15


def test_legacy_undo_migrates_on_download_and_edit(comparison):
    service, pair, original, download = comparison
    with BinDiffDatabase.open(str(original)) as db:
        row = db.find_match(primary=0x4045D0)
    review_request(service, dict(pair, action="remove", match=row.id, revision=0))
    with closing(sqlite3.connect(reviewed_path(original))) as writer:
        writer.executescript("DROP TABLE review_history; ALTER TABLE review_undo RENAME TO review_history;")
    with closing(sqlite3.connect(download())) as db:
        assert db.execute("SELECT action,address1,address2,created FROM review_history").fetchone() == (
            "remove", row.address_primary, row.address_secondary, None)
    review_request(service, dict(pair, action="undo", revision=1))
    review_request(service, dict(pair, action="redo", revision=2))
    with closing(sqlite3.connect(download())) as db:
        assert db.execute("SELECT action FROM review_history ORDER BY id").fetchall() == [
            ("remove",), ("undo:remove",), ("redo:remove",)]


def test_confirm_undo_restores_engine_facts_and_branch_keeps_audit(comparison):
    service, pair, original, download = comparison
    with BinDiffDatabase.open(str(original)) as db:
        row = db.find_match(primary=0x4045D0)
    with closing(sqlite3.connect(original)) as sql:
        if row.manual:  # The historical fixture consists of manual matches.
            sql.execute("INSERT INTO functionalgorithm VALUES (71234,'test algorithm')")
            sql.execute("UPDATE function SET algorithm=71234 WHERE id=?", (row.id,))
        sql.execute("CREATE TABLE IF NOT EXISTS match_evidence(address1,address2,kind,value)")
        sql.execute("INSERT INTO match_evidence VALUES(?,?,'test','proof')",
                    (row.address_primary, row.address_secondary))
        sql.commit()
    review_request(service, dict(pair, action="confirm", match=row.id, revision=0))
    with BinDiffDatabase.open(str(download())) as db:
        assert not db.match_evidence(row.id).get("facts")
    review_request(service, dict(pair, action="undo", revision=1))
    with BinDiffDatabase.open(str(download())) as db:
        assert ("test", "proof") in db.match_evidence(row.id)["facts"]
    review_request(service, dict(pair, action="remove", match=row.id, revision=2))
    with closing(sqlite3.connect(download())) as sql:
        assert sql.execute("SELECT action FROM review_history ORDER BY id").fetchall() == [
            ("confirm",), ("undo:confirm",), ("remove",)]


@pytest.mark.requires_extension
def test_sidecar_evidence_survives_review_download(comparison, bindiff_module):
    from bindiff.metadata import write_sidecar
    from bindiff.metadata_binexport import build_sidecar

    service, pair, original, download = comparison
    paths = [str(service.exports.get(pair[side])) for side in ("primary", "secondary")]
    for path in paths:
        write_sidecar(path, build_sidecar(path, min_imports=1))
    original.unlink()
    assert bindiff_module.diff(*paths, str(original)) == 0
    with BinDiffDatabase.open(str(original)) as db:
        match = next(m for m in db.matches() if db.match_details(m.id).get("metadata"))
        details = db.match_details(match.id)
        assert details["provenance"]["engine_version"]
        assert ("algorithm", match.algorithm) in details["facts"]
        assert any(name == "imports" for side, name, kind, value in details["metadata"])
    review_request(service, dict(pair, action="confirm", match=match.id, revision=0))
    review_request(service, dict(pair, action="undo", revision=1))
    path = download()
    assert b"review_undo" not in path.read_bytes()
    with BinDiffDatabase.open(str(path)) as db:
        restored = db.match_details(match.id)
        assert [action for action, _ in restored.pop("history")] == ["confirm", "undo:confirm"]
        details.pop("history", None)
        assert restored == details
