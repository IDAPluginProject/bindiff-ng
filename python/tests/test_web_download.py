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


def test_download_committed_review_no_history(comparison):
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
        writer.execute("INSERT INTO review_history VALUES (2,'remove',?,?)",
                       (row.id, "private note" * 5000))
        writer.execute("DELETE FROM review_history WHERE step=2")
        writer.execute("INSERT INTO review_history VALUES (2,'remove',?,?)",
                       (row.id, "private undo data"))
        writer.execute("UPDATE metadata SET description='reviewed'")
        writer.commit()
        writer.execute("DELETE FROM function")
        result = download()
        writer.rollback()
        assert writer.execute("SELECT count(*) FROM review_history").fetchone() == (2,)
    assert b"private" not in result.read_bytes()
    assert b"review_history" not in result.read_bytes()
    with BinDiffDatabase.open(str(result)) as saved:
        assert saved.files() == files
        assert saved.metadata().description == "reviewed"
        assert saved.metadata().similarity == metadata.similarity
        assert len(saved) == count - 1 and not saved.match_by_id(row.id)
        sql = saved._connection
        assert not sql.execute("SELECT name FROM sqlite_master WHERE name LIKE 'review_%'").fetchall()
        assert sql.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert sql.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    assert original.read_bytes() == before
    review_request(service, dict(pair, action="undo", revision=1))
    with BinDiffDatabase.open(str(download())) as restored:
        assert restored.match_by_id(row.id) == row
        assert len(restored.basic_block_matches(row.id)) == row.basic_blocks == 7
        assert len(restored.instruction_matches(row.id)) == row.instructions == 15
