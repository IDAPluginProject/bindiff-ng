"""Exercise real on-disk migration, verification and safe recovery."""

from contextlib import closing
import sqlite3
import sys

import pytest

from bindiff import lumina_maintenance as maintenance
from bindiff.lumina_server import main
from bindiff.lumina_store import Store

KEY = "cc" * 16


def test_readonly_check_preserves_legacy_then_startup_migrates_once(tmp_path):
    path = tmp_path / "old.sqlite"
    Store(path).push(KEY, "before", b"raw")
    with closing(sqlite3.connect(path)) as db:
        for table in (
            "review_identity",
            "native_revision",
            "native_frequency",
            "batch_history",
        ):
            db.execute(f"DROP TABLE {table}")
        db.execute("PRAGMA user_version=0")
    before = path.read_bytes()
    assert maintenance.check(path) == 0
    assert maintenance.snapshot(path, tmp_path / "backup") == 0
    assert path.read_bytes() == before
    assert Store(path).pull(KEY) == ("before", b"raw")
    assert maintenance.check(path) == 1
    with Store(path).batch(False) as native:
        assert len(list(native.history(KEY))) == 1


def test_migration_rollback(tmp_path, monkeypatch):
    path = tmp_path / "new"
    monkeypatch.setattr(maintenance, "_SCHEMA", maintenance._SCHEMA + "BAD COMMAND;")
    with pytest.raises(sqlite3.DatabaseError):
        Store(path)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (0,)
        assert not db.execute("SELECT name FROM sqlite_master").fetchall()


def test_cli_wal_snapshot_and_offline_restore(monkeypatch, tmp_path):
    source, backup, out = [tmp_path / name for name in ("live", "backup", "new")]
    store = Store(source)

    def invoke(*args):
        monkeypatch.setattr(sys, "argv", ["lumina_server", *map(str, args)])
        main()

    with closing(sqlite3.connect(source)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        store.push(KEY, "first", b"record")
        invoke("--database", source, "--backup", backup)
        store.push(KEY, "later", b"new")
    invoke("--database", backup, "--check")
    invoke("--database", out, "--restore", backup)
    assert Store(out).pull(KEY) == ("first", b"record")
    assert store.pull(KEY) is None
    with pytest.raises(SystemExit):
        invoke("--database", source, "--restore", backup)
    assert store.pull(KEY) is None


@pytest.mark.parametrize(
    "damage",
    [
        "PRAGMA user_version=987",
        "DROP TABLE review",
        "INSERT INTO review VALUES('x',123,'accepted')",
        "UPDATE observation SET fields='broken'",
        "UPDATE native_revision SET observation_id=6789",
        "INSERT INTO review_identity VALUES('t',1,'{}')",
    ],
)
def test_damage_blocks_start_and_snapshot(tmp_path, damage):
    path = tmp_path / "damaged"
    Store(path).push(KEY, "name", b"bytes")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(damage)
    with pytest.raises(ValueError):
        Store(path)
    with pytest.raises(ValueError):
        maintenance.snapshot(path, tmp_path / "snapshot")
    assert not (tmp_path / "snapshot").exists()


def test_missing_and_corrupt_files(tmp_path):
    path = tmp_path / "missing"
    with pytest.raises(sqlite3.Error):
        maintenance.check(path)
    assert not path.exists()
    path.write_bytes(b"not a database")
    with pytest.raises(sqlite3.Error):
        maintenance.snapshot(path, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_stale_sidecar_blocks_restore(tmp_path):
    source = tmp_path / "source"
    Store(source)
    (tmp_path / "target-wal").write_bytes(b"stale")
    with pytest.raises(ValueError, match="sidecars"):
        maintenance.snapshot(source, tmp_path / "target")
    assert not (tmp_path / "target").exists()


@pytest.mark.parametrize(
    "table,schema",
    [
        ("overlay", "target TEXT, revision INTEGER, fields TEXT, stack TEXT"),
        (
            "review",
            "target TEXT, candidate INTEGER, decision TEXT, PRIMARY KEY(candidate,target)",
        ),
    ],
)
def test_key_constraints_required(tmp_path, table, schema):
    source = tmp_path / "db"
    Store(source)
    with closing(sqlite3.connect(source)) as db:
        db.execute(f"DROP TABLE {table}")
        db.execute(f"CREATE TABLE {table}({schema})")
    with pytest.raises(ValueError, match="primary key"):
        maintenance.check(source)
    with pytest.raises(ValueError, match="primary key"):
        maintenance.snapshot(source, tmp_path / "snapshot")
    assert not (tmp_path / "snapshot").exists()
