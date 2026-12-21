"""Transactional initialization and offline recovery to a fresh destination."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

VERSION = 1
_SCHEMA = """
CREATE TABLE IF NOT EXISTS observation(
    id INTEGER PRIMARY KEY, origin TEXT, peer TEXT, native TEXT, shape TEXT,
    source TEXT, algorithm TEXT, confidence REAL, fields TEXT, raw BLOB,
    created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS native_idx ON observation(native);
CREATE INDEX IF NOT EXISTS shape_idx ON observation(shape);
CREATE INDEX IF NOT EXISTS origin_idx ON observation(origin);
CREATE INDEX IF NOT EXISTS peer_idx ON observation(peer);
CREATE TABLE IF NOT EXISTS native_revision(
    id INTEGER PRIMARY KEY, native TEXT, observation_id INTEGER,
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE INDEX IF NOT EXISTS revision_idx ON native_revision(native,id);
CREATE TABLE IF NOT EXISTS native_frequency(
    native TEXT PRIMARY KEY, counter INTEGER DEFAULT 0);
INSERT INTO native_revision(native,observation_id,created)
    SELECT native,id,strftime('%s',created) FROM observation AS o
    WHERE raw IS NOT NULL AND NOT EXISTS
    (SELECT 1 FROM native_revision r WHERE r.native=o.native)
    ORDER BY id;
CREATE TABLE IF NOT EXISTS review_identity(
    target TEXT,candidate INTEGER,signature TEXT,PRIMARY KEY(target,candidate));
CREATE TABLE IF NOT EXISTS review(
    target TEXT, candidate INTEGER, decision TEXT, PRIMARY KEY(target,candidate));
CREATE TABLE IF NOT EXISTS overlay(
    target TEXT PRIMARY KEY, revision INTEGER, fields TEXT, stack TEXT);
CREATE TABLE IF NOT EXISTS batch_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT, binary TEXT, changes TEXT);
"""
_TABLES = {
    "observation": "id origin peer native shape source algorithm confidence fields raw created",
    "native_revision": "id native observation_id created",
    "native_frequency": "native counter",
    "review": "target candidate decision",
    "review_identity": "target candidate signature",
    "overlay": "target revision fields stack",
    "batch_history": "id binary changes",
}


_PRIMARY_KEYS = {
    "observation": ["id"],
    "native_revision": ["id"],
    "native_frequency": ["native"],
    "review": ["target", "candidate"],
    "review_identity": ["target", "candidate"],
    "overlay": ["target"],
    "batch_history": ["id"],
}


def _validate(db, new=False):
    (version,) = db.execute("PRAGMA user_version").fetchone()
    if version not in (0, VERSION):
        raise ValueError(f"Unsupported Lumina schema version {version}")
    tables = {
        r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if new and not tables and version == 0:
        return version
    required = set(_TABLES) if version else {"observation", "review", "overlay"}
    if not required.issubset(tables):
        raise ValueError("Missing Lumina tables")
    for table in tables.intersection(_TABLES):
        info = db.execute(f"PRAGMA table_info({table})").fetchall()
        columns = [row[1] for row in info]
        key = [r[1] for r in sorted(info, key=lambda row: row[5]) if r[5]]
        if key != _PRIMARY_KEYS[table]:
            raise ValueError(f"Unexpected primary key in {table}")
        if columns != _TABLES[table].split():
            raise ValueError(f"Unexpected columns in {table}")
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    checks = {
        "review": """SELECT 1 FROM review r LEFT JOIN observation o ON r.candidate=o.id
                 WHERE o.id IS NULL OR r.decision IS NULL OR r.decision NOT IN ('accepted','rejected','pending')""",
        "review_identity": """SELECT 1 FROM review_identity i LEFT JOIN review r
                ON i.target=r.target AND i.candidate=r.candidate
                WHERE r.decision IS NOT 'accepted'""",
        "native_revision": """SELECT 1 FROM native_revision n LEFT JOIN observation o ON n.observation_id=o.id
                 WHERE n.observation_id IS NOT NULL AND (o.raw IS NULL OR o.native IS NOT n.native)""",
        "native_frequency": "SELECT 1 FROM native_frequency WHERE typeof(counter) != 'integer' OR counter < 0",
    }
    for table, sql in checks.items():
        if table in tables and db.execute(sql + " LIMIT 1").fetchone():
            raise ValueError(f"Inconsistent records in {table}")
    for table, column, kind in (
        ("observation", "fields", dict),
        ("review_identity", "signature", dict),
        ("overlay", "fields", dict),
        ("overlay", "stack", list),
        ("batch_history", "changes", list),
    ):
        if table not in tables:
            continue
        for (value,) in db.execute(f"SELECT {column} FROM {table}"):
            if not isinstance(value, str) or not isinstance(json.loads(value), kind):
                raise ValueError(f"Invalid {table}.{column}")
    return version


def initialize(path):
    if Path(path).is_file() and Path(path).stat().st_size == 0:
        raise ValueError("Empty Lumina file. Restore into a fresh database path.")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if _validate(db, new=True) == 0:
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute(f"PRAGMA user_version={VERSION}")
            _validate(db)


def _open(path):
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)


def check(path):
    """Verify the on-disk version as-is, without invoking Store migrations."""
    with closing(_open(path)) as db:
        db.execute("BEGIN")
        return _validate(db)


def snapshot(source, destination):
    """SQLite backup includes committed WAL pages. Publish only verified copies."""
    destination = Path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / "snapshot.sqlite"
        stage.touch(mode=0o600)
        with closing(_open(source)) as db, closing(sqlite3.connect(stage)) as copy:
            db.execute("BEGIN")
            _validate(db)
            db.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE")
        version = check(stage)
        for suffix in ("-shm", "-wal", "-journal"):
            if os.path.lexists(str(destination) + suffix):
                raise ValueError("Destination has existing SQLite sidecars")
        os.link(stage, destination)
    return version
