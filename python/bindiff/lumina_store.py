"""SQLite repository for native records and explicit, versioned observations."""

from contextlib import closing, contextmanager
import json
import math
import re
import sqlite3


def _digest(value, lengths):
    if (
        not isinstance(value, str)
        or len(value) not in lengths
        or not re.fullmatch("[0-9a-f]+", value)
        or not int(value, 16)
    ):
        raise ValueError("Missing or invalid binary fingerprint or function key.")
    return value


def _node(binary, address):
    if not isinstance(address, str) or not re.fullmatch("0x[0-9a-f]{1,16}", address):
        raise ValueError("Invalid function address.")
    return _digest(binary, (32, 64)) + "@" + hex(int(address, 16))


def _text(value, limit):
    if (
        not isinstance(value, str)
        or len(value) > limit
        or "\x00" in value
        or re.search("[\ud800-\udfff]", value)
    ):
        raise ValueError("Invalid metadata text.")
    return value


class Store:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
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
                CREATE TABLE IF NOT EXISTS review(
                    target TEXT, candidate INTEGER, decision TEXT, PRIMARY KEY(target,candidate));
                CREATE TABLE IF NOT EXISTS overlay(
                    target TEXT PRIMARY KEY, revision INTEGER, fields TEXT, stack TEXT);
            """)

    @contextmanager
    def batch(self, writing):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE" if writing else "BEGIN")
            yield _Native(db)

    def push(self, key_hex, name, raw_bytes):
        with self.batch(True) as session:
            session.push(key_hex, name, raw_bytes)

    def pull(self, key_hex):
        with self.batch(False) as session:
            return session.pull(key_hex)

    def request(self, body):
        if not isinstance(body, dict):
            raise ValueError("Expected an object.")
        target = _node(body.get("binary"), body.get("address"))
        peer = _node(body.get("peer_binary"), body.get("peer_address"))
        key, shape = body.get("key"), body.get("structure")
        if key is not None:
            _digest(key, (32,))
        if shape is not None:
            _digest(shape, (64,))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            action = body.get("action")
            db.execute("BEGIN" if action == "lookup" else "BEGIN IMMEDIATE")
            if action == "publish":
                _publish(db, body, target, peer, key, shape)
            candidates = _find(db, target, peer, key, shape)
            state = db.execute(
                "SELECT * FROM overlay WHERE target=?", (target,)
            ).fetchone()
            revision = state["revision"] if state else 0
            fields = json.loads(state["fields"]) if state else {}
            stack = json.loads(state["stack"]) if state else []
            if action in ("review", "import"):
                cid = body.get("candidate")
                item = next((c for c in candidates if c["id"] == cid), None)
                if not item or type(cid) is not int:
                    raise ValueError("Candidate is no longer available.")
                if action == "review":
                    decision = body.get("decision")
                    if decision not in ("accepted", "rejected", "pending"):
                        raise ValueError("Invalid review decision.")
                    db.execute(
                        "INSERT OR REPLACE INTO review VALUES(?,?,?)",
                        (target, cid, decision),
                    )
                    item["review"] = decision
                elif item["review"] != "accepted":
                    raise ValueError("Accept the candidate before importing.")
            if action in ("import", "undo"):
                if (
                    type(body.get("revision")) is not int
                    or body["revision"] != revision
                ):
                    raise ValueError("Overlay changed. Refresh the preview.")
                if action == "import":
                    selected = body.get("selected")
                    if (
                        not isinstance(selected, list)
                        or not selected
                        or any(
                            not isinstance(k, str) or k not in item["fields"]
                            for k in selected
                        )
                    ):
                        raise ValueError("Select available metadata fields.")
                    stack.append(fields.copy())
                    fields.update({k: item["fields"][k] for k in selected})
                elif stack and isinstance(stack[-1], dict):
                    fields = stack.pop()
                else:
                    raise ValueError("No previous overlay.")
                revision += 1
                db.execute(
                    "INSERT OR REPLACE INTO overlay VALUES(?,?,?,?)",
                    (target, revision, json.dumps(fields), json.dumps(stack)),
                )
            elif action not in ("lookup", "publish", "review"):
                raise ValueError("Unknown metadata action.")
            return dict(
                candidates=candidates,
                ambiguous=len(candidates) > 1,
                revision=revision,
                overlay=fields,
                can_undo=bool(stack and isinstance(stack[-1], dict)),
            )


def _publish(db, body, target, peer, key, shape):
    fields = body.get("fields")
    if not isinstance(fields, dict) or fields.keys() - {"name", "comment", "type"}:
        raise ValueError("Invalid metadata fields.")
    fields = {
        k: _text(v, 1024 if k == "name" else 8192) for k, v in fields.items() if v != ""
    }
    if not fields:
        raise ValueError("Enter a name, type or comment.")
    score = body.get("confidence")
    if (
        type(score) not in (int, float)
        or not 0 <= score <= 1
        or not math.isfinite(score)
    ):
        raise ValueError("Invalid match confidence.")
    source = body.get("source")
    if source not in ("Browser", "IDA"):
        raise ValueError("Unknown publication source.")
    values = (
        target,
        peer,
        key,
        shape,
        source,
        _text(body.get("algorithm"), 512),
        score,
        json.dumps(fields, sort_keys=True),
    )
    db.execute(
        """INSERT INTO observation(origin,peer,native,shape,source,algorithm,confidence,fields)
                  SELECT ?,?,?,?,?,?,?,? WHERE NOT EXISTS
                  (SELECT 1 FROM observation WHERE origin=? AND peer=? AND native IS ?
                  AND shape IS ? AND source=? AND algorithm=? AND confidence=? AND fields=?)""",
        values * 2,
    )


def _lineage(db, origin):
    # Traverse only recorded comparisons, never join versions by key equality.
    return [
        r[0]
        for r in db.execute(
            """
        WITH RECURSIVE versions(node) AS (
            SELECT ? UNION
            SELECT CASE WHEN origin=node THEN peer ELSE origin END
            FROM observation JOIN versions ON origin=node OR peer=node)
        SELECT node FROM versions ORDER BY node""",
            (origin,),
        )
    ]


def _find(db, target, peer, key, shape):
    members = set(_lineage(db, target))
    members.update(_lineage(db, peer))
    rows = {
        r["id"]: r
        for r in db.execute(
            "SELECT id,origin,source,native,shape,algorithm,confidence,fields,created FROM observation WHERE native=? OR shape=?",
            (key, shape),
        )
    }
    for node in members:
        for row in db.execute(
            "SELECT id,origin,source,native,shape,algorithm,confidence,fields,created FROM observation WHERE origin=?",
            (node,),
        ):
            rows[row["id"]] = row
    result = []
    for cid, row in rows.items():
        origin = row["origin"]
        evidence = []
        if key and key == row["native"]:
            evidence.append("Exact Lumina key")
        if shape and shape == row["shape"]:
            evidence.append("CFG and mnemonics")
        if origin in members:
            evidence.append(
                "Recorded version"
                if origin not in (target, peer)
                else "Comparison endpoint"
            )
        if row["algorithm"]:
            evidence.append("Source match · " + row["algorithm"])
        else:
            evidence.append("Native record · no source score")
        review = db.execute(
            "SELECT decision FROM review WHERE target=? AND candidate=?", (target, cid)
        ).fetchone()
        binary, _, address = (origin or "unknown@unknown").partition("@")
        result.append(
            dict(
                id=cid,
                source=row["source"],
                binary=binary,
                address=address,
                fields=json.loads(row["fields"]),
                confidence=row["confidence"],
                evidence=evidence,
                lineage=_lineage(db, origin) if origin else [],
                review=review[0] if review else "pending",
                created=row["created"],
            )
        )
    return sorted(result, key=lambda r: r["id"], reverse=True)


class _Native:
    """One transaction per wire packet, even for bulk import."""

    def __init__(self, db):
        self.db = db

    def push(self, key_hex, name, raw_bytes):
        key = _digest(key_hex, (32,))
        fields = json.dumps({"name": _text(name, 1024)})
        self.db.execute(
            """INSERT INTO observation(native,source,fields,raw)
                          SELECT ?, 'IDA Lumina', ?, ? WHERE NOT EXISTS
                          (SELECT 1 FROM observation WHERE native=? AND fields=? AND raw=?)""",
            (key, fields, raw_bytes) * 2,
        )

        self.db.execute(
            """INSERT INTO native_revision(native,observation_id)
               SELECT native,id FROM observation WHERE native=? AND fields=? AND raw=?
               LIMIT 1""",
            (key, fields, raw_bytes),
        )

    def pull(self, key_hex):
        rows = self.db.execute(
            """SELECT fields,raw FROM observation WHERE id IN (
                   SELECT DISTINCT observation_id FROM native_revision
                   WHERE native=? AND observation_id IS NOT NULL LIMIT 2
               )""",
            (_digest(key_hex, (32,)),),
        ).fetchall()
        if len(rows) == 1:
            fields, raw = rows[0]
            return json.loads(fields)["name"], raw
        return None

    def history(self, key, limit=128):
        rows = self.db.execute(
            """SELECT r.created,o.fields,o.raw FROM native_revision r
               JOIN observation o ON o.id=r.observation_id
               WHERE r.native=? ORDER BY r.id DESC LIMIT ?""",
            (key, limit),
        )
        for created, fields, raw in rows:
            yield created, json.loads(fields)["name"], raw

    def head(self, key):
        row = next(self.history(key, 1), None)
        return row[1:] if row else None

    def remove_native(self, key, last):
        if not self.head(key):
            return 0
        if last:
            self.db.execute(
                "DELETE FROM native_revision WHERE id=(SELECT max(id) FROM native_revision WHERE native=?)",
                (key,),
            )
        else:
            self.db.execute("DELETE FROM native_revision WHERE native=?", (key,))
        if not self.head(key):
            # Keep a marker so startup migration cannot revive archived observations.
            self.db.execute("INSERT INTO native_revision(native) VALUES(?)", (key,))
            self.db.execute("DELETE FROM native_frequency WHERE native=?", (key,))
        return 1

    def frequency(self, key, increment):
        row = self.db.execute(
            "SELECT counter FROM native_frequency WHERE native=?", (key,)
        ).fetchone()
        if increment:
            self.db.execute(
                """INSERT INTO native_frequency VALUES(?,1)
                ON CONFLICT(native) DO UPDATE SET counter=counter+1""",
                (key,),
            )
        return row[0] if row else 0

    def popular(self, limit):
        return self.db.execute(
            """SELECT r.native, coalesce(f.counter,0) AS freq
            FROM native_revision r LEFT JOIN native_frequency f USING(native)
            WHERE r.observation_id IS NOT NULL GROUP BY r.native
            ORDER BY freq DESC,r.native LIMIT ?""",
            (limit,),
        )

    def stats(self):
        return self.db.execute("""SELECT count(DISTINCT native),count(*)
            FROM native_revision WHERE observation_id IS NOT NULL""").fetchone()
