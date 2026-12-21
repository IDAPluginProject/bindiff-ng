"""Persistent, transactional manual edits on a copy of an engine result."""
import json
from functools import lru_cache
from types import MappingProxyType
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from .binexport import read_functions
from .database import BinDiffDatabase, _to_unsigned
from .refinement import refine_manual_match


def _target(path):
    # A forced engine run (even for identical inputs) starts a fresh history.
    stat = path.stat()
    return path.with_suffix(f".{stat.st_ino:x}.{stat.st_mtime_ns:x}.review.sqlite")


def reviewed_path(path: Path) -> Path:
    path = Path(path)
    try:
        target = _target(path)
    except FileNotFoundError:
        return path
    return target if target.is_file() else path


@lru_cache(maxsize=2)
def _function_index(path, identity):
    # Keep only names and addresses. Retaining the entire instruction
    # protobuf here would duplicate the CFG viewer's much larger cache.
    return MappingProxyType({f.address: f.best_name for f in read_functions(str(path))
                             if not f.is_library})


def review_functions(path):
    stat = path.stat()
    return _function_index(path, (stat.st_dev, stat.st_ino, stat.st_ctime_ns,
                                  stat.st_mtime_ns, stat.st_size))


def _candidates(service, body, db):
    # Add/remove and undo need current membership, not a sorted join of
    # the full match rows and algorithms on every refresh.
    result = {}
    for side, column in (("primary", "address1"), ("secondary", "address2")):
        functions = review_functions(service.exports.get(body[side]))
        matched = {_to_unsigned(r[0]) for r in db._connection.execute(
            f"SELECT {column} FROM function")}
        result[side] = [dict(address=hex(address), name=name)
                        for address, name in functions.items() if address not in matched]
    return result


def _selected(body, candidates):
    for side, functions in candidates.items():
        address = body.get("address_" + side)
        for f in functions:
            if f["address"] == address:
                yield int(address, 16), f["name"]
                break
        else:
            raise ValueError(f"Select an unmatched {side} function.")


def _preview(service, body, db):
    from ida_plugin.paired_graph import load_graph

    result = {}
    candidates = _candidates(service, body, db)
    if "graph_side" in body:
        from .web_api import _side

        side = body["graph_side"]
        if side not in ("primary", "secondary"):
            raise ValueError("Invalid graph side.")
        address, _ = next(_selected(body, {side: candidates[side]}))
        info = tuple(db.files())[int(side == "secondary")]
        graph = load_graph(service.exports.get(body[side]), address, info.hash or None)
        return _side(graph, set())
    selected = list(_selected(body, candidates))
    for side, (address, _), info in zip(("primary", "secondary"), selected, db.files()):
        blocks, _ = load_graph(service.exports.get(body[side]), address, info.hash or None)
        result[side] = "\n".join(f"{line.address:#x}  {line.text}"
                                 for lines in blocks.values() for line in lines)
    return result


def _snapshot(sql, match):
    # Both additions and removals include child rows. A confirmation
    # changes two fields and can be undone without touching these tables.
    snapshot = [
        [list(row) for row in sql.execute(query, (match,))]
        for query in (
            "SELECT * FROM function WHERE id=?",
            "SELECT * FROM basicblock WHERE functionid=?",
            "SELECT * FROM instruction WHERE basicblockid IN "
            "(SELECT id FROM basicblock WHERE functionid=?)",
        )
    ]
    # A confirmed assignment still owns its original evidence. Restore it
    # on undo so a subsequent undo of confirmation can make it visible.
    if sql.execute("PRAGMA table_info(match_ambiguity)").fetchone():
        snapshot.append([list(row) for row in sql.execute(
            "SELECT ma.* FROM match_ambiguity ma JOIN function f "
            "ON f.address1=ma.address1 AND f.address2=ma.address2 WHERE f.id=?", (match,))])
    return json.dumps(snapshot)


def _replay(db, action, match, data, undo):
    sql = db._connection
    event = ("undo:" if undo else "redo:") + action
    if action == "confirm":
        if undo:
            db._record_review(event, [match])
            sql.execute("UPDATE function SET confidence=?, algorithm=? WHERE id=?",
                        (*json.loads(data), match))
        else:
            db.confirm_matches([match], _event=event)
    elif (action == "remove") == undo:
        tables = ("function", "basicblock", "instruction", "match_ambiguity")
        for table, rows in zip(tables, json.loads(data)):
            if rows:
                fields = ",".join("?" * len(rows[0]))
                sql.executemany(f"INSERT INTO {table} VALUES ({fields})", rows)
        db._record_review(event, [match])
    else:
        db.delete_matches([match], _event=event)
        return None
    return match


def _edit(service, body, db, cursor, highest):
    sql = db._connection
    action = body["action"]
    if action in ("undo", "redo"):
        undo = action == "undo"
        row = sql.execute("SELECT action, match_id, data FROM review_undo WHERE step=?",
                          (cursor if undo else cursor + 1,)).fetchone()
        if not row:
            raise ValueError(f"Nothing to {action}.")
        match = _replay(db, *row, undo)
        return match, cursor + (-1 if undo else 1), highest

    if action == "add":
        (a, name_a), (b, name_b) = _selected(body, _candidates(service, body, db))
        new = db.add_manual_match(a, b, name_primary=name_a, name_secondary=name_b)
        # Never recycle a deleted ID, even when branching after undo.
        highest += 1
        match = highest
        sql.execute("UPDATE function SET id=? WHERE id=?", (match, new.id))
        refine_manual_match(service, body, sql, match, a, b)
        data = _snapshot(sql, match)
    else:
        match = body.get("match")
        if type(match) is not int or not 0 < match < 2**63 or not db.match_by_id(match):
            raise ValueError("Select an existing match.")
        if action == "confirm":
            if db.match_by_id(match).manual:
                raise ValueError("Already confirmed.")
            data = json.dumps(list(sql.execute(
                "SELECT confidence, algorithm FROM function WHERE id=?", (match,)).fetchone()))
            db.confirm_matches([match])
        else:
            data = _snapshot(sql, match)
            db.delete_matches([match])

    sql.execute("DELETE FROM review_undo WHERE step>?", (cursor,))
    sql.execute("INSERT INTO review_undo VALUES (?,?,?,?)",
                (cursor + 1, action, match, data))
    return None if action == "remove" else match, cursor + 1, highest


def migrate_undo(db, cursor):
    """Separate old private snapshots from the shareable decision log."""
    sql = db._connection
    if sql.execute("PRAGMA table_info(review_undo)").fetchone():
        return
    sql.execute("ALTER TABLE review_history RENAME TO review_undo")
    db._record_review("", [])
    # Only the applied prefix is known. Legacy reviews recorded no timestamps.
    columns = [r[1] for r in sql.execute("PRAGMA table_info(function)")]
    for action, match, data in sql.execute(
            "SELECT action,match_id,data FROM review_undo WHERE step<=? ORDER BY step",
            (cursor,)):
        pair = None
        if action == "confirm":
            pair = sql.execute("SELECT address1,address2 FROM function WHERE id=?",
                               (match,)).fetchone()
            if not pair:
                removed = sql.execute("SELECT data FROM review_undo WHERE match_id=? "
                                      "AND action='remove'", (match,)).fetchone()
                if not removed:
                    continue
                data = removed[0]
        if pair is None:
            row = json.loads(data)[0][0]
            pair = [row[columns.index(name)] for name in ("address1", "address2")]
        sql.execute("INSERT INTO review_history(action,address1,address2,created) "
                    "VALUES (?,?,?,NULL)", (action, *pair))


def _request(service, body, path, create=False):
    action = body["action"]
    writing = action not in ("list", "preview")
    with BinDiffDatabase.open(str(path), read_only=not writing) as db:
        sql = db._connection
        sql.execute("BEGIN IMMEDIATE" if writing else "BEGIN")
        if action == "preview":
            return _preview(service, body, db)
        if create:
            sql.execute("CREATE TABLE review_state AS SELECT 0 revision, 0 cursor, "
                        "COALESCE(MAX(id),0) highest, (SELECT COALESCE(MAX(id),0) "
                        "FROM basicblock) highest_block FROM function")
            sql.execute("CREATE TABLE review_undo(step INTEGER PRIMARY KEY, action TEXT, "
                        "match_id INTEGER, data TEXT)")
        if not sql.execute("SELECT 1 FROM sqlite_master WHERE name='review_state'").fetchone():
            return dict(revision=0, undo=False, redo=False, **_candidates(service, body, db))
        state = sql.execute("SELECT * FROM review_state").fetchone()
        revision, cursor, highest = state[:3]
        match = None
        if writing:
            if type(body.get("revision")) is not int or revision != body["revision"]:
                raise ValueError("Review has changed. Reopen the comparison.")
            migrate_undo(db, cursor)
            if "highest_block" not in state.keys():
                # Earlier reviews could only remove block rows. Include any
                # removed rows that may return on undo.
                high = sql.execute("SELECT COALESCE(MAX(id),0) FROM basicblock").fetchone()[0]
                for (data,) in sql.execute("SELECT data FROM review_undo WHERE action='remove'"):
                    for block in json.loads(data)[1]:
                        high = max(high, block[0])
                sql.execute("ALTER TABLE review_state ADD COLUMN highest_block INTEGER")
                sql.execute("UPDATE review_state SET highest_block=?", (high,))
            match, cursor, highest = _edit(service, body, db, cursor, highest)
            revision += 1
            sql.execute("UPDATE review_state SET revision=?, cursor=?, highest=?",
                        (revision, cursor, highest))
        stack = "review_undo" if sql.execute("PRAGMA table_info(review_undo)").fetchone() else "review_history"
        redo = sql.execute(f"SELECT 1 FROM {stack} WHERE step=?", (cursor + 1,)).fetchone()
        result = dict(revision=revision, match=match, undo=cursor > 0, redo=bool(redo),
                      **_candidates(service, body, db))
        db.commit()
        return result


def review_request(service, body):
    action = body.get("action")
    if action not in ("list", "preview", "add", "confirm", "remove", "undo", "redo"):
        raise ValueError("Unknown review action.")
    path = service.database_for(body["primary"], body["secondary"], body.get("config_id"))
    target = _target(path)
    if target.is_file():
        return _request(service, body, target)
    if action in ("list", "preview"):
        return _request(service, body, path)
    # Publish only a committed copy. Two concurrent first edits cannot
    # overwrite each other, even if made by separate server processes.
    with TemporaryDirectory(dir=path.parent) as directory:
        staging = Path(directory) / "review.sqlite"
        copyfile(path, staging)
        result = _request(service, body, staging, create=True)
        if target != _target(path):
            raise ValueError("Comparison has changed. Reopen the comparison.")
        try:
            target.hardlink_to(staging)
        except FileExistsError:
            raise ValueError("Review has changed. Reopen the comparison.") from None
        return result
