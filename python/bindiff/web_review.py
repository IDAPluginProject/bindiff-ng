"""Persistent, transactional manual edits on a copy of an engine result."""
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from .binexport import read_functions
from .database import BinDiffDatabase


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


def unmatched(service, primary, secondary, matches):
    def side(export, matched):
        return [dict(address=hex(f.address), name=f.best_name)
                for f in read_functions(str(service.exports.get(export)))
                if not f.is_library and f.address not in matched]

    return dict(primary=side(primary, {m.address_primary for m in matches}),
                secondary=side(secondary, {m.address_secondary for m in matches}))


def _candidates(service, body, db):
    return unmatched(service, body["primary"], body["secondary"], db.matches())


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
    selected = list(_selected(body, _candidates(service, body, db)))
    for side, (address, _), info in zip(("primary", "secondary"), selected, db.files()):
        blocks, _ = load_graph(service.exports.get(body[side]), address, info.hash or None)
        result[side] = "\n".join(f"{line.address:#x}  {line.text}"
                                 for lines in blocks.values() for line in lines)
    return result


def _snapshot(sql, match):
    # Only removals need the block and instruction rows. A confirmation
    # changes two fields and can be undone without touching these tables.
    return json.dumps([
        [list(row) for row in sql.execute(query, (match,))]
        for query in (
            "SELECT * FROM function WHERE id=?",
            "SELECT * FROM basicblock WHERE functionid=?",
            "SELECT * FROM instruction WHERE basicblockid IN "
            "(SELECT id FROM basicblock WHERE functionid=?)",
        )
    ])


def _replay(db, action, match, data, undo):
    sql = db._connection
    if action == "confirm":
        if undo:
            sql.execute("UPDATE function SET confidence=?, algorithm=? WHERE id=?",
                        (*json.loads(data), match))
        else:
            db.confirm_matches([match])
    elif (action == "remove") == undo:
        for table, rows in zip(("function", "basicblock", "instruction"), json.loads(data)):
            if rows:
                fields = ",".join("?" * len(rows[0]))
                sql.executemany(f"INSERT INTO {table} VALUES ({fields})", rows)
    else:
        db.delete_matches([match])
        return None
    return match


def _edit(service, body, db, cursor, highest):
    sql = db._connection
    action = body["action"]
    if action in ("undo", "redo"):
        undo = action == "undo"
        row = sql.execute("SELECT action, match_id, data FROM review_history WHERE step=?",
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

    sql.execute("DELETE FROM review_history WHERE step>?", (cursor,))
    sql.execute("INSERT INTO review_history VALUES (?,?,?,?)",
                (cursor + 1, action, match, data))
    return None if action == "remove" else match, cursor + 1, highest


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
                        "COALESCE(MAX(id),0) highest FROM function")
            sql.execute("CREATE TABLE review_history(step INTEGER PRIMARY KEY, action TEXT, "
                        "match_id INTEGER, data TEXT)")
        if not sql.execute("SELECT 1 FROM sqlite_master WHERE name='review_state'").fetchone():
            return dict(revision=0, undo=False, redo=False, **_candidates(service, body, db))
        revision, cursor, highest = sql.execute("SELECT * FROM review_state").fetchone()
        match = None
        if writing:
            if type(body.get("revision")) is not int or revision != body["revision"]:
                raise ValueError("Review has changed. Reopen the comparison.")
            match, cursor, highest = _edit(service, body, db, cursor, highest)
            revision += 1
            sql.execute("UPDATE review_state SET revision=?, cursor=?, highest=?",
                        (revision, cursor, highest))
        redo = sql.execute("SELECT 1 FROM review_history WHERE step=?", (cursor + 1,)).fetchone()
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
