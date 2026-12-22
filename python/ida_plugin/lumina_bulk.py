"""Main-thread IDA metadata batches. Each successful import is one undo step."""

import json
from typing import NamedTuple
from time import perf_counter
import zlib

from . import lumina_review


class Change(NamedTuple):
    address: int
    field: str
    before: str
    after: str
    kind: str
    identity: str
    original_type: str = ""


def _canonical_type(text):
    import ida_typeinf
    from bindiff.typeinfo_ida import _print_prototype

    info = ida_typeinf.tinfo_t()
    declaration = text.strip().rstrip(";") + ";"
    ida_typeinf.parse_decl(info, None, declaration, ida_typeinf.PT_SIL)
    if not info.is_func():
        raise ValueError("Cannot parse proposed prototype.")
    result = _print_prototype(info, "function")
    if not result:
        raise ValueError("Cannot journal proposed prototype.")
    return result


def _snapshot(address):
    import ida_nalt
    import ida_typeinf

    info = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(info, address):
        raise ValueError("Cannot preserve original type.")
    data = info.serialize()
    if not data:
        raise ValueError("Cannot serialize original type.")
    return json.dumps([part.hex() if part is not None else None for part in data])


def _identity():
    import ida_nalt

    digest = ida_nalt.retrieve_input_file_sha256() or ida_nalt.retrieve_input_file_md5()
    if not digest or not any(digest):
        raise ValueError("Missing IDB input fingerprint.")
    return digest.hex() + ":" + hex(ida_nalt.get_imagebase())


def _read(address, field):
    import ida_funcs

    if field == "name" and hasattr(ida_funcs, "get_func_start"):
        import ida_idaapi

        start = ida_funcs.get_func_start(address)
        if start == ida_idaapi.BADADDR:
            start = None
    else:
        func = ida_funcs.get_func(address)
        start = func.start_ea if func is not None else None
    if start != address:
        raise ValueError(f"No function starts at {address:#x}.")
    if field == "name":
        import ida_bytes
        import ida_name

        flags = ida_bytes.get_flags(address)
        name = ida_name.get_name(address) or ""
        if not name or ida_bytes.has_dummy_name(flags):
            return name, "dummy"
        return name, "auto" if ida_bytes.has_auto_name(flags) else "user"
    if field == "comment":
        return ida_funcs.get_func_cmt(func, True) or "", ""
    if field == "type":
        return lumina_review.read(address)["type"], ""
    raise ValueError("Unknown metadata field.")


def _write(change, restore):
    value = change.before if restore else change.after
    if restore and change.field == "type" and change.original_type:
        # Reparsing C through SetType strips underscores from arguments.
        import ida_typeinf

        info = ida_typeinf.tinfo_t()
        parts = [
            bytes.fromhex(part) if part is not None else None
            for part in json.loads(change.original_type)
        ]
        if not info.deserialize(None, *parts) or not ida_typeinf.apply_tinfo(
            change.address, info, ida_typeinf.TINFO_DEFINITE
        ):
            raise ValueError("Cannot restore serialized prototype.")
        return
    if change.field != "name":
        lumina_review.write(change.address, change.field, value)
        return
    import ida_name

    flags = ida_name.SN_CHECK | ida_name.SN_NOWARN
    if restore and change.kind == "dummy":
        value = ""
    elif restore and change.kind == "auto":
        flags |= ida_name.SN_AUTO
    else:
        flags |= ida_name.SN_NON_AUTO
    if not ida_name.set_name(change.address, value, flags):
        raise ValueError(f"IDA rejected name at {change.address:#x}.")


def preview(items):
    return _run(preview_steps(items))


def preview_steps(items, cancelled=lambda: False):
    """Return the changed fields, omitting empty proposals and exact repeats."""
    identity = _identity()
    result = []
    seen = set()
    names = set()
    for index, (address, fields) in enumerate(items):
        if index % CHUNK == 0:
            yield "Reviewing", index, None
            if cancelled():
                raise ValueError("Cancelled.")
        if type(address) is not int or address < 0 or not isinstance(fields, dict):
            raise ValueError("Invalid metadata proposal.")
        for field, value in fields.items():
            if (
                field not in ("name", "type", "comment")
                or not isinstance(value, str)
                or "\0" in value
            ):
                raise ValueError("Invalid metadata field.")
            if not value:
                continue
            if (address, field) in seen:
                raise ValueError(f"Duplicate proposal at {address:#x}.")
            seen.add((address, field))
            if field == "name":
                if value in names:
                    raise ValueError(f"Duplicate name {value}.")
                names.add(value)
            before, kind = _read(address, field)
            if before != value:
                snapshot = _snapshot(address) if field == "type" and before else ""
                result.append(
                    Change(address, field, before, value, kind, identity, snapshot)
                )
    return tuple(result)


def _node(level=0):
    import ida_netnode

    return ida_netnode.netnode("$ BinDiff.lumina.bulk.v1." + str(level), 0, True)


def has_undo():
    return bool(_node().altval(0))


CHUNK = 256
SLICE_SECONDS = 0.016


def _journal_path():
    import hashlib
    import ida_loader
    from pathlib import Path

    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    if not path:
        raise ValueError("Save this IDB before importing.")
    # Keep recovery instructions out of untrusted input directories.
    key = hashlib.sha256(str(Path(path).resolve()).encode()).hexdigest()
    return Path.home() / ".bindiff" / "recovery" / (key + ".sqlite")


def pending():
    return _journal_path().exists()


def _value(change, after):
    if after:
        return change.after, "user" if change.field == "name" else ""
    return change.before, change.kind


def _check(c, expected):
    if _read(c.address, c.field) != _value(c, expected):
        raise ValueError(f"Local edits at {c.address:#x}. Refresh the preview.")


def _rollback(done, restore, path, cooperative=False):
    deadline = 0
    for index, c in enumerate(reversed(done)):
        if index % CHUNK == 0 or (cooperative and perf_counter() >= deadline):
            yield "Rolling back", index, len(done)
            if cooperative:
                deadline = perf_counter() + SLICE_SECONDS
            if path != _journal_path() or c.identity != _identity():
                raise ValueError("Reopen the original IDB to recover.")
        current = _read(c.address, c.field)
        if current == _value(c, restore):
            continue
        if current != _value(c, not restore):
            raise ValueError(f"Local edits at {c.address:#x}. Refresh the preview.")
        _write(c, not restore)
        _check(c, restore)


def recover_steps():
    """Restore only values that still match the interrupted operation."""
    import sqlite3
    from contextlib import closing

    path = _journal_path()
    if not path.exists():
        raise ValueError("No interrupted bulk operation.")
    with closing(sqlite3.connect(path)) as db:
        identity, restore, level, *target = db.execute("SELECT * FROM batch").fetchone()
        # Old journals always advanced or rewound by one.
        destination = target[0] if target else level + (-1 if restore else 1)
        done = [
            Change(*row)
            for (payload,) in db.execute("SELECT data FROM chunks ORDER BY id")
            for row in json.loads(zlib.decompress(payload))
        ]
    root = _node()
    if identity != _identity() or root.altval(0) not in (
        level,
        destination,
    ):
        raise ValueError("IDB or undo history changed. Recovery blocked.")
    for index, c in enumerate(done):
        if index % CHUNK == 0:
            yield "Checking recovery", index, len(done)
        if c.identity != identity or _read(c.address, c.field) not in (
            _value(c, False),
            _value(c, True),
        ):
            raise ValueError(f"Conflicting edit at {c.address:#x}. Recovery blocked.")
    yield from _rollback(done, restore, path)
    if path != _journal_path() or identity != _identity() or not root.altset(0, level):
        raise ValueError("Could not restore history.")
    path.unlink()
    return len(done)


def _pack(changes):
    return zlib.compress(json.dumps(changes).encode(), 1)


def _history(level):
    payload = _node(level).getblob(0, "B")
    if payload and payload.startswith(b"G:"):
        header, payload = payload.split(b"\n", 1)
        return header[2:].decode("utf8"), payload
    return None, payload


def top_group():
    level = _node().altval(0)
    return _history(level)[0] if level else None


def steps(changes=None, cancelled=None, *, group=None):
    """Advance one main-thread slice at a time. None requests undo."""
    from contextlib import closing
    import sqlite3
    import tempfile
    import os

    restore = changes is None
    path = _journal_path()
    if path.exists():
        raise ValueError("Recover the interrupted bulk operation first.")
    root = _node()
    level = root.altval(0)
    identity = _identity()

    def guard():
        if cancelled is not None and cancelled():
            raise ValueError("Cancelled.")
        if (
            path != _journal_path()
            or identity != _identity()
            or level != root.altval(0)
        ):
            raise ValueError("IDB or history changed.")

    destination = level + 1
    if restore:
        if not level:
            raise ValueError("No bulk import to undo.")
        # Each visit appends one immutable record. Walk the contiguous run
        # only at undo time, never rewrite the prior visits on each import.
        changes = []
        destination = level
        seen = set()
        while destination:
            if destination != level and (level - destination) % CHUNK == 0:
                yield "Reading history", level - destination, None
                guard()
            try:
                tag, payload = _history(destination)
                if destination == level:
                    group = tag
                elif tag != group:
                    break
                rows = [
                    Change(*row)
                    for row in reversed(json.loads(zlib.decompress(payload)))
                ]
                if group and any((c.address, c.field) in seen for c in rows):
                    break
                if group:
                    seen.update((c.address, c.field) for c in rows)
                changes.extend(rows)
            except Exception as exc:
                raise ValueError("Cannot read bulk undo history.") from exc
            destination -= 1
            if not group:
                break
    else:
        changes = tuple(changes)
        if group is not None and (
            not isinstance(group, str) or not group or "\n" in group
        ):
            raise ValueError("Invalid undo group.")
    if not changes:
        return 0
    for i, c in enumerate(changes):
        if i % CHUNK == 0:
            yield "Checking", i, len(changes)
            guard()
        if c.identity != identity:
            raise ValueError("Local edits or changed IDB. Refresh the preview.")
        _check(c, restore)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Publish a complete header before any writes. Link refuses to overwrite
    # another active journal. Each slice commits its intent before mutation.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = tmp.name
    try:
        with closing(sqlite3.connect(name)) as db:
            db.execute(
                "CREATE TABLE batch(identity TEXT, restore INTEGER, level INTEGER, destination INTEGER)"
            )
            db.execute("CREATE TABLE chunks(id INTEGER PRIMARY KEY,data BLOB)")
            db.execute(
                "INSERT INTO batch VALUES(?,?,?,?)",
                (identity, restore, level, destination),
            )
            db.commit()
        os.link(name, path)
    finally:
        os.unlink(name)
    done = []
    try:
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA synchronous=FULL")
            for i in range(0, len(changes), CHUNK):
                phase = "Undoing" if restore else "Importing"
                yield phase, i, len(changes)
                guard()
                if cancelled is not None:
                    deadline = perf_counter() + SLICE_SECONDS
                chunk = changes[i : i + CHUNK]
                # Persist the spelling IDA will return even if we die inside _write.
                journal = [
                    c._replace(after=_canonical_type(c.after))
                    if not restore and c.field == "type" and c.after
                    else c
                    for c in chunk
                ]
                db.execute("INSERT INTO chunks VALUES(?,?)", (i, _pack(journal)))
                db.commit()
                canonical = False
                for c in chunk:
                    if cancelled is not None and perf_counter() >= deadline:
                        yield phase, len(done), len(changes)
                        guard()
                        deadline = perf_counter() + SLICE_SECONDS
                    # A user may have edited any remaining field during a yield.
                    _check(c, restore)
                    _write(c, restore)
                    done.append(c)
                    actual = _read(c.address, c.field)
                    if not restore and c.field == "type" and actual[0]:
                        done[-1] = c._replace(after=actual[0])
                        canonical = True
                    elif actual != _value(c, not restore):
                        raise ValueError(f"Unexpected {c.field} at {c.address:#x}.")
                if canonical:
                    db.execute(
                        "UPDATE chunks SET data=? WHERE id=?", (_pack(done[i:]), i)
                    )
                    db.commit()
        yield "Finalizing", len(done), len(done)
        guard()
        if not restore:
            header = b"G:" + group.encode("utf8") + b"\n" if group else b""
            if not _node(destination).setblob(header + _pack(done), 0, "B"):
                raise ValueError("Cannot persist bulk undo.")
        if not root.altset(0, destination):
            raise ValueError("Cannot update bulk history.")
    except Exception as exc:
        yield from _rollback(done, restore, path, cancelled is not None)
        path.unlink()
        raise ValueError(str(exc)) from exc
    path.unlink()
    return len(done)


def _run(iterator):
    while True:
        try:
            next(iterator)
        except StopIteration as result:
            return result.value


def apply(changes, *, group=None):
    return _run(steps(changes, group=group))


def undo():
    return _run(steps())


def recover():
    return _run(recover_steps())
