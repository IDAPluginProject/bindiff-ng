"""Main-thread IDA metadata batches. Each successful import is one undo step."""

import json
from typing import NamedTuple
import zlib

from . import lumina_review


class Change(NamedTuple):
    address: int
    field: str
    before: str
    after: str
    kind: str
    identity: str


def _identity():
    import ida_nalt

    digest = ida_nalt.retrieve_input_file_sha256() or ida_nalt.retrieve_input_file_md5()
    if not digest or not any(digest):
        raise ValueError("Missing IDB input fingerprint.")
    return digest.hex() + ":" + hex(ida_nalt.get_imagebase())


def _read(address, field):
    import ida_funcs

    func = ida_funcs.get_func(address)
    if func is None or func.start_ea != address:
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
    """Return the changed fields, omitting empty proposals and exact repeats."""
    identity = _identity()
    result = []
    seen = set()
    names = set()
    for address, fields in items:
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
                result.append(Change(address, field, before, value, kind, identity))
    return tuple(result)


def _node(level=0):
    import ida_netnode

    return ida_netnode.netnode("$ BinDiff.lumina.bulk.v1." + str(level), 0, True)


def has_undo():
    return bool(_node().altval(0))


def _execute(changes, restore, root, level):
    identity = _identity()
    for c in changes:
        expected = (
            (c.after, "user" if c.field == "name" else "")
            if restore
            else (c.before, c.kind)
        )
        if c.identity != identity or _read(c.address, c.field) != expected:
            raise ValueError(
                f"Local edits or changed IDB at {c.address:#x}. Refresh the preview."
            )
    done = []
    try:
        for c in changes:
            _write(c, restore)
            done.append(c)
            actual, kind = _read(c.address, c.field)
            if not restore and c.field == "type" and actual:
                # IDA canonicalizes declarations. Guard undo with the stored spelling.
                done[-1] = c._replace(after=actual)
            elif actual != (c.before if restore else c.after) or (
                c.field == "name" and kind != (c.kind if restore else "user")
            ):
                raise ValueError(f"Unexpected {c.field} at {c.address:#x}.")
        if not restore:
            payload = zlib.compress(json.dumps(done).encode(), 1)
            if not _node(level + 1).setblob(payload, 0, "B"):
                raise ValueError("Cannot persist bulk undo.")
        if not root.altset(0, level - 1 if restore else level + 1):
            raise ValueError("Cannot update bulk history.")
    except Exception as exc:
        failed = []
        for c in reversed(done):
            try:
                _write(c, not restore)
            except Exception:
                failed.append(hex(c.address))
        if failed:
            raise ValueError("Rollback failed at " + ", ".join(failed[:5])) from exc
        raise ValueError(str(exc)) from exc
    return len(done)


def apply(changes):
    """Apply a preview after checking every original value against the IDB."""
    changes = tuple(changes)
    if not changes:
        return 0
    root = _node()
    return _execute(changes, False, root, root.altval(0))


def undo():
    root = _node()
    level = root.altval(0)
    if not level:
        raise ValueError("No bulk import to undo.")
    try:
        payload = _node(level).getblob(0, "B")
        changes = [Change(*row) for row in json.loads(zlib.decompress(payload))]
    except Exception as exc:
        raise ValueError("Cannot read bulk undo history.") from exc
    changes.reverse()
    return _execute(changes, True, root, level)
