"""Resolve a selected match against a local, operator-provided IDA key map."""

import json
import os
from pathlib import Path
import re

from .database import BinDiffDatabase
from .web_review import reviewed_path


def _key_map(digest):
    directory = os.environ.get("BINDIFF_LUMINA_KEYS")
    if not directory:
        raise ValueError("Set BINDIFF_LUMINA_KEYS to the local IDA key directory before starting the workbench.")
    if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{64})", digest) or not int(digest, 16):
        raise ValueError("Primary input has no usable fingerprint.")
    source = Path(directory) / (digest + ".json")
    try:
        meta = json.loads(source.with_suffix(".metadata.json").read_bytes())
        if not isinstance(meta, dict) or digest not in (meta.get("sha256"), meta.get("input_md5")):
            raise ValueError("IDA key map belongs to a different binary.")
        keys = json.loads(source.read_bytes())
    except FileNotFoundError as exc:
        raise ValueError(f"Missing IDA key map or metadata for {digest}.json.") from exc
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError("Invalid local IDA key map.") from exc
    return keys


def _primary_key(digest, address):
    keys = _key_map(digest)
    key = keys.get(hex(address)) if isinstance(keys, dict) else None
    if not key:
        raise ValueError("No native IDA key for this primary function. Check the image base.")
    return key


def inspect_extensions(service, path, body):
    from ida_plugin.paired_graph import load_graph
    from .lumina import context, exchange

    match = body.get("match")
    action = body.get("action")
    if action in ("bulk_preview", "bulk_apply", "bulk_undo"):
        with BinDiffDatabase.open(str(reviewed_path(path))) as db:
            from .lumina_identity import matches, code_digest
            from .lumina import fingerprint

            digest = db.files()[0].hash.lower()
            req = dict(action=action, binary=digest,
                       addresses=[hex(m.address_primary) for m in db.matches()],
                       selected=body.get("selected"), token=body.get("token"),
                       batch=body.get("batch"))
            if action == "bulk_undo":
                return exchange(req)
            plan = exchange(dict(req,action="bulk_preview"))
            keys = None
            for item in plan["candidates"]:
                expected = item["identity"]
                address = int(item["address"],16)
                actual = {}
                if "key" in expected:
                    if keys is None:
                        keys = _key_map(digest)
                    actual["key"] = keys.get(hex(address))
                if "structure" in expected or "code" in expected:
                    graph = load_graph(service.exports.get(body["primary"]),address,digest)
                    actual["structure"] = fingerprint(graph)
                    actual["code"] = code_digest((line.address,line.raw_bytes) for lines in graph[0].values() for line in lines)
                if not matches(expected,actual):
                    raise ValueError(f"Stale review at {address:#x}. Review the function again.")
            if action == "bulk_preview":
                return plan
            if plan["token"] != req["token"]:
                raise ValueError("Reviews changed. Refresh the preview.")
            return exchange(req)
    if action not in ("lookup", "publish", "review", "import", "undo"):
        raise ValueError("Invalid metadata action.")
    if type(match) is not int or not 0 < match < 2**63:
        raise ValueError("Invalid match ID.")
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        row = db.match_by_id(match)
        if row is None:
            raise FileNotFoundError
        digest = (db.files()[0].hash or "").lower()
        if body.get("address") != hex(row.address_primary):
            raise ValueError("Match changed. Refresh the comparison.")
        graph = load_graph(service.exports.get(body["primary"]), row.address_primary, digest or None)
        key = None
        warning = ""
        try:
            key = _primary_key(digest, row.address_primary)
        except ValueError as exc:
            warning = str(exc)
        ctx = context(db, match, key, graph)
    request = {**ctx, "action": action}
    if action == "publish":
        request.update(source="Browser", fields=body.get("fields"))
    elif action == "review":
        request.update(candidate=body.get("candidate"), decision=body.get("decision"))
    elif action == "import":
        request.update(candidate=body.get("candidate"), selected=body.get("selected"),
                       revision=body.get("revision"))
    elif action == "undo":
        request.update(revision=body.get("revision"))
    return dict(exchange(request), key=key, warning=warning)
