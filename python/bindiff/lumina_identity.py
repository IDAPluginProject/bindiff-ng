"""Bind acceptance to the function that was actually reviewed."""

import hashlib
import json
from .lumina_store import _digest


def code_digest(items):
    """Include instruction locations and raw bytes, even normalized operands."""
    digest = hashlib.sha256()
    found = False
    for address, data in sorted(items):
        if not data:
            return None
        found = True
        digest.update(address.to_bytes(8, "big"))
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)
    return digest.hexdigest() if found else None


def signature(body):
    result = {}
    for field, size in (("key", 32), ("structure", 64), ("code", 64)):
        if body.get(field) is not None:
            result[field] = _digest(body[field], (size,))
    return result


def matches(previous, current):
    return bool(previous) and all(current.get(k) == v for k, v in previous.items())


def guard(db, body, target, candidates):
    current = signature(body)
    saved = {
        cid: json.loads(sig)
        for cid, sig in db.execute(
            "SELECT candidate,signature FROM review_identity WHERE target=?", (target,)
        )
    }
    for item in candidates:
        cid = item["id"]
        if item["review"] == "accepted" and not matches(saved.get(cid), current):
            item["review"] = "stale"
            item["evidence"].append(
                "Function changed or proof unavailable. Review again."
            )
        if body.get("action") == "review" and body.get("candidate") == cid:
            if body.get("decision") == "accepted":
                if not (current.get("key") or current.get("code")):
                    raise ValueError(
                        "Acceptance requires a native key or function bytes."
                    )
                db.execute(
                    "INSERT OR REPLACE INTO review_identity VALUES(?,?,?)",
                    (target, cid, json.dumps(current, sort_keys=True)),
                )
            else:
                db.execute(
                    "DELETE FROM review_identity WHERE target=? AND candidate=?",
                    (target, cid),
                )
    return candidates
