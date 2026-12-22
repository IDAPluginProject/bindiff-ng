"""Reviewed batch candidates and transactional browser overlays."""

from contextlib import closing
import hashlib
import json
import sqlite3

from .lumina_store import _digest, _node


def _token(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def _preview(db, binary, allowed, fields, ida):
    # Multiple accepted candidates are a conflict even when field values agree.
    if not allowed:
        return [], 0
    # Navigation requests one function. Seek directly in review's primary key.
    single = len(allowed) == 1
    operator = "=" if single else "GLOB"
    target_key = binary + "@" + (next(iter(allowed)) if single else "*")
    rows = []
    conflicts = 0
    for target, count, cid, payload, rev, current, signature in db.execute(
        f"""
        SELECT review.target, count(*), observation.id, observation.fields,
               coalesce(overlay.revision,0), coalesce(overlay.fields,'{{}}'), identity.signature
        FROM review JOIN observation ON review.candidate=observation.id
        LEFT JOIN review_identity AS identity ON identity.target=review.target AND identity.candidate=review.candidate
        LEFT JOIN overlay ON overlay.target=review.target
        WHERE review.target {operator} ? AND decision='accepted'
        GROUP BY review.target ORDER BY review.target""",
        (target_key,),
    ):
        address = target.split("@")[1]
        if address not in allowed:
            continue
        if count != 1 or not signature:
            conflicts += 1
            continue
        before = {} if ida else json.loads(current)
        after = {
            k: v
            for k, v in json.loads(payload).items()
            if k in fields and v and before.get(k) != v
        }
        if after:
            rows.append(
                dict(
                    address=address,
                    candidate=cid,
                    identity=json.loads(signature),
                    fields=after,
                    revision=rev,
                    before=before,
                )
            )
    return rows, conflicts


def request(store, body):
    binary = _digest(body.get("binary"), (32, 64))
    addresses = body.get("addresses")
    if not isinstance(addresses, list) or len(addresses) > 250000:
        raise ValueError("Invalid batch addresses.")
    allowed = {_node(binary, a).split("@")[1] for a in addresses}
    action = body.get("action")
    fields = body.get("selected")
    if (
        not isinstance(fields, list)
        or not fields
        or any(f not in ("name", "comment", "type") for f in fields)
    ):
        raise ValueError("Select one or more metadata fields.")
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute(
            "BEGIN IMMEDIATE" if action in ("bulk_apply", "bulk_undo") else "BEGIN"
        )
        db.execute("""CREATE TABLE IF NOT EXISTS batch_history(
                   id INTEGER PRIMARY KEY AUTOINCREMENT, binary TEXT, changes TEXT)""")
        projection = "id,changes" if action == "bulk_undo" else "id"
        last = db.execute(
            f"SELECT {projection} FROM batch_history WHERE binary=? ORDER BY id DESC LIMIT 1",
            (binary,),
        ).fetchone()
        if action == "bulk_undo":
            if not last or body.get("batch") != last[0]:
                raise ValueError("Refresh the batch preview before undoing.")
            rows = json.loads(last[1])
            for r in rows:
                if r["address"] not in allowed:
                    raise ValueError("Reopen the original comparison to undo.")
                target = binary + "@" + r["address"]
                current, history = db.execute(
                    "SELECT fields, stack FROM overlay WHERE target=?", (target,)
                ).fetchone()
                stack = json.loads(history)
                if (
                    json.loads(current) != dict(r["before"], **r["fields"])
                    or not stack
                    or stack[-1] != last[0]
                ):
                    raise ValueError("Overlay changed. Undo cancelled.")
                db.execute(
                    "UPDATE overlay SET fields=?, stack=?, revision=revision+1 WHERE target=?",
                    (json.dumps(r["before"]), json.dumps(stack[:-1]), target),
                )
            db.execute("DELETE FROM batch_history WHERE id=?", (last[0],))
            return dict(candidates=[], changed=len(rows))
        rows, conflicts = _preview(db, binary, allowed, fields, action == "bulk_ida")
        token = _token(rows)
        if action in ("bulk_preview", "bulk_ida"):
            return dict(
                candidates=rows,
                conflicts=conflicts,
                token=token,
                batch=last[0] if last else None,
            )
        if action != "bulk_apply" or token != body.get("token") or not rows:
            raise ValueError("Batch changed or empty. Refresh the preview.")
        batch = db.execute(
            "INSERT INTO batch_history(binary,changes) VALUES(?,?)",
            (binary, json.dumps(rows)),
        ).lastrowid
        for r in rows:
            target = binary + "@" + r["address"]
            previous = db.execute(
                "SELECT stack FROM overlay WHERE target=?", (target,)
            ).fetchone()
            stack = json.loads(previous[0]) if previous else []
            stack.append(batch)
            db.execute(
                """INSERT INTO overlay VALUES(?,?,?,?)
                ON CONFLICT(target) DO UPDATE SET revision=excluded.revision, fields=excluded.fields,
                stack=excluded.stack""",
                (
                    target,
                    r["revision"] + 1,
                    json.dumps(dict(r["before"], **r["fields"])),
                    json.dumps(stack),
                ),
            )
        return dict(candidates=[], changed=len(rows))
