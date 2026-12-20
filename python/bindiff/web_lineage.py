"""Trace a selected primary function through adjacent workspace comparisons."""

import json
from pathlib import Path

from .database import BinDiffDatabase
from .server import digest_of
from .web_workspaces import workspaces


def lineage_request(service, body):
    from .web_review import reviewed_path

    match = body.get("match")
    if type(match) is not int or not 0 < match < 2**63:
        raise ValueError("Select a function match.")
    options = body.get("options")
    config = digest_of(json.dumps(options, sort_keys=True, allow_nan=False).encode()) if options is not None else None
    if config != body.get("config_id"):
        raise ValueError("Matching profile changed. Reopen the comparison.")

    primary = body["primary"]
    rows = [dict(version, status="unknown")
            for group in workspaces(service)["workspaces"] if group["name"] == body.get("workspace")
            for version in group["versions"]]
    anchor = next((i for i, row in enumerate(rows) if row["id"] == primary), None)
    if anchor is None or len(rows) < 2:
        raise ValueError("Choose a workspace containing the primary and another version.")

    path = service.database_for(primary, body["secondary"], config)
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        selected = db.match_by_id(match)
    if selected is None:
        raise ValueError("Match changed. Reopen the comparison.")
    rows[anchor].update(status="anchor", address=hex(selected.address_primary),
                        name=selected.name_primary)
    # Always compare earlier to later. Walking backwards inverts the lookup,
    # never the comparison, since both engine and review results are ordered.
    for direction in (-1, 1):
        address = selected.address_primary
        i = anchor + direction
        while 0 <= i < len(rows):
            left, right = sorted((i, i - direction))
            result = service.compare_file(rows[left]["id"], rows[right]["id"], options=options)
            with BinDiffDatabase.open(str(reviewed_path(Path(result.database)))) as db:
                link = db.find_match(primary=address) if direction > 0 else db.find_match(secondary=address)
            if link is None:
                rows[i].update(status="gap")
                break
            address = link.address_secondary if direction > 0 else link.address_primary
            rows[i].update(status="matched", address=hex(address), match=link.id,
                           name=link.name_secondary if direction > 0 else link.name_primary,
                           similarity=link.similarity, confidence=link.confidence,
                           algorithm=link.algorithm)
            i += direction
    return dict(versions=rows)
