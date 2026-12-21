"""Resolve a selected match against a local, operator-provided IDA key map."""

import json
import os
from pathlib import Path
import re

from .database import BinDiffDatabase
from .lumina import lookup
from .web_review import reviewed_path


def inspect_primary(path, match):
    directory = os.environ.get("BINDIFF_LUMINA_KEYS")
    if not directory:
        raise ValueError("Set BINDIFF_LUMINA_KEYS to the local IDA key directory before starting the workbench.")
    if type(match) is not int or not 0 < match < 2**63:
        raise ValueError("Invalid match ID.")
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        row = db.match_by_id(match)
        if row is None:
            raise FileNotFoundError
        digest = (db.files()[0].hash or "").lower()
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
    key = keys.get(hex(row.address_primary)) if isinstance(keys, dict) else None
    if not key:
        raise ValueError("No native IDA key for this primary function. Check the image base.")
    return lookup(key)
