"""Attribute wrong unique-donor suggestions in a completed Lumina benchmark."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3

from lumina_benchmark import gt, load, reference


def disagreements(truth, matches, left, right):
    donors = defaultdict(list)
    for address, key in right.items():
        if key:
            donors[key].append(address)
    counts = Counter(left.values())
    used = set(matches.values())
    for source, expected in truth.items():
        key = left.get(source)
        if source in matches or not key or len(donors[key]) != 1:
            continue
        donor = donors[key][0]
        if donor == expected:
            continue
        reason = {
            (True, True): "both",
            (True, False): "duplicate_only",
            (False, True): "occupied_only",
            (False, False): "survives",
        }[counts[key] > 1, donor in used]
        yield source, donor, reason, counts[key]


def audit(work, keys):
    inventory = json.loads((work / "inventory.json").read_text())
    for row in json.loads((work / "coverage.json").read_text()):
        if not row.get("wrong_on_unmatched"):
            continue
        name = row["fixture"]
        first, second, *refs = map(Path, inventory[name])
        truth = reference(refs)[1]
        if len(refs) == 2:
            from measure_real_corpus import function_addresses

            a, b = function_addresses(first), function_addresses(second)
            truth = {x: y for x, y in truth.items() if x in a and y in b}
        (db,) = (work / name / "structural").glob("*.BinDiff")
        with sqlite3.connect(db) as conn:
            hashes = conn.execute("SELECT hash FROM file ORDER BY id").fetchall()
        left, right = [
            load(keys / f"{name}.{side}.json", digest)
            for side, (digest,) in zip(("primary", "secondary"), hashes)
        ]
        if left is None or right is None:
            raise ValueError(f"Missing keys for {name}")
        rows = list(disagreements(truth, gt.read_matches(db), left, right))
        if len(rows) != row["wrong_on_unmatched"]:
            raise ValueError(f"Disagreement count changed for {name}")
        reasons = Counter(reason for _, _, reason, _ in rows)
        groups = Counter((hex(donor), count) for _, donor, _, count in rows)
        print(name, dict(reasons), "donors:", len(groups), "largest:", groups.most_common(2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("keys", type=Path)
    args = parser.parse_args()
    audit(args.work, args.keys)
