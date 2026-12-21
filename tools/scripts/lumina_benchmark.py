"""Compare local IDA Lumina keys with BinDiff. No metadata server involved.

PYTHONPATH=python python tools/scripts/lumina_benchmark.py inventory.json keys work
Inventory maps fixture names to [left.BinExport, right.BinExport, truth].
Truth is a .truth file (hex pairs), CSV (address1,address2), or two extra
symbol-bearing exports replacing the truth path for a stripped comparison.
Generate keys/{name}.{primary,secondary}.json via lumina_keys.py. The
primary queries all secondary keys, including unlabelled functions. Run
with --reuse only when work is from the same inputs and engine build.
"""

from collections import Counter, defaultdict
import argparse
import csv
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import measure_groundtruth as gt


def score(truth, matches, left, right):
    """safe_* requires a key unique on both sides and two free addresses.

    correct_union is an oracle bound. *_on_available restricts to pairs
    where both truth addresses have a nonempty native IDA key.
    """
    correct = {a for a, b in truth.items() if matches.get(a) == b}
    result = dict(
        truth=len(truth),
        structural_correct=len(correct),
        structural_wrong=len(matches.keys() & truth.keys()) - len(correct),
    )
    if left is None or right is None:
        return result
    donors = defaultdict(list)
    for b, key in right.items():
        if key:
            donors[key].append(b)
    queries = Counter(left.values())
    used = set(matches.values())
    exact = set()
    eligible = set()
    outcomes = dict(
        safe_correct=0,
        safe_wrong=0,
        safe_unlabelled=0,
        key_wrong=0,
        key_wrong_on_available=0,
        ambiguous=0,
        absent=0,
        no_query_key=0,
        wrong_on_unmatched=0,
        same_key=0,
        unique_both=0,
        missing_target_key=0,
    )
    for a, k in left.items():
        candidates = donors.get(k, [])
        if (
            k
            and queries[k] == 1
            and len(candidates) == 1
            and a not in matches
            and candidates[0] not in used
        ):
            if a not in truth:
                outcomes["safe_unlabelled"] += 1
            else:
                outcomes[
                    "safe_correct" if candidates[0] == truth[a] else "safe_wrong"
                ] += 1
    for a, b in truth.items():
        k = left.get(a)
        candidates = donors.get(k, [])
        if k and right.get(b):
            eligible.add(a)
        outcomes["missing_target_key"] += not right.get(b)
        outcomes["same_key"] += bool(k and k == right.get(b))
        if not k:
            outcomes["no_query_key"] += 1
        elif not candidates:
            outcomes["absent"] += 1
        elif len(candidates) > 1:
            outcomes["ambiguous"] += 1
        elif candidates[0] != b:
            outcomes["key_wrong"] += 1
            outcomes["key_wrong_on_available"] += a in eligible
            outcomes["wrong_on_unmatched"] += a not in matches
        else:
            exact.add(a)
            outcomes["unique_both"] += queries[k] == 1
    return dict(
        result,
        **outcomes,
        key_correct=len(exact),
        both_keys_available=len(eligible),
        structural_on_available=len(correct & eligible),
        both_correct=len(correct & exact),
        key_only=len(exact - correct),
        structural_only=len(correct - exact),
        correct_union=len(correct | exact),
        added_on_unmatched=len(exact - matches.keys()),
    )


def reference(paths):
    if len(paths) == 2:
        from measure_real_corpus import named_functions

        names = [named_functions(p) for p in paths]
        return "unique symbols", {
            names[0][n]: names[1][n] for n in names[0].keys() & names[1].keys()
        }
    (path,) = paths
    if path.suffix == ".csv":
        with path.open() as src:
            return "DWARF", {
                int(r["address1"], 16): int(r["address2"], 16)
                for r in csv.DictReader(src)
            }
    return ("symbols" if "symbols" in path.name else "fixture"), gt.read_truth(path)


def load(path, fingerprint):
    if not path.exists():
        return None
    meta = json.loads(path.with_suffix(".metadata.json").read_text())
    if fingerprint and fingerprint.lower() not in (
        meta["sha256"],
        meta.get("input_md5"),
    ):
        raise ValueError(f"Input mismatch {path.name}")
    return {int(a, 16): k for a, k in json.loads(path.read_text()).items()}


def stage_exports(out, left, right):
    primary = out / "primary.BinExport"
    secondary = out / "secondary.BinExport"
    shutil.copyfile(left, primary)
    shutil.copyfile(right, secondary)
    return primary, secondary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "keys", "work"):
        parser.add_argument(name, type=Path)
    parser.add_argument(
        "--bindiff", type=Path, default=Path("build/upstream-native/bindiff")
    )
    parser.add_argument("--reuse", action="store_true")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    output = []
    for profile in ("structural", "default"):
        config = args.work / (profile + ".json")
        if args.reuse:
            continue
        if profile == "default":
            config.write_bytes(
                subprocess.check_output([args.bindiff, "--print_config", "--nologo"])
            )
        else:
            gt.write_config(config, args.bindiff, False, False)
    for name, inputs in json.loads(args.inventory.read_text()).items():
        left, right, *refs = map(Path, inputs)
        source, truth = reference(refs)
        if len(refs) == 2:
            from measure_real_corpus import function_addresses

            a, b = function_addresses(left), function_addresses(right)
            truth = {x: y for x, y in truth.items() if x in a and y in b}
        row = dict(fixture=name, reference=source)
        for profile in ("structural", "default"):
            out = args.work / name / profile
            if args.reuse:
                (db,) = out.glob("*.BinDiff")
            else:
                out.mkdir(parents=True)
                primary, secondary = stage_exports(out, left, right)
                db = gt.run_one(
                    args.bindiff,
                    args.work / (profile + ".json"),
                    primary,
                    secondary,
                    out,
                )
            matches = gt.read_matches(db)
            if profile == "default":
                row["default_correct"] = sum(
                    matches.get(x) == y for x, y in truth.items()
                )
                continue
            with sqlite3.connect(db) as connection:
                hashes = [
                    r[0]
                    for r in connection.execute("SELECT hash FROM file ORDER BY id")
                ]
                count = connection.execute(
                    "SELECT COUNT(*) FROM function f JOIN functionalgorithm a "
                    "ON f.algorithm=a.id WHERE a.name LIKE '%name hash%'"
                ).fetchone()[0]
                if count:
                    raise ValueError("Name matching was not disabled")
            keys = [
                load(args.keys / f"{name}.{side}.json", digest)
                for side, digest in zip(("primary", "secondary"), hashes)
            ]
            row.update(score(truth, matches, *keys))
        print(row, flush=True)
        output.append(row)
    (args.work / "coverage.json").write_text(json.dumps(output, indent=2) + "\n")


if __name__ == "__main__":
    main()
