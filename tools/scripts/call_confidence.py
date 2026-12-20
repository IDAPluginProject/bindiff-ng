"""Audit call-position evidence in BINDIFF_CALL_TRACE output against held-out pairs."""
import argparse
import csv
import json
import math
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from statistics import mean


def read_pairs(path):
    if path.suffix == ".csv":
        with path.open(newline="") as source:
            return [(int(r["address1"], 16), int(r["address2"], 16))
                    for r in csv.DictReader(source)]
    return [tuple(int(x, 16) for x in line.split()[:2])
            for line in path.read_text().splitlines() if len(line.split()) >= 2]


def summarize(rows):
    labels = Counter(label for label, _ in rows)
    known = [(int(label == "agree"), row) for label, row in rows if label != "unknown"]
    metrics = {"counts": dict(labels), "total": len(rows), "scored": len(known)}
    if known:
        metrics["precision"] = mean(y for y, _ in known)
        for key in ("confidence", "as_exact", "as_topology"):
            scores = [(float(row[key]), y) for y, row in known]
            metrics[key] = dict(mean=mean(p for p, _ in scores),
                                brier=mean((p-y)**2 for p, y in scores),
                                high=sum(p >= .9 for p, _ in scores),
                                high_wrong=sum(p >= .9 and not y for p, y in scores))
    return metrics


def evaluate_buckets(report, training):
    """Evaluate rates fitted on a different binary pair. No production changes."""
    groups = ("forwarded_candidates_2_4", "forwarded_candidates_5_31",
              "forwarded_candidates_32_plus")
    baseline = training["forwarded"]["precision"]
    flat = bucketed = 0
    count = 0
    for key in groups:
        bucket = report.get(key, {})
        if not bucket.get("scored"):
            continue
        hits = bucket["counts"].get("agree", 0)
        misses = bucket["scored"] - hits
        rate = training[key]["precision"]
        flat += hits * (1 - baseline)**2 + misses * baseline**2
        bucketed += hits * (1 - rate)**2 + misses * rate**2
        count += hits + misses
    if not count:
        raise ValueError("No scored forwarded pairs")
    return {"scored": count, "flat_brier": flat/count, "bucket_brier": bucketed/count}


def audit(db, trace, pairs):
    forward = dict(pairs)
    reverse = {b: a for a, b in pairs}
    if len(forward) != len(pairs) or len(reverse) != len(pairs):
        raise ValueError("Expected one-to-one reference pairs")
    expected = {(a % (1 << 64), b % (1 << 64)): c for a, b, c in db.execute(
        "SELECT address1,address2,confidence FROM function JOIN functionalgorithm a "
        "ON function.algorithm=a.id WHERE a.name='function: call graph neighbour assignment'")}
    groups = defaultdict(list)
    for row in trace:
        a, b = int(row["primary"]), int(row["secondary"])
        actual = expected.pop((a, b), None)
        if actual is None or not math.isclose(actual, float(row["confidence"]), abs_tol=1e-7):
            raise ValueError(f"Trace differs from database at {a:#x}, {b:#x}")
        if forward.get(a) == b:
            label = "agree"
        elif a in forward and b in reverse:
            label = "conflict_both"
        elif a in forward or b in reverse:
            label = "conflict_one"
        else:
            label = "unknown"
        via = row["via"]
        groups[via].append((label, row))
        if via != "direct":
            groups["forwarded"].append((label, row))
            larger = max(int(row["left"]), int(row["right"]))
            group = "2_4" if larger < 5 else "5_31" if larger < 32 else "32_plus"
            groups["forwarded_candidates_" + group].append((label, row))
            size = int(row["blocks"])
            groups["forwarded_0_1" if size < 2 else "forwarded_2_plus"].append((label, row))
    if expected:
        raise ValueError(f"Missing {len(expected)} traced assignments")
    if "forwarded" in groups:
        groups["forwarded_strict"] = [(label, row) for label, row in groups["forwarded"]
                                      if label != "conflict_one"]
    return {k: summarize(v) for k, v in groups.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("database", "trace", "reference"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--training", type=Path,
                        help="Scores JSON from a separate training pair")
    args = parser.parse_args()
    with closing(sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        with args.trace.open(newline="") as stream:
            result = audit(db, csv.DictReader(stream), read_pairs(args.reference))
    if args.training:
        result["transfer"] = evaluate_buckets(result, json.loads(args.training.read_text()))
    print(json.dumps(result, indent=2, sort_keys=True))
