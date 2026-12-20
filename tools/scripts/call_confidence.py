"""Report call-position ambiguity and optionally audit against held-out pairs."""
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
        if via not in ("direct", "exact", "topology", "exact+topology"):
            raise ValueError(f"Unknown assignment route: {via}")
        if min(int(row["left"]), int(row["right"])) < 1:
            raise ValueError("Expected positive candidate counts")
        if "eligible_other_left" in row or "eligible_other_right" in row:
            for side in ("left", "right"):
                value = row.get("eligible_other_" + side)
                if value is None or not 0 <= int(value) < int(row[side]):
                    raise ValueError(f"Invalid eligible alternative count on {side}")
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


def write_ambiguity(path, rows):
    """Report candidate group sizes separately from the original score."""
    with path.open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("primary", "secondary", "confidence", "positional_tie",
                         "via", "left", "right", "other_left", "other_right",
                         "eligible_other_left", "eligible_other_right"))
        for row in rows:
            left, right = int(row["left"]), int(row["right"])
            writer.writerow((hex(int(row["primary"])), hex(int(row["secondary"])),
                             row["confidence"], int(row["via"] != "direct"),
                             row["via"], left, right, left - 1, right - 1,
                             row.get("eligible_other_left", "unknown"),
                             row.get("eligible_other_right", "unknown")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("database", "trace"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("reference", nargs="?", type=Path)
    parser.add_argument("--ambiguity", type=Path,
                        help="Write a new per-assignment CSV, with or without reference labels")
    parser.add_argument("--training", type=Path,
                        help="Scores JSON from a separate training pair")
    args = parser.parse_args()
    if not args.reference and (args.training or not args.ambiguity):
        parser.error("Provide a reference for scoring or use --ambiguity without --training")
    with closing(sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        with args.trace.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
            result = audit(db, rows, read_pairs(args.reference) if args.reference else [])
    if args.training:
        result["transfer"] = evaluate_buckets(result, json.loads(args.training.read_text()))
    if args.ambiguity:
        write_ambiguity(args.ambiguity, rows)
    print(json.dumps(result, indent=2, sort_keys=True))
