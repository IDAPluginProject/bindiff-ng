"""Leave whole projects out of confidence calibration. Repeat --fixture for builds.

Use the same project name for all architectures of a project. Inputs must
be complete, masked comparisons paired with their own DWARF CSV and JSON.
No outputs of this experiment are used by the engine.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
from statistics import mean


def load(db, reference, metadata):
    meta = json.loads(metadata.read_text())
    hashes = tuple(meta[side]["sha256"] for side in ("primary", "secondary"))
    if not all(re.fullmatch("[a-f0-9]{64}", h) for h in hashes):
        raise ValueError(f"{metadata}: invalid hashes")
    raw = reference.read_bytes()
    if "reference_sha256" in meta and hashlib.sha256(raw).hexdigest() != meta["reference_sha256"]:
        raise ValueError(f"{reference}: reference hash mismatch")
    with io.StringIO(raw.decode("utf-8"), newline="") as stream:
        pairs = [(int(r["address1"], 16), int(r["address2"], 16))
                 for r in csv.DictReader(stream)]
    forward = dict(pairs)
    reverse = {b for a, b in pairs}
    if not pairs or not len(forward) == len(reverse) == len(pairs) == meta["reference_pairs"]:
        raise ValueError(f"{reference}: invalid reference")
    rows = []
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as c:
        if tuple(r[0] for r in c.execute("SELECT hash FROM file ORDER BY id")) != hashes:
            raise ValueError(f"{db}: executable hash mismatch")
        competition = {}
        if c.execute("PRAGMA table_info(match_ambiguity)").fetchone():
            for a, b, left, right in c.execute("""
                    SELECT address1,address2,eligible_other_left,eligible_other_right
                    FROM match_ambiguity"""):
                if min(left, right) < 0 or (a, b) in competition:
                    raise ValueError(f"{db}: invalid ambiguity")
                competition[a, b] = "contested" if left or right else "none"
        for a, b, name1, name2, score, algorithm in c.execute("""
                SELECT address1,address2,name1,name2,confidence,fna.name
                FROM function f LEFT JOIN functionalgorithm fna ON f.algorithm=fna.id
                ORDER BY address1,address2"""):
            if (not algorithm or algorithm == "function: name hash matching"
                    or (name1 and name1 != f"sub_{a:X}") or (name2 and name2 != f"sub_{b:X}")):
                raise ValueError(f"{db}: missing algorithm or leaked name")
            if score is None or not 0 <= score <= 1:
                raise ValueError(f"{db}: invalid confidence")
            if forward.get(a) == b:
                label = "agree"
            elif a in forward and b in reverse:
                label = "conflict_both"
            elif a in forward or b in reverse:
                label = "conflict_one"
            else:
                label = "unknown"
            rows.append((score, competition.get((a, b), "unknown"), label))
    return hashes, rows


def collect(fixtures):
    projects = defaultdict(list)
    seen = set()
    for project, db, ref, meta in fixtures:
        hashes, rows = load(Path(db), Path(ref), Path(meta))
        if len(set(hashes)) < 2 or seen.intersection(hashes):
            raise ValueError(f"{db}: executable reuse")
        seen.update(hashes)
        projects[project.strip().casefold()].extend(rows)
    return projects


def decile(score):
    return min(9, int(score * 10))


def fit(training):
    counts, successes = Counter(), Counter()
    for (score, competition, label), weight in training:
        bucket = decile(score)
        for key in (bucket, (bucket, competition)):
            counts[key] += weight
            successes[key] += weight * int(label == "agree")
    if not counts:
        raise ValueError("no training labels")

    def estimate(score, competition):
        bucket = decile(score)
        key = bucket, competition
        midpoint = (bucket + .5) / 10
        rate = (successes[bucket] + 20 * midpoint) / (counts[bucket] + 20)
        adjusted = (successes[key] + 20 * rate) / (counts[key] + 20)
        return score, rate, adjusted

    return estimate


def evaluate(projects):
    if len(projects) < 2:
        raise ValueError("at least two projects required")
    output = {}
    models = ("raw", "decile", "competition", "balanced_competition")
    for mode in ("inclusive", "strict"):
        excluded = {"unknown"} if mode == "inclusive" else {"unknown", "conflict_one"}
        folds = {}
        for name, rows in projects.items():
            training = [[r for r in group if r[2] not in excluded]
                        for other, group in projects.items() if other != name]
            predict = fit((r, 1) for group in training for r in group)
            # Exploratory sensitivity check: libclang can dominate pooled
            # training. Equalize project mass, preserving effective counts
            # relative to the 20 pseudo-observations in both smoothing steps.
            mass = mean(len(group) for group in training)
            balanced = fit((r, mass / len(group)) for group in training for r in group)
            labels = Counter(r[2] for r in rows)
            errors = [0.] * len(models)
            high = wrong = scored = 0
            for score, competition, label in rows:
                if label in excluded:
                    continue
                scored += 1
                if score >= .9:
                    high += 1
                    wrong += int(label != "agree")
                predictions = (*predict(score, competition), balanced(score, competition)[2])
                for i, p in enumerate(predictions):
                    errors[i] += (p - int(label == "agree"))**2
            if not scored:
                raise ValueError(f"{name}: no labeled predictions for {mode}")
            folds[name] = dict(predictions=len(rows), unknown=labels["unknown"],
                               labels=dict(labels), scored=scored, high_scored=high,
                               high_conflicts=wrong,
                               brier={k: v / scored for k, v in zip(models, errors)})
        output[mode] = dict(projects=folds, macro={
            k: mean(p["brier"][k] for p in folds.values()) for k in models})
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", nargs=4, action="append", required=True,
                        metavar=("PROJECT", "DB", "CSV", "JSON"))
    print(json.dumps(evaluate(collect(parser.parse_args().fixture)), sort_keys=True, indent=2))
