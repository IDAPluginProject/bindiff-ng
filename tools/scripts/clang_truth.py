#!/usr/bin/env python3
"""Compare two libclang .BinDiffs against the input binaries' text symbols.

    python tools/scripts/clang_truth.py clang22.dylib clang23.dylib \
        control.BinDiff ready.BinDiff labels.csv > counts.json

Only identical raw symbols unique at both ends provide a reference pair.
Different names alone say nothing about renames, inlining or deleted code.
A conflict identifies which endpoint(s) have a different reference partner.
"Name" counts are circular. Even "other" steps can use name-derived anchors.
These are symbol consistency checks, not independent accuracy measurements.
"""

import argparse
import csv
import hashlib
import json
import sqlite3
import subprocess
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path


class Symbols:
    def __init__(self, lines):
        self.names = defaultdict(set)
        self.addresses = defaultdict(set)
        for line in lines:
            fields = line.split(None, 2)
            if len(fields) != 3 or fields[1] not in ("t", "T"):
                continue
            address, name = int(fields[0], 16), fields[2].rstrip()
            self.names[address].add(name)
            self.addresses[name].add(address)
        if not self.names:
            raise ValueError("no text symbols found")

    @classmethod
    def read(cls, path):
        data = subprocess.check_output(["nm", "-n", str(path)], text=True)
        return cls(data.splitlines())

    def stats(self):
        return {"addresses": len(self.names),
                "alias_addresses": sum(len(v) > 1 for v in self.names.values()),
                "duplicate_names": sum(len(v) > 1 for v in self.addresses.values())}


def generated(name):
    return (name.startswith(("_OUTLINED_FUNCTION_", "__GLOBAL__sub_I_"))
            or ".cold." in name or ".llvm." in name)


class Oracle:
    def __init__(self, primary, secondary):
        self.primary = primary
        self.secondary = secondary
        self.forward = {}
        for name, left in primary.addresses.items():
            right = secondary.addresses.get(name, ())
            if len(left) != 1 or len(right) != 1 or generated(name):
                continue
            a, = left
            b, = right
            if len(primary.names[a]) == len(secondary.names[b]) == 1:
                self.forward[a] = b
        self.reverse = {b: a for a, b in self.forward.items()}

    def label(self, a, b):
        left = self.primary.names.get(a)
        right = self.secondary.names.get(b)
        if not left or not right:
            return "missing"
        if len(left) > 1 or len(right) > 1:
            return "alias_overlap" if left & right else "alias"
        if any(generated(name) for name in left | right):
            return "generated"
        if any(len(side.addresses.get(name, ())) > 1
               for side in (self.primary, self.secondary) for name in left | right):
            return "duplicate"
        if self.forward.get(a) == b:
            return "agree"
        if a in self.forward:
            return "conflict_both" if b in self.reverse else "conflict_primary"
        return "conflict_secondary" if b in self.reverse else "unresolved"


def matches(path, hashes):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        actual = tuple(row[0] for row in db.execute("SELECT hash FROM file ORDER BY id"))
        if actual != hashes:
            raise ValueError(f"{path}: file hashes differ from the ordered inputs")
        rows = db.execute("""
            SELECT f.address1, f.address2, a.name
            FROM function f LEFT JOIN functionalgorithm a ON a.id=f.algorithm
        """)
        result = {}
        for a, b, step in rows:
            if not step:
                raise ValueError(f"{path}: missing function algorithm")
            result[a % (1 << 64), b % (1 << 64)] = step
        return result


def compare(oracle, control, ready, output, experiments=None):
    # Test membership independently: changes in earlier groups can interact.
    experiments = experiments or {}
    counts = {group: {"name": Counter(), "other": Counter(), "all": Counter()}
              for group in ("control", "ready", "lost", "gained", "kept")}

    def record(group, step, label):
        kind = "name" if step == "function: name hash matching" else "other"
        counts[group][kind][label] += 1
        counts[group]["all"][label] += 1

    partners = [(dict(pairs.keys()), {b: a for a, b in pairs})
                for pairs in (control, ready)]
    with output.open("w", newline="", encoding="utf-8") as dest:
        writer = csv.writer(dest)
        writer.writerow(["address1", "address2", "change", "label",
                         "control_step", "ready_step", "expected_address2",
                         "expected_address1", "symbols1", "symbols2",
                         "other_secondary", "other_primary",
                         *("present_" + name for name in experiments)])
        for a, b in sorted(control.keys() | ready.keys()):
            before, after = control.get((a, b)), ready.get((a, b))
            change = "kept" if before and after else "lost" if before else "gained"
            label = oracle.label(a, b)
            if before:
                record("control", before, label)
            if after:
                record("ready", after, label)
            record(change, after or before, label)
            forward, reverse = partners[1 if before else 0]
            writer.writerow([
                hex(a), hex(b), change, label, before, after,
                hex(oracle.forward[a]) if a in oracle.forward else "",
                hex(oracle.reverse[b]) if b in oracle.reverse else "",
                "|".join(sorted(oracle.primary.names.get(a, ()))),
                "|".join(sorted(oracle.secondary.names.get(b, ()))),
                hex(forward[a]) if a in forward else "",
                hex(reverse[b]) if b in reverse else "",
                *((a, b) in pairs for pairs in experiments.values()),
            ])
    return counts


def write_reference(oracle, path):
    with path.open("w", encoding="ascii") as output:
        for a, b in sorted(oracle.forward.items()):
            output.write(f"{a:x} {b:x}\n")


def digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("primary", "secondary", "control", "ready", "csv"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--truth", type=Path, help="Write unique symbol pairs in fixture format")
    parser.add_argument("--experiment", nargs=2, action="append", default=[],
                        metavar=("NAME", "DATABASE"),
                        help="Add a membership column for a diagnostic comparison")
    args = parser.parse_args()
    if len(dict(args.experiment)) != len(args.experiment):
        parser.error("Each experiment needs a distinct name")
    hashes = digest(args.primary), digest(args.secondary)
    oracle = Oracle(Symbols.read(args.primary), Symbols.read(args.secondary))
    control = matches(args.control, hashes)
    ready = matches(args.ready, hashes)
    experiments = {name: matches(Path(path), hashes) for name, path in args.experiment}
    counts = compare(oracle, control, ready, args.csv, experiments)
    lost = control.keys() - ready.keys()
    if args.truth:
        write_reference(oracle, args.truth)
    print(json.dumps({"sha256": hashes, "primary": oracle.primary.stats(),
                      "secondary": oracle.secondary.stats(),
                      "reference_pairs": len(oracle.forward),
                      "recovered": {name: len(lost.intersection(rows))
                                    for name, rows in experiments.items()},
                      "totals": {k: sum(v["all"].values()) for k, v in counts.items()},
                      "counts": counts},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
