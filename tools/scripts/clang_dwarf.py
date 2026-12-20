#!/usr/bin/env python3
"""Score existing name-masked BinDiff results against Debian libclang ELF DWARF.

PYTHONPATH=python python tools/scripts/clang_dwarf.py a.so b.so a.debug b.debug \
    run.BinDiff labels.csv --exports a.BinExport b.BinExport --truth refs.csv

Only the scorer reads the separate debug files. ELF virtual addresses must
match the exported entry points directly. No fitted slide or nearest-function
lookup is used. Reduced DWARF lacks overload signatures, so also require the
debug file's unique function symbol at the same PC. A changed identity without
a known alternative stays unscored.
"""

import argparse
import csv
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path


def validate(image, debug):
    def layout(headers):
        ids = re.findall(r"Build ID: ([0-9a-fA-F]+)", headers)
        text = re.findall(r"\]\s+\.text\s+\w+\s+([\da-fA-F]+)\s+\S+\s+"
                          r"([\da-fA-F]+)\s+\S+\s+AXR?\b", headers)
        if len(ids) != 1 or len(text) != 1:
            raise ValueError("missing or ambiguous build ID or executable .text")
        start, size = (int(x, 16) for x in text[0])
        return ids[0], range(start, start + size)

    if re.search(r"\]\s+\.(?:symtab|z?debug_\w+|gnu_debuglink)\s", image):
        raise ValueError("expected a stripped input without a debug link")
    if not re.search(r"\]\s+\.debug_info\s+PROGBITS", debug):
        raise ValueError("missing DWARF debug information")
    identity = layout(image)
    if identity != layout(debug):
        raise ValueError("ELF build ID or executable .text mapping differs")
    return identity


def subprograms(lines):
    # Only concrete DIEs with contiguous code count. llvm-dwarfdump resolves
    # the name in abstract-origin references even for forward declarations.
    unit = tag = None
    attributes = {}
    for line in lines:
        if line.startswith("0x"):
            if tag == "DW_TAG_subprogram" and unit:
                yield unit, attributes
            tag = line.split(None, 2)[1]
            if tag == "DW_TAG_compile_unit":
                unit = None
            attributes = {}
            continue
        if tag not in ("DW_TAG_compile_unit", "DW_TAG_subprogram"):
            continue
        line = line.lstrip()
        if line.startswith(("DW_AT_name", "DW_AT_abstract_origin")):
            value = line.partition('"')[2].rpartition('"')[0]
            if tag == "DW_TAG_compile_unit":
                unit = value
            elif value:
                attributes["name"] = value
        elif line.startswith(("DW_AT_low_pc", "DW_AT_high_pc")):
            key, pc = line.split(None, 1)
            attributes[key] = int(pc.strip().strip("()"), 16)
    if tag == "DW_TAG_subprogram" and unit:
        yield unit, attributes


def identities(dump, symbols, text):
    by_pc = defaultdict(set)
    by_symbol = defaultdict(set)
    for line in symbols:
        fields = line.split()
        if len(fields) != 8 or fields[3] != "FUNC" or not fields[6].isdigit():
            continue
        address, name = int(fields[1], 16), fields[7]
        by_symbol[name].add(address)
        by_pc[address].add(name)

    entries = defaultdict(set)
    for unit, attrs in subprograms(dump):
        low = attrs.get("DW_AT_low_pc", -1)
        high = attrs.get("DW_AT_high_pc", -1)
        if low in text and low < high <= text.stop:
            entries[low].add((unit, attrs.get("name")))

    result = {}
    for address, sources in entries.items():
        if len(sources) != 1 or len(by_pc[address]) != 1:
            continue
        unit, name = next(iter(sources))
        linkage = next(iter(by_pc[address]))
        if not name or len(by_symbol[linkage]) != 1:
            continue
        if ".llvm." in linkage or ".cold" in linkage or linkage.startswith("_GLOBAL__"):
            continue
        result[unit, name, linkage] = address
    return result


def tool(name):
    return shutil.which(name) or str(Path("/opt/homebrew/opt/llvm/bin") / name)


def read_elf(binary, debug):
    def headers(path):
        return subprocess.check_output([tool("llvm-readelf"), "-SWn", path], text=True)

    build_id, text = validate(headers(binary), headers(debug))
    symbols = subprocess.check_output(
        [tool("llvm-readelf"), "-Ws", debug], text=True).splitlines()
    # Debian's reduced DWARF emits functions directly under each CU. Skipping
    # the inlined descendants avoids materializing gigabytes of DWARF text.
    cmd = [tool("llvm-dwarfdump"), "--debug-info", "--recurse-depth=1", debug]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        entries = identities(proc.stdout, symbols, text)
        if proc.wait():
            raise RuntimeError(f"DWARF extraction failed for {debug}")
    if not entries:
        raise ValueError(f"no unambiguous subprograms in {debug}")
    with binary.open("rb") as src:
        sha = hashlib.sha256()
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            sha.update(chunk)
    return entries, {"build_id": build_id, "sha256": sha.hexdigest(),
                     "text": [hex(text.start), hex(text.stop)],
                     "identities": len(entries)}


def masked_addresses(path, digest):
    from bindiff._pb.binexport2_pb2 import BinExport2

    proto = BinExport2.FromString(path.read_bytes())
    if proto.meta_information.executable_id != digest:
        raise ValueError(f"{path}: BinExport executable hash mismatch")
    vertices = proto.call_graph.vertex
    if any(v.HasField("mangled_name") or v.HasField("demangled_name") for v in vertices):
        raise ValueError(f"{path}: function names still present")
    return {v.address for v in vertices if v.type == 0}


def score(path, hashes, reference, output):
    if not reference:
        raise ValueError("empty reference")
    reverse = {b: a for a, b in reference.items()}
    if len(reverse) != len(reference):
        raise ValueError("ambiguous reference")
    counts = Counter()
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        actual = tuple(row[0] for row in db.execute("SELECT hash FROM file ORDER BY id"))
        if actual != hashes:
            raise ValueError(f"{path}: executable hash mismatch")
        rows = db.execute("""
            SELECT f.address1, f.address2, f.name1, f.name2, a.name
            FROM function f LEFT JOIN functionalgorithm a ON f.algorithm=a.id
            ORDER BY f.address1, f.address2""")
        with output.open("w", newline="") as dest:
            writer = csv.writer(dest)
            writer.writerow(["address1", "address2", "label", "algorithm",
                             "expected_address2", "expected_address1"])
            for a, b, n1, n2, step in rows:
                if (not step or step == "function: name hash matching"
                        or (n1 and n1 != f"sub_{a:X}") or (n2 and n2 != f"sub_{b:X}")):
                    raise ValueError(f"{path}: unknown step or leaked function name")
                if reference.get(a) == b:
                    label = "agree"
                elif a in reference:
                    label = "conflict_both" if b in reverse else "conflict_primary"
                else:
                    label = "conflict_secondary" if b in reverse else "unscored"
                counts[label] += 1
                writer.writerow([hex(a), hex(b), label, step,
                                 hex(reference[a]) if a in reference else "",
                                 hex(reverse[b]) if b in reverse else ""])
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("primary", "secondary", "primary_debug", "secondary_debug"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("result", nargs="?", type=Path)
    parser.add_argument("csv", nargs="?", type=Path)
    parser.add_argument("--exports", nargs=2, type=Path)
    parser.add_argument("--truth", type=Path)
    parser.add_argument("--also", action="append", nargs=2, type=Path, default=[])
    args = parser.parse_args()
    if args.result and not (args.csv and args.exports):
        parser.error("scoring requires output CSV and --exports")
    left, a = read_elf(args.primary, args.primary_debug)
    right, b = read_elf(args.secondary, args.secondary_debug)
    keys = left.keys() & right.keys()
    summary = {"primary": a, "secondary": b, "common_identities": len(keys)}
    hashes = a["sha256"], b["sha256"]
    if args.exports:
        for path, side, details in zip(args.exports, (left, right), (a, b)):
            addresses = masked_addresses(path, details["sha256"])
            details["mapped"] = len(addresses.intersection(side.values()))
            keys = {k for k in keys if side[k] in addresses}
    if not keys:
        raise ValueError("no common identities at verified addresses")
    summary["reference_pairs"] = len(keys)
    if args.truth:
        with args.truth.open("w", newline="") as dest:
            writer = csv.writer(dest)
            writer.writerow(["address1", "address2", "unit", "name", "linkage"])
            for k in sorted(keys, key=left.get):
                writer.writerow([hex(left[k]), hex(right[k]), *k])
        summary["reference_sha256"] = hashlib.sha256(args.truth.read_bytes()).hexdigest()
    if args.result:
        reference = {left[k]: right[k] for k in keys}
        summary["results"] = {
            str(path): score(path, hashes, reference, output)
            for path, output in [(args.result, args.csv), *args.also]}
    print(json.dumps(summary, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
