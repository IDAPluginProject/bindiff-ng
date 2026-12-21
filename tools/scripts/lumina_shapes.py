"""Measure the inspector's structural fingerprint on a Lumina benchmark inventory.

Run with PYTHONPATH=python python tools/scripts/lumina_shapes.py WORK.
Option --extract-only prepares maps before the native comparison finishes.
"""

import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from bindiff.lumina import fingerprint
from ida_plugin.paired_graph import _address, _index, _indices
from lumina_benchmark import reference, score, gt


def shapes(path):
    stat = path.stat()
    proto, graphs = _index(path, (stat.st_size, stat.st_mtime_ns))
    instructions = proto.instruction
    names = [SimpleNamespace(mnemonic=m.name) for m in proto.mnemonic]
    addresses = {}
    result = {}
    for entry, graph in graphs.items():
        blocks, starts = {}, {}
        for idx in graph.basic_block_index:
            items = list(_indices(proto.basic_block[idx]))
            if items:
                start = _address(instructions, items[0], addresses)
                starts[idx] = start
                blocks[start] = [names[instructions[i].mnemonic_index] for i in items]
        edges = [
            (starts[e.source_basic_block_index], starts[e.target_basic_block_index])
            for e in graph.edge
            if e.source_basic_block_index in starts
            and e.target_basic_block_index in starts
        ]
        result[entry] = fingerprint((blocks, edges))
    _index.cache_clear()
    return result


def main(work, extract_only):
    results = []
    for name, files in json.loads((work / "inventory.json").read_text()).items():
        left, right, *refs = map(Path, files)
        path = work / (name + ".shapes.json")
        if extract_only or not path.exists():
            maps = [shapes(left), shapes(right)]
            path.write_text(json.dumps(maps))
            print(name, *map(len, maps), flush=True)
        else:
            maps = [
                {int(k): v for k, v in side.items()}
                for side in json.loads(path.read_text())
            ]
        if extract_only:
            continue
        _, truth = reference(refs)
        if len(refs) == 2:
            from measure_real_corpus import function_addresses

            a, b = function_addresses(left), function_addresses(right)
            truth = {x: y for x, y in truth.items() if x in a and y in b}
        (db,) = (work / name / "structural").glob("*.BinDiff")
        results.append(dict(fixture=name, **score(truth, gt.read_matches(db), *maps)))
    if not extract_only:
        (work / "shape-coverage.json").write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--extract-only", action="store_true")
    main(**vars(parser.parse_args()))
