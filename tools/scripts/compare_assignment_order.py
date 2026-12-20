"""Compare two same-pair results using call-reference blocks and trace order.

Use PYTHONPATH=python. The trace belongs to the second result. Database
IDs follow a sorted set, not discovery order. A lost call-reference match
with an as-yet unseen callee is consistent with an order effect. Without
the first trace, its original assignment order remains an inference.

Block evidence uses raw BinExport blocks, before fall-through merging.
Related lists all traced callees of the changed caller on either side.
Callee IDs always use primary addresses, even for secondary-only calls.
"""
import argparse
import csv
import math
import sqlite3
import sys
from collections import defaultdict
from contextlib import closing
from pathlib import Path

from bindiff._pb.binexport2_pb2 import BinExport2
from bindiff.metadata_binexport import _block_instruction_indices, _instruction_addresses


def functions(db):
    rows = db.execute(
        "SELECT function.id,address1,address2,similarity,confidence,basicblocks,"
        "instructions,edges,flags,functionalgorithm.name FROM function "
        "JOIN functionalgorithm ON function.algorithm=functionalgorithm.id"
    )
    return {(a, b): (i, tuple(values)) for i, a, b, *values in rows}


def reference_blocks(db, functions_by_pair, changed):
    result = defaultdict(set)
    ids = {functions_by_pair[p][0]: p for p in changed}
    for i, a, b in db.execute(
            "SELECT functionid,address1,address2 FROM basicblock "
            "JOIN basicblockalgorithm ON algorithm=basicblockalgorithm.id "
            "WHERE name='basicBlock: call reference matching'"):
        if i in ids:
            result[ids[i]].add((a, b))
    return result


def targets(path, wanted, entries):
    export = BinExport2.FromString(path.read_bytes())
    addresses = _instruction_addresses(export)
    calls = defaultdict(set)
    functions = defaultdict(set)
    for graph in export.flow_graph:
        entry = export.basic_block[graph.entry_basic_block_index]
        address = addresses[entry.instruction_index[0].begin_index]
        if address in entries:
            for index in graph.basic_block_index:
                for i in _block_instruction_indices(export.basic_block[index]):
                    functions[address].update(export.instruction[i].call_target)
    for block in export.basic_block:
        if not block.instruction_index:
            continue
        address = addresses[block.instruction_index[0].begin_index]
        if address in wanted:
            for i in _block_instruction_indices(block):
                calls[address].update(export.instruction[i].call_target)
    return calls, functions


def compare(first, second, trace, primary, secondary):
    old, new = functions(first), functions(second)
    if old.keys() != new.keys():
        raise ValueError("Function pairs differ")
    changed = {p for p in old if old[p][1] != new[p][1]}
    left = reference_blocks(first, old, changed)
    right = reference_blocks(second, new, changed)
    delta = {p: left[p] ^ right[p] for p in changed}
    blocks = set().union(*delta.values())
    pc, pf = targets(primary, {a for a, b in blocks}, {a for a, b in changed})
    sc, sf = targets(secondary, {b for a, b in blocks}, {b for a, b in changed})
    order = {}
    for i, row in enumerate(csv.DictReader(trace)):
        pair = int(row['primary']), int(row['secondary'])
        if pair not in new or pair in order:
            raise ValueError(f"Unexpected traced pair {pair}")
        if not math.isclose(new[pair][1][1], float(row['confidence']), abs_tol=1e-7):
            raise ValueError(f"Trace confidence differs for {pair}")
        order[pair] = i
    if order.keys() != {p for p in new if new[p][1][-1] == 'function: call graph neighbour assignment'}:
        raise ValueError("Trace does not cover exactly the neighbor assignments")
    mapping = dict(new.keys())
    reverse = {b: a for a, b in new}

    def dependencies(pair, primary_calls, secondary_calls):
        secondary_primary = {reverse[t] for t in secondary_calls if t in reverse}
        for target in sorted(primary_calls | secondary_primary):
            callee = target, mapping.get(target)
            if pair not in order or callee not in order or callee == pair:
                continue
            side = 'both'
            if target not in primary_calls:
                side = 'secondary'
            elif target not in secondary_primary:
                side = 'primary'
            timing = 'earlier' if order[callee] < order[pair] else 'later'
            yield f'{target:#x}:{side}:{timing}'

    for pair in sorted(changed):
        evidence = []
        for a, b in sorted(delta[pair]):
            direction = 'gained' if (a, b) in right[pair] else 'lost'
            for dependency in dependencies(pair, pc[a], sc[b]):
                evidence.append(f'{a:#x}:{direction}:{dependency}')
        related = dependencies(pair, pf[pair[0]], sf[pair[1]])
        yield (hex(pair[0]), hex(pair[1]), len(left[pair] - right[pair]),
               len(right[pair] - left[pair]), '|'.join(evidence), '|'.join(related))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('first', 'second', 'trace', 'primary', 'secondary'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()

    def connect(path):
        return closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True))

    with connect(args.first) as old, connect(args.second) as new, args.trace.open() as trace:
        writer = csv.writer(sys.stdout)
        writer.writerow(('primary', 'secondary', 'lost', 'gained', 'block:delta:callee:side:order', 'related'))
        writer.writerows(compare(old, new, trace, args.primary, args.secondary))
