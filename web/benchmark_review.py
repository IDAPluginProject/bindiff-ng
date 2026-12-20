"""Measure a native run, a manual correction and a portable snapshot on macOS/Linux."""
import argparse
import json
from pathlib import Path
import resource
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from bindiff.binexport import read_functions
from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService
from bindiff.web_download import _snapshot
from bindiff.web_review import review_request


def resident_mib():
    # ps reports KiB on both macOS and Linux.
    return round(int(subprocess.check_output(
        ["ps", "-o", "rss=", "-p", str(os.getpid())])) / 1024)


def run(directory, inputs):
    service = BinDiffService(directory)
    service.retain_for_review = True
    a, b = (service.upload(path.read_bytes()) for path in inputs)
    pair = dict(primary=a, secondary=b)
    start = perf_counter()
    path = service.compare_file(a, b).database
    timings = {"native_ms": round((perf_counter()-start)*1000)}
    timings["after_diff_mib"] = resident_mib()
    usable = [{f.address for f in read_functions(str(p)) if not f.is_library} for p in inputs]
    with BinDiffDatabase.open(str(path)) as db:
        count = len(db)
        row = next(m for m in db.matches(order_by_similarity=False)
                   if m.basic_blocks and m.instructions and not m.manual
                   and m.address_primary in usable[0] and m.address_secondary in usable[1])
    print(json.dumps(dict(matches=count, primary=hex(row.address_primary),
                          secondary=hex(row.address_secondary), **timings)), flush=True)
    revision = 0
    match = row.id
    for prefix in ("", "repeat_"):
        start = perf_counter()
        removed = review_request(service, dict(pair, action="remove", revision=revision, match=match))
        timings[prefix + "remove_ms"] = round((perf_counter()-start)*1000)
        start = perf_counter()
        added = review_request(service, dict(pair, action="add", revision=removed["revision"],
                                            address_primary=hex(row.address_primary),
                                            address_secondary=hex(row.address_secondary)))
        timings[prefix + "add_ms"] = round((perf_counter()-start)*1000)
        match, revision = added["match"], added["revision"]
    timings["after_edits_mib"] = resident_mib()
    target = directory / "reviewed.BinDiff"
    start = perf_counter()
    _snapshot(path, target)
    timings["snapshot_ms"] = round((perf_counter()-start)*1000)
    with BinDiffDatabase.open(str(target)) as db:
        restored = db.match_by_id(added["match"])
        assert len(db) == count and restored.manual
        assert restored.address_primary == row.address_primary
        assert restored.address_secondary == row.address_secondary
        assert restored.basic_blocks == len(db.basic_block_matches(restored.id))
        assert restored.instructions == len(db.instruction_matches(restored.id))
        assert restored.instructions > 0 and restored.basic_blocks > 0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(dict(matches=count, blocks=restored.basic_blocks,
                          instructions=restored.instructions, bytes=target.stat().st_size,
                          peak_mib=round(peak / (1024**2 if sys.platform == "darwin" else 1024)),
                          **timings)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exports", nargs=2, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        run(Path(tmp), args.exports)
