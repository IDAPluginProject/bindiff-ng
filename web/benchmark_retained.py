"""Measure live macOS malloc bytes held by one native manual-review session."""
import argparse
import ctypes
import gc
import json
import sys
from time import perf_counter

from bindiff import core


class Statistics(ctypes.Structure):
    _fields_ = [("blocks_in_use", ctypes.c_uint), ("size_in_use", ctypes.c_size_t),
                ("max_size_in_use", ctypes.c_size_t), ("size_allocated", ctypes.c_size_t)]


def measure(primary, secondary):
    if sys.platform != "darwin":
        raise SystemExit("malloc_zone_statistics requires macOS.")
    statistics = ctypes.CDLL(None).malloc_zone_statistics
    statistics.argtypes = [ctypes.c_void_p, ctypes.POINTER(Statistics)]
    statistics.restype = None
    stats = Statistics()

    def live():
        gc.collect()
        statistics(None, ctypes.byref(stats))
        return stats.size_in_use

    before = live()
    start = perf_counter()
    session = core._Refinement(primary, secondary)
    elapsed = perf_counter() - start
    loaded = live()
    del session
    released = live()
    print(json.dumps(dict(load_seconds=round(elapsed, 3), before=before, loaded=loaded,
                          released=released, retained_mib=round((loaded-released)/2**20, 2))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("primary")
    parser.add_argument("secondary")
    measure(**vars(parser.parse_args()))
