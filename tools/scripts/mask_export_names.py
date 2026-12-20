"""Make a new BinExport without call-graph names for held-out evaluation."""
import argparse
from pathlib import Path

from bindiff._pb.binexport2_pb2 import BinExport2


def mask(source, target):
    export = BinExport2.FromString(source.read_bytes())
    if not export.call_graph.vertex:
        raise ValueError("Missing call graph")
    for vertex in export.call_graph.vertex:
        vertex.ClearField("mangled_name")
        vertex.ClearField("demangled_name")
    with target.open("xb") as stream:
        stream.write(export.SerializeToString())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    mask(args.source, args.target)
