"""Check equal-weight neighbour assignments across independent CLI processes."""

import json
from pathlib import Path
import sys
import tempfile

from measure_groundtruth import FIXTURES, REPO, read_matches, run_one


def check(binary: Path, fixture: str) -> None:
    _, first, second, _ = next(case for case in FIXTURES if case[0] == fixture)
    config = json.loads((REPO / "bindiff.json").read_text())
    # Name hashes would settle the ties before neighbour assignment gets to run.
    config["function_matching"] = [
        step for step in config["function_matching"]
        if step["name"] != "function: name hash matching"
    ]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        settings = root / "settings.json"
        settings.write_text(json.dumps(config))
        for run in range(12):
            output = root / str(run)
            output.mkdir()
            database = run_one(binary, settings, REPO / "fixtures" / first,
                               REPO / "fixtures" / second, output)
            pairs = read_matches(database)
            if not pairs:
                raise AssertionError(f"{fixture}: no matches")
            if fixture == "libssl":
                # SSL_CTX_add_client_CA and SSL_add_client_CA swap address
                # order across compilers and have identical neighbour scores.
                for source, target in ((0x30CD0, 0x2E100), (0x319B0, 0x2E060)):
                    if pairs.get(source) != target:
                        raise AssertionError(
                            f"{source:#x}: expected {target:#x}, "
                            f"got {pairs.get(source, 0):#x}")
            if run == 0:
                baseline = pairs
            elif pairs != baseline:
                changed = sorted(pairs.items() ^ baseline.items())
                raise AssertionError(
                    f"{fixture} run {run + 1}: changed pairs "
                    f"{[(hex(a), hex(b)) for a, b in changed[:8]]}")


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
