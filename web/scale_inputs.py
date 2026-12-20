"""Build two controlled arm64 Mach-O test binaries for IDA/BinExport on macOS."""
import argparse
from pathlib import Path
import subprocess


def build(directory, count, variant):
    output = directory / f"scale-{count}-{variant}"
    source = output.with_suffix(".s")
    with source.open("w") as f:
        f.write(".text\n.p2align 2\n.globl _main\n_main:\n  b _unit_0\n")
        for i in range(count):
            # Keep stable function names while changing every tenth body.
            value = i + (variant * count if i % 10 == 0 else 0)
            f.write(f".globl _unit_{i}\n_unit_{i}:\n"
                    f" movz w1, #{value & 65535}\n movk w1, #{value >> 16}, lsl #16\n"
                    " add w0, w0, w1\n")
            if i and i % 10 == 0:
                f.write(f" cbz w0, 1f\n b _unit_{i-1}\n1:\n")
            f.write(" ret\n")
    subprocess.run(["xcrun", "clang", "-arch", "arm64", source, "-o", output], check=True)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--count", type=int, default=105000)
    args = parser.parse_args()
    args.directory.mkdir(exist_ok=True, parents=True)
    for index in (0, 1):
        print(build(args.directory, args.count, index))
