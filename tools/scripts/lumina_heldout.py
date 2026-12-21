"""Build stripped macOS fixtures, label before stripping and run the frozen policy."""

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HEADERS = {
    "stb_image": "594c2fe35d49488b4382dbfaec8f98366defca819d916ac95becf3e75f4200b3",
    "stb_image_write": "cbd5f0ad7a9cf4468affb36354a1d2338034f2c12473cf1a8e32053cb6914a05",
    "stb_truetype": "ecd30b05e0dd4fea3a13c26810dd9e1992dc379049482c393d5a19e6b5090aab",
}
HERE = Path(__file__).resolve().parent


def labels(lines):
    pairs = []
    for line in lines:
        fields = line.split()
        if len(fields) == 3 and fields[1] in ("t", "T"):
            pairs.append((fields[2], int(fields[0], 16)))
    names = Counter(name for name, _ in pairs)
    starts = Counter(addr for _, addr in pairs)
    return {
        name: addr
        for name, addr in pairs
        if names[name] == starts[addr] == 1
        and name not in ("_main", "__mh_execute_header")
    }


def main(root, profile):
    archive = root / "lua.tgz"
    lua = []
    if set(root.iterdir()) == {archive}:
        if (
            hashlib.sha256(archive.read_bytes()).hexdigest()
            != "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"
        ):
            raise ValueError(archive)
        subprocess.run(["tar", "-xzf", archive, "-C", profile], check=True)
        lua = sorted(
            p for p in (profile / "lua-5.4.7/src").glob("*.c") if p.name != "luac.c"
        )
        if len(lua) != 33:
            raise ValueError("Missing Lua sources")
    else:
        for name, digest in HEADERS.items():
            header = root / f"{name}.h"
            if hashlib.sha256(header.read_bytes()).hexdigest() != digest:
                raise ValueError(header)
        if set(root.iterdir()) != {root / f"{name}.h" for name in HEADERS}:
            raise ValueError("Use a fresh directory containing only the three headers")
    (profile / "plugins").mkdir(parents=True)
    for item in ("ida.reg", "ida-config.json", "plugins/binexport12_ida.dylib"):
        shutil.copyfile(Path.home() / ".idapro" / item, profile / item)
    inventory = {}
    for arch, options in (("arm64", ("1", "2")), ("x86_64", ("2", "z"))):
        for name in ["lua"] if lua else HEADERS:
            pair = f"{name}-{arch}"
            files, symbols = [], []
            for side, opt in zip(("primary", "secondary"), options):
                binary = root / f"{pair}.{side}"
                source = (
                    f'#define {name.upper()}_IMPLEMENTATION\n#include "{name}.h"\n'
                    "int main(void){return 0;}\n"
                )
                subprocess.run(
                    [
                        "clang",
                        "-arch",
                        arch,
                        "-O" + opt,
                        "-fvisibility=hidden",
                        "-I",
                        root,
                        "-x",
                        "c",
                        *(lua or ["-"]),
                        "-o",
                        binary,
                    ],
                    input=None if lua else source,
                    text=True,
                    check=True,
                )
                symbols.append(
                    labels(
                        subprocess.check_output(["nm", binary], text=True).splitlines()
                    )
                )
                subprocess.run(["strip", "-x", binary], check=True)
                if labels(
                    subprocess.check_output(["nm", binary], text=True).splitlines()
                ):
                    raise ValueError("Text symbols remain")
                out = str(binary) + ".BinExport"
                subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "import sys,idapro,bindiff.headless as h; r=h.export(*sys.argv[1:]); "
                        "print(r); sys.exit(int(not r.ok))",
                        binary,
                        out,
                    ],
                    check=True,
                    env=dict(os.environ, IDAUSR=str(profile)),
                )
                subprocess.run(
                    [
                        sys.executable,
                        HERE / "lumina_keys.py",
                        binary,
                        str(binary) + ".json",
                    ],
                    check=True,
                )
                files.append(out)
            left, right = symbols
            truth = root / (pair + ".symbols.truth")
            truth.write_text(
                "".join(
                    f"{left[n]:x} {right[n]:x}\n"
                    for n in sorted(left.keys() & right.keys())
                )
            )
            inventory[pair] = files + [str(truth)]
    path = root / "inventory.json"
    path.write_text(json.dumps(inventory, indent=2))
    subprocess.run(
        [sys.executable, HERE / "lumina_benchmark.py", path, root, root / "work"],
        check=True,
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
