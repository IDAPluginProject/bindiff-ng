"""Time reviewed metadata writes on a disposable copy of a real primary IDB."""

import argparse
import csv
import subprocess
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
from time import perf_counter


def donors(database, reference, reverse, symbols):
    if reference.suffix == ".csv":
        with reference.open() as f:
            labels = {
                (int(r["address1"], 16), int(r["address2"], 16)): r["linkage"]
                for r in csv.DictReader(f)
            }
    else:
        labels = {
            tuple(int(x, 16) for x in line.split()): None
            for line in reference.read_text().splitlines()
        }
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        digest = db.execute(
            "SELECT hash FROM file WHERE id=(SELECT "
            + ("file2" if reverse else "file1")
            + " FROM metadata LIMIT 1)"
        ).fetchone()[0]
        symbols_by_address = {}
        if symbols:
            donor = db.execute(
                "SELECT hash FROM file WHERE id=(SELECT "
                + ("file1" if reverse else "file2")
                + " FROM metadata LIMIT 1)"
            ).fetchone()[0]
            if hashlib.sha256(symbols.read_bytes()).hexdigest() != donor:
                raise ValueError("Donor does not match the comparison")
            for line in subprocess.check_output(
                ["nm", "-n", str(symbols.resolve())], text=True
            ).splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[1] in ("T", "t"):
                    symbols_by_address[int(parts[0], 16)] = parts[2]
        rows = {}
        for a, b, left, right in db.execute(
            "SELECT address1,address2,name1,name2 FROM function ORDER BY address1"
        ):
            if (a, b) in labels:
                name = (
                    labels[a, b]
                    or symbols_by_address.get(a if reverse else b)
                    or (left if reverse else right)
                )
                if (
                    name
                    and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9.$]{0,499}", name)
                    and not name.startswith("sub_")
                ):
                    rows.setdefault(name, a if not reverse else b)
    return digest, rows


def run(args):
    digest, candidates = donors(
        args.database, args.reference, args.reverse, args.symbols
    )
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        profile = root / "profile"
        profile.mkdir()
        for filename in ("ida.reg", "ida-config.json"):
            shutil.copyfile(Path.home() / ".idapro" / filename, profile / filename)
        os.environ["IDAUSR"] = str(profile)
        import idapro
        import ida_nalt
        import ida_name
        import ida_funcs
        import ida_idaapi
        import ida_kernwin
        from ida_plugin import lumina_bulk as bulk

        os.environ["HOME"] = str(
            root
        )  # Isolate recovery files for this disposable IDB.
        local = root / "sample.i64"
        shutil.copyfile(args.idb, local)
        if idapro.open_database(str(local), False):
            raise RuntimeError("Cannot open copied IDB")
        try:
            if ida_nalt.retrieve_input_file_sha256().hex() != digest:
                raise ValueError("Unexpected IDB hash")
            print(
                json.dumps(
                    dict(
                        version=ida_kernwin.get_kernel_version(),
                        binary=digest,
                        functions=ida_funcs.get_func_qty(),
                    )
                ),
                flush=True,
            )
            chosen = {}
            for name, ea in candidates.items():
                fn = ida_funcs.get_func(ea)
                if fn is None or fn.start_ea != ea:
                    continue
                if ida_name.get_name_ea(ida_idaapi.BADADDR, name) not in (
                    ea,
                    ida_idaapi.BADADDR,
                ):
                    continue
                if ida_name.set_name(
                    ea, f"analyst_old_{ea:x}", ida_name.SN_NOWARN | ida_name.SN_CHECK
                ):
                    chosen[ea] = {"name": name}
            print("eligible", len(chosen), flush=True)
            if args.mixed:
                for ea in list(chosen)[: args.mixed]:
                    if not ida_funcs.set_func_cmt(
                        ida_funcs.get_func(ea), "synthetic prior note", True
                    ):
                        raise ValueError("Cannot seed comment")
                    chosen[ea].update(
                        comment="synthetic updated note",
                        type="int function(int value);",
                    )
            for size in args.counts or [len(chosen)]:
                if size > len(chosen):
                    raise ValueError("Not enough matched donors")
                items = list(chosen.items())[:size]
                start = perf_counter()
                plan = bulk.preview(items)
                preview = perf_counter()
                written = bulk.apply(plan)
                applied = perf_counter()
                if written != len(plan) or sum(c.field == "name" for c in plan) != size:
                    raise RuntimeError("Incomplete batch")
                if any(ida_name.get_name(ea) != fields["name"] for ea, fields in items):
                    raise RuntimeError("Incorrect names")
                before = perf_counter()
                undone = bulk.undo()
                end = perf_counter()
                if undone != written or bulk.preview(items) != plan:
                    raise RuntimeError("Original values not restored")
                print(
                    json.dumps(
                        dict(
                            names=size,
                            fields=written,
                            types=sum(c.field == "type" for c in plan),
                            comments=sum(c.field == "comment" for c in plan),
                            preview=preview - start,
                            apply=applied - preview,
                            undo=end - before,
                        )
                    ),
                    flush=True,
                )
        finally:
            idapro.close_database(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("idb", "database", "reference"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--symbols", type=Path)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--counts", type=int, nargs="+")
    parser.add_argument("--mixed", type=int, default=0)
    run(parser.parse_args())
