"""Run on a disposable copy of a symbol-bearing IDB with IDA 9.4 on macOS.

Usage: python3 tools/scripts/lumina_symbol_restore.py library.i64
"""

from pathlib import Path
import os
import sys
import tempfile
import subprocess
import shutil
import json
import traceback
from contextlib import redirect_stdout, redirect_stderr
import re
from time import perf_counter


def measure():
    import ida_auto
    import ida_name
    import ida_funcs
    import ida_bytes
    import ida_loader
    import ida_nalt
    import idautils
    from ida_plugin import lumina_bulk as bulk

    if (
        Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)).resolve()
        != Path.cwd() / "sample.i64"
    ):
        raise ValueError("Expected a private IDB copy")
    ida_auto.auto_wait()
    print(
        "Input",
        ida_nalt.retrieve_input_file_sha256().hex(),
        ida_funcs.get_func_qty(),
        flush=True,
    )
    names = {}
    seen = set()
    for ea in idautils.Functions():
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.has_dummy_name(flags):
            continue
        name = ida_name.get_name(ea)
        if name in seen or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{2,450}", name):
            continue
        seen.add(name)
        names[ea] = name
        if len(names) == 100000:
            break
    print("Eligible", len(names), flush=True)
    for i, ea in enumerate(names):
        if not ida_name.set_name(
            ea, f"masked_symbol_{i}", ida_name.SN_CHECK | ida_name.SN_NON_AUTO
        ):
            raise ValueError(f"Cannot mask name at {ea:#x}")
    for size in sorted({n for n in (3000, 30000, len(names)) if 0 < n <= len(names)}):
        sample = list(names.items())[:size]
        start = perf_counter()
        plan = bulk.preview((ea, {"name": name}) for ea, name in sample)
        mid = perf_counter()
        count = bulk.apply(plan)
        end = perf_counter()
        if count != size or any(ida_name.get_name(ea) != name for ea, name in sample):
            raise ValueError("Name restoration failed")
        check = perf_counter()
        undone = bulk.undo()
        finish = perf_counter()
        if undone != size or any(
            ida_name.get_name(ea) != f"masked_symbol_{i}"
            for i, (ea, _) in enumerate(sample)
        ):
            raise ValueError("Undo failed")
        print(
            json.dumps(
                dict(
                    size=size, preview=mid - start, apply=end - mid, undo=finish - check
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    if os.environ.get("BD_RESTORE_CHILD"):
        import ida_pro

        sys.path.insert(0, os.environ["BD_RESTORE_CHILD"])
        status = 0
        with (Path(os.environ["IDAUSR"]) / "results.log").open("w") as output:
            with redirect_stdout(output), redirect_stderr(output):
                try:
                    measure()
                except Exception:
                    traceback.print_exc()
                    status = 1
        ida_pro.qexit(status)
    elif "idaapi" not in sys.modules:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            shutil.copyfile(sys.argv[1], path / "sample.i64")
            shutil.copyfile(Path.home() / ".idapro/ida.reg", path / "ida.reg")
            proc = subprocess.run(
                [
                    "sandbox-exec",
                    "-p",
                    "(version 1)(allow default)(deny network-outbound)",
                    "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida",
                    "-A",
                    "-S" + str(Path(__file__).resolve()),
                    str(path / "sample.i64"),
                ],
                env=dict(
                    os.environ,
                    IDAUSR=str(path),
                    BD_RESTORE_CHILD=str(
                        Path(__file__).resolve().parents[2] / "python"
                    ),
                ),
                cwd=path,
                check=False,
                timeout=1800,
            )
            log = path / "results.log"
            if log.exists():
                print(log.read_text())
            proc.check_returncode()
            if not log.exists() or '"size"' not in log.read_text():
                raise RuntimeError("No restoration measurements")
