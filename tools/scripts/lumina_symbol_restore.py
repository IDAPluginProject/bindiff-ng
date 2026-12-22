"""Run on a disposable copy of a symbol-bearing IDB with IDA 9.4 on macOS.

Usage: python3 tools/scripts/lumina_symbol_restore.py library.i64 [--cancel] [--profile]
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


def cancel_probe(plan):
    """Queue a GUI click 5 ms into a write slice after at least 1024 changes."""
    import ida_name
    from PySide6.QtCore import QEventLoop, QTimer, Qt
    from ida_plugin import lumina_bulk as bulk
    from ida_plugin.lumina_batch_dialog import BatchDialog

    dialog = BatchDialog(None, None, lambda: None)
    loop = QEventLoop()
    click = QTimer(dialog)
    click.setSingleShot(True)
    click.setTimerType(Qt.TimerType.PreciseTimer)
    times = {}

    def dispatch():
        times["dispatch"] = perf_counter()
        dialog.cancel_button.click()

    def observe():
        for phase, count, total in bulk.steps(plan, lambda: dialog.cancelled):
            if phase == "Rolling back" and "rollback" not in times:
                times["rollback"] = perf_counter()
                times["writes"] = total
            yield phase, count, total
            if phase == "Importing" and count >= 1024 and not times:
                times["due"] = perf_counter() + 0.005
                click.start(5)

    def finished():
        if dialog.job is None:
            times["done"] = perf_counter()
            loop.quit()

    click.timeout.connect(dispatch)
    dialog.timer.timeout.connect(finished)
    dialog.show()
    dialog.start(observe())
    loop.exec()
    message = dialog.status.text()
    dialog.close()
    if message != "Cancelled." or bulk.pending():
        raise RuntimeError(f"Unexpected cancellation result: {message}")
    if any(ida_name.get_name(c.address) != c.before for c in plan):
        raise RuntimeError("Cancellation failed to restore names")
    print(
        json.dumps(
            dict(
                size=len(plan),
                writes=times["writes"],
                dispatch_lag_ms=1000 * (times["dispatch"] - times["due"]),
                click_to_rollback_ms=1000 * (times["rollback"] - times["dispatch"]),
                rollback_ms=1000 * (times["done"] - times["rollback"]),
                due_to_done_ms=1000 * (times["done"] - times["due"]),
            )
        ),
        flush=True,
    )


def timed(operation, profile):
    import ida_name

    original = ida_name.set_name
    elapsed = 0.0
    calls = 0

    def record(*args, **kwargs):
        nonlocal elapsed, calls
        start = perf_counter()
        result = original(*args, **kwargs)
        elapsed += perf_counter() - start
        calls += 1
        return result

    if profile:
        ida_name.set_name = record
    try:
        start = perf_counter()
        count = operation()
        duration = perf_counter() - start
    finally:
        if profile:
            ida_name.set_name = original
    return (
        count,
        duration,
        dict(set_name=elapsed, calls=calls, other=duration - elapsed),
    )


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
    if os.environ.get("BD_CANCEL"):
        if len(names) < 2048:
            raise ValueError("Cancellation requires at least 2048 names")
        cancel_probe(bulk.preview((ea, {"name": name}) for ea, name in names.items()))
    profile = bool(os.environ.get("BD_PROFILE"))
    for size in sorted({n for n in (3000, 30000, len(names)) if 0 < n <= len(names)}):
        sample = list(names.items())[:size]
        start = perf_counter()
        plan = bulk.preview((ea, {"name": name}) for ea, name in sample)
        mid = perf_counter()
        count, elapsed, writes = timed(lambda: bulk.apply(plan), profile)
        if count != size or any(ida_name.get_name(ea) != name for ea, name in sample):
            raise ValueError("Name restoration failed")
        undone, undo, restores = timed(bulk.undo, profile)
        if undone != size or any(
            ida_name.get_name(ea) != f"masked_symbol_{i}"
            for i, (ea, _) in enumerate(sample)
        ):
            raise ValueError("Undo failed")
        print(
            json.dumps(
                dict(
                    size=size,
                    preview=mid - start,
                    apply=elapsed,
                    undo=undo,
                    **(dict(import_cost=writes, undo_cost=restores) if profile else {}),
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
        import argparse

        parser = argparse.ArgumentParser()
        parser.add_argument("database")
        parser.add_argument("--cancel", action="store_true")
        parser.add_argument("--profile", action="store_true")
        args = parser.parse_args()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            shutil.copyfile(args.database, path / "sample.i64")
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
                    BD_CANCEL="1" if args.cancel else "",
                    BD_PROFILE="1" if args.profile else "",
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
