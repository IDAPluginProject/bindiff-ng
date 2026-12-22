"""Run on a disposable copy of a symbol-bearing IDB with IDA 9.4 on macOS.

Usage: python3 tools/scripts/lumina_symbol_restore.py library.i64 [--cancel] [--profile | --lazy | --defer-list | --symbols]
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


def deferred_probe(names):
    """Raw IDA visibility experiment. This deliberately bypasses import and undo."""
    import ida_name

    if not names:
        raise ValueError("No names to test")

    def listed():
        return {ida_name.get_nlist_ea(i) for i in range(ida_name.get_nlist_size())}

    original = listed()
    if not original.issuperset(names):
        raise ValueError("Masked names missing from the Names list")
    flags = ida_name.SN_CHECK | ida_name.SN_NON_AUTO | ida_name.SN_NOLIST
    start = perf_counter()
    for ea, name in names.items():
        if not ida_name.set_name(ea, name, flags):
            raise ValueError(f"Cannot restore name at {ea:#x}")
    writes = perf_counter() - start
    hidden = len(names.keys() - listed())
    print(
        json.dumps(
            dict(
                size=len(names),
                original=len(original),
                hidden=hidden,
                raw_writes=writes,
            )
        ),
        flush=True,
    )
    start = perf_counter()
    ida_name.rebuild_nlist()
    rebuild = perf_counter() - start
    final = listed()
    wrong = sum(ida_name.get_name(ea) != name for ea, name in names.items())
    print(
        json.dumps(
            dict(
                rebuild=rebuild,
                total=writes + rebuild,
                final=len(final),
                missing=len(original - final),
                extra=len(final - original),
                wrong=wrong,
            )
        ),
        flush=True,
    )
    if wrong or original != final:
        raise ValueError("Rebuild failed to preserve names or list membership")


def symbols_probe(names):
    """Measure synchronous index and search, plus visible native widget paints."""
    import ida_name
    import ida_kernwin
    from PySide6.QtCore import QRect, QEventLoop, QTimer
    from ida_plugin.lumina_overlay import NamesOverlay
    from ida_plugin.lumina_symbols import SymbolIndex

    start = perf_counter()
    index = SymbolIndex(names)
    staged = perf_counter()
    count = ida_name.get_nlist_size()
    ready = perf_counter()
    for i in range(count):
        index.add(ida_name.get_nlist_ea(i), ida_name.get_nlist_name(i))
    loaded = perf_counter()
    ea, pending = next(reversed(names.items()))
    search = {}
    for label, query, source in [
        ("address", hex(ea), "All"),
        ("alias", pending.swapcase(), "All"),
        ("current", index.native[ea], "Native"),
        ("absent", "!missing!", "All"),
    ]:
        begin = perf_counter()
        rows = index.search(query, source)
        search[label] = perf_counter() - begin
        expected = [] if label == "absent" else [ea]
        if [row.ea for row in rows if label == "absent" or row.ea == ea] != expected:
            raise ValueError(f"Wrong result for {label}")
    print(
        json.dumps(
            dict(
                size=len(names),
                native=count,
                stage=staged - start,
                list_init=ready - staged,
                enumerate=loaded - ready,
                search=search,
            )
        ),
        flush=True,
    )

    def settle():
        loop = QEventLoop()
        QTimer.singleShot(300, loop.quit)
        loop.exec()

    def paint(view):
        rect = view.rect().intersected(QRect(0, 0, 640, 380))
        view.grab(rect)
        start = perf_counter()
        for _ in range(10):
            if view.grab(rect).isNull():
                raise ValueError("Cannot capture native chooser")
        return (perf_counter() - start) / 10

    widget = ida_kernwin.open_names_window(ea)
    ida_kernwin.activate_widget(widget, True)
    settle()
    view = ida_kernwin.PluginForm.TWidgetToPyQtWidget(widget)
    view.setColumnWidth(0, 360)
    baseline = []
    painted = []
    seen = set()

    def lookup(address):
        if address in names:
            seen.add(address)
        return names.get(address)

    overlay = NamesOverlay(lookup)
    previous = view.itemDelegateForColumn(0)
    for _ in range(3):
        baseline.append(paint(view))
        try:
            overlay.show()
            settle()
            seen.clear()
            painted.append(paint(view))
            if not seen:
                raise ValueError("No pending names painted")
        finally:
            overlay.close()
        settle()
        if view.itemDelegateForColumn(0) is not previous:
            raise ValueError("Native delegate not restored")
    if count != ida_name.get_nlist_size() or any(
        ida_name.get_name(a) != f"masked_symbol_{i}" for i, a in enumerate(names)
    ):
        raise ValueError("Native list or fixture changed")
    print(
        json.dumps(
            dict(normal_grab=baseline, overlay_grab=painted, visible_pending=len(seen))
        ),
        flush=True,
    )


def lazy_probe(names):
    """Visit an increasing prefix of one plan without a remote review service."""
    import ida_name
    import ida_nalt
    from ida_plugin import lumina_bulk as bulk
    from ida_plugin.lumina_lazy import LazyNames

    if len(names) < 500:
        raise ValueError("Lazy probe requires at least 500 names")
    digest = ida_nalt.retrieve_input_file_sha256()

    def verify(ea):
        # The source is this same build, not a live review or a different IDB.
        if ea not in names or ida_nalt.retrieve_input_file_sha256() != digest:
            raise ValueError("Wrong symbol fixture")

    def check(count):
        for i, (ea, name) in enumerate(names.items()):
            expected = name if i < count else f"masked_symbol_{i}"
            if ida_name.get_name(ea) != expected:
                raise ValueError(f"Unexpected name at {ea:#x}")
            if not ida_name.is_in_nlist(ea):
                raise ValueError(f"Missing Names entry at {ea:#x}")

    start = perf_counter()
    plan = bulk.preview((ea, {"name": name}) for ea, name in names.items())
    mid = perf_counter()
    candidates = {
        c.address: dict(address=hex(c.address), fields={"name": c.after}) for c in plan
    }
    lazy = LazyNames(plan, verify, candidates=candidates)
    staged = perf_counter()
    check(0)
    target = plan[-1]
    search = {}
    for label, query in [
        ("address", hex(target.address)),
        ("name", target.after.swapcase()),
        ("absent", "!missing!"),
    ]:
        start_search = perf_counter()
        results = lazy.search(query)
        search[label] = perf_counter() - start_search
        if (label == "absent" and results) or (
            label != "absent" and target not in results
        ):
            raise ValueError(f"Unexpected search results for {label}")
    check(0)
    previous = 0
    elapsed = 0.0
    visits = {}
    for count in (1, 100, 500):
        start_visit = perf_counter()
        for change in plan[previous:count]:
            if not lazy.visit(change.address):
                raise ValueError(f"Visit failed at {change.address:#x}")
        elapsed += perf_counter() - start_visit
        visits[count] = elapsed
        if lazy.remaining != len(names) - count or lazy.visit(plan[0].address):
            raise ValueError("Unexpected pending count or duplicate visit")
        check(count)
        previous = count
        if count == 100:
            lazy.stop()
            resume_start = perf_counter()
            lazy = LazyNames.resume(verify)
            resumed = perf_counter() - resume_start
            if lazy.remaining != len(names) - count or lazy.visit(plan[0].address):
                raise ValueError("Visited names returned after resume")
    lazy.stop()
    start_undo = perf_counter()
    if bulk.undo() != previous:
        raise ValueError("Grouped lazy undo failed")
    undo = perf_counter() - start_undo
    LazyNames.discard()
    check(0)
    if bulk.pending():
        raise ValueError("Unexpected recovery journal")
    print(
        json.dumps(
            dict(
                size=len(names),
                preview=mid - start,
                stage=staged - mid,
                search=search,
                resume=resumed,
                cumulative_visits=visits,
                undo=undo,
            )
        ),
        flush=True,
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
    if os.environ.get("BD_SYMBOLS"):
        return symbols_probe(names)
    if os.environ.get("BD_DEFER_LIST"):
        return deferred_probe(names)
    if os.environ.get("BD_LAZY"):
        return lazy_probe(names)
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
        import ida_kernwin
        import ida_nalt

        def ready():
            if not ida_nalt.get_input_file_path():
                return 500
            status = 0
            with (Path(os.environ["IDAUSR"]) / "results.log").open("w") as output:
                with redirect_stdout(output), redirect_stderr(output):
                    try:
                        measure()
                    except Exception:
                        traceback.print_exc()
                        status = 1
            from PySide6.QtCore import QTimer

            QTimer.singleShot(200, lambda: ida_pro.qexit(status))
            return -1

        timer = ida_kernwin.register_timer(500, ready)
    elif "idaapi" not in sys.modules:
        import argparse

        parser = argparse.ArgumentParser()
        parser.add_argument("database")
        parser.add_argument("--cancel", action="store_true")
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument("--symbols", action="store_true")
        modes.add_argument("--profile", action="store_true")
        modes.add_argument(
            "--lazy",
            action="store_true",
            help="measure lazy visits instead of eager imports",
        )
        modes.add_argument(
            "--defer-list",
            action="store_true",
            help="try raw SN_NOLIST writes and a single Names list rebuild",
        )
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
                    BD_DEFER_LIST="1" if args.defer_list else "",
                    BD_LAZY="1" if args.lazy else "",
                    BD_SYMBOLS="1" if args.symbols else "",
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
