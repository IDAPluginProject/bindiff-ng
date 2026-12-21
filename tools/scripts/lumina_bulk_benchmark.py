"""Opt-in macOS benchmark. Run outside IDA with Python and the IDA executable path.

    python tools/scripts/lumina_bulk_benchmark.py "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"

Times generated names in a disposable IDB. Excludes analysis and GUI rendering.
"""

import shutil
import os
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import time
import traceback


def measure():
    import ida_auto
    import ida_name
    import idautils

    ida_auto.auto_wait()
    functions = [
        ea
        for ea in idautils.Functions()
        if ida_name.get_name(ea).lstrip("_").startswith("old")
    ]
    if len(functions) != 100000:
        raise RuntimeError(f"Expected 100000 functions, got {len(functions)}")

    from ida_plugin import lumina_bulk

    original = {ea: ida_name.get_name(ea) for ea in functions}
    for count in (3000, 30000, 100000):
        expected = {
            ea: f"reviewed_symbol_{k}" for k, ea in enumerate(functions[:count])
        }
        start = time.perf_counter()
        plan = lumina_bulk.preview(
            (ea, {"name": name}) for ea, name in expected.items()
        )
        preview = time.perf_counter()
        written = lumina_bulk.apply(plan)
        applied = time.perf_counter()
        if written != count or any(
            ida_name.get_name(ea) != name for ea, name in expected.items()
        ):
            raise RuntimeError("Imported names disagree with preview")
        start_undo = time.perf_counter()
        undone = lumina_bulk.undo()
        end = time.perf_counter()
        if undone != count or any(
            ida_name.get_name(ea) != original[ea] for ea in expected
        ):
            raise RuntimeError("Undo verification failed")
        yield json.dumps(
            dict(
                count=count,
                preview=preview - start,
                apply=applied - preview,
                undo=end - start_undo,
            )
        )


def child():
    import ida_loader
    import ida_nalt
    import ida_pro

    root = Path(os.environ["BINDIFF_BENCH_TMP"]).resolve()
    if (
        Path(__file__).resolve() != root / "child.py"
        or Path(ida_nalt.get_input_file_path()).resolve() != root / "sample.dylib"
        or Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)).resolve().parent != root
    ):
        raise RuntimeError("Refusing to modify a database outside the benchmark")
    sys.path.insert(0, os.environ["BINDIFF_PACKAGE_DIR"])
    try:
        (root / "results").write_text("\n".join(measure()))
    except Exception:
        (root / "results").write_text(traceback.format_exc())
        ida_pro.qexit(1)
    ida_pro.qexit(0)


def run(ida):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "sample.c").write_text(
            "".join(
                f"__attribute__((noinline)) int old{i}(int x) {{return x+{i};}}\n"
                for i in range(100000)
            )
        )
        subprocess.run(
            ["clang", "-dynamiclib", "sample.c", "-o", "sample.dylib"],
            cwd=root,
            check=True,
        )
        (root / "child.py").write_bytes(Path(__file__).read_bytes())
        profile = root / "profile"
        profile.mkdir()
        shutil.copyfile(Path.home() / ".idapro/ida.reg", profile / "ida.reg")
        env = dict(
            os.environ,
            IDAUSR=str(profile),
            BINDIFF_BENCH_TMP=str(root),
            BINDIFF_PACKAGE_DIR=str(Path(__file__).resolve().parents[2] / "python"),
            QT_QPA_PLATFORM="cocoa",
        )
        job = subprocess.run(
            [
                "sandbox-exec",
                "-p",
                "(version 1)(allow default)(deny network-outbound)",
                ida,
                "-A",
                "-c",
                "-Schild.py",
                str(root / "sample.dylib"),
            ],
            cwd=root,
            env=env,
            timeout=600,
        )
        print((root / "results").read_text(), flush=True)
        job.check_returncode()


if __name__ == "__main__":
    if "BINDIFF_BENCH_TMP" in os.environ:
        child()
    elif "idaapi" in sys.modules or len(sys.argv) != 2:
        raise SystemExit("Run outside IDA with a path to the IDA executable")
    else:
        run(sys.argv[1])
