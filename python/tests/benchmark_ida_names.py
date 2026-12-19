"""Opt-in macOS benchmark. Run outside IDA with Python and the IDA executable path.

    python python/tests/benchmark_ida_names.py "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"

Measures bare renames and the names-only plugin handler on synthetic matches.
The handler includes selection lookup, preview, IDA writes, SQLite updates and
ledger recording. Excludes export, opening, UI redraw and explicit save.
"""
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback


def measure():
    import ida_auto
    import ida_name
    import idautils
    from ida_plugin.porting import SymbolPort, apply_symbol_ports

    ida_auto.auto_wait()
    functions = [ea for ea in idautils.Functions()
                 if ida_name.get_name(ea).lstrip("_").startswith("old")]
    if len(functions) != 3000:
        raise RuntimeError(f"Expected 3000 functions, got {len(functions)}")
    for i in range(3):
        ports = [SymbolPort(address=ea, old_name=ida_name.get_name(ea),
                            new_name=f"bench{i}_{k}", match_id=k)
                 for k, ea in enumerate(functions)]
        start = time.perf_counter()
        result = apply_symbol_ports(ports)
        elapsed = time.perf_counter() - start
        ida_auto.auto_wait()
        if result.applied != len(ports) or any(
                ida_name.get_name(p.address) != p.new_name for p in ports):
            raise RuntimeError(f"Only {result.applied} renames reported successful")
        yield f"Pass {i + 1}: {result.applied} verified names in {elapsed * 1000:.2f} ms"


    from ida_plugin.bindiff_plugin import BinDiffPlugin

    plugin = BinDiffPlugin()
    for i in range(3):
        path = Path(__file__).with_name(f"pass{i}.BinDiff")
        expected = {ea: f"action{i}_{k}" for k, ea in enumerate(functions)}
        with sqlite3.connect(path) as db:
            db.executescript("""
                CREATE TABLE file (id INT, filename TEXT, exefilename TEXT, hash TEXT,
                    functions INT, libfunctions INT, calls INT, basicblocks INT,
                    libbasicblocks INT, edges INT, libedges INT, instructions INT,
                    libinstructions INT);
                CREATE TABLE metadata (version TEXT, file1 INT, file2 INT,
                    description TEXT, created DATE, modified DATE, similarity REAL, confidence REAL);
                CREATE TABLE functionalgorithm (id INT, name TEXT);
                INSERT INTO functionalgorithm VALUES (1, 'function: hash matching');
                CREATE TABLE function (id INT PRIMARY KEY, address1 INT, name1 TEXT,
                    address2 INT, name2 TEXT, similarity REAL, confidence REAL, flags INT,
                    algorithm INT, evaluate INT, commentsported INT, basicblocks INT,
                    edges INT, instructions INT);
            """)
            db.executemany("INSERT INTO function VALUES (?, ?, ?, ?, ?, 1,1,0,1,0,0,1,0,2)",
                           ((k, ea, ida_name.get_name(ea), ea, name)
                            for k, (ea, name) in enumerate(expected.items(), 1)))
        db.close()
        plugin.session.open_result(str(path))
        plugin.session.set_selection(range(1, len(functions) + 1))
        start = time.perf_counter()
        plugin._port_names_only()
        elapsed = time.perf_counter() - start
        ida_auto.auto_wait()
        ledger = {entry.address: entry.new_name for entry in plugin.session.ledger
                  if entry.reversible and not entry.comments_written}
        stored = {m.address_primary: m.name_primary for m in plugin.controller.database
                  if m.comments_ported}
        if stored != expected or ledger != expected or any(
                ida_name.get_name(ea) != name for ea, name in expected.items()):
            raise RuntimeError("IDB, result database or ledger disagrees with planned names")
        plugin.session.close_result()
        yield f"Names-only pass {i + 1}: {len(stored)} verified in {elapsed * 1000:.2f} ms"


def child():
    import ida_loader
    import ida_nalt
    import ida_pro

    root = Path(os.environ["BINDIFF_BENCH_TMP"]).resolve()
    if (Path(__file__).resolve() != root / "child.py"
            or Path(ida_nalt.get_input_file_path()).resolve() != root / "sample.dylib"
            or Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)).resolve().parent != root):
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
        (root / "sample.c").write_text("".join(
            f"__attribute__((noinline)) int old{i}(int x) {{return x+{i};}}\n"
            for i in range(3000)))
        subprocess.run(["clang", "-dynamiclib", "sample.c", "-o", "sample.dylib"],
                       cwd=root, check=True)
        (root / "child.py").write_bytes(Path(__file__).read_bytes())
        env = dict(os.environ, BINDIFF_BENCH_TMP=str(root),
                   BINDIFF_PACKAGE_DIR=str(Path(__file__).resolve().parents[1]),
                   QT_QPA_PLATFORM="cocoa")
        job = subprocess.run([ida, "-A", "-c", "-Schild.py", str(root / "sample.dylib")],
                             cwd=root, env=env, timeout=180)
        print((root / "results").read_text())
        job.check_returncode()


if __name__ == "__main__":
    if "BINDIFF_BENCH_TMP" in os.environ:
        child()
    elif "idaapi" in sys.modules or len(sys.argv) != 2:
        raise SystemExit("Run outside IDA with a path to the IDA executable")
    else:
        run(sys.argv[1])
