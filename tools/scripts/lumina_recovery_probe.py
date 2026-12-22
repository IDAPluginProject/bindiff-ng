"""macOS IDA 9.4 GUI cancellation and interrupted import probe. Disposable fixture only."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import traceback


def child():
    import ida_auto
    import ida_kernwin
    import ida_pro
    import ida_loader
    import idautils
    import ida_name
    import ida_nalt
    from PySide6.QtCore import QTimer

    sys.path.insert(0, os.environ["BULK_PACKAGE"])
    from ida_plugin import lumina_bulk as bulk
    from ida_plugin.lumina_batch_dialog import BatchDialog

    ida_auto.auto_wait()
    root = Path.cwd().resolve()
    assert root == Path(os.environ["BULK_TEMP"]).resolve()
    assert (
        Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)).resolve()
        == root / "sample.i64"
    )
    assert Path(ida_nalt.get_input_file_path()).resolve() == root / "sample"
    functions = [
        ea
        for ea in idautils.Functions()
        if ida_name.get_name(ea).lstrip("_").startswith(("original_", "bulk_marker_"))
    ]
    assert len(functions) == 600

    def names():
        return [ida_name.get_name(ea) for ea in functions]

    original = names()
    proposed = [f"bulk_marker_{i}" for i in range(len(functions))]

    def partial():
        return names() == proposed[: bulk.CHUNK] + original[bulk.CHUNK :]

    report = {"version": ida_kernwin.get_kernel_version()}

    def finish():
        Path("result.json").write_text(json.dumps(report))
        QTimer.singleShot(100, lambda: ida_pro.qexit(0))

    ea = functions[bulk.CHUNK]
    if os.environ["BULK_PHASE"] == "recover":
        assert bulk._read(ea, "type")[0] == json.loads(Path("canonical").read_text())
        report["before"] = original[0]
        assert original[: bulk.CHUNK] == proposed[: bulk.CHUNK] and bulk.pending()
        expected = json.loads(Path("original").read_text())
        assert original[bulk.CHUNK :] == expected[bulk.CHUNK :]
        report["restored"] = bulk.recover()
        assert bulk._read(ea, "type")[0] == Path("prior_type").read_text()
        report["after"] = names()[0]
        assert names() == expected and not bulk.pending()
        finish()
        return
    Path("original").write_text(json.dumps(original))
    plan = bulk.preview(
        (ea, dict(name=value)) for ea, value in zip(functions, proposed)
    )
    dialog = BatchDialog(None, None, lambda: None)
    dialog.show()
    dialog.start(bulk.steps(plan, lambda: dialog.cancelled))
    timer = QTimer(dialog)

    def check():
        try:
            if dialog.job:
                if (
                    ida_name.get_name(functions[0]) == proposed[0]
                    and not dialog.cancelled
                ):
                    current = names()
                    written = sum(a == b for a, b in zip(current, proposed))
                    assert 0 < written < len(current)
                    assert current == proposed[:written] + original[written:]
                    report["cancel_count"] = written
                    dialog.cancel_button.click()
                    report["clicked"] = True
                return
            timer.stop()
            report["status"] = dialog.status.text()
            assert report["clicked"] and "Cancelled" in report["status"]
            assert names() == original and not bulk.pending()
            dialog.close()
            Path("prior_type").write_text(bulk._read(ea, "type")[0])
            declaration = "int donor(int value)"
            mixed = bulk.preview(
                [(a, dict(name=v)) for a, v in zip(functions[:bulk.CHUNK], proposed)]
                + [(ea, dict(type=declaration))]
            )
            write = bulk._write

            def checkpoint(change, restore):
                write(change, restore)
                if change.field != "type":
                    return
                assert bulk.pending() and partial()
                canonical = bulk._read(ea, "type")[0]
                assert canonical and canonical != declaration
                Path("canonical").write_text(json.dumps(canonical))
                report["canonical"] = canonical
                report["checkpoint_count"] = bulk.CHUNK + 1
                assert ida_loader.save_database(str(root / "sample.i64"), 0)
                Path("partial.json").write_text(json.dumps(report))
                os._exit(73)

            bulk._write = checkpoint
            bulk.apply(mixed)
        except Exception:
            timer.stop()
            report["error"] = traceback.format_exc()
            finish()

    timer.timeout.connect(check)
    timer.start(0)
    globals()["probe_objects"] = dialog, timer, check


def run():
    ida = "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        shutil.copy(Path.home() / ".idapro/ida.reg", root)
        subprocess.run(
            ["clang", "-x", "c", "-", "-o", "sample"],
            input=(
                "int main(void){return 0;}\n"
                + "".join(
                    f"int original_{i}(int x){{return x+{i};}}\n" for i in range(600)
                )
            ).encode(),
            cwd=root,
            check=True,
        )
        for phase in ("interrupt", "recover"):
            env = dict(
                os.environ,
                IDAUSR=str(root),
                BULK_TEMP=str(root),
                BULK_PHASE=phase,
                BULK_PACKAGE=str(Path(__file__).resolve().parents[2] / "python"),
            )
            proc = subprocess.run(
                [
                    "sandbox-exec",
                    "-p",
                    "(version 1)(allow default)(deny network-outbound)",
                    ida,
                    "-A",
                    "-L" + str(root / "log"),
                    "-S" + str(Path(__file__).resolve()),
                    str(root / ("sample" if phase == "interrupt" else "sample.i64")),
                ],
                cwd=root,
                env=env,
                timeout=120,
                stdout=subprocess.DEVNULL,
            )
            result = root / ("partial.json" if proc.returncode == 73 else "result.json")
            if not result.exists():
                raise RuntimeError((root / "log").read_text()[-1400:])
            data = json.loads(result.read_text())
            print(phase, proc.returncode, data, flush=True)
            assert "error" not in data and proc.returncode == (
                73 if phase == "interrupt" else 0
            )
            if phase == "interrupt":
                # Reopen the explicit checkpoint, not abandoned unpacked work files.
                archive = root / "abandoned"
                archive.mkdir()
                for f in root.glob("sample.*"):
                    if f.suffix != ".i64":
                        f.rename(archive / f.name)


if __name__ == "__main__":
    if os.getenv("BULK_PHASE"):
        import ida_kernwin

        def ready():
            import ida_nalt
            if not ida_nalt.get_input_file_path():
                return 500
            try:
                child()
            except Exception:
                import ida_pro

                Path("result.json").write_text(
                    json.dumps(dict(error=traceback.format_exc()))
                )
                ida_pro.qexit(1)
            return -1

        handle = ida_kernwin.register_timer(2500, ready)
    else:
        run()
