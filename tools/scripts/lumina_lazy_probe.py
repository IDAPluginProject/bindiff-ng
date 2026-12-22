"""macOS IDA 9.4 GUI Names list and lazy import probe. Disposable fixture only."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import traceback


def child():
    import ida_idaapi
    import ida_auto
    import ida_kernwin
    import ida_pro
    import ida_loader
    import idautils
    import ida_name
    import ida_nalt
    from PySide6.QtCore import QTimer

    sys.path.insert(0, os.environ["LAZY_PACKAGE"])

    ida_auto.auto_wait()
    root = Path.cwd().resolve()
    assert root == Path(os.environ["LAZY_TEMP"]).resolve()
    assert (
        Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)).resolve()
        == root / "sample.i64"
    )
    assert Path(ida_nalt.get_input_file_path()).resolve() == root / "sample"
    report = {"version": ida_kernwin.get_kernel_version()}
    phase = os.environ["LAZY_PHASE"]

    def finish():
        Path("result.json").write_text(json.dumps(report))
        QTimer.singleShot(100, lambda: ida_pro.qexit(0))

    if phase == "hide":
        ea = next(
            ea for ea in idautils.Functions() if "original_0" in ida_name.get_name(ea)
        )
        Path("address").write_text(str(ea))
    else:
        ea = int(Path("address").read_text())

    def inspect(stage):
        name = ida_name.get_name(ea)
        assert ida_name.get_name_ea(ida_idaapi.BADADDR, name) == ea
        report[stage] = [name, ida_name.is_in_nlist(ea)]

    if phase == "hide":
        assert ida_name.set_name(ea, "visible_marker", ida_name.SN_NON_AUTO)
        inspect("visible")
        assert ida_name.set_name(
            ea, "deferred_marker", ida_name.SN_NON_AUTO | ida_name.SN_NOLIST
        )
        inspect("hidden")
        ida_name.rebuild_nlist()
        inspect("rebuilt")
        assert report["visible"][1] and not report["hidden"][1] and report["rebuilt"][1]
        assert ida_name.set_name(
            ea, "unrebuilt_marker", ida_name.SN_NON_AUTO | ida_name.SN_NOLIST
        )
        inspect("unrebuilt")
        assert ida_loader.save_database(str(root / "sample.i64"), 0)
        finish()
        return
    if phase == "reopen":
        inspect("reopened")
        assert not report["reopened"][1]
        assert ida_name.get_name(ea) == "unrebuilt_marker"
        assert ida_name.set_name(ea, "unrebuilt_marker", ida_name.SN_NON_AUTO)
        inspect("same_name")
        assert report["same_name"][1]
        assert ida_name.set_name(ea, "restored_marker", ida_name.SN_NON_AUTO)
        inspect("renamed")
        assert ida_name.is_in_nlist(ea)
    from types import SimpleNamespace
    from bindiff.lumina_batches import request
    from bindiff.lumina_store import Store
    from ida_plugin import lumina_batch_dialog as ui
    from ida_plugin.lumina_fresh import live_code

    store = Store(root / "reviews.sqlite")
    binary = ida_nalt.retrieve_input_file_sha256().hex()
    fixture = Path("fixture.json")
    if phase == "resume":
        addresses, original, reviews = json.loads(fixture.read_text())
    else:
        addresses = [
            a for a in idautils.Functions() if "original_" in ida_name.get_name(a)
        ][:2]
        # Include a reviewed function that has no row in the native Names list.
        assert ida_name.set_name(
            addresses[1], "not_listed", ida_name.SN_NOLIST | ida_name.SN_NON_AUTO
        )
        assert not ida_name.is_in_nlist(addresses[1])
        original = list(map(ida_name.get_name, addresses))
        reviews = []
        for i, a in enumerate(addresses):
            ctx = dict(
                binary=binary,
                peer_binary="b" * 64,
                address=hex(a),
                peer_address=hex(a),
                confidence=0.9,
                algorithm="fixture",
                code=live_code(a),
                source="IDA",
            )
            published = store.request(
                dict(ctx, action="publish", fields={"name": f"visited_{i}"})
            )
            reviews.append(
                dict(ctx, action="review", candidate=published["candidates"][0]["id"])
            )
            store.request(dict(reviews[-1], decision="accepted"))
        fixture.write_text(json.dumps([addresses, original, reviews]))
    db = SimpleNamespace(
        files=lambda: [SimpleNamespace(hash=binary)],
        matches=lambda: [SimpleNamespace(address_primary=a) for a in addresses],
    )
    ui.exchange = lambda body: request(store, body)
    dialog = ui.BatchDialog(None, SimpleNamespace(database=db), lambda: None)
    dialog.show()
    for field, box in dialog.fields.items():
        box.setChecked(field == "name")
    assert ida_kernwin.jumpto(ea)
    if phase == "reopen":
        dialog.load(False)

    def search_jump(i):
        dialog.search.setText(f"VISITED_{i}")
        while dialog.table.model().rowCount() != 1:
            yield
        index = dialog.table.model().index(0, 0)
        assert ida_name.get_name(addresses[i]) == original[i]
        dialog.table.doubleClicked.emit(index)
        while dialog.lazy and dialog.lazy.remaining == 2 - i:
            yield
        assert ida_name.get_name(addresses[i]) == f"visited_{i}", dialog.status.text()
        assert ida_name.is_in_nlist(addresses[i])

    def arm():
        dialog.load(False)
        while not dialog.isEnabled() or dialog.job is not None:
            yield
        assert dialog.arm_button.isEnabled(), dialog.status.text()
        dialog.arm_button.click()
        assert dialog.lazy.remaining == 2, dialog.status.text()

    def browse(close_parent=False):
        from PySide6.QtCore import QRect

        def capture(view, filename, width, height):
            output = os.environ.get("BD_SYMBOL_CAPTURES")
            if output:
                rect = view.rect().intersected(QRect(0, 0, width, height))
                assert view.grab(rect).save(str(Path(output) / filename))

        a, b = addresses
        count = ida_name.get_nlist_size()
        dialog.open_symbols()
        chooser = dialog.symbols
        chooser.source.setCurrentText("All")
        while chooser.loading:
            yield
        chooser.search.setText("VISITED_")
        yield
        assert {row.ea for row in chooser.model.rows} == {a, b}
        capture(chooser, "virtual.png", 960, 320)
        chooser.source.setCurrentText("Native")
        chooser.search.setText(original[0])
        yield
        assert [row.ea for row in chooser.model.rows] == [a]
        chooser.source.setCurrentText("Pending")
        chooser.search.setText(hex(b))
        yield
        assert [row.ea for row in chooser.model.rows] == [b]
        chooser.jump(chooser.table.model().index(0, 0))
        yield
        assert ida_kernwin.get_screen_ea() == b
        chooser.overlay_button.click()
        yield
        overlay = chooser.overlay
        view = overlay._view
        view.setColumnWidth(0, 360)
        delegate = overlay._delegate
        assert view.itemDelegateForColumn(0) is delegate
        model = view.model()
        root_index = view.rootIndex()
        for i in range(model.rowCount(root_index)):
            index = model.index(i, 0, root_index)
            if index.data() == original[0]:
                label = delegate.label(index)
                assert "visited_0" in label and original[0] in label
                report["overlay"] = label
                break
        else:
            raise ValueError("Missing original row")
        capture(view, "native.png", 640, 380)
        if close_parent:
            dialog.close()
        else:
            chooser.close()
        yield
        assert dialog.symbols is None
        if close_parent:
            assert not dialog.isVisible()
            dialog.show()
            yield
        assert view.itemDelegateForColumn(0) is not delegate
        assert ida_name.get_nlist_size() == count
        assert not ida_name.is_in_nlist(b)
        assert list(map(ida_name.get_name, addresses)) == original
        assert not ui.lumina_bulk.has_undo()
        report["browse"] = (
            "pending-only jump, native filter, teardown and names checked"
        )

    def verify():
        a, b = addresses
        if phase == "reopen":
            while not dialog.isEnabled() or dialog.job is not None:
                yield
            assert dialog.arm_button.isEnabled(), dialog.status.text()
            for i in range(3):
                yield from browse(close_parent=i == 1)
            dialog.arm_button.click()
            assert dialog.lazy.remaining == 2
            assert list(map(ida_name.get_name, addresses)) == original
            yield from search_jump(0)
            report["visit"] = dialog.status.text()
            assert ida_name.get_name(b) == original[1]
            dialog.stop_button.click()
            assert ida_loader.save_database(str(root / "sample.i64"), 0)
            return

        assert dialog.lazy is None and dialog.resume_button.isEnabled()
        assert ida_name.get_name(a) == "visited_0"
        dialog.resume_button.click()
        while not dialog.isEnabled() or dialog.job is not None:
            yield
        assert dialog.lazy.remaining == 1, dialog.status.text()
        report["resumed"] = dialog.status.text()
        yield from search_jump(1)
        assert ida_name.set_name(a, "manual_conflict", ida_name.SN_NON_AUTO)
        dialog.undo()
        while dialog.job is not None:
            yield
        report["blocked_undo"] = dialog.status.text()
        assert ida_name.get_name(a) == "manual_conflict"
        assert ida_name.get_name(b) == "visited_1"
        assert ida_name.set_name(a, "visited_0", ida_name.SN_NON_AUTO)
        dialog.undo()
        while dialog.job is not None:
            yield
        report["group_undo"] = dialog.status.text()
        assert list(map(ida_name.get_name, addresses)) == original
        assert not ui.lumina_bulk.has_undo()
        assert ida_kernwin.jumpto(ea)
        yield from arm()
        assert ida_kernwin.jumpto(a)
        while dialog.lazy and dialog.lazy.remaining == 2:
            yield
        assert ida_name.get_name(a) == "visited_0"
        assert ida_name.set_name(b, "manual_edit", ida_name.SN_NON_AUTO)
        assert ida_kernwin.jumpto(b)
        while dialog.lazy:
            yield
        report["protected"] = dialog.status.text()
        assert ida_name.get_name(b) == "manual_edit"
        dialog.undo()
        while dialog.job is not None:
            yield
        report["undo"] = dialog.status.text()
        assert (
            ida_name.get_name(a) == original[0]
            and ida_name.get_name(b) == "manual_edit"
        )

        dialog.load(False)
        while not dialog.isEnabled() or dialog.job is not None:
            yield
        assert dialog.arm_button.isEnabled(), dialog.status.text()
        dialog.arm_button.click()
        assert dialog.lazy.remaining == 2
        store.request(dict(reviews[0], decision="rejected"))
        assert ida_kernwin.jumpto(a)
        while dialog.lazy:
            yield
        report["revoked"] = dialog.status.text()
        assert "Review changed" in report["revoked"]
        assert (
            ida_name.get_name(a) == original[0]
            and ida_name.get_name(b) == "manual_edit"
        )
        assert not ui.lumina_bulk.pending() and not ui.lumina_bulk.has_undo()

    steps = verify()
    timer = QTimer(dialog)
    attempts = iter(range(200))

    def tick():
        try:
            assert next(attempts, None) is not None, dialog.status.text()
            next(steps)
            return
        except StopIteration:
            pass
        except Exception:
            report["error"] = traceback.format_exc()
        timer.stop()
        dialog.close()
        finish()

    timer.timeout.connect(tick)
    timer.start(100)
    globals()["probe_objects"] = timer, dialog, tick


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
                    f"int original_{i}(int x){{return x+{i};}}\n" for i in range(8)
                )
            ).encode(),
            cwd=root,
            check=True,
        )
        for phase in ("hide", "reopen", "resume"):
            env = dict(
                os.environ,
                IDAUSR=str(root),
                LAZY_TEMP=str(root),
                LAZY_PHASE=phase,
                LAZY_PACKAGE=str(Path(__file__).resolve().parents[2] / "python"),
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
                    str(root / ("sample" if phase == "hide" else "sample.i64")),
                ],
                cwd=root,
                env=env,
                timeout=120,
                stdout=subprocess.DEVNULL,
            )
            result = root / "result.json"
            if not result.exists():
                raise RuntimeError(
                    (proc.returncode, (root / "log").read_text()[-1400:])
                )
            data = json.loads(result.read_text())
            print(phase, proc.returncode, data, flush=True)
            assert "error" not in data and proc.returncode == 0
            result.unlink()


if __name__ == "__main__":
    if os.getenv("LAZY_PHASE"):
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
                from PySide6.QtCore import QTimer

                QTimer.singleShot(100, lambda: ida_pro.qexit(1))
            return -1

        handle = ida_kernwin.register_timer(2500, ready)
    else:
        run()
