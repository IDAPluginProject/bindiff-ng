"""Opt-in Chrome ↔ IDA integration test with a disposable Insider database.

Run from the repository root with PYTHONPATH=python python web/ida_smoke.py
--ida /path/to/ida --executable /path/to/chrome. Uses the installed IDA
profile and an already-built browser bundle. IDA 9 converts the old IDB first.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from bindiff.server import BinDiffService, make_server

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "insider"

# A timer lets IDA's UI process real jumps while the browser is running.
DRIVER = """
import sys, time, traceback
from pathlib import Path
import ida_auto, ida_kernwin, ida_pro, ida_funcs
sys.path.insert(0, {python!r})
proof = Path({proof!r})
try:
    from ida_plugin.browser_sync import BrowserSync
    ida_auto.auto_wait()
    ida_kernwin.jumpto({second})
    sync = BrowserSync({port})
    deadline = time.monotonic() + 35
    def finish():
        sync.stop()
        ida_pro.qexit(0)
        return False

    def monitor():
        if proof.with_suffix('.done').exists() or time.monotonic() > deadline:
            # IDA holds its timer lock during callbacks. Stop the other timer later.
            ida_kernwin.execute_ui_requests((finish,))
            return -1
        func = ida_funcs.get_func(ida_kernwin.get_screen_ea())
        if func and func.start_ea == {first} and not proof.exists():
            proof.write_text(hex(func.start_ea))
            ida_kernwin.jumpto({second})
        return 150
    timer = ida_kernwin.register_timer(150, monitor)
except Exception:
    proof.write_text(traceback.format_exc())
    ida_pro.qexit(1)
"""


def exercise(page, port, ida, tmp):
    page.goto(f"http://127.0.0.1:{port}/")
    page.locator("#primary").set_input_files(FIXTURE / "insider_gcc.BinExport")
    page.locator("#secondary").set_input_files(FIXTURE / "insider_lcc.BinExport")
    page.get_by_label("Matching settings").click()
    page.get_by_label("Matching preset").select_option(label="Experimental")
    page.get_by_role("button", name="Apply", exact=True).click()
    with page.expect_response("**/api/compare") as response:
        page.get_by_role("button", name="Compare", exact=True).click()
    result = response.value.json()
    assert result.get("config_id"), result.get("error")
    matches = {m["name_primary"]: m for m in result["matches"]}
    first, second = matches["_main"], matches["__getmainargs"]
    search = page.get_by_label("Search matches")
    search.fill(first["address_primary"])
    page.locator(f"#match-{first['id']}").click()
    # Start from a call edge and follow it into the IDB. The return jump
    # must also re-center the open graph, even through a restrictive filter.
    page.get_by_role("button", name="Call graph", exact=True).click()
    calls = page.get_by_role("dialog", name="Call graph")
    edge = calls.locator(".call-row").filter(has_text="0x4030a0").first
    edge.locator(".call-pair").click()
    first = next(m for m in result["matches"] if m["address_primary"] == "0x4030a0")
    expect(calls.locator(".call-center")).to_contain_text(first["address_primary"])
    calls.get_by_label("Close call graph").click()
    search.fill(first["address_primary"])
    page.get_by_role("button", name="Sync IDA").click()
    page.get_by_role("button", name="Call graph", exact=True).click()
    proof = tmp / "observed.txt"
    driver = tmp / "drive.py"
    driver.write_text(DRIVER.format(python=str(ROOT / "python"), proof=str(proof),
                                    port=port, first=int(first["address_primary"], 16),
                                    second=int(second["address_primary"], 16)))
    db = tmp / "test.i64"
    with subprocess.Popen([ida, "-A", f"-S{driver}", db], cwd=tmp) as process:
        try:
            expect(page.locator(f"#match-{second['id']}")).to_have_attribute(
                "aria-selected", "true", timeout=60000)
            expect(calls.locator(".call-center")).to_contain_text(second["address_primary"])
            calls.get_by_label("Close call graph").click()
            expect(search).to_have_value("")
            expect(page.locator(".cfg-node").first).to_be_visible()
            assert proof.read_text() == first["address_primary"]
            print("Chrome → IDA", proof.read_text(), "IDA → Chrome", second["address_primary"])
        finally:
            proof.with_suffix(".done").touch()
            try:
                process.wait(timeout=25)
            except subprocess.TimeoutExpired:
                process.kill()
            if proof.exists():
                print(proof.read_text())
    assert process.returncode == 0, process.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ida", required=True, type=Path)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        src = shutil.copyfile(FIXTURE / "insider_gcc.idb", tmp / "test.idb")
        convert = tmp / "convert.py"
        convert.write_text("import ida_pro\nida_pro.qexit(0)\n")
        subprocess.run([args.ida, "-A", f"-S{convert}", src], cwd=tmp, check=True, timeout=90)
        assert (tmp / "test.i64").exists(), "IDA 9 database conversion failed"
        with make_server(BinDiffService(tmp), workbench=True) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                with sync_playwright() as pw:
                    browser = pw.chromium.launch(executable_path=args.executable)
                    exercise(browser.new_page(), server.server_port, args.ida, tmp)
                    browser.close()
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
