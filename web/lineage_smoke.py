"""Trace a function both ways in Chrome and verify a reviewed gap."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from bindiff.server import BinDiffService, make_server
from bindiff.web_review import review_request
from bindiff.web_workspaces import workspaces


def exercise(cache, page):
    service = BinDiffService(cache)
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "insider"
    gcc, lcc = ((fixture / f"insider_{c}.BinExport").read_bytes() for c in ("gcc", "lcc"))
    workspaces(service, dict(action="create", name="Builds"))
    ids = []
    # Duplicate the functions with distinct export IDs using an unknown protobuf field.
    for label, data in zip("ABCD", (gcc, lcc, gcc + b"\xf8\x7f\x01", lcc + b"\xf8\x7f\x01")):
        ids.append(service.upload(data))
        workspaces(service, dict(action="add", name="Builds", label=label, id=ids[-1]))
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(10000)
    with make_server(service, workbench=True) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            page.get_by_role("button", name="Workspaces", exact=True).click()
            page.get_by_label("Primary B", exact=True).check()
            page.get_by_label("Secondary A", exact=True).check()
            page.get_by_role("button", name="Compare versions").click()
            page.get_by_label("Search matches").fill("_xor")
            page.get_by_role("button", name="Lineage", exact=True).click()
            dialog = page.get_by_role("dialog", name="Function lineage")
            trace = dialog.get_by_role("button", name="Trace function")
            with page.expect_response("**/api/lineage") as response:
                trace.press("Enter")
            rows = response.value.json()["versions"]
            expect(dialog.get_by_role("listitem")).to_have_count(4)
            expect(dialog.get_by_role("listitem").last).to_contain_text("_xor")
            review_request(service, dict(primary=ids[1], secondary=ids[2], action="remove",
                                         match=rows[2]["match"], revision=0))
            trace.click()
            expect(dialog.get_by_text("No adjacent match")).to_be_visible()
            expect(dialog.get_by_text("Unknown beyond gap")).to_be_visible()
            dialog.get_by_role("button", name="View selected match").click()
            expect(dialog).to_be_hidden()
            expect(page.locator('[role=option][aria-selected=true]')).to_contain_text("_xor")
            assert not errors, errors
            print("4 versions, reverse selection, reviewed gap, selection restored")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory, sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.executable)
        try:
            exercise(Path(directory), browser.new_page())
        finally:
            browser.close()
