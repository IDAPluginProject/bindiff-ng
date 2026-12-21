"""Exercise review history, unmatched searches and code previews in Chrome."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from bindiff.server import BinDiffService, make_server


def exercise(page, url):
    fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "insider"
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(10000)
    page.goto(url)
    page.locator("#primary").set_input_files(fixtures / "insider_gcc.BinExport")
    page.locator("#secondary").set_input_files(fixtures / "insider_lcc.BinExport")

    def click(name):
        page.get_by_role("button", name=name, exact=name != "Reopen last comparison").click()

    def change(name):
        with page.expect_response("**/api/compare") as response:
            click(name)
        return response.value.json()["matches"]

    original = change("Compare")
    row = next(m for m in original if m["name_secondary"] == "_xor")
    page.get_by_label("Search matches").fill("_xor")
    page.locator('[role="option"]').filter(has_text="_xor").first.click()
    click("Review & unmatched")
    confirmed = change("Confirm match")
    assert next(m for m in confirmed if m["id"] == row["id"])["algorithm"] == "function: manual"
    assert len(change("Remove match")) == len(original) - 1
    for side in ("primary", "secondary"):
        address = row["address_" + side]
        page.get_by_label("Search unmatched " + side).fill(address)
        page.get_by_label(side.title() + " candidates").select_option(address)
        click(side.title() + " flow graph")
        graph = page.get_by_label(side.title() + " control flow")
        expect(graph.locator(".cfg-node").first).to_be_visible()
        graph.get_by_label("Graph font").select_option("Consolas")
        expect(graph.locator("svg").first).to_have_css("font-family", "Consolas, monospace")
        before = graph.locator("output").inner_text()
        graph.locator(".cfg-node").first.dblclick()
        expect(graph.locator("output")).not_to_have_text(before)
    click("Compare code")
    for side in ("Primary", "Secondary"):
        expect(page.get_by_label(side + " disassembly")).to_contain_text("0x")
    added = change("Add match")
    assert len(added) == len(original)
    click("Close review")
    page.reload()
    assert change("Reopen last comparison") == added
    click("Review & unmatched")
    assert len(change("Undo")) == len(original) - 1
    assert change("Undo") == confirmed
    assert change("Undo") == original
    assert change("Redo") == confirmed
    assert not errors, errors
    print("Confirmed, removed, previewed, added, reopened, undid and redid matches.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory, sync_playwright() as playwright:
        with make_server(BinDiffService(Path(directory)), workbench=True) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            browser = playwright.chromium.launch(executable_path=args.executable)
            try:
                exercise(browser.new_page(), f"http://127.0.0.1:{server.server_port}/")
            finally:
                browser.close()
                server.shutdown()
                thread.join()
