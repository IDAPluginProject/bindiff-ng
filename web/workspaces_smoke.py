"""Exercise saved versions in Chromium against two successive workbench servers."""
import argparse
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from bindiff.server import BinDiffService, make_server


@contextmanager
def workbench(cache, page):
    with make_server(BinDiffService(cache), workbench=True) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            page.get_by_role("button", name="Workspaces", exact=True).click()
            yield page.get_by_role("dialog", name="Workspaces")
        finally:
            server.shutdown()
            thread.join()


def exercise(cache, page):
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(10000)
    with workbench(cache, page) as dialog:
        dialog.get_by_label("New workspace name").fill("Insider")
        dialog.get_by_role("button", name="Create").click()
        for label, path in [("GCC", "insider/insider_gcc"), ("Middle", "libssl/libssl.0.9.8g.x86.gcc.4.3.3.a"),
                            ("LCC", "insider/insider_lcc")]:
            dialog.get_by_label("Version export").set_input_files(fixtures / (path + ".BinExport"))
            dialog.get_by_label("Version label").fill(label)
            dialog.get_by_role("button", name="Add version").click()
            expect(dialog.get_by_label("Primary " + label)).to_be_visible()
        ids = [cell.get_attribute("title") for cell in dialog.locator("td small").all()]

    with workbench(cache, page) as dialog:
        expect(dialog.get_by_label("Saved workspace")).to_have_value("Insider")
        dialog.get_by_label("Primary LCC").check()
        dialog.get_by_label("Secondary GCC").check()
        with page.expect_response("**/api/compare") as comparison:
            dialog.get_by_role("button", name="Compare versions").click()
        body = comparison.value.request.post_data_json
        assert (body["primary"], body["secondary"]) == (ids[2], ids[0])
        result = comparison.value.json()
        assert result["matches"], result.get("error")
        expect(page.get_by_label("Search matches")).to_be_visible()
    assert not errors, errors
    print(f'3 saved versions, service restart, LCC vs GCC, {len(result["matches"])} matches')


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
