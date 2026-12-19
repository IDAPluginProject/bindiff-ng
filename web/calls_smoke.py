"""Exercise nested call edges, keyboard selection and the IDA sync endpoint in Chrome."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import expect, sync_playwright

from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService, make_server


def exercise(page, service, port):
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "insider"
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(f"http://127.0.0.1:{port}/")
    for side, compiler in (("primary", "gcc"), ("secondary", "lcc")):
        page.locator("#" + side).set_input_files(fixture / f"insider_{compiler}.BinExport")
    with page.expect_response("**/api/compare") as comparison:
        page.get_by_role("button", name="Compare", exact=True).click()
    result = comparison.value.json()
    path = service.database_for(result["primary"], result["secondary"], result.get("config_id"))
    with BinDiffDatabase.open(str(path)) as db:
        digest = db.files()[0].hash.lower()
    ids = {m["address_primary"]: m["id"] for m in result["matches"]}
    search = page.get_by_label("Search matches")
    search.fill("missing_function_name_xyz")
    calls = page.get_by_role("button", name="Call graph", exact=True)
    expect(calls).to_be_disabled()
    search.fill("0x405610")
    page.locator(f"#match-{ids['0x405610']}").click()
    page.get_by_role("button", name="Sync IDA").click()
    calls.click()
    dialog = page.get_by_role("dialog", name="Call graph")
    expect(dialog.locator(".call-center")).to_contain_text("0x404884")
    row = dialog.locator(".call-row").filter(has_text="0x4030a0")
    expect(row).to_contain_text("0x40246c")
    row.get_by_role("button", name="Expand callees").press("Enter")
    expect(dialog.locator("li li").first).to_be_visible()
    row.get_by_role("button", name="Collapse callees").click()
    expect(dialog.locator("li li")).to_have_count(0)
    target = ids["0x4030a0"]
    with page.expect_request(lambda r: r.url.endswith("/api/sync") and
                             r.post_data_json.get("match") == target):
        row.locator(".call-pair").press("Enter")
    expect(dialog.locator(".call-center")).to_contain_text("0x4030a0")
    sync = page.request.post(f"http://127.0.0.1:{port}/api/sync",
                             data={"client": "ida", "hashes": [digest]}).json()
    assert sync["address"] == "0x4030a0", sync
    page.keyboard.press("Escape")
    expect(search).to_have_value("")
    expect(page.locator(f"#match-{target}")).to_have_attribute("aria-selected", "true")
    assert not errors, errors
    print("Insider call graph expanded and collapsed, selected WinMain, IDA sync returned 0x4030a0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory, sync_playwright() as playwright:
        service = BinDiffService(Path(directory))
        browser = playwright.chromium.launch(executable_path=args.executable)
        with make_server(service, workbench=True) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                exercise(browser.new_page(), service, server.server_port)
            finally:
                browser.close()
                server.shutdown()
                thread.join()
