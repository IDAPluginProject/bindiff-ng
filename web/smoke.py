"""Opt-in workbench smoke test. Requires Playwright, Chromium and built assets.

Run from the repo root with PYTHONPATH=python python web/smoke.py
or pass --executable /path/to/chrome to use a locally installed browser.
"""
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
    loaded = page.goto(url)
    assert loaded and loaded.ok, "Build the browser assets before running the smoke test"
    page.locator("#primary").set_input_files(fixtures / "insider_gcc.BinExport")
    page.locator("#secondary").set_input_files(fixtures / "insider_lcc.BinExport")
    with page.expect_response("**/api/compare") as response:
        page.get_by_role("button", name="Compare", exact=True).click()
    result = response.value.json()
    assert result["matches"] and not result["cached"], result.get("error")

    inspector = page.locator(".inspector")
    inspector.locator("summary").click()
    expect(inspector).to_contain_text("Matching decision")
    expect(inspector).to_contain_text("matched_instructions")
    expect(inspector).to_contain_text("engine_version")
    inspector.locator("summary").click()

    page.get_by_role("button", name="Runtime stats").click()
    stats = page.get_by_role("dialog", name="Runtime statistics")
    stats.get_by_label("Search algorithms").fill("address sequence")
    entry = stats.locator("tbody tr").first
    expect(entry.locator("td").nth(1)).to_have_text("18")
    expect(entry.locator("td").nth(4)).to_have_text("21")
    expect(entry.locator("td").nth(5)).not_to_have_text("—")
    stats.get_by_label("Search algorithms").clear()
    stats.get_by_role("button", name="Basic blocks").click()
    stats.get_by_role("button", name="Direct").click()
    expect(stats.locator('th[aria-sort="descending"]')).to_have_text("Direct")
    expect(stats.locator("tbody tr").first).to_be_visible()
    stats.get_by_label("Close runtime statistics").click()

    search = page.get_by_label("Search matches")
    search.fill("no-such-function-in-this-fixture")
    expect(page.get_by_text("No matching rows.", exact=False)).to_be_visible()
    search.fill("_xor")
    option = page.locator('[role="option"]').filter(has_text="_xor").first
    option.click()
    expect(option).to_have_attribute("aria-selected", "true")
    expect(page.locator(".detail h2")).to_contain_text("_xor")
    expect(page.locator(".cfg-node").first).to_be_visible()
    assert page.locator(".cfg-node").count() >= 2
    expect(page.locator(".cfg-viewport path[marker-end]").first).to_be_attached()
    percent = page.locator(".cfg-bar output")
    initial = percent.inner_text()
    page.get_by_role("button", name="Zoom in").click()
    expect(percent).not_to_have_text(initial)
    page.get_by_role("button", name="Reset view").click()
    expect(percent).to_have_text(initial)

    page.reload()
    with page.expect_response("**/api/compare") as reopened:
        page.get_by_role("button", name="Reopen last comparison").click()
    again = reopened.value.json()
    assert again["cached"] and again["matches"] == result["matches"]
    expect(page.get_by_text("Cached", exact=True)).to_be_visible()
    # Reuse exactly the same exports. A changed matcher profile must create
    # a different comparison, and the graph must use that same profile.
    page.get_by_role("button", name="New comparison").click()
    page.get_by_label("Matching settings").click()
    page.get_by_label("Matching preset").select_option(label="Experimental")
    forwarding = page.get_by_label("Forward subgroups", exact=True)
    forwarding.click()
    page.get_by_role("button", name="Apply", exact=True).click()
    with page.expect_response("**/api/graph?*") as graph:
        with page.expect_response("**/api/compare") as configured:
            page.get_by_role("button", name="Run last pair").click()
    custom = configured.value.json()
    assert custom["config_id"] and not custom["cached"]
    assert graph.value.ok and "config_id=" + custom["config_id"] in graph.value.url
    expect(page.locator(".cfg-node").first).to_be_visible()
    page.reload()
    with page.expect_response("**/api/compare") as restored:
        page.get_by_role("button", name="Reopen last comparison").click()
    replay = restored.value.json()
    assert replay["cached"] and replay["config_id"] == custom["config_id"]
    assert replay["matches"] == custom["matches"]
    assert not errors, errors
    print(f'{len(again["matches"])} matches, search, paired graph, zoom, matcher configuration and cache reopen passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as cache:
        with make_server(BinDiffService(Path(cache)), workbench=True) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(executable_path=args.executable)
                    try:
                        exercise(browser.new_page(), f"http://127.0.0.1:{server.server_port}/")
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
