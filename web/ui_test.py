"""Fast browser regressions using the shipped bundle and synthetic HTTP responses."""
import argparse
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "python/bindiff/web"


def exercise(page):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    matches = [dict(id=i, name_primary=f"left_{i}", name_secondary=f"right_{i}",
                    address_primary=hex(2**60+i), address_secondary=hex(2**61+i),
                    flags=4 if i == 2 else 0, similarity=.75, confidence=.9,
                    basic_blocks=1, instructions=1, algorithm="example")
               for i in range(1, 501)]
    matches[498]["ambiguity"] = dict(via="exact+topology", eligible_other_left=3, eligible_other_right=0)
    matches[497]["ambiguity"] = dict(via="direct", eligible_other_left=0, eligible_other_right=1)
    side = dict(blocks=[dict(address="0x1", lines=[
        dict(address="0x1", text="example", changed=True)])], edges=[])
    remote = {"match": None, "connected": True}

    def route(request):
        path = request.request.url.split("8710/")[1].split("?")[0]
        if path == "api/compare":
            return request.fulfill(json=dict(matches=matches, confidence=.9, similarity=.75,
                                             elapsed_ms=5, unmatched_primary=0, unmatched_secondary=0))
        if path == "api/graph":
            return request.fulfill(json=dict(primary=side, secondary=side,
                                             evidence=dict(blocks=[["Block hash " + request.request.url.split("match=")[1], 1]],
                                                           review=["Review example"]),
                                             pairs=[["0x1", "0x1"]]))
        if path == "api/sync":
            body = request.request.post_data_json
            if "match" in body:
                remote["match"] = body["match"]
            return request.fulfill(json=remote)
        if path == "upload":
            return request.fulfill(json={"id": request.request.post_data * 64})
        if path == "" or path.startswith("assets/"):
            return request.fulfill(path=ASSETS / (path or "index.html"))
        return request.fulfill(status=404)

    page.route("http://127.0.0.1:8710/**", route)
    page.goto("http://127.0.0.1:8710/")
    page.locator("#primary").set_input_files(dict(name="empty.BinExport", mimeType="text/plain", buffer=b""))
    expect(page.get_by_role("alert")).to_contain_text("non-empty")
    for target, data in [("#primary", b"a"), ("#secondary", b"b")]:
        page.locator(target).set_input_files(dict(name="test.BinExport", mimeType="text/plain", buffer=data))
    page.get_by_role("button", name="Compare", exact=True).click()
    rows = page.get_by_role("listbox")
    rows.press("End")
    expect(page.locator("#match-500")).to_have_attribute("aria-selected", "true")
    rows.press("ArrowUp")
    expect(page.locator(".detail h2")).to_contain_text("left_499")
    expect(page.locator(".ambiguity")).to_contain_text("3 primary · 0 secondary")
    expect(page.locator(".ambiguity")).to_contain_text("Positional tie")
    page.locator(".inspector summary").click()
    expect(page.locator(".inspector tbody")).to_contain_text("Block hash 499")
    expect(page.locator(".inspector")).to_contain_text("Review example")
    page.get_by_label("Filter matches").select_option("contested")
    expect(page.locator('[role="option"]')).to_have_count(2)
    page.get_by_label("Filter matches").select_option("tie")
    expect(page.locator('[role="option"]')).to_have_count(1)
    page.get_by_label("Filter matches").select_option("operands")
    expect(page.locator(".ambiguity")).to_have_count(0)
    page.locator(".inspector summary").click()
    expect(page.locator(".inspector tbody td").first).to_have_text("Block hash 2")
    expect(page.get_by_role("option").filter(has_text="left_2")).to_have_count(1)
    page.get_by_role("button", name="Sync IDA").click()
    expect(page.get_by_role("button", name="IDA linked")).to_be_visible()
    assert remote["match"] == 2
    remote["match"] = 500
    expect(page.locator("#match-500")).to_have_attribute("aria-selected", "true")
    expect(page.get_by_label("Filter matches")).to_have_value("all")
    page.get_by_role("button", name="IDA linked").click()
    page.get_by_label("Search matches").fill(hex(2**60+499))
    expect(page.locator(".detail h2")).to_contain_text("left_499")
    assert not errors, errors
    print("Validation, keyboard navigation, filters, sync and exact 64-bit search passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.executable)
        exercise(browser.new_page())
        browser.close()
