"""Fast browser regressions using the shipped bundle and synthetic HTTP responses."""
import argparse
import re
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "python/bindiff/web"


def exercise(page):
    errors = []
    local = dict(review="pending", revision=0, overlay={})
    page.on("pageerror", lambda error: errors.append(str(error)))
    matches = [dict(id=i, name_primary=f"left_{i}", name_secondary=f"right_{i}",
                    address_primary=hex(2**60+i), address_secondary=hex(2**61+i),
                    flags=4 if i == 2 else 0, similarity=.75, confidence=.9,
                    basic_blocks=1, instructions=1, algorithm="example")
               for i in range(1, 501)]
    matches[498]["ambiguity"] = dict(via="exact+topology", eligible_other_left=3, eligible_other_right=0)
    matches[497]["ambiguity"] = dict(via="direct", eligible_other_left=0, eligible_other_right=1)
    def side(primary):
        padding = [dict(address="0x0", text="nop ", changed=True)] if primary else []
        return dict(blocks=[
            dict(address="0x1", lines=padding + [dict(address="0x1", text="example", changed=True)]),
            dict(address="0x2", lines=padding + [
                dict(address="0x2", text="push eax" if primary else "push ebx", changed=True)])
        ], edges=[])

    remote = {"match": None, "connected": True}

    def route(request):
        path = request.request.url.split("8710/")[1].split("?")[0]
        if path == "api/compare":
            return request.fulfill(json=dict(matches=matches, confidence=.9, similarity=.75,
                                             elapsed_ms=5, unmatched_primary=0, unmatched_secondary=0))
        if path == "api/graph":
            return request.fulfill(json=dict(primary=side(True), secondary=side(False),
                                             evidence=dict(blocks=[["Block hash " + request.request.url.split("match=")[1], 1]],
                                                           review=["Review example"],
                                                           facts=[["score:function: call graph neighbour assignment", "3.5"], ["shared_attribute:frame", "128 bytes"]],
                                                           candidates=[["0x1","0x2","function: call graph neighbour assignment",7.3375,"Lost assignment"],["0x1","0x4","function: code similarity",0.71,"Not mutual best"]],
                                                           metadata=[[2,"prototype","attribute","int()"]],
                                                           history=[["confirm",None]],
                                                           provenance={"engine_version":"8.6", "candidates_truncated":"true"}),
                                             pairs=[["0x1", "0x1"], ["0x2", "0x2"]]))
        if path == "api/lumina":
            assert request.request.post_data_json["match"] == 499
            body = request.request.post_data_json
            action = body["action"]
            assert body["address"] == hex(2**60 + 499)
            if action.startswith("bulk_"):
                assert body["selected"] == ["name", "type"]
                if action == "bulk_preview":
                    rows = [dict(address=hex(2**60+i), candidate=i, fields=dict(name=f"new_{i}", type="int()"),
                                 before=dict(name=f"old_{i}")) for i in range(1,52)]
                    return request.fulfill(json=dict(candidates=[] if local.get("batch") else rows,
                                                     conflicts=2, batch=local.get("batch"), token="checked"))
                if action == "bulk_apply":
                    assert body["token"] == "checked"
                    local["batch"] = 19
                else:
                    assert action == "bulk_undo" and body["batch"] == 19
                    local["batch"] = None
                return request.fulfill(json=dict(changed=51))
            if action == "review":
                local["review"] = body["decision"]
            if action in ("import", "undo"):
                assert body["revision"] == local["revision"]
                if action == "import":
                    assert body["selected"] == ["name"]
                local["revision"] += 1
                local["overlay"] = {"name": "local_example"} if action == "import" else {}
            candidates = [dict(id=i, source="Browser", binary="build", address=hex(i),
                               fields=dict(name=name), confidence=.7, evidence=["shape"],
                               lineage=["older", "newer"], review=local["review"])
                          for i, name in enumerate(["local_example", "other_example"], 1)]
            return request.fulfill(json=dict(key="a" * 32, ambiguous=True, candidates=candidates,
                                             overlay=local["overlay"], revision=local["revision"],
                                             can_undo=bool(local["overlay"])))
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
    expect(page.locator(".cfg-node").first).to_contain_text("nop")
    expect(page.locator(".cfg-node.changed")).to_have_count(4)
    page.get_by_label("Hide NOPs").check()
    expect(page.locator(".cfg-node.changed")).to_have_count(2)
    expect(page.locator(".cfg-node.changed")).to_have_text([re.compile("push eax"), re.compile("push ebx")])
    expect(page.locator(".cfg-node").first).not_to_contain_text("nop")
    expect(page.locator(".cfg-node").first).to_contain_text("example")
    page.get_by_label("Hide NOPs").uncheck()
    expect(page.locator(".cfg-node.changed")).to_have_count(4)
    expect(page.locator(".cfg-node").first).to_contain_text("nop")
    page.locator(".inspector summary").click()
    page.get_by_role("button", name="Find local metadata").click()
    expect(page.locator(".inspector")).to_contain_text("local_example")
    panel = page.locator(".lumina")
    expect(panel).to_contain_text("Ambiguous")
    expect(panel).to_contain_text("older · newer")
    panel.get_by_label("Metadata candidate").select_option("1")
    expect(panel.locator("label").first).to_contain_text("other_example")
    panel.get_by_label("Metadata candidate").select_option("0")
    panel.get_by_label("Import name").check()
    expect(panel.get_by_text("Import selected")).to_be_disabled()
    panel.get_by_text("Accept", exact=True).click()
    expect(panel).to_contain_text("accepted")
    panel.get_by_label("Import name").check()
    panel.get_by_text("Import selected").click()
    panel.get_by_text("Undo import").click()
    expect(panel.get_by_text("Undo import")).to_have_count(0)
    bulk = panel.locator(".bulk-metadata")
    bulk.get_by_label("Bulk type").check()
    bulk.get_by_text("Preview bulk import").click()
    expect(bulk).to_contain_text("51 proposed updates · 2 conflicts")
    expect(bulk).to_contain_text("old_1 → new_1")
    bulk.get_by_text("Next", exact=True).click()
    expect(bulk).to_contain_text("old_51 → new_51")
    bulk.get_by_label("Bulk comment").check()
    expect(bulk.get_by_text("Apply all 51 updates")).to_have_count(0)
    bulk.get_by_label("Bulk comment").uncheck()
    bulk.get_by_text("Preview bulk import").click()
    bulk.get_by_text("Apply all 51 updates").click()
    expect(bulk).to_contain_text("Imported · 51")
    bulk.get_by_text("Undo bulk import #19").click()
    expect(bulk).to_contain_text("Restored · 51")
    expect(page.locator(".inspector tbody")).to_contain_text("Block hash 499")
    for value in ("3 agreeing neighbours · assignment score 3.5", "7 agreeing neighbours · assignment score 7.3375", "Dice score 0.71", "Observations", "Lost assignment", "Secondary", "int()",
                  "confirm", "trace limit", "8.6"):
        expect(page.locator(".inspector")).to_contain_text(value)
    expect(page.locator(".inspector")).to_contain_text("Review example")
    page.get_by_label("Filter matches").select_option("contested")
    expect(page.locator('[role="option"]')).to_have_count(2)
    page.get_by_label("Filter matches").select_option("tie")
    expect(page.locator('[role="option"]')).to_have_count(1)
    page.get_by_label("Filter matches").select_option("operands")
    expect(page.locator(".ambiguity")).to_have_count(0)
    page.locator(".inspector summary").click()
    expect(page.locator(".inspector")).not_to_contain_text("local_example")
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
