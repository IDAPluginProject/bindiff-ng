"""Download a manual match in Chrome and optionally open the file in IDA.

Run with the built bundle and Playwright. Supply --ida /path/to/ida to
exercise the plugin in your installed IDA profile on a temporary copy of the
primary Insider IDB. Optionally use --i64 /path/to/converted/test.i64.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import sync_playwright

from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService, make_server

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "insider"


def exercise(page, url, tmp):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(url)
    page.locator("#primary").set_input_files(FIXTURE / "insider_gcc.BinExport")
    page.locator("#secondary").set_input_files(FIXTURE / "insider_lcc.BinExport")

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    def change(name):
        with page.expect_response("**/api/compare") as response:
            click(name)
        return response.value.json()

    # A non-default configuration catches lost config IDs in either POST.
    page.get_by_label("Matching settings").click()
    page.get_by_label("Matching preset").select_option(label="Experimental")
    click("Apply")
    original = change("Compare")
    assert original.get("config_id"), original
    row = next(m for m in original["matches"] if m["name_secondary"] == "_xor")
    page.get_by_label("Search matches").fill(row["address_primary"])
    page.locator(f"#match-{row['id']}").click()
    click("Review & unmatched")
    assert len(change("Remove match")["matches"]) == len(original["matches"]) - 1
    for side in ("primary", "secondary"):
        address = row["address_" + side]
        page.get_by_label("Search unmatched " + side).fill(address)
        page.get_by_label(side.title() + " candidates").select_option(address)
    reviewed = change("Add match")
    new = next(m for m in reviewed["matches"] if m["address_primary"] == row["address_primary"])
    assert new["address_secondary"] == row["address_secondary"]
    assert new["id"] != row["id"] and new["algorithm"] == "function: manual"
    with page.expect_download() as download:
        click("Download .BinDiff")
    assert download.value.suggested_filename == "comparison.BinDiff"
    result = tmp / download.value.suggested_filename
    download.value.save_as(result)
    # Check all addresses against the independent shipped Insider comparison.
    reference = FIXTURE / "insider_gcc_vs_insider_lcc.BinDiff"
    with BinDiffDatabase.open(str(reference)) as known, BinDiffDatabase.open(str(result)) as db:
        assert len(db) == len(reviewed["matches"]) == len(original["matches"])
        assert not db.match_by_id(row["id"])
        saved = db.match_by_id(new["id"])
        assert saved.manual and saved.address_secondary == int(row["address_secondary"], 16)
        assert saved.address_primary == int(row["address_primary"], 16)
        expected = known.find_match(primary=saved.address_primary)
        assert expected.address_secondary == saved.address_secondary
        blocks = sorted(known.basic_block_matches(expected.id))
        instructions = sorted(known.instruction_matches(expected.id))
        assert saved.basic_blocks == new["basic_blocks"] == len(blocks) == 7
        assert saved.instructions == new["instructions"] == len(instructions) == 15
        assert sorted(db.basic_block_matches(saved.id)) == blocks
        assert sorted(db.instruction_matches(saved.id)) == instructions
        print("Chrome downloaded", len(db), "matches,", saved.basic_blocks,
              "manual blocks,", saved.instructions, "manual instructions")
    assert not errors, errors
    return dict(matches=len(reviewed["matches"]), pair=new,
                blocks=blocks, instructions=instructions)


def check_ida(ida, i64, tmp, expected):
    db = tmp / "test.i64"
    if i64:
        shutil.copyfile(i64, db)
    else:
        src = shutil.copyfile(FIXTURE / "insider_gcc.idb", tmp / "test.idb")
        convert = tmp / "convert.py"
        convert.write_text("import ida_pro\nida_pro.qexit(0)\n")
        subprocess.run([ida, "-A", f"-S{convert}", src], cwd=tmp, check=True, timeout=90)
        assert db.exists(), "IDA database conversion failed"
    probe = tmp / "check_download_ida.py"
    shutil.copyfile(ROOT / "web" / probe.name, probe)
    (tmp / "expected.json").write_text(json.dumps(dict(expected, python=str(ROOT / "python"))))
    process = subprocess.run([ida, "-A", f"-S{probe}", db], cwd=tmp, timeout=90)
    if not (tmp / "observed.txt").exists():
        raise RuntimeError(f"IDA exited before running the probe (exit {process.returncode})")
    evidence = (tmp / "observed.txt").read_text()
    print(evidence)
    assert process.returncode == 0 and evidence.startswith("IDA ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ida", type=Path)
    parser.add_argument("--i64", type=Path)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        with make_server(BinDiffService(tmp / "server"), workbench=True) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with sync_playwright() as pw:
                    browser = pw.chromium.launch(executable_path=args.executable)
                    url = f"http://127.0.0.1:{server.server_port}/"
                    expected = exercise(browser.new_page(), url, tmp)
                    browser.close()
            finally:
                server.shutdown()
                thread.join()
        if args.ida:
            check_ida(args.ida, args.i64, tmp, expected)


if __name__ == "__main__":
    main()
