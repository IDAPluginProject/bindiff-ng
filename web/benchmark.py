"""Exercise a cold comparison and warm reopens with real BinExports and Chromium."""
import argparse
import json
from pathlib import Path
import resource
from statistics import median
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter

from playwright.sync_api import sync_playwright
from bindiff.server import BinDiffService, make_server


def now():
    return perf_counter() * 1000


class TimedEngine:
    @staticmethod
    def diff(*args, progress):
        import bindiff

        # The same driver also measures wheels predating graph reuse.
        try:
            from bindiff.refinement import _sessions
        except ImportError:
            _sessions = None
        compare = getattr(_sessions, "compare", bindiff.diff)

        start = now()
        first = None

        def report(state):
            nonlocal first
            if first is None:
                first = now()
            return progress(state)

        code = compare(*args, progress=report)
        print(json.dumps(dict(native_ms=round(now()-start),
                              first_progress_ms=None if first is None else round(first-start))),
              flush=True)
        return code


def benchmark(page, url, paths, repeats):
    page.set_default_timeout(600_000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(url)
    for side, path in zip(("primary", "secondary"), paths):
        page.locator("#" + side).set_input_files(path)
    runs = []
    for i in range(repeats + 1):
        if i:
            page.reload()
        button = page.get_by_role("button", name="Reopen last comparison" if i else "Compare", exact=not i)
        button.wait_for()
        start = now()
        with page.expect_response("**/api/compare") as response:
            button.click()
        responded = now()
        assert response.value.ok, response.value.status
        page.locator('[role=option][aria-selected=true]').first.wait_for(state="attached")
        listed = now()
        page.locator(".cfg-node").first.wait_for()
        rendered = now()
        rows = page.locator('[role="listbox"]')
        count = int(rows.locator('[role="option"]').first.get_attribute("aria-setsize"))
        assert count > 1 and rows.locator('[role="option"]').count() < 100
        start_key = now()
        rows.press("End")
        rows.locator(f'[aria-posinset="{count}"][aria-selected=true]').wait_for()
        end_key = now()
        search = page.get_by_label("Search matches")
        search.fill("no-such-function-8b7e5e8a")
        page.get_by_text("No matching rows.", exact=False).wait_for()
        end_search = now()
        assert not errors, errors
        run = dict(response_ms=round(responded-start), list_ms=round(listed-start), graph_ms=round(rendered-start),
                   end_ms=round(end_key-start_key), search_ms=round(end_search-end_key))
        print(json.dumps(dict(run=i, matches=count, **run)), flush=True)
        runs.append(run)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(matches=count, cold=runs[0],
                warm_median={k:median(r[k] for r in runs[1:]) for k in runs[0]},
                peak_mib=round(peak / (1024**2 if sys.platform == "darwin" else 1024)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exports", nargs=2, type=Path)
    parser.add_argument("--executable")
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("Use at least one warm run.")
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.executable)
        with make_server(BinDiffService(Path(tmp), engine=TimedEngine()), workbench=True) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                result = benchmark(browser.new_page(), f"http://127.0.0.1:{server.server_port}/",
                                   args.exports, args.repeats)
                print(json.dumps(result), flush=True)
            finally:
                browser.close()
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
