# Browser workbench

## Feature checklist

| Workflow | Current scope |
| --- | --- |
| Compare builds | Upload trusted BinExports, run the native engine locally, watch progress and reopen cached results. Exporting a live IDB still requires IDA. |
| Explore matches | Search both names, addresses and algorithm names. Filter changed, perfect and operand matches. Keyboard navigation works over the virtualized table. Unmatched functions are counts only. |
| Inspect control flow | Paired blocks, instruction changes, pan, zoom, fit and a minimap for long graphs. No proprietary graph library. A whole-program call graph is still missing. |
| Sync IDA | Opt in on both sides. Matched functions sync both ways for one active browser comparison. Rebasing and arbitrary instruction jumps are outside this scope. |
| Work across versions | Store named collections of labeled exports in SQLite. Compare any ordered pair after restarting. No automatic lineage across three or more versions. |
| Tune matching | Select presets, edit ordered function and block steps, confidence and subgroup forwarding. The browser keeps the last successful settings. Per-step timing and downstream counts remain in IDA and Python. |
| Edit results | Keep match deletion, name and comment import, and global review in IDA. The browser does not write to the IDB. |

## Building and reviewing updates

Run these commands under `web/` with the Node version from
[the browser workflow](../.github/workflows/web.yml).

```sh
node check-lock.mjs
npm ci --ignore-scripts
npm audit signatures
npm audit --audit-level=high
npm test
npm run build
git status --short -- ../python/bindiff/web
```

Review changes to the manifest, lockfile and packaged assets together. The
lockfile pins the transitive tree and records SHA-512 integrity values. The
preflight checks registry URLs, direct versions and new install hooks.
Lifecycle scripts are disabled, including the esbuild and fsevents hooks.
Install the optional platform packages normally so esbuild has its binary.

A signed package can still contain malicious code. Review each update and
its provenance before running the build. Build on a disposable runner without
release credentials. Avoid automatic fixes that rewrite the dependency tree.
The Python wheel serves the built files locally without npm or a CDN.

## Browser tests

Run from the repository root with Python Playwright installed. Pass
`--executable /path/to/chrome` to use a system browser.

- `python web/ui_test.py` exercises the packaged interface against synthetic
  responses. It runs on web pushes and pull requests.
- `python web/smoke.py` compares real Insider exports, changes the matcher
  profile, checks paired graphs and reopens the cached comparison.
- `python web/workspaces_smoke.py` saves three versions and restarts the server
  before comparing in reverse order. Both native tests run on the macOS wheel
  build and require an installed wheel or a built checkout on PYTHONPATH.
- `python web/ida_smoke.py --ida /path/to/ida` additionally requires a licensed
  IDA 9 GUI. It runs against a disposable fixture locally.
