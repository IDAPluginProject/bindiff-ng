# Browser workbench

## Feature checklist

| Workflow | Current scope |
| --- | --- |
| Compare builds | Upload trusted BinExports, run the native engine locally, watch progress and reopen cached results. Exporting a live IDB still requires IDA. |
| Explore matches | Search both names, addresses and algorithm names. Filter changed, perfect and operand matches. Keyboard navigation works over the virtualized table. Search unmatched non-library functions on either side and compare their disassembly. |
| Inspect control flow | Paired blocks, instruction changes, pan, zoom, fit and a minimap for long graphs. No proprietary graph library. Expand paired caller and callee branches from the selected match. |
| Sync IDA | Opt in on both sides. Matched functions sync both ways for one active browser comparison. Rebasing and arbitrary instruction jumps are outside this scope. |
| Work across versions | Store named collections of labeled exports in SQLite. Compare any ordered pair after restarting. Trace one function through adjacent builds in saved order. |
| Tune matching | Select presets, edit ordered function and block steps, confidence and subgroup forwarding. The browser keeps the last successful settings. Sort or filter original runtime counters by function or basic-block algorithm. |
| Edit results | Confirm, remove or manually pair functions in a local copy with persistent undo/redo. Import names and comments in IDA. |

## Exploring a result

Open **Match inspector** to see the recorded decision, competing attempts,
review events, and run details when available. IDA shows the same evidence
under **Match evidence and review history**. Shared metadata and final block
counts are observations. A matching step may never have consulted them.

- Neighbour assignment scores each eligible edge by the number of matched
  neighbours in agreement plus half the shorter-to-longer instruction count
  ratio. One-to-one assignment can reject a locally higher score.
- Code similarity records the best two scored partners in each direction
  per round. Its score is twice the shared word count divided by the combined
  word count, including repeats, after normalizing and expanding small helpers.
  The best pair must be mutual, score at least 0.6 and beat both runners-up by
  at least 0.02. The earlier identical-code pass does not calculate this score.
- These scores have different units and are separate from confidence.
  A rejected attempt can win in a later round. The trace retains at most
  262,144 scored decisions per comparison. A warning indicates truncation.
  The browser previews up to 64 rows per category and 512 characters per field.
  Use `BinDiffDatabase.match_details(match_id)` for the full stored records.


- Double-click a block to read it from the top, then pan through longer blocks.
  Choose a font in the graph toolbar. **Hide NOPs** suppresses instruction rows
  with the mnemonic `nop`, `nopw`, `nopl` or `nopq` in paired blocks. If the remaining
  instructions are identical, their change highlights disappear too. Block
  boundaries and edges stay visible. The browser remembers both display settings.
- **Call graph** centers on the selected function. Expand callers or callees
  in place, or choose a matched row to move the selection in the workbench
  and any linked IDA. A dash indicates that only one side has that edge.
  A recursive edge stops expansion along that branch.
- **Lineage** starts at the primary function. Choose a workspace containing
  that export, then trace. Adjacent comparisons run in insertion order with
  the current settings. The trace reads reviewed matches, stops in each
  direction at the first missing link and leaves further versions unknown.
  A path through several matches does not establish semantic equivalence.
- **Runtime stats** shows the original native run, including zero-match steps.
  Sort by exclusive milliseconds, invocations, direct matches, share or
  downstream matches. Downstream counts can overlap. A dash means the
  measurement was unavailable.
- **Review & unmatched** lets you confirm or remove the selected pair. Pick
  one candidate for its **Primary flow graph** or **Secondary flow graph**,
  or pick an unmatched function on each side and use **Compare code** to inspect
  their disassembly before adding a pair. Adding a pair holds the two functions fixed while the
  native matcher finds basic blocks and instructions using the original
  exports and the comparison’s block matching profile. Edits and undo history live alongside
  the cached comparison. A new edit after undo replaces the redo branch.
  A forced engine rerun starts a new history. The original scores and IDB
  stay unchanged.

  A fresh comparison with the built-in settings keeps both graphs available
  for the first manual addition. A cached comparison with no resident graphs
  or a custom profile loads both exports on the first addition. Further
  additions reuse the graphs and seed them from the latest pairs. The service
  holds one pair at a time and releases it after five idle minutes or when
  another pair or matching profile is used for refinement. A custom profile
  runs in a separate worker. On large inputs the retained graphs can occupy
  several GiB.

- **Download .BinDiff** in the review dialog saves a standalone SQLite
  snapshot. Open the primary IDB in IDA and choose **BinDiff → Open result**.
  The snapshot includes current pairs and their block and instruction matches.
  Browser undo history stays local. The overall scores describe the engine run.
  Keep the original BinExports for disassembly views. The result does not embed
  the input files or write names and comments to IDA.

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
  before comparing in reverse order. The macOS wheel build runs these and the following four native tests
  against the installed wheel.
- `python web/calls_smoke.py` exercises call expansion and navigation with
  a simulated IDA client.
- `python web/lineage_smoke.py` uses two Insider exports plus two copies with
  distinct metadata to verify a four-entry trace and a deliberate gap.
- `python web/review_smoke.py` verifies candidate previews and persisted
  undo/redo across browser reloads.
- `python web/download_smoke.py` checks the downloaded comparison. With
  `--ida /path/to/ida` it opens a disposable copy of the Insider IDB,
  invokes the plugin load action and checks every block and instruction pair
  of the manually re-added function against the reference database.
- `python web/ida_smoke.py --ida /path/to/ida` additionally requires a licensed
  IDA 9 GUI. It runs against a disposable fixture locally.

See [large comparison benchmarks](BENCHMARKS.md) for timings and reproduction commands.

### Inspect a match

Select a function and expand **Match inspector** above the graph. Each
row counts the blocks attributed to a matching algorithm. A positional
tie and a competing eligible partner are separate reasons to review the
pair. A missing ambiguity record gives no information about alternatives.
The counts describe the recorded matches, not the probability of a correct
pair. Changing selection loads the new function's evidence with its graph.
