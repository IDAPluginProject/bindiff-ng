# BinDiff plugin for IDA Pro

A Python plugin that runs a diff and shows the result inside IDA. The engine
is the same C++ one the `bindiff` CLI uses, reached either through the Cython
bindings or through a worker process; this package is the surface over it.

Comparing runs a worker so IDA stays usable. Reading and editing a result is
`bindiff.database`, plain sqlite3 over the `.BinDiff` file.

## What is on screen

One dock tab, **BinDiff**, and one companion, **Match inspector**.

The tab has a run strip at the top -- the file to compare with, a Compare
button that becomes the progress bar and a Cancel while a diff runs, and the
open result with Save and Close -- then four scopes as tabs: **Matches**,
**Only here**, **Only there**, **Overview**. The status line at the bottom
counts what is shown, what exists and what is selected, and carries the
"follow selection" toggle -- off by default -- that jumps IDA as the
selection moves.

The inspector shows one match: its two sides, the engine's numbers, the step
that found it, what the change flags mean, and the buttons for the actions
that apply to a single match. It is a second dock, so it can sit beside the
table or be closed.

## Reusing an export and reopening results

**Compare with…** exports the current side afresh. To reuse a snapshot,
choose **Edit → Plugins → BinDiff → Compare with saved primary export…**
and select a .BinExport. Confirm that it still represents your IDB, then
choose the other input and destination. The worker checks the snapshot's
embedded executable SHA-256 against the current IDB. Missing, older MD5-only
or mismatched IDs require a fresh comparison. A matching hash identifies the
input binary only. Re-export after rebasing or changing analysis, names,
comments or types. Passing a .BinExport on both sides skips both exports.

The headless worker stages exports before replacing existing files. If
BinExport returns without writing a nonempty file, check the input and
output paths in the error and try BinExport directly from IDA.

**Open result…** checks the recorded primary hash before asking to replace
the active result. A mismatch or unverifiable hash defaults to **No**.
Open the original primary IDB if you selected the secondary. Older results
without stored function names show blank names. To remove several matches,
select the rows, choose **Unmatch**, then **Save** to keep the changes.

## About BinDiff-NG

Click **?** next to the gear for project links and credits. **Copy versions**
copies the plugin, Python package, IDA, Python, Qt and platform versions for
an issue report. It leaves database paths and input names out.

## Matching algorithms

Open
**⚙ → Matching algorithms…** on the run strip and choose a preset.

- **Default** uses the engine’s built-in order and confidence weights.
- **Experimental** adds callee-aware hashes, AArch64 inlining and code
  similarity.
- **Custom** recalls your last custom selection. Editing either preset
  switches to Custom automatically.

Search both tabs by typing words in any order. Fuzzy search checks names
and descriptions, so `hshmtch` finds hash matching. Select a row for its
requirements, architecture, limitations and suggested uses. The **Preset**
column shows the first preset that includes the step. **Custom** marks
optional steps outside both built-in presets.

Use **Categories** to select several categories, then combine them with
status, preset and numeric ranges. **Changed only** shows differences from
Default. You can also combine search terms and column filters.

| Query | What it finds |
| --- | --- |
| `enabled:true confidence:>=0.9 callee` | Enabled steps with a weight of at least 0.9 and a fuzzy match for callee |
| `category:"Call graph" matches:>0` | Call graph steps credited with matches in the open result |
| `matches:0 downstream:>0` | Steps that enabled nested matches without taking direct credit |
| `time:>=1 share:<5` | Steps that took at least one millisecond and account for under 5% of matches |
| `priority:1..5 changed:true` | Changes among the first five enabled steps |
| `preset:experimental architecture:AArch64` | Experimental steps specific to AArch64 |

Numeric filters accept comparisons and inclusive ranges for `priority`,
`confidence`, `matches`, `time`, `share`, `calls` and `downstream`. Click a column to
sort the view. Sorting and filtering preserve execution order and hidden
settings. Choose **Clear filters** and **Priority order** before moving rows.

The **Functions** and **Basic blocks** tabs include disabled algorithms.
Check the steps you want, keeping at least one enabled on each tab. Use
**Move up** and **Move down** to change priority. Double-click a confidence
to set a weight between 0 and 1.

To try a step on smaller groups of unmatched functions first, search for
`name:subgroup` and enable **function: subgroup forwarding**. When enabled
from the end of the list, it moves before **function: address sequence**
if that step is enabled. To choose a different target, clear the filters
and move it immediately above your preferred step. Forwarding alone never
claims pairs and has no effect at the end of the list.

**Experimental** already forwards unmatched groups from **code similarity**.
Use the checkbox below the Functions table to switch that behavior off
while keeping similarity enabled. Unmatched groups then stop at that step.
Removing the step can give different results. Forwarding works even on
architectures where the matcher cannot compare instruction sequences.

Click **OK** to save. **Compare** and **Compare again** both pass the
selected lists, order, weights and forwarding options to a new worker.
A comparison already running keeps its original settings. **Cancel** discards edits. To switch
back to the built-in order, click **Restore Defaults** and then **OK**.
You can still select **Custom** to return to your saved edits.

Until you first save, the plugin inherits the engine’s effective matching
settings, including any overrides in `bindiff.json`. After saving, IDA reads
its matching settings from `<IDA user directory>/cfg/bindiff-ng-matching.json`
across sessions. Changing the plugin settings leaves the engine’s
`bindiff.json` and CLI preferences alone.

### Reading the open result

The checkboxes and weights control the next comparison. The statistics
describe the open result, even when you switch presets.

- **Matches** counts pairs currently credited to each step. **Share** divides
  that count by all matched functions or all matched blocks on the respective
  tab. Manual and automatic propagation matches count toward those totals.
- **Downstream** counts pairs other matchers found while nested under this
  step at the same level. One pair can count for multiple ancestors. These
  counts overlap and do not measure the gain over disabling a step.
- **Time (ms)** measures elapsed time inside the matcher, excluding time in
  nested matchers. **Calls** counts invocations, including retries on smaller
  groups. Export, file I/O and work outside the timed steps are excluded.
- An incremental run can retain earlier pairs. Editing a match can change
  its attribution. Downstream, time and calls describe the original run.
  Older results lack timings. A dash means unavailable and numeric filters
  skip those values.

The Python equivalent is `BinDiffDatabase.algorithm_statistics()`. Its
keys are full algorithm names and each value contains `matches`, `share`,
`time`, `calls` and `downstream`. The optional SQLite table `algorithm_runtime`
stores exclusive elapsed nanoseconds, invocation counts and `downstream_matches`.
Earlier results can have timings without downstream counts.

## Lenses

The Matches table is used for three different jobs, so it has three saved
filter-plus-column sets rather than one table with switches:

- **Needs a look** -- anything not Strong, or whose graph changed.
- **Ready to port** -- the other side has a name worth carrying over. This is
  the lens that shows the Outcome column and the port footer.
- **All** -- everything; the search field does the narrowing.

The **Ambiguity** column in **Needs a look** and **All** reports neighbor
assignment evidence separately from confidence. **Position tie · 11 / 0**
means a shared call position led to assignment. Eleven other functions in
this database were eligible for the selected function in the other binary.
The selected function here had no other eligible partner. **Direct** means
there was no positional tie. Hover for details or sort by the total number
of alternatives. A dash means no evidence was recorded for this pair.

## Search

Free text matches a name or an address. A token of the form `key:value`
becomes a removable chip:

| key | values |
| --- | --- |
| `sim:` | a number 0-1, optionally with `<`, `<=`, `>`, `>=`, `=`; bare means `>=` |
| `confidence:` | same forms as `sim:`. The legacy alias `coverage:` also filters confidence. |
| `changed:` | `graph`, `instructions`, `operands`, `jumps`, `entry`, `loops`, `calls`, or `any` / `none` |
| `state:` | `unverified`, `verified`, `by-hand`, `imported`, `ported`, `skipped`, `replaced`, `refused` |
| `found-by:` | any substring of the engine step's name, e.g. `hash` |
| `trust:` | `strong`, `check`, `weak` |

A token that looks like a chip but does not parse is searched as text. The
field never refuses to search.

## Porting, and what it records

A port writes into *this* database, where a wrong name reads afterwards like
analysis somebody did. So the footer under the Ready to port lens shows what
a port would do before it does it: a similarity floor (0.50 by default, where
the measured precision was 93.8%), how many names would be written, and
separately how many would replace a name already here -- Review selects those
rows.

Check **Function names only** in the **Ready to port** footer to rename
selected functions, or the visible rows if nothing is selected. The same
thresholds and name undo history apply. This skips comments, pseudocode,
stack variables and types, even if the other export is available. For a
single selection, the table context menu and IDA action list also offer
**Port function names only**. The footer checkbox applies to its own button.
The inspector's **Port name only** button also skips those extra writes,
but, like other inspector ports, bypasses the bulk thresholds.

**Review global names…** is a separate, opt-in context action for selected
verified pairs with instruction matches. It requires a matching IDB input
hash and secondary export identity. A name must agree with a writable data
reference and the source operand, and two distinct matched instructions must
reference the same destination with no competing mapping in the selection.
Each rename requires confirmation. Existing user names are left alone.
Cancel stops the remaining prompts. These edits go directly into IDA and
are outside the function-name undo ledger.

**Restore a function name.** Select a ported or replaced row and use
Restore previous name. Save the IDB to keep the history across restarts. Reopen the
same comparison to undo individual renames, most recent first. The plugin
stores the original and actual written names inside the IDB, keyed by both
input hashes and the two function addresses. The `.BinDiff` schema is unchanged.
Restoration stops if the current name changed, the primary input mismatches
or the original name is taken. Unmatching leaves the IDA name alone. Restore
before unmatching or re-pair the same addresses and reopen to recover history.

Without a verifiable comparison hash pair, undo is session-only and requires
a stable live IDB path and input digest. Skipped and refused outcomes and the
by-hand set are session-only. Comments and global names are outside this undo.

## Install for development

    tools/scripts/install_dev_plugin.sh

It links the manifest and the `python/` directory individually. Do not symlink
the repository root into `~/.idapro/plugins`: the build tree contains a
symlink back to the repository, IDA's scanner descends it and loads a second
copy of the plugin.

## Tests

Everything that can be tested without IDA is a pure module, and is. From
`python/`:

    python3 -m pytest tests/test_ui_logic.py tests/test_trust.py \
        tests/test_query.py tests/test_lenses.py tests/test_session.py \
        tests/test_inspection.py tests/test_porting.py tests/test_theme.py -q

`ui_logic`, `trust`, `query`, `lenses`, `inspection`, `theme` and `porting`
have no Qt and no IDA import. `panels`, `workbench` and `inspector` are
covered headless too (`test_*_headless.py`), for the parts that do not need a
widget. Anything importing `bindiff.*` needs the Cython extension, which is
why the rest of `tests/` does not run from a bare checkout.

The Qt layer, the action handlers and the graph view cannot be reached that
way, so they run inside a real IDA under Xvfb:

    tools/scripts/run_gui_tests_docker.sh

`tests/gui/gui_driver.py` is that harness. It runs *in* IDA, not in pytest:
it builds a small `.BinDiff` against the functions of the database it opened,
drives the workbench, and writes a JSON report.

## Module map

    ui_logic.py, trust.py, query.py, lenses.py, inspection.py, theme.py
                  pure view logic, no Qt and no IDA -- tested headless
    controller.py the data layer over the .BinDiff and the exports
    session.py    DiffSession: the one owner of every fact the UI shows
    panels.py     the two tables, the flow graph, the algorithm editor
    workbench.py  the dock tab that is the plugin; inspector.py its companion
    porting.py    what a port would do, and what it did
    diff_runner.py the sequence from "two files picked" to "results on screen"
    bindiff_plugin.py  plugin lifecycle, actions, and the IDA-side glue

Nothing in a view reaches into the controller: views read `session` and call
handlers the plugin supplies. `session.can(action)` is asked afresh every
time it matters.

### Inspect a match

Right-click a matched function, choose **Inspect**, then expand **Block
algorithms and review reasons**. The inspector reads the block counts
on demand. It shows the assignment route when available and calls out
positional ties, competing partners and missing block matches. Confidence
is a weighted score. The block counts show which algorithms received credit.
