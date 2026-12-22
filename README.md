# BinDiff-NG

Compare two builds of a program, see why functions matched, and carry your
analysis forward in IDA. This fork of [Google BinDiff](https://github.com/google/bindiff)
adds a dockable Qt workbench, Python bindings to the C++ engine, and new ways
to match functions across builds.

[Get started](#get-started) · [IDA workbench](#ida-workbench) ·
[Matching quality](#matching-quality) · [Performance](#performance) ·
[Library API](#use-bindiff-as-a-library) · [Build from source](#build-from-source)

![Workbench filtered to changed graphs with the Match inspector open on _xor](docs/images/workbench.png)

*The [insider fixture](fixtures/insider) compiled with GCC and LCC. Of 108
matches, 79 have a changed graph. The selected pair shares seven basic blocks,
but its entry point and instructions changed. These screenshots show the
plugin’s Qt widgets rendered offscreen with the bundled data, outside IDA.*

## What changed and why

Imagine you named hundreds of functions in one build and now have a new
build with stripped symbols. You want to reuse that work without turning
a plausible match into a misleading name.

| Problem | What the fork changes | Why it helps |
| --- | --- | --- |
| A tiny function can score 1.00 against an unrelated function. | The inspector puts the matching method, confidence and change flags beside the score. | You can see whether the match came from a byte hash or from address order. |
| A bulk rename can overwrite careful analysis. | Preview each outcome and select just the replacements. | Review the risky edits together before writing anything. |
| A rerun can rediscover a copied name and treat it as fresh evidence. | **Compare again** carries confirmed pairs into the next run and restores their marks. | Your decisions guide matching in neighboring functions and remain visible afterward. |
| Comparing a series of releases takes repeated manual work. | Call the same engine from Python and read its SQLite results directly. | Automate comparisons and reports, then open only the pairs that need judgment in IDA. |

## Get started

- **For the released workbench**, install `bindiff-plugin-v8.8.0.zip` from
  [v8.8.0](https://github.com/mahmoudimus/bindiff-ng/releases/tag/v8.8.0)
  with IDA's plugin manager or [build from source](#build-from-source).
  The release also provides CPython 3.10+ wheels for standalone use and
  platform-specific BinExport plugins.
- **To try a comparison without IDA**, build the CLI and run the
  [sample comparison](#compare-the-sample-files). The disassemblies are included.
- **For your own binaries**, use [BinExport](https://github.com/google/binexport)
  with a [supported disassembler](docs/disassemblers.md). A `.BinExport` file
  describes one disassembly. A `.BinDiff` file is the SQLite result of comparing
  two of them. Keep both exports for graph and unmatched-function views.

## Browser workbench

With a wheel containing the workbench installed, run:

```sh
bindiff-ng serve --port 8710
```

Open [the local workbench](http://127.0.0.1:8710/) and choose two trusted
`.BinExport` files. The native engine runs locally. Browsing the result
doesn't edit an IDB. The browser service binds to loopback only. Other
processes on this machine can reach it, so stop it with Ctrl+C when done.
Uploaded exports and cached comparisons persist under
`~/.cache/bindiff-server` across restarts. Use `--cache-dir DIR` to isolate
a project and remove that directory after stopping the server to clear it.

### Try the Insider comparison

Choose [the GCC export](fixtures/insider/insider_gcc.BinExport) as A and
[the LCC export](fixtures/insider/insider_lcc.BinExport) as B. Click
**Compare**, then search for `_simplify_path`. In 8.7.0 the comparison
returns 105 matches. The selected pair is `sub_401384` ↔ `_simplify_path`.

[![Side-by-side control flow with changed operands in amber and an unpaired jump at 0x401398 in red](docs/images/insider-graphs.png)](docs/images/insider-graphs.png)

Expand **Match inspector**. Call reference matching paired the functions.
Six algorithms paired 55 blocks inside them. The top-down edge MD index
step accounted for 46. The 86% confidence score is a weighted heuristic,
not the fraction of blocks matched.

[![Expanded Match inspector showing the block counts by algorithm above the graph](docs/images/insider-inspector.png)](docs/images/insider-inspector.png)

### Explore the comparison

- **Workspaces** groups labeled exports by project. Add a version for each
  build, choose primary and secondary, then click **Compare versions**.
  Removing a version drops its workspace entry and keeps the cached file.
- **Matching** starts with the default steps. Choose Experimental or change
  the order, confidence and inclusion of function and basic-block steps.
  The code similarity forwarding checkbox and the standalone subgroup
  forwarding step are independent. Apply settings before comparing.
  The browser remembers the last successful pair and its settings locally.
  Custom runs use a fresh native worker and separate cached results.
- **Sync IDA** links the selected function to IDA. In the updated plugin,
  choose **Edit → Plugins → BinDiff → Toggle browser sync** and enter the
  service port (8710 by default). Click **Sync IDA** in the browser results.
  Selecting a row jumps to the corresponding function in IDA. Moving to
  another matched function in IDA selects its row, clearing filters if needed.
  The input hash must identify exactly one side, and function addresses must
  agree with the open database. One browser comparison can sync per service.
  Toggle the IDA action again to stop polling.

From a checkout with the native Python extension built, refresh the frontend
before packaging and run from the repository root:

```sh
(cd web && node check-lock.mjs && npm ci --ignore-scripts && npm audit signatures && npm test && npm run build)
PYTHONPATH=python python -m bindiff.server --workbench --port 8710
```

Node.js is only needed to build the frontend. Library users can continue
to call `import bindiff` without starting a service.

On an open comparison, expand **Call graph** branches, trace **Lineage**
through adjacent workspace versions, or sort **Runtime stats** to find costly
matching steps. **Review & unmatched** lets you compare candidate disassembly
and edit matches with persistent undo and redo. Review edits live in a local
copy. Adding a pair runs native block and instruction matching within it.
Choose **Download .BinDiff** to reopen the reviewed matches in IDA.
The original engine result and the IDB stay unchanged.

To inspect a function without a counterpart, select just one candidate in
**Review & unmatched** and open **Primary flow graph** or **Secondary flow graph**.
Double-click a block to zoom to its first instructions. The font dropdown
and **Hide NOPs** in paired graphs change the display only. Scores, matches
and downloaded results stay intact.

See the [feature checklist and browser test commands](web/README.md) for
the current scope, including which operations still require IDA.

## IDA workbench

### Review competing matches

In IDA, hover over **Ambiguity** to see the number of eligible alternatives
on each side. In the browser, select **Eligible alternatives** to find
contested matches or **Positional ties** to see matches forwarded from
a shared call position. A tie can leave zero eligible alternatives.
Confidence remains a separate score. Older results need a fresh comparison
to populate [assignment evidence](web/AMBIGUITY.md).

### Choose matching algorithms

Open **⚙ → Matching algorithms…**
to choose **Default**, **Experimental** or **Custom**. Click **OK** to save
your selection for both **Compare** and **Compare again**. The plugin keeps
[matching settings](python/ida_plugin/README.md#matching-algorithms) in
`<IDA user directory>/cfg/bindiff-ng-matching.json`, independently of the
engine’s `bindiff.json`. To return to the standard order, click **Restore
Defaults** and then **OK**.

To see which steps did the work, open a result and sort by **Time (ms)**
or **Matches**. Try `enabled:true confidence:>=0.9 callee` to find
high-confidence steps that use callees. Selecting a row explains what it
needs and where it can mislead. Long names wrap as you resize the column. Sorting changes only the view.
You can also [run these steps and inspect their timings from Python](#choose-matching-steps-and-measure-them-headlessly). The
[statistics guide](python/ida_plugin/README.md#reading-the-open-result)
explains how match shares and nested calls are counted.

In 8.5.0 and later, search for `name:subgroup` and
enable **function: subgroup forwarding**. It goes before **address sequence**
when that step is enabled. Move it above a different matcher to give that
matcher first crack at smaller groups. The **Experimental** preset already
forwards from **code similarity**. Its checkbox lets you stop that handoff.

Try `matches:0 downstream:>0` to find algorithms that claimed no pairs
themselves but ran other matchers that did. [Try it from Python](#control-subgroup-forwarding).

![Algorithm browser in IDA sorted by downstream matches](docs/images/algorithm-browser.png)

Click **?** beside the gear for [project links, credits and version information](docs/images/about.png).

### Review a match

Compare the open database with a binary, an IDA database or a `.BinExport`.
The plugin can help install BinExport if it’s missing. It runs the comparison
in a worker process and reports progress in the dock. Cancel during matching
to inspect the partial result. The workbench runs inside IDA without the
separate Java GUI.

Use **Matches** for paired functions, **Only here** and **Only there** for
unmatched ones, and **Overview** for totals. Turn on **Follow selection** to
move IDA’s disassembly as you move through the table.

| View | When to use it |
| --- | --- |
| **Needs a look** | Review every Check or Weak match, plus Strong matches whose graph changed. |
| **Ready to port** | See which names the other side has and preview what an import would change. |
| **All** | Search the full result by name, address, matching step or change type. |

The **Match inspector** explains which algorithm paired two functions and
shows similarity, confidence, matched blocks, instruction counts and edge counts. **Trust**
combines the matching method with similarity and confidence. Even a high score
from address order alone warrants review. For example, the sample comparison
pairs `_cexit` with `_free` at **1.00 similarity** using address sequence.
That score describes how closely the bodies line up. It doesn’t establish
that the functions do the same job. Open **Graphs** to compare flow graphs
before verifying the pair or replacing it by hand.

With both matching exports available, **Graphs** aligns the exported blocks
side by side. Drag to pan, double-click a primary block to jump in IDA, or
choose **Font…** to save a graph font. Red marks unpaired blocks. Amber marks
a changed operand or an unpaired instruction. Green indicates alignment, not
semantic identity. Missing or unverifiable exports fall back to the live
primary graph.

Use `changed:operands` on new comparisons to find operand changes within
matched instructions. The engine skips missing data, marked relocations,
PC-relative and absolute memory references, and direct call targets.
Older results need a new comparison to populate this flag. The paired viewer
can still highlight operand differences from the original exports.

### Narrow the table

Try `changed:graph sim:<0.8` to find structural changes below 80% similarity,
or `trust:check found-by:hash` to inspect a matching method. Recognized terms
become removable chips. You can also search by `confidence:` and `state:`.

![Modify filters with an Outcome include, a regular-expression exclusion and a suspended negated Trust rule](docs/images/filter-rules.png)

**Modify filters** works on individual columns, including hidden ones. Match
case, whole words or regular expressions, negate a condition, or suspend a
rule without deleting it. If any include rules are active, a row must satisfy
at least one. An exclude always wins. You can sort and filter on the predicted
**Outcome** before changing the database.

### Preview a port and compare again

![Ready to port shows 16 new names, 18 replacements and 74 below the similarity threshold](docs/images/port-preview.png)

At the 0.50 similarity floor in this example, 34 names qualify. **Review the
18** selects just the replacements. You can inspect the proposed rename from
`__chkstk` to `__stackprobe` separately from assigning a name to `sub_4045D0`.

- Transfer function names, function and instruction comments, Hex-Rays
  pseudocode comments, stack-variable names, prototypes and local type
  definitions. The plugin filters generated comments and reports skipped or
  refused edits.
- Track each port in the current session and undo individual name changes.
  The undo history ends when the session closes. Save the result explicitly
  or enable one-minute autosave.
- **Compare again** can keep every pair or just verified, manually paired
  and previously ported matches. The engine uses the retained pairs to find
  neighbors and recalculates their scores. See [how confirmed matches survive a rerun](python/bindiff/rediff.py).

The [plugin guide](python/ida_plugin/README.md) covers search syntax, the
session history and the GUI test harness.

## Local Lumina library

Start the [Python metadata service](docs/lumina-roundtrip.md) with
`python -m bindiff.lumina_server`. In either match inspector, look up
candidates by native Lumina key, control-flow fingerprint or previous
comparisons. Inspect the source match, review conflicting versions and
choose which names, function types and comments to import. IDA writes
to the active IDB. The browser keeps its own reversible overlay.

To browse proposals without importing, open **Bulk metadata…** with **Name**
selected, click **Preview batch**, then **Browse symbols…**.
[Search native and pending names together](docs/lumina-roundtrip.md#browse-symbols)
or enable **Overlay in Names** to label existing IDA rows.

To rename only the functions you explore in IDA, open **Bulk metadata…**,
select **Name** alone, then click **Preview batch** → **Import names on visit**.
[Search pending symbols](docs/lumina-roundtrip.md#import-names-on-visit)
by name or address and double-click a result to visit it. **Pause** or close
the dialog and save the IDB to resume later. **Undo last IDB batch** restores
the visited names together.

IDA bulk operations support cancellation and recovery after a process
exit. See [recovery instructions](docs/lumina-roundtrip.md#recovering-an-interrupted-operation),
[real-binary measurements](docs/lumina-real.md) and
[metadata store backups](docs/lumina-maintenance.md).

For parallel headless pipelines, choose a distinct result path per job.
Generated BinExport files and sidecars now have a unique run identifier.
Keep them with their result when reopening comparisons.

## Matching quality

The fork adds two sources of evidence to the [default matching order](bindiff.json).
**Imports** compares the external functions each function calls. **Prototypes**
uses type information collected from IDA. Both read
[metadata sidecars](bindiff_metadata.proto) alongside the exports. Existing
exports still work without them.

The order matters. Once a step takes a pair, later steps lose both candidates.
The fork changes three decisions in that process.

1. **Check calls before following them.** When paired blocks call the same
   number of functions, matching by position can pair unrelated callees and
   propagate that mistake. If both bodies have instruction counts, the
   [call-reference check](match/call_graph.h) rejects a candidate when the
   shorter body is less than half the length of the longer one.
2. **Leave uncertain pairs available.** Disabling the
   [sequence variant of call-sequence matching](https://github.com/mahmoudimus/bindiff-ng/commit/57a6932)
   by default let later passes recover better pairs. In that experiment,
   correct matches rose from 924 to 932 and wrong matches fell from 484 to 212.
3. **Resolve competing claims together.** For the remaining candidates,
   [global assignment](match/function_neighbour_assignment.cc) requires at
   least three agreeing call-graph neighbors and maximizes total agreement
   across pairs. A locally ambiguous choice can become clear when another
   function has a much stronger claim on one candidate.

You can change the matching steps and [raise the limits for large functions](python/README.md#large-function-bodies)
before loading the exports. To try callee-aware hashes and AArch64 code
similarity, pass `--config=docs/callee-matching.json`. See the
[matching notes](docs/callee-matching.md) for fixture results and limitations.

### What changed on the bundled fixtures

We compared the same engine with import matching off and on, with name
matching disabled in both runs. The four [fixture pairs](fixtures) contain
1,098 human-confirmed function pairs. Recall is the fraction recovered.

| Import matching | Correct | Wrong | Missed | Recall |
| --- | ---: | ---: | ---: | ---: |
| Off | 661 | 213 | 224 | 60.2% |
| On | 714 | 168 | 216 | 65.0% |

The net gain was **53 correct pairs**, 52 of them in libssl. The change also
displaced 36 previously correct pairs. Check your own corpus before relying
on the aggregate. The [prototype experiment](https://github.com/mahmoudimus/bindiff-ng/commit/df53d2e)
used a separate nine-pair corpus of coreutils, diffutils and findutils.

To reproduce the table, use the [native build and Python protobuf files](#build-from-source)
with the fork’s default configuration. The script reads the CLI’s effective
configuration, so user overrides can change the result.

```bash
python3 tools/scripts/measure_groundtruth.py --bindiff build/out/bindiff --compare
```

## Performance

**Repeated comparisons.** The optional [resident service](python/bindiff/server.py)
identifies exports by SHA-256 and caches completed comparisons. Concurrent
requests for the same pair share one run. The Python bindings release the GIL
during matching, so independent comparisons can run concurrently.

| Input pair | Combined size | Cold request | Cached request |
| --- | ---: | ---: | ---: |
| insider | 0.3 MB | 74 ms | 1 ms |
| libssl | 2.0 MB | 165 ms | 7 ms |
| mydoom | 0.5 MB | 67 ms | 3 ms |
| benchmark | 53.9 MB | 3,040 ms | 217 ms |

These [service timings](https://github.com/mahmoudimus/bindiff-ng/commit/b97480b)
measure reuse of a finished result. The first request still pays the full
matching cost.

**Interactive filtering.** The workbench reuses search text across rules,
narrows the previous result when possible, and caches port outcomes by match.
The [filter benchmark](https://github.com/mahmoudimus/bindiff-ng/commit/502ae4c)
checked that both implementations returned the same rows on 10,163 matches.

| Filter | Original evaluation | Optimized evaluation |
| --- | ---: | ---: |
| One substring | 8.3 ms | 2.3 ms |
| Two includes and one exclude | 15.4 ms | 3.8 ms |
| Regular expression | 16.4 ms | 9.2 ms |

**Bulk imports.** Comment and pseudocode transfer plans batch instruction
lookups across matches. The plugin also caches comments from the other export.
For CPU profiles of the native matcher and experiments that failed to improve
it, see [Profiling the differ](docs/profiling.md).

## Use BinDiff as a library

The Python distribution is `bindiff-ng`. Import it as `bindiff`. Once you have
two exports, you can run comparisons without opening IDA, launching the Java
GUI or parsing CLI output.

### Run the engine from Python

After [building the extension](#python-bindings-and-ida-plugin), run this
from the repository root with `PYTHONPATH=python python3`. It compares the
bundled files, writes a fresh database and groups matches by the algorithm
that found them. The temporary directory is removed when the example exits.

```python
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import bindiff
from bindiff.matching import preset_config

bindiff.set_config(preset_config("Default"))  # Process-wide
primary = "fixtures/insider/insider_gcc.BinExport"
secondary = "fixtures/insider/insider_lcc.BinExport"

with TemporaryDirectory() as directory:
    result = str(Path(directory) / "comparison.BinDiff")
    status = bindiff.diff(primary, secondary, result)
    if status != 0:
        raise RuntimeError(f"BinDiff failed with code {status}")

    with bindiff.BinDiffDatabase.open(result) as db:
        counts = Counter(pair.algorithm for pair in db)
        print(f"{db.num_matches()} matches")
        for algorithm, count in counts.most_common(5):
            print(count, algorithm)
```

With the 8.7.0 defaults, the example finds 105 matches, including 66 by
name hash and 18 by address sequence. For a build pipeline, keep the
database as an artifact and compare the breakdown across releases. A sudden
increase in positional matches is a reason to inspect a sample before
transferring names.

### Choose matching steps and measure them headlessly

Install the [8.8.0 wheel](https://github.com/mahmoudimus/bindiff-ng/releases/tag/v8.8.0)
for your platform and run this from the repository root. The bundled exports
need no IDA installation. Each worker gets its own configuration, so you can
compare presets without changing your IDA settings or calling `set_config`.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from bindiff import BinDiffDatabase
from bindiff.headless import run_headless
from bindiff.matching import preset_config, validate_config
from ida_plugin.diff_runner import worker_arguments

primary = Path("fixtures/insider/insider_gcc.BinExport")
secondary = Path("fixtures/insider/insider_lcc.BinExport")
name = "function: address sequence"
custom = preset_config("Default")
steps = custom["function_matching"]
steps.remove(next(step for step in steps if step["name"] == name))
validate_config(custom)

with TemporaryDirectory() as directory:
    for label, config in [("Default", preset_config("Default")),
                          ("Experimental", preset_config("Experimental")),
                          ("Without sequence", custom)]:
        output = Path(directory) / f"{label}.BinDiff"
        args = worker_arguments(primary, secondary, output, matching_config=config)
        result = run_headless(args, timeout=3600)
        if not result.ok:
            raise RuntimeError(result.message)
        with BinDiffDatabase.open(str(output)) as db:
            print(label, db.num_matches(), "function pairs")
            row = db.algorithm_statistics().get(name)
            if row is not None:
                ms = "unavailable" if row["time"] is None else f'{row["time"]:.3f} ms'
                print(f'  {row["matches"]} pairs ({row["share"]:.2f}%), '
                      f'{row["calls"]} calls, {ms}')
```

On these exports both presets found 105 pairs. Address sequence accounted
for 18 (17.14%) in each, with 21 calls under Default and 37 under Experimental.
Removing the step left 91 pairs. Setting its `confidence` to zero still ran it.
To change priority, reorder the `function_matching` or `basic_block_matching`
list. Keep at least one step in each. `bindiff.matching.catalog()` lists the
available steps, including those disabled by default.

`algorithm_statistics()` returns one row per registered algorithm. `matches`
and `share` reflect the current database, including manual edits. Function
and basic-block percentages have separate totals. `calls` and `time` describe
the original run. Time is in milliseconds and excludes nested matchers.
Both values can be `None` when timing data is missing, including in older files.

**For headless IDA Pro**, point `primary` and `secondary` at binaries or
`.i64` databases. The worker uses IDA to export them before comparing them.
Install BinExport in IDA and make sure the Python interpreter running this
script can import `idapro` (idalib). Set `IDADIR` if necessary. To keep the
result for later review, write `output` outside the temporary directory.

### Control subgroup forwarding

Install the 8.8.0 wheel or [build the extension](#python-bindings-and-ida-plugin)
and use `PYTHONPATH=python`. Run this example from the repository root. It passes unmatched groups of callers or callees
to address sequence without enabling code similarity.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from bindiff import BinDiffDatabase
from bindiff.headless import run_headless
from bindiff.matching import SUBGROUP_FORWARDING, preset_config, validate_config
from ida_plugin.diff_runner import worker_arguments

config = preset_config("Default")
steps = config["function_matching"]
index = next(i for i, s in enumerate(steps) if s["name"] == "function: address sequence")
steps.insert(index, {"name": SUBGROUP_FORWARDING, "confidence": 0.0})
validate_config(config)

with TemporaryDirectory() as directory:
    root = Path("fixtures/mydoom")
    output = Path(directory) / "forward.BinDiff"
    args = worker_arguments(root / "Mydoom-vc_orig.BinExport",
                            root / "Mydoom-vc_optz.BinExport", output,
                            matching_config=config)
    result = run_headless(args, timeout=3600)
    if not result.ok:
        raise RuntimeError(result.message)
    with BinDiffDatabase.open(str(output)) as db:
        row = db.algorithm_statistics()[SUBGROUP_FORWARDING]
        print(row["matches"], row["downstream"])  # 0 5
```

The standalone step needs an enabled step after it. Its weight is zero because
it never claims a pair. To keep code similarity and stop it from forwarding
unmatched groups, use this configuration instead.

```python
from bindiff.matching import CODE_SIMILARITY, preset_config, validate_config

config = preset_config("Experimental")
step = next(s for s in config["function_matching"] if s["name"] == CODE_SIMILARITY)
step["forward_subgroups"] = False
validate_config(config)
```

Pass `config` to `worker_arguments(..., matching_config=config)` or install
it with `bindiff.set_config(config)` between in-process comparisons.
Omitting `forward_subgroups` preserves the previous behavior (`True`).
Disabling forwarding stops groups at code similarity. Removing code similarity
lets the preceding matcher pass groups directly to the next step.

`downstream` counts pairs found by other nested matchers at the same level
during the run. A pair can count for several ancestors. Keep those counts
separate from direct matches and shares. To measure the effect on the result,
compare the actual pairs across runs. Older databases return `None` for the
missing counter.

### Read an existing result without the extension

The reader only needs Python 3.10+ with SQLite. After running the
[sample comparison](#compare-the-sample-files), start `PYTHONPATH=python python3` in
the repository root and try this example.

```python
from bindiff import BinDiffDatabase

with BinDiffDatabase.open("build/sample/insider_gcc_vs_insider_lcc.BinDiff") as db:
    print(f"{db.num_matches()} matches")
    for pair in db.matches()[:5]:
        print(pair.name_primary, pair.name_secondary, pair.similarity)
```

The [database API](python/bindiff/database.py) opens read-only by default.
Writable sessions support manual pairing, verification, deletion, commit
and rollback. Use `db.instruction_matches(pair.id)` to map individual
instruction addresses within a matched function.

### Why did those functions match?

Open a result after the original comparison has finished. Choose a pair and
check which step matched it, which other candidates competed and whether
anyone subsequently edited that pair.

```python
from bindiff import BinDiffDatabase

with BinDiffDatabase.open("build/sample/insider_gcc_vs_insider_lcc.BinDiff") as db:
    pair = db.matches()[0]
    print(pair.name_primary, pair.name_secondary, pair.algorithm)
    details = db.match_details(pair.id)
    for kind, value in details.get("facts", []):
        print(kind, value)
    for left, right, step, score, reason in details.get("candidates", []):
        print(left, right, step, score, reason)
    for action, when in details.get("history", []):
        print(when, action)
```

Older files still open. Each optional SQLite table contributes a key when
available. `db.match_details()` returns the full stored values.
`db.match_evidence()` includes block counts and review hints alongside a
preview of up to 64 records per category and 512 characters per text field.

| Table | Python key | What survives reopening |
| --- | --- | --- |
| `function_metadata` | `metadata` | Side (1 or 2), feature name, kind and value from the supplied sidecars. These can include prototypes, frame layouts, imports and serialized feature vectors. |
| `match_evidence` | `facts` | Recorded matching step, matched counts and supporting observations. A shared attribute alone doesn't prove the step used it. |
| `match_candidates` | `candidates` | Recorded competitors involving either address, with matcher-specific scores and rejection reasons. Scores from different algorithms may use different scales. |
| `diff_provenance` | `provenance` | Run configuration, step order, engine version, input hashes and exporter versions when available. Check `candidates_truncated` for capture limits. |
| `review_history` | `history` | Address-pair decisions, including additions, confirmations, removals and browser undo/redo. Migrated reviews can lack timestamps. |

A manual match can reuse an engine pair's addresses. Both Python readers
hide the original facts and candidates while that pair is manual. Browser
undo can restore them. The original run configuration and sidecar values
remain snapshots even if the IDB changes.

**Before sharing a download**, check the stored metadata. The file can
include proprietary symbol names, prototypes, configuration and review
decisions, even for removed matches. Browser undo snapshots and the undo
cursor stay local.

### Choose how to integrate

| Goal | Interface |
| --- | --- |
| Report progress or cancel | Pass `progress=callback` to [`bindiff.diff`](python/bindiff/core.pyx). The callback receives the step name, index, step count and match count. Returning `False` saves a partial result. |
| Resume with fixed pairs | `bindiff.incremental_diff(primary, secondary, seed, output)` keeps all applicable pairs in the seed and returns the number of new matches or a negative error code. Supply a separate output path to preserve the seed. |
| Customize a run | Use `bindiff.set_config()` between runs. Configuration is process-wide. Supplying a matching-step list replaces the entire list. |
| Share results across processes | Run the [resident service](python/bindiff/server.py) and use a [blocking or asynchronous Qt client](python/bindiff/client.py). |
| Embed in a C++ build | Link the in-tree [`bindiff_shared` static target](CMakeLists.txt). See [`Read`, `MatchingContext` and `Diff`](differ.h) and the [binding implementation](python/bindiff/wrappers.cc) for setup and cleanup. These are source-level interfaces. |

## Build from source

Use a recent CMake, Ninja, Git and a C++20 compiler. Keep BinExport next to
the fork. CMake uses BinExport’s bundled Boost headers and downloads the other
native dependencies. These shell commands build the CLI and both native
test suites without the IDA SDK. Omit `-DBINEXPORT_ENABLE_IDAPRO=OFF` for
the native IDA plugins and SDK tests.

```bash
git clone https://github.com/google/binexport.git
git clone -b fork-next https://github.com/mahmoudimus/bindiff-ng.git
cd bindiff-ng
cmake -S . -B build/out -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DBINEXPORT_ENABLE_IDAPRO=OFF \
  -DBUILD_TESTING=ON -DBINDIFF_BUILD_TESTING=ON
cmake --build build/out --target all _deps/binexport-build/all
ctest --test-dir build/out --output-on-failure
```

### Compare the sample files

```bash
mkdir -p build/sample
build/out/bindiff --config=bindiff.json \
  --primary=fixtures/insider/insider_gcc.BinExport \
  --secondary=fixtures/insider/insider_lcc.BinExport \
  --output_dir=build/sample
```

### Python bindings and IDA plugin

Use the Python environment that will load the extension. Generate both
protobuf modules with the compiler from the same native build. The fixture
benchmark only needs these modules and the Python protobuf runtime.

```bash
python3 -m pip install 'protobuf>=7.35.1'
PROTOC=build/out/_deps/protobuf-build/protoc
mkdir -p python/bindiff/_pb
touch python/bindiff/_pb/__init__.py
"$PROTOC" -I ../binexport --python_out=python/bindiff/_pb binexport2.proto
"$PROTOC" -I . --python_out=python/bindiff/_pb bindiff_metadata.proto
```

For an in-place development build, use the interpreter and architecture
that IDA uses. Keep a dedicated SDK-free build directory for the extension.
The linker scans the directory for archives and can pick up libraries for
other platforms from an unpacked IDA SDK. Rebuild the extension after
changing the native engine.

```bash
python3 -m pip install 'setuptools>=77' wheel 'Cython>=3'
export BINDIFF_BUILD_DIR="$PWD/build/out"
(cd python && python3 setup.py build_ext --inplace)
```

On macOS or Linux, [the development installer](tools/scripts/install_dev_plugin.sh)
links the manifest and Python directory into IDA’s plugins folder. It
**replaces the existing `bindiff-ng` plugin directory**. Back up local edits
there before running `tools/scripts/install_dev_plugin.sh`, then restart IDA.
Avoid linking the whole repository because the build tree links back to it.

See also the [architecture](python/ARCHITECTURE.md), [manual](docs/README.md)
and [matching concepts](docs/concepts.md).

### Java GUI and yFiles

Building the Java based GUI requires the commercial third-party graph
visualisation library [yFiles](https://www.yworks.com/products/yfiles) for graph
display and layout. This library is immensely powerful, and not easily
replaceable.

To build, BinDiff uses Gradle 6.x and Java 11 LTS. Refer to its
[installation guide](https://docs.gradle.org/6.8.3/userguide/installation.html)
for instructions on how to install.

Assuming you are a yFiles license holder, set the `YFILES_DIR` environment
variable to a directory containing the yFiles `y.jar` and `ysvg.jar`.

Note: BinDiff still uses the older 2.x branch of yFiles.

Then invoke Gradle to download external dependencies and build:

Windows:
```
set YFILES_DIR=<path\to\yfiles_2.17>
cd java
gradle shadowJar
```

Linux or macOS:

```
export YFILES_DIR=<path/to/yfiles_2.17>
cd java
gradle shadowJar
```

Afterwards the directory `ui/build/libs` in the `java` sub-directory should
contain the self-contained `bindiff-ui-all.jar` artifact, which can be run
using the standard `java -jar` command.

## Further reading / Similar tools

The original papers outlining the general ideas behind BinDiff:

* Thomas Dullien and Rolf Rolles. *Graph-Based Comparison of Executable
  Objects*. [bindiffsstic05-1.pdf](docs/papers/bindiffsstic05-1.pdf).
  SSTIC ’05, Symposium sur la Sécurité des Technologies de l’Information et des
  Communications. 2005.
* Halvar Flake. *Structural Comparison of Executable Objects*.
  [dimva_paper2.pdf](docs/papers/dimva_paper2.pdf). pp 161-173. Detection of
  Intrusions and Malware & Vulnerability Assessment. 2004.3-88579-375-X.

Other tools in the same problem space:

* [Diaphora](https://github.com/joxeankoret/diaphora), an advanced program
  diffing tool implementing many of the same ideas.
* [TurboDiff](https://www.coresecurity.com/core-labs/open-source-tools/turbodiff-cs), a now-defunct program diffing plugin for IDA Pro.

Projects using BinDiff:

* [VxSig](https://github.com/google/vxsig), a tool to automatically generate
  AV byte signatures from sets of similar binaries.

## License

Copyright 2011-2026 Google LLC.

BinDiff is licensed under the terms of the Apache license. See
[LICENSE](LICENSE) for more information.

## Getting Involved

If you want to contribute, please read [CONTRIBUTING.md](CONTRIBUTING.md)
before sending pull requests. You can also report bugs or file feature
requests.
