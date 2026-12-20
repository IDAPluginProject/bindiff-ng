# Can we use confidence to predict a correct match?

A function score of 0.95 does not guarantee 95% accuracy. The inspector
shows the underlying matching steps, the counts of blocks credited to
each step, and eligible alternatives where available. The following
experiment changes no production scores or review thresholds.

## Complete ARM64 reference

The original Debian arm64 libclang 23.1.8-1 comparison used a truncated
IDA 9.4 export. That export remains a regression fixture only. With default
settings, IDA's AU_USED queue reached 0xf3bf51 and went back to 0xef793d
while the function count remained at 43,384. A stable count alone cannot
tell us whether analysis is complete.

[The export script](../tools/scripts/arm64_export.py) recognizes the exact
stripped version 23 image by SHA-256. While the next AU_USED address is
in [0xef0000, 0xf3c000), it temporarily clears AF_JUMPTBL. It restores
and verifies the original flags on exit from that range. Other analysis
queues can interleave. This can affect switch recovery, so queue completion
does not establish equivalence to a default run. The change applies to
this scratch analysis only. Globally disabling jump-table recognition
lost thousands of functions during discovery and was rejected.

Use a new writable directory and fresh stripped copies as described in
[the reference setup](CONFIDENCE.md). Run this command once per copy:

```sh
"$IDA" -A "-S$PWD/tools/scripts/arm64_export.py" /scratch/clang23.so
```

Inspect the adjacent .status file for COMPLETE and EXPORT. The script
requires both auto_wait() and auto_is_ok() before exporting. The comparison
used the previously completed default libclang 22 export. The final
version 23 run took 507 seconds to drain its queues and finished export
at 554 seconds. IDA counted 48,205 functions. BinExport emitted 49,094
functions and 5,977,636 instructions. Two runs produced identical export
content after removing the timestamp. The reference now contains 32,575
pairs, up from 30,188.

## Project-held-out design

We added [three independent optimization pairs](OPTIMIZATION_CORPUS.md).
Together with x86-64 and completed ARM64 libclang these form four projects
and five comparisons. Hold out an entire project, including both libclang
comparisons together. Train on the remaining projects and repeat. Only
the independent DWARF comparisons enter this experiment. Match names
are masked. The scorer checks the executable hashes, rejects ambiguous
reference addresses, and validates the reference CSV digest when provided.

The primary evaluation counts a different known partner on either side
as a conflict. The strict check requires labels on both sides. Predictions
with neither side known are excluded in both cases. The unit is a predicted
function pair, not an individual block. Brier score is the mean squared
error against agreement (1) or conflict (0). Lower is better. The macro
average gives each held-out project equal weight.

* **Raw** uses the existing confidence directly.
* **Decile** estimates the agreement rate for each tenth of the score
  range with 20 pseudo-observations at its midpoint.
* **Competition** subdivides each decile into contested, uncontested
  and evidence unavailable. It smooths each subgroup with 20 observations
  at the parent rate.
* **Balanced** is a follow-up sensitivity check. Each training project
  gets the same total weight, preserving the total labeled training count.
  This tests how much the disproportionately large libclang corpus matters.

Pass the same project identifier for both architectures. Each argument
group takes a project, comparison database, reference CSV and reference
JSON. The JSON comes from clang_dwarf.py with --truth and --exports.

```sh
python3 tools/scripts/calibrate_matches.py \
  --fixture libclang amd64/run.BinDiff amd64/reference.csv amd64/reference.json \
  --fixture libclang arm64/run.BinDiff arm64/reference.csv arm64/reference.json \
  --fixture sqlite sqlite/O1_vs_O3.BinDiff sqlite/reference.csv sqlite/reference.json \
  --fixture libpng libpng/O1_vs_O3.BinDiff libpng/reference.csv libpng/reference.json \
  --fixture zlib zlib/O1_vs_O3.BinDiff zlib/reference.csv zlib/reference.json
```

## Results

| Held-out project | Labeled predictions | Raw | Decile | Competition | Balanced |
| --- | ---: | ---: | ---: | ---: | ---: |
| libclang | 60,988 | 0.2872 | 0.2834 | 0.2500 | 0.2453 |
| libpng | 359 | 0.0416 | 0.1228 | 0.1063 | 0.0565 |
| SQLite | 1,314 | 0.0754 | 0.1521 | 0.1294 | 0.0692 |
| zlib | 93 | 0.0907 | 0.1383 | 0.1043 | 0.0703 |
| **Project mean** | | **0.1237** | **0.1741** | **0.1475** | **0.1103** |
| **Strict project mean** | | **0.1032** | **0.1371** | **0.1213** | **0.0978** |

The balanced variant improves the mean under both labeling rules, but
makes libpng worse. With four projects, only one version-comparison
family, and a weighting choice informed by preliminary results, we need
fresh projects before adopting a new default. In particular, of 50,709
labeled libclang predictions with confidence at least 0.90, 14,844
conflicted with the reference. Use the inspector to check the evidence.

The completed ARM64 run produced 40,911 predictions. Of those, 23,998
agreed with the reference, 6,820 conflicted and 10,093 were unknown.
All 30,188 original reference pairs survived, with 2,387 new pairs.
The new and partial runs shared 31,399 predictions. The completed run
added 9,512 and dropped 6,458. Both coverage and analysis settings
changed, so these differences cannot be attributed to the matcher alone.

The CLI took 373.272 seconds and Python took 376.931 seconds under
concurrent load. They agreed on all 40,911 function, 1,234,510 block,
6,051,739 instruction and 5,042 ambiguity records. All eight original
fixtures, including the old partial ARM64 input and synthetic scale case,
reproduced the [two-phase baseline](AMBIGUITY.md#two-phase-fixture-rerun)
exactly. The three new optimization pairs also reproduced identical
references, labels and traces on a second clean build.
