# Reviewing positional ties

New comparisons store neighbor assignment evidence in the optional
`match_ambiguity` table. No tracing flag is required for the UIs.
In IDA the **Ambiguity** column shows the route and eligible alternatives
on the primary and secondary sides. In the browser, open a matched
function for the counts or filter by **Positional ties** or **Eligible
alternatives**. Missing evidence is unknown. Manual reassignment hides
the previous evidence. Undoing a removal restores the original record.

### Two-phase assignment

Within one neighbor assignment, the engine registers every chosen pair
across all connected components. It then matches blocks and computes
confidence for those pairs. A caller can now use a callee selected in
the same assignment even when the callee has a higher address. A callee
discovered in a later assignment still cannot influence the earlier pass.

### Optional CSV audit

A high score can coexist with many competing functions. To inspect the
candidate groups for neighbor assignments, run one comparison with the
trace enabled. Use fresh paths for both CSV files and an empty output directory.

```sh
mkdir results
BINDIFF_CALL_TRACE="$PWD/trace.csv" build/upstream-native/bindiff \
  --nologo --config bindiff.json --primary a.BinExport --secondary b.BinExport \
  --output_dir results --output_format=bin
python3 tools/scripts/call_confidence.py results/*.BinDiff trace.csv --ambiguity review.csv
```

The script opens the database read-only and checks that the traced pairs
and scores cover the neighbor assignments exactly once. It writes a CSV
with one row per assignment and prints a JSON summary. Without a reference
all labels are unknown. For a labeled run, supply the [reference file](CONFIDENCE.md)
after `trace.csv`.

* `primary` and `secondary` are hexadecimal addresses. `confidence` is
  the original traced score.
* `positional_tie=1` means the match passed through a positional tie.
  `via` records `exact`, `topology`, or `exact+topology`. A direct assignment
  has `positional_tie=0` and can still have competing candidates.
* `left` and `right` count functions entering assignment before connected
  components are separated. `other_left` and `other_right` exclude the
  chosen function on each side. For example, a 12 × 1 group contains 11
  other primary functions and zero other secondary functions. Some may
  have no eligible edge to the selected partner.
* `eligible_other_left` counts other primary functions with an assignment
  edge to this secondary. `eligible_other_right` counts other secondary
  functions with an edge to this primary. Both counts are taken after
  the vote and size checks, before assignment. Some choices may have
  been assigned to other functions. Older traces report `unknown`.
  Zero on both sides means this pair had no competing eligible edges
  in this step, even if it came from a positional tie.

Filter by `positional_tie` and inspect both counts alongside confidence.
These counts describe the search group. They do not estimate error probability.
Matches from other algorithms are outside this report.

## Reading the evidence

On the Homebrew comparison, 0x46c20 → 0x177e58 scored 0.583. Five
functions on the left and two on the right arrived at neighbor assignment.
Only one other primary function had an eligible edge to this secondary.
The selected primary had no other eligible secondary. This is a reason
to inspect the alternative on the left. It says nothing definitive about
which source function was compiled at either address.

## Research and next experiments

* [LENA](https://ieeexplore.ieee.org/document/11570086) studies how ties
  affect rank metrics. Equal retrieval scores and shared call positions
  are different kinds of ties. For BinDiff, record the competing edges
  and test how often the same pair survives removal of one supporting
  vote before trying to predict correctness.
* [EXHIB](https://arxiv.org/abs/2604.01554) finds that model performance
  varies across five real-world datasets. Freeze thresholds on one
  project and evaluate on unseen projects. Our two libclang comparisons
  share source families and differ in versions and analysis coverage.
  They cannot isolate the effect of architecture.
* [Assemblage](https://proceedings.neurips.cc/paper_files/paper/2024/file/6bbefc73a187dd42e0dc065b4e7a0615-Paper-Datasets_and_Benchmarks_Track.pdf)
  demonstrates systematic collection of build metadata. Compile the same
  source revision across optimization levels and hold out the debug data.
  This would separate compiler variation from source changes.
* [Cross-Inlining Binary Function Similarity Detection](https://arxiv.org/abs/2401.05739)
  maps shared source functions across builds with different inlining.
  Add an independent evaluation track for split and merged functions.
  Keep those cases out of the unique-entry reference until the evaluator
  can represent multiple correct partners.

## What the additional counts explain

Among neighbor assignments reached through a positional tie, count a
pair as contested if either endpoint has another eligible partner.
These are the same [DWARF references and exclusions](CONFIDENCE.md).
Each fraction is agreements over labeled predictions.

| Comparison | Neither endpoint contested | At least one contested | Unlabeled, by group |
| --- | ---: | ---: | ---: |
| Debian amd64 | 160/215 (74.4%) | 474/4,347 (10.9%) | 65 / 246 |
| Debian arm64, partial | 123/177 (69.5%) | 164/328 (50.0%) | 44 / 132 |

For instance, x86-64 pair 25391184 → 27971664 scored 0.990.
All 11 other primary functions competing for the same secondary passed
the eligibility checks. The DWARF identity disagreed with the prediction.
The two builds show why an automatic rejection threshold would be risky.

## Why identical function pairs had different metadata

The old wheel and CLI agreed on function partners. They disagreed on
metadata for 15 x86-64 and seven ARM64 pairs. All 22 had different
call-reference block assignments. A function assignment immediately
matches its basic blocks. At that point a call to a matched function
can serve as a reference. A call to a function still waiting for its
turn cannot. This affects which blocks are available to later steps,
the instruction counts, flags and votes used to compute confidence.

The function assignment solver sorted the rows and columns inside each
connected component. It visited components in hash table order. The
first fix visited components by lowest primary address, making the order
repeatable. Higher-address callees could still be unavailable to an earlier
caller. Two-phase assignment addresses that remaining dependency.

The regression with two independent components failed 9 of 20 runs
before the change and passed 100 of 100 afterward. The original wheel
recorded no discovery trace. Function IDs follow sorted order and cannot
reconstruct that history. To inspect historical differences, use the
second comparison's trace and original exports:

```sh
PYTHONPATH=python python tools/scripts/compare_assignment_order.py \
  first.BinDiff second.BinDiff second.csv primary.BinExport secondary.BinExport > changes.csv
```

### One-phase baseline and controlled reversal

In a separate experimental build, changing only the component comparator
from ascending to descending reproduced both historical metadata tuples
for every one of the 15 amd64 and seven arm64 discrepancies. Compared
fields were similarity, confidence, matched block, edge and instruction
counts, flags and algorithm ID. The two orders changed 21 and 16 rows
respectively, revealing another 15 sensitive rows. No function partners
changed. This demonstrates the mechanism without reconstructing the
historical sequence. The working tree uses ascending order.

The traced CLI and independently rebuilt Python extension agreed on
every column of 224,621 function, 3,266,181 block and 14,180,083
instruction rows. Function pairs were unchanged from the previous CLI.
Times in seconds are single runs under concurrent load, excluding export.

| Fixture | Function pairs | CLI | Python |
| --- | ---: | ---: | ---: |
| insider | 105 | 0.262 | 0.036 |
| libssl | 737 | 0.423 | 0.176 |
| minievil | 96 | 0.085 | 0.037 |
| mydoom | 245 | 0.130 | 0.045 |
| Synthetic scale | 105,001 | 5.722 | 2.377 |
| Homebrew libclang | 41,334 | 94.425 | 80.429 |
| Debian amd64 | 39,246 | 270.631 | 264.095 |
| Debian arm64, partial | 37,857 | 368.078 | 384.973 |

One amd64 body exceeded the existing instruction limit and was discarded
in both runs. The ARM64 comparison reused the partial version 23 export.

### Two-phase fixture rerun

No function partners changed relative to the one-phase baseline.
The last three columns show the count of changed function records
and net changes in matched blocks and instructions. Times are single
runs in seconds under concurrent load and exclude export.

| Fixture | Pairs | CLI | Python | Changed | Blocks | Instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| insider | 105 | 0.040 | 0.098 | 0 | 0 | 0 |
| libssl | 737 | 0.213 | 0.416 | 0 | 0 | 0 |
| minievil | 96 | 0.041 | 0.124 | 0 | 0 | 0 |
| mydoom | 245 | 0.049 | 0.114 | 0 | 0 | 0 |
| Synthetic scale | 105,001 | 2.967 | 13.608 | 0 | 0 | 0 |
| Homebrew libclang | 41,334 | 165.117 | 119.263 | 2 | 0 | +5 |
| Debian amd64 | 39,246 | 193.057 | 220.889 | 58 | +70 | +130 |
| Debian arm64, partial | 37,857 | 399.916 | 381.033 | 42 | +419 | +817 |

The CLI with tracing and Python without tracing agreed on every column
of 224,621 function, 3,266,670 block and 14,181,035 instruction rows
and on the 18,714 stored ambiguity records. The amd64 fixture still
excludes one oversized body. The arm64 export is still partial.

Treat increased block coverage cautiously. Of the changed amd64 pairs,
22 agreed with the independent reference, 21 conflicted and 15 were
unlabeled. Of the changed arm64 pairs, 21 agreed, 17 conflicted and
four were unlabeled. Confidence rose for 25 of the 38 conflicting
pairs. The reference labels function identity only. It cannot establish
which individual blocks are correct.

Reversing the component comparator in a separate two-phase build changed
zero function, block, instruction or ambiguity rows on both Debian pairs.
The equivalent one-phase control changed 21 amd64 and 16 arm64 function
records. This checks the component-order dependency on these inputs.
