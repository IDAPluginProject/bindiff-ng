# Call-position confidence and independent libclang references

See the [complete ARM64 rerun and held-out calibration](CALIBRATION.md) for newer results. The partial comparison below is historical.

See [Reviewing positional ties](AMBIGUITY.md) for per-match eligible alternatives and reproducibility results.

## What the score measures

The function step casts one vote. Every matched block also casts a vote.
BinDiff takes the mean weight and applies a sigmoid with midpoint 0.5 and
slope parameter 10. There is no explicit penalty for competing callees at
the same position. The default function weights are 0.1 for exact position,
0 for topology and 0.4 for neighbor assignment.

An exact position is the block's traversal level and the call's index within
that block. Several blocks can have the same level. A tie can pass through
both position steps and reach neighbor assignment. That last step gets
credit. The trace distinguishes that route from assignment without a
positional tie. It also recalculates the score holding the pair and every
block vote fixed while replacing the single function vote.

The original Homebrew 22.1.8 and 23.1.2 dylibs have no embedded DWARF or
debug map. No local dSYM matched their UUIDs. Of 1,731 neighbor assignments
on that pair, 314 came through positional ties. The original symbol
reference leaves all 314 unscored. Of the 227 additions in the earlier
large-body experiment, 85 were such assignments. For example, 0x46c20
→ 0x177e58 had six neighbor votes, five matched blocks and a score of
0.583. Giving the function the exact-position weight produces 0.458,
and the topology weight produces 0.417.

## Independent benchmark

These are different binaries from the Homebrew pair. Reference addresses
are specific to the two files in each row. Do not use them for other builds.

| Debian architecture | libclang1 binary and matching dbgsym package versions |
| --- | --- |
| amd64 | 16.0.6-15~deb12u1 and 19.1.7-3~deb12u1 |
| arm64 | 22.1.8-4 and 23.1.8-1 |

The binaries came from Debian's main package pool and the debug files from
the corresponding debian-debug pool. Strip each shared library with
`llvm-objcopy --strip-all --remove-section=.gnu_debuglink`. Analyze the
stripped copies in fresh IDA databases without importing debug information.
Use BinExport and remove both function-name fields from every vertex,
including imports. Use no metadata sidecars. The matcher gets only those
masked exports. String literals and the actual program bytes remain.

The reference builder checks the GNU build ID and executable text address
range against the detached ELF before pairing anything. It requires a
concrete DWARF subprogram with a contiguous range, a unique entry PC and
an unambiguous FUNC symbol from the debug file. The key is the compilation
unit path, subprogram name and linkage name. The last field distinguishes
overloads. The script excludes aliases, ambiguous entries, recognized
compiler-generated names, inlined instances and addresses absent from
either export's normal function vertices. It checks input SHA-256 values
and rejects result rows with recovered function names or name-hash matches.

This is partial evidence of source identity. It favors identities that
survived both builds. A rename, split, merge or move may have no reference.
A prediction agrees when the reference supplies that pair. It conflicts
when at least one endpoint has a different reference partner. With neither
endpoint labeled, the prediction is unknown and excluded from precision
and Brier scores. The strict sensitivity check excludes single-end conflicts
as well. A lower Brier score means lower mean squared error against these
binary labels. The engine's raw confidence is a heuristic.

## Results

On x86-64, 32,901 of 33,329 shared identities survived the export filter.
Of 39,246 predictions, 15,604 agreed, 14,566 conflicted and 9,076 were
unknown. Counting only conflicts where both endpoints had labels leaves
10,004 conflicts.

Of 4,873 neighbor assignments following a positional tie, 311 had no
label. Only 634 of 4,562 labeled predictions agreed (13.9%). Even requiring
labels on both endpoints gives 634 of 3,490 (18.2%). Of 4,128 labeled
predictions scoring at least 0.90, 3,613 conflicted.

One disagreement at 25391184 → 27971664 came from a 12 × 1 group.
With 23 block votes, reducing the function weight from 0.4 to zero
moved confidence from 0.990 to 0.988. Across labeled forwarded pairs,
the Brier score moved from 0.768 to 0.755 with the exact-position weight
and 0.750 with the topology weight.

Disabling both position steps on x86-64 removed 8,556 predictions and
added 8,180. That cost 571 agreements and added 297 conflicts. The two
steps also affect later decisions. Keep them enabled. Tracing on and off
in the same CLI produced identical function rows. The prior Python wheel
chose the same pairs but differed on 15 rows of match metadata. The [component order experiment](AMBIGUITY.md#controlled-reversal-and-fixture-rerun) reproduced every discrepancy.

### Does group size transfer?

The ARM64 comparison is exploratory. IDA finished version 22. Version 23
remained in autoanalysis for over 45 minutes. A separate copy exported
after 720 seconds of analysis, before completion. This can affect both
coverage and call positions. Of 37,641 common identities, 30,188 appeared
in both exports. Among 37,857 predictions, 22,349 agreed, 6,566 conflicted
and 8,942 were unknown. The prior wheel chose identical pairs with seven
different metadata rows.

Agreement among labeled neighbor assignments following positional ties:

| Larger candidate set | amd64 | arm64 (partial) |
| --- | ---: | ---: |
| 2–4 | 153/204 (75.0%) | 118/186 (63.4%) |
| 5–31 | 214/421 (50.8%) | 148/280 (52.9%) |
| 32+ | 267/3,937 (6.8%) | 21/39 (53.8%) |

The largest ARM64 groups had 77 unknowns out of 116. On the 505 labeled
ARM64 assignments, the frozen x86 rates scored 0.265 Brier, worse than
the current 0.255 and better than a constant x86 rate (0.430). Reducing
the function vote to zero scored 0.241, but hurt the x86 subset with
at most one matched block (0.317 to 0.383, 39 labels). Keep group size
as review context. Neither experiment justifies changing default scores.

## Fixture rerun

| Input | Pairs | Agree / conflict / missed in fixture truth | Seconds |
| --- | ---: | ---: | ---: |
| insider | 105 | 84 / 4 / 11 | 0.036 |
| libssl | 737 | 737 / 0 / 0 | 0.180 |
| minievil | 96 | 17 / 3 / 0 | 0.036 |
| mydoom | 245 | 239 / 1 / 2 | 0.049 |
| Generated scale | 105,001 | — | 2.798 |
| Homebrew | 41,334 | — | 134.269 |
| Debian amd64 | 39,246 | See above | 238.862 |
| Debian arm64 (partial) | 37,857 | See above | 410.834 |

Single runs under concurrent load, excluding IDA. No positional ties
reached neighbor assignment on the four small fixtures or scale case.

## Reproduce

Use a freshly built CLI, the matching Python package, and LLVM tools on PATH.
Use an empty result directory and a fresh trace path. Substitute your input
paths below. This example uses the x86-64 pair.

```sh
python tools/scripts/mask_export_names.py clang16.so.BinExport masked16.BinExport
python tools/scripts/mask_export_names.py clang19.so.BinExport masked19.BinExport
mkdir results
BINDIFF_CALL_TRACE="$PWD/trace.csv" build/upstream-native/bindiff \
  --nologo --config bindiff.json --primary masked16.BinExport \
  --secondary masked19.BinExport --output_dir results --output_format=bin
python tools/scripts/clang_dwarf.py clang16.so clang19.so clang16.debug clang19.debug \
  results/*.BinDiff labels.csv --exports masked16.BinExport masked19.BinExport \
  --truth reference.csv > reference.json
python tools/scripts/call_confidence.py results/*.BinDiff trace.csv reference.csv > scores.json
```

The trace is opt-in for single-pair CLI comparisons. Addresses in the
trace are decimal. Left and right counts are the candidate sets entering
assignment, before splitting into connected components. The scorer
checks every assignment against its stored confidence. For a second
architecture add `--training /path/to/first/scores.json` to the final
command to evaluate the first pair's frozen group rates. The comparison
uses the larger side of the candidate group, binned as 2–4, 5–31 and
32 or more. The first pair informed these cutoffs. The second shares
source families, so this experiment cannot establish general calibration.
