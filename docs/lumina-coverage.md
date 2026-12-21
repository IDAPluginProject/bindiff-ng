# What exact Lumina keys add to BinDiff-NG

[IDA 9.4 round trip](lumina-roundtrip.md) · [Per-fixture counts](lumina-coverage.json)

**Use exact keys as a second pass for review.** On 104,247 labelled pairs
with keys on both sides, structural matching recovered 52,735 (50.59%).
18,263 pairs shared a key (17.52%). Requiring a unique secondary donor
recovered 7,638 (7.33%), with 837 wrong assignments. Of the correct
assignments, 7,131 were already correct structurally.

Looking only at unmatched primary functions yielded 214 correct and 522
wrong suggestions. Mac libclang accounts for 519 of those disagreements.
Requiring uniqueness across both databases and two free endpoints yielded
188 suggestions. All 168 labelled proposals agreed and 20 were unlabelled. That takes
structural coverage from 52,911 to 53,079 of 104,828 labelled pairs across
the 18 comparable fixtures (+0.16 percentage points). This rule was evaluated
on the same data used to select it. Test it on held-out builds before enabling
automatic imports. Three libclang comparisons dominate these pooled counts.

The server experiment used one locally compiled function. For the coverage
experiment IDA calculated keys locally for 311,995 functions across 36 inputs.
No fixture metadata went to the server. The counts below measure matching
potential with a fully populated secondary index. They do not measure how
many functions a real Lumina server knows.

| Pair | Reference | Truth | Both keys available | Equal keys | Correct unique donor | Wrong unique donor | Structural correct | Default correct | Extra correct / wrong |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| clang-arm | DWARF | 32575 | 32063 | 7467 | 4101 | 43 | 23998 | 23998 | 43 / 0 |
| clang-mac | symbols | 34638 | 34638 | 6027 | 1029 | 776 | 10466 | 34544 | 56 / 0 |
| clang-x86 | DWARF | 32901 | 32898 | 3325 | 1509 | 17 | 15604 | 15604 | 34 / 0 |
| cu-du-81-830-O2 | unique symbols | 130 | 130 | 76 | 70 | 0 | 114 | 116 | 0 / 0 |
| cu-sort-81-830-O2 | unique symbols | 126 | 126 | 60 | 59 | 0 | 98 | 95 | 2 / 0 |
| cu830-date-O0-O2 | unique symbols | 97 | 97 | 2 | 2 | 0 | 40 | 53 | 0 / 0 |
| cu830-du-O0-O2 | unique symbols | 186 | 186 | 2 | 2 | 0 | 57 | 82 | 0 / 0 |
| cu830-ls-O0-O2 | unique symbols | 219 | 219 | 2 | 2 | 0 | 59 | 80 | 0 / 0 |
| cu830-sort-O0-O2 | unique symbols | 198 | 198 | 2 | 2 | 0 | 35 | 60 | 0 / 0 |
| du-diff-34-36-O2 | unique symbols | 217 | 217 | 178 | 161 | 1 | 210 | 210 | 0 / 0 |
| du-diff36-O0-O2 | unique symbols | 221 | 221 | 2 | 1 | 0 | 63 | 86 | 0 / 0 |
| fu46-find-O0-O2 | unique symbols | 405 | 405 | 2 | 1 | 0 | 132 | 172 | 0 / 0 |
| insider | fixture | 99 | 33 | 1 | 0 | 0 | 26 | 84 | 0 / 0 |
| libpng | DWARF | 440 | 440 | 246 | 226 | 0 | 341 | 341 | 17 / 0 |
| libssl | fixture | 737 | 737 | 358 | 48 | 0 | 405 | 737 | 0 / 0 |
| minievil | fixture | 20 | 20 | 13 | 2 | 0 | 16 | 17 | 0 / 0 |
| mydoom | fixture | 242 | — | — | — | — | 205 | 239 | — |
| sqlite | DWARF | 1499 | 1499 | 460 | 397 | 0 | 1164 | 1164 | 15 / 0 |
| zlib | DWARF | 120 | 120 | 40 | 26 | 0 | 83 | 83 | 1 / 0 |

Each primary function queries the entire secondary database, including
functions outside the reference set. Equal keys include duplicates. A unique
donor counts as correct only when its address agrees with the reference.
Structural disables name hash and the feature imports/v1 step. Default uses the local build’s effective configuration (77,765 correct across 105,070 labels). Local v8.7.0 build at 9a4aac0.
Extra counts only keys unique on both sides where both endpoints are still
free after structural matching. Wrong means disagreement with the reference.
Symbol-derived references are weaker evidence than independent debug labels.
The stripped pairs use only labels present in both stripped exports.

Mydoom lacks original inputs or IDBs. Its saved exports support structural
scoring alone. Insider has 66 import addresses without function bodies.
In ARM64 libclang, IDA placed 527 labelled addresses inside other functions,
affecting 512 pairs. Three x86 libclang targets lacked function starts too.

## Reproduction

Use [lumina_keys.py](../tools/scripts/lumina_keys.py) for each input and
[lumina_benchmark.py](../tools/scripts/lumina_benchmark.py) for both matching
profiles. Their module headers specify the file formats and invocation.
Reproduction requires the original local corpus and IDA 9.4.
