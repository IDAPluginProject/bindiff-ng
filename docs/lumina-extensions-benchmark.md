# Local metadata evidence across 27 comparisons

All 54 native comparisons were rerun on the existing exports. Native keys
came from the previous IDA 9.4 extractions. Structural fingerprints were
recomputed from the exported flow graphs. These offline counts measure
candidate quality. The inspectors never change the engine assignments.

Structural disables name hash and feature imports/v1. Default uses the
effective local configuration and can use symbol evidence. Those scores
are not independent where symbols also supply labels. Extra columns show
**correct / wrong / unlabelled** suggestions among functions left free by
structural matching, requiring a key or fingerprint unique on both sides
and two unused endpoints. The columns can overlap. Do not add them.

Across 106,852 labels the structural run recovered 54,393 correct pairs
and the default run recovered 79,058. All 27 per-fixture baseline rows
reproduced exactly. These results measure coverage, not runtime.

| Evidence | Unique donor correct / wrong | Extra correct / wrong / unlabelled |
|---|---:|---:|
| Native IDA keys (26 pairs) | 8,214 / 839 | 174 / 0 / 20 |
| CFG and mnemonics (27 pairs) | 8,494 / 328 | 6 / 0 / 0 |

Intersecting the two sets of proposed address pairs by fixture found one
overlap on x86 libclang. The remaining five CFG proposals used free
endpoints even after the native proposals. Two came from ARM64 libclang,
one from macOS libclang and two from Mydoom. That gives 179 distinct
labelled additions in total. The 20 unlabelled suggestions are unevaluated.

On the eight held-out comparisons, only native keys yielded extra pairs.
All six were correct, all on x86-64. This is too little evidence for
automatic imports. A unique donor alone yielded two wrong native assignments
and one wrong CFG assignment on those comparisons.

| Comparison | Labels | Structural correct | Default correct | Native key extra | CFG extra |
|---|---:|---:|---:|---:|---:|
| clang-arm | 32575 | 23998 | 23998 | 43 / 0 / 7 | 2 / 0 / 0 |
| clang-mac | 34638 | 10466 | 34544 | 56 / 0 / 2 | 1 / 0 / 0 |
| clang-x86 | 32901 | 15604 | 15604 | 34 / 0 / 11 | 1 / 0 / 0 |
| cu-du-81-830-O2 | 130 | 114 | 116 | 0 / 0 / 0 | 0 / 0 / 0 |
| cu-sort-81-830-O2 | 126 | 98 | 95 | 2 / 0 / 0 | 0 / 0 / 0 |
| cu830-date-O0-O2 | 97 | 40 | 53 | 0 / 0 / 0 | 0 / 0 / 0 |
| cu830-du-O0-O2 | 186 | 57 | 82 | 0 / 0 / 0 | 0 / 0 / 0 |
| cu830-ls-O0-O2 | 219 | 59 | 80 | 0 / 0 / 0 | 0 / 0 / 0 |
| cu830-sort-O0-O2 | 198 | 35 | 60 | 0 / 0 / 0 | 0 / 0 / 0 |
| du-diff-34-36-O2 | 217 | 210 | 210 | 0 / 0 / 0 | 0 / 0 / 0 |
| du-diff36-O0-O2 | 221 | 63 | 86 | 0 / 0 / 0 | 0 / 0 / 0 |
| fu46-find-O0-O2 | 405 | 132 | 172 | 0 / 0 / 0 | 0 / 0 / 0 |
| insider | 99 | 26 | 84 | 0 / 0 / 0 | 0 / 0 / 0 |
| libpng | 440 | 341 | 341 | 17 / 0 / 0 | 0 / 0 / 0 |
| libssl | 737 | 405 | 737 | 0 / 0 / 0 | 0 / 0 / 0 |
| lua-arm64 | 653 | 636 | 636 | 0 / 0 / 0 | 0 / 0 / 0 |
| lua-x86_64 | 641 | 329 | 341 | 5 / 0 / 0 | 0 / 0 / 0 |
| minievil | 20 | 16 | 17 | 0 / 0 / 0 | 0 / 0 / 0 |
| mydoom | 242 | 205 | 239 | — | 2 / 0 / 0 |
| sqlite | 1499 | 1164 | 1164 | 15 / 0 / 0 | 0 / 0 / 0 |
| stb_image-arm64 | 140 | 112 | 112 | 0 / 0 / 0 | 0 / 0 / 0 |
| stb_image-x86_64 | 104 | 21 | 25 | 0 / 0 / 0 | 0 / 0 / 0 |
| stb_image_write-arm64 | 28 | 26 | 26 | 0 / 0 / 0 | 0 / 0 / 0 |
| stb_image_write-x86_64 | 24 | 20 | 20 | 0 / 0 / 0 | 0 / 0 / 0 |
| stb_truetype-arm64 | 115 | 101 | 101 | 0 / 0 / 0 | 0 / 0 / 0 |
| stb_truetype-x86_64 | 77 | 32 | 32 | 1 / 0 / 0 | 0 / 0 / 0 |
| zlib | 120 | 83 | 83 | 1 / 0 / 0 | 0 / 0 / 0 |

Mydoom has no original inputs or IDBs for native key extraction.
CFG coverage depends on the bodies present in the exports. A missing body
cannot contribute to duplicate detection. A function whose operands changed
can retain its CFG fingerprint. Use these results for review only.

The [original corpus](lumina-coverage.md) and [held-out builds](lumina-heldout.md)
use different label sources. To reproduce, run the native key benchmark
for the inventory, then run the following from the checkout with protobuf
installed. Use a fresh work directory per corpus and build.

```sh
PYTHONPATH=python python3 tools/scripts/lumina_shapes.py "$WORK" --extract-only
PYTHONPATH=python python3 tools/scripts/lumina_shapes.py "$WORK"
```
