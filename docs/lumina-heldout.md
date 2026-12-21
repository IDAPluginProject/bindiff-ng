# Held-out Lumina suggestions

We froze the [original policy](lumina-coverage.md) before scoring these builds.
A suggestion requires the same native IDA key exactly once in each database.
Both addresses must still be free after structural matching. We never use
labels to decide whether an address is free or a key is unique.

Three [stb modules](https://github.com/nothings/stb/tree/f0569113c93ad095470c54bf34a17b36646bbbb5)
were absent from the original corpus. Each was compiled as a separate
executable with Apple clang 21.0.0 (clang-2100.1.1.101), hidden visibility
and an empty main. We compared O1 against O2 on arm64 and O2 against Oz on
x86_64. These are six comparisons from three related source files, not
six independent projects. This tests compiler variation within a revision.

We recorded unique text symbols and addresses with nm before stripping.
Aliases, duplicate names, the harness main and the Mach-O header were
excluded. Shared names label the expected pairs. We checked that strip -x
removed those text labels before IDA 9.4 exported either binary or calculated
its keys. Stripped symbols are never reintroduced in BinDiff. Structural
scoring disables name hash and feature imports/v1. Counts include all shared
labels, even if IDA missed a function start.

## Results

| Module | Labels | Structural correct | Unique donor correct / wrong | Extra correct / wrong / unlabelled |
|---|---:|---:|---:|---:|
| image arm64 | 140 | 112 | 39 / 0 | 0 / 0 / 0 |
| image_write arm64 | 28 | 26 | 11 / 0 | 0 / 0 / 0 |
| truetype arm64 | 115 | 101 | 63 / 1 | 0 / 0 / 0 |
| image x86_64 | 104 | 21 | 8 / 0 | 0 / 0 / 0 |
| image_write x86_64 | 24 | 20 | 1 / 0 | 0 / 0 / 0 |
| truetype x86_64 | 77 | 32 | 13 / 1 | 1 / 0 / 0 |
| Total | 488 | 312 | 135 / 2 | 1 / 0 / 0 |

All 488 pairs had keys. 172 shared a key, 135 agreed with a unique donor,
and 132 of those were already structurally correct. Only one pair passed
the conservative filter, x86_64 `stbtt_GetCodepointBitmapBoxSubpixel`
at `0x1000026a0` and `0x100001d7b`. That raises coverage from 312 to
313 out of 488. A second build and full rerun produced identical counts.
One suggestion tells us very little about precision. Keep human review.

## Reproduce on macOS

Use the repository root, the native build at build/upstream-native/bindiff,
Python with IDA 9.4 idalib, and BinExport at
`~/.idapro/plugins/binexport12_ida.dylib`. The script checks all three
header digests before compilation. No fixture metadata is pushed to Dazhbog.

```sh
work=$(mktemp -d)
for module in stb_image stb_image_write stb_truetype
do
  curl -fsSL "https://raw.githubusercontent.com/nothings/stb/f0569113c93ad095470c54bf34a17b36646bbbb5/$module.h" -o "$work/$module.h"
done
PYTHONPATH=python python3 tools/scripts/lumina_heldout.py "$work"
cat "$work/work/coverage.json"
```

## Exploratory follow-up on Lua

After the stb runs we chose a separate project, [Lua 5.4.7](https://www.lua.org/ftp/lua-5.4.7.tar.gz),
to get more proposals. We used the same policy, architectures and optimization
pairs. We built the interpreter from all 33 C files other than luac.c and
excluded main as before.

| Pair | Labels | Both keys available | Structural correct | Unique donor correct / wrong | Extra correct / wrong / unlabelled |
|---|---:|---:|---:|---:|---:|
| Lua arm64 | 653 | 653 | 636 | 383 / 0 | 0 / 0 / 0 |
| Lua x86_64 | 641 | 633 | 329 | 58 / 0 | 5 / 0 / 0 |

This adds five confirmed proposals across 1,294 more labels. Across both
experiments all six suggestions came from x86_64. We still lack evidence
about precision on accepted arm64 proposals or across source revisions.

```sh
work=$(mktemp -d)
curl -fsSL https://www.lua.org/ftp/lua-5.4.7.tar.gz -o "$work/lua.tgz"
PYTHONPATH=python python3 tools/scripts/lumina_heldout.py "$work"
cat "$work/work/coverage.json"
```
