# Independent optimization fixtures

Each pair holds the project revision and architecture fixed and changes
Clang optimization from `-O1` to `-O3`. These source projects are separate
from the libclang version comparisons. They test compiler variation only.
Treat each project as one group when splitting calibration and evaluation
data. A random function-level split would share code across both sets.

## Reproduce

Use an environment with the repository's Python dependencies and a built
`build/upstream-native/bindiff`. The measured setup used macOS, LLVM and
LLD 22.1.8, IDA 9.4 and BinExport 12. The script needs Bash, curl, shasum,
ar, tar and unzip. Put `ld.lld` on PATH and set `LLVM` to the matching
LLVM installation prefix. The script downloads the five archives listed
in [the SHA-256 manifest](../tools/scripts/optimization_corpus.sha256)
and verifies their hashes before extraction. Use a fresh output directory.

```sh
LLVM=/opt/homebrew/opt/llvm@22 \
IDA="/Applications/IDA Professional 9.4.app/Contents/MacOS/ida" \
bash tools/scripts/optimization_corpus.sh /tmp/bindiff-optimization
```

The builds use x86-64 Linux headers and produce shared objects for static
analysis. External dependencies stay unresolved. The libpng build uses
the portable implementation with zlib headers. SQLite uses the amalgamation.
Both versions have DWARF in separate, unstripped development copies.
Only stripped files are opened in fresh IDA databases. The exporter waits
for the analysis queues to empty, then both function-name fields are
removed from every call graph vertex before the comparison.

Each project directory contains `reference.json` (build IDs, hashes and
counts), `reference.csv` (eligible reference pairs), `labels.csv` (per-pair
outcomes), `confidence.csv` (neighbor evidence), the comparison database
and a timing log. The [DWARF auditor](../tools/scripts/clang_dwarf.py)
requires matching build IDs and text ranges, concrete subprograms, unique
symbols and exact entry addresses present in both exports. It excludes
ambiguous identities. Unknown predictions can include imported functions,
compiler-generated code and missing references. Do not count them as errors.

## Measured results

| Project | Reference pairs | Predicted | Agree | Conflict | Unknown | Neighbor assignments |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| zlib 1.2.13 | 120 | 135 | 83 | 10 | 42 | 13 |
| libpng 1.6.39 | 440 | 610 | 341 | 18 | 251 | 51 |
| SQLite 3.46.1 | 1,499 | 1,412 | 1,164 | 150 | 98 | 199 |

The untraced Python extension matched the traced CLI on all function,
basic-block, instruction and ambiguity rows. Counts use the one-endpoint
conflict rule described in [the DWARF benchmark](CONFIDENCE.md).
