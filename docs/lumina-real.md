# Reviewed imports on real libclang builds

On macOS we opened disposable copies of the original databases using IDA
9.4 idalib and timed the journaled plugin functions. Each row is a single
wall-clock trial in seconds. Some trials overlapped. These are workload
measurements, not comparisons of CPU architectures.

| Primary → donor | IDA functions | Names | Extra fields | Preview | Apply | Undo |
|---|---:|---:|---:|---:|---:|---:|
| Homebrew macOS 22 → 23 | 50,928 | 3,000 | 0 | 0.014 | 0.529 | 0.496 |
| Homebrew macOS 22 → 23 | 50,928 | 30,000 | 0 | 0.154 | 5.168 | 4.970 |
| Homebrew macOS 22 → 23 | 50,928 | 3,000 | 200 | 0.029 | 0.548 | 0.559 |
| Homebrew macOS 22 → 23 | 50,928 | 30,000 | 200 | 0.176 | 4.543 | 3.986 |
| Debian ARM64 22 → 23 | 45,880 | 23,964 | 200 | 0.122 | 3.672 | 3.244 |
| Debian x86-64 16 → 19 | 46,077 | 15,604 | 200 | 0.080 | 2.374 | 2.478 |

The initial mixed macOS run exposed a prototype restoration failure at
0x1d98. Re-parsing the printed declaration lost the original parameter
spelling. The mixed trials above used serialized original types for undo
and passed the complete comparison after restoration.

We took the default BinDiff comparisons from the [27-pair run](lumina-extensions-benchmark.md).
The macOS pair used matching unique text symbols plus the donor's nm
names. The two Debian pairs used linkage names from the reference CSVs
for those specific DWARF builds. Each primary input digest must agree
with the corresponding BinDiff file row. The supplied macOS donor is
also checked. Matches without a label, unusable spellings, duplicated
names, occupied names and missing function starts cannot supply a new
unique name. Neither selection nor the timings estimate matching accuracy.

Each candidate first received a temporary analyst-style name to force a
real write even when symbols were present. Mixed trials also seeded prior
repeatable comments and proposed replacement comments plus a simple test
prototype on the first 100 functions. These comments, prototypes and prior
analyst names are synthetic. The program bodies and donor names are real.
We checked every imported name and regenerated the complete preview after
undo to check that all prior values returned. Timings exclude opening the
IDB, setup, service queries, rendering, final checks and database save.
These tests do not settle the original slow import report in issue #39.

## Reproduce

Run from the checkout with macOS IDA 9.4 idalib configured and the original
comparison, database and paired label files available. Launch each command
as a separate process. Omit --counts to use all eligible names.

```sh
export PYTHONPATH=python
python3 tools/scripts/lumina_real_benchmark.py clang22.dylib.i64 mac.BinDiff libclang-symbols.truth --symbols clang23.dylib --counts 3000 30000
python3 tools/scripts/lumina_real_benchmark.py clang22.dylib.i64 mac.BinDiff libclang-symbols.truth --symbols clang23.dylib --counts 3000 30000 --mixed 100
python3 tools/scripts/lumina_real_benchmark.py clang22.so.i64 arm.BinDiff arm/reference.csv --mixed 100
python3 tools/scripts/lumina_real_benchmark.py clang16.so.i64 x86.BinDiff x86/reference.csv --mixed 100
```

## Restoring symbols on LLVM 23.1

The 161 MiB Homebrew libLLVM.23.1.dylib produced a 1.2 GiB IDB with
149,871 functions in IDA 9.4 on macOS. Input SHA-256
`4b37d59db709de9351316ce5f0f400036ab9f0c7ad0336e95d2390081b620f29`.

| Names | Preview (s) | Apply (s) | Undo (s) |
|---:|---:|---:|---:|
| 3,000 | 0.073 | 2.282 | 2.099 |
| 30,000 | 0.959 | 21.001 | 20.054 |
| 100,000 | 2.023 | 72.113 | 72.341 |

Run `python3 tools/scripts/lumina_symbol_restore.py llvm.dylib.i64` with
a fully analyzed database. The script launches the GUI executable in
automatic mode on a private copy, masks the first 100,000 eligible unique
symbols, and restores successively larger prefixes from the same build.
It verifies every restored name and every masked name after undo.
Each size ran once. Timings cover synchronous plugin calls and exclude
analysis, masking, verification and save. This measures write throughput.
It does not measure cross-version accuracy or interactive cancellation latency.
