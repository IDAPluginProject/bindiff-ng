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

## Import profiling and cancellation rerun

### Cross-version libclang checks

We repeated the six idalib trials above sequentially, with other work
running on the host. All six verified the imported names and restored
the complete preview after undo. These are single trials in seconds.

| Primary → donor | Names | Extra fields | Preview | Apply | Undo |
|---|---:|---:|---:|---:|---:|
| Homebrew macOS 22 → 23 | 3,000 | 0 | 0.015 | 0.678 | 0.573 |
| Homebrew macOS 22 → 23 | 30,000 | 0 | 0.138 | 5.341 | 4.616 |
| Homebrew macOS 22 → 23 | 3,000 | 200 | 0.044 | 1.041 | 0.857 |
| Homebrew macOS 22 → 23 | 30,000 | 200 | 0.180 | 6.724 | 5.567 |
| Debian ARM64 22 → 23 | 23,964 | 200 | 0.118 | 4.814 | 5.232 |
| Debian x86-64 16 → 19 | 15,604 | 200 | 0.077 | 2.896 | 2.767 |

### LLVM write cost

To profile the current checkout, run the following from the repository root
with a fully analyzed, symbol-bearing LLVM database on macOS.

```sh
python3 tools/scripts/lumina_symbol_restore.py llvm.dylib.i64 --profile --cancel
```

The script masks a private copy and runs one cancellation probe before the
synchronous timings. The reruns used separate copies of
one saved, pre-masked IDB and verified the same 100,000 addresses and masked
names on opening. The baseline used the importer from `f3fe4d9`. The uninstrumented revised
run repeated the cancellation probe with both importers in memory.
The timing wrapper measures elapsed time inside `ida_name.set_name`, including
any synchronous work IDA performs during that call.

| Importer | Names | Preview (s) | Apply (s) | In set_name (s) | Undo (s) | Undo in set_name (s) |
|---|---:|---:|---:|---:|---:|---:|
| Baseline, profiled | 3,000 | 3.308 | 14.010 | 12.577 | 5.000 | 4.451 |
| Baseline, profiled | 30,000 | 4.521 | 71.360 | 64.127 | 24.071 | 22.120 |
| Baseline, profiled | 100,000 | 2.063 | 84.075 | 75.350 | 84.771 | 73.288 |
| Revised | 3,000 | 0.034 | 2.645 | — | 2.383 | — |
| Revised | 30,000 | 0.584 | 24.181 | — | 25.327 | — |
| Revised | 100,000 | 2.639 | 85.593 | — | 87.489 | — |
| Revised, profiled | 100,000 | 0.840 | 83.731 | 78.572 | 85.028 | 75.756 |

The revised profile timed only the largest batch after six warm-up previews
of all 100,000 names. In the same IDA process, preview took a median of
0.656 s using the baseline and 0.420 s using the revised function-start
lookup. The order was baseline/revised, revised/baseline, baseline/revised.
These repeated previews on an open database exclude initial cache costs.

The original 72.113 s import had no per-call instrumentation. In the
profiled baseline, 75.350 of 84.075 s (89.6%) went into the 100,000 IDA
rename calls. The revised profile spent 78.572 of 83.731 s (93.8%) there.
A separate 3,000-name trace spent 0.010 s in SQLite commits.
Disabling the recovery journal would sacrifice crash protection for little
gain. We also tried `SN_NOLIST` on 3,000 renames. It cut the rename loop
from 2.265 to 1.327 s, but the Names list lost all 3,000 entries. We
stopped a rebuild after more than 75 s and kept normal name visibility.
The single trials ran under variable load. They do not establish a
throughput improvement.

### How quickly does Cancel respond?

On the same 100,000-name plan, a precise Qt timer scheduled a Cancel click
5 ms into the next write slice after at least 1,024 writes. We ran three
pairs in one IDA 9.4 process in baseline/revised, revised/baseline and
baseline/revised order. Each probe checked all 100,000 masked names and
verified that the recovery journal was gone.

| Median of three trials | Baseline | Revised |
|---|---:|---:|
| Writes completed before rollback | 1,280 | 1,042 |
| Scheduled click to button dispatch | 221.5 ms | 12.4 ms |
| Dispatch to rollback start | 3.3 ms | 4.1 ms |
| Rollback | 1,091.3 ms | 984.9 ms |
| Scheduled click to completion | 1,311.0 ms | 1,001.6 ms |

The dialog now yields during a 256-field journal batch, targeting 16 ms
between opportunities for Qt to handle input. Dispatch lag ranged from
216.5–257.6 ms before and 12.4–12.7 ms after. Rollback still has to rename
every changed function. A later click can take considerably longer to
finish. These timings measure a programmatic button click, excluding
physical input and display latency.

## Importing on navigation versus renaming everything

We reopened separate copies of the same pre-masked LLVM IDB in IDA 9.4
on macOS. All 100,000 addresses and placeholder names were checked on
open. These are elapsed seconds under variable machine load. Opening the
IDB, masking, verification and saving are outside the timings.

| Eager import | Preview | Apply | Inside `set_name` during apply | Undo |
|---|---:|---:|---:|---:|
| 3,000 | 0.028 | 2.481 | 2.313 | 2.569 |
| 30,000 | 0.674 | 25.650 | 23.578 | 25.179 |
| 100,000 | 2.117 | 88.876 | 79.162 | 92.930 |

The eager run began with a cancellation probe. IDA dispatched Cancel
13.0 ms after its scheduled time and finished restoring 1,043 changes
within 963.4 ms of that time. Each subsequent eager import used one undo step.

| Lazy plan of 100,000 names | Preview | Arm | First visit | 100 visits | 500 visits | Undo 500 |
|---|---:|---:|---:|---:|---:|---:|
| Run 1 | 1.371 | 0.040 | 3.522 | 4.202 | 6.852 | 3.271 |
| Run 2, first visit profiled | 0.589 | 0.033 | 2.656 | 3.174 | 5.352 | 2.757 |

Arming indexed the preview without renaming anything. Visit times are
cumulative from the first visit and exclude preview and arming. The first
rename can stall IDA. In run 2, the native `set_name` call alone took
2.612 seconds. The second visit took about 6 ms. The profile does not
identify which internal IDA operation caused the first spike.
In a separate trial the read-only call `get_nlist_size()` took 4.027 s
up front and the following visit took 0.033 s in the profiler (0.050 s
including profiling overhead), suggesting the wait can move earlier.

The lazy probe calls the importer directly and checks the fixture address
and input digest. It excludes GUI polling, service requests and live review
validation. It checked every name after each milestone, verified Names
list visibility for visited functions and rejected duplicate visits.
After 500 visits, 99,500 functions still had their placeholders.
Undo required 500 individual operations. This approach saves work if
you explore a small subset. It offers no evidence of faster writes if
you need every name in the database.

### Reproduce

Run each mode separately with the symbol-bearing IDB. The public harness
masks a fresh private copy each time. For the second lazy trial we also
wrapped the first visit with Python's cProfile and timed the second visit
separately.

```sh
python3 tools/scripts/lumina_symbol_restore.py llvm.dylib.i64 --profile --cancel
python3 tools/scripts/lumina_symbol_restore.py llvm.dylib.i64 --lazy
python3 tools/scripts/lumina_symbol_restore.py llvm.dylib.i64 --defer-list
python3 tools/scripts/lumina_lazy_probe.py
```

### Deferring the Names list

The small GUI probe confirmed that a name written with `SN_NOLIST` still
resolved by address and name, but remained absent from the Names window
even after saving and reopening. Calling `rebuild_nlist()` restored
visibility in the small fixture. Reapplying the same name with ordinary
flags also restored visibility. The probe used fixture review responses
to check navigation, rejection of a revoked review, preservation of a
manual edit and undo of the visited name.

On LLVM, writing 100,000 names with `SN_NOLIST` took 43.788 seconds
and hid all 100,000 from the list. Rebuilding took another 168.595 seconds.
All 481,873 original addresses returned with no extras and all 100,000
names were correct. The raw write and rebuild took **212.383 seconds**
combined, even without the importer's validation, journal and undo path.
For this workload the rebuild alone cost more than the complete eager
import. The plugin keeps normal list visibility.
