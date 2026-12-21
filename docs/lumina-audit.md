# Why 522 unique donors disagreed with the reference

In the [original benchmark](lumina-coverage.md), we queried unmatched
primary functions. A single result in the secondary database looked
promising. But 519 of the 522 wrong suggestions shared their key with
another primary function, and 176 pointed at a secondary function already
paired by BinDiff. The two groups overlap.

| Fixture | Repeated primary key only | Occupied donor only | Both | Neither |
|---|---:|---:|---:|---:|
| macOS libclang | 346 | 2 | 171 | 0 |
| ARM64 libclang | 0 | 0 | 1 | 0 |
| x86 libclang | 0 | 1 | 0 | 0 |
| GNU diff 3.4 to 3.6 | 0 | 0 | 1 | 0 |
| Total | 346 | 3 | 173 | 0 |

These are disagreements with labels. In particular the macOS reference
uses symbols, so two functions with identical implementations can still
disagree on identity. All 522 expected targets had keys. Their keys
necessarily differed from the query because the sole donor was elsewhere.

## Two macOS functions account for 462 suggestions

The 519 macOS disagreements point to just 35 different donors. I checked the
first 20 bytes at the two most frequent destinations and every corresponding
primary address in the ARM64 Mach-O files.

* At 0x1769464, clang_getDiagnosticCategoryName shared its key with 414
  primary functions. The 329 disagreements had 329 distinct instruction
  sequences. All differed from the donor only in the immediate fields of
  the call and tail branch (BL and B). One source was the deleting destructor
  of CXDiagnosticRenderer at 0x229b8. The same prologue, call, epilogue
  and tail branch can implement entirely different work.
* At 0x17979ac, clang_CompilationDatabase_dispose shared its key with 145
  primary functions. All 133 disagreements had exactly the donor's bytes.
  The wrapper checks for null and dispatches through a virtual table.
  Comparing raw bytes again would retain all 133 errors.

The observed equality is consistent with position-independent matching.
It does not establish IDA's internal normalization algorithm. The remaining
60 disagreements are classified by the table, without assuming the same
instruction patterns.

Check uniqueness over **all** functions before filtering out matched
addresses. Otherwise a previously matched copy can make a common key
appear unique. Also check that the donor is free. Three errors would
survive bilateral uniqueness alone. These observations come from the
selection corpus and do not establish accuracy on fresh builds.

## Repeat the counts

Run from the repository with protobuf installed, using the completed
benchmark work directory (including inventory.json and coverage.json)
and the original key maps. The audit prints each fixture's disjoint counts,
number of distinct donors and largest donor groups (address and total
primary multiplicity, followed by disagreement count). The byte comparison
above used the original local clang22.dylib and clang23.dylib files.

```sh
PYTHONPATH=python python tools/scripts/lumina_audit.py WORK KEYS
```
