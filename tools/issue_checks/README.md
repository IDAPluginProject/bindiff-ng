# Upstream report checks

These are characterization tests for BinDiff-NG 8.7.0. Run from the checkout
root. A local pass describes only the path exercised. Upstream issue status
is independent.

## Concurrent exports (#2)

    python3 -m pytest python/tests/test_upstream_concurrent.py -q -rx
    PYTHONPATH=python python3 tools/issue_checks/concurrent_names.py --isolated
    PYTHONPATH=python python3 tools/issue_checks/concurrent_names.py

The first command uses fake file writers with a barrier before comparison.
Both separate directories and distinct result files sharing a directory
now pass. The latter regressed on 8.7.0 because both comparisons wrote
same.primary.BinExport and same.secondary.BinExport. Each new pipeline
run gives its exports and sidecars a shared, unique run identifier.
Callers must still choose distinct result paths.

The remaining commands require macOS, clang, the built extension, a configured
idalib interpreter, ~/.idapro/ida.reg, ida-config.json and
~/.idapro/plugins/binexport12_ida.dylib. Each spawned worker uses its own
temporary IDA profile and generated libraries. Both control and shared
directory runs verified both hashes and imported 12 names per worker in
IDA 9.4. This exercises headless.pipeline, not two GUI dialogs.

## Save and reopen (#14, #69)

    python3 tools/issue_checks/restart.py

Requires macOS, clang, IDA 9.4 with PySide6, BinExport and a built extension.
See restart.py for overrides. Use only the generated disposable databases.

On macOS with IDA 9.4 and BinDiff-NG 8.7.0, the probe launched six separate
GUI processes. It exported two toy programs with BinExport, compared B against
A through the native Python binding and opened the result in the workbench.
It supplies the result path instead of interacting with the file picker.

- **#14** — The All lens showed 25 matches. Triggering Unmatch from the
  context menu on three rows left 22. After saving and restarting, every
  surviving row ID and address pair agreed. Selecting all 22 remaining
  matches and repeating the operation left zero, including after restart.
- **#69** — Opening against B after restart showed no hash warning. Opening
  against A produced the warning and the default No kept the result closed.
- **#72 proxy only** — Both unmatched panes showed all three removed addresses,
  then all 25 per side after clearing the table and again after restart.
  This does not exercise the efiXplorer database pair.

## Matching and imports (P1)

    python3 tools/issue_checks/p1.py
    python3 tools/issue_checks/bulk_names.py "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"

Use pytest, protobuf and a built extension for the first command. The second
requires macOS, clang and a configured IDA profile. It generates 100,000
functions and applies synthetic matches to a temporary database in IDA.

- #11. Changing ja to jbe gave flags 26 with both swapped and unchanged
  successors. The flags alone do not establish semantic equivalence.
- #10. Function-level manual pairing realigns instructions. Manual block
  pairing remains a separate gap.
- #12. The immediate change set flag 4. A separate operand score is untested.
- #13. Stack and global name handling is partial. Persistent variable undo
  is outside the checks.
- #8. Preview thresholds and a disposable import are covered. The CLI serves
  the workbench and does not provide an automatic import command.
- #39. One IDA 9.4 run of the names-only handler measured 299.32 ms for
  3,000, 3,015.94 ms for 30,000 and 9,706.27 ms for 100,000 names. The
  harness verifies the IDB, SQLite rows and in-memory ledger. These timings
  exclude export, analysis, explicit save, redraw and comment import.
  The original day-long import remains unverified.

## Backlog

- #72 remains unverified without the reported HP pair and efiXplorer.
  An unmatched-list smoke check cannot establish a fix.
- Deferred for now: #82 (protobuf limit) and #96 (million-function diff).
- P2: #52/#88 export diagnostics, #4 Windows Unicode paths, #19 shortcut
  configuration, #76 XDG directories and #5 draggable workspace tabs.
