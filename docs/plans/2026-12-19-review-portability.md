# Portable reviewed comparisons

Use native block and instruction matching for manually chosen pairs, keeping the
pair fixed. Preserve confidence and history across undo and redo. Download a
consistent SQLite snapshot without internal review state and exercise the IDA
plugin open path with a disposable database. Measure native and browser costs
on large inputs with reproducible commands and separate cold and cached runs.

%% taskgraph
A [Refinement] -> D
B [Portable snapshot and IDA reopen] -> D
C [Large comparison and graph performance] -> D
D [Integration, regression suite, wheel and benchmark report]

## Review Focus
Manual pairs absent from original match set, rollback, no ID reuse, correct
instruction and block mappings after download, IDA input identity and large
fixture provenance, runtime and memory.
