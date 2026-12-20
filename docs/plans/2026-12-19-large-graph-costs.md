# Large comparison costs

Measure cold phases in fresh processes on the same libclang inputs, including
native runtime attribution. Keep warm edit state isolated by input and
configuration. Ensure the original graph and unrelated pairs remain unchanged.
Preserve oversized functions without forcing expensive unconstrained algorithms.

%% taskgraph
A [Repeated refinement and regression tests] -> D
B [Oversized body preservation and limits tests] -> D
C [Cold profiling, experiments and regression tests] -> D
D [Build wheel, verify original fixtures, repeat benchmarks and document]

## Review Focus
Bound cache memory and lifetime. Exercise changing seeds, failed edits, repeated
edits and profile switching. Verify cold timing changes against a control,
count affected oversized bodies and report match differences and resource costs.
