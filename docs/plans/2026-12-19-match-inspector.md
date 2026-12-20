# Match evidence, calibration and complete ARM analysis

%% taskgraph
A [Diagnose ARM64 autoanalysis, verify completion and export stripped builds] -> E
B [Build independently labeled cross-optimization fixtures with project provenance] -> E
C [Shared Match Inspector model, IDA panel, browser detail and regression tests] -> E
D [Project-held-out calibration with explicit coverage, strict sensitivity and regression tests] -> E
E [Rerun all benchmarks, check prior fixture parity and document results]

## Review Focus
Separate evidence from inference. Do not silently use missing labels or
incomplete ARM exports. Keep related builds in one project fold. Do not
change production confidence based on a small exploratory sample.

## Calibration design

Before scoring new projects, freeze three predictors. Compare raw confidence,
empirical agreement per raw score decile, and empirical agreement per decile
subdivided by recorded competition (unknown, no other eligible edge, other
eligible edges). Fit on other projects only. Pool each subgroup toward its
decile with 20 pseudo-observations. Back off sparse deciles toward their
midpoint with 20 pseudo-observations. Count all predictions and unknowns.
Score labeled predictions with mean squared error (Brier), also rerun
requiring both endpoints to have a label. Report high-confidence conflicts
and macro project scores to avoid letting libclang dominate. Include all
architectures of a project in the same fold. Keep the historic partial ARM
fixture for regression only. No new score or rejection threshold in the UIs.
