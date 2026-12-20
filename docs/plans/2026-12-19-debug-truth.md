# Independent reference and confidence audit

%% taskgraph
A [Trace ambiguous subgroups and confidence with native tests] -> D
B [DWARF reference with identity and interval validation tests] -> D
C [Prepare stripped exports with names removed and run all fixtures] -> D
D [Compare confidence and labels, verify and document limitations]

## Review Focus
Hold debug metadata out of matching. Check file identity and address space.
Do not transfer debug labels across builds. Verify trace neutrality.
