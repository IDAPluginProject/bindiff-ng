# Retained memory and libclang pair changes

%% taskgraph
A [Trim retained state with regression coverage] -> D
B [Derive and validate symbol reference pairs] -> D
C [Trace changed pairs and measure retained RSS] -> D
D [Run all fixtures, compare pairs and document]

## Review Focus
Review correctness after trimming, distinguish address evidence from identity,
and measure resident size after comparison separately from peak RSS.
