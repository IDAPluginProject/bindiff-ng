# Comparing functions across builds

Two functions can have identical bytes and call different targets. The same
relative offset at two addresses can land in two different functions. This
matters when a compiler emits several copies of a short wrapper.

The default hash step leaves ambiguous raw-byte copies available for later
evidence. Pairing them in address order cost one known match on `minievil`
with name matching disabled. The regression test is
`FunctionHashTest.RawByteTiesWaitForCallerEvidence`.

## Trying the extra steps

From the repository root, add `--config=docs/callee-matching.json` to a
normal CLI comparison. The [profile](callee-matching.json) replaces the
function step list and preserves the fork's import, prototype and neighbor
steps. It adds three passes.

1. **Hash matching with callees** looks at the functions called by each
   candidate before the ordinary function hash pass.
2. **Hash matching with callees inlined** compares AArch64 functions after
   substituting small callees at call sites. This helps when an optimizer
   moved a common instruction sequence into a helper in one build.
3. **Code similarity** compares normalized AArch64 instruction sequences
   before address sequence matching. It requires at least four words and
   a similarity of 0.6, with a margin of 0.02 over competing candidates.

The engine recognizes AArch64 exports automatically and accounts for
position-dependent instructions. The profile controls the extra matching
passes. New result databases can record load sites, inlined functions and
differences involving inlined callees.

## Fixture results

The four labelled comparisons contain 1,098 known pairs. A wrong target
means the primary function has a known counterpart and the engine selected
another one. Unmatched functions count in neither column.

| Function steps | Name step | Correct pairs | Wrong targets |
| --- | --- | ---: | ---: |
| Default | Enabled | 1,077 | 8 |
| Callee profile | Enabled | 1,078 | 7 |
| Default | Disabled | 652 | 195 |
| Callee profile | Disabled | 661 | 183 |

With names disabled, eight of the nine additional correct pairs came from
`libssl` and one came from `mydoom`. Disabling the name step leaves symbols
in the exports. A stripped build may behave differently.

The default and profile each reproduced their pair sets across ten runs
per labelled configuration and two runs per unlabelled configuration.
The six larger comparisons lack ground truth. Their pairings changed,
so these results alone give limited grounds for changing defaults. AArch64
normalization has synthetic regression coverage. The labelled results
do not establish its accuracy on production AArch64 builds.

## Sources

- [oriori1703's matching work](https://github.com/oriori1703/bindiff/commit/93f27a33f26c440bec6e107437c877752cf36e3d)
  includes position-independent hashing, string references, callee matching
  and code similarity. [Name equality](https://github.com/oriori1703/bindiff/commit/601d34246faea2921cb85b2acf80eabb3f44f07b)
  checks the full canonical name even when hashes collide.
- [Indexed edge matching](https://github.com/google/bindiff/pull/95) and
  [Vector 35's edge optimization](https://github.com/Vector35/google_bindiff/commit/55282a44be2c5e092bc001a7aab77e7fd4c4dc86)
  share an index here. Filtering preserves the original traversal order.
- [Same-name IDA exports](https://github.com/google/bindiff/pull/92),
  [edge-free similarity](https://github.com/google/bindiff/pull/93) and
  [stable container references](https://github.com/google/bindiff/pull/49)
  are integrated independently of the profile.
