# Large comparison benchmarks

See [Call-position confidence](CONFIDENCE.md) for the DWARF benchmarks and scoring experiments.

Measurements from an Apple M5 Pro with 64 GiB of RAM, macOS 26.5, Python
3.12 and Chrome. IDA 9.4 with BinExport 12 produced the inputs. Timings
exclude IDA analysis and export. These are local observations, not limits
or performance guarantees. The machine also ran IDA during the controlled
workload. Use repeated runs on an idle system for capacity planning.

## Manual-review memory

The control for this experiment was de3eb76, which already retained the graphs.
The new implementation computes inlined hashes before releasing any callee's
bytes. It drops function-matching data such as the call graph edges and keeps
block graphs, per-block targets and vertex identity for manual edits. Reordering
block metadata removed eight padding bytes per vertex on this 64-bit build.

Each memory measurement uses a fresh macOS process. The retained size is live
malloc bytes just before destroying a native review session minus live bytes
after destruction. It excludes allocator slack, Python's result tables and
Chrome. RSS also depends on page residency and compression. These are single
runs with concurrent work on the host.

| Pair | Before MiB | After MiB | Updated native diff | Correct / wrong / missed |
| --- | ---: | ---: | ---: | --- |
| Insider | 0.79 | 0.60 | 26 ms | 84 / 4 / 11 |
| libssl | 5.62 | 4.25 | 170 ms | 737 / 0 / 0 |
| minievil | 0.95 | 0.78 | 24 ms | 17 / 3 / 0 |
| mydoom | 1.33 | 0.96 | 34 ms | 239 / 1 / 2 |
| Generated | 197.90 | 168.62 | 3.182 s | 105,001 matches |
| libclang | 5,255.60 | 966.26 | 98.224 s | 41,334 matches |

The four labeled fixtures preserved all their address pairs. All 41,334
libclang rows also preserved their addresses, basic block, edge and instruction
counts, change flags, similarity and confidence. We separately reseeded each
manual refinement with the other pairs and compared the serialized results
for every thousandth pair by ID and the five with the most matched blocks.
All 46 successful refinements were identical. One selection had no graph
in either build. Chrome downloaded a reviewed Insider comparison and IDA 9.4
reopened its manual pair with seven blocks and 15 instructions.

The generated pair took
6.817 s to the first browser graph. libclang took 111.676 s cold and 1.691 s
warm (median of three). The first and second libclang manual additions took
383 ms and 377 ms. Browser peak RSS was 5,666 MiB. The separate manual-review
process peaked at 6,776 MiB versus 5,354 MiB in the control. No peak-memory
or latency improvement is established. The trim happens after matching.

## Where the 212 libclang pairs went

These differences come from the earlier change in graph limits. The reference
compares 5,000 blocks / 5,000 edges / 10,000 instructions with the new defaults.
The control and updated runs had 41,319 and 41,334 pairs with 41,107 in common.
Of the 212 lost pairs, both endpoints found other partners in 149 cases,
only the primary in 17, only the secondary in 39 and neither in seven.
Only one lost pair directly contained a formerly discarded body.

| Step that accepted the old pair | Lost |
| --- | ---: |
| Neighbor assignment | 185 |
| Loop count | 15 |
| Address sequence | 6 |
| Top-down flow graph MD index | 5 |
| Exact call sequence | 1 |

We traced successful insertions in MatchingContext::AddFixedPoint and recorded
the candidate component, weight and parent for neighbor assignments. The
instrumented runs reproduced both original sets of pairs. Decision 38,811
was the first divergence. The old run chose 0x25c494 → 0x184e418. The new
one chose 0x25c49c → 0x363b5c and then paired 0x25c494 with 0x1c120a4.
A discarded graph has a zero structural MD index. When it gains a body it
can leave the zero bucket, changing which other candidates are unique and
which groups are passed to later algorithms.

For the following diagnostic runs we kept the larger bodies. These temporary
changes were confined to the named steps. None is a new production setting.

- Skipping large candidates only in neighbor assignment recovered nine old
  pairs. A neighbor vote requires a previously matched neighbor. Changes in
  those earlier anchors affect other candidates. Of the 185 old neighbor
  decisions, 37 used the large-component greedy fallback, 90 used smaller
  global components and 58 occurred in parent-restricted groups.
- Substituting zero only in the flow graph MD-index step for bodies using
  bounded matching recovered 16, including all five old MD-index pairs. The
  first 39,189 decisions now agreed. Address sequence then selected 0x925de8
  → 0x1c7c870 instead of 0x1c7c960. This step ranks nonempty bodies by
  instruction count and position. Admitting more bodies changes the ranks.

- Keeping that zero substitution and excluding the newly admitted bodies
  from address-sequence ranking recovered 22. Also skipping them as neighbor
  candidates recovered 31. Decision 39,228 in this last experiment was
  0x46c20 → 0x177e58, selected from a two-by-one neighbor component with
  weight 6.5. In the control, the two endpoints went to different partners
  via loop count. Excluding newly admitted bodies from loop-count buckets
  alone recovered 27. With all four interventions we recovered 58. Decision
  39,228 still differed, so loop count alone could not explain the cascade.
- That two-by-one component had the same matched parent in both runs,
  0x1bb2e4 → 0x15c8480. The secondary caller has 3,201 blocks, 5,107 edges
  and 13,383 instructions. Its name matched in both builds. With the body
  discarded it had no call levels, so the call-sequence step skipped its
  candidates. Retaining it supplies positions. The step can now pass an
  ambiguous group to neighbor assignment, which claims a pair before the
  later loop matches. The native regression
  `CallerBodyEnablesDownstreamNeighbourMatch` isolates this interaction.

Suppressing call-sequence evidence from newly admitted parents alone
restored 143 of the 212 lost pairs. Combining that intervention with the
other four restored **all 212** and removed **all 227** additions. The set
of 41,319 address pairs was identical to the control, although the insertion
order differed. These counts overlap. They identify a sufficient set of
causes for this fixture, without establishing which version is more accurate.

To reproduce these controls, leave graph loading unchanged and use
`UseBoundedMatching()` as the predicate on this default profile. Substitute
0.0 at the map insertion in `GetUnmatchedFlowGraphsByMdIndex`, skip the
insertion in `GetUnmatchedFlowGraphsByAddress` while preserving its sequence
increment, skip candidates on both sides of neighbor assignment and skip
the loop-count insertion in `GetUnmatchedFlowGraphsByLoopCount`. The fifth
intervention returns false from `MatchingStepCallSequence::FindFixedPoints`
when either matched parent uses bounded matching. Use
`--experiment NAME DATABASE` once per run with the script below. Its CSV
shows which pairs survive each intervention.

### Symbol reference

Neither Homebrew dylib contains a DWARF segment. The symbol check verifies
the ordered SHA-256 hashes against both databases. It uses shared raw text
symbols with one address per name and one name per address on both sides,
excluding recognized generated names. This supplies 34,638 reference pairs.
Both runs agree with 34,544. Of these, 33,677 came from name matching
itself. Other algorithms can also depend on name-derived anchors. This
reference cannot independently validate the matcher or show semantic
equivalence across a rename, split or inlining change.

No lost or gained pair agrees with a strict reference pair. Both sets have
one conflict at the same primary address, 0x59c39c. Its symbol points to
0x6e9b88. The old choice was 0x670780 and the new one was 0x6d7bcc. The
remaining changed pairs have insufficient evidence under this rule.
Independent evaluation would need source-level lineage or matched builds
with debug information held out of the matcher.

```sh
python web/benchmark_retained.py A.BinExport B.BinExport
python tools/scripts/clang_truth.py clang22.dylib clang23.dylib old.BinDiff new.BinDiff labels.csv --truth symbols.truth
```

## Graph reuse and larger functions

The follow-up used the same exports as the earlier builds below.
Cold runs used new server processes and empty result directories.
The host also ran builds, tests and some overlapping comparisons. The first
control was sampled. Treat the timings as observations under variable load.

| Browser trial | Cold list | Cold graph | Warm graph median | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| libclang control 1 | 121.433 s | 126.286 s | 1.777 s | 3,964 MiB |
| libclang control 2 | 125.115 s | 127.928 s | 2.463 s | 4,217 MiB |
| libclang updated 1 | 96.206 s | 98.511 s | 1.673 s | 5,877 MiB |
| libclang updated 2 | 99.038 s | 101.326 s | 1.230 s | 5,418 MiB |
| Generated control | 4.377 s | 5.166 s | 0.840 s | 805 MiB |
| Generated updated | 2.794 s | 3.580 s | 0.600 s | 1,059 MiB |

The updated native calls took 89.347 s and 94.549 s, including 30.935 s
and 29.279 s before the first progress callback. Holding the graphs during
browser rendering increased peak memory. The first control predates the
callback instrumentation. The second took 119.191 s in native code, with
24.000 s before the first callback.

The sampler found repeated sorting of high-degree neighbors. We now index
eligible secondary candidates by their matched neighbors once per assignment
step. The call graph loader marks duplicate calls in a single pass per
caller. Instruction counts use the first and last block offsets.

With the old limits, the native CLI produced the same 41,319 address pairs,
block counts, instruction counts and change flags as the control. The
neighbor assignment timer measured 9.720 s versus 52.667 s in the sampled
control. These are algorithm timings from separate runs, not a prediction
of end-to-end savings.

With the [new limits](../python/README.md#large-function-bodies), all 371
previously discarded bodies fit. The SQLite file totals grew by 6,833,916
instruction occurrences. Blocks may be shared across functions. Of 298
pairs touching these bodies, 161 had matching blocks, with 7,695 matched
blocks and 53,600 instruction matches in total. The bounded hash pass can
leave a retained body without block matches.

The new result contains 41,334 pairs. It dropped 212 old pairs and added
227. There is no libclang ground truth. On Insider, libssl, minievil and
mydoom, the sorted address pairs were identical to the previous wheel,
including its existing errors.

### Manual edits after a fresh default comparison

The browser service retains a single parsed graph pair for five idle minutes.
The benchmark removes and adds the same pair twice, then verifies the snapshot.

| Inputs | First remove | First add | Repeat remove | Repeat add | Snapshot |
| --- | ---: | ---: | ---: | ---: | ---: |
| libclang | 2.675 s | 0.366 s | 0.450 s | 0.522 s | 1.317 s |
| Generated | 0.386 s | 0.319 s | 0.112 s | 0.285 s | 0.239 s |

The libclang edit restored 0x1798 → 0x175f254 with one block and ten
instruction matches. The first addition in the previous build took 20.519 s.
A separate intermediate run with larger bodies and no comparison handoff
took 28.476 s for the first addition and 0.373 s for the repeat. Expect
a full load on the first edit after eviction or a service restart. Custom
profiles load on the first edit in a dedicated worker. The graph cache
trades resident memory for edit latency.

## Earlier browser runs

Each process starts a fresh local server with an empty temporary cache.
Cold time starts at Compare and includes uploads. Warm times are medians
of three browser reloads and cached reopens. List time ends at the first
selected row. Graph time ends at the first visible CFG node, measured from
the same click. Peak RSS covers the server and test driver in one process,
excluding Chrome, IDA and external workers. The baseline uses the Python
package, native extension and frontend from commit 1f72110.

| Pair | Build | Cold list | Cold graph | Warm list | Warm graph | Peak RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Generated | 1f72110 | 6.295 s | 7.092 s | 1.793 s | 1.977 s | 1,040 MiB |
| Generated | Reviewed wheel | 6.152 s | 6.944 s | 0.835 s | 0.911 s | 841 MiB |
| libclang 22 → 23 | 1f72110 | 99.922 s | 104.726 s | 2.449 s | 3.232 s | 5,646 MiB |
| libclang 22 → 23 | Reviewed wheel | 112.157 s | 114.457 s | 0.450 s | 1.803 s | 5,184 MiB |

Both libclang runs produced 41,319 matches. The first graph took 9.731 s
longer in the updated cold run. The updated build ran before the baseline
on this pair. A single cold trial per build cannot isolate run-to-run
variation or filesystem caching. The speedup applies to cached reopens.

The real workload uses two Homebrew arm64 libclang binaries. IDA exported
52,064 functions and 3,702,862 instructions for 22.1.8, and 51,104 functions
and 7,246,120 instructions for 23.1.2. Together the exports occupy
494,227,657 bytes. The updated wheel reported 41,319 matches. That is a
count, not a correctness measurement. The engine logged 371 discarded
function bodies across the two inputs due to its existing size limits
(10,000 instructions, 5,000 basic blocks or 5,000 edges). The benchmark
keeps those limits in place. Median time to navigate to the last row was
76 ms, and a full search returning no results took 101 ms.

The generated arm64 executables contain 105,001 exported functions each,
including main, with 335,999 instructions. Each tenth generated function
changes an immediate. Names and layout remain stable. This stresses table
size and navigation, with deliberately easy function matching. All 105,001
pairs matched. On the updated build, selecting the last row took a median
29 ms and a full-list search with no results took 25 ms.

The browser reads match rows once, skips creation of the legacy API payload
and caches a compact non-library function index per export. CFG lookup
resolves implicit instruction addresses as needed. Call graphs cache the
adjacency lists and fetch matches only for neighbors in view.

## Earlier manual review runs

A second process runs a fresh comparison, removes one non-library pair
with matched instructions, re-adds the same addresses, writes a snapshot,
and checks the downloaded schema and mapping counts. These times cover
service operations without browser rendering or HTTP. The snapshot step
includes dropping history and vacuuming the SQLite copy.

| Pair | Native comparison | Remove | Refine and add | Save snapshot | Snapshot bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Generated | 3.308 s | 0.872 s | 1.925 s | 0.604 s | 25,751,552 |
| libclang 22 → 23 | 91.580 s | 2.092 s | 20.519 s | 1.523 s | 89,124,864 |

On libclang the restored pair had one matched block and ten matched
instructions. The generated example had one matched block and four matched
instructions. That version of refinement reloaded both exports and seeded existing
function matches before matching the chosen pair. Large individual edits
remained expensive, even when reopening the same comparison was quick.
Overall database similarity and confidence continue to describe the engine
run. Only the manually chosen function gets a new function-level similarity.

## Reproduction

Input SHA-256 digests for the real binaries, before IDA export

- 22.1.8 `f9e133b45924db9368e43ddda5bf5ec09c8e2b397812a12f8044e9ec2b599a12`
- 23.1.2 `eaf8cc8791a237745095331ed1c695ebd9a7b0c6188f55c229f301462b671a14`


Install the built wheel and Python Playwright. Run from the repository root.
Generate the controlled pair on an Apple silicon Mac with Xcode installed.

```sh
python web/scale_inputs.py /tmp/bindiff-scale
```

Export both generated binaries with IDA and BinExport. Repeat for the two
libclang dynamic libraries from Homebrew LLVM 22.1.8 and 23.1.2. Name the
two exports for each run A.BinExport and B.BinExport, in version order.

```sh
python web/benchmark.py A.BinExport B.BinExport --executable "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
python web/benchmark_review.py A.BinExport B.BinExport
```

Use the same exports and browser for both builds. The review benchmark
requires a build with native manual pair refinement. No cached results,
binaries or IDBs are included in the repository.
