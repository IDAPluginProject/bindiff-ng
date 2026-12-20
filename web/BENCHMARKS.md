# Large comparison benchmarks

Measurements from an Apple M5 Pro with 64 GiB of RAM, macOS 26.5, Python
3.12 and Chrome. IDA 9.4 with BinExport 12 produced the inputs. Timings
exclude IDA analysis and export. These are local observations, not limits
or performance guarantees. The machine also ran IDA during the controlled
workload. Use repeated runs on an idle system for capacity planning.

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
