// Copyright 2011-2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef DIFFER_H_
#define DIFFER_H_

#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "third_party/absl/base/nullability.h"
#include "third_party/absl/container/btree_map.h"
#include "third_party/absl/status/status.h"
#include "third_party/zynamics/bindiff/call_graph.h"
#include "third_party/zynamics/bindiff/fixed_points.h"
#include "third_party/zynamics/bindiff/flow_graph.h"
#include "third_party/zynamics/bindiff/instruction.h"
#include "third_party/zynamics/bindiff/match/context.h"
#include "third_party/zynamics/bindiff/reader.h"
#include "third_party/zynamics/bindiff/statistics.h"

namespace security::bindiff {

class MatchingContext;

// These need to be sorted
using Histogram = std::map<std::string, size_t>;
using Confidences = absl::btree_map<std::string, double>;

// Reported to a progress callback as a diff runs: before each matching step,
// and on each round of propagating matches through the call graph. Propagation
// is where a step spends its time on a large binary -- it re-walks every fixed
// point discovered so far -- so a callback that only saw step boundaries would
// go quiet for exactly as long as the work actually takes.
struct DiffProgress {
  // Index of the running step over `call_graph_steps`, and how many there are.
  int step_index;
  int step_count;

  // The running step's configuration name, e.g. "function: hash matching".
  const std::string* absl_nonnull step_name;

  // Function pairs matched so far. Rises within a step as propagation finds
  // more, which is what makes it worth reporting between rounds.
  size_t fixed_points;
};

// Returning false stops the diff early.
//
// What has already been matched is kept and classified, so a cancelled diff
// yields a smaller but coherent result rather than nothing. That matters here
// in a way it would not for a search: the matching steps run strongest first,
// so an interrupted diff has the matches worth having and is missing the ones
// the weakest heuristics would have guessed at.
using DiffCallback = std::function<bool(const DiffProgress&)>;

// Main entry point to the differ, runs the core algorithm and produces a
// (partial) matching between the two inputs.
//
// `progress` is optional; when null the diff runs uninterruptibly, which is
// what every caller did before it existed.
void Diff(MatchingContext* absl_nonnull context,
          const MatchingSteps& call_graph_steps,
          const MatchingStepsFlowGraph& basic_block_steps,
          const DiffCallback* absl_nullable progress = nullptr);

class ScopedCleanup {
 public:
  ScopedCleanup(FlowGraphs* absl_nullable flow_graphs1,
                FlowGraphs* absl_nullable flow_graphs2,
                Instruction::Cache* absl_nullable instruction_cache);
  ~ScopedCleanup();

 private:
  FlowGraphs* flow_graphs1_;
  FlowGraphs* flow_graphs2_;
  Instruction::Cache* instruction_cache_;
};

void DeleteFlowGraphs(FlowGraphs* absl_nullable flow_graphs);

// Functions that are no difference between the two binaries although they
// have no counterpart, or one with other code: small functions that are a
// single run of instructions, where every function that calls or jumps to
// one is the same as its own counterpart once the instructions are put in
// the place of the call, see FlowGraph::GetHashWithInlinedCallees(). An
// outliner makes such functions out of instructions that several functions
// share, and picks them anew for every build. All code of such a function is
// then in both binaries, in the same places, and only how it was cut into
// functions differs.
//
// For a matched pair, both functions are listed, and only if this holds for
// both and they are not the same code with their own callees in place. Call
// after Diff().
struct FunctionsComparedInPlace {
  std::vector<Address> primary;
  std::vector<Address> secondary;
};
FunctionsComparedInPlace FindFunctionsComparedInPlace(
    const FlowGraphs& flow_graphs1, const FlowGraphs& flow_graphs2);

// Matches of two functions whose own instructions are the same, and that are
// not the same code once the instructions of their small callees are put in
// the place of the calls, see FlowGraph::GetHashWithInlinedCallees(): as the
// addresses of the primary and the secondary function, in that order. The
// similarity of such a match says that nothing changed, which is true of the
// two functions and not of the outlined code that belongs to them. Where a
// function was looked at with too many callees to put them all in place, it
// is listed as well. Call after Diff().
std::vector<std::pair<Address, Address>> FindMatchesDifferingInPlace(
    const FixedPoints& fixed_points);

// A small callee of each function of a match that
// FindMatchesDifferingInPlace() lists, the two matched with each other and
// different in their code.
struct CalleesDifferingInPlace {
  Address primary;
  Address secondary;
  Address primary_callee;
  Address secondary_callee;
};

// Returns those callees for the matches that differ in nothing else. Such a
// match says nothing that the matches of its callees do not say, as long as
// those are looked at. Matches that also differ where the two functions call
// code that was not matched with each other are left out, with all of their
// callees. Call after Diff().
std::vector<CalleesDifferingInPlace> FindCalleesDifferingInPlace(
    const FixedPoints& fixed_points);

// Removes all fixed point assignments from flow graphs so they can be used
// again for a different comparison.
void ResetMatches(FlowGraphs* absl_nonnull flow_graphs);

// Check the single-message protobuf size limit before allocating parser state.
absl::Status CheckBinExportSize(const std::string& filename);

// Loads a .BinExport file into the internal data structures. Parses filename
// and then calls SetupGraphsFromProto with the contents of the file.
absl::Status Read(const std::string& filename,
                  CallGraph* absl_nonnull call_graph,
                  FlowGraphs* absl_nonnull flow_graphs,
                  FlowGraphInfos* absl_nullable flow_graph_infos,
                  Instruction::Cache* absl_nonnull instruction_cache);

// Loads a .BinExport proto into the internal data structures.
absl::Status SetupGraphsFromProto(
    const BinExport2& proto, const std::string& filename,
    CallGraph* absl_nonnull call_graph, FlowGraphs* absl_nonnull flow_graphs,
    FlowGraphInfos* absl_nullable flow_graph_infos,
    Instruction::Cache* absl_nonnull instruction_cache);

// Gets the similarity score for two full binaries.
double GetSimilarityScore(const CallGraph& call_graph1,
                          const CallGraph& call_graph2,
                          const Histogram& histogram, const Counts& counts);

// Gets the similarity score for a pair of functions.
double GetSimilarityScore(const FlowGraph& flow_graph1,
                          const FlowGraph& flow_graph2,
                          const Histogram& histogram, const Counts& counts);

// Gets the confidence value for a match specified by histogram.
double GetConfidence(const Histogram& histogram, Confidences* confidences);

// Prepares data structures for retrieving confidence and similarity.
void GetCountsAndHistogram(const FlowGraphs& flow_graphs1,
                           const FlowGraphs& flow_graphs2,
                           const FixedPoints& fixed_points,
                           Histogram* absl_nonnull histogram,
                           Counts* absl_nonnull counts);

// Collects various statistics (no of instructions/edges/basic blocks).
void Count(const FlowGraphs& flow_graphs, Counts* absl_nonnull counts);
void Count(const FlowGraph& flow_graph, Counts* absl_nonnull counts);
void Count(const FixedPoint& fixed_point, Counts* absl_nonnull counts,
           Histogram* absl_nonnull histogram);

}  // namespace security::bindiff

#endif  // DIFFER_H_
