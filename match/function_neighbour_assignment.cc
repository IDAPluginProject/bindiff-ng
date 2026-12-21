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

#include "third_party/zynamics/bindiff/match/function_neighbour_assignment.h"

#include <algorithm>
#include <cstddef>
#include <functional>
#include <limits>
#include <map>
#include <utility>
#include <vector>

#include "third_party/absl/container/flat_hash_map.h"
#include "third_party/absl/container/flat_hash_set.h"
#include "third_party/zynamics/bindiff/call_graph.h"
#include "third_party/zynamics/bindiff/differ.h"
#include "third_party/zynamics/bindiff/fixed_points.h"
#include "third_party/zynamics/bindiff/match/function_call_sequence.h"

namespace security::bindiff {
namespace {

// Both directions. A caller identifies a function as well as a callee does,
// and the evidence this step uses is symmetric.
std::vector<FlowGraph*> Neighbours(const CallGraph& call_graph,
                                   FlowGraph* flow_graph) {
  std::vector<FlowGraph*> neighbours;
  const CallGraph::Vertex vertex =
      call_graph.GetVertex(flow_graph->GetEntryPointAddress());
  const auto& graph = call_graph.GetGraph();
  for (auto [edge, end] = boost::out_edges(vertex, graph); edge != end;
       ++edge) {
    if (FlowGraph* other = call_graph.GetFlowGraph(boost::target(*edge, graph));
        other && other != flow_graph) {
      neighbours.push_back(other);
    }
  }
  for (auto [edge, end] = boost::in_edges(vertex, graph); edge != end; ++edge) {
    if (FlowGraph* other = call_graph.GetFlowGraph(boost::source(*edge, graph));
        other && other != flow_graph) {
      neighbours.push_back(other);
    }
  }
  std::sort(neighbours.begin(), neighbours.end());
  neighbours.erase(std::unique(neighbours.begin(), neighbours.end()),
                   neighbours.end());
  return neighbours;
}

// The counterpart of an already-matched function, or nullptr.
FlowGraph* MatchedCounterpart(FlowGraph* flow_graph) {
  FixedPoint* fixed_point = flow_graph->GetFixedPoint();
  return fixed_point ? fixed_point->GetSecondary() : nullptr;
}

// How alike two functions are in size, in [0, 1]. Not a similarity measure so
// much as a veto: it stops the step pairing a two-instruction thunk with a
// thousand-instruction function because they happen to sit in the same corner
// of the call graph.
double InstructionRatio(FlowGraph* lhs, FlowGraph* rhs) {
  const int left = lhs->GetInstructionCount();
  const int right = rhs->GetInstructionCount();
  if (left <= 0 || right <= 0) {
    return 0.0;
  }
  return static_cast<double>(std::min(left, right)) / std::max(left, right);
}

void TraceMatch(const CallTrace& trace, const FixedPoint& point,
                const FlowGraph* parent1, const FlowGraph* parent2,
                size_t left, size_t right, int votes,
                size_t eligible_other_left, size_t eligible_other_right) {
  // Substitute one function vote without changing the winning algorithm,
  // matched blocks or any weights. Use the same sigmoid as the real score.
  Counts counts;
  Histogram histogram;
  Count(point, &counts, &histogram);
  histogram.erase(point.GetMatchingStep());
  auto rescore = [&](MatchingStepCallSequence::Accuracy mode) {
    const MatchingStepCallSequence step(mode);
    ++histogram[step.name()];
    Confidences confidences;
    const double score = GetConfidence(histogram, &confidences);
    histogram.erase(step.name());
    return score;
  };
  trace.record({point.GetPrimary()->GetEntryPointAddress(),
                point.GetSecondary()->GetEntryPointAddress(),
                parent1 ? parent1->GetEntryPointAddress() : 0,
                parent2 ? parent2->GetEntryPointAddress() : 0,
                point.ambiguity.via, left, right, votes,
                InstructionRatio(point.GetPrimary(), point.GetSecondary()),
                point.GetBasicBlockFixedPoints().size(), point.GetConfidence(),
                rescore(MatchingStepCallSequence::EXACT),
                rescore(MatchingStepCallSequence::TOPOLOGY),
                eligible_other_left, eligible_other_right});
}

struct Component {
  std::vector<int> rows;
  std::vector<int> columns;
};

// Connected components of the sparse candidate graph.
//
// The assignment only has to be solved within a component: a row in one
// component has no candidate in another, so choosing for one cannot change the
// best choice for the other. Sparse evidence makes the components small, which
// is what keeps a cubic solve affordable.
std::vector<Component> ConnectedComponents(
    int rows, int columns,
    const absl::flat_hash_map<int, absl::flat_hash_map<int, double>>& edges) {
  // Union-find over rows [0, rows) and columns offset by `rows`.
  std::vector<int> parent(rows + columns);
  for (int i = 0; i < static_cast<int>(parent.size()); ++i) {
    parent[i] = i;
  }
  std::function<int(int)> find = [&](int node) {
    while (parent[node] != node) {
      parent[node] = parent[parent[node]];
      node = parent[node];
    }
    return node;
  };
  for (const auto& [row, columns_for_row] : edges) {
    for (const auto& [column, unused_weight] : columns_for_row) {
      const int a = find(row);
      const int b = find(rows + column);
      if (a != b) {
        parent[a] = b;
      }
    }
  }

  absl::flat_hash_map<int, Component> by_root;
  absl::flat_hash_set<int> seen_columns;
  for (const auto& [row, columns_for_row] : edges) {
    Component& component = by_root[find(row)];
    component.rows.push_back(row);
    for (const auto& [column, unused_weight] : columns_for_row) {
      if (seen_columns.insert(column).second) {
        by_root[find(rows + column)].columns.push_back(column);
      }
    }
  }

  std::vector<Component> components;
  for (auto& [unused_root, component] : by_root) {
    if (!component.rows.empty() && !component.columns.empty()) {
      // The assignment solver breaks equal-weight ties by matrix order.
      // Indices follow entry addresses on both sides, but the hash tables
      // above can enumerate them differently in each process.
      std::sort(component.rows.begin(), component.rows.end());
      std::sort(component.columns.begin(), component.columns.end());
      components.push_back(std::move(component));
    }
  }
  // Preserve deterministic registration and trace order across hash seeds.
  std::sort(components.begin(), components.end(),
            [](const Component& a, const Component& b) {
              return a.rows.front() < b.rows.front();
            });
  return components;
}

// Use offsets only when every permutation has the same score and the
// offsets give a complete one-to-one mapping. Otherwise preserve the normal
// assignment, including its deterministic address order for unresolved ties.
std::vector<int> BreakOffsetTie(const Component& component,
                                const std::vector<double>& weights,
                                const std::vector<FlowGraph*>& left,
                                const std::vector<FlowGraph*>& right) {
  if (component.rows.size() < 2 ||
      component.rows.size() != component.columns.size() ||
      !std::all_of(weights.begin(), weights.end(),
                   [&](double w) { return w == weights.front(); })) {
    return {};
  }
  std::map<uint16_t, int> columns;
  for (int col = 0; col < static_cast<int>(component.columns.size()); ++col) {
    const auto offset = right[component.columns[col]]->GetRepeatedOffset();
    if (!offset || !columns.emplace(offset, col).second) {
      return {};
    }
  }
  std::vector<int> assignment;
  for (int row : component.rows) {
    auto found = columns.find(left[row]->GetRepeatedOffset());
    if (found == columns.end()) {
      return {};
    }
    assignment.push_back(found->second);
    columns.erase(found);
  }
  return assignment;
}

}  // namespace

std::vector<int> SolveAssignment(const std::vector<double>& weights, int rows,
                                 int columns) {
  std::vector<int> assignment(rows, -1);
  if (rows <= 0 || columns <= 0) {
    return assignment;
  }

  // The augmenting-path solve below assumes there is a column for every row:
  // with more rows than columns it runs out of columns to augment into and
  // leaves the matching half-built. Transposing costs one pass and makes that
  // case the one the algorithm is written for.
  if (rows > columns) {
    std::vector<double> transposed(weights.size());
    for (int row = 0; row < rows; ++row) {
      for (int column = 0; column < columns; ++column) {
        transposed[static_cast<size_t>(column) * rows + row] =
            weights[static_cast<size_t>(row) * columns + column];
      }
    }
    const std::vector<int> flipped = SolveAssignment(transposed, columns, rows);
    for (int column = 0; column < static_cast<int>(flipped.size()); ++column) {
      if (flipped[column] >= 0) {
        assignment[flipped[column]] = column;
      }
    }
    return assignment;
  }

  // Jonker-Volgenant style shortest augmenting path, the textbook O(n^3)
  // Hungarian. It minimises, so weights are negated: what is wanted is the set
  // of pairs with the greatest total agreement.
  //
  // Indices are 1-based inside, which is what makes the sentinel column 0
  // usable as the start of every augmenting path.
  const int n = rows;
  const int m = columns;
  constexpr double kInfinity = std::numeric_limits<double>::max();

  auto cost = [&](int i, int j) {  // 1-based
    return -weights[static_cast<size_t>(i - 1) * columns + (j - 1)];
  };

  std::vector<double> potential_row(n + 1, 0.0);
  std::vector<double> potential_column(m + 1, 0.0);
  std::vector<int> match_for_column(m + 1, 0);
  std::vector<int> previous(m + 1, 0);

  for (int i = 1; i <= n; ++i) {
    match_for_column[0] = i;
    int column = 0;
    std::vector<double> shortest(m + 1, kInfinity);
    std::vector<char> visited(m + 1, false);
    do {
      visited[column] = true;
      const int row = match_for_column[column];
      double delta = kInfinity;
      int next_column = -1;
      for (int j = 1; j <= m; ++j) {
        if (visited[j]) {
          continue;
        }
        const double current =
            cost(row, j) - potential_row[row] - potential_column[j];
        if (current < shortest[j]) {
          shortest[j] = current;
          previous[j] = column;
        }
        if (shortest[j] < delta) {
          delta = shortest[j];
          next_column = j;
        }
      }
      if (next_column < 0) {
        break;  // Fewer columns than rows; the rest stay unassigned.
      }
      for (int j = 0; j <= m; ++j) {
        if (visited[j]) {
          potential_row[match_for_column[j]] += delta;
          potential_column[j] -= delta;
        } else {
          shortest[j] -= delta;
        }
      }
      column = next_column;
    } while (match_for_column[column] != 0);

    if (column == 0) {
      continue;
    }
    // Walk the augmenting path back, reassigning as it goes.
    while (column != 0) {
      const int from = previous[column];
      match_for_column[column] = match_for_column[from];
      column = from;
    }
  }

  for (int j = 1; j <= m; ++j) {
    if (match_for_column[j] > 0) {
      assignment[match_for_column[j] - 1] = j - 1;
    }
  }
  return assignment;
}

MatchingStepCallGraphNeighbourAssignment::
    MatchingStepCallGraphNeighbourAssignment()
    : MatchingStep("function: call graph neighbour assignment",
                   "Function: Call Graph Neighbour Assignment") {}

bool MatchingStepCallGraphNeighbourAssignment::FindFixedPoints(
    const FlowGraph* primary_parent, const FlowGraph* secondary_parent,
    FlowGraphs& flow_graphs_1, FlowGraphs& flow_graphs_2,
    MatchingContext& context, MatchingSteps& matching_steps,
    const MatchingStepsFlowGraph& default_steps) {
  matching_steps.pop_front();

  std::vector<FlowGraph*> left;
  for (FlowGraph* flow_graph : flow_graphs_1) {
    if (IsValidCandidate(flow_graph)) {
      left.push_back(flow_graph);
    }
  }
  std::vector<FlowGraph*> right;
  for (FlowGraph* flow_graph : flow_graphs_2) {
    if (IsValidCandidate(flow_graph)) {
      right.push_back(flow_graph);
    }
  }
  if (left.empty() || right.empty()) {
    return false;
  }

  // Neighbours is symmetric and deduplicated. Index the current candidates
  // once instead of sorting a popular callee's entire caller list for every
  // row that calls it. Keep the index local: subgroups and matches change.
  absl::flat_hash_map<FlowGraph*, std::vector<int>> columns_by_neighbour;
  for (int column = 0; column < static_cast<int>(right.size()); ++column) {
    for (FlowGraph* neighbour :
         Neighbours(context.secondary_call_graph_, right[column])) {
      if (neighbour->GetFixedPoint()) {
        columns_by_neighbour[neighbour].push_back(column);
      }
    }
  }
  absl::flat_hash_map<int, absl::flat_hash_map<int, double>> agreements;
  for (int row = 0; row < static_cast<int>(left.size()); ++row) {
    // std::map rather than absl::flat_hash_map<int, int>: BinExport also
    // instantiates that policy, and mold rejects the pair as a duplicate
    // symbol under LTO. The map is a handful of entries per row, so the
    // difference is not measurable here.
    std::map<int, int> shared;
    for (FlowGraph* neighbour :
         Neighbours(context.primary_call_graph_, left[row])) {
      FlowGraph* counterpart = MatchedCounterpart(neighbour);
      if (!counterpart) {
        continue;
      }
      auto found = columns_by_neighbour.find(counterpart);
      if (found != columns_by_neighbour.end()) {
        for (int column : found->second) {
          ++shared[column];
        }
      }
    }
    for (const auto& [column, votes] : shared) {
      if (votes < kMinAgreeingNeighbours) {
        continue;
      }
      const double ratio = InstructionRatio(left[row], right[column]);
      if (ratio < kMinInstructionRatio) {
        continue;
      }
      // The vote count dominates and the size ratio only breaks ties: an extra
      // agreeing neighbour is stronger evidence than any amount of similarity
      // in length, and a weight that let the ratio overturn it would be
      // preferring the wrong signal.
      agreements[row][column] = votes + 0.5 * ratio;
    }
  }
  if (agreements.empty()) {
    return false;
  }

  // Count choices before assignment, including those taken by other pairs.
  std::vector<int> column_degrees(right.size());
  for (const auto& row : agreements) {
    for (const auto& edge : row.second) ++column_degrees[edge.first];
  }

  const char* via = context.exact_tie_
                        ? (context.topology_tie_ ? "exact+topology" : "exact")
                        : (context.topology_tie_ ? "topology" : "direct");
  struct Pending {
    FixedPoint* point;
    int votes;
  };
  std::vector<Pending> pending;
  // Register all components before block matching so a caller sees its
  // callee even when the callee is in a later component.
  for (const Component& component :
       ConnectedComponents(static_cast<int>(left.size()),
                           static_cast<int>(right.size()), agreements)) {
    std::vector<std::pair<int, int>> chosen;
    if (static_cast<int>(component.rows.size()) > kMaxComponentSize ||
        static_cast<int>(component.columns.size()) > kMaxComponentSize) {
      // Too tangled to be worth solving exactly. Falls back to taking each
      // best pair in descending order of agreement, which is what the rest of
      // the engine would have done anyway.
      std::vector<std::pair<double, std::pair<int, int>>> ranked;
      for (int row : component.rows) {
        for (const auto& [column, weight] : agreements[row]) {
          ranked.push_back({weight, {row, column}});
        }
      }
      std::sort(ranked.rbegin(), ranked.rend());
      absl::flat_hash_set<int> used_rows;
      absl::flat_hash_set<int> used_columns;
      for (const auto& [unused_weight, pair] : ranked) {
        if (used_rows.insert(pair.first).second &&
            used_columns.insert(pair.second).second) {
          chosen.push_back(pair);
        }
      }
    } else {
      std::vector<double> weights(
          component.rows.size() * component.columns.size(), 0.0);
      const auto& ordered_columns = component.columns;
      for (int i = 0; i < static_cast<int>(component.rows.size()); ++i) {
        for (const auto& [column, weight] : agreements[component.rows[i]]) {
          const auto found = std::lower_bound(ordered_columns.begin(),
                                              ordered_columns.end(), column);
          if (found == ordered_columns.end() || *found != column) {
            continue;
          }
          weights[i * ordered_columns.size()
                  + (found - ordered_columns.begin())] = weight;
        }
      }
      auto assignment = BreakOffsetTie(component, weights, left, right);
      if (assignment.empty()) {
        assignment =
            SolveAssignment(weights, static_cast<int>(component.rows.size()),
                            static_cast<int>(component.columns.size()));
      }
      for (int i = 0; i < static_cast<int>(assignment.size()); ++i) {
        if (assignment[i] < 0) {
          continue;
        }
        // A zero weight means the solver filled a slot with a pair that is not
        // a candidate at all -- the matrix is dense and most of it is zero --
        // so it is discarded rather than taken.
        if (weights[i * component.columns.size() + assignment[i]] <= 0.0) {
          continue;
        }
        chosen.push_back({component.rows[i],
                          ordered_columns[assignment[i]]});
      }
    }

    for (const auto& [row, column] : chosen) {
      FlowGraph* primary = left[row];
      FlowGraph* secondary = right[column];
      if (primary->GetFixedPoint() || secondary->GetFixedPoint()) {
        continue;
      }
      auto [fixed_point_it, inserted] =
          context.AddFixedPoint(primary, secondary, name());
      if (!inserted) {
        continue;
      }
      FixedPoint& fixed_point = const_cast<FixedPoint&>(*fixed_point_it);
      fixed_point.ambiguity = {via, column_degrees[column] - 1,
                               static_cast<int>(agreements.at(row).size()) - 1};
      // The ratio contributes at most half a vote.
      pending.push_back({&fixed_point, static_cast<int>(agreements.at(row).at(column))});
    }
  }
  // Visit only scored edges, in stable order even when the trace fills.
  for (int row = 0; row < static_cast<int>(left.size()); ++row) {
    auto found = agreements.find(row);
    if (found == agreements.end()) continue;
    std::vector<int> columns;
    for (const auto& edge : found->second) columns.push_back(edge.first);
    std::sort(columns.begin(), columns.end());
    for (int column : columns) {
      context.primary_call_graph_.RecordCandidate({
          left[row]->GetEntryPointAddress(), right[column]->GetEntryPointAddress(),
          "function: call graph neighbour assignment", found->second.at(column),
          MatchedCounterpart(left[row]) == right[column]
              ? nullptr : "Not selected by one-to-one assignment"});
    }
    if (context.primary_call_graph_.candidates_truncated()) break;
  }
  for (const auto& [point, votes] : pending) {
    FindFixedPointsBasicBlock(point, &context, default_steps);
    UpdateFixedPointConfidence(*point);
    if (context.call_trace_) {
      TraceMatch(*context.call_trace_, *point, primary_parent, secondary_parent,
                 left.size(), right.size(), votes,
                 point->ambiguity.eligible_other_left,
                 point->ambiguity.eligible_other_right);
    }
  }
  return !pending.empty();
}

}  // namespace security::bindiff
