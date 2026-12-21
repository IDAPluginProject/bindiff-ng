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

#include "third_party/zynamics/bindiff/differ.h"

#include <filesystem>
#include <fstream>
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <system_error>  // NOLINT(build/c++11)
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "third_party/absl/log/check.h"
#include "third_party/absl/log/log.h"
#include "third_party/absl/status/status_matchers.h"
#include <ostream>

#include "third_party/absl/strings/ascii.h"
#include "third_party/absl/strings/str_cat.h"
#include "third_party/absl/strings/str_format.h"
#include "third_party/absl/strings/str_split.h"
#include "third_party/absl/strings/string_view.h"
#include "third_party/zynamics/bindiff/fixed_points.h"
#include "third_party/zynamics/bindiff/flow_graph.h"
#include "third_party/zynamics/bindiff/groundtruth_writer.h"
#include "third_party/zynamics/bindiff/instruction.h"
#include "third_party/zynamics/bindiff/match/call_graph.h"
#include "third_party/zynamics/bindiff/match/context.h"
#include "third_party/zynamics/bindiff/match/flow_graph.h"
#include "third_party/zynamics/bindiff/match/function_call_sequence.h"
#include "third_party/zynamics/bindiff/reader.h"
#include "third_party/zynamics/bindiff/statistics.h"
#include "third_party/zynamics/bindiff/test_util.h"
#include "third_party/zynamics/binexport/testing.h"
#include "third_party/zynamics/binexport/util/timer.h"

namespace security::bindiff {
namespace {

using ::absl_testing::IsOk;
using ::security::binexport::GetTestFileContents;
using ::security::binexport::GetTestSourcePath;
using ::security::binexport::GetTestTempPath;

::testing::Environment* const g_bindiff_env =
    ::testing::AddGlobalTestEnvironment(new BinDiffEnvironment());

using Matches = std::vector<std::pair<uint64_t, uint64_t>>;

Matches ParseMatches(absl::string_view path) {
  Matches matches;
  for (absl::string_view line :
       absl::StrSplit(GetTestFileContents(path), '\n')) {
    if (line.empty()) {
      continue;
    }

    std::pair<absl::string_view, absl::string_view> values =
        absl::StrSplit(line, ' ');

    uint64_t primary = 0;
    QCHECK(
        std::from_chars(values.first.begin(), values.first.end(), primary, 16)
            .ec == std::errc());
    uint64_t secondary = 0;
    QCHECK(std::from_chars(values.second.begin(), values.second.end(),
                           secondary, 16)
               .ec == std::errc());

    matches.emplace_back(primary, secondary);
  }
  QCHECK(std::is_sorted(
      matches.cbegin(), matches.cend(),
      [](const Matches::value_type& first, const Matches::value_type& second) {
        return first.first < second.first;
      }));
  return matches;
}

std::string PaddedStr(absl::string_view s) {
  return absl::StrFormat("  %-24s", s);
}

void CompareToGroundTruth(absl::string_view test_name,
                          absl::string_view result_path,
                          absl::string_view truth_path) {
  Matches result_matches = ParseMatches(result_path);
  Matches true_matches = ParseMatches(truth_path);

  int correct_matches = 0;
  int incorrect_matches = 0;
  int extra_matches = 0;
  int missing_matches = 0;
  for (auto it = result_matches.cbegin(), jt = true_matches.cbegin(),
            it_end = result_matches.cend(), jt_end = true_matches.cend();
       it != it_end || jt != jt_end;) {
    if (it != it_end && jt != jt_end) {
      if (*it == *jt) {  // correct match
        ++correct_matches;
        ++it;
        ++jt;
      } else if (it->first == jt->first) {  // incorrect match
        ++incorrect_matches;
        ++it;
        ++jt;
      } else if (it->first < jt->first) {  // extra match
        ++extra_matches;
        ++it;
      } else if (it->first > jt->first) {  // missing match
        ++missing_matches;
        ++jt;
      } else {
        FAIL() << "invalid case";
      }
    } else if (it == it_end) {  // no more results => missing match
      ++missing_matches;
      ++jt;
    } else if (jt == jt_end) {  // no more truth => extra match
      ++extra_matches;
      ++it;
    } else {
      FAIL() << "invalid case";
    }
  }
  LOG(INFO) << PaddedStr("correct:") << correct_matches;
  LOG(INFO) << PaddedStr("incorrect:") << incorrect_matches;
  LOG(INFO) << PaddedStr("extra:") << extra_matches;
  LOG(INFO) << PaddedStr("missing:") << missing_matches;
}

// Progress reporting and cancellation.
//
// Not part of the groundtruth suite: those measure result quality, this
// measures that a caller can watch a diff and stop it. Uses the smallest
// fixture, because what matters is the control flow, not the matching.
class DiffProgressTest : public ::testing::Test {
 protected:
  void SetUp() override {
    // GetTestSourcePath resolves against $TEST_SRCDIR, which the CMake test
    // target sets; it returns a path directly rather than a StatusOr.
    primary_path_ =
        GetTestSourcePath("bindiff/fixtures/insider/insider_gcc.BinExport");
    secondary_path_ =
        GetTestSourcePath("bindiff/fixtures/insider/insider_lcc.BinExport");
  }

  // Runs a diff with `callback` and returns how many pairs it matched.
  size_t RunDiff(const DiffCallback* callback) {
    Instruction::Cache instruction_cache;
    CallGraph call_graph1;
    CallGraph call_graph2;
    FlowGraphs flow_graphs1;
    FlowGraphs flow_graphs2;
    ScopedCleanup cleanup(&flow_graphs1, &flow_graphs2, &instruction_cache);

    EXPECT_THAT(Read(primary_path_, &call_graph1, &flow_graphs1,
                     /*flow_graph_infos=*/nullptr, &instruction_cache),
                IsOk());
    EXPECT_THAT(Read(secondary_path_, &call_graph2, &flow_graphs2,
                     /*flow_graph_infos=*/nullptr, &instruction_cache),
                IsOk());

    FixedPoints fixed_points;
    MatchingContext context(call_graph1, call_graph2, flow_graphs1,
                            flow_graphs2, fixed_points);
    Diff(&context, GetDefaultMatchingSteps(),
         GetDefaultMatchingStepsBasicBlock(), callback);
    last_flags_seen_ = 0;
    for (const auto& fixed_point : fixed_points) {
      last_flags_seen_ |= fixed_point.GetFlags();
    }
    return fixed_points.size();
  }

  std::string primary_path_;
  std::string secondary_path_;
  int last_flags_seen_ = 0;
};

// In insider_gcc, _cmd_logstart calls _StartLog, which has one callee.
// Compare the file with itself so neither call position is ambiguous.
class CallSequenceTest
    : public ::testing::TestWithParam<MatchingStepCallSequence::Accuracy> {
 protected:
  static constexpr Address kCaller = 0x401b3c;
  static constexpr Address kSeed = 0x402fcc;
  static constexpr Address kCallee = 0x405f60;

  void SetUp() override {
    const auto path =
        GetTestSourcePath("bindiff/fixtures/insider/insider_gcc.BinExport");
    ASSERT_THAT(Read(path, &left, &first, nullptr, &cache), IsOk());
    ASSERT_THAT(Read(path, &right, &second, nullptr, &cache), IsOk());
    ASSERT_TRUE(context
                    .AddFixedPoint(left.GetFlowGraph(kSeed),
                                   right.GetFlowGraph(kSeed),
                                   MatchingStep::kFunctionManualName)
                    .second);
  }

  Instruction::Cache cache;
  CallGraph left, right;
  FlowGraphs first, second;
  ScopedCleanup cleanup{&first, &second, &cache};
  FixedPoints pairs;
  MatchingContext context{left, right, first, second, pairs};
  MatchingStepCallSequence step{GetParam()};
};

TEST_P(CallSequenceTest, DoesNotInferCallerFromCallee) {
  Diff(&context, {&step}, GetDefaultMatchingStepsBasicBlock());
  EXPECT_EQ(context.FixedPointByPrimary(kCaller), nullptr);
}

TEST_P(CallSequenceTest, MatchesCalleeFromCaller) {
  Diff(&context, {&step}, GetDefaultMatchingStepsBasicBlock());
  const auto* match = context.FixedPointByPrimary(kCallee);
  ASSERT_NE(match, nullptr);
  EXPECT_EQ(match->GetSecondary()->GetEntryPointAddress(), kCallee);
}

TEST_P(CallSequenceTest, MissingCallPositionsAreNotEvidence) {
  FlowGraphs a{left.GetFlowGraph(kCaller)}, b{right.GetFlowGraph(kCaller)};
  MatchingSteps steps{&step};
  EXPECT_FALSE(step.FindFixedPoints(
      left.GetFlowGraph(kSeed), right.GetFlowGraph(kSeed), a, b, context, steps,
      GetDefaultMatchingStepsBasicBlock()));
  EXPECT_EQ(context.FixedPointByPrimary(kCaller), nullptr);
}

INSTANTIATE_TEST_SUITE_P(AllModes, CallSequenceTest,
                         ::testing::Values(MatchingStepCallSequence::EXACT,
                                           MatchingStepCallSequence::TOPOLOGY,
                                           MatchingStepCallSequence::SEQUENCE));

TEST_F(DiffProgressTest, ReportsEveryStepInOrder) {
  std::vector<DiffProgress> seen;
  DiffCallback callback = [&](const DiffProgress& state) {
    seen.push_back(state);
    return true;
  };
  const size_t matches = RunDiff(&callback);

  ASSERT_FALSE(seen.empty()) << "the callback was never invoked";
  EXPECT_GT(matches, 0u);
  for (const auto& state : seen) {
    EXPECT_GE(state.step_index, 0);
    EXPECT_LT(state.step_index, state.step_count);
    EXPECT_FALSE(state.step_name->empty());
  }
  // Steps run in configuration order and never go backwards.
  for (size_t i = 1; i < seen.size(); ++i) {
    EXPECT_GE(seen[i].step_index, seen[i - 1].step_index);
  }
  EXPECT_EQ(seen.front().step_index, 0);
}

TEST_F(DiffProgressTest, ReportsMatchesAccumulating) {
  size_t highest = 0;
  DiffCallback callback = [&](const DiffProgress& state) {
    // Monotonic: a diff never un-matches a pair.
    EXPECT_GE(state.fixed_points, highest);
    highest = state.fixed_points;
    return true;
  };
  const size_t matches = RunDiff(&callback);

  EXPECT_GT(matches, 0u);
  // Not strictly greater: the final report happens at the top of a round that
  // may then find nothing, so the last number reported can equal the total.
  EXPECT_GE(matches, highest);
  EXPECT_GT(highest, 0u) << "progress never reported a single match";
}

TEST_F(DiffProgressTest, NotCancellingMatchesTheUncallbackedResult) {
  DiffCallback always_continue = [](const DiffProgress&) { return true; };
  EXPECT_EQ(RunDiff(&always_continue), RunDiff(nullptr))
      << "merely observing a diff changed its result";
}

TEST_F(DiffProgressTest, CancellingStopsEarlyAndKeepsWhatItFound) {
  // Cancels once something has actually been matched, rather than after a
  // fixed number of calls. The early steps match nothing at all on this pair
  // -- two different compilers, so no function is byte-identical -- and a
  // count-based cancel would stop before any work had been kept and prove
  // nothing.
  DiffCallback cancel_once_matched = [](const DiffProgress& state) {
    return state.fixed_points == 0;
  };
  const size_t partial = RunDiff(&cancel_once_matched);
  const size_t complete = RunDiff(nullptr);

  EXPECT_GT(partial, 0u) << "cancelling threw away everything";
  EXPECT_LT(partial, complete) << "cancelling did not actually stop anything";
}

TEST_F(DiffProgressTest, ACancelledResultIsStillClassified) {
  // ClassifyChanges runs even on the way out, so the partial result says how
  // its pairs differ. Without it every match would claim to be unchanged.
  DiffCallback cancel_once_matched = [](const DiffProgress& state) {
    return state.fixed_points == 0;
  };
  ASSERT_GT(RunDiff(&cancel_once_matched), 0u);
  EXPECT_NE(last_flags_seen_, 0)
      << "no change flags set on a cancelled diff; ClassifyChanges was skipped";
}

TEST_F(DiffProgressTest, CancellingImmediatelyMatchesNothing) {
  DiffCallback refuse = [](const DiffProgress&) { return false; };
  EXPECT_EQ(RunDiff(&refuse), 0u);
}

struct FixtureMetadata {
  FixtureMetadata& set_name(absl::string_view value) {
    name = std::string(value);
    return *this;
  }

  FixtureMetadata& set_primary(absl::string_view value) {
    primary = GetTestSourcePath(value);
    return *this;
  }

  FixtureMetadata& set_secondary(absl::string_view value) {
    secondary = GetTestSourcePath(value);
    return *this;
  }

  FixtureMetadata& set_truth(absl::string_view value) {
    truth = GetTestSourcePath(value);
    return *this;
  }

  std::string name;
  std::string primary;
  std::string secondary;
  std::string truth;
};

// Without this gtest falls back to hex-dumping the parameter, which it appends
// to every ctest test name.
void PrintTo(const FixtureMetadata& metadata, std::ostream* os) {
  *os << metadata.name;
}

class GroundtruthTest : public testing::TestWithParam<FixtureMetadata> {};

TEST_P(GroundtruthTest, Run) {
  const FixtureMetadata& meta = GetParam();

  LOG(INFO) << "Testing " << meta.name << " <<<";
  LOG(INFO) << PaddedStr("primary:") << meta.primary;
  LOG(INFO) << PaddedStr("secondary:") << meta.secondary;
  LOG(INFO) << PaddedStr("truth:") << meta.truth;

  const MatchingSteps default_call_graph_steps = GetDefaultMatchingSteps();
  const MatchingStepsFlowGraph default_basicblock_steps =
      GetDefaultMatchingStepsBasicBlock();

  Instruction::Cache instruction_cache;
  CallGraph call_graph1;
  CallGraph call_graph2;
  FlowGraphs flow_graphs1;
  FlowGraphs flow_graphs2;
  ScopedCleanup cleanup(&flow_graphs1, &flow_graphs2, &instruction_cache);
  FlowGraphInfos flow_graph_infos1;
  FlowGraphInfos flow_graph_infos2;

  Timer<> timer;
  ASSERT_THAT(Read(meta.primary, &call_graph1, &flow_graphs1,
                   &flow_graph_infos1, &instruction_cache),
              IsOk());
  const double time_primary = timer.elapsed();
  LOG(INFO) << PaddedStr("time primary:") << time_primary;

  timer.restart();
  ASSERT_THAT(Read(meta.secondary, &call_graph2, &flow_graphs2,
                   &flow_graph_infos2, &instruction_cache),
              IsOk());
  const double time_secondary = timer.elapsed();
  LOG(INFO) << PaddedStr("time secondary:") << time_secondary;

  timer.restart();
  FixedPoints fixed_points;
  MatchingContext context(call_graph1, call_graph2, flow_graphs1, flow_graphs2,
                          fixed_points);
  Diff(&context, default_call_graph_steps, default_basicblock_steps);

  Histogram histogram;
  Counts counts;
  GetCountsAndHistogram(flow_graphs1, flow_graphs2, fixed_points, &histogram,
                        &counts);

  const double similarity =
      GetSimilarityScore(call_graph1, call_graph2, histogram, counts);
  Confidences confidences;
  const double confidence = GetConfidence(histogram, &confidences);
  LOG(INFO) << PaddedStr("diff time:") << timer.elapsed();
  // TODO(cblichmann): Collect maximum amount of memory used
  LOG(INFO) << PaddedStr("max memory:");
  LOG(INFO) << PaddedStr("similarity:") << similarity;
  LOG(INFO) << PaddedStr("confidence:") << confidence;
  LOG(INFO) << PaddedStr("total functions:") << flow_graphs1.size() << " vs "
            << flow_graphs2.size();
  LOG(INFO) << PaddedStr("non-library functions:")
            << counts[Counts::kFunctionsPrimaryNonLibrary] << " vs "
            << counts[Counts::kFunctionsSecondaryNonLibrary];
  LOG(INFO) << PaddedStr("matched functions:")
            << counts[Counts::kFunctionMatchesLibrary] +
                   counts[Counts::kFunctionMatchesNonLibrary];
  LOG(INFO) << PaddedStr("matched basic blocks:")
            << counts[Counts::kBasicBlockMatchesLibrary] +
                   counts[Counts::kBasicBlockMatchesNonLibrary];
  LOG(INFO) << PaddedStr("matched instructions:")
            << counts[Counts::kInstructionMatchesLibrary] +
                   counts[Counts::kInstructionMatchesNonLibrary];
  LOG(INFO) << PaddedStr("matched edges:")
            << counts[Counts::kFlowGraphEdgeMatchesLibrary] +
                   counts[Counts::kFlowGraphEdgeMatchesNonLibrary];
  LOG(INFO) << PaddedStr("call graph MD indices:") << call_graph1.GetMdIndex()
            << " vs " << call_graph2.GetMdIndex();

  const std::string result_path = GetTestTempPath(absl::StrCat(
      call_graph1.GetFilename(), "_vs_", call_graph2.GetFilename(), ".truth"));
  GroundtruthWriter writer(result_path);
  QCHECK_OK(writer.Write(call_graph1, call_graph2, flow_graphs1, flow_graphs2,
                         fixed_points));
  CompareToGroundTruth(meta.name, result_path, meta.truth);
  LOG(INFO) << ">>>";
}

// gtest requires parameter names to be non-empty and to consist only of
// alphanumerics and underscores; without this it prints the raw parameter
// bytes, which makes the ctest names unreadable and impossible to filter on.
struct FixtureName {
  std::string operator()(
      const testing::TestParamInfo<FixtureMetadata>& info) const {
    std::string name;
    for (const char c : info.param.name) {
      name += absl::ascii_isalnum(c) ? c : '_';
    }
    return name.empty() ? absl::StrCat("fixture_", info.index) : name;
  }
};

INSTANTIATE_TEST_SUITE_P(
    GtTest, GroundtruthTest,
    testing::Values(
        FixtureMetadata()
            .set_name("insider")
            .set_primary("bindiff/fixtures/insider/insider_gcc.BinExport")
            .set_secondary("bindiff/fixtures/insider/insider_lcc.BinExport")
            .set_truth(
                "bindiff/fixtures/insider/insider_gcc_vs_insider_lcc.truth"),
        FixtureMetadata()
            .set_name("libssl 0.9.8g (x86)")
            .set_primary("bindiff/fixtures/libssl/"
                         "libssl.0.9.8g.x86.gcc.4.3.3.a.BinExport")
            .set_secondary("bindiff/fixtures/libssl/"
                           "libssl.0.9.8g.x86.gcc.3.4.6.a.BinExport")
            .set_truth("bindiff/fixtures/libssl/"
                       "libssl.0.9.8g.x86.gcc.4.3.3.a_vs_libssl.0.9g.x86.gcc.3."
                       "4.6.a.truth"),
        FixtureMetadata()
            .set_name("minievil")
            .set_primary("bindiff/fixtures/minievil/"
                         "0d0d06e42bb39a4a8fd1a3da8a9be8d2abaacd4c7373d4cd36cd6"
                         "fac6f4d1650.BinExport")
            .set_secondary("bindiff/fixtures/minievil/"
                           "70726a39fda45d1e0bb167a2bf3825db0960529368a5814c4f4"
                           "3d59b4d585e79.BinExport")
            .set_truth("bindiff/fixtures/minievil/minievil.truth"),
        FixtureMetadata()
            .set_name("mydoom")
            .set_primary("bindiff/fixtures/mydoom/Mydoom-vc_orig.BinExport")
            .set_secondary("bindiff/fixtures/mydoom/Mydoom-vc_optz.BinExport")
            .set_truth("bindiff/fixtures/mydoom/"
                       "Mydoom-vc_orig_vs_Mydoom-vc_optz.truth")),
    FixtureName());

// A binary can have no flow graph edges at all, e.g. if every function is a
// single basic block without calls. Both sides then have nothing to disagree
// about, so the edge term should count as a match instead of capping the score.
TEST(BinExportSizeTest, RejectsOversizedMessageBeforeParsing) {
  const auto path = std::filesystem::path(testing::TempDir()) /
                    "oversized-test.BinExport";
  std::ofstream(path, std::ios::binary).close();
  std::filesystem::resize_file(path, 2147483648ULL);
  const auto status = CheckBinExportSize(path.string());
  std::filesystem::remove(path);
  EXPECT_EQ(status.code(), absl::StatusCode::kResourceExhausted);
  EXPECT_THAT(status.message(), testing::HasSubstr("protobuf limit"));
}

TEST(SimilarityScoreTest, NoFlowGraphEdgesOnEitherSide) {
  Counts counts;
  counts[Counts::kFunctionsPrimaryNonLibrary] = 1;
  counts[Counts::kFunctionsSecondaryNonLibrary] = 1;
  counts[Counts::kFunctionMatchesNonLibrary] = 1;
  counts[Counts::kBasicBlocksPrimaryNonLibrary] = 1;
  counts[Counts::kBasicBlocksSecondaryNonLibrary] = 1;
  counts[Counts::kBasicBlockMatchesNonLibrary] = 1;
  counts[Counts::kInstructionsPrimaryNonLibrary] = 4;
  counts[Counts::kInstructionsSecondaryNonLibrary] = 4;
  counts[Counts::kInstructionMatchesNonLibrary] = 4;

  const CallGraph call_graph;  // Empty, MD index 0 on both sides
  const Histogram histogram{{MatchingStep::kFunctionCallReferenceName, 1}};
  Confidences confidences;
  const double confidence = GetConfidence(histogram, &confidences);
  ASSERT_GT(confidence, 0.0);

  // Everything that can match does match, so the score before confidence is
  // applied should be 1.0 and not 0.65.
  EXPECT_NEAR(GetSimilarityScore(call_graph, call_graph, histogram, counts),
              confidence, 1e-9);

  // Edges on one side only is a genuine difference in control flow, so the
  // edge term has to stay at zero there.
  Counts one_sided = counts;
  one_sided[Counts::kFlowGraphEdgesPrimaryNonLibrary] = 1;
  EXPECT_NEAR(GetSimilarityScore(call_graph, call_graph, histogram, one_sided),
              0.65 * confidence, 1e-9);
}

}  // namespace
}  // namespace security::bindiff
