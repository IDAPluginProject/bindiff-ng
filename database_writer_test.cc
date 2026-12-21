// Copyright 2024 Google LLC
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

#include "third_party/zynamics/bindiff/database_writer.h"
#include "third_party/zynamics/bindiff/bindiff_metadata.pb.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "third_party/absl/status/status_matchers.h"
#include "third_party/absl/status/statusor.h"
#include "third_party/zynamics/bindiff/differ.h"
#include "third_party/zynamics/bindiff/match/call_graph.h"
#include "third_party/zynamics/bindiff/match/flow_graph.h"
#include "third_party/zynamics/bindiff/match/runtime.h"
#include "third_party/zynamics/bindiff/sqlite.h"
#include "third_party/zynamics/bindiff/test_util.h"
#include "third_party/zynamics/binexport/binexport2.pb.h"
#include "third_party/zynamics/binexport/testing.h"

namespace security::bindiff {
namespace {

using ::absl_testing::IsOk;
using ::security::binexport::GetTestTempPath;
using ::testing::Eq;
using ::testing::StrEq;

class DatabaseWriterTest : public BinDiffTest {
 private:
  void SetUp() override {
    SetUpBasicFunctionMatch();
  }
};

TEST(ReaderIndexesTest, EditingOtherMatchesPreservesIndexedAddresses) {
  FlowGraphInfos graphs;
  FixedPointInfos matches;
  FixedPointInfo retained;
  retained.primary = 100;
  const auto graph_address = reinterpret_cast<uintptr_t>(&graphs[100]);
  const auto match_address =
      reinterpret_cast<uintptr_t>(&*matches.insert(retained).first);
  for (Address address = 0; address < 100; ++address) {
    graphs[address].address = address;
    FixedPointInfo info;
    info.primary = address;
    matches.insert(info);
  }
  graphs.erase(0);
  matches.erase(matches.begin());
  EXPECT_EQ(reinterpret_cast<uintptr_t>(&graphs.at(100)), graph_address);
  EXPECT_EQ(reinterpret_cast<uintptr_t>(&*matches.find(retained)),
            match_address);
}

TEST_F(DatabaseWriterTest, SharedExportNameRequiresMatchingExecutable) {
  const std::string db_path = GetTestTempPath("./shared_export.sqlite");
  ABSL_ASSERT_OK_AND_ASSIGN(auto writer, DatabaseWriter::Create(db_path));
  ASSERT_THAT(writer->Write(primary_->call_graph, primary_->call_graph,
                            primary_->flow_graphs, primary_->flow_graphs, {}),
              IsOk());
  ABSL_ASSERT_OK_AND_ASSIGN(auto database, SqliteDatabase::Connect(db_path));
  ASSERT_THAT(
      database.Execute("UPDATE file SET filename='shared_export', hash='same'"),
      IsOk());

  // A self-diff legitimately needs just one export.
  BinExport2 proto;
  proto.mutable_meta_information()->set_executable_id("same");
  proto.mutable_call_graph()->add_vertex()->set_address(0x10000);
  const auto export_path = GetTestTempPath("shared_export.BinExport");
  {
    std::ofstream output(export_path, std::ios::binary);
    ASSERT_TRUE(proto.SerializeToOstream(&output));
  }
  auto read = [&] {
    CallGraph left, right;
    FlowGraphInfos first, second;
    FixedPointInfos pairs;
    DatabaseReader reader(database, db_path, "");
    return reader.Read(left, right, first, second, pairs);
  };
  EXPECT_THAT(read(), IsOk());
  ASSERT_THAT(database.Execute("UPDATE file SET hash='different' WHERE id=2"),
              IsOk());
  const auto status = read();
  EXPECT_EQ(status.code(), absl::StatusCode::kFailedPrecondition);
  EXPECT_THAT(std::string(status.message()),
              ::testing::HasSubstr("shared_export"));
  std::remove(export_path.c_str());
}

struct TestClock {
  using duration = std::chrono::nanoseconds;
  using time_point = std::chrono::time_point<TestClock>;
  static inline time_point current;
  static time_point now() { return current; }
};

TEST(MatchingTimerTest, NestedCallsAreExclusiveAndRepeatedDiffsStartFresh) {
  MatchingTimer<TestClock> timer;
  using Scope = MatchingTimer<TestClock>::Scope;
  using Ns = std::chrono::nanoseconds;
  {
    Scope first(timer, "function");
    TestClock::current += Ns(7);
    {
      Scope second(timer, "block");
      TestClock::current += Ns(13);
      Scope recursive(timer, "block");
      TestClock::current += Ns(17);
    }
    TestClock::current += Ns(5);
  }
  { Scope zero(timer, "fast"); }
  const auto times = timer.Take();
  EXPECT_EQ(times.at("function").elapsed_ns, 12);
  EXPECT_EQ(times.at("function").invocations, 1);
  EXPECT_EQ(times.at("block").elapsed_ns, 30);
  EXPECT_EQ(times.at("block").invocations, 2);
  EXPECT_EQ(times.at("fast").elapsed_ns, 0);
  EXPECT_EQ(times.at("fast").invocations, 1);
  EXPECT_TRUE(timer.Take().empty());
}

TEST(MatchingTimerTest, DownstreamCountsDistinctAncestorsAtTheSameLevel) {
  MatchingTimer<TestClock> timer;
  using Scope = MatchingTimer<TestClock>::Scope;
  {
    Scope outer(timer, "function: outer");
    timer.RecordMatch();
    Scope middle(timer, "function: middle");
    Scope recursive(timer, "function: outer");
    timer.RecordMatch();  // Middle gets credit, outer already owns this pair.
    Scope leaf(timer, "function: leaf");
    timer.RecordMatch();  // Once for outer, once for middle.
    Scope block(timer, "basicBlock: parent");
    timer.RecordMatch();  // No function gets credit for block matches.
    Scope nested(timer, "basicBlock: child");
    timer.RecordMatch();
  }
  const auto stats = timer.Take();
  EXPECT_EQ(stats.at("function: outer").downstream_matches, 1);
  EXPECT_EQ(stats.at("function: middle").downstream_matches, 2);
  EXPECT_EQ(stats.at("function: leaf").downstream_matches, 0);
  EXPECT_EQ(stats.at("basicBlock: parent").downstream_matches, 1);
  EXPECT_EQ(stats.at("basicBlock: child").downstream_matches, 0);
  EXPECT_TRUE(timer.Take().empty());
}

TEST_F(BinDiffTest, WritesRuntimeForBothMatchingLevels) {
  SetUpBasicFunctions();
  MatchingContext context(primary_->call_graph, secondary_->call_graph,
                          primary_->flow_graphs, secondary_->flow_graphs,
                          fixed_points_);
  Diff(&context, GetDefaultMatchingSteps(),
       GetDefaultMatchingStepsBasicBlock());
  ASSERT_FALSE(fixed_points_.empty());
  auto source = std::make_shared<BinaryMetadata>();
  source->set_exporter_version("test-1");
  auto* metadata = source->add_functions();
  metadata->set_address(123);
  (*metadata->mutable_attributes())["prototype"] = "void()";
  metadata->add_features()->set_name("sample");
  primary_->call_graph.metadata_source = source;
  primary_->call_graph.RecordCandidate({123,456,"test",0.75,"tie"});
  const auto db_path = GetTestTempPath("algorithm_runtime.sqlite");
  ABSL_ASSERT_OK_AND_ASSIGN(auto writer, DatabaseWriter::Create(db_path));
  ASSERT_THAT(writer->Write(primary_->call_graph, secondary_->call_graph,
                            primary_->flow_graphs, secondary_->flow_graphs,
                            fixed_points_),
              IsOk());
  ABSL_ASSERT_OK_AND_ASSIGN(auto database, SqliteDatabase::Connect(db_path));
  ABSL_ASSERT_OK_AND_ASSIGN(
      auto stmt,
      database.Statement(
          "SELECT count(DISTINCT substr(name,1,instr(name,':')-1)) "
          "FROM algorithm_runtime WHERE invocations>0 AND elapsed_ns>=0 "
          "AND downstream_matches>=0"));
  ASSERT_THAT(stmt.Execute(), IsOk());
  int levels = 0;
  stmt.Into(&levels);
  EXPECT_EQ(levels, 2);
  ABSL_ASSERT_OK_AND_ASSIGN(auto proof, database.Statement(
      "SELECT count(*) FROM match_evidence WHERE kind='algorithm'"));
  ASSERT_THAT(proof.Execute(), IsOk());
  int matches = 0;
  proof.Into(&matches);
  EXPECT_EQ(matches, fixed_points_.size());
  ABSL_ASSERT_OK_AND_ASSIGN(auto audit, database.Statement(
    "SELECT (SELECT count(*) FROM function_metadata WHERE side=1 AND address=123)"
    "+(SELECT count(*) FROM match_candidates WHERE score=0.75 AND reason='tie')"
    "+(SELECT count(*) FROM diff_provenance WHERE key='primary_exporter' AND value='test-1')"
    "+(SELECT count(*) FROM review_history)"));
  ASSERT_THAT(audit.Execute(), IsOk());
  audit.Into(&matches);
  EXPECT_EQ(matches, 4);
}

TEST_F(DatabaseWriterTest, AmbiguityBelongsToTheOriginalPair) {
  ASSERT_FALSE(fixed_points_.empty());
  auto node = fixed_points_.extract(fixed_points_.begin());
  node.value().SetMatchingStep("function: call graph neighbour assignment");
  node.value().ambiguity = {"topology", 3, 1};
  fixed_points_.insert(std::move(node));
  const auto path = GetTestTempPath("match_ambiguity.sqlite");
  ABSL_ASSERT_OK_AND_ASSIGN(auto writer, DatabaseWriter::Create(path));
  ASSERT_THAT(writer->Write(primary_->call_graph, secondary_->call_graph,
                            primary_->flow_graphs, secondary_->flow_graphs,
                            fixed_points_),
              IsOk());
  ABSL_ASSERT_OK_AND_ASSIGN(auto database, SqliteDatabase::Connect(path));
  ABSL_ASSERT_OK_AND_ASSIGN(auto stmt, database.Statement(
      "SELECT COUNT(*) FROM match_ambiguity JOIN function USING(address1,address2) "
      "WHERE via='topology' AND eligible_other_left=3 AND eligible_other_right=1"));
  ASSERT_THAT(stmt.Execute(), IsOk());
  int count = 0;
  stmt.Into(&count);
  EXPECT_EQ(count, 1);
  stmt.Reset();
  ASSERT_THAT(database.Execute("DELETE FROM function"), IsOk());
  ABSL_ASSERT_OK_AND_ASSIGN(
      stmt, database.Statement("SELECT COUNT(*) FROM match_ambiguity"));
  ASSERT_THAT(stmt.Execute(), IsOk());
  stmt.Into(&count);
  EXPECT_EQ(count, 0);
}

TEST_F(DatabaseWriterTest, SimpleDatabaseCreation) {
  const std::string db_path = GetTestTempPath("test_database_writer_1.sqlite");
  ABSL_ASSERT_OK_AND_ASSIGN(
      auto writer, DatabaseWriter::Create(db_path, DatabaseWriter::Options()));
  EXPECT_THAT(writer->Write(primary_->call_graph, secondary_->call_graph,
                            primary_->flow_graphs, secondary_->flow_graphs,
                            fixed_points_),
              IsOk());

  ABSL_ASSERT_OK_AND_ASSIGN(auto database, SqliteDatabase::Connect(db_path));
  ABSL_ASSERT_OK_AND_ASSIGN(
      auto stmt,
      database.Statement(
          "SELECT COUNT(*) FROM functionalgorithm WHERE name = :name"));
  EXPECT_THAT(stmt.BindText(MatchingStep::kFunctionManualName).Execute(),
              IsOk());
  int count = 0;
  stmt.Into(&count);
  EXPECT_THAT(count, Eq(1));

  ABSL_ASSERT_OK_AND_ASSIGN(
      stmt,
      database.Statement("SELECT a.name FROM function AS f, functionalgorithm "
                         "AS a WHERE f.algorithm = a.id LIMIT 1"));
  EXPECT_THAT(stmt.Execute(), IsOk());
  std::string algorithm;
  stmt.Into(&algorithm);
  EXPECT_THAT(algorithm, StrEq(MatchingStep::kFunctionManualName));
}

}  // namespace
}  // namespace security::bindiff
