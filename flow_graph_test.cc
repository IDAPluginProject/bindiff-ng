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

#include "third_party/zynamics/bindiff/flow_graph.h"

#include <cstdint>
#include <limits>
#include <memory>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "third_party/absl/status/status.h"
#include "third_party/absl/status/status_matchers.h"
#include "third_party/absl/status/statusor.h"
#include "third_party/zynamics/bindiff/call_graph.h"
#include "third_party/zynamics/bindiff/config.h"
#include "third_party/zynamics/bindiff/differ.h"
#include "third_party/zynamics/bindiff/fixed_points.h"
#include "third_party/zynamics/bindiff/instruction.h"
#include "third_party/zynamics/bindiff/match/context.h"
#include "third_party/zynamics/bindiff/match/flow_graph.h"
#include "third_party/zynamics/bindiff/test_util.h"
#include "third_party/zynamics/binexport/binexport2.pb.h"

namespace security::bindiff {
namespace {

// One instruction per offset. The register name can change between builds,
// but repeated reads of the same field should leave the same evidence.
uint16_t ReadOffset(const char* reg, const std::vector<uint64_t>& offsets,
                    bool relocated = false) {
  using Expr = BinExport2::Expression;
  BinExport2 proto;
  proto.add_mnemonic()->set_name("mov");
  proto.mutable_call_graph()->add_vertex()->set_address(0x1000);
  auto* graph = proto.add_flow_graph();
  graph->set_entry_basic_block_index(0);
  graph->add_basic_block_index(0);
  auto* range = proto.add_basic_block()->add_instruction_index();
  range->set_begin_index(0);
  range->set_end_index(offsets.size());
  proto.add_expression()->set_type(Expr::DEREFERENCE);
  auto* plus = proto.add_expression();
  plus->set_type(Expr::OPERATOR);
  plus->set_symbol("+");
  plus->set_parent_index(0);
  auto* base = proto.add_expression();
  base->set_type(Expr::REGISTER);
  base->set_symbol(reg);
  base->set_parent_index(1);
  for (uint64_t value : offsets) {
    auto* number = proto.add_expression();
    number->set_immediate(value);
    number->set_is_relocation(relocated);
    number->set_parent_index(1);
    auto* operand = proto.add_operand();
    for (int index : {0, 1, 2, proto.expression_size() - 1}) {
      operand->add_expression_index(index);
    }
    auto* instruction = proto.add_instruction();
    instruction->set_address(0x1000 + proto.instruction_size() - 1);
    instruction->set_raw_bytes("\x90");
    instruction->set_mnemonic_index(0);
    instruction->add_operand_index(proto.operand_size() - 1);
  }
  CallGraph calls;
  EXPECT_TRUE(calls.Read(proto, "offset.BinExport").ok());
  Instruction::Cache cache;
  auto loaded = FlowGraph::FromProto(proto, *graph, calls, cache);
  EXPECT_TRUE(loaded.ok()) << loaded.status();
  return loaded.ok() ? (*loaded)->GetRepeatedOffset() : 0;
}

TEST(RepeatedOffsetTest, IgnoresRegisterAllocation) {
  EXPECT_EQ(ReadOffset("ebx", {48, 48}), 48);
  EXPECT_EQ(ReadOffset("esi", {48, 48, 48}), 48);
}

TEST(RepeatedOffsetTest, RequiresUnambiguousRepetition) {
  EXPECT_EQ(ReadOffset("ebx", {48}), 0);
  EXPECT_EQ(ReadOffset("ebx", {48, 48, 64}), 0);
  EXPECT_EQ(ReadOffset("ebx", {64, 48, 48}), 0);
}

TEST(RepeatedOffsetTest, IgnoresStackSlotsAndAddresses) {
  EXPECT_EQ(ReadOffset("ESP", {48, 48}), 0);
  EXPECT_EQ(ReadOffset("rbp", {48, 48}), 0);
  EXPECT_EQ(ReadOffset("ebx", {48, 48}, true), 0);
  EXPECT_EQ(ReadOffset("ebx", {0x10030, 0x10030}), 0);
}

TEST(FlowGraphReadTest, DisjointRangesFollowExportOrder) {
  BinExport2 proto;
  proto.add_mnemonic()->set_name("mov");
  proto.mutable_call_graph()->add_vertex()->set_address(0x1000);
  auto* graph = proto.add_flow_graph();
  graph->set_entry_basic_block_index(0);
  graph->add_basic_block_index(0);
  for (int address : {0x1000, 0x2000, 0x3000, 0}) {
    auto* instruction = proto.add_instruction();
    if (address) instruction->set_address(address);
    instruction->set_raw_bytes("x");
    instruction->set_mnemonic_index(0);
  }
  auto* block = proto.add_basic_block();
  block->add_instruction_index()->set_begin_index(0);
  auto* range = block->add_instruction_index();
  range->set_begin_index(2);
  range->set_end_index(4);
  block->add_instruction_index()->set_begin_index(1);
  CallGraph calls;
  ASSERT_TRUE(calls.Read(proto, "ranges.BinExport").ok());
  Instruction::Cache cache;
  auto flow = FlowGraph::FromProto(proto, *graph, calls, cache);
  ASSERT_TRUE(flow.ok()) << flow.status();
  auto [it, end] = (*flow)->GetInstructions(0);
  for (auto address : {0x1000, 0x3000, 0x3001, 0x2000}) {
    ASSERT_NE(it, end);
    EXPECT_EQ(it->GetAddress(), address);
    ++it;
  }
  EXPECT_EQ(it, end);
}

TEST(MatchedOperandTest, IndexedDisplacementAndRelocations) {
  using Expr = BinExport2::Expression;
  BinExport2 proto;
  proto.add_mnemonic()->set_name("movups");
  proto.mutable_call_graph()->add_vertex()->set_address(0x1000);
  auto* graph = proto.add_flow_graph();
  graph->set_entry_basic_block_index(0);
  graph->add_basic_block_index(0);
  auto* range = proto.add_basic_block()->add_instruction_index();
  range->set_begin_index(0);
  range->set_end_index(1);
  auto* instruction = proto.add_instruction();
  instruction->set_address(0x1000);
  instruction->set_raw_bytes("x");
  instruction->set_mnemonic_index(0);
  instruction->add_operand_index(0);
  auto* operand = proto.add_operand();
  auto add = [&](Expr::Type type, const char* symbol, int parent) {
    operand->add_expression_index(proto.expression_size());
    auto* expr = proto.add_expression();
    expr->set_type(type);
    if (*symbol) expr->set_symbol(symbol);
    if (parent >= 0) expr->set_parent_index(parent);
    return expr;
  };
  add(Expr::DEREFERENCE, "", -1);
  add(Expr::OPERATOR, "+", 0);
  add(Expr::REGISTER, "r8", 1);
  add(Expr::REGISTER, "rcx", 1);
  auto* displacement = add(Expr::IMMEDIATE_INT, "", 1);
  for (bool relocated : {false, true}) {
    CallGraph left, right;
    ASSERT_TRUE(left.Read(proto, "left.BinExport").ok());
    ASSERT_TRUE(right.Read(proto, "right.BinExport").ok());
    Instruction::Cache cache;
    displacement->set_is_relocation(relocated);
    displacement->set_immediate(-16);
    auto a = FlowGraph::FromProto(proto, *graph, left, cache);
    ASSERT_TRUE(a.ok());
    displacement->set_immediate(0x18);
    auto b = FlowGraph::FromProto(proto, *graph, right, cache);
    ASSERT_TRUE(b.ok());
    FixedPoint pair(a->get(), b->get(), "function: manual");
    auto block = pair.Add(0, 0, "basic block: manual");
    ASSERT_EQ(block->GetInstructionMatches().size(), 1);
    ClassifyChanges(&pair);
    EXPECT_EQ(pair.HasFlag(CHANGE_OPERANDS), !relocated);
    EXPECT_FALSE(pair.HasFlag(CHANGE_INSTRUCTIONS));
    Counts counts;
    counts[Counts::kBasicBlockMatchesNonLibrary] =
        counts[Counts::kBasicBlocksPrimaryNonLibrary] =
            counts[Counts::kBasicBlocksSecondaryNonLibrary] = 1;
    counts[Counts::kInstructionMatchesNonLibrary] =
        counts[Counts::kInstructionsPrimaryNonLibrary] =
            counts[Counts::kInstructionsSecondaryNonLibrary] = 1;
    const Histogram histogram = {{"function: name hash matching", 1}};
    EXPECT_EQ(GetSimilarityScore(**a, **b, histogram, counts) == 1.0, relocated);
  }

  // Same prefix tokens, but the 4 belongs to either the product or the sum.
  proto.clear_expression();
  operand->clear_expression_index();
  add(Expr::DEREFERENCE, "", -1);
  add(Expr::OPERATOR, "+", 0);
  add(Expr::OPERATOR, "*", 1);
  add(Expr::REGISTER, "r8", 2);
  add(Expr::REGISTER, "rcx", 2);
  auto* factor = add(Expr::IMMEDIATE_INT, "", 2);
  factor->set_immediate(4);
  add(Expr::REGISTER, "rbx", 1);
  CallGraph primary;
  ASSERT_TRUE(primary.Read(proto, "left.BinExport").ok());
  Instruction::Cache cache;
  auto baseline = FlowGraph::FromProto(proto, *graph, primary, cache);
  ASSERT_TRUE(baseline.ok());
  auto compare = [&](bool expected) {
    CallGraph secondary;
    ASSERT_TRUE(secondary.Read(proto, "right.BinExport").ok());
    auto other = FlowGraph::FromProto(proto, *graph, secondary, cache);
    ASSERT_TRUE(other.ok());
    EXPECT_EQ((*baseline)->GetInstructions(0).first->OperandsDiffer(
                  *(*other)->GetInstructions(0).first), expected);
  };
  factor->set_parent_index(1);
  compare(true);
  factor->clear_parent_index();
  compare(false);
  factor->set_parent_index(6);  // Forward reference.
  compare(false);
  factor->set_parent_index(2);
  // Reindex the whole operand without changing its shape.
  const int n = proto.expression_size();
  for (int i = 0; i < n; ++i) {
    auto* clone = proto.add_expression();
    *clone = proto.expression(i);
    if (i) clone->set_parent_index(clone->parent_index() + n);
    operand->set_expression_index(i, i + n);
  }
  compare(false);
}

class FlowGraphLimitsTest : public ::testing::Test {
 protected:
  void SetUp() override { saved_ = config::Proto(); }
  void TearDown() override { config::Proto() = saved_; }

  void Configure(const std::string& json) {
    auto loaded = config::LoadFromJson(json);
    ASSERT_TRUE(loaded.ok()) << loaded.status();
    config::Proto() = *loaded;
  }

  BinExport2 Body(int instructions, int blocks) {
    BinExport2 proto;
    proto.add_mnemonic()->set_name("nop");
    proto.mutable_call_graph()->add_vertex()->set_address(0x1000);
    auto* graph = proto.add_flow_graph();
    graph->set_entry_basic_block_index(0);
    for (int i = 0; i < instructions; ++i) {
      auto* instruction = proto.add_instruction();
      instruction->set_address(0x1000 + i);
      instruction->set_raw_bytes("\x90");
      instruction->set_mnemonic_index(0);
    }
    for (int i = 0; i < blocks; ++i) {
      auto* range = proto.add_basic_block()->add_instruction_index();
      range->set_begin_index(i);
      range->set_end_index(i == blocks - 1 ? instructions : i + 1);
      graph->add_basic_block_index(i);
      if (i > 0) {
        auto* edge = graph->add_edge();
        edge->set_source_basic_block_index(i - 1);
        edge->set_target_basic_block_index(i);
        edge->set_type(BinExport2::FlowGraph::Edge::UNCONDITIONAL);
      }
    }
    return proto;
  }

  void ExpectBody(int instructions, int blocks, int expected_blocks) {
    auto proto = Body(instructions, blocks);
    const auto* graph = &proto.flow_graph(0);
    CallGraph call_graph;
    ASSERT_TRUE(call_graph.Read(proto, "limits.BinExport").ok());
    Instruction::Cache cache;
    auto loaded = FlowGraph::FromProto(proto, *graph, call_graph, cache);
    ASSERT_TRUE(loaded.ok()) << loaded.status();
    EXPECT_EQ(expected_blocks, (*loaded)->GetBasicBlockCount());
    EXPECT_EQ(expected_blocks ? instructions : 0, (*loaded)->GetInstructionCount());
  }

 private:
  Config saved_;
};

TEST_F(FlowGraphLimitsTest, DefaultsAndRaisedInstructionLimit) {
  Configure("{}");
  ExpectBody(9999, 1, 1);
  ExpectBody(10000, 1, 1);
  ExpectBody(32767, 1, 1);
  ExpectBody(32768, 1, 0);
  Configure(R"({"flow_graph_limits":{"max_instructions":10000}})");
  ExpectBody(10000, 1, 0);
  Configure(R"({"flow_graph_limits":{"max_instructions":20000}})");
  ExpectBody(13003, 1, 1);
  ExpectBody(20000, 1, 0);
}

TEST_F(FlowGraphLimitsTest, LargeBodyMatchingRespectsLimitsAndEnabledSteps) {
  const auto proto = Body(13003, 3);
  const auto match = [&](int limit, bool enable_hash, int expected) {
    config::Proto() = config::Defaults();
    config::Proto().mutable_flow_graph_limits()->set_max_instructions(limit);
    CallGraph left, right;
    ASSERT_TRUE(left.Read(proto, "left.BinExport").ok());
    ASSERT_TRUE(right.Read(proto, "right.BinExport").ok());
    Instruction::Cache cache;
    auto a = FlowGraph::FromProto(proto, proto.flow_graph(0), left, cache);
    auto b = FlowGraph::FromProto(proto, proto.flow_graph(0), right, cache);
    ASSERT_TRUE(a.ok() && b.ok());
    ASSERT_EQ((*a)->GetBasicBlockCount(), 3);
    FlowGraphs primary{a->get()}, secondary{b->get()};
    FixedPoints points;
    MatchingContext context(left, right, primary, secondary, points);
    FixedPoint pair(a->get(), b->get(), "function: manual");
    auto steps = GetDefaultMatchingStepsBasicBlock();
    if (!enable_hash) {
      steps.remove_if([](const auto* step) {
        return step->name() ==
               "basicBlock: hash matching (4 instructions minimum)";
      });
    }
    FindFixedPointsBasicBlock(&pair, &context, steps);
    const auto& matches = pair.GetBasicBlockFixedPoints();
    ASSERT_EQ(matches.size(), expected);
    if (expected == 1) {
      EXPECT_EQ(matches.begin()->GetPrimaryVertex(), 2);
      EXPECT_EQ(matches.begin()->GetInstructionMatches().size(), 13001);
    }
  };
  match(32768, true, 1);
  match(0, false, 0);
  match(20000, true, 3);  // An explicit override still runs normal matching.
}

TEST_F(FlowGraphLimitsTest, BlockAndEdgeBoundaries) {
  Configure(R"({"flow_graph_limits":{"max_basic_blocks":3}})");
  ExpectBody(3, 2, 2);
  ExpectBody(3, 3, 0);
  Configure(R"({"flow_graph_limits":{"max_edges":2}})");
  ExpectBody(3, 2, 2);
  ExpectBody(3, 3, 0);
  Configure(R"({"flow_graph_limits":{"max_basic_blocks":4,"max_edges":3}})");
  ExpectBody(3, 3, 3);
}

TEST_F(FlowGraphLimitsTest, ZeroUsesDefaults) {
  Configure(R"({"flow_graph_limits":{"max_instructions":0}})");
  ExpectBody(32767, 1, 1);
  ExpectBody(32768, 1, 0);
}

TEST_F(FlowGraphLimitsTest, ExplicitZeroOverridesEarlierConfig) {
  Configure(R"({"flow_graph_limits":{"max_instructions":20000}})");
  auto user = config::LoadFromJson(
      R"({"flow_graph_limits":{"max_instructions":0}})");
  ASSERT_TRUE(user.ok()) << user.status();
  config::MergeInto(*user, config::Proto());
  ExpectBody(20000, 1, 1);
  ExpectBody(32768, 1, 0);
}

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsEmpty;
using ::testing::IsFalse;
using ::testing::Not;

BinExport2 MakeValidProto() {
  BinExport2 proto;
  proto.mutable_meta_information()->set_executable_name("test");
  proto.mutable_call_graph()->add_vertex()->set_address(0x1000);

  proto.add_mnemonic()->set_name("nop");
  proto.add_mnemonic()->set_name("ret");

  proto.add_string_table("entry comment");
  auto* comment = proto.add_comment();
  comment->set_instruction_index(0);
  comment->set_string_table_index(0);

  auto* insn0 = proto.add_instruction();
  insn0->set_address(0x1000);
  insn0->set_mnemonic_index(0);
  insn0->set_raw_bytes("\x90");
  insn0->add_comment_index(0);

  auto* insn1 = proto.add_instruction();
  insn1->set_address(0x1001);
  insn1->set_mnemonic_index(1);
  insn1->set_raw_bytes("\xc3");

  auto* bb0 = proto.add_basic_block();
  auto* ir0 = bb0->add_instruction_index();
  ir0->set_begin_index(0);
  ir0->set_end_index(1);

  auto* bb1 = proto.add_basic_block();
  auto* ir1 = bb1->add_instruction_index();
  ir1->set_begin_index(1);
  ir1->set_end_index(2);

  auto* fg = proto.add_flow_graph();
  fg->set_entry_basic_block_index(0);
  fg->add_basic_block_index(0);
  fg->add_basic_block_index(1);
  auto* edge = fg->add_edge();
  edge->set_source_basic_block_index(0);
  edge->set_target_basic_block_index(1);

  return proto;
}

TEST(FlowGraphTest, FlowGraphDefaultValues) {
  FlowGraph flow_graph;
  EXPECT_EQ(0.0, flow_graph.GetMdIndex());
  EXPECT_EQ(0.0, flow_graph.GetMdIndexInverted());
  EXPECT_EQ(0, flow_graph.GetBasicBlockCount());
  EXPECT_EQ(0, flow_graph.GetLoopCount());
  EXPECT_EQ(0, flow_graph.GetEntryPointAddress());
  EXPECT_EQ(nullptr, flow_graph.GetFixedPoint());
  EXPECT_EQ(nullptr, flow_graph.GetCallGraph());

  flow_graph.CalculateCallLevels();
  flow_graph.CalculateTopology();

  // TODO(cblichmann): Test the following:
  //  void SetMdIndex(double index);
  //  void SetMdIndexInverted(double index);
  //  void SetFixedPoint(FixedPoint* fixed_point)
  //  void SetCallGraph(CallGraph* graph);
}

class FlowGraphFromProtoTest : public ::testing::Test {
 protected:
  absl::StatusOr<std::unique_ptr<FlowGraph>> FromProto() {
    call_graph_.Reset();
    if (absl::Status status = call_graph_.Read(proto_, "test.BinExport");
        !status.ok()) {
      return status;
    }
    absl::StatusOr<std::unique_ptr<FlowGraph>> flow_graph =
        FlowGraph::FromProto(proto_, proto_.flow_graph(0), call_graph_, cache_);
    if (!flow_graph.ok()) {
      for (const auto& vertex : proto_.call_graph().vertex()) {
        EXPECT_THAT(call_graph_.GetFlowGraph(uint64_t{vertex.address()}),
                    Eq(nullptr));
      }
    }
    return flow_graph;
  }

  BinExport2 proto_ = MakeValidProto();
  CallGraph call_graph_;
  Instruction::Cache cache_;
};

TEST_F(FlowGraphFromProtoTest, ValidProto) {
  absl::StatusOr<std::unique_ptr<FlowGraph>> flow_graph = FromProto();
  ASSERT_THAT(flow_graph, IsOk());
  EXPECT_THAT((*flow_graph)->GetEntryPointAddress(), Eq(0x1000));
  EXPECT_THAT((*flow_graph)->GetBasicBlockCount(), Eq(2));
  EXPECT_THAT((*flow_graph)->GetInstructionCount(), Eq(2));
  EXPECT_THAT((*flow_graph)->IsTrivial(), IsFalse());
  EXPECT_THAT(call_graph_.comments(), Not(IsEmpty()));
}

TEST_F(FlowGraphFromProtoTest, EntryBasicBlockIndexOutOfRange) {
  proto_.mutable_flow_graph(0)->set_entry_basic_block_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));

  proto_.mutable_flow_graph(0)->set_entry_basic_block_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(FlowGraphFromProtoTest, EntryBasicBlockEmptyInstructions) {
  proto_.mutable_basic_block(0)->clear_instruction_index();
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, EntryInstructionBeginIndexOutOfRange) {
  auto* ir = proto_.mutable_basic_block(0)->mutable_instruction_index(0);
  ir->set_begin_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));

  ir->set_begin_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(FlowGraphFromProtoTest, BasicBlockIndexOutOfRange) {
  proto_.mutable_flow_graph(0)->set_basic_block_index(1, -1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  proto_.mutable_flow_graph(0)->set_basic_block_index(1, 2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, BasicBlockEmptyInstructionIndices) {
  proto_.mutable_basic_block(1)->clear_instruction_index();
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, InstructionBeginIndexOutOfRange) {
  auto* ir = proto_.mutable_basic_block(1)->mutable_instruction_index(0);
  ir->set_begin_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  ir->set_begin_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  ir->clear_end_index();
  ir->set_begin_index(std::numeric_limits<int32_t>::max());
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, InstructionEndIndexInvalid) {
  auto* ir = proto_.mutable_basic_block(1)->mutable_instruction_index(0);
  ir->set_end_index(3);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  ir->set_begin_index(1);
  ir->set_end_index(1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  ir->set_end_index(0);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, MnemonicIndexOutOfRange) {
  proto_.mutable_instruction(0)->set_mnemonic_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  proto_.mutable_instruction(0)->set_mnemonic_index(3);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, CommentIndexOutOfRange) {
  proto_.mutable_instruction(0)->set_comment_index(0, -1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  proto_.mutable_instruction(0)->set_comment_index(0, 1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, CommentStringTableIndexOutOfRange) {
  proto_.mutable_comment(0)->set_string_table_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  proto_.mutable_comment(0)->set_string_table_index(1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, EdgeSourceBasicBlockIndexOutOfRange) {
  auto* edge = proto_.mutable_flow_graph(0)->mutable_edge(0);
  edge->set_source_basic_block_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));

  edge->set_source_basic_block_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(FlowGraphFromProtoTest, EdgeTargetBasicBlockIndexOutOfRange) {
  auto* edge = proto_.mutable_flow_graph(0)->mutable_edge(0);
  edge->set_target_basic_block_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));

  edge->set_target_basic_block_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(FlowGraphFromProtoTest, EdgeBasicBlockEmptyInstructions) {
  proto_.add_basic_block();
  proto_.mutable_flow_graph(0)->mutable_edge(0)->set_target_basic_block_index(
      2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, EdgeBasicBlockInstructionIndexOutOfRange) {
  auto* bb = proto_.add_basic_block();
  auto* ir = bb->add_instruction_index();
  proto_.mutable_flow_graph(0)->mutable_edge(0)->set_target_basic_block_index(
      2);

  ir->set_begin_index(-1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));

  ir->set_begin_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(FlowGraphFromProtoTest, EdgesWithNoBasicBlocks) {
  proto_.mutable_flow_graph(0)->clear_basic_block_index();
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, ValidProtoWithComputedAddresses) {
  proto_.mutable_instruction(1)->clear_address();
  auto* insn2 = proto_.add_instruction();
  insn2->set_mnemonic_index(1);
  insn2->set_raw_bytes("\xc3");

  proto_.mutable_basic_block(0)
      ->mutable_instruction_index(0)
      ->set_end_index(2);
  auto* ir1 = proto_.mutable_basic_block(1)->mutable_instruction_index(0);
  ir1->set_begin_index(2);
  ir1->set_end_index(3);

  absl::StatusOr<std::unique_ptr<FlowGraph>> flow_graph = FromProto();
  ASSERT_THAT(flow_graph, IsOk());
  EXPECT_THAT((*flow_graph)->GetEntryPointAddress(), Eq(0x1000));
  EXPECT_THAT((*flow_graph)->GetBasicBlockCount(), Eq(2));
  EXPECT_THAT((*flow_graph)->GetInstructionCount(), Eq(3));
  EXPECT_THAT((*flow_graph)->GetAddress(0), Eq(0x1000));
  EXPECT_THAT((*flow_graph)->GetAddress(1), Eq(0x1002));
}

TEST_F(FlowGraphFromProtoTest, EntryInstructionMissingAddress) {
  proto_.mutable_call_graph()->mutable_vertex(0)->set_address(0);
  proto_.mutable_instruction(0)->clear_address();
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, BasicBlockInstructionMissingAddress) {
  proto_.clear_instruction();
  auto* insn0 = proto_.add_instruction();
  insn0->set_mnemonic_index(0);
  insn0->set_raw_bytes("\x90");
  auto* insn1 = proto_.add_instruction();
  insn1->set_mnemonic_index(0);
  insn1->set_raw_bytes("\x90");
  auto* insn2 = proto_.add_instruction();
  insn2->set_address(0x1000);
  insn2->set_mnemonic_index(1);
  insn2->set_raw_bytes("\xc3");

  proto_.clear_basic_block();
  auto* bb0 = proto_.add_basic_block();
  auto* ir0 = bb0->add_instruction_index();
  ir0->set_begin_index(0);
  ir0->set_end_index(1);
  auto* bb1 = proto_.add_basic_block();
  auto* ir1 = bb1->add_instruction_index();
  ir1->set_begin_index(1);
  ir1->set_end_index(2);
  auto* bb2 = proto_.add_basic_block();
  auto* ir2 = bb2->add_instruction_index();
  ir2->set_begin_index(2);
  ir2->set_end_index(3);

  auto* fg = proto_.mutable_flow_graph(0);
  fg->set_entry_basic_block_index(2);
  fg->clear_edge();
  fg->clear_basic_block_index();
  fg->add_basic_block_index(0);
  fg->add_basic_block_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  fg->set_basic_block_index(0, 1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(FlowGraphFromProtoTest, EdgeBasicBlockInstructionMissingAddress) {
  proto_.clear_instruction();
  auto* insn0 = proto_.add_instruction();
  insn0->set_mnemonic_index(0);
  insn0->set_raw_bytes("\x90");
  auto* insn1 = proto_.add_instruction();
  insn1->set_address(0x1000);
  insn1->set_mnemonic_index(0);
  insn1->set_raw_bytes("\x90");
  auto* insn2 = proto_.add_instruction();
  insn2->set_address(0x1001);
  insn2->set_mnemonic_index(1);
  insn2->set_raw_bytes("\xc3");

  proto_.clear_basic_block();
  auto* bb0 = proto_.add_basic_block();
  auto* ir0 = bb0->add_instruction_index();
  ir0->set_begin_index(1);
  ir0->set_end_index(2);
  auto* bb1 = proto_.add_basic_block();
  auto* ir1 = bb1->add_instruction_index();
  ir1->set_begin_index(2);
  ir1->set_end_index(3);
  auto* bb2 = proto_.add_basic_block();
  auto* ir2 = bb2->add_instruction_index();
  ir2->set_begin_index(0);
  ir2->set_end_index(1);

  auto* edge = proto_.mutable_flow_graph(0)->mutable_edge(0);
  edge->set_source_basic_block_index(2);
  edge->set_target_basic_block_index(1);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));

  edge->set_source_basic_block_index(0);
  edge->set_target_basic_block_index(2);
  EXPECT_THAT(FromProto(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

}  // namespace
}  // namespace security::bindiff
