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

#ifndef MATCH_RUNTIME_H_
#define MATCH_RUNTIME_H_

#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <utility>

namespace security::bindiff {

struct AlgorithmRuntime {
  int64_t elapsed_ns = 0;
  int64_t invocations = 0;
  int64_t downstream_matches = 0;
};
using AlgorithmRuntimes = std::map<std::string, AlgorithmRuntime>;

// One stack per comparison, shared by function and basic-block matching.
// A child's entire interval is excluded from its caller, even if they are
// invocations of the same step. Map references survive insertion on recursion.
template <class Clock = std::chrono::steady_clock>
class MatchingTimer {
 public:
  class Scope {
   public:
    Scope(MatchingTimer& timer, const std::string& name)
        : timer_(timer),
          entry_(timer.entries_[name]),
          parent_(timer.current_),
          block_(name.compare(0, 11, "basicBlock:") == 0),
          start_(Clock::now()) {
      timer.current_ = this;
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;

    ~Scope() {
      const auto elapsed = Clock::now() - start_;
      entry_.elapsed_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(
                               elapsed - children_)
                               .count();
      ++entry_.invocations;
      if (parent_) {
        parent_->children_ += elapsed;
      }
      timer_.current_ = parent_;
    }

   private:
    friend class MatchingTimer;
    MatchingTimer& timer_;
    AlgorithmRuntime& entry_;
    Scope* parent_;
    bool block_;
    typename Clock::time_point start_;
    typename Clock::duration children_{};
  };

  template <typename Step, typename... Args>
  bool Run(Step* step, Args&&... args) {
    Scope scope(*this, step->name());
    return step->FindFixedPoints(std::forward<Args>(args)...);
  }

  // Called once per successful insertion. The active step owns the pair.
  // Count each distinct enclosing algorithm once, stopping at the boundary
  // between block and function matching. Stacks are short, so scan them
  // directly rather than allocate a set for every pair.
  void RecordMatch() {
    if (!current_) return;
    for (Scope* ancestor = current_->parent_;
         ancestor && ancestor->block_ == current_->block_;
         ancestor = ancestor->parent_) {
      Scope* inner = current_;
      while (&inner->entry_ != &ancestor->entry_) {
        inner = inner->parent_;
      }
      if (inner == ancestor) ++ancestor->entry_.downstream_matches;
    }
  }

  AlgorithmRuntimes Take() { return std::exchange(entries_, {}); }

 private:
  Scope* current_ = nullptr;
  AlgorithmRuntimes entries_;
};

}  // namespace security::bindiff

#endif  // MATCH_RUNTIME_H_
