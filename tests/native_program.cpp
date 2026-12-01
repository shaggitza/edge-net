#include "components/edge_native_core/native_program.h"
#include <cassert>
#include <fstream>
#include <iostream>
#include <iterator>

namespace n = esphome::edge_rules::native;
class MemoryLedger : public n::Ledger<100> {
 public:
  bool fail{false};
 protected:
  bool persist(const Record &) override { return !fail; }
};
class VirtualContext : public n::Context {
 public:
  uint64_t clock{100};
  bool slow{false};
  n::Truth state(const std::string &entity, const std::string &value, bool, uint32_t) override {
    if (entity == "binary_sensor.missing") return n::Truth::ERROR;
    return value == "on" ? n::Truth::YES : n::Truth::NO;
  }
  bool service(const n::Program &program, const n::Service &service, uint8_t brightness_pct) override {
    if (slow) clock += 40;
    std::cout << "SERVICE " << unsigned(service.kind);
    if (brightness_pct) std::cout << " brightness_pct=" << unsigned(brightness_pct);
    for (const auto &selector : service.selectors) {
      std::cout << " selector=" << unsigned(selector.kind);
      for (auto symbol : selector.values) std::cout << ':' << program.symbols[symbol];
    }
    std::cout << '\n';
    return true;
  }
};
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  std::ifstream file(argv[1], std::ios::binary);
  std::vector<uint8_t> image(std::istreambuf_iterator<char>(file), {});
  n::Program program;
  if (!program.load(image.data(), image.size())) { std::cout << "REJECT\n"; return 0; }
  if (argc == 3 && std::string(argv[2]) == "mutations") {
    uint32_t random = 42;
    for (size_t trial = 0; trial < 2000; ++trial) {
      auto mutated = image;
      for (size_t edit = 0; edit < 5; ++edit) {
        random = random * 1664525U + 1013904223U;
        auto index = random % mutated.size();
        random = random * 1664525U + 1013904223U;
        mutated[index] = random >> 24;
      }
      n::Program candidate;
      candidate.load(mutated.data(), mutated.size());
    }
    std::cout << "MUTATIONS_OK\n"; return 0;
  }
  if (argc == 3 && std::string(argv[2]) == "validate") { std::cout << "VALID\n"; return 0; }
  MemoryLedger ledger;
  ledger.boot({});
  assert(ledger.bind(1, program.mode, program.max_runs, true) == n::Result::OK);
  VirtualContext context;
  context.slow = argc >= 3 && std::string(argv[2]) == "slow";
  std::string trigger = argc >= 3 ? argv[2] : "motion";
  auto conditions = n::evaluate(program, program.admission, trigger, context);
  auto receipt = ledger.begin(1, n::Producer::TRIGGER, 1, conditions == n::Truth::YES, trigger);
  if (receipt.result != n::Result::STARTED) { std::cout << "NOT_ADMITTED\n"; return 0; }
  n::Frame frame; assert(n::start_frame(ledger, 1, receipt, frame));
  uint64_t now = 100;
  ledger.fail = argc == 4 && std::string(argv[3]) == "fault";
  for (size_t ticks = 0; ticks < 513; ++ticks) {
    auto outcome = n::tick(program, ledger, frame, now, context);
    if (outcome == n::Tick::READY) { now = context.clock; continue; }
    if (outcome == n::Tick::DONE) { std::cout << "DONE\n"; break; }
    if (outcome != n::Tick::WAITING) { std::cout << "ERROR\n"; break; }
    std::cout << "WAIT " << frame.wake - context.clock << '\n';
    // Mode cancel/reconfigure must make a pending delay inert.
    if (argc == 4 && std::string(argv[3]) == "cancel") {
      assert(ledger.bind(2, program.mode, program.max_runs, true) == n::Result::OK);
      assert(n::tick(program, ledger, frame, frame.wake, context) == n::Tick::CANCELLED);
      assert(n::tick(program, ledger, frame, frame.wake, context) == n::Tick::CANCELLED);
      std::cout << "CANCELLED\n"; break;
    }
    now = context.clock = frame.wake;
  }
}
