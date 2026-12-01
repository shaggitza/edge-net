#include "components/edge_native_core/native_runs.h"
#include <iostream>
#include <string>
#include <vector>

namespace native = esphome::edge_rules::native;
using native::Mode;
using native::Result;

class MemoryLedger : public native::Ledger<> {
 protected:
  bool persist(const Record &) override { return true; }
};

int main() {
  std::cout << '{';
  bool comma = false;
  for (auto mode : {Mode::SINGLE, Mode::RESTART, Mode::QUEUED, Mode::PARALLEL}) {
    MemoryLedger ledger;
    ledger.boot({});
    if (ledger.bind(1, mode, mode == Mode::QUEUED || mode == Mode::PARALLEL ? 2 : 1, true) != Result::OK)
      return 1;
    std::vector<std::string> trace;
    for (uint64_t sequence = 1; sequence <= 3; ++sequence) {
      auto receipt = ledger.begin(1, native::Producer::TRIGGER, sequence, true);
      if (receipt.result == Result::STARTED && ledger.action(1, receipt.run, 1) == Result::OK)
        trace.push_back("start" + std::to_string(sequence));
    }
    for (uint64_t id = 1; id <= 3; ++id) {
      for (const auto &run : ledger.state().runs) {
        if (run.id == id && run.running && run.action == 0) {
          if (ledger.action(1, id, 1) != Result::OK) return 2;
          trace.push_back("start" + std::to_string(id));
          break;
        }
      }
      if (ledger.action(1, id, 2) == Result::OK) {
        trace.push_back("end" + std::to_string(id));
        if (ledger.finish(1, id) != Result::OK) return 3;
      }
    }
    const char *name = mode == Mode::SINGLE ? "single" : mode == Mode::RESTART ? "restart" :
                       mode == Mode::QUEUED ? "queued" : "parallel";
    if (comma) std::cout << ',';
    comma = true;
    std::cout << '"' << name << "\":[";
    for (size_t index = 0; index < trace.size(); ++index) {
      if (index) std::cout << ',';
      std::cout << '"' << trace[index] << '"';
    }
    std::cout << ']';
  }
  std::cout << "}\n";
}
