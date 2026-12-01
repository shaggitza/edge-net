#include "components/edge_native_core/native_runs.h"
#include <cassert>
#include <iostream>

namespace native = esphome::edge_rules::native;
using native::Mode;
using native::Producer;
using native::Result;

class Harness : public native::Ledger<> {
 public:
  Record durable{};
  bool fail{false}, partial{false};
  int writes{0};
  Harness(Mode mode = Mode::SINGLE, uint16_t limit = 1) {
    boot(durable);
    assert(bind(1, mode, limit, true) == Result::OK);
  }
 protected:
  bool persist(const Record &next) override {
    ++writes;
    if (!fail || partial) durable = next;
    return !fail;
  }
};

int main() {
  {
    Harness h;
    int writes = h.writes;
    assert(h.begin(0, Producer::TRIGGER, 1, true).result == Result::STALE);
    assert(h.begin(1, static_cast<Producer>(255), 1, true).result == Result::INVALID);
    assert(h.begin(1, Producer::TRIGGER, 0, true).result == Result::INVALID);
    assert(h.action(1, 0, 1) == Result::INVALID);
    assert(h.action(1, 1, 0) == Result::INVALID);
    assert(h.finish(1, 0) == Result::INVALID);
    assert(h.bind(2, static_cast<Mode>(255), 1, true) == Result::INVALID);
    assert(h.bind(2, Mode::SINGLE, 2, true) == Result::INVALID);
    assert(h.writes == writes);
  }
  // Every mode shares the original automation's run admission, not one queue
  // per output/device. Manual and physical starts have independent identities.
  for (auto mode : {Mode::SINGLE, Mode::RESTART, Mode::QUEUED, Mode::PARALLEL}) {
    Harness h(mode, mode == Mode::QUEUED || mode == Mode::PARALLEL ? 2 : 1);
    auto first = h.begin(1, Producer::TRIGGER, 1, true);
    assert(first.result == Result::STARTED && first.run == 1 && !first.replay);
    int writes = h.writes;
    auto retry = h.begin(1, Producer::TRIGGER, 1, true);
    assert(retry.result == first.result && retry.run == first.run && retry.replay);
    assert(h.writes == writes);
    auto second = h.begin(1, Producer::MANUAL, 1, true);
    if (mode == Mode::SINGLE) {
      assert(second.result == Result::IGNORED && second.run == 0);
    } else {
      assert(second.run == 2);
      assert(second.result == (mode == Mode::QUEUED ? Result::QUEUED : Result::STARTED));
    }
    if (mode == Mode::RESTART) {
      assert(h.action(1, first.run, 1) == Result::STALE);
    } else {
      assert(h.action(1, first.run, 1) == Result::OK);
      assert(h.action(1, first.run, 1) == Result::DUPLICATE);
      assert(h.action(1, first.run, 3) == Result::GAP);
      assert(h.action(1, first.run, 2) == Result::OK);
      if (mode == Mode::QUEUED) {
        assert(h.action(1, second.run, 1) == Result::QUEUED);
        assert(h.finish(1, second.run) == Result::QUEUED);
      }
      assert(h.finish(1, first.run) == Result::OK);
      assert(h.action(1, first.run, 2) == Result::STALE);
      // An ignored request cannot start later just because capacity is free.
      assert(h.begin(1, Producer::MANUAL, 1, true).replay);
    }
    if (mode != Mode::SINGLE) assert(h.action(1, second.run, 1) == Result::OK);
  }
  {
    Harness h(Mode::QUEUED, 2);
    auto a = h.begin(1, Producer::TRIGGER, 1, true);
    auto b = h.begin(1, Producer::TRIGGER, 2, true);
    assert(h.begin(1, Producer::TRIGGER, 3, true).result == Result::IGNORED);
    assert(h.finish(1, a.run) == Result::OK);
    auto c = h.begin(1, Producer::TRIGGER, 4, true); // Reuses earlier array slot.
    assert(c.result == Result::QUEUED);
    assert(h.finish(1, b.run) == Result::OK);
    assert(h.action(1, c.run, 1) == Result::OK);  // FIFO uses run order, not slot order.
    assert(h.begin(1, Producer::TRIGGER, 3, true).result == Result::STALE);
    assert(h.begin(1, Producer::TRIGGER, 6, true).result == Result::GAP);
  }
  {
    Harness h(Mode::RESTART);
    auto a = h.begin(1, Producer::TRIGGER, 1, true);
    assert(h.begin(1, Producer::TRIGGER, 2, false).result == Result::CONDITIONS_FALSE);
    assert(h.action(1, a.run, 1) == Result::OK); // Failed condition doesn't restart.
    assert(h.enable(1, false, false) == Result::OK);
    assert(h.begin(1, Producer::TRIGGER, 3, true).result == Result::RULE_DISABLED);
    assert(h.action(1, a.run, 2) == Result::OK); // stop_actions=false.
    auto manual = h.begin(1, Producer::MANUAL, 1, true);
    assert(manual.result == Result::STARTED);  // HA Run works while disabled.
    assert(h.action(1, a.run, 3) == Result::STALE);
    assert(h.enable(1, false, true) == Result::OK);
    assert(h.action(1, manual.run, 1) == Result::STALE);
  }
  {
    Harness delayed_on, independent_off;
    auto a = delayed_on.begin(1, Producer::TRIGGER, 1, true);
    auto b = independent_off.begin(1, Producer::TRIGGER, 1, true);
    assert(independent_off.action(1, b.run, 1) == Result::OK);
    assert(independent_off.finish(1, b.run) == Result::OK);
    assert(delayed_on.action(1, a.run, 1) == Result::OK); // Later ON is legitimate.
    auto manual = delayed_on.begin(1, Producer::MANUAL, 1, true);
    assert(manual.result == Result::IGNORED);
    assert(delayed_on.finish(1, a.run) == Result::OK);
    assert(delayed_on.begin(1, Producer::TRIGGER, 2, true).result == Result::STARTED);
  }
  {
    Harness h;
    auto a = h.begin(1, Producer::TRIGGER, 1, true);
    h.boot(h.durable);
    assert(h.action(1, a.run, 1) == Result::UNBOUND);
    assert(h.bind(1, Mode::SINGLE, 1, true) == Result::STALE);
    assert(h.bind(2, Mode::PARALLEL, 11, true) == Result::INVALID);
    assert(h.bind(2, Mode::SINGLE, 1, false) == Result::OK);
    assert(h.action(1, a.run, 1) == Result::STALE);
    assert(h.begin(2, Producer::TRIGGER, 1, true).result == Result::RULE_DISABLED);
    auto manual = h.begin(2, Producer::MANUAL, 1, true);
    assert(manual.result == Result::STARTED);
    assert(h.bind(3, Mode::SINGLE, 1, true) == Result::OK);
    assert(h.action(2, manual.run, 1) == Result::STALE); // Config cancels pending work.
  }
  // Faults, including writes that persisted but reported failure, never permit
  // effects/ACKs. Boot still requires a newer fence, so no run is resumed.
  for (bool partial : {false, true}) {
    for (int operation = 0; operation < 5; ++operation) {
      Harness h;
      auto a = h.begin(1, Producer::TRIGGER, 1, true);
      h.fail = true; h.partial = partial;
      Result result;
      if (operation == 0) result = h.action(1, a.run, 1);
      else if (operation == 1) result = h.finish(1, a.run);
      else if (operation == 2) result = h.enable(1, false, true);
      else if (operation == 3) result = h.bind(2, Mode::SINGLE, 1, true);
      else result = h.begin(1, Producer::MANUAL, 1, true).result;
      assert(result == Result::STORAGE_FAILED && h.fault());
      assert(h.action(1, a.run, 1) == Result::STORAGE_FAILED);
      h.fail = false;
      h.boot(h.durable);
      assert(h.action(1, a.run, 1) == Result::UNBOUND);
      assert(h.bind(h.durable.fence + 1, Mode::SINGLE, 1, true) == Result::OK);
    }
  }
  std::cout << "PASS native run admission, FIFO, cancellation, per-run actions and durable fences\n";
}
