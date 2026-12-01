#pragma once

#include "native_runs.h"
#include "esphome/components/edge_net_core/net_vec.h"
#include <string>
#include <vector>

namespace esphome::edge_rules::native {
using edge_net::Vec;
enum class Truth : uint8_t { NO, YES, ERROR };
enum class Op : uint8_t { END, SERVICE, DELAY, TEST, JUMP };
enum class Predicate : uint8_t { CONSTANT, STATE, STATE_AGE, TRIGGER, AND, OR, NOT };
struct Code {
  uint8_t kind{0};
  uint16_t a{0}, b{0};
  uint32_t value{0};
};
struct Selector {
  uint8_t kind{0};  // entity, device, area, floor, label: preserved for late resolution.
  Vec<uint16_t> values;
};
struct Service {
  uint8_t kind{0};  // light on/off, switch on/off.
  Vec<Selector> selectors;
};

inline bool entity_id(const std::string &value) {
  size_t dot = value.find('.');
  if (!dot || dot == std::string::npos || dot + 1 == value.size()) return false;
  for (size_t index = 0; index < value.size(); ++index) {
    char c = value[index];
    if (index != dot && !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
  }
  return true;
}

class Reader {
 public:
  Reader(const uint8_t *data, size_t size) : data_(data), size_(size) {}
  uint8_t byte() {
    if (position_ >= size_) { good_ = false; return 0; }
    return data_[position_++];
  }
  uint16_t word() { uint16_t low = byte(); return low | (uint16_t(byte()) << 8); }
  uint32_t integer() { uint32_t low = word(); return low | (uint32_t(word()) << 16); }
  std::string string(size_t maximum, bool empty = false) {
    auto size = word();
    if ((!size && !empty) || size > maximum || size > size_ - position_) { good_ = false; return {}; }
    std::string result(reinterpret_cast<const char *>(data_ + position_), size);
    position_ += size;
    if (result.find('\0') != std::string::npos) good_ = false;
    return result;
  }
  Code code() { Code c; c.kind = byte(); c.a = word(); c.b = word(); c.value = integer(); return c; }
  bool good() const { return good_; }
  bool complete() const { return good_ && position_ == size_; }
 private:
  const uint8_t *data_;
  size_t size_, position_{0};
  bool good_{true};
};

// Immutable after successful load. Load into a new object, then acknowledge /
// activate only after the enclosing adapter durably saves it and fences runs.
class Program {
 public:
  std::string automation_id;
  std::array<uint8_t, 32> digest{};
  Mode mode{Mode::SINGLE};
  uint8_t max_runs{1};
  Vec<std::string> symbols;
  Vec<Code> predicates, instructions;
  Vec<Service> services;
  uint16_t admission{0};
  bool valid{false};
  bool load(const uint8_t *data, size_t size) {
    *this = Program{};
    if (!data || size < 48 || size > 32768) return false;
    Reader r(data, size);
    if (r.byte() != 'E' || r.byte() != 'N' || r.byte() != 'P' || r.byte() != '1') return false;
    automation_id = r.string(256);
    for (auto &byte : digest) byte = r.byte();
    mode = static_cast<Mode>(r.byte()); max_runs = r.byte();
    if (mode > Mode::PARALLEL || !max_runs || max_runs > 100 ||
        ((mode == Mode::SINGLE || mode == Mode::RESTART) && max_runs != 1)) return false;
    auto count = r.word();
    if (count > 256) return false;
    for (size_t index = 0; index < count && r.good(); ++index) symbols.push_back(r.string(255, true));
    count = r.word();
    if (!count || count > 512) return false;
    for (size_t index = 0; index < count && r.good(); ++index) {
      auto c = r.code();
      auto kind = static_cast<Predicate>(c.kind);
      if (kind > Predicate::NOT) return false;
      if (kind == Predicate::CONSTANT && (c.a || c.b || c.value > 1)) return false;
      if ((kind == Predicate::STATE || kind == Predicate::STATE_AGE) &&
          (c.a >= symbols.size() || c.b >= symbols.size() || !entity_id(symbols[c.a]) || c.value > 60000 ||
           (kind == Predicate::STATE && c.value))) return false;
      if (kind == Predicate::TRIGGER && (c.a >= symbols.size() || c.b || c.value)) return false;
      if ((kind == Predicate::AND || kind == Predicate::OR) &&
          (c.a >= index || c.b >= index || c.value)) return false;
      if (kind == Predicate::NOT && (c.a >= index || c.b || c.value)) return false;
      predicates.push_back(c);
    }
    admission = r.word();
    if (admission >= predicates.size()) return false;
    count = r.word();
    if (count > 128) return false;
    size_t references = 0;
    for (size_t index = 0; index < count && r.good(); ++index) {
      Service service; service.kind = r.byte(); auto selectors = r.byte();
      if (service.kind > 3 || !selectors || selectors > 5) return false;
      uint8_t seen = 0;
      for (size_t item = 0; item < selectors && r.good(); ++item) {
        Selector selector; selector.kind = r.byte(); auto values = r.word();
        if (selector.kind > 4 || (seen & (1 << selector.kind)) || !values || values > 128) return false;
        seen |= 1 << selector.kind;
        references += values;
        if (references > 512) return false;
        for (size_t value = 0; value < values && r.good(); ++value) {
          auto symbol = r.word();
          if (symbol >= symbols.size() || symbols[symbol].empty() ||
              (selector.kind == 0 && !entity_id(symbols[symbol]))) return false;
          selector.values.push_back(symbol);
        }
        service.selectors.push_back(selector);
      }
      services.push_back(service);
    }
    count = r.word();
    if (!count || count > 512) return false;
    for (size_t index = 0; index < count && r.good(); ++index) {
      auto c = r.code();
      auto kind = static_cast<Op>(c.kind);
      if (kind > Op::JUMP) return false;
      if (kind == Op::END && (c.a || c.b || c.value || index + 1 != count)) return false;
      // A service's value is light.turn_on brightness in percent (0: unchanged).
      if (kind == Op::SERVICE && (c.a >= services.size() || c.b || c.value > 100 ||
          (c.value && services[c.a].kind != 0))) return false;
      if (kind == Op::DELAY && (c.a || c.b || c.value > 60000)) return false;
      if (kind == Op::TEST && (c.a >= predicates.size() || c.value ||
          (c.b != 65535 && (c.b <= index || c.b >= count)))) return false;
      if (kind == Op::JUMP && (c.a || c.value || c.b <= index || c.b >= count)) return false;
      instructions.push_back(c);
    }
    valid = r.complete() && !instructions.empty() && instructions.back().kind == uint8_t(Op::END);
    return valid;
  }
};

class Context {
 public:
  virtual ~Context() = default;
  // Callback owns native missing-state/age semantics. Missing data is ERROR,
  // not false: negation must never turn an unavailable entity into permission.
  virtual Truth state(const std::string &entity, const std::string &value,
                      bool timed, uint32_t milliseconds) = 0;
  virtual bool service(const Program &program, const Service &service, uint8_t brightness_pct) = 0;
};

inline Truth evaluate(const Program &program, uint16_t root, const std::string &trigger, Context &context) {
  if (!program.valid || root >= program.predicates.size()) return Truth::ERROR;
  // Heap, sized to the program: this runs on 8 KB main-task stacks (BK72xx).
  Vec<Truth> values(program.predicates.size());
  // Evaluate lazily to preserve HA short-circuiting and condition error rules.
  // Predicates only reference earlier nodes; bounded explicit DFS avoids stack recursion.
  Vec<uint16_t> stack(program.predicates.size());
  std::vector<uint8_t> ready(program.predicates.size());  // Bytes: no std::vector<bool> code.
  size_t depth = 1; stack[0] = root;
  while (depth) {
    uint16_t index = stack[depth - 1];
    const auto &c = program.predicates[index];
    auto kind = static_cast<Predicate>(c.kind);
    if (ready[index]) { --depth; continue; }
    if (kind == Predicate::AND || kind == Predicate::OR || kind == Predicate::NOT) {
      if (!ready[c.a]) { if (depth == stack.size()) return Truth::ERROR; stack[depth++] = c.a; continue; }
      if (kind == Predicate::NOT) values[index] = values[c.a] == Truth::ERROR ? Truth::ERROR :
                                                           values[c.a] == Truth::YES ? Truth::NO : Truth::YES;
      else if (kind == Predicate::AND && values[c.a] == Truth::NO) values[index] = Truth::NO;
      else if (kind == Predicate::OR && values[c.a] == Truth::YES) values[index] = Truth::YES;
      else {
        if (!ready[c.b]) { if (depth == stack.size()) return Truth::ERROR; stack[depth++] = c.b; continue; }
        if (kind == Predicate::AND && values[c.b] == Truth::NO) values[index] = Truth::NO;
        else if (kind == Predicate::OR && values[c.b] == Truth::YES) values[index] = Truth::YES;
        else if (values[c.a] == Truth::ERROR || values[c.b] == Truth::ERROR) values[index] = Truth::ERROR;
        else values[index] = kind == Predicate::AND ? Truth::YES : Truth::NO;
      }
    } else if (kind == Predicate::CONSTANT) values[index] = c.value ? Truth::YES : Truth::NO;
    else if (kind == Predicate::TRIGGER) values[index] = trigger == program.symbols[c.a] ? Truth::YES : Truth::NO;
    else values[index] = context.state(program.symbols[c.a], program.symbols[c.b], kind == Predicate::STATE_AGE, c.value);
    ready[index] = true; --depth;
  }
  return values[root];
}

enum class Tick : uint8_t { WAITING, READY, DONE, CANCELLED, ERROR };
struct Frame {
  uint64_t fence{0}, run{0}, wake{0};
  uint32_t ordinal{0};
  uint16_t pc{0};
  std::string trigger;
  bool waiting{false}, done{false};
  Tick terminal{Tick::WAITING};
};

// Create a frame only from a fresh durable admission receipt. A replay must
// reconcile the existing frame, never restart its delay/branch at PC zero.
template<size_t Capacity, size_t Text>
bool start_frame(const Ledger<Capacity, Text> &ledger, uint64_t fence, const Receipt &receipt, Frame &frame) {
  if (frame.run || frame.fence || frame.pc || frame.waiting || frame.done || receipt.replay ||
      (receipt.result != Result::STARTED && receipt.result != Result::QUEUED)) return false;
  auto status = ledger.status(fence, receipt.run);
  if (status != Result::OK && status != Result::QUEUED) return false;
  for (const auto &run : ledger.state().runs) {
    if (run.id != receipt.run || run.action) continue;
    frame = {}; frame.fence = fence; frame.run = run.id;
    frame.trigger = run.trigger.data();
    return true;
  }
  return false;
}

template<size_t Capacity, size_t Text>
Tick tick(const Program &program, Ledger<Capacity, Text> &ledger, Frame &frame, uint64_t now, Context &context) {
  if (frame.done) return frame.terminal;
  auto permission = ledger.status(frame.fence, frame.run);
  if (permission == Result::QUEUED) return Tick::WAITING;
  if (permission != Result::OK) {
    frame.done = true; frame.waiting = false; frame.terminal = Tick::CANCELLED; return frame.terminal;
  }
  auto finish = [&](Tick outcome) {
    frame.done = true; frame.waiting = false;
    frame.terminal = ledger.finish(frame.fence, frame.run) == Result::OK ? outcome : Tick::ERROR;
    return frame.terminal;
  };
  if (!program.valid || frame.trigger.size() > 255) return finish(Tick::ERROR);
  if (frame.waiting && now < frame.wake) return Tick::WAITING;
  frame.waiting = false;
  for (size_t budget = 0; budget < 512; ++budget) {
    if (frame.pc >= program.instructions.size()) return finish(Tick::ERROR);
    const auto &c = program.instructions[frame.pc++];
    switch (static_cast<Op>(c.kind)) {
      case Op::END: return finish(Tick::DONE);
      case Op::DELAY:
        if (now > std::numeric_limits<uint64_t>::max() - c.value) return finish(Tick::ERROR);
        frame.waiting = true; frame.wake = now + c.value; return Tick::WAITING;
      case Op::JUMP: frame.pc = c.b; break;
      case Op::TEST: {
        auto result = evaluate(program, c.a, frame.trigger, context);
        // HA if/choose treat a condition error as a failed test; action
        // conditions exit their current (possibly nested) sequence.
        if (result != Truth::YES) {
          if (c.b == 65535) return finish(Tick::DONE);
          frame.pc = c.b;
        }
        break;
      }
      case Op::SERVICE:
        if (frame.ordinal == std::numeric_limits<uint32_t>::max() ||
            ledger.action(frame.fence, frame.run, ++frame.ordinal) != Result::OK) return finish(Tick::ERROR);
        if (!context.service(program, program.services[c.a], uint8_t(c.value))) return finish(Tick::ERROR);
        // Resume with a fresh monotonic time after a completed service. A delay
        // starts after that service, not at this tick's earlier entry timestamp.
        return Tick::READY;
    }
  }
  return finish(Tick::ERROR);
}
}  // namespace esphome::edge_rules::native
