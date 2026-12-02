#pragma once

#include "native_runs.h"
#include "esphome/components/edge_net_core/net_vec.h"
#include <cstring>
#include <string>
#include <string_view>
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
// A byte range with an optional shared backing. Borrowed ranges require the
// caller to keep the encoded bytes immutable and alive for the lifetime of the
// views. Subranges of owned bytes share the same allocation.
class EncodedBytes {
 public:
  EncodedBytes() = default;
  EncodedBytes(const EncodedBytes &other) noexcept : data_(other.data_), size_(other.size_), owner_(other.owner_) {
    if (owner_) ++*owner_;
  }
  EncodedBytes(EncodedBytes &&other) noexcept { swap(other); }
  EncodedBytes &operator=(EncodedBytes other) noexcept { swap(other); return *this; }
  ~EncodedBytes() { if (owner_ && !--*owner_) ::operator delete(owner_); }

  static EncodedBytes borrow(const uint8_t *data, size_t size) {
    EncodedBytes bytes;
    bytes.data_ = data;
    bytes.size_ = size;
    return bytes;
  }
  bool try_copy(const uint8_t *data, size_t size, bool terminate = false) {
    EncodedBytes next;
    if (size) {
      if (!data || size > std::numeric_limits<size_t>::max() - sizeof(size_t) - terminate) return false;
      auto *block = ::operator new(sizeof(size_t) + size + terminate, std::nothrow);
      if (!block) return false;
      next.owner_ = new (block) size_t(1);
      auto *payload = reinterpret_cast<uint8_t *>(next.owner_ + 1);
      std::memcpy(payload, data, size);
      if (terminate) payload[size] = 0;
      next.data_ = payload;
      next.size_ = size;
    }
    swap(next);
    return true;
  }
  EncodedBytes subrange(size_t offset, size_t size) const {
    if (offset > size_ || size > size_ - offset) return {};
    auto bytes = *this;
    if (offset) bytes.data_ += offset;
    bytes.size_ = size;
    return bytes;
  }
  EncodedBytes &operator=(const std::vector<uint8_t> &data) {
    if (!try_copy(data.data(), data.size())) std::abort();
    return *this;
  }

  const uint8_t *data() const { return data_; }
  size_t size() const { return size_; }
  bool empty() const { return !size_; }
  const uint8_t *begin() const { return data_; }
  const uint8_t *end() const { return size_ ? data_ + size_ : data_; }
  uint8_t operator[](size_t index) const { return data_[index]; }

 private:
  void swap(EncodedBytes &other) noexcept {
    std::swap(data_, other.data_);
    std::swap(size_, other.size_);
    std::swap(owner_, other.owner_);
  }

  const uint8_t *data_{nullptr};
  size_t size_{0};
  size_t *owner_{nullptr};
};

inline uint16_t le_word(const uint8_t *p) { return p[0] | (uint16_t(p[1]) << 8); }

class Words {
 public:
  struct Iterator {
    const uint8_t *p;
    uint16_t operator*() const { return le_word(p); }
    void operator++() { p += 2; }
    bool operator!=(const Iterator &other) const { return p != other.p; }
  };
  Words() = default;
  Words(const uint8_t *data, uint16_t count) : data_(data), count_(count) {}
  Iterator begin() const { return {data_}; }
  Iterator end() const { return {count_ ? data_ + 2 * count_ : data_}; }
  size_t size() const { return count_; }

 private:
  const uint8_t *data_{nullptr};
  uint16_t count_{0};
};

struct Selector {
  uint8_t kind{0};  // entity, device, area, floor, label: preserved for late resolution.
  Words values;
};
struct Service {
  uint8_t kind{0};  // light on/off, switch on/off.
  struct {
    std::array<Selector, 5> items{};
    uint8_t count{0};
    const Selector *begin() const { return items.data(); }
    const Selector *end() const { return begin() + count; }
    size_t size() const { return count; }
  } selectors;
};

inline bool entity_id(std::string_view value) {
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
  std::string_view string(size_t maximum, bool empty = false) {
    auto size = word();
    if ((!size && !empty) || size > maximum || size > size_ - position_) { good_ = false; return {}; }
    std::string_view result(reinterpret_cast<const char *>(data_ + position_), size);
    position_ += size;
    if (result.find('\0') != std::string::npos) good_ = false;
    return result;
  }
  Code code() { Code c; c.kind = byte(); c.a = word(); c.b = word(); c.value = integer(); return c; }
  size_t offset() const { return position_; }
  size_t remaining() const { return size_ - position_; }
  bool good() const { return good_; }
  bool complete() const { return good_ && position_ == size_; }
 private:
  const uint8_t *data_;
  size_t size_, position_{0};
  bool good_{true};
};

// Strings and service records are indexed by their 16-bit offsets. Code and
// selector words are fixed-width records read directly from the wire encoding.
template<class T> class IndexedRecords {
 public:
  size_t size() const { return offsets_.size(); }
  T operator[](size_t index) const;

 private:
  friend class Program;
  const uint8_t *data_{nullptr};
  Vec<uint16_t> offsets_;
};
template<> inline std::string_view IndexedRecords<std::string_view>::operator[](size_t index) const {
  auto *p = data_ + offsets_[index];
  return {reinterpret_cast<const char *>(p + 2), le_word(p)};
}
template<> inline Service IndexedRecords<Service>::operator[](size_t index) const {
  auto *p = data_ + offsets_[index];
  Service service;
  service.kind = *p++;
  service.selectors.count = *p++;
  for (size_t i = 0; i < service.selectors.count; ++i) {
    auto &selector = service.selectors.items[i];
    selector.kind = *p++;
    auto count = le_word(p);
    p += 2;
    selector.values = Words(p, count);
    p += 2 * count;
  }
  return service;
}

class CodeRecords {
 public:
  static constexpr size_t WIDTH = 9;
  size_t size() const { return count_; }
  bool empty() const { return count_ == 0; }
  Code operator[](size_t index) const {
    Reader reader(data_ + WIDTH * index, WIDTH);
    return reader.code();
  }
  Code back() const { return (*this)[count_ - 1]; }

 private:
  friend class Program;
  const uint8_t *data_{nullptr};
  uint16_t count_{0};
};

// Immutable after successful load. Standalone callers own their image through
// load(); mesh callers can share or borrow the already retained wire bytes.
class Program {
 public:
  std::string_view automation_id;
  std::array<uint8_t, 32> digest{};
  Mode mode{Mode::SINGLE};
  uint8_t max_runs{1};
  IndexedRecords<std::string_view> symbols;
  CodeRecords predicates, instructions;
  IndexedRecords<Service> services;
  uint16_t admission{0};
  bool valid{false};

  bool load(const uint8_t *data, size_t size) {
    EncodedBytes bytes;
    if (!data || size < 48 || size > 32768 || !bytes.try_copy(data, size)) {
      *this = Program{};
      return false;
    }
    return try_decode(std::move(bytes));
  }
  bool try_decode(EncodedBytes bytes) {
    Program next;
    bool ok = next.decode(std::move(bytes));
    *this = ok ? std::move(next) : Program{};
    return ok;
  }

 private:
  bool decode(EncodedBytes bytes) {
    bytes_ = std::move(bytes);
    auto *data = bytes_.data();
    auto size = bytes_.size();
    if (!data || size < 48 || size > 32768) return false;
    Reader r(data, size);
    if (r.byte() != 'E' || r.byte() != 'N' || r.byte() != 'P' || r.byte() != '1') return false;
    automation_id = r.string(256);
    for (auto &byte : digest) byte = r.byte();
    mode = static_cast<Mode>(r.byte()); max_runs = r.byte();
    if (mode > Mode::PARALLEL || !max_runs || max_runs > 100 ||
        ((mode == Mode::SINGLE || mode == Mode::RESTART) && max_runs != 1)) return false;
    auto count = r.word();
    symbols.data_ = data;
    if (count > 256 || count > r.remaining() / 2 || !symbols.offsets_.try_reserve(count)) return false;
    for (size_t index = 0; index < count && r.good(); ++index) {
      auto offset = r.offset();
      r.string(255, true);
      if (!symbols.offsets_.try_push_back(uint16_t(offset))) return false;
    }
    count = r.word();
    if (!count || count > 512 || count > r.remaining() / CodeRecords::WIDTH) return false;
    predicates.data_ = data + r.offset();
    predicates.count_ = count;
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
    }
    admission = r.word();
    if (admission >= predicates.size()) return false;
    count = r.word();
    services.data_ = data;
    // Each service needs its two header bytes and at least one selector + value.
    if (count > 128 || count > r.remaining() / 7 || !services.offsets_.try_reserve(count)) return false;
    size_t references = 0;
    for (size_t index = 0; index < count && r.good(); ++index) {
      if (!services.offsets_.try_push_back(uint16_t(r.offset()))) return false;
      auto kind = r.byte();
      auto selectors = r.byte();
      if (kind > 3 || !selectors || selectors > 5) return false;
      uint8_t seen = 0;
      for (size_t item = 0; item < selectors && r.good(); ++item) {
        auto selector = r.byte();
        auto values = r.word();
        if (selector > 4 || (seen & (1 << selector)) || !values || values > 128) return false;
        seen |= 1 << selector;
        references += values;
        if (references > 512 || values > r.remaining() / 2) return false;
        for (size_t value = 0; value < values; ++value) {
          auto symbol = r.word();
          if (symbol >= symbols.size() || symbols[symbol].empty() ||
              (selector == 0 && !entity_id(symbols[symbol]))) return false;
        }
      }
    }
    count = r.word();
    if (!count || count > 512 || count > r.remaining() / CodeRecords::WIDTH) return false;
    instructions.data_ = data + r.offset();
    instructions.count_ = count;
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
    }
    valid = r.complete() && !instructions.empty() && instructions.back().kind == uint8_t(Op::END);
    return valid;
  }

  EncodedBytes bytes_;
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

inline Truth evaluate(const Program &program, uint16_t root, std::string_view trigger, Context &context) {
  if (!program.valid || root >= program.predicates.size()) return Truth::ERROR;
  // Heap, sized to the program: this runs on 8 KB main-task stacks (BK72xx).
  // Evaluate lazily to preserve HA short-circuiting and condition error rules.
  // Predicates only reference earlier nodes; bounded explicit DFS avoids stack recursion.
  struct Scratch {
    uint16_t stack_index{0};
    Truth value{Truth::NO};
    bool ready{false};
  };
  static_assert(sizeof(Scratch) == 4);
  Vec<Scratch> scratch;
  size_t count = program.predicates.size();
  if (!scratch.try_resize(count)) return Truth::ERROR;
  size_t depth = 1;
  scratch[0].stack_index = root;
  while (depth) {
    uint16_t index = scratch[depth - 1].stack_index;
    auto &result = scratch[index];
    const auto &c = program.predicates[index];
    auto kind = static_cast<Predicate>(c.kind);
    if (result.ready) { --depth; continue; }
    if (kind == Predicate::AND || kind == Predicate::OR || kind == Predicate::NOT) {
      auto &left = scratch[c.a];
      if (!left.ready) {
        if (depth == count) return Truth::ERROR;
        scratch[depth++].stack_index = c.a;
        continue;
      }
      if (kind == Predicate::NOT) result.value = left.value == Truth::ERROR ? Truth::ERROR :
                                                left.value == Truth::YES ? Truth::NO : Truth::YES;
      else if (kind == Predicate::AND && left.value == Truth::NO) result.value = Truth::NO;
      else if (kind == Predicate::OR && left.value == Truth::YES) result.value = Truth::YES;
      else {
        auto &right = scratch[c.b];
        if (!right.ready) {
          if (depth == count) return Truth::ERROR;
          scratch[depth++].stack_index = c.b;
          continue;
        }
        if (kind == Predicate::AND && right.value == Truth::NO) result.value = Truth::NO;
        else if (kind == Predicate::OR && right.value == Truth::YES) result.value = Truth::YES;
        else if (left.value == Truth::ERROR || right.value == Truth::ERROR) result.value = Truth::ERROR;
        else result.value = kind == Predicate::AND ? Truth::YES : Truth::NO;
      }
    } else if (kind == Predicate::CONSTANT) result.value = c.value ? Truth::YES : Truth::NO;
    else if (kind == Predicate::TRIGGER) result.value = trigger == program.symbols[c.a] ? Truth::YES : Truth::NO;
    else result.value = context.state(std::string(program.symbols[c.a]), std::string(program.symbols[c.b]),
                                      kind == Predicate::STATE_AGE, c.value);
    result.ready = true;
    --depth;
  }
  return scratch[root].value;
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
