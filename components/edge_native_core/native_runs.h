#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <algorithm>
#include <string>

namespace esphome::edge_rules::native {

// One ledger per original HA automation, shared by every action target. This is
// a protocol-independent core, NOT an alternative automation source of truth.
enum class Mode : uint8_t { SINGLE, RESTART, QUEUED, PARALLEL };
enum class Producer : uint8_t { TRIGGER, MANUAL };
// Not DISABLED: Arduino-ESP32 defines it as a macro.
enum class Result : uint8_t {
  OK, STARTED, QUEUED, IGNORED, CONDITIONS_FALSE, RULE_DISABLED, DUPLICATE,
  STALE, GAP, INVALID, STORAGE_FAILED, UNBOUND, CONFLICT
};
struct Receipt {
  Result result{Result::INVALID};
  uint64_t run{0};
  bool replay{false};
};
// Text is the trigger-context buffer, NUL included. Mutations stage a whole
// Record on the stack, so RAM-only users (the mesh) pick a small Text.
template<size_t Text = 256> struct Run {
  uint64_t id{0};
  uint32_t action{0};
  bool running{false};
  std::array<char, Text> trigger{};
};
template<size_t Text = 256> struct Stream {
  uint64_t sequence{0};
  Receipt receipt{};
  std::array<char, Text> trigger{};
};

template<size_t Capacity = 10, size_t Text = 256> struct State {
  uint64_t fence{0}, allocated{0};
  Mode mode{Mode::SINGLE};
  uint16_t limit{1};
  bool enabled{true};
  std::array<Stream<Text>, 2> streams{};
  std::array<Run<Text>, Capacity> runs{};
};

template<size_t Capacity = 10, size_t Text = 256> class Ledger {
 public:
  static_assert(Capacity > 0 && Capacity <= 100);
  static_assert(Text > 1 && Text <= 256);
  using Record = State<Capacity, Text>;
  virtual ~Ledger() = default;
  // Reboot never restores execution permission. The lease/program adapter must
  // bind a strictly newer durable fence before allowing any old/new work.
  void boot(const Record &record) { state_ = record; bound_ = false; fault_ = !valid_record(record); }
  void quiesce() { bound_ = false; }
  const Record &state() const { return state_; }
  bool fault() const { return fault_; }
  Result bind(uint64_t fence, Mode mode, uint16_t limit, bool enabled) {
    if (fault_) return Result::STORAGE_FAILED;
    if (!fence || fence <= state_.fence) return Result::STALE;
    if (mode > Mode::PARALLEL || !limit || limit > Capacity ||
        ((mode == Mode::SINGLE || mode == Mode::RESTART) && limit != 1)) return Result::INVALID;
    Record next{};
    next.fence = fence;
    next.mode = mode;
    next.limit = limit;
    next.enabled = enabled;
    if (!commit(next)) return Result::STORAGE_FAILED;
    bound_ = true;
    return Result::OK;
  }
  Result status(uint64_t fence, uint64_t id) const {
    auto validity = check(fence);
    if (validity != Result::OK) return validity;
    if (!id) return Result::INVALID;
    for (const auto &run : state_.runs)
      if (run.id == id) return run.running ? Result::OK : Result::QUEUED;
    return Result::STALE;
  }
  Receipt begin(uint64_t fence, Producer producer, uint64_t sequence, bool conditions_met,
                const std::string &trigger = {}) {
    auto validity = check(fence);
    if (validity != Result::OK) return {validity, 0};
    auto index = static_cast<size_t>(producer);
    if (index >= state_.streams.size() || !sequence || trigger.size() >= Text ||
        trigger.find('\0') != std::string::npos) return {Result::INVALID, 0};
    std::array<char, Text> context{};
    std::copy(trigger.begin(), trigger.end(), context.begin());
    const auto &stream = state_.streams[index];
    if (sequence == stream.sequence) {
      if (context != stream.trigger) return {Result::CONFLICT, 0};
      auto receipt = stream.receipt;
      receipt.replay = true;
      return receipt;
    }
    if (sequence < stream.sequence) return {Result::STALE, 0};
    if (sequence - stream.sequence != 1) return {Result::GAP, 0};
    Record next = state_;
    Receipt receipt;
    size_t count = 0;
    for (const auto &run : next.runs) count += run.id != 0;
    if (producer == Producer::TRIGGER && !next.enabled) receipt.result = Result::RULE_DISABLED;
    else if (!conditions_met) receipt.result = Result::CONDITIONS_FALSE;
    else if (next.mode != Mode::RESTART && count >= next.limit) receipt.result = Result::IGNORED;
    else {
      if (next.allocated == std::numeric_limits<uint64_t>::max()) return {Result::INVALID, 0};
      if (next.mode == Mode::RESTART) next.runs = {};
      for (auto &run : next.runs) {
        if (run.id) continue;
        receipt.run = ++next.allocated;
        run = {receipt.run, 0, next.mode != Mode::QUEUED || count == 0, context};
        receipt.result = run.running ? Result::STARTED : Result::QUEUED;
        break;
      }
    }
    next.streams[index] = {sequence, receipt, context};
    if (!commit(next)) return {Result::STORAGE_FAILED, 0};
    return receipt;
  }
  // Action ordinal is an invocation counter within THIS run, not the source
  // event sequence or a global output high-water mark. Only OK permits effect.
  Result action(uint64_t fence, uint64_t id, uint32_t ordinal) {
    auto validity = check(fence);
    if (validity != Result::OK) return validity;
    if (!id || !ordinal) return Result::INVALID;
    Record next = state_;
    for (auto &run : next.runs) {
      if (run.id != id) continue;
      if (!run.running) return Result::QUEUED;
      if (ordinal <= run.action) return Result::DUPLICATE;
      if (ordinal - run.action != 1) return Result::GAP;
      run.action = ordinal;
      return commit(next) ? Result::OK : Result::STORAGE_FAILED;
    }
    return Result::STALE;
  }
  Result finish(uint64_t fence, uint64_t id) {
    auto validity = check(fence);
    if (validity != Result::OK) return validity;
    if (!id) return Result::INVALID;
    Record next = state_;
    for (auto &run : next.runs) {
      if (run.id != id) continue;
      if (!run.running) return Result::QUEUED;
      run = {};
      if (next.mode == Mode::QUEUED) {
        Run<Text> *head = nullptr;
        for (auto &waiting : next.runs)
          if (waiting.id && (!head || waiting.id < head->id)) head = &waiting;
        if (head) head->running = true;
      }
      return commit(next) ? Result::OK : Result::STORAGE_FAILED;
    }
    return Result::STALE;
  }
  Result enable(uint64_t fence, bool enabled, bool stop_actions) {
    auto validity = check(fence);
    if (validity != Result::OK) return validity;
    Record next = state_;
    next.enabled = enabled;
    if (!enabled && stop_actions) next.runs = {};
    return commit(next) ? Result::OK : Result::STORAGE_FAILED;
  }
  static bool valid_record(const Record &record) {
    if (record.mode > Mode::PARALLEL || !record.limit || record.limit > Capacity ||
        ((record.mode == Mode::SINGLE || record.mode == Mode::RESTART) && record.limit != 1)) return false;
    size_t count = 0, running = 0;
    uint64_t first = std::numeric_limits<uint64_t>::max(), active = 0;
    for (size_t index = 0; index < record.runs.size(); ++index) {
      const auto &run = record.runs[index];
      if (!valid_context(run.trigger)) return false;
      if (!run.id) {
        if (run.action || run.running || run.trigger[0]) return false;
        continue;
      }
      if (!record.fence || run.id > record.allocated || (!run.running && run.action)) return false;
      for (size_t other = 0; other < index; ++other)
        if (record.runs[other].id == run.id) return false;
      ++count;
      if (run.running) { ++running; active = run.id; }
      first = std::min(first, run.id);
    }
    if (count > record.limit) return false;
    if (record.mode == Mode::QUEUED) {
      if ((count && (running != 1 || active != first)) || (!count && running)) return false;
    } else if (running != count) return false;
    for (size_t stream_index = 0; stream_index < record.streams.size(); ++stream_index) {
      const auto &stream = record.streams[stream_index];
      if (!valid_context(stream.trigger) || stream.receipt.replay) return false;
      if (!stream.sequence) {
        if (stream.receipt.result != Result::INVALID || stream.receipt.run || stream.trigger[0]) return false;
        continue;
      }
      if (!record.fence) return false;
      auto result = stream.receipt.result;
      if (result == Result::STARTED || result == Result::QUEUED) {
        if (!stream.receipt.run || stream.receipt.run > record.allocated ||
            (result == Result::QUEUED && record.mode != Mode::QUEUED)) return false;
        for (const auto &run : record.runs)
          if (run.id == stream.receipt.run && run.trigger != stream.trigger) return false;
      } else if (result == Result::IGNORED || result == Result::CONDITIONS_FALSE || result == Result::RULE_DISABLED) {
        if (stream.receipt.run || (result == Result::IGNORED && record.mode == Mode::RESTART) ||
            (result == Result::RULE_DISABLED && stream_index == size_t(Producer::MANUAL))) return false;
      } else return false;
    }
    if (record.allocated && !record.streams[0].sequence && !record.streams[1].sequence) return false;
    if (record.streams[0].receipt.run && record.streams[0].receipt.run == record.streams[1].receipt.run) return false;
    return record.fence || (!record.allocated && !count);
  }
 protected:
  virtual bool persist(const Record &next) = 0;
 private:
  Record state_{};
  bool bound_{false}, fault_{false};
  static bool valid_context(const std::array<char, Text> &value) {
    auto end = std::find(value.begin(), value.end(), '\0');
    return end != value.end() && std::all_of(end, value.end(), [](char byte) { return byte == 0; });
  }
  Result check(uint64_t fence) const {
    if (fault_) return Result::STORAGE_FAILED;
    if (!bound_) return Result::UNBOUND;
    return fence == state_.fence ? Result::OK : Result::STALE;
  }
  bool commit(const Record &next) {
    if (!persist(next)) { fault_ = true; bound_ = false; return false; }
    state_ = next;
    return true;
  }
};
}  // namespace esphome::edge_rules::native
