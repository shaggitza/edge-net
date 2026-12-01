#pragma once

#include "native_program.h"

namespace esphome::edge_rules::native {
using RunDigest = std::array<uint8_t, 32>;
constexpr size_t MAX_RUN_RECORD = 32768;

template<size_t Capacity = 10> struct RunRecord {
  uint64_t generation{0};
  RunDigest image{};
  State<Capacity> state{};
};

// Stable byte encoding: never serialize C++ structs/padding/bools directly.
// SHA-256 is supplied by the platform and covers binding, floors and contexts.
template<size_t Capacity, typename Hash>
bool encode_runs(const RunRecord<Capacity> &record, std::vector<uint8_t> &out, Hash hash) {
  out.clear();
  if (!record.generation || !Ledger<Capacity>::valid_record(record.state)) return false;
  out = {'E', 'N', 'R', '1'};
  auto integer = [&](uint64_t value, size_t bytes) {
    for (size_t index = 0; index < bytes; ++index) { out.push_back(value & 255); value >>= 8; }
  };
  auto context = [&](const std::array<char, 256> &value) {
    size_t size = std::find(value.begin(), value.end(), '\0') - value.begin();
    integer(size, 2);
    out.insert(out.end(), value.begin(), value.begin() + size);
  };
  integer(Capacity, 2); integer(record.generation, 8);
  out.insert(out.end(), record.image.begin(), record.image.end());
  integer(record.state.fence, 8); integer(record.state.allocated, 8);
  integer(uint8_t(record.state.mode), 1); integer(record.state.limit, 2); integer(record.state.enabled, 1);
  for (const auto &stream : record.state.streams) {
    integer(stream.sequence, 8); integer(uint8_t(stream.receipt.result), 1); integer(stream.receipt.run, 8);
    context(stream.trigger);
  }
  for (const auto &run : record.state.runs) {
    integer(run.id, 8); integer(run.action, 4); integer(run.running, 1); context(run.trigger);
  }
  if (out.size() + 32 > MAX_RUN_RECORD) { out.clear(); return false; }
  auto digest = hash(out.data(), out.size());
  out.insert(out.end(), digest.begin(), digest.end());
  return true;
}

template<size_t Capacity, typename Hash>
bool decode_runs(const uint8_t *data, size_t size, RunRecord<Capacity> &out, Hash hash) {
  out = {};
  if (!data || size < 100 || size > MAX_RUN_RECORD) return false;
  auto digest = hash(data, size - 32);
  if (!std::equal(digest.begin(), digest.end(), data + size - 32)) return false;
  Reader r(data, size - 32);
  if (r.byte() != 'E' || r.byte() != 'N' || r.byte() != 'R' || r.byte() != '1' || r.word() != Capacity) return false;
  auto wide = [&]() { uint64_t low = r.integer(); return low | (uint64_t(r.integer()) << 32); };
  auto context = [&](std::array<char, 256> &value) {
    value = {}; auto text = r.string(255, true);
    std::copy(text.begin(), text.end(), value.begin());
  };
  RunRecord<Capacity> candidate;
  candidate.generation = wide();
  for (auto &byte : candidate.image) byte = r.byte();
  candidate.state.fence = wide(); candidate.state.allocated = wide();
  candidate.state.mode = static_cast<Mode>(r.byte()); candidate.state.limit = r.word();
  auto enabled = r.byte();
  if (enabled > 1) return false;
  candidate.state.enabled = enabled;
  for (auto &stream : candidate.state.streams) {
    stream.sequence = wide(); stream.receipt.result = static_cast<Result>(r.byte());
    stream.receipt.run = wide(); context(stream.trigger);
  }
  for (auto &run : candidate.state.runs) {
    run.id = wide(); run.action = r.integer(); auto running = r.byte();
    if (running > 1) return false;
    run.running = running; context(run.trigger);
  }
  if (!r.complete() || !candidate.generation || !Ledger<Capacity>::valid_record(candidate.state)) return false;
  out = candidate;
  return true;
}
}  // namespace esphome::edge_rules::native
