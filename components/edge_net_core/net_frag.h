#pragma once

// Per-hop link framing. Packets (<= MAX_PACKET) are split to the link MTU and
// reassembled by the next hop before routing. Payload confidentiality and
// authenticity are end-to-end and checked only on the complete packet, so a
// forged fragment can at worst make that one reassembly fail.
//
//   0 'N'  1 'L'  2 scope  3 sender  4 flags(bit0 fragment)
//   whole:     5.. packet
//   fragment:  5-6 packet id, 7 index, 8 count, 9.. chunk

#include "net_types.h"
#include <algorithm>

namespace esphome::edge_net {
constexpr size_t LINK_HEADER = 5;
constexpr size_t FRAGMENT_HEADER = 9;
constexpr uint64_t REASSEMBLY_TIMEOUT_MS = 5000;

inline bool frame_link(uint8_t scope, NodeId sender, uint16_t mtu, uint16_t &next_id,
                       const std::vector<uint8_t> &packet, Vec<std::vector<uint8_t>> &out) {
  out.clear();
  if (packet.empty() || packet.size() > MAX_PACKET || mtu < MIN_MTU || mtu > MAX_MTU || !scope || !valid_node(sender))
    return false;
  if (packet.size() + LINK_HEADER <= mtu) {
    std::vector<uint8_t> datagram{'N', 'L', scope, sender, 0};
    datagram.insert(datagram.end(), packet.begin(), packet.end());
    out.push_back(std::move(datagram));
    return true;
  }
  size_t chunk = mtu - FRAGMENT_HEADER;
  size_t count = (packet.size() + chunk - 1) / chunk;
  if (count > MAX_FRAGMENTS) return false;
  uint16_t id = ++next_id;
  for (size_t index = 0; index < count; ++index) {
    size_t start = index * chunk, size = std::min(chunk, packet.size() - start);
    std::vector<uint8_t> datagram{'N', 'L', scope, sender, 1, uint8_t(id >> 8), uint8_t(id),
                                  uint8_t(index), uint8_t(count)};
    datagram.insert(datagram.end(), packet.begin() + start, packet.begin() + start + size);
    out.push_back(std::move(datagram));
  }
  return true;
}

struct LinkHeader {
  uint8_t scope{0};
  NodeId sender{0};
  bool fragment{false};
};

class Reassembler {
 public:
  enum class Result : uint8_t { COMPLETE, PENDING, INVALID };
  // `expected_scope` is the scope configured on the receiving link. A datagram
  // tagged with another scope is a misconfiguration or injection and is dropped.
  Result receive(const uint8_t *data, size_t size, uint8_t expected_scope, uint16_t mtu, uint64_t now,
                 LinkHeader &header, std::vector<uint8_t> &packet) {
    expire(now);
    if (size < LINK_HEADER + 1 || size > mtu || data[0] != 'N' || data[1] != 'L' || data[2] != expected_scope ||
        !valid_node(data[3]) || data[4] > 1) return Result::INVALID;
    header = {data[2], data[3], data[4] == 1};
    if (!header.fragment) {
      if (size - LINK_HEADER > MAX_PACKET) return Result::INVALID;
      packet.assign(data + LINK_HEADER, data + size);
      return Result::COMPLETE;
    }
    if (size <= FRAGMENT_HEADER) return Result::INVALID;
    uint16_t id = uint16_t(data[5] << 8 | data[6]);
    uint8_t index = data[7], count = data[8];
    if (count < 2 || count > MAX_FRAGMENTS || index >= count) return Result::INVALID;
    Slot *slot = nullptr;
    for (auto &s : slots_)
      if (s.used && s.scope == header.scope && s.sender == header.sender && s.id == id) slot = &s;
    if (slot && slot->count != count) { slot->used = false; return Result::INVALID; }
    if (!slot) {
      slot = &slots_[0];
      for (auto &s : slots_) {
        if (!s.used) { slot = &s; break; }
        if (s.started < slot->started) slot = &s;  // Bounded: evict the oldest reassembly.
      }
      *slot = {};
      slot->used = true; slot->scope = header.scope; slot->sender = header.sender; slot->id = id;
      slot->count = count; slot->started = now;
      slot->parts = Vec<std::vector<uint8_t>>(count);
    }
    std::vector<uint8_t> chunk(data + FRAGMENT_HEADER, data + size);
    auto &part = slot->parts[index];
    if (slot->mask & (uint64_t(1) << index)) {
      if (part != chunk) { slot->used = false; return Result::INVALID; }
      return Result::PENDING;
    }
    if (slot->bytes + chunk.size() > MAX_PACKET) { slot->used = false; return Result::INVALID; }
    slot->bytes += chunk.size();
    part = std::move(chunk);
    slot->mask |= uint64_t(1) << index;
    uint64_t full = count == 64 ? ~uint64_t(0) : (uint64_t(1) << count) - 1;
    if (slot->mask != full) return Result::PENDING;
    packet.clear();
    for (auto &p : slot->parts) packet.insert(packet.end(), p.begin(), p.end());
    slot->used = false;
    return Result::COMPLETE;
  }
  size_t active() const {
    size_t n = 0;
    for (auto &s : slots_) n += s.used;
    return n;
  }

 private:
  struct Slot {
    bool used{false};
    uint8_t scope{0};
    NodeId sender{0};
    uint16_t id{0};
    uint8_t count{0};
    uint64_t started{0}, mask{0};
    size_t bytes{0};
    Vec<std::vector<uint8_t>> parts;
  };
  void expire(uint64_t now) {
    for (auto &s : slots_) if (s.used && now > s.started + REASSEMBLY_TIMEOUT_MS) s.used = false;
  }
  std::array<Slot, MAX_REASSEMBLIES> slots_{};
};
}  // namespace esphome::edge_net
