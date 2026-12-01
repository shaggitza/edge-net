#pragma once

// Bounds shared by every edge_net structure. custom_components/edge_net/
// net_model.py mirrors these values; a change here must change both sides.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include "net_vec.h"

namespace esphome::edge_net {
using NodeId = uint8_t;

// Firmware identity advertised in the full schema-2 status report only (never
// in a wire packet, a compact ACK or a stored record). HA's net_controller.py
// reads both fields as optional diagnostics, so older nodes that omit them
// still interoperate. PROTOCOL_VERSION is the packet version net_node.h sends
// as packet[2] (`VERSION`); the two must stay equal, and net_node.h asserts it
// because this header is the only one a member build shares with a node build.
static constexpr uint8_t PROTOCOL_VERSION = 3;
static constexpr const char *COMPONENT_VERSION = "0.1.0-alpha.1";

// Sorting for the node's small bounded arrays (at most MAX_NODES-sized lists).
// std::sort instantiates introsort, heapsort and insertion sort for every
// element type (~0.6 KB each on BK72xx); this stable insertion sort is one
// short loop per type and is as fast for a few dozen elements.
template<class It, class Less> void small_sort(It first, It last, Less less) {
  for (It i = first; i != last; ++i) {
    auto value = std::move(*i);
    It j = i;
    for (; j != first && less(value, *(j - 1)); --j) *j = std::move(*(j - 1));
    *j = std::move(value);
  }
}
template<class It> void small_sort(It first, It last) {
  small_sort(first, last, [](const auto &a, const auto &b) { return a < b; });
}
constexpr NodeId NO_NODE = 0;
constexpr NodeId BROADCAST = 0xFF;  // Flooded control traffic.
constexpr NodeId LINK_DISCOVERY = 0;  // Link destination of HELLO: anyone listening (never a node ID).
constexpr NodeId MULTICAST = 0xFE;  // Explicit destination list in the body.
constexpr NodeId MAX_NODE_ID = 0xFD;

constexpr size_t MAX_NODES = 40;       // Certificates/LSAs/routes held by one node.
// Firmware from before 2026-10-28 holds 32 and refuses a certificate sync or
// HELLO/LSA list longer than that: a mesh stays at 32 nodes until every node
// runs 40. More than 40 failed the simulated whole-house blackout (net_sim).
constexpr size_t MAX_SCOPES = 4;       // Links (broadcast domains) per node.
constexpr size_t MAX_NEIGHBOURS = MAX_NODES;  // Per scope, on the wire (HELLO heard list, LSA scope).
// Neighbour table size unless configured. Firmware from before 2026-10-25
// refuses a HELLO or LSA listing more than 16, so a mesh keeps 16 until every
// node reads MAX_NEIGHBOURS; more than 17 nodes on one link need the larger
// table to form a full mesh.
constexpr size_t DEFAULT_NEIGHBOURS = 16;
constexpr size_t MAX_PACKET = 1024;    // Routed unit before link fragmentation.
constexpr size_t MIN_MTU = 27;         // Legacy BLE advertisement payload.
constexpr size_t MAX_MTU = 508;        // ESPHome UDP datagram limit.
constexpr size_t MAX_FRAGMENTS = 64;
constexpr size_t MAX_REASSEMBLIES = 4;
constexpr uint8_t MAX_HOPS = 8;
constexpr size_t MAX_TOPICS = 64;      // Topics exported by one node (its own and its gateway devices).
constexpr size_t MAX_VALUE = 32;       // Topic value bytes ("on", "21.5", ...).
constexpr size_t MAX_MULTICAST = 8;    // Destinations in one publication.
constexpr size_t MAX_BINDINGS = 32;    // Topic entries one executor holds at one peer.
constexpr size_t MAX_MESH_RULES = 48;  // Rules in the catalog (the whole house).
constexpr size_t MAX_RULE_BYTES = 4096;     // One encoded rule.
constexpr size_t MAX_RULE_MEMORY = 32768;   // All rules held by one node.
constexpr size_t MAX_CANDIDATES = 4;   // Executors a rule may fail over between.
constexpr size_t MAX_KEY = 64;         // Node-local entity key, e.g. "light.bulb".
constexpr size_t MAX_BUNDLE = MAX_RULE_MEMORY + 2048;  // Catalog + every rule (HA upload, keeper record).
constexpr size_t PUBLIC_KEY = 32;      // Ed25519.
constexpr size_t SIGNATURE = 64;       // Ed25519.
constexpr size_t PRIVATE_KEY = 32;     // Ed25519 seed.

enum class LinkType : uint8_t { IP = 1, BLE = 2, IEEE802154 = 3 };
inline bool valid_link_type(uint8_t value) { return value >= 1 && value <= 3; }
inline bool valid_node(uint32_t value) { return value >= 1 && value <= MAX_NODE_ID; }

using PublicKey = std::array<uint8_t, PUBLIC_KEY>;
using PrivateKey = std::array<uint8_t, PRIVATE_KEY>;
using Signature = std::array<uint8_t, SIGNATURE>;
using Digest = std::array<uint8_t, 32>;
using SymmetricKey = std::array<uint8_t, 32>;
using RuleRef = std::array<uint8_t, 8>;
using RuleDigest = std::array<uint8_t, 16>;  // Truncated SHA-256 of an encoded rule.

// A node is a relay unless HA forbids it or the node downgrades itself.
// Leaves originate and receive traffic but never forward someone else's.
struct ScopeConfig {
  uint8_t scope{0};  // Network-wide broadcast-domain identifier assigned by HA.
  LinkType type{LinkType::IP};
  uint16_t mtu{MAX_MTU};
  uint8_t cost{1};
};
inline bool valid_scope(const ScopeConfig &scope) {
  return scope.scope && valid_link_type(uint8_t(scope.type)) && scope.mtu >= MIN_MTU &&
         scope.mtu <= MAX_MTU && scope.cost >= 1 && scope.cost <= 100;
}

// A command value: "on", "off", or "on:<1-100>" (light brightness in percent,
// pct 0 when absent). Anything else is rejected and nothing is actuated.
inline bool parse_command(const std::string &value, bool &on, uint8_t &pct) {
  pct = 0;
  if (value == "on" || value == "off") { on = value == "on"; return true; }
  if (value.size() < 4 || value.size() > 6 || value.compare(0, 3, "on:") != 0) return false;
  unsigned number = 0;
  for (size_t i = 3; i < value.size(); ++i) {
    if (value[i] < '0' || value[i] > '9') return false;
    number = number * 10 + unsigned(value[i] - '0');
  }
  if (value[3] == '0' || number < 1 || number > 100) return false;
  on = true; pct = uint8_t(number);
  return true;
}
}  // namespace esphome::edge_net
