#pragma once

// Mesh rule memory: rules, the HA-signed catalog and the topic entries derived
// from them.
//
// HA owns the rules. Each rule is an ENR2 object: the native action image, its
// triggers, an entity map (HA entity -> node, topic, node-local key) and an
// optional list of candidate executors (none: any always-powered node). HA signs one ENM1 catalog: an epoch and
// the truncated SHA-256 digest of every rule in the house. A rule is authentic
// iff its digest is listed in a verified catalog, so rules travel between nodes
// without their own signature. custom_components/edge_net/net_model.py
// produces the same encodings.
//
// Nobody configures an executor or a subscription. Every node elects the same
// executor (the live candidate with the shortest path cost, net_node.h); the executor
// derives from the rule which topics it must subscribe to and command, and each
// publisher re-derives and checks the same entries before it grants a lease.

#include "../edge_native_core/native_program.h"
#include "net_topology.h"

namespace esphome::edge_net {
constexpr size_t MAX_TRIGGERS = 16;
constexpr size_t MAX_TRIGGER_ID = 63;  // Bytes; the mesh ledger stores it per run.
constexpr size_t MAX_SYMBOLS = 64;
constexpr uint32_t MAX_HOLD_MS = 60000;
constexpr uint32_t MAX_EPOCH = 2147483647u;

enum class TopicKind : uint8_t { STATE = 1, EVENT = 2 };
// ACTION: a command is retried until a deadline, then reported failed; never
// applied late. STATE: the command is also a desired state the mesh keeps (on
// the actuator and the keepers) and converges to once the actuator is back.
enum class RuleMode : uint8_t { ACTION = 0, STATE = 1 };
enum class Direction : uint8_t { SUBSCRIBE = 1, COMMAND = 2 };
constexpr uint8_t ACCESS_READ = 1, ACCESS_COMMAND = 2;
inline bool valid_kind(uint8_t kind) { return kind == 1 || kind == 2; }

// Node-local entity key: "<domain>.<object_id>" as the node itself names it.
inline bool valid_key(const std::string &key) {
  return !key.empty() && key.size() <= MAX_KEY && edge_rules::native::entity_id(key);
}

struct Trigger {
  std::string id, entity;
  bool has_from{false}, has_to{false};
  std::optional<std::string> from, to;  // nullopt under has_* means YAML null (any state).
  uint32_t hold_ms{0};
};
struct Symbol {
  std::string entity;  // HA entity ID, as used by the action image.
  std::string key;     // The owning node's own name for it; must match its topic.
  NodeId node{0};
  uint8_t topic{0};
  TopicKind kind{TopicKind::STATE};
  uint8_t access{0};
  // Where the topic is now, which the node derives (never on the wire): `node`
  // and `topic`, unless `node` is a member's mesh address, which resolves to
  // the node serving that member (net_topology.h Hosted). Everything that
  // routes, subscribes, grants or commands uses these.
  mutable NodeId at{0};
  mutable uint8_t at_topic{0};
};
struct RuleSpec {
  std::string automation_id;
  uint32_t version{0};
  RuleMode mode{RuleMode::ACTION};
  // Eligible executors, HA's order breaking path-cost ties; empty: any node the
  // mesh sees as willing to relay (always powered), lowest ID first on ties.
  std::vector<NodeId> candidates;
  std::vector<uint8_t> image;
  Vec<Trigger> triggers;
  Vec<Symbol> symbols;
  // Derived on decode, never trusted from the wire.
  RuleDigest digest{};
  RuleRef ref{};
  edge_rules::native::Program program;
  const Symbol *symbol(const std::string &entity) const {
    for (auto &s : symbols) if (s.entity == entity) return &s;
    return nullptr;
  }
  bool open() const { return candidates.empty(); }
  bool candidate(NodeId node) const {
    return open() || std::find(candidates.begin(), candidates.end(), node) != candidates.end();
  }
  bool references(NodeId node) const {
    for (auto &s : symbols) if (s.at == node) return true;
    return false;
  }
};

struct BindingEntry {
  Direction direction{Direction::SUBSCRIBE};
  uint8_t topic{0};
  TopicKind kind{TopicKind::STATE};
  std::string key;
  Vec<RuleRef> rules;  // Sorted, unique: the rules that need this entry.
};

inline RuleDigest rule_digest(Crypto &crypto, const uint8_t *data, size_t size) {
  auto hash = crypto.sha256(data, size);
  RuleDigest out{};
  std::memcpy(out.data(), hash.data(), out.size());
  return out;
}

// Entities a rule reads (trigger + state/age conditions) and commands (entity
// selectors). Non-entity selectors are late-resolved HA concepts and cannot be
// bound to a mesh topic, so they make the rule invalid.
inline bool rule_references(const RuleSpec &rule, Vec<std::string> &reads, Vec<std::string> &commands) {
  using edge_rules::native::Predicate;
  reads.clear(); commands.clear();
  auto add = [](Vec<std::string> &into, const std::string &value) {
    if (std::find(into.begin(), into.end(), value) == into.end()) into.push_back(value);
  };
  for (auto &t : rule.triggers) add(reads, t.entity);
  for (auto &c : rule.program.predicates) {
    auto kind = Predicate(c.kind);
    if (kind == Predicate::STATE || kind == Predicate::STATE_AGE) add(reads, rule.program.symbols[c.a]);
  }
  for (auto &service : rule.program.services) {
    for (auto &selector : service.selectors) {
      if (selector.kind != 0) return false;
      for (auto value : selector.values) add(commands, rule.program.symbols[value]);
    }
  }
  small_sort(reads.begin(), reads.end());
  small_sort(commands.begin(), commands.end());
  return true;
}

// Every symbol is referenced with exactly its declared access, every reference
// is mapped, and one node topic is never declared with two kinds or keys.
inline bool rule_consistent(const RuleSpec &rule) {
  Vec<std::string> reads, commands;
  if (!rule_references(rule, reads, commands)) return false;
  for (auto &symbol : rule.symbols) {
    bool read = std::binary_search(reads.begin(), reads.end(), symbol.entity);
    bool command = std::binary_search(commands.begin(), commands.end(), symbol.entity);
    if (read != bool(symbol.access & ACCESS_READ) || command != bool(symbol.access & ACCESS_COMMAND)) return false;
    for (auto &other : rule.symbols)
      if (&other != &symbol && other.node == symbol.node && other.topic == symbol.topic) return false;
  }
  for (auto *list : {&reads, &commands})
    for (auto &entity : *list) if (!rule.symbol(entity)) return false;
  return true;
}

inline bool decode_optional(Reader &r, bool present, bool null, std::optional<std::string> &out) {
  if (!present) { if (null) return false; out.reset(); return true; }
  if (null) { out.reset(); return true; }
  out = r.text(255);
  return r.good();
}

// ENR2 (an ACTION rule) or ENR3 (a mode byte after the version; only STATE, so
// each rule has one canonical encoding), encoded by net_model.encode_rule (Python).
inline bool decode_rule(Crypto &crypto, const uint8_t *data, size_t size, RuleSpec &rule) {
  if (!data || size > MAX_RULE_BYTES) return false;
  Reader r(data, size);
  uint8_t magic[4];
  if (!r.raw(magic, 4) || (std::memcmp(magic, "ENR2", 4) && std::memcmp(magic, "ENR3", 4))) return false;
  rule = {};
  rule.automation_id = r.text(255);
  rule.version = r.u32();
  if (magic[3] == '3') {
    if (r.u8() != uint8_t(RuleMode::STATE)) return false;
    rule.mode = RuleMode::STATE;
  }
  auto candidates = r.u8();
  if (rule.automation_id.empty() || candidates > MAX_CANDIDATES) return false;
  for (size_t i = 0; i < candidates && r.good(); ++i) {
    auto node = r.u8();
    if (!valid_node(node) || std::find(rule.candidates.begin(), rule.candidates.end(), node) != rule.candidates.end())
      return false;
    rule.candidates.push_back(node);
  }
  auto image_size = r.u16();
  if (!image_size || image_size > MAX_RULE_BYTES) return false;
  rule.image.resize(image_size);
  if (!r.raw(rule.image.data(), image_size)) return false;
  auto triggers = r.u8();
  if (!triggers || triggers > MAX_TRIGGERS) return false;
  for (size_t t = 0; t < triggers && r.good(); ++t) {
    Trigger trigger;
    trigger.id = r.text(MAX_TRIGGER_ID); trigger.entity = r.text(255);
    auto flags = r.u8();
    if (flags & ~0x0F) return false;
    trigger.has_from = flags & 1; trigger.has_to = flags & 2;
    if (!decode_optional(r, trigger.has_from, flags & 4, trigger.from) ||
        !decode_optional(r, trigger.has_to, flags & 8, trigger.to)) return false;
    trigger.hold_ms = r.u32();
    if (trigger.hold_ms > MAX_HOLD_MS || !edge_rules::native::entity_id(trigger.entity)) return false;
    rule.triggers.push_back(std::move(trigger));
  }
  auto symbols = r.u8();
  if (symbols > MAX_SYMBOLS) return false;
  for (size_t s = 0; s < symbols && r.good(); ++s) {
    Symbol symbol;
    symbol.entity = r.text(255);
    symbol.key = r.text(MAX_KEY);
    symbol.node = r.u8(); symbol.topic = r.u8();
    auto kind = r.u8();
    symbol.access = r.u8();
    if (!edge_rules::native::entity_id(symbol.entity) || !valid_key(symbol.key) || !valid_node(symbol.node) ||
        !symbol.topic || symbol.topic > MAX_TOPICS || !valid_kind(kind) || !symbol.access || (symbol.access & ~3))
      return false;
    symbol.kind = TopicKind(kind);
    symbol.at = symbol.node; symbol.at_topic = symbol.topic;
    // Sorted by entity so the encoding (and its digest) is canonical.
    if (!rule.symbols.empty() && !(rule.symbols.back().entity < symbol.entity)) return false;
    rule.symbols.push_back(std::move(symbol));
  }
  if (!r.complete() || !rule.program.load(rule.image.data(), rule.image.size()) ||
      rule.program.automation_id != rule.automation_id || !rule_consistent(rule)) return false;
  rule.digest = rule_digest(crypto, data, size);
  std::memcpy(rule.ref.data(), rule.digest.data(), rule.ref.size());
  return true;
}

// The entries a publisher grants to the executor of `rule`: what the rule reads
// from (SUBSCRIBE) and commands on (COMMAND) this node, where the symbols resolve now.
inline void rule_entries(const RuleSpec &rule, NodeId self, Vec<BindingEntry> &out) {
  for (auto &symbol : rule.symbols) {
    if (symbol.at != self) continue;
    for (auto direction : {Direction::SUBSCRIBE, Direction::COMMAND}) {
      uint8_t needed = direction == Direction::SUBSCRIBE ? ACCESS_READ : ACCESS_COMMAND;
      if (!(symbol.access & needed)) continue;
      BindingEntry *entry = nullptr;
      for (auto &e : out) if (e.direction == direction && e.topic == symbol.at_topic) entry = &e;
      if (!entry) {
        out.push_back({direction, symbol.at_topic, symbol.kind, symbol.key, {}});
        entry = &out.back();
      }
      auto at = std::lower_bound(entry->rules.begin(), entry->rules.end(), rule.ref);
      if (at == entry->rules.end() || *at != rule.ref) entry->rules.insert(at, rule.ref);
    }
  }
}
// Two rules may not disagree on what one topic is.
inline bool entries_consistent(const Vec<BindingEntry> &entries, const RuleSpec &rule, NodeId self) {
  for (auto &symbol : rule.symbols) {
    if (symbol.at != self) continue;
    for (auto &e : entries)
      if (e.topic == symbol.at_topic && (e.kind != symbol.kind || e.key != symbol.key)) return false;
  }
  return true;
}

// ---------------------------------------------------------------- catalog --
struct Catalog {
  uint32_t epoch{0};
  Vec<RuleDigest> rules;  // Sorted, unique.
  Signature signature{};
  bool contains(const RuleDigest &digest) const { return std::binary_search(rules.begin(), rules.end(), digest); }
};

inline bool encode_catalog_body(const Catalog &catalog, std::vector<uint8_t> &out) {
  if (catalog.rules.size() > MAX_MESH_RULES) return false;
  Writer w(out, MAX_PACKET);
  w.raw(reinterpret_cast<const uint8_t *>("ENM1"), 4);
  w.u32(catalog.epoch); w.u8(uint8_t(catalog.rules.size()));
  for (auto &d : catalog.rules) w.bytes(d);
  return w.good();
}
inline bool encode_catalog(const Catalog &catalog, std::vector<uint8_t> &out) {
  if (!encode_catalog_body(catalog, out)) return false;
  out.insert(out.end(), catalog.signature.begin(), catalog.signature.end());
  return out.size() <= MAX_PACKET;
}
inline bool decode_catalog(const uint8_t *data, size_t size, Catalog &catalog) {
  if (!data || size < 9 + SIGNATURE || size > MAX_PACKET) return false;
  Reader r(data, size - SIGNATURE);
  uint8_t magic[4];
  if (!r.raw(magic, 4) || std::memcmp(magic, "ENM1", 4)) return false;
  catalog = {};
  catalog.epoch = r.u32();
  auto count = r.u8();
  if (!catalog.epoch || catalog.epoch > MAX_EPOCH || count > MAX_MESH_RULES) return false;
  for (size_t i = 0; i < count && r.good(); ++i) {
    auto digest = r.bytes<16>();
    if (!catalog.rules.empty() && !(catalog.rules.back() < digest)) return false;  // Sorted, unique.
    catalog.rules.push_back(digest);
  }
  if (!r.complete()) return false;
  std::memcpy(catalog.signature.data(), data + size - SIGNATURE, SIGNATURE);
  return true;
}
inline bool verify_catalog(Crypto &crypto, const PublicKey &anchor, const Catalog &catalog) {
  std::vector<uint8_t> body;
  return encode_catalog_body(catalog, body) && crypto.verify(anchor, body.data(), body.size(), catalog.signature);
}

// ENU1 bundle: a catalog and rule objects. HA uploads one to a node, and a
// keeper persists its whole rule memory as one.
struct Bundle {
  Catalog catalog;
  Vec<std::vector<uint8_t>> rules;
};
inline bool encode_bundle(const Catalog &catalog, const Vec<const std::vector<uint8_t> *> &rules,
                          std::vector<uint8_t> &out) {
  std::vector<uint8_t> encoded;
  if (!encode_catalog(catalog, encoded) || rules.size() > MAX_MESH_RULES) return false;
  Writer w(out, MAX_BUNDLE);
  w.raw(reinterpret_cast<const uint8_t *>("ENU1"), 4);
  w.u16(uint16_t(encoded.size())); w.raw(encoded.data(), encoded.size());
  w.u8(uint8_t(rules.size()));
  for (auto *rule : rules) { w.u16(uint16_t(rule->size())); w.raw(rule->data(), rule->size()); }
  return w.good();
}
inline bool decode_bundle(const uint8_t *data, size_t size, Bundle &bundle) {
  if (!data || size > MAX_BUNDLE) return false;
  Reader r(data, size);
  uint8_t magic[4];
  if (!r.raw(magic, 4) || std::memcmp(magic, "ENU1", 4)) return false;
  bundle = {};
  auto length = r.u16();
  if (r.remaining() < length || !decode_catalog(r.cursor(), length, bundle.catalog)) return false;
  std::vector<uint8_t> skip(length);
  r.raw(skip.data(), length);
  auto count = r.u8();
  if (count > MAX_MESH_RULES) return false;
  size_t total = 0;
  for (size_t i = 0; i < count && r.good(); ++i) {
    auto rule = r.u16();
    if (!rule || rule > MAX_RULE_BYTES || r.remaining() < rule) return false;
    total += rule;
    bundle.rules.emplace_back(rule);
    r.raw(bundle.rules.back().data(), rule);
  }
  return r.complete() && total <= MAX_RULE_MEMORY;
}
}  // namespace esphome::edge_net
