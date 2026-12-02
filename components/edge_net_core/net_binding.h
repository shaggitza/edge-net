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

using edge_rules::native::EncodedBytes;

// Wire text is length-prefixed. The compatibility constructors are used by
// local rule builders; the decoder attaches slices of the retained wire bytes.
class RuleText {
 public:
  RuleText() = default;
  RuleText(const char *text) : RuleText(std::string_view(text)) {}
  RuleText(const std::string &text) : RuleText(std::string_view(text)) {}
  static RuleText from_bytes(EncodedBytes bytes) {
    RuleText text;
    text.bytes_ = std::move(bytes);
    return text;
  }
  std::string_view view() const {
    return {bytes_.data() ? reinterpret_cast<const char *>(bytes_.data()) : "", bytes_.size()};
  }
  bool empty() const { return bytes_.empty(); }
  operator std::string_view() const { return view(); }
  operator std::string() const { return std::string(view()); }
  friend bool operator==(const RuleText &a, const RuleText &b) { return a.view() == b.view(); }
  friend bool operator!=(const RuleText &a, const RuleText &b) { return !(a == b); }
  friend bool operator<(const RuleText &a, const RuleText &b) { return a.view() < b.view(); }
  friend bool operator==(const std::string &a, const RuleText &b) { return a == b.view(); }
  friend bool operator!=(const std::string &a, const RuleText &b) { return !(a == b); }

 protected:
  explicit RuleText(std::string_view text) {
    if (!try_copy(text)) std::abort();
  }
  bool try_copy(std::string_view text) {
    return bytes_.try_copy(reinterpret_cast<const uint8_t *>(text.data()), text.size(), true);
  }

 private:
  EncodedBytes bytes_;
};

// The public rule report also supports legacy C-string formatting of IDs.
class AutomationId : public RuleText {
 public:
  using RuleText::RuleText;
  bool try_assign(std::string_view text) { return try_copy(text); }
  const char *c_str() const { return view().data(); }
};

// Node-local entity key: "<domain>.<object_id>" as the node itself names it.
inline bool valid_key(std::string_view key) {
  return !key.empty() && key.size() <= MAX_KEY && edge_rules::native::entity_id(key);
}

struct Trigger {
  RuleText id, entity;
  bool has_from{false}, has_to{false};
  std::optional<RuleText> from, to;  // nullopt under has_* means YAML null (any state).
  uint32_t hold_ms{0};
};
struct Symbol {
  RuleText entity;  // HA entity ID, as used by the action image.
  RuleText key;     // The owning node's own name for it; must match its topic.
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
  AutomationId automation_id;
  uint32_t version{0};
  RuleMode mode{RuleMode::ACTION};
  // Eligible executors, HA's order breaking path-cost ties; empty: any node the
  // mesh sees as willing to relay (always powered), lowest ID first on ties.
  EncodedBytes candidates;
  EncodedBytes image;
  Vec<Trigger> triggers;
  Vec<Symbol> symbols;
  // Derived on decode, never trusted from the wire.
  RuleDigest digest{};
  RuleRef ref{};
  edge_rules::native::Program program;
  const Symbol *symbol(std::string_view entity) const {
    for (auto &symbol : symbols) if (symbol.entity.view() == entity) return &symbol;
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

// Accumulate references by symbol index without copying text or allocating
// scratch. The symbol table is already sorted by entity at this point.
inline bool rule_consistent(const RuleSpec &rule) {
  using edge_rules::native::Predicate;
  if (rule.symbols.size() > MAX_SYMBOLS) return false;
  std::array<uint8_t, MAX_SYMBOLS> access{};
  auto mark = [&](std::string_view entity, uint8_t flag) {
    auto *symbol = rule.symbol(entity);
    if (!symbol) return false;
    access[symbol - rule.symbols.data()] |= flag;
    return true;
  };
  for (auto &trigger : rule.triggers)
    if (!mark(trigger.entity, ACCESS_READ)) return false;
  for (size_t i = 0; i < rule.program.predicates.size(); ++i) {
    auto c = rule.program.predicates[i];
    auto kind = Predicate(c.kind);
    if ((kind == Predicate::STATE || kind == Predicate::STATE_AGE) &&
        !mark(rule.program.symbols[c.a], ACCESS_READ)) return false;
  }
  for (size_t i = 0; i < rule.program.services.size(); ++i) {
    auto service = rule.program.services[i];
    for (auto &selector : service.selectors) {
      if (selector.kind != 0) return false;
      for (auto value : selector.values)
        if (!mark(rule.program.symbols[value], ACCESS_COMMAND)) return false;
    }
  }
  for (size_t i = 0; i < rule.symbols.size(); ++i) {
    auto &symbol = rule.symbols[i];
    if (access[i] != symbol.access) return false;
    for (size_t j = 0; j < i; ++j)
      if (rule.symbols[j].node == symbol.node && rule.symbols[j].topic == symbol.topic) return false;
  }
  return true;
}

inline EncodedBytes take_bytes(Reader &r, const EncodedBytes &bytes, size_t size) {
  if (!r.good() || size > r.remaining()) { r.fail(); return {}; }
  auto out = bytes.subrange(r.cursor() - bytes.data(), size);
  r = Reader(r.cursor() + size, r.remaining() - size);
  return out;
}

inline RuleText rule_text(Reader &r, const EncodedBytes &bytes, size_t maximum) {
  auto size = r.u8();
  if (size > maximum) { r.fail(); return {}; }
  auto text = RuleText::from_bytes(take_bytes(r, bytes, size));
  if (text.view().find('\0') != std::string_view::npos) r.fail();
  return text;
}

inline bool decode_optional(Reader &r, const EncodedBytes &bytes, bool present, bool null,
                            std::optional<RuleText> &out) {
  if (!present) return !null;
  if (!null) out = rule_text(r, bytes, 255);
  return r.good();
}

// ENR2 (an ACTION rule) or ENR3 (a mode byte after the version; only STATE, so
// each rule has one canonical encoding), encoded by net_model.encode_rule (Python).
inline bool decode_rule(Crypto &crypto, const EncodedBytes &bytes, RuleSpec &out) {
  if (!bytes.data() || bytes.size() > MAX_RULE_BYTES) return false;
  Reader r(bytes.data(), bytes.size());
  uint8_t magic[4];
  if (!r.raw(magic, 4) || (std::memcmp(magic, "ENR2", 4) && std::memcmp(magic, "ENR3", 4))) return false;
  RuleSpec rule;
  auto id = rule_text(r, bytes, 255);
  if (!r.good() || id.empty() || !rule.automation_id.try_assign(id)) return false;
  rule.version = r.u32();
  if (magic[3] == '3') {
    if (r.u8() != uint8_t(RuleMode::STATE)) return false;
    rule.mode = RuleMode::STATE;
  }
  auto candidates = r.u8();
  if (candidates > MAX_CANDIDATES) return false;
  rule.candidates = take_bytes(r, bytes, candidates);
  for (size_t i = 0; i < rule.candidates.size(); ++i) {
    auto node = rule.candidates[i];
    if (!valid_node(node) || std::find(rule.candidates.begin(), rule.candidates.begin() + i, node) !=
                                 rule.candidates.begin() + i) return false;
  }
  auto image_size = r.u16();
  if (!image_size || image_size > MAX_RULE_BYTES) return false;
  rule.image = take_bytes(r, bytes, image_size);
  auto triggers = r.u8();
  if (!triggers || triggers > MAX_TRIGGERS || triggers > r.remaining() / 7 ||
      !rule.triggers.try_reserve(triggers)) return false;
  for (size_t t = 0; t < triggers && r.good(); ++t) {
    Trigger trigger;
    trigger.id = rule_text(r, bytes, MAX_TRIGGER_ID);
    trigger.entity = rule_text(r, bytes, 255);
    auto flags = r.u8();
    if (flags & ~0x0F) return false;
    trigger.has_from = flags & 1; trigger.has_to = flags & 2;
    if (!decode_optional(r, bytes, trigger.has_from, flags & 4, trigger.from) ||
        !decode_optional(r, bytes, trigger.has_to, flags & 8, trigger.to)) return false;
    trigger.hold_ms = r.u32();
    if (trigger.hold_ms > MAX_HOLD_MS || !edge_rules::native::entity_id(trigger.entity)) return false;
    if (!rule.triggers.try_push_back(std::move(trigger))) return false;
  }
  auto symbols = r.u8();
  if (symbols > MAX_SYMBOLS || symbols > r.remaining() / 6 || !rule.symbols.try_reserve(symbols)) return false;
  for (size_t s = 0; s < symbols && r.good(); ++s) {
    Symbol symbol;
    symbol.entity = rule_text(r, bytes, 255);
    symbol.key = rule_text(r, bytes, MAX_KEY);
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
    if (!rule.symbols.try_push_back(std::move(symbol))) return false;
  }
  if (!r.complete() || !rule.program.try_decode(rule.image) ||
      rule.program.automation_id != rule.automation_id.view() || !rule_consistent(rule)) return false;
  rule.digest = rule_digest(crypto, bytes.data(), bytes.size());
  std::memcpy(rule.ref.data(), rule.digest.data(), rule.ref.size());
  out = std::move(rule);
  return true;
}

// The pointer API owns a checked copy so its decoded fields can outlive a
// fetch/upload buffer. A caller retaining the backing can pass its shared
// EncodedBytes or the bounded view returned by decode_bundle instead.
inline bool decode_rule(Crypto &crypto, const uint8_t *data, size_t size, RuleSpec &rule) {
  if (!data || size > MAX_RULE_BYTES) return false;
  EncodedBytes bytes;
  return bytes.try_copy(data, size) && decode_rule(crypto, bytes, rule);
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
      if (e.topic == symbol.at_topic && (e.kind != symbol.kind || e.key != symbol.key.view())) return false;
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
  if (r.remaining() != count * RuleDigest{}.size() || !catalog.rules.try_reserve(count)) return false;
  for (size_t i = 0; i < count; ++i) {
    auto digest = r.bytes<16>();
    if (!catalog.rules.empty() && !(catalog.rules.back() < digest)) return false;  // Sorted, unique.
    if (!catalog.rules.try_push_back(digest)) return false;
  }
  if (!r.complete()) return false;
  std::memcpy(catalog.signature.data(), data + size - SIGNATURE, SIGNATURE);
  return true;
}
inline bool verify_catalog(Crypto &crypto, const PublicKey &anchor, const Catalog &catalog) {
  if (catalog.rules.size() > MAX_MESH_RULES) return false;
  std::array<uint8_t, 9 + MAX_MESH_RULES * RuleDigest{}.size()> body{};
  std::memcpy(body.data(), "ENM1", 4);
  for (size_t i = 0; i < 4; ++i) body[4 + i] = uint8_t(catalog.epoch >> (24 - 8 * i));
  body[8] = uint8_t(catalog.rules.size());
  auto *next = body.data() + 9;
  for (auto &digest : catalog.rules) {
    std::memcpy(next, digest.data(), digest.size());
    next += digest.size();
  }
  return crypto.verify(anchor, body.data(), next - body.data(), catalog.signature);
}

// ENU1 bundle: a catalog and rule objects. HA uploads one to a node, and a
// keeper persists its whole rule memory as one.
struct Bundle {
  Catalog catalog;
  // Rule views share an owned backing or borrow the caller's immutable ENU1 bytes.
  Vec<EncodedBytes> rules;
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
inline bool decode_bundle(const EncodedBytes &bytes, Bundle &out) {
  if (!bytes.data() || bytes.size() > MAX_BUNDLE) return false;
  Reader r(bytes.data(), bytes.size());
  uint8_t magic[4];
  if (!r.raw(magic, 4) || std::memcmp(magic, "ENU1", 4)) return false;
  Bundle bundle;
  auto length = r.u16();
  if (r.remaining() < length || !decode_catalog(r.cursor(), length, bundle.catalog)) return false;
  r = Reader(r.cursor() + length, r.remaining() - length);
  auto count = r.u8();
  if (count > MAX_MESH_RULES || count > r.remaining() / 3 || !bundle.rules.try_reserve(count)) return false;
  size_t total = 0;
  for (size_t i = 0; i < count; ++i) {
    auto length = r.u16();
    if (!length || length > MAX_RULE_BYTES || length > MAX_RULE_MEMORY - total) return false;
    total += length;
    auto rule = take_bytes(r, bytes, length);
    if (!r.good() || !bundle.rules.try_push_back(std::move(rule))) return false;
  }
  if (!r.complete()) return false;
  out = std::move(bundle);
  return true;
}
inline bool decode_bundle(const uint8_t *data, size_t size, Bundle &out) {
  return decode_bundle(EncodedBytes::borrow(data, size), out);
}
}  // namespace esphome::edge_net
