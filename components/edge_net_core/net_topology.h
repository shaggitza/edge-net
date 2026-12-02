#pragma once

// Identity, neighbour discovery, signed link-state and path computation.
//
// Trust: HA holds the network anchor key and signs one certificate per node
// (identity public key + roles). Each node signs its own link-state
// advertisement (LSA). Hellos are unsigned and link-local; an adjacency is only
// used for routing when BOTH endpoints' signed LSAs list each other on the same
// scope, so a forged hello alone cannot create a path.

#include "net_crypto.h"
#include "net_wire.h"
#include <algorithm>
#include <limits>
#include <optional>
#include <utility>

namespace esphome::edge_net {
constexpr uint8_t ROLE_RELAY = 1;     // HA permits this node to forward transit traffic.
constexpr uint8_t ROLE_GATEWAY = 2;   // Node represents foreign (non-mesh) devices.
constexpr uint8_t ROLE_REVOKED = 4;   // Node is excluded; supersedes every older cert.
constexpr uint8_t ROLE_KEEPER = 8;    // Legacy: keepers are elected by the mesh now (Node::keepers()).
constexpr uint8_t ROLE_MASK = 15;
constexpr uint8_t MAX_STEADY = 15;  // A 4-bit field (a mask too).
constexpr size_t KEEPERS = 3;  // Nodes the mesh elects to persist rules and hold desired state.

struct Cert {
  NodeId node{0};
  uint8_t roles{0};
  uint32_t generation{0};
  PublicKey key{};
  Signature signature{};
  bool relay_allowed() const { return (roles & ROLE_RELAY) && !(roles & ROLE_REVOKED); }
  bool revoked() const { return roles & ROLE_REVOKED; }
  bool operator==(const Cert &o) const {
    return node == o.node && roles == o.roles && generation == o.generation && key == o.key && signature == o.signature;
  }
};
constexpr size_t CERT_SIZE = 4 + 1 + 1 + 4 + PUBLIC_KEY + SIGNATURE;

inline void encode_cert_body(const Cert &cert, std::vector<uint8_t> &out) {
  Writer w(out, CERT_SIZE);
  w.raw(reinterpret_cast<const uint8_t *>("ENC1"), 4);
  w.u8(cert.node); w.u8(cert.roles); w.u32(cert.generation); w.bytes(cert.key);
}
inline std::vector<uint8_t> encode_cert(const Cert &cert) {
  std::vector<uint8_t> out;
  encode_cert_body(cert, out);
  out.insert(out.end(), cert.signature.begin(), cert.signature.end());
  return out;
}
inline bool decode_cert(const uint8_t *data, size_t size, Cert &cert) {
  Reader r(data, size);
  uint8_t magic[4];
  if (!r.raw(magic, 4) || std::memcmp(magic, "ENC1", 4)) return false;
  cert.node = r.u8(); cert.roles = r.u8(); cert.generation = r.u32();
  cert.key = r.bytes<PUBLIC_KEY>(); cert.signature = r.bytes<SIGNATURE>();
  return r.complete() && valid_node(cert.node) && !(cert.roles & ~ROLE_MASK) && cert.generation;
}
inline bool verify_cert(Crypto &crypto, const PublicKey &anchor, const Cert &cert) {
  std::vector<uint8_t> body;
  encode_cert_body(cert, body);
  return body.size() == CERT_SIZE - SIGNATURE && crypto.verify(anchor, body.data(), body.size(), cert.signature);
}

enum class Accept : uint8_t { NEW, SAME, STALE, CONFLICT, INVALID, FULL };

class CertTable {
 public:
  void clear() { count_ = 0; }
  Accept accept(Crypto &crypto, const PublicKey &anchor, const Cert &cert) {
    if (!valid_node(cert.node) || !cert.generation || (cert.roles & ~ROLE_MASK)) return Accept::INVALID;
    auto *existing = find_mutable(cert.node);
    if (existing) {
      if (cert.generation < existing->generation) return Accept::STALE;
      if (cert.generation == existing->generation) return cert == *existing ? Accept::SAME : Accept::CONFLICT;
    } else if (count_ == entries_.size()) {
      return Accept::FULL;
    }
    if (!verify_cert(crypto, anchor, cert)) return Accept::INVALID;
    if (existing) *existing = cert;
    else entries_[count_++] = cert;
    return Accept::NEW;
  }
  // Enrollment appends and certificate replacement preserves the slot.
  int slot(NodeId node) const {
    for (size_t i = 0; i < count_; ++i) if (entries_[i].node == node) return int(i);
    return -1;
  }
  const Cert *find(NodeId node) const {
    auto index = slot(node);
    return index < 0 ? nullptr : &entries_[index];
  }
  // Usable means present and not revoked.
  const Cert *usable(NodeId node) const {
    auto *cert = find(node);
    return cert && !cert->revoked() ? cert : nullptr;
  }
  size_t size() const { return count_; }
  const Cert &at(size_t index) const { return entries_[index]; }

 private:
  Cert *find_mutable(NodeId node) {
    auto index = slot(node);
    return index < 0 ? nullptr : &entries_[index];
  }
  std::array<Cert, MAX_NODES> entries_{};
  size_t count_{0};
};

// ---------------------------------------------------------------- hellos ----
struct Hello {
  NodeId node{0};
  uint32_t boot{0};
  bool relay{false};
  uint8_t scope{0};
  // Digest of the sender's certificate and link-state database. A neighbour
  // whose summary differs gets a (rate-limited) database sync, so a flood that
  // lost a fragment is repaired within seconds instead of at the next refresh.
  uint32_t summary{0};
  // Epoch of the sender's rule catalog; a neighbour that is behind pulls it.
  uint32_t epoch{0};
  std::vector<NodeId> heard;
};
inline bool encode_hello(const Hello &hello, std::vector<uint8_t> &out) {
  if (hello.heard.size() > MAX_NEIGHBOURS) return false;
  Writer w(out, MAX_PACKET);
  w.u8(hello.node); w.u32(hello.boot); w.u8(hello.relay ? 1 : 0); w.u8(hello.scope); w.u32(hello.summary);
  w.u32(hello.epoch); w.u8(uint8_t(hello.heard.size()));
  for (auto node : hello.heard) w.u8(node);
  return w.good();
}
inline bool decode_hello(const uint8_t *data, size_t size, Hello &hello) {
  Reader r(data, size);
  hello.node = r.u8(); hello.boot = r.u32();
  auto relay = r.u8();
  hello.scope = r.u8();
  hello.summary = r.u32();
  hello.epoch = r.u32();
  auto count = r.u8();
  if (relay > 1 || count > MAX_NEIGHBOURS) return false;
  hello.relay = relay;
  hello.heard.clear();
  for (size_t i = 0; i < count && r.good(); ++i) {
    auto node = r.u8();
    if (!valid_node(node) || std::find(hello.heard.begin(), hello.heard.end(), node) != hello.heard.end())
      return false;
    hello.heard.push_back(node);
  }
  return r.complete() && valid_node(hello.node) && hello.scope && hello.boot;
}

struct Neighbour {
  NodeId node{0};
  uint32_t boot{0};
  uint64_t seen{0};
  bool two_way{false}, relay{false};
  uint64_t since{0};  // Added, or last went one-way.
  // Database sync towards this neighbour (Node::consider_sync/service_syncs).
  uint32_t summary{0};
  bool summary_known{false};
  uint8_t sync_rank{0};  // Capped at 7: retry interval is (rank + 1) * sync_interval.
  uint64_t sync_at{0}, sync_deadline{0};  // Soft wait; fixed eligibility deadline despite churn/backlog.
};

// Bounded per-scope table. When full, a new neighbour replaces an expired
// entry, else the oldest one-way entry: at once when the newcomer lists us
// (it is two-way immediately), otherwise only once that entry has stayed
// one-way past `hold`. A node that does not hear us back must not hold a slot
// forever while one that does stays outside. hear() never displaces live
// two-way adjacencies. Node's separately verified bridge proof may replace one.
class NeighbourTable {
 public:
  // Returns true when the set of two-way neighbours changed.
  bool hear(const Hello &hello, NodeId self, uint64_t now, uint64_t hold, size_t capacity = DEFAULT_NEIGHBOURS,
            NodeId protected_node = NO_NODE, uint64_t protected_since = 0) {
    if (hello.node == self) return false;
    bool lists_me = std::find(hello.heard.begin(), hello.heard.end(), self) != hello.heard.end();
    Neighbour fresh{hello.node, hello.boot, now, lists_me, hello.relay, now};
    for (auto &n : entries_) {
      if (n.node != hello.node) continue;
      bool changed = n.two_way != lists_me || n.relay != hello.relay || n.boot != hello.boot || expired(n, now, hold);
      if (n.boot != hello.boot || expired(n, now, hold)) { n = fresh; return changed; }
      if (n.two_way && !lists_me) n.since = now;
      n.seen = now; n.two_way = lists_me; n.relay = hello.relay;
      return changed;
    }
    if (entries_.size() < std::min(capacity, MAX_NEIGHBOURS)) { entries_.push_back(fresh); return lists_me; }
    Neighbour *one_way = nullptr;
    for (auto &n : entries_) {
      if (expired(n, now, hold)) { n = fresh; return true; }
      // Protection only restricts eviction; it cannot authorize admission.
      // Use the proposal's FIXED time, not since (unsigned boot/two-way updates
      // reset since). Unsigned subtraction also handles uint64 clock rollover.
      if (!n.two_way && (n.node != protected_node || now - protected_since > hold) &&
          (!one_way || n.since < one_way->since)) one_way = &n;
    }
    if (one_way && (lists_me || now > one_way->since + hold)) { *one_way = fresh; return lists_me; }
    return false;
  }
  // Drops expired entries; returns true when a two-way neighbour disappeared.
  bool expire(uint64_t now, uint64_t hold) {
    bool changed = false;
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(), [&](const Neighbour &n) {
      if (!expired(n, now, hold)) return false;
      changed |= n.two_way;
      return true;
    }), entries_.end());
    return changed;
  }
  std::vector<NodeId> heard(uint64_t now, uint64_t hold) const {
    std::vector<NodeId> out;
    for (auto &n : entries_) if (!expired(n, now, hold)) out.push_back(n.node);
    small_sort(out.begin(), out.end());
    return out;
  }
  std::vector<NodeId> two_way(uint64_t now, uint64_t hold) const {
    std::vector<NodeId> out;
    for (auto &n : entries_) if (n.two_way && !expired(n, now, hold)) out.push_back(n.node);
    small_sort(out.begin(), out.end());
    return out;
  }
  const Neighbour *find(NodeId node) const {
    for (auto &n : entries_) if (n.node == node) return &n;
    return nullptr;
  }
  Neighbour *find(NodeId node) {
    for (auto &n : entries_) if (n.node == node) return &n;
    return nullptr;
  }
  const Vec<Neighbour> &entries() const { return entries_; }
  Vec<Neighbour> &entries() { return entries_; }

 private:
  static bool expired(const Neighbour &n, uint64_t now, uint64_t hold) { return now > n.seen + hold; }
  Vec<Neighbour> entries_;
};

// ------------------------------------------------------------ link state ----
struct LsaScope {
  ScopeConfig config;
  std::vector<NodeId> neighbours;  // Sorted, unique, two-way only.
  bool operator==(const LsaScope &o) const {
    return config.scope == o.config.scope && config.type == o.config.type && config.mtu == o.config.mtu &&
           config.cost == o.config.cost && neighbours == o.neighbours;
  }
};
// A member (net_member.h) this node serves now, under the mesh address HA gave
// it: its topics are this node's topics base .. base + count - 1. Any always-
// powered node may serve a member; the one it linked to announces it, so rules
// that name the address follow the member without HA.
constexpr size_t MAX_HOSTED = 8, MAX_HOSTED_TOPICS = 8;  // MAX_MEMBERS, MAX_MEMBER_TOPICS in net_member.h.
struct Hosted {
  NodeId address{0};
  uint8_t base{0}, count{0};
  bool operator==(const Hosted &o) const { return address == o.address && base == o.base && count == o.count; }
};
struct Lsa {
  NodeId node{0};
  uint32_t boot{0}, counter{0};
  bool relay{false};
  // How long the node has run without a reboot, as a log2 bucket of minutes
  // (0: under a minute, 15: about 11 days or more). The mesh picks its keepers
  // from the steadiest nodes, so mains-powered nodes win over switched ones.
  uint8_t steady{0};
  // It holds the keeper role now: the election favours sitting keepers, so
  // equally steady nodes crossing a bucket a moment apart do not swap it.
  bool keeping{false};
  // Its rule store failed: it cannot keep, so no node elects it.
  bool storeless{false};
  Vec<LsaScope> scopes;
  Vec<Hosted> hosted;  // Sorted by address, unique.
  Signature signature{};
  uint64_t version() const { return uint64_t(boot) << 32 | counter; }
  bool same_content(const Lsa &o) const {
    return node == o.node && relay == o.relay && steady == o.steady && keeping == o.keeping && storeless == o.storeless &&
           scopes == o.scopes && hosted == o.hosted;
  }
};

inline bool encode_lsa_body(const Lsa &lsa, std::vector<uint8_t> &out) {
  if (lsa.scopes.empty() || lsa.scopes.size() > MAX_SCOPES) return false;
  Writer w(out, MAX_PACKET);
  w.raw(reinterpret_cast<const uint8_t *>("ENL1"), 4);
  w.u8(lsa.node); w.u32(lsa.boot); w.u32(lsa.counter);
  w.u8(uint8_t((lsa.relay ? 1 : 0) | std::min<uint8_t>(lsa.steady, MAX_STEADY) << 1 | (lsa.keeping ? 0x20 : 0) | (lsa.storeless ? 0x40 : 0)));
  w.u8(uint8_t(lsa.scopes.size()));
  for (auto &scope : lsa.scopes) {
    if (scope.neighbours.size() > MAX_NEIGHBOURS) return false;
    w.u8(scope.config.scope); w.u8(uint8_t(scope.config.type)); w.u16(scope.config.mtu); w.u8(scope.config.cost);
    w.u8(uint8_t(scope.neighbours.size()));
    for (auto node : scope.neighbours) w.u8(node);
  }
  // Optional trailer, absent while nothing is hosted: firmware from before
  // member roaming refuses an LSA with trailing bytes, and HA hands out member
  // addresses only once every node reads it.
  if (!lsa.hosted.empty()) {
    if (lsa.hosted.size() > MAX_HOSTED) return false;
    w.u8(uint8_t(lsa.hosted.size()));
    for (auto &h : lsa.hosted) { w.u8(h.address); w.u8(h.base); w.u8(h.count); }
  }
  return w.good();
}
inline bool encode_lsa(const Lsa &lsa, std::vector<uint8_t> &out) {
  if (!encode_lsa_body(lsa, out)) return false;
  out.insert(out.end(), lsa.signature.begin(), lsa.signature.end());
  return out.size() <= MAX_PACKET;
}
inline bool decode_lsa(const uint8_t *data, size_t size, Lsa &lsa) {
  if (size < SIGNATURE + 15) return false;
  Reader r(data, size - SIGNATURE);
  uint8_t magic[4];
  if (!r.raw(magic, 4) || std::memcmp(magic, "ENL1", 4)) return false;
  lsa = {};
  lsa.node = r.u8(); lsa.boot = r.u32(); lsa.counter = r.u32();
  auto relay = r.u8();
  auto count = r.u8();
  if (relay & 0x80 || !count || count > MAX_SCOPES) return false;
  lsa.relay = relay & 1; lsa.steady = (relay >> 1) & MAX_STEADY; lsa.keeping = relay & 0x20;
  lsa.storeless = relay & 0x40;
  for (size_t i = 0; i < count && r.good(); ++i) {
    LsaScope scope;
    scope.config.scope = r.u8();
    auto type = r.u8();
    scope.config.mtu = r.u16(); scope.config.cost = r.u8();
    auto neighbours = r.u8();
    if (!valid_link_type(type) || neighbours > MAX_NEIGHBOURS) return false;
    scope.config.type = LinkType(type);
    if (!valid_scope(scope.config)) return false;
    for (auto &other : lsa.scopes) if (other.config.scope == scope.config.scope) return false;
    for (size_t n = 0; n < neighbours && r.good(); ++n) {
      auto node = r.u8();
      if (!valid_node(node) || node == lsa.node ||
          (!scope.neighbours.empty() && node <= scope.neighbours.back())) return false;  // Sorted, unique.
      scope.neighbours.push_back(node);
    }
    lsa.scopes.push_back(scope);
  }
  if (r.good() && r.remaining()) {
    auto hosted = r.u8();
    if (!hosted || hosted > MAX_HOSTED) return false;
    for (size_t i = 0; i < hosted && r.good(); ++i) {
      Hosted h;
      h.address = r.u8(); h.base = r.u8(); h.count = r.u8();
      if (!valid_node(h.address) || h.address == lsa.node || !h.base || !h.count || h.count > MAX_HOSTED_TOPICS ||
          size_t(h.base) + h.count - 1 > MAX_TOPICS || (!lsa.hosted.empty() && h.address <= lsa.hosted.back().address))
        return false;
      lsa.hosted.push_back(h);
    }
  }
  if (!r.complete() || !valid_node(lsa.node) || !lsa.boot) return false;
  std::memcpy(lsa.signature.data(), data + size - SIGNATURE, SIGNATURE);
  return true;
}

class LsaDb {
 public:
  // ENL1 does not sign a certificate generation. The minimum legacy proof is
  // the key that actually verified these bytes, plus applicability under the
  // CURRENT certificate's roles. Same-key renewals may retain that proof; a
  // replacement key must not inherit either SAME or the old version ordering.
  struct Entry { Lsa lsa; uint64_t received{0}; PublicKey verified_key{}; };
  static bool applicable(const Entry &entry, const CertTable &certs) {
    auto *cert = certs.usable(entry.lsa.node);
    return cert && cert->key == entry.verified_key && roles_allow(entry.lsa, *cert);
  }
  // Call expire() before classifying. NEW still requires signature verification.
  Accept classify(const CertTable &certs, const Lsa &lsa) const {
    auto *cert = certs.usable(lsa.node);
    if (!cert || !lsa.boot || !roles_allow(lsa, *cert)) return Accept::INVALID;
    auto *mark = watermark(lsa.node);
    if (!mark) return marks_.size() == MAX_NODES ? Accept::FULL : Accept::NEW;
    if (mark->key != cert->key || lsa.version() > mark->version) return Accept::NEW;
    if (lsa.version() < mark->version || !mark->live) return Accept::STALE;
    auto *entry = find_entry(lsa.node);
    if (!roles_allow(entry->lsa, *cert)) return Accept::STALE;
    return lsa.same_content(entry->lsa) && lsa.signature == entry->lsa.signature ? Accept::SAME : Accept::CONFLICT;
  }
  // The legacy receive path checks an origin between loop ticks. Apply the
  // lifetime last supplied by expire() and report removals on the next sweep.
  Accept precheck(const CertTable &certs, const Lsa &lsa, uint64_t now) {
    if (auto *mark = watermark_mutable(lsa.node)) prune(*mark, certs.find(lsa.node), now);
    return classify(certs, lsa);
  }
  // NEW means the caller (if a relay) must re-flood. SAME/STALE are not re-flooded.
  Accept accept(Crypto &crypto, const CertTable &certs, const Lsa &lsa, uint64_t now) {
    auto result = precheck(certs, lsa, now);
    if (result != Accept::NEW) return result;
    auto *cert = certs.usable(lsa.node);
    std::vector<uint8_t> body;
    if (!encode_lsa_body(lsa, body) || body.size() > MAX_PACKET - SIGNATURE ||
        !crypto.verify(cert->key, body.data(), body.size(), lsa.signature))
      return Accept::INVALID;
    auto *mark = watermark_mutable(lsa.node);
    if (!mark) marks_.reserve(MAX_NODES);
    auto *entry = std::find_if(entries_.begin(), entries_.end(), [&](const Entry &e) { return e.lsa.node == lsa.node; });
    if (entry != entries_.end()) *entry = {lsa, now, cert->key};
    else entries_.push_back({lsa, now, cert->key});
    Watermark accepted{cert->key, lsa.version(), now, lsa.node, true};
    if (mark) *mark = accepted;
    else marks_.push_back(accepted);
    return Accept::NEW;
  }
  // Return true when routing must be recomputed, including removals during precheck.
  bool expire(const CertTable &certs, uint64_t now, uint64_t lifetime) {
    lifetime_ = lifetime;
    for (auto &mark : marks_) prune(mark, certs.find(mark.node), now);
    return std::exchange(bodies_removed_, false);
  }
  const Lsa *find(NodeId node) const {
    auto *entry = find_entry(node);
    return entry ? &entry->lsa : nullptr;
  }
  const Vec<Entry> &entries() const { return entries_; }
  uint32_t verified_boot(NodeId node) const {
    auto *mark = watermark(node);
    return mark ? uint32_t(mark->version >> 32) : 0;
  }
  void withdraw_bodies() {
    bodies_removed_ |= !entries_.empty();
    entries_.clear();
    for (auto &mark : marks_) mark.live = false;
  }
  // Only call for a key change authorized by the current trust domain.
  void on_key_replaced(NodeId node, const PublicKey &new_key) {
    if (auto *mark = watermark_mutable(node); mark && mark->key != new_key) replace_key(*mark, new_key);
  }
  void clear() {
    withdraw_bodies();
    marks_.clear();
  }

 private:
  struct Watermark {
    PublicKey key;  // Use the entire verifying key as the fingerprint.
    uint64_t version;
    uint64_t accepted_at;
    NodeId node;
    bool live;
  };
  static bool roles_allow(const Lsa &lsa, const Cert &cert) {
    return (!lsa.relay || cert.relay_allowed()) && (lsa.hosted.empty() || (cert.roles & ROLE_GATEWAY));
  }
  const Entry *find_entry(NodeId node) const {
    for (const auto &entry : entries_) if (entry.lsa.node == node) return &entry;
    return nullptr;
  }
  const Watermark *watermark(NodeId node) const {
    for (const auto &mark : marks_) if (mark.node == node) return &mark;
    return nullptr;
  }
  Watermark *watermark_mutable(NodeId node) {
    for (auto &mark : marks_) if (mark.node == node) return &mark;
    return nullptr;
  }
  void drop_body(Watermark &mark, const Entry *entry) {
    entries_.erase(entry);
    mark.live = false;
    bodies_removed_ = true;
  }
  void replace_key(Watermark &mark, const PublicKey &key) {
    if (mark.live) drop_body(mark, find_entry(mark.node));
    mark = {key, 0, 0, mark.node, false};
  }
  void prune(Watermark &mark, const Cert *cert, uint64_t now) {
    if (cert && cert->key != mark.key) {
      replace_key(mark, cert->key);
    } else if (mark.live) {
      auto *entry = find_entry(mark.node);
      auto elapsed = now - mark.accepted_at;
      // Some direct callers supply wrapping millisecond samples; firmware
      // extends them to 64 bits. Preserve long intervals on the extended clock.
      if (now < mark.accepted_at && mark.accepted_at <= UINT32_MAX) elapsed = uint32_t(elapsed);
      if (!cert || cert->revoked() || !roles_allow(entry->lsa, *cert) || (lifetime_ && elapsed >= *lifetime_))
        drop_body(mark, entry);
    }
  }
  Vec<Entry> entries_;
  Vec<Watermark> marks_;
  std::optional<uint64_t> lifetime_;
  bool bodies_removed_{false};
};

// ---------------------------------------------------------------- routing ---
struct Route {
  NodeId destination{0};
  NodeId next{0};
  uint8_t scope{0};   // Local scope used to reach `next`.
  uint32_t cost{0};
  uint8_t hops{0};
};

inline const LsaScope *lsa_scope(const Lsa &lsa, uint8_t scope) {
  for (auto &s : lsa.scopes) if (s.config.scope == scope) return &s;
  return nullptr;
}
inline bool lists(const LsaScope &scope, NodeId node) {
  return std::binary_search(scope.neighbours.begin(), scope.neighbours.end(), node);
}

// Bounded-hop dynamic programming over mutually confirmed adjacencies. Layer b
// holds the best route using at most b edges; relaxing ONLY the previous layer
// retains the shorter, dearer prefixes a later destination may require. One
// settled label per node (ordinary Dijkstra) is not correct with a hop bound.
// Only relays may be intermediate hops; a leaf may be the source or destination.
// Ties: cost, hops, first node, first scope. All scratch is local to this call.
// `extra` is the computing node's own LSA when deriving another source's routes
// for election; it overrides the same node's DB entry, as does `self`.
inline Vec<Route> compute_routes(const Lsa &self, const LsaDb &db, const Lsa *extra = nullptr,
                                 const CertTable *certs = nullptr, uint8_t hop_budget = MAX_HOPS) {
  Vec<const Lsa *> nodes;
  nodes.reserve(db.entries().size() + 2);  // DB32 + distinct self/extra: do not truncate to32.
  nodes.push_back(&self);
  if (extra && extra->node != self.node) nodes.push_back(extra);
  for (auto &e : db.entries())
    if (e.lsa.node != self.node && (!extra || e.lsa.node != extra->node) &&
        (!certs || LsaDb::applicable(e, *certs))) nodes.push_back(&e.lsa);
  const size_t n = nodes.size();
  // Byte IDs index a LOCAL lookup, not a larger topology/admission capacity.
  // Avoid a vertex scan for every advertised neighbour on every scope.
  std::array<uint8_t, 256> index;
  index.fill(uint8_t(n));
  for (size_t i = 0; i < n; ++i) index[nodes[i]->node] = uint8_t(i);
  constexpr uint32_t INF = std::numeric_limits<uint32_t>::max();
  // Collapse parallel reciprocal scopes by cost/scope: every edge consumes one
  // hop, so a dearer parallel edge cannot improve any constrained route.
  struct Edge { uint8_t cost{0}, scope{0}; };  // Cost0 means absent; accepted costs1..100.
  Vec<Edge> edges(n * n);
  for (size_t u = 0; u < n; ++u) {
    auto *cert = certs ? certs->usable(nodes[u]->node) : nullptr;
    if (u != 0 && (!nodes[u]->relay || (certs && (!cert || !cert->relay_allowed())))) continue;
    for (auto &scope : nodes[u]->scopes) {
      for (auto neighbour : scope.neighbours) {
        size_t v = index[neighbour];
        if (v == n || v == 0) continue;
        auto *back = lsa_scope(*nodes[v], scope.config.scope);
        if (!back || !lists(*back, nodes[u]->node)) continue;  // Two-way, signed by both.
        uint8_t cost = std::max(scope.config.cost, back->config.cost);
        auto &edge = edges[u * n + v];
        if (!edge.cost || cost < edge.cost || (cost == edge.cost && scope.config.scope < edge.scope))
          edge = {cost, scope.config.scope};
      }
    }
  }
  Vec<Route> routes(n), previous(n);
  for (size_t i = 0; i < n; ++i) routes[i] = {nodes[i]->node, 0, 0, INF, 0};
  routes[0].cost = 0;
  auto better = [](const Route &a, const Route &b) {
    if (a.cost != b.cost) return a.cost < b.cost;
    if (a.hops != b.hops) return a.hops < b.hops;
    if (a.next != b.next) return a.next < b.next;
    return a.scope < b.scope;
  };
  for (uint8_t budget = 0; budget < std::min(hop_budget, MAX_HOPS); ++budget) {
    previous = routes;
    bool changed = false;
    for (size_t u = 0; u < n; ++u) {
      if (previous[u].cost == INF) continue;
      for (size_t v = 1; v < n; ++v) {
        auto &edge = edges[u * n + v];
        if (!edge.cost) continue;
        Route candidate{nodes[v]->node, u == 0 ? nodes[v]->node : previous[u].next,
                        u == 0 ? edge.scope : previous[u].scope,
                        previous[u].cost + edge.cost, uint8_t(previous[u].hops + 1)};
        if (better(candidate, routes[v])) { routes[v] = candidate; changed = true; }
      }
    }
    if (!changed) break;
  }
  routes.erase(std::remove_if(routes.begin(), routes.end(), [&](const Route &r) {
    return r.destination == self.node || r.cost == INF;
  }), routes.end());
  small_sort(routes.begin(), routes.end(), [](const Route &a, const Route &b) { return a.destination < b.destination; });
  return routes;
}
inline const Route *find_route(const Vec<Route> &routes, NodeId destination) {
  auto it = std::lower_bound(routes.begin(), routes.end(), destination,
                             [](const Route &r, NodeId d) { return r.destination < d; });
  return it != routes.end() && it->destination == destination ? &*it : nullptr;
}
}  // namespace esphome::edge_net
