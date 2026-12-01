#pragma once

// One mesh node: discovery, link state, forwarding, the replicated rule memory,
// pub/sub and the native rule executor bound to mesh topics. Platform-
// independent; the ESPHome component and the host simulator provide Platform,
// Store and Crypto.
//
// Packet (routed unit, before link framing):
//   0 'E' 1 'N' 2 version 3 type 4 hops 5 src 6 dst 7 link_next 8-11 ident
//   HELLO  link-local, unsigned       CERT  flooded, anchor-signed
//   LSA    flooded, node-signed       SECURE pairwise ChaCha20-Poly1305, routed
//   PUB    topic-key ChaCha20-Poly1305 with an explicit destination list, routed
//
// Rule memory. Every node holds the HA-signed catalog and every rule in RAM.
// HELLO advertises the catalog epoch; a node that is behind pulls the catalog
// and then the missing rules from neighbours, so a node that rejoins recovers
// whatever it lost. Keepers also persist the complete set, so the house
// survives a total power cut without HA. The mesh elects them itself: the
// KEEPERS steadiest reachable relaying nodes (longest without a reboot, as each
// LSA advertises), so mains-powered nodes win over switched ones and a keeper
// that dies is replaced by the next one.
//
// Execution. Every node derives the same executor for a rule: the live
// candidate with the shortest critical path in the link-state view. The
// executor subscribes to the topics the rule reads and commands with
// soft-state leases; publishers re-check every lease against the rule itself.
// When the executor dies, the next cheapest candidate takes over; actuators drop commands whose dedupe key (rule,
// triggering event, step) they have already applied, so an overlap during
// failover does not repeat an action.

#include "net_binding.h"
#include "net_frag.h"
#include "net_map.h"
#include <algorithm>
#include <array>
#include <deque>
#include <functional>
#include <memory>

namespace esphome::edge_net {
constexpr uint8_t VERSION = 3;
// The status report advertises PROTOCOL_VERSION (net_types.h); a wire version
// change must move both, or HA would misread one node's status.
static_assert(PROTOCOL_VERSION == VERSION, "PROTOCOL_VERSION and the wire VERSION must match");
constexpr size_t PACKET_HEADER = 12;
constexpr size_t RULE_CHUNK = 700, MIN_RULE_CHUNK = 48;
constexpr size_t MAX_FETCHES = 4;
// Mesh clocks (ms): refresh, validity, slack over the best round trip, and the
// age after which a slower candidate replaces it; an origin older than
// MAX_EVENT_AGE is not trusted.
constexpr uint64_t CLOCK_REFRESH = 20000, CLOCK_EXPIRY = 900000, CLOCK_RENEW = 120000, MAX_CLOCK_RTT = 5000;
constexpr uint32_t CLOCK_SLACK = 8;
constexpr uint64_t MAX_EVENT_AGE = 600000;
constexpr size_t MAX_CLOCKS = 32;
// Desired state (STATE rules and kept topics): entries per holder, kept
// entries per owner, entries per DESIRED message, the ACTION deadline, the
// retry cap, and how long a booted actuator waits for the keepers before its
// own changes count as writes.
constexpr size_t MAX_DESIRED = 128, MAX_KEPT_PER_NODE = 8, MAX_DESIRED_BATCH = 8;
// Uptime bucket (log2 minutes, about 17 hours) from which nodes rank alike as
// keepers; how long the elected set must hold before a keeper writes flash (a
// node that just joined briefly sees an incomplete mesh); and how long a node
// the mesh no longer elects keeps its flash copy, so the new keepers have
// persisted theirs before the old copy goes.
constexpr uint8_t STEADY_ESTABLISHED = 10, KEEPER_BONUS = 2;
constexpr uint64_t KEEPER_SETTLE = 30000, KEEPER_HANDOVER = 600000;
constexpr size_t MAX_PENDING_LOCALS = 32;
constexpr uint8_t DESIRED_GIVE_UP = 12;  // Tries before a non-keeper, non-owner peer is dropped.
constexpr uint64_t ACTION_DEADLINE = 30000, DESIRED_RETRY_CAP = 30000, DESIRED_SYNC = 20000, DESIRED_SYNC_MAX = 60000;
enum class PacketType : uint8_t { HELLO = 1, CERT = 2, LSA = 3, SECURE = 4, PUB = 5 };
enum class Inner : uint8_t {
  CAT_REQ = 1, CAT = 2, CMD = 3, CMD_ACK = 4, KEY = 5, KEY_REQ = 6, EV_ACK = 7,
  RULE_REQ = 8, RULE_PART = 9, SUB = 10, SUB_ACK = 11, TIME_REQ = 12, TIME_RSP = 13, DESIRED = 14
};
enum class StoreRead : uint8_t { MISSING, OK, ERROR };
enum class Install : uint8_t { OK, DUPLICATE, STALE, INVALID, CONFLICT, STORAGE_FAILED, UNCONFIGURED, FULL };
enum class SubResult : uint8_t { OK = 0, PENDING = 1, REFUSED = 2 };
enum class CommandResult : uint8_t { OK = 0, DUPLICATE = 1, FORBIDDEN = 2 };

inline const char *install_name(Install value) {
  switch (value) {
    case Install::OK: return "ok";
    case Install::DUPLICATE: return "duplicate";
    case Install::STALE: return "stale";
    case Install::INVALID: return "invalid";
    case Install::CONFLICT: return "conflict";
    case Install::UNCONFIGURED: return "unconfigured";
    case Install::FULL: return "full";
    default: return "storage_failed";
  }
}

class Store {
 public:
  virtual ~Store() = default;
  virtual StoreRead read(const char *name, std::vector<uint8_t> &out) = 0;
  virtual bool write(const char *name, const std::vector<uint8_t> &data) = 0;
};
// One ordinary adapter RX pass, not queue depth or an emptiness assertion.
// A negative poll includes errors/open failures and only releases optional delay.
struct RxObservation {
  uint64_t incarnation{0};
  uint16_t consumed{0};  // Every datagram, including empty/malformed/member frames.
  bool supported{false}, visited_negative{false};
};
// Conservative compile-supported HELLO, NOT the configured admission/emission cap.
constexpr size_t REPAIR_HELLO_BYTES = PACKET_HEADER + 16 + MAX_NEIGHBOURS;
static_assert(MIN_MTU > FRAGMENT_HEADER && MAX_NODES > 1, "repair RX framing bounds");
// Q is an engineering observation allowance, NOT queue depth/sender count.
// MAX_SCOPES * Q bounds subsequent completed core turns, not wall time or RX
// progress. With no loop callbacks there is no progress guarantee.
constexpr size_t repair_rx_allowance(uint16_t mtu) {
  if (mtu < MIN_MTU || mtu > MAX_MTU || mtu <= FRAGMENT_HEADER) return 0;
  const size_t fragments = REPAIR_HELLO_BYTES + LINK_HEADER <= mtu ? 1 :
      (REPAIR_HELLO_BYTES + (mtu - FRAGMENT_HEADER) - 1) / (mtu - FRAGMENT_HEADER);
  return (MAX_NODES - 1) * fragments;
}
static_assert(MAX_SCOPES > 0 && repair_rx_allowance(MIN_MTU) <= UINT16_MAX / MAX_SCOPES,
              "repair RX datagram and core-turn counters fit");

class Platform {
 public:
  virtual ~Platform() = default;
  virtual uint64_t now() = 0;
  // `to` is the link-level destination: a neighbour (unicast), BROADCAST (every
  // neighbour on the scope) or LINK_DISCOVERY (HELLO: whoever is listening). A
  // link that cannot address single neighbours may broadcast every datagram.
  virtual bool send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) = 0;
  // Apply an authorised command to a local entity. The entity reports its new
  // state back through Node::set_local, exactly like a physical change.
  virtual void command(uint8_t topic, const std::string &value) = 0;
  // Purge unsent adapter work synchronously; management/OTA remain separate.
  virtual void mesh_quiesced() {}
  // Consume a fresh pass report once. Callback/non-polling platforms opt out.
  virtual RxObservation take_rx_observation(uint8_t) { return {}; }
};

struct TopicConfig {
  uint8_t id{0};
  TopicKind kind{TopicKind::STATE};
  bool readable{true}, commandable{false};
  std::string entity;  // Node-local key, "<domain>.<object_id>"; rules name it in Symbol::key.
  // A foreign device (Zigbee, plain BLE, ...) represented by this node. It can
  // be bound only while the node's certificate carries ROLE_GATEWAY.
  bool foreign{false};
  // The mesh keeps this entity's state even when no STATE rule commands it
  // (a light HA or a remote switches), so it is restored after a reboot.
  bool keep{false};
};
struct Timing {
  // Home WiFi loses every station's traffic for seconds at a time; a link must
  // survive that, since each drop costs every node a signed LSA.
  uint64_t hello{2000}, hold{15000};
  // Routes need two-way links signed by both ends, so a dead node leaves every
  // route within `hold`; the refresh only garbage-collects and repairs missed
  // floods (sync does that sooner). Each refresh costs one Ed25519 sign here and
  // a verify on every node (~0.1-0.2 s on BK72xx), so keep it rare and batch
  // link changes into one LSA.
  uint64_t lsa_refresh{300000}, lsa_lifetime{950000}, lsa_min_interval{2000};
  // Changed LSAs: a burst of lsa_burst at lsa_min_interval (boot, an election),
  // then one per lsa_sustained while links keep changing; the budget refills at
  // that rate. With ~20 nodes on one AP every LSA costs every node a verify, and
  // links flapping under that load kept all of them originating every
  // lsa_min_interval (2026-10-27).
  uint64_t lsa_sustained{16000};
  uint8_t lsa_burst{6};
  uint64_t verify_gap{150};  // Between two queued LSA verifies (see verify_lsas).
  uint64_t cert_refresh{60000};
  uint64_t sub_refresh{20000}, lease{90000};
  uint64_t state_refresh{15000};
  uint64_t retry{1000};
  // Database sync (see consider_sync/service_syncs): one per link per
  // sync_interval, neighbours listed later waiting sync_stagger per place.
  uint64_t sync_interval{6000}, sync_stagger{2000};
  // No rule executes this soon after boot, nor while a neighbour advertises a
  // newer catalog: a keeper that slept through a change must not act on it.
  uint64_t quiet{6000};
  uint8_t max_retries{6};
};
struct NodeConfig {
  NodeId node{0};  // 0: take the node ID from the HA-issued certificate.
  Vec<ScopeConfig> scopes;
  bool relay_willing{true};
  Vec<TopicConfig> topics;
  Timing timing{};
  uint8_t neighbours{DEFAULT_NEIGHBOURS};  // Per-scope table size, up to MAX_NEIGHBOURS.
};
// Every counter, in order; reports list them by these names. First
// observations taken as a baseline, values caught up from a key, and trigger
// matches the run ledger refused (e.g. a single-mode rule already running).
// lsas_superseded: queued LSAs replaced by a newer one before their (costly)
// verify. Desired state: entries taken over from another holder, applied to an
// actuator from the mesh (reconciled), changes made at the actuator itself
// (manual), and entries refused (unmanaged topic or unauthorised sender).
#define EDGE_NET_COUNTERS(X) \
  X(received) X(sent) X(forwarded) X(flooded) X(dropped) X(rejected) X(duplicates) X(transit_refused) \
  X(published) X(delivered) X(events_lost) X(commands_lost) X(commands_applied) X(commands_forbidden) \
  X(commands_deduped) X(commands_stale) X(rule_runs) X(rule_errors) X(key_rotations) X(rules_fetched) \
  X(subscriptions_refused) X(baselines) X(catchups) X(runs_refused) X(trigger_checks) X(trigger_matches) \
  X(lsas_superseded) X(desired_adopted) X(desired_reconciled) X(desired_manual) X(desired_refused) \
  X(keeper_changes)
struct Counters {
#define EDGE_NET_COUNTER_FIELD(name) uint32_t name{0};
  EDGE_NET_COUNTERS(EDGE_NET_COUNTER_FIELD)
#undef EDGE_NET_COUNTER_FIELD
};

class Node {
 public:
  Node(Platform &platform, Store &store, Crypto &crypto) : platform_(platform), store_(store), crypto_(crypto) {}

  // ------------------------------------------------------------- lifecycle --
  bool configure(const NodeConfig &config) {
    if ((config.node && !valid_node(config.node)) || config.scopes.empty() || config.scopes.size() > MAX_SCOPES ||
        config.topics.size() > MAX_TOPICS || !config.neighbours || config.neighbours > MAX_NEIGHBOURS) return false;
    for (size_t i = 0; i < config.scopes.size(); ++i) {
      if (!valid_scope(config.scopes[i])) return false;
      for (size_t j = 0; j < i; ++j) if (config.scopes[j].scope == config.scopes[i].scope) return false;
    }
    for (size_t i = 0; i < config.topics.size(); ++i) {
      auto &t = config.topics[i];
      if (!t.id || t.id > MAX_TOPICS || (!t.readable && !t.commandable) || !valid_key(t.entity)) return false;
      for (size_t j = 0; j < i; ++j)
        if (config.topics[j].id == t.id || config.topics[j].entity == t.entity) return false;
    }
    config_ = config;
    requested_node_ = config.node;
    links_ = Vec<Link>(config.scopes.size());  // Not assign(n, {}): no fill copy of a Link.
    topics_.clear();
    for (auto &t : config.topics) topics_[t.id] = {};
    return true;
  }

  // Boot never resumes earlier execution: the new boot counter is part of every
  // run fence, sequence number and pairwise envelope.
  void boot() {
    fault_ = configured_ = store_failed_ = false;
    own_flags_ = 0; credentials_legacy_ = false;
    boot_at_ = platform_.now();
    power_claimed_.clear();
    std::vector<uint8_t> record;
    auto read = load("identity", record);
    if (read == StoreRead::ERROR) return set_fault("identity unreadable");
    bool fresh = read != StoreRead::OK;
    boot_ = 0;
    if (!fresh) {
      Reader r(record.data(), record.size());
      uint8_t magic[4];
      if (!r.raw(magic, 4)) return set_fault("identity corrupt");
      if (!std::memcmp(magic, "ENI2", 4)) {
        private_ = r.bytes<PRIVATE_KEY>(); boot_ = r.u32();
      } else if (!std::memcmp(magic, "ENI1", 4)) {
        // Protocol 2 (P-256) identity: keep the boot counter, re-enrol from scratch.
        r.bytes<32>(); boot_ = r.u32();
        fresh = true;
      } else {
        return set_fault("identity corrupt");
      }
      if (!r.complete() || boot_ == 0xFFFFFFFFu) return set_fault("identity corrupt");
    }
    if (fresh) {
      if (!crypto_.generate(private_)) return set_fault("identity generation failed");
      // Anything stored under an earlier identity is void.
      if (read == StoreRead::OK && (!save("credentials", {}) || !save("revocations", {}) || !save("rules", {})))
        return set_fault("identity not persisted");
    }
    if (!crypto_.public_key(private_, public_)) return set_fault("identity invalid");
    ++boot_;
    std::vector<uint8_t> out;
    Writer w(out);
    w.raw(reinterpret_cast<const uint8_t *>("ENI2"), 4); w.bytes(private_); w.u32(boot_);
    if (!save("identity", out)) return set_fault("identity not persisted");
    // Desired-state write ids are (stamper, id): a counter restarting at zero
    // would repeat an earlier boot's id, and a keeper takes that write for the
    // one it already holds. Each boot numbers its writes in its own range.
    desired_seq_ = boot_ << 16;

    read = load("credentials", record);
    if (read == StoreRead::ERROR) return set_fault("credentials unreadable");
    if (read == StoreRead::OK && !restore_credentials(record)) return set_fault("credentials corrupt");
    if (own_flags_ & RESET_PENDING) {
      if (!finish_reset()) return;
    } else {
      read = load("revocations", record);
      if (read == StoreRead::ERROR) return set_fault("revocations unreadable");
      if (read == StoreRead::OK && !restore_revocations(record)) return set_fault("revocations corrupt");
      if (credentials_legacy_ && !save_credentials(anchor_, own_cert_, observed_cert_, own_flags_))
        return set_fault("credentials not persisted");
      credentials_legacy_ = false;
    }
    read = load("rules", record);
    if (read == StoreRead::ERROR) return set_fault("rules unreadable");
    // Kept by a node that was a keeper when it last ran. Restored whatever it is
    // now (a newer catalog from neighbours supersedes it); a node the mesh does
    // not elect drops it once it has seen the mesh (service_keepers).
    if (read == StoreRead::OK && !restore_rules(record)) return set_fault("rules corrupt");
    originate_lsa(true);
    reconcile();
  }

  // Authenticated control-plane input (ESPHome API). A new anchor or node ID
  // replaces the whole trust domain: certificates, link state and rules are
  // dropped.
  Install install_credentials(const PublicKey &anchor, const std::vector<uint8_t> &cert_bytes) {
    Entered entered(*this);
    if (fault_) return Install::STORAGE_FAILED;
    Cert cert;
    if (!decode_cert(cert_bytes.data(), cert_bytes.size(), cert) ||
        (requested_node_ && cert.node != requested_node_) || cert.key != public_ || cert.revoked() ||
        !verify_cert(crypto_, anchor, cert)) return Install::INVALID;
    // Retained domain/presence, never the public usable/configured bit.
    bool same = configured_ && anchor == anchor_ && cert.node == config_.node;
    bool gateway_lost = same && (own_cert_.roles & ROLE_GATEWAY) && !(cert.roles & ROLE_GATEWAY);
    if (same && mesh_usable() && cert == own_cert_) return Install::DUPLICATE;
    if (same && cert.generation <= observed_cert_.generation) return Install::STALE;
    if (!same && configured_) {
      own_flags_ = RESET_PENDING;
      quiesce();
      if (!save_credentials(anchor, cert, cert, RESET_PENDING))
        return set_fault("credentials not persisted"), Install::STORAGE_FAILED;
      anchor_ = anchor; own_cert_ = observed_cert_ = cert; config_.node = cert.node;
      if (!finish_reset()) return Install::STORAGE_FAILED;
    } else {
      if (configured_ && !mesh_usable()) quiesce();
      if (!save_credentials(anchor, cert, cert, 0))
        return set_fault("credentials not persisted"), Install::STORAGE_FAILED;
      if (!same) certs_.clear();
      anchor_ = anchor; own_cert_ = observed_cert_ = cert; configured_ = true; config_.node = cert.node;
      own_flags_ = 0; credentials_legacy_ = false;
      certs_.accept(crypto_, anchor_, cert);
    }
    next_cert_ = 0;
    originate_lsa(true);
    certificate_changed(cert.node, false, gateway_lost);
    return Install::OK;
  }

  // Authenticated control-plane input: an anchor-signed certificate of another
  // node, normally a revocation. It is persisted (if it changes the revoked
  // set) before it is flooded, so a reboot cannot re-admit a revoked node.
  Install install_cert(const std::vector<uint8_t> &bytes) {
    Entered entered(*this);
    if (fault_) return Install::STORAGE_FAILED;
    if (!configured_) return Install::UNCONFIGURED;
    Cert cert;
    if (!decode_cert(bytes.data(), bytes.size(), cert) || (cert.node == config_.node && !cert.revoked()))
      return Install::INVALID;
    switch (accept_cert(cert)) {
      case Accept::NEW: break;
      case Accept::SAME: return Install::DUPLICATE;
      case Accept::STALE: return Install::STALE;
      case Accept::CONFLICT: return Install::CONFLICT;
      case Accept::FULL: return Install::FULL;
      default: return fault_ ? Install::STORAGE_FAILED : Install::INVALID;
    }
    if (fault_) return Install::STORAGE_FAILED;
    flood_cert(cert);
    return Install::OK;
  }

  // HA uploads the complete rule set (ENU1). A keeper persists it before it
  // answers; every node then serves it to the rest of the mesh. Any change
  // cancels the runs, hold timers and command retries of the rules it touches.
  Install install_bundle(const std::vector<uint8_t> &bytes) {
    Entered entered(*this);
    if (fault_) return Install::STORAGE_FAILED;
    if (!mesh_usable()) return Install::UNCONFIGURED;
    Bundle bundle;
    Map<RuleDigest, std::vector<uint8_t>> rules;
    if (!decode_bundle(bytes.data(), bytes.size(), bundle) || !verify_catalog(crypto_, anchor_, bundle.catalog) ||
        bundle.rules.size() != bundle.catalog.rules.size()) return Install::INVALID;
    for (auto &rule : bundle.rules) {
      RuleSpec spec;
      if (!decode_rule(crypto_, rule.data(), rule.size(), spec) || !bundle.catalog.contains(spec.digest) ||
          rules.count(spec.digest)) return Install::INVALID;
      rules[spec.digest] = rule;
    }
    bool changed = false;
    if (has_catalog_) {
      if (bundle.catalog.epoch < catalog_.epoch) return Install::STALE;
      if (bundle.catalog.epoch == catalog_.epoch && bundle.catalog.rules != catalog_.rules) return Install::CONFLICT;
    }
    if (!has_catalog_ || bundle.catalog.epoch > catalog_.epoch) { accept_catalog(bundle.catalog); changed = true; }
    for (auto &[digest, rule] : rules)
      if (!rules_.count(digest)) { broken_.erase(digest); changed |= add_rule(digest, rule); }
    // Persistence before acknowledgement on a keeper, settled or not: HA hands
    // the bundle to the keepers first.
    if (!persist_rules(keeper())) return Install::STORAGE_FAILED;
    if (!changed) return Install::DUPLICATE;
    reconcile();
    return Install::OK;
  }

  // ------------------------------------------------------------- data path --
  void receive(uint8_t scope, const uint8_t *data, size_t size) {
    if (fault_ || !configured_ || (own_flags_ & RESET_PENDING)) return;
    Entered entered(*this);
    auto index = link_index(scope);
    if (index < 0) return;
    LinkHeader header;
    std::vector<uint8_t> packet;
    auto &link = links_[index];
    auto result = link.reassembler.receive(data, size, scope, config_.scopes[index].mtu, platform_.now(), header, packet);
    if (result == Reassembler::Result::INVALID) { ++counters_.rejected; return; }
    if (result == Reassembler::Result::PENDING) return;
    if (!mesh_usable() || header.sender == config_.node) {
      // Only bounded own-CERT observation; numeric loop suppression must not
      // conceal a genuine signed supersession from the new owner of our ID.
      if (packet.size() != PACKET_HEADER + CERT_SIZE || packet[0] != 'E' || packet[1] != 'N' ||
          packet[2] != VERSION || packet[3] != uint8_t(PacketType::CERT) || !packet[4] ||
          packet[4] > MAX_HOPS || !valid_node(packet[5])) return;
      Cert cert;
      if (decode_cert(packet.data() + PACKET_HEADER, CERT_SIZE, cert) && cert.node == config_.node) accept_cert(cert);
      return;
    }
    handle_packet(size_t(index), header.sender, packet);
  }

  // Local entity changed (sensor, button, or the effect of a command). A
  // member's value arrives age_ms after it changed on the member.
  // Entities report from inside their own commands (an ESPHome state callback
  // runs within turn_on), which would re-enter the node mid-iteration and stack
  // a rule run on whatever called it. A report made while the node is already
  // working is queued and applied once the outermost call unwinds.
  void set_local(uint8_t topic, const std::string &value, uint32_t age_ms = 0) {
    if (depth_) {
      if (pending_locals_.size() >= MAX_PENDING_LOCALS) { ++counters_.events_lost; return; }
      pending_locals_.push_back({topic, value, age_ms});
      return;
    }
    Entered entered(*this);
    apply_local(topic, value, age_ms);
  }
  void apply_local(uint8_t topic, const std::string &value, uint32_t age_ms) {
    auto it = topics_.find(topic);
    if (it == topics_.end() || value.size() > MAX_VALUE || value.find('\0') != std::string::npos) return;
    auto &state = it->second;
    auto *config = topic_config(topic);
    bool changed = !state.known || state.value != value;
    if (config->kind == TopicKind::STATE && !changed) return;
    std::string old = state.value;
    bool had = state.known;
    auto now = platform_.now();
    state.value = value; state.known = true; state.changed = now; state.live = had;
    state.origin = now - std::min<uint64_t>(age_ms, now);
    state.seq = (uint64_t(boot_) << 32) | ++sequence_;
    if (!mesh_usable()) return;
    local_desired(topic, value);
    publish(topic, true);
    // Rules executing here may read or trigger on their own node's entities.
    input_changed(config_.node, topic, state.seq, had, old, value, config->kind, false, {state.origin, true});
  }

  void loop() {
    if (!mesh_usable()) return;
    Entered entered(*this);
    auto now = platform_.now();
    bool topology = false;
    for (size_t i = 0; i < links_.size(); ++i) {
      if (links_[i].neighbours.expire(now, config_.timing.hold)) topology = true;
      if (now >= links_[i].next_hello) { send_hello(i); links_[i].next_hello = now + config_.timing.hello; }
    }
    derive_keys();
    verify_lsas(now);
    if (lsas_.expire(certs_, now, config_.timing.lsa_lifetime)) routes_dirty_ = true;
    if (topology) lsa_dirty_ = true;
    if (lsa_dirty_ && now >= last_lsa_ + config_.timing.lsa_min_interval && lsa_budget(now)) originate_lsa(false);
    else if (now >= last_lsa_ + config_.timing.lsa_refresh) originate_lsa(true);
    if (now >= next_cert_) { flood_cert(own_cert_); next_cert_ = now + config_.timing.cert_refresh; }
    service_syncs(now);
    if (routes_dirty_) recompute();
    if (ready(now) != ready_) reconcile();
    service_fetches(now);
    expire_leases(now);
    service_subscriptions(now);
    service_keys(now);
    service_events(now);
    service_commands(now);
    service_desired(now);
    service_keepers(now);
    service_clocks(now);
    if (now >= next_state_refresh_) {
      for (auto &[topic, _] : topics_) {
        auto *config = topic_config(topic);
        if (config->kind == TopicKind::STATE) publish(topic, false);
      }
      next_state_refresh_ = now + config_.timing.state_refresh;
    }
    run_rules(now);
  }

  // ---------------------------------------------------------- inspection --
  NodeId id() const { return config_.node; }
  bool fault() const { return fault_; }
  bool store_failed() const { return store_failed_; }
  // The epoch of the rule copy in flash (0: none). An unelected keeper keeps it for KEEPER_HANDOVER.
  uint32_t persisted_epoch() const { return persisted_epoch_; }
  const std::string &fault_reason() const { return fault_reason_; }
  bool configured() const { return mesh_usable(); }
  bool credential_present() const { return configured_; }
  bool suspended() const { return configured_ && (own_flags_ & SUSPENDED) && !revoked(); }
  bool reset_pending() const { return configured_ && (own_flags_ & RESET_PENDING); }
  uint32_t observed_generation() const { return configured_ ? observed_cert_.generation : 0; }
  uint32_t retained_epoch() const { return has_catalog_ ? catalog_.epoch : 0; }
  bool mesh_usable() const { return configured_ && !fault_ && !own_flags_ && !revoked(); }
  bool command_allowed(uint8_t topic) const {
    auto *t = topic_config(topic);
    return mesh_usable() && t && t->commandable && (!t->foreign || (own_cert_.roles & ROLE_GATEWAY));
  }
  // HA revoked this node: it stops taking part until it is re-enrolled with a
  // newer certificate generation.
  bool revoked() const {
    return configured_ && observed_cert_.revoked();
  }
  uint8_t roles() const { return mesh_usable() ? own_cert_.roles : 0; }
  bool keeper() const {
    return mesh_usable() && std::find(keepers_.begin(), keepers_.end(), config_.node) != keepers_.end();
  }
  const std::vector<NodeId> &keepers() const { return keepers_; }
  // An elected keeper whose election has settled; only these write flash.
  bool holding() const { return keeper() && platform_.now() - keepers_since_ >= KEEPER_SETTLE; }
  uint32_t epoch() const { return mesh_usable() ? retained_epoch() : 0; }
  // Every rule of the catalog is held (and decodes).
  bool complete() const { return mesh_usable() && has_catalog_ && rules_.size() == catalog_.rules.size(); }
  size_t missing_rules() const { return has_catalog_ ? catalog_.rules.size() - rules_.size() : 0; }
  bool executing() const { return mesh_usable() && ready_; }
  uint32_t boot_count() const { return boot_; }
  const PublicKey &public_key() const { return public_; }
  const PublicKey &anchor() const { return anchor_; }
  const Counters &counters() const { return counters_; }
  const NodeConfig &config() const { return config_; }
  bool relay() const { return mesh_usable() && own_cert_.relay_allowed() && config_.relay_willing && !downgraded_; }
  // Local-only downgrade (e.g. low battery). A node can never promote itself
  // above what its HA-signed certificate allows.
  void set_downgraded(bool value) { if (downgraded_ != value) { downgraded_ = value; lsa_dirty_ = true; } }
  // The members this node serves now (linked), each under its HA-given mesh
  // address; announced in the LSA so rules naming an address reach it here.
  // Only a gateway may represent devices, so a node without the role
  // announces nothing.
  void set_hosted(Vec<Hosted> hosted) {
    small_sort(hosted.begin(), hosted.end(), [](const Hosted &a, const Hosted &b) { return a.address < b.address; });
    if (hosted == hosted_) return;
    hosted_ = std::move(hosted);
    lsa_dirty_ = true;
    routes_dirty_ = true;  // Re-resolves the rules' symbols.
  }
  const Vec<Hosted> &hosted() const { return hosted_; }
  // Another reachable gateway announces `address`: the member linked there
  // (or is between the two), see the component's claim rule.
  bool hosted_elsewhere(NodeId address) const {
    for (auto &e : lsas_.entries())
      if (e.lsa.node != config_.node && hosting(e.lsa, address) && claimant(e.lsa.node)) return true;
    return false;
  }
  const Vec<Route> &routes() const { return routes_; }
  const LsaDb &lsas() const { return lsas_; }
  const CertTable &certs() const { return certs_; }
  std::vector<NodeId> neighbours(uint8_t scope) const {
    auto i = link_index(scope);
    return i < 0 ? std::vector<NodeId>{} : links_[i].neighbours.two_way(platform_.now(), config_.timing.hold);
  }
  struct RuleView {
    std::string automation_id;
    RuleDigest digest;
    uint32_t version;
    NodeId elected;  // 0: no candidate is alive.
    bool running;    // Executing here.
    bool armed;      // Running, and every remote node it uses granted it and keyed its inputs.
    // Full runs while it runs here: the event's origin on its source (a member
    // reports its age) to the last command applied on its actuator, on the
    // executor's clock through the mesh clock offsets (from the arrival here
    // while a clock is not synchronised yet); and runs that lost a command.
    uint32_t runs, last_ms, avg_ms, failed;
  };
  // Visits without building a list (the status report); rules() collects them.
  template<class F> void each_rule(F &&f) const {
    if (!mesh_usable()) return;
    for (auto &[digest, held] : rules_) {
      auto runtime = runtimes_.find(digest);
      RunTiming t = runtime == runtimes_.end() ? RunTiming{} : runtime->second.timing;
      f(RuleView{held.spec->automation_id, digest, held.spec->version, held.elected, runtime != runtimes_.end(),
                     armed(digest), t.total.count, t.total.last, t.total.avg(), t.failed});
    }
  }
  Vec<RuleView> rules() const {
    Vec<RuleView> out;
    each_rule([&](const RuleView &v) { out.push_back(v); });
    return out;
  }
  struct ClockView { NodeId peer; bool synced; int64_t offset_ms; uint32_t rtt_ms; uint32_t age_ms; };
  // Pairwise mesh clocks: peer clock - this clock, from the lowest-delay sample.
  // Visits without building a list (the status report); clocks() collects them.
  template<class F> void each_clock(F &&f) const {
    auto now = platform_.now();
    for (auto &[peer, c] : clocks_)
      f(ClockView{peer, clock_valid(peer), c.offset, c.rtt, c.measured ? uint32_t(std::min<uint64_t>(now - c.measured, UINT32_MAX)) : 0});
  }
  Vec<ClockView> clocks() const {
    Vec<ClockView> out;
    each_clock([&](const ClockView &v) { out.push_back(v); });
    return out;
  }
  // Until a rule is armed, a remote change reaches it only as catch-up, which
  // is a baseline rather than a trigger (see matches()).
  bool armed(const RuleDigest &digest) const {
    if (!mesh_usable()) return false;
    auto runtime = runtimes_.find(digest);
    if (runtime == runtimes_.end()) return false;
    for (auto &symbol : runtime->second.spec->symbols) {
      if (symbol.at == config_.node) continue;
      auto sub = subscriptions_.find(symbol.at);
      if (sub == subscriptions_.end() || !sub->second.acked || sub->second.result != SubResult::OK) return false;
      if (!(symbol.access & ACCESS_READ)) continue;
      auto input = inputs_.find(key(symbol.at, symbol.at_topic));
      if (input == inputs_.end() || !input->second.keyed) return false;
    }
    return true;
  }
  struct LeaseView { NodeId executor; size_t rules; bool live; };
  // Visits without building a list (the status report); leases() collects them.
  template<class F> void each_lease(F &&f) const {
    auto now = platform_.now();
    for (auto &[executor, lease] : leases_) f(LeaseView{executor, lease.digests.size(), now < lease.expires});
  }
  Vec<LeaseView> leases() const {
    Vec<LeaseView> out;
    each_lease([&](const LeaseView &v) { out.push_back(v); });
    return out;
  }
  struct SubscriptionView { NodeId peer; size_t rules; bool acked; SubResult result; };
  // Visits without building a list (the status report); subscriptions() collects them.
  template<class F> void each_subscription(F &&f) const {
    for (auto &[peer, sub] : subscriptions_) f(SubscriptionView{peer, sub.digests.size(), sub.acked, sub.result});
  }
  Vec<SubscriptionView> subscriptions() const {
    Vec<SubscriptionView> out;
    each_subscription([&](const SubscriptionView &v) { out.push_back(v); });
    return out;
  }
  std::vector<NodeId> subscribers(uint8_t topic) const { return subscribers_of(topic, Direction::SUBSCRIBE); }
  struct InputView { NodeId publisher; uint8_t topic; bool known, keyed; std::string value; uint64_t seq; };
  // Visits without building a list (the status report); inputs() collects them.
  template<class F> void each_input(F &&f) const {
    for (auto &[k, in] : inputs_) f(InputView{NodeId(k >> 8), uint8_t(k & 0xff), in.known, in.keyed, in.value, in.seq});
  }
  Vec<InputView> inputs() const {
    Vec<InputView> out;
    each_input([&](const InputView &v) { out.push_back(v); });
    return out;
  }
  // Executor-side view of a remote/local input value used by rules.
  bool input(NodeId node, uint8_t topic, std::string &value) const {
    auto it = inputs_.find(key(node, topic));
    if (it == inputs_.end() || !it->second.known) return false;
    value = it->second.value;
    return true;
  }
  bool local(uint8_t topic, std::string &value) const {
    auto it = topics_.find(topic);
    if (it == topics_.end() || !it->second.known) return false;
    value = it->second.value;
    return true;
  }
  size_t pending_commands() const { return commands_.size(); }
  struct DesiredView { NodeId node; uint8_t topic; std::string value; uint32_t age_ms; NodeId stamper; size_t pending; bool held; };
  // Visits without building a list (the status report); desired() collects them.
  template<class F> void each_desired(F &&f) const {
    auto now = int64_t(platform_.now());
    for (auto &[k, d] : desired_)
      f(DesiredView{NodeId(k >> 8), uint8_t(k), d.value, uint32_t(std::max<int64_t>(now - d.at, 0)), d.stamper,
                     d.pending.size(), d.held});
  }
  Vec<DesiredView> desired() const {
    Vec<DesiredView> out;
    each_desired([&](const DesiredView &v) { out.push_back(v); });
    return out;
  }
  bool desired_synced() const { return desired_synced_; }
  // A gateway device (member) reconnected: its next report of `topic` is
  // reconciled with the desired state instead of counting as a write.
  void resync(uint8_t topic) { resync_.insert(topic); }
  // This boot followed power being switched on (a wall switch feeding a bulb),
  // not a crash or an update: the state the light came up in is someone's
  // choice, a write, rather than a restored state for the mesh to override.
  // Set before boot(); a node rebuilt later in the same boot passes false.
  void set_power_on(bool on) { power_on_ = on; }
  bool power_on() const { return power_on_; }
  uint8_t depth() const { return depth_; }  // Calls in progress; never above 1.
  size_t pending_events() const { return events_.size(); }

 private:
  // ------------------------------------------------------------ structures --
  enum class RxEpisode : uint8_t { IDLE, OBSERVING, RELEASED };
  struct RepairObservation {
    uint64_t incarnation{0};
    uint16_t remaining{0}, turns{0};
    RxEpisode state{RxEpisode::IDLE};
  };
  struct Link {
    NeighbourTable neighbours;
    Reassembler reassembler;
    uint64_t next_hello{0}, next_sync{0};
    uint64_t bridge_admitted{0};  // Fixed proposal time; unsigned observations never renew it.
    NodeId sync_cursor{0};  // Last served neighbour; eligible peers rotate by ID.
    NodeId bridge_pending{0};  // One proposal until actual signed reciprocal reachability.
    uint16_t fragment_id{0};
    RepairObservation repair_rx;
  };
  struct TopicState {
    bool known{false};
    bool live{false};  // The current value is a transition from a known earlier value.
    std::string value;
    uint64_t seq{0}, changed{0};
    uint64_t origin{0};  // When it changed at its source: a member's report is backdated by its age.
    // Group key for this topic's subscribers; rotated when one is removed.
    bool keyed{false};
    uint32_t key_id{0};
    SymmetricKey key{};
    std::vector<NodeId> keyed_for;
  };
  struct InputState {
    bool known{false};
    std::string value;
    uint64_t seq{0}, changed{0};
    bool keyed{false};
    uint32_t key_id{0};
    SymmetricKey key{};
    uint64_t next_request{0};
  };
  struct PendingEvent {
    NodeId subscriber; uint8_t topic; uint64_t seq; std::string value; bool live; uint8_t attempts; uint64_t next;
    uint64_t origin;  // Publisher's clock.
  };
  struct PendingCommand {
    NodeId peer; uint8_t topic; uint64_t seq, dedupe; std::string value; RuleDigest rule; uint8_t attempts; uint64_t next;
    uint64_t issued, event;
    uint64_t deadline;  // ACTION rules: not sent after this; 0 = retries only.
  };
  // One entity's desired state. `at` is on this node's clock and may predate
  // its boot; versions travel as ages, so no clock agreement is needed. The
  // stamper and its ID identify one write wherever it is copied.
  struct Desired {
    std::string value;
    int64_t at{0};
    NodeId stamper{0};
    uint32_t id{0};
    std::vector<NodeId> pending;  // Holders still to be told (until they answer).
    uint64_t next{0};
    uint8_t attempts{0};
    bool held{true};  // False: an executor's outgoing copy, dropped once delivered.
    bool kept{false};  // Held for its owner's kept topic, not for a STATE rule.
  };
  // An event's origin on this node's clock; unsynced when the source's clock
  // offset is unknown (the origin is then its arrival here).
  struct Origin { uint64_t at{0}; bool synced{false}; };
  // Offset to one peer's clock (peer - this), NTP-style from TIME_REQ/TIME_RSP:
  // the lowest round trip wins, a fresher candidate replaces it after a while
  // so drift is followed. Invalid after the peer reboots.
  struct Clock {
    int64_t offset{0}, candidate_offset{0};
    uint32_t rtt{0}, candidate_rtt{UINT32_MAX};
    uint64_t measured{0}, next{0}, used{0};
    uint32_t boot{0};
    bool valid{false};
  };
  struct Timing {
    uint32_t count{0}, last{0};
    uint64_t total{0};
    void add(uint64_t ms) {
      last = uint32_t(std::min<uint64_t>(ms, UINT32_MAX));
      ++count;
      total += last;
    }
    // A run that applied more commands later (after a delay) replaces its sample.
    void replace_last(uint64_t ms) {
      if (!count) return add(ms);
      total -= last;
      last = uint32_t(std::min<uint64_t>(ms, UINT32_MAX));
      total += last;
    }
    uint32_t avg() const { return count ? uint32_t(total / count) : 0; }
  };
  struct RunTiming {
    Timing total;
    uint32_t failed{0};
  };
  // The latest triggering event's run, until its commands are applied.
  struct Trace {
    uint64_t event{0}, origin{0}, issued{0}, applied{0};
    uint8_t outstanding{0};
    bool open{false}, recorded{false}, failed{false};
  };
  struct HeldRule {
    std::vector<uint8_t> bytes;
    std::unique_ptr<RuleSpec> spec;  // Stable address: runtimes point at it.
    NodeId elected{0};
  };
  struct Fetch {
    std::vector<uint8_t> data;
    uint16_t total{0};
    NodeId source{0};
    std::vector<NodeId> tried;
    uint8_t attempts{0};
    uint16_t chunk{RULE_CHUNK};  // Shrinks on timeouts: small lossy links lose big parts.
    uint64_t next{0};
  };
  // A publisher's grant to one executor, refreshed by its SUB messages.
  struct Lease {
    Vec<RuleDigest> digests;
    Vec<BindingEntry> entries;
    uint64_t expires{0};
    bool expired{false};
  };
  // An executor's request to one publisher.
  struct Subscription {
    Vec<RuleDigest> digests;
    uint32_t hash{0};
    bool acked{false};
    SubResult result{SubResult::PENDING};
    uint64_t next{0};
    uint64_t drop{0};  // An unanswered unsubscribe is abandoned; the lease lapses anyway.
  };
  // Per-sender anti-replay window over command sequence numbers.
  struct Window { uint32_t boot{0}; uint64_t high{0}, bits{0}; };

  // RAM-only: the Ledger's own state is the record. Mesh trigger IDs are short
  // (MAX_TRIGGER_ID), which keeps each staged Record about 1 KB on 8 KB stacks.
  class RamLedger : public edge_rules::native::Ledger<10, MAX_TRIGGER_ID + 1> {
   protected:
    bool persist(const Record &) override { return true; }
  };
  struct Hold { size_t trigger; uint64_t deadline, event; Origin origin; };
  struct RunTag { uint64_t event{0}; uint32_t step{0}; };
  struct RuleRuntime {
    const RuleSpec *spec{nullptr};
    std::unique_ptr<RamLedger> ledger;
    uint64_t fence{0}, sequence{0};
    Vec<edge_rules::native::Frame> frames;
    Map<uint64_t, RunTag> tags;  // By run ID: the event that started it.
    Vec<Hold> holds;
    RunTiming timing;
    Trace trace;
  };

  class NetContext : public edge_rules::native::Context {
   public:
    NetContext(Node &node, const RuleSpec &rule) : node_(node), rule_(rule) {}
    edge_rules::native::Truth state(const std::string &entity, const std::string &value, bool timed,
                                    uint32_t milliseconds) override {
      using edge_rules::native::Truth;
      auto *symbol = rule_.symbol(entity);
      if (!symbol || !(symbol->access & ACCESS_READ)) return Truth::ERROR;
      std::string current;
      uint64_t changed = 0;
      if (!node_.read_input(*symbol, current, changed)) return Truth::ERROR;  // Missing is never "false".
      if (current != value) return Truth::NO;
      return !timed || node_.platform_.now() >= changed + milliseconds ? Truth::YES : Truth::NO;
    }
    bool service(const edge_rules::native::Program &program, const edge_rules::native::Service &service,
                 uint8_t brightness_pct) override {
      std::string value = service.kind == 0 || service.kind == 2 ? "on" : "off";
      if (brightness_pct) value += ":" + std::to_string(brightness_pct);
      for (auto &selector : service.selectors) {
        if (selector.kind != 0) return false;
        for (auto index : selector.values) {
          auto *symbol = rule_.symbol(program.symbols[index]);
          if (!symbol || !(symbol->access & ACCESS_COMMAND) || !node_.command(rule_, *symbol, value.c_str())) return false;
        }
      }
      return true;
    }

   private:
    Node &node_;
    const RuleSpec &rule_;
  };

  // --------------------------------------------------------------- helpers --
  static uint16_t key(NodeId node, uint8_t topic) { return uint16_t(node) << 8 | topic; }
  static uint64_t mix(uint64_t v) {
    v ^= v >> 33; v *= 0xff51afd7ed558ccdULL; v ^= v >> 33; v *= 0xc4ceb9fe1a85ec53ULL; v ^= v >> 33;
    return v;
  }
  static uint64_t ref_value(const RuleRef &ref) {
    uint64_t v = 0;
    for (auto b : ref) v = v << 8 | b;
    return v;
  }
  static uint32_t digest_hash(const Vec<RuleDigest> &digests) {
    uint32_t h = 2166136261u;
    for (auto &d : digests) for (auto b : d) { h ^= b; h *= 16777619u; }
    return h;
  }
  int link_index(uint8_t scope) const {
    for (size_t i = 0; i < config_.scopes.size(); ++i) if (config_.scopes[i].scope == scope) return int(i);
    return -1;
  }
  const TopicConfig *topic_config(uint8_t topic) const {
    for (auto &t : config_.topics) if (t.id == topic) return &t;
    return nullptr;
  }
  void set_fault(const char *reason) {
    fault_ = true; fault_reason_ = reason;
    quiesce();
  }
  // A rule-store write failed (a full or too-small flash partition): unlike the
  // identity or credentials, the rules are replicated, so the node only stops
  // keeping. Its LSA says so and every node elects the keepers without it; it
  // never acknowledges a bundle it could not persist while it is a keeper.
  void lose_store() {
    if (store_failed_) return;
    store_failed_ = true;
    persisted_epoch_ = 0;
    lsa_dirty_ = true;
    elect_keepers();
  }
  StoreRead load(const char *name, std::vector<uint8_t> &out) {
    std::vector<uint8_t> framed;
    auto read = store_.read(name, framed);
    if (read != StoreRead::OK) return read;
    if (framed.empty()) return StoreRead::MISSING;  // Explicitly cleared record.
    if (framed.size() < 32 || (!std::strcmp(name, "credentials") && framed.size() > OWN_RECORD_CAP))
      return StoreRead::ERROR;
    auto digest = crypto_.sha256(framed.data(), framed.size() - 32);
    if (!std::equal(digest.begin(), digest.end(), framed.end() - 32)) return StoreRead::ERROR;
    out.assign(framed.begin(), framed.end() - 32);
    return StoreRead::OK;
  }
  bool save(const char *name, const std::vector<uint8_t> &data) {
    if (data.empty()) return store_.write(name, {});
    std::vector<uint8_t> framed = data;
    auto digest = crypto_.sha256(data.data(), data.size());
    framed.insert(framed.end(), digest.begin(), digest.end());
    return store_.write(name, framed);
  }
  static constexpr uint8_t SUSPENDED = 1, RESET_PENDING = 2;
  static constexpr size_t OWN_BODY = 4 + PUBLIC_KEY + 2 * CERT_SIZE + 1, OWN_RECORD_CAP = 320;
  static_assert(OWN_BODY == 249 && OWN_BODY + 32 <= OWN_RECORD_CAP, "bounded ENK2");
  bool save_credentials(const PublicKey &anchor, const Cert &installed, const Cert &observed, uint8_t flags) {
    // One exact-reserved framed buffer, one atomic Store key (no separate floor).
    std::vector<uint8_t> out;
    out.reserve(OWN_BODY + 32);
    Writer w(out, OWN_BODY + 32);
    w.raw(reinterpret_cast<const uint8_t *>("ENK2"), 4); w.bytes(anchor);
    for (auto *cert : {&installed, &observed}) {
      auto bytes = encode_cert(*cert); w.raw(bytes.data(), bytes.size());
    }
    w.u8(flags);
    if (!w.good() || out.size() != OWN_BODY) return false;
    auto digest = crypto_.sha256(out.data(), out.size()); w.bytes(digest);
    return out.size() == OWN_BODY + 32 && out.size() <= OWN_RECORD_CAP && store_.write("credentials", out);
  }
  bool restore_credentials(const std::vector<uint8_t> &record) {
    if (record.size() > OWN_RECORD_CAP - 32) return false;
    Reader r(record.data(), record.size());
    uint8_t magic[4];
    if (!r.raw(magic, 4)) return false;
    bool legacy = !std::memcmp(magic, "ENK1", 4);
    if (!legacy && std::memcmp(magic, "ENK2", 4)) return false;
    if (record.size() != (legacy ? 4 + PUBLIC_KEY + CERT_SIZE : OWN_BODY)) return false;
    auto anchor = r.bytes<PUBLIC_KEY>();
    Cert installed, observed;
    if (!decode_cert(r.cursor(), CERT_SIZE, installed)) return false;
    uint8_t skip[CERT_SIZE]; r.raw(skip, CERT_SIZE);
    observed = installed;
    uint8_t flags = 0;
    if (!legacy) {
      if (!decode_cert(r.cursor(), CERT_SIZE, observed)) return false;
      r.raw(skip, CERT_SIZE); flags = r.u8();
    }
    if (!r.complete() || (requested_node_ && installed.node != requested_node_) || installed.key != public_ ||
        installed.node != observed.node || !verify_cert(crypto_, anchor, installed) ||
        !verify_cert(crypto_, anchor, observed) || observed.generation < installed.generation ||
        (flags != 0 && flags != SUSPENDED && flags != RESET_PENDING)) return false;
    if (flags == SUSPENDED) {
      if (observed.generation <= installed.generation) return false;
    } else if (!(installed == observed) || (flags == RESET_PENDING && installed.revoked())) return false;
    anchor_ = anchor; own_cert_ = installed; observed_cert_ = observed;
    configured_ = true; config_.node = installed.node; own_flags_ = flags; credentials_legacy_ = legacy;
    certs_.clear();
    if (certs_.accept(crypto_, anchor_, observed) != Accept::NEW) return false;
    if (!mesh_usable()) quiesce();
    return true;
  }
  // Full own-authority cancellation. Never use for a remote READ-only change.
  void quiesce() {
    stop_rules();
    pending_locals_.clear(); events_.clear(); fetches_.clear(); leases_.clear(); subscriptions_.clear();
    inputs_.clear(); wanted_.clear(); clocks_.clear(); pair_keys_.clear(); wanted_keys_.clear();
    windows_.clear(); latest_command_.clear(); desired_.clear(); reconcile_.clear(); resync_.clear();
    desired_synced_ = false; pending_lsas_.clear(); heard_epochs_.clear();
    routes_.clear(); views_.clear(); keepers_.clear(); hosted_.clear();
    lsas_.clear(); has_lsa_ = false;
    for (auto &link : links_) {
      link.neighbours = {}; link.reassembler = {}; link.next_hello = link.next_sync = 0;
      link.bridge_pending = 0; link.bridge_admitted = 0;
      link.repair_rx = {};
    }
    for (auto &[_, state] : topics_) { state.keyed = false; state.keyed_for.clear(); state.live = false; }
    for (auto &[_, held] : rules_) held.elected = 0;
    platform_.mesh_quiesced();
  }
  bool finish_reset() {
    // Valid pending record alone authorizes this idempotent boot-time completion.
    quiesce();
    if (!save("rules", {}) || !save("revocations", {})) {
      set_fault("trust reset failed"); return false;
    }
    clear_rules(); certs_.clear();
    if (!save_credentials(anchor_, own_cert_, observed_cert_, 0)) {
      set_fault("credentials not persisted"); return false;
    }
    own_flags_ = 0; credentials_legacy_ = false;
    certs_.accept(crypto_, anchor_, observed_cert_);
    return true;
  }
  // Accept a flooded or injected certificate. A change to the set of revoked
  // nodes is persisted before it takes effect anywhere else.
  Accept accept_cert(const Cert &cert) {
    auto *previous = certs_.find(cert.node);
    if (cert.node == config_.node) {
      if (cert.generation < observed_cert_.generation) return Accept::STALE;
      if (cert.generation == observed_cert_.generation)
        return cert == observed_cert_ ? Accept::SAME : Accept::CONFLICT;
      if (!verify_cert(crypto_, anchor_, cert)) return Accept::INVALID;
      if (mesh_usable() && cert.key == public_ && !cert.revoked()) {
        auto result = install_credentials(anchor_, encode_cert(cert));
        return result == Install::OK ? Accept::NEW : Accept::INVALID;
      }
      // Verified supersession, genuine revocation, or observation while inactive.
      // Never install an unowned key, nor let mesh observation implicitly resume.
      own_flags_ = SUSPENDED;
      quiesce();
      if (!save_credentials(anchor_, own_cert_, cert, SUSPENDED)) {
        set_fault("credentials not persisted"); return Accept::INVALID;
      }
      observed_cert_ = cert; credentials_legacy_ = false;
      certs_.accept(crypto_, anchor_, cert);
      return Accept::NEW;
    }
    bool was_revoked = previous && previous->revoked();
    bool key_changed = previous && previous->key != cert.key;
    auto result = certs_.accept(crypto_, anchor_, cert);
    if (result != Accept::NEW) return result;
    if ((cert.revoked() || was_revoked) && !persist_revocations()) {
      set_fault("revocations not persisted");
      return result;
    }
    certificate_changed(cert.node, key_changed);
    return result;
  }
  // No old topology/election/session cache may escape the certificate entry
  // point, including before the next loop or replacement LSA. Rejected certs
  // never get here. Same-key renewals retain applicable verified LSAs.
  void certificate_changed(NodeId node, bool key_changed, bool gateway_lost = false) {
    lsas_.expire(certs_, platform_.now(), config_.timing.lsa_lifetime);
    pending_lsas_.erase(std::remove_if(pending_lsas_.begin(), pending_lsas_.end(),
                                     [&](const PendingLsa &p) { return p.lsa.node == node; }), pending_lsas_.end());
    pair_keys_.erase(node);
    wanted_keys_.erase(std::remove(wanted_keys_.begin(), wanted_keys_.end(), node), wanted_keys_.end());
    want_key(node);
    if (key_changed || !certs_.usable(node)) {
      // Leases/group keys and sequence windows belong to an identity, not just
      // its numeric address. A replacement may legitimately start at boot 1.
      leases_.erase(node);
      windows_.erase(node);
      clocks_.erase(node);
      for (auto it = latest_command_.begin(); it != latest_command_.end();)
        it = it->first.first == node ? latest_command_.erase(it) : std::next(it);
      for (auto it = inputs_.begin(); it != inputs_.end();)
        it = (it->first >> 8) == node ? inputs_.erase(it) : std::next(it);
      for (auto &[digest, held] : rules_) {
        bool command_authority = false;
        for (auto &symbol : held.spec->symbols)
          command_authority |= symbol.at == node && (symbol.access & ACCESS_COMMAND);
        if (command_authority) { stop_runtime(digest); continue; }
        auto runtime = runtimes_.find(digest);
        if (runtime == runtimes_.end()) continue;
        for (auto &symbol : held.spec->symbols)
          if (symbol.at == node && (symbol.access & ACCESS_READ)) { runtime->second.holds.clear(); break; }
      }
      // Rotate before peer_rebooted removes the old keyed_for evidence.
      subscribers_changed();
      peer_rebooted(node);
      events_.erase(std::remove_if(events_.begin(), events_.end(),
                                   [&](const PendingEvent &e) { return e.subscriber == node; }), events_.end());
    }
    revalidate_leases();  // Current RELAY eligibility, including remote open-rule grants.
    if (gateway_lost) {
      // Cancel queued member/foreign work at the actual adapter as well.
      platform_.mesh_quiesced();
      for (auto &[digest, held] : rules_)
        for (auto &symbol : held.spec->symbols) {
          auto *t = symbol.at == config_.node ? topic_config(symbol.at_topic) : nullptr;
          if (t && t->foreign && (symbol.access & ACCESS_COMMAND)) { stop_runtime(digest); break; }
        }
    }
    recompute();  // Also clears views_, re-resolves gateways and elects keepers/executors.
  }
  bool persist_revocations() {
    std::vector<uint8_t> out;
    Writer w(out);
    w.raw(reinterpret_cast<const uint8_t *>("ENV1"), 4);
    uint8_t count = 0;
    for (size_t i = 0; i < certs_.size(); ++i)
      count += certs_.at(i).node != config_.node && certs_.at(i).revoked();
    w.u8(count);
    for (size_t i = 0; i < certs_.size(); ++i) {
      if (certs_.at(i).node == config_.node || !certs_.at(i).revoked()) continue;
      auto encoded = encode_cert(certs_.at(i));
      w.raw(encoded.data(), encoded.size());
    }
    return w.good() && save("revocations", count ? out : std::vector<uint8_t>{});
  }
  bool restore_revocations(const std::vector<uint8_t> &record) {
    if (!configured_) return false;
    Reader r(record.data(), record.size());
    uint8_t magic[4];
    if (!r.raw(magic, 4) || std::memcmp(magic, "ENV1", 4)) return false;
    auto count = r.u8();
    if (!count || count > MAX_NODES || r.remaining() != size_t(count) * CERT_SIZE) return false;
    Set<NodeId> seen;
    for (size_t i = 0; i < count; ++i) {
      Cert cert;
      if (!decode_cert(r.cursor(), CERT_SIZE, cert) || !cert.revoked() ||
          !verify_cert(crypto_, anchor_, cert) || !seen.insert(cert.node)) return false;
      uint8_t skip[CERT_SIZE]; r.raw(skip, CERT_SIZE);
      if (cert.node == config_.node) {
        if (cert.generation == observed_cert_.generation && !(cert == observed_cert_)) return false;
        if (cert.generation > observed_cert_.generation) {
          observed_cert_ = cert; own_flags_ = SUSPENDED; credentials_legacy_ = true;
          certs_.accept(crypto_, anchor_, cert);
        }
        // A verified superseded own ENV is not a second authority or corruption.
      } else if (certs_.accept(crypto_, anchor_, cert) != Accept::NEW) return false;
    }
    return r.complete();
  }

  // ---------------------------------------------------------- rule memory --
  bool restore_rules(const std::vector<uint8_t> &record) {
    Bundle bundle;
    if (!configured_ || !decode_bundle(record.data(), record.size(), bundle) ||
        !verify_catalog(crypto_, anchor_, bundle.catalog) || bundle.rules.size() != bundle.catalog.rules.size())
      return false;
    accept_catalog(bundle.catalog);
    for (auto &rule : bundle.rules) {
      auto digest = rule_digest(crypto_, rule.data(), rule.size());
      if (!catalog_.contains(digest) || rules_.count(digest) || !add_rule(digest, rule)) return false;
    }
    persisted_epoch_ = catalog_.epoch;
    return true;
  }
  void clear_rules() {
    stop_rules();
    rules_.clear(); broken_.clear(); fetches_.clear(); leases_.clear(); subscriptions_.clear(); wanted_.clear();
    catalog_ = {}; has_catalog_ = false; persisted_epoch_ = 0;
  }
  // Adopt a newer verified catalog: rules it no longer lists are forgotten (their
  // runs and commands cancelled); missing ones are fetched by service_fetches.
  void accept_catalog(const Catalog &catalog) {
    catalog_ = catalog; has_catalog_ = true;
    for (auto it = rules_.begin(); it != rules_.end();) {
      if (catalog_.contains(it->first)) { ++it; continue; }
      stop_runtime(it->first);
      it = rules_.erase(it);
    }
    for (auto it = broken_.begin(); it != broken_.end();) it = catalog_.contains(*it) ? std::next(it) : broken_.erase(it);
    for (auto it = fetches_.begin(); it != fetches_.end();)
      it = catalog_.contains(it->first) ? std::next(it) : fetches_.erase(it);
    revalidate_leases();
  }
  // A rule listed in the verified catalog. Its bytes hash to a listed digest, so
  // it is authentic; one that still fails validation is marked broken and never
  // fetched again under this catalog.
  bool add_rule(const RuleDigest &digest, const std::vector<uint8_t> &bytes) {
    size_t used = bytes.size();
    for (auto &[_, held] : rules_) used += held.bytes.size();
    auto spec = std::make_unique<RuleSpec>();
    if (used > MAX_RULE_MEMORY || !catalog_.contains(digest) ||
        !decode_rule(crypto_, bytes.data(), bytes.size(), *spec) || spec->digest != digest) {
      broken_.insert(digest);
      ++counters_.rule_errors;
      return false;
    }
    auto &held = rules_[digest];
    held.bytes = bytes;
    held.spec = std::move(spec);
    return true;
  }
  // Keepers persist the complete set whenever it changes; a partial set never
  // replaces the previous complete one, so a power cut mid-update is harmless.
  // force: persist although the keeper election has not settled yet.
  bool persist_rules(bool force = false) {
    if (!mesh_usable()) return false;
    // A former keeper keeps its copy current until it is dropped (service_keepers).
    if ((!force && !holding() && !persisted_epoch_) || !complete() || persisted_epoch_ == catalog_.epoch) return true;
    if (store_failed_) return false;
    Vec<const std::vector<uint8_t> *> list;
    for (auto &digest : catalog_.rules) list.push_back(&rules_.at(digest).bytes);
    std::vector<uint8_t> out;
    if (!encode_bundle(catalog_, list, out) || !save("rules", out)) {
      lose_store();
      return false;
    }
    persisted_epoch_ = catalog_.epoch;
    return true;
  }
  void request_catalog(NodeId peer) {
    auto now = platform_.now();
    if (now < next_catalog_request_) return;
    if (send_secure(peer, Inner::CAT_REQ, {})) next_catalog_request_ = now + config_.timing.retry * 2;
  }
  void on_catalog_request(NodeId src, Reader &in) {
    if (!in.complete()) { ++counters_.rejected; return; }
    std::vector<uint8_t> bytes;
    if (has_catalog_ && encode_catalog(catalog_, bytes)) send_secure(src, Inner::CAT, bytes);
  }
  void on_catalog(const uint8_t *data, size_t size) {
    Catalog catalog;
    if (!decode_catalog(data, size, catalog)) { ++counters_.rejected; return; }
    if (has_catalog_ && catalog.epoch <= catalog_.epoch) return;  // Before the costly verify.
    if (!verify_catalog(crypto_, anchor_, catalog)) { ++counters_.rejected; return; }
    accept_catalog(catalog);
    persist_rules();  // Only an empty catalog is complete at once; a failure only ends keeping.
    reconcile();
  }
  // Pull missing rules, a bounded number at a time, from neighbours that already
  // advertise this epoch, then from any reachable node.
  void service_fetches(uint64_t now) {
    if (!has_catalog_) return;
    for (auto &digest : catalog_.rules) {
      if (rules_.count(digest) || broken_.count(digest)) continue;
      auto it = fetches_.find(digest);
      if (it == fetches_.end()) {
        if (fetches_.size() >= MAX_FETCHES) continue;
        it = fetches_.emplace(digest, Fetch{}).first;
      }
      auto &fetch = it->second;
      if (now < fetch.next) continue;
      if (!fetch.source || fetch.attempts >= 3) {
        // Rules are content-addressed: another source continues at the same
        // offset, and the digest is checked once the rule is whole.
        fetch.attempts = 0;
        fetch.source = next_source(fetch.tried, now);
        if (!fetch.source) {
          fetch.tried.clear();
          fetch.next = now + config_.timing.sync_interval;
          continue;
        }
        fetch.tried.push_back(fetch.source);
        fetch.chunk = std::min(fetch.chunk, first_chunk(fetch.source));
      } else if (fetch.attempts) {
        fetch.chunk = uint16_t(std::max<size_t>(MIN_RULE_CHUNK, fetch.chunk / 2));
      }
      ++fetch.attempts;
      fetch.next = now + config_.timing.retry * 2;
      request_part(fetch.source, digest, uint16_t(fetch.data.size()), fetch.chunk);
    }
  }
  NodeId next_source(const std::vector<NodeId> &tried, uint64_t now) const {
    auto untried = [&](NodeId n) { return std::find(tried.begin(), tried.end(), n) == tried.end(); };
    for (auto &[node, heard] : heard_epochs_)
      if (heard.epoch == catalog_.epoch && now <= heard.seen + config_.timing.hold && untried(node) && lsas_.find(node))
        return node;
    for (auto &route : routes_)
      if (untried(route.destination) && lsas_.find(route.destination)) return route.destination;
    return 0;
  }
  // About four link frames on the first hop; later hops may be smaller still.
  uint16_t first_chunk(NodeId source) const {
    auto *route = find_route(routes_, source);
    auto index = route ? link_index(route->scope) : -1;
    size_t mtu = index < 0 ? MAX_MTU : config_.scopes[index].mtu;
    return uint16_t(std::clamp<size_t>(mtu * 4, MIN_RULE_CHUNK, RULE_CHUNK));
  }
  void request_part(NodeId source, const RuleDigest &digest, uint16_t offset, uint16_t chunk) {
    std::vector<uint8_t> inner;
    Writer w(inner);
    w.bytes(digest); w.u16(offset); w.u16(chunk);
    send_secure(source, Inner::RULE_REQ, inner);
  }
  void on_rule_request(NodeId src, Reader &in) {
    auto digest = in.bytes<16>();
    auto offset = in.u16();
    auto chunk = in.u16();
    if (!in.complete() || !chunk) { ++counters_.rejected; return; }
    auto it = rules_.find(digest);
    std::vector<uint8_t> inner;
    Writer w(inner);
    w.bytes(digest);
    if (it == rules_.end() || offset >= it->second.bytes.size()) {
      w.u16(0); w.u16(offset); w.u16(0);  // Not here: the requester tries another source.
    } else {
      auto &bytes = it->second.bytes;
      size_t length = std::min({RULE_CHUNK, size_t(chunk), bytes.size() - offset});
      w.u16(uint16_t(bytes.size())); w.u16(offset); w.u16(uint16_t(length));
      w.raw(bytes.data() + offset, length);
    }
    send_secure(src, Inner::RULE_PART, inner);
  }
  void on_rule_part(NodeId src, Reader &in) {
    auto digest = in.bytes<16>();
    auto total = in.u16();
    auto offset = in.u16();
    auto length = in.u16();
    std::vector<uint8_t> chunk(length);
    if (length > RULE_CHUNK || !in.raw(chunk.data(), length) || !in.complete()) { ++counters_.rejected; return; }
    auto it = fetches_.find(digest);
    if (it == fetches_.end() || it->second.source != src) return;
    auto &fetch = it->second;
    auto now = platform_.now();
    if (!total || total > MAX_RULE_BYTES || offset != fetch.data.size() || (fetch.total && total != fetch.total) ||
        !length || offset + length > total) {
      fetch.source = 0; fetch.next = now;  // Next source.
      return;
    }
    fetch.data.insert(fetch.data.end(), chunk.begin(), chunk.end());
    fetch.total = total; fetch.attempts = 0;
    if (fetch.data.size() < total) {
      fetch.next = now + config_.timing.retry * 2;
      request_part(src, digest, uint16_t(fetch.data.size()), fetch.chunk);
      return;
    }
    auto bytes = std::move(fetch.data);
    fetches_.erase(it);
    if (rule_digest(crypto_, bytes.data(), bytes.size()) != digest) { ++counters_.rejected; return; }
    if (!add_rule(digest, bytes)) return;
    ++counters_.rules_fetched;
    persist_rules();
    reconcile();
  }

  // ------------------------------------------------------------- election --
  bool ready(uint64_t now) const {
    if (now < boot_at_ + config_.timing.quiet) return false;
    for (auto &[node, heard] : heard_epochs_)
      if (heard.epoch > epoch() && now <= heard.seen + config_.timing.hold) return false;
    return true;
  }
  // The mesh, not HA, decides where a rule runs: among the live candidates (this
  // node unless revoked, or one with a usable certificate, current link state and
  // a route), the one with the shortest critical path from the link-state
  // database: trigger -> executor, then executor -> farthest actuator. Ties keep
  // HA's signed order (actuator owners first). Every node with the same
  // database elects the same one; a split view only runs a rule twice, which
  // actuators deduplicate.
  NodeId elect(const RuleSpec &rule) {
    NodeId best = 0;
    uint64_t best_cost = UINT64_MAX;
    auto consider = [&](NodeId candidate) {
      bool live = candidate == config_.node ? !revoked()
                                             : certs_.usable(candidate) && lsas_.find(candidate) &&
                                                   find_route(routes_, candidate);
      if (!live || (rule.open() && !willing(candidate))) return;
      // Links are symmetric, so both directions are costed from the symbol's
      // node: one Dijkstra per node the rule uses, whatever the candidates.
      uint64_t inbound = 0, outbound = 0;
      for (auto &symbol : rule.symbols) {
        bool trigger = false;
        for (auto &t : rule.triggers) trigger |= t.entity == symbol.entity;
        if (trigger) inbound = std::max(inbound, path_cost(symbol.at, candidate));
        if (symbol.access & ACCESS_COMMAND) outbound = std::max(outbound, path_cost(symbol.at, candidate));
      }
      if (inbound + outbound < best_cost) { best = candidate; best_cost = inbound + outbound; }
    };
    if (!rule.open()) {
      for (auto candidate : rule.candidates) consider(candidate);
      return best;
    }
    // In node-ID order, so ties go to the lowest ID on every node.
    std::vector<NodeId> nodes{config_.node};
    for (auto &e : lsas_.entries()) if (e.lsa.node != config_.node) nodes.push_back(e.lsa.node);
    small_sort(nodes.begin(), nodes.end());
    for (auto n : nodes) consider(n);
    return best;
  }
  // A node that relays (and so is always powered): a candidate of open rules.
  bool willing(NodeId node) const {
    if (node == config_.node) return relay();
    auto *lsa = lsas_.find(node);
    auto *cert = certs_.usable(node);
    return lsa && lsa->relay && cert && cert->relay_allowed();
  }
  // Link-state cost from one node to another as `from` routes (its own Dijkstra
  // over the shared database); unreachable costs more than any real path.
  uint64_t path_cost(NodeId from, NodeId to) {
    constexpr uint64_t UNREACHABLE = uint64_t(1) << 32;
    if (from == to) return 0;
    auto it = views_.find(from);
    if (it == views_.end()) {
      const Lsa *lsa = from == config_.node ? (has_lsa_ ? &own_lsa_ : nullptr) : lsas_.find(from);
      it = views_.emplace(from, lsa ? compute_routes(*lsa, lsas_, has_lsa_ ? &own_lsa_ : nullptr, &certs_)
                                    : Vec<Route>{}).first;
    }
    auto *route = find_route(it->second, to);
    return route ? route->cost : UNREACHABLE;
  }
  // Where every symbol of every held rule is now. A member's address goes to
  // the lowest-ID reachable gateway announcing it (one, unless the member is
  // just moving); with none, it stays at the address, which no route reaches.
  // An address that is a node's certificate is that node, whatever is announced.
  static const Hosted *hosting(const Lsa &lsa, NodeId address) {
    for (auto &h : lsa.hosted) if (h.address == address) return &h;
    return nullptr;
  }
  bool claimant(NodeId node) const {
    auto *cert = certs_.usable(node);
    return cert && (cert->roles & ROLE_GATEWAY) && find_route(routes_, node);
  }
  bool resolve_symbols() {
    bool changed = false;
    for (auto &[digest, held] : rules_) {
      bool rule_moved = false;
      for (auto &symbol : held.spec->symbols) {
        NodeId at = symbol.node;
        uint8_t topic = symbol.topic;
        if (!certs_.find(symbol.node)) {
          const Hosted *best = nullptr;
          NodeId best_node = 0;
          if (own_cert_.roles & ROLE_GATEWAY)
            for (auto &h : hosted_) if (h.address == symbol.node) { best = &h; best_node = config_.node; }
          for (auto &e : lsas_.entries()) {
            auto *h = hosting(e.lsa, symbol.node);
            if (h && e.lsa.node != config_.node && (!best || e.lsa.node < best_node) && claimant(e.lsa.node)) {
              best = h; best_node = e.lsa.node;
            }
          }
          if (best && symbol.topic <= best->count) { at = best_node; topic = uint8_t(best->base + symbol.topic - 1); }
        }
        if (symbol.at != at || symbol.at_topic != topic) {
          symbol.at = at; symbol.at_topic = topic; rule_moved = true;
        }
      }
      // Even if the executor stays elected, a run/hold begun against the old
      // location must not resume against the new one. As with rule replacement,
      // cancel its frames, hold timers and command retries before restarting.
      if (rule_moved) { stop_runtime(digest); changed = true; }
    }
    return changed;
  }
  void reconcile() {
    bool moved = resolve_symbols();
    auto now = platform_.now();
    if (!mesh_usable()) { quiesce(); return; }
    ready_ = ready(now);
    for (auto &[digest, held] : rules_) {
      held.elected = elect(*held.spec);
      bool run = ready_ && held.elected == config_.node;
      if (!run) stop_runtime(digest);
      else if (!runtimes_.count(digest)) start_runtime(digest, *held.spec);
    }
    // Rules changed: what no STATE rule commands any more is nobody's desire,
    // unless its owner keeps that topic.
    for (auto it = desired_.begin(); it != desired_.end();) {
      NodeId owner = NodeId(it->first >> 8);
      uint8_t topic = uint8_t(it->first);
      auto &d = it->second;
      if (managed(owner, topic) || d.kept) { ++it; continue; }
      if (owner == config_.node && kept(topic)) {
        d.kept = true;  // Now held for the topic itself: the keepers learn it is kept.
        d.pending.clear();
        for (auto p : keeper_peers()) d.pending.push_back(p);
        d.next = 0; d.attempts = 0;
        ++it;
        continue;
      }
      it = desired_.erase(it);
    }
    rebuild_subscriptions();
    if (moved) revalidate_leases();  // A member moved here or away.
  }
  void start_runtime(const RuleDigest &digest, const RuleSpec &rule) {
    RuleRuntime runtime;
    runtime.spec = &rule;
    runtime.ledger = std::make_unique<RamLedger>();
    runtime.ledger->boot({});
    runtime.fence = (uint64_t(boot_) << 32) | ++fences_;
    auto &program = rule.program;
    if (runtime.ledger->bind(runtime.fence, program.mode, program.max_runs, true) != edge_rules::native::Result::OK) {
      ++counters_.rule_errors; return;
    }
    runtimes_.emplace(digest, std::move(runtime));
  }
  // Cancels the rule's runs, hold timers and command retries.
  void stop_runtime(const RuleDigest &digest) {
    if (!runtimes_.erase(digest)) return;
    commands_.erase(std::remove_if(commands_.begin(), commands_.end(),
                                   [&](const PendingCommand &c) { return c.rule == digest; }), commands_.end());
  }
  void stop_rules() {
    runtimes_.clear();
    commands_.clear();
    ready_ = false;
  }
  // The executor side: one subscription per publisher, listing the rules that
  // run here and reference it. Dropped rules are unsubscribed with an empty list.
  void rebuild_subscriptions() {
    Map<NodeId, Vec<RuleDigest>> want;
    wanted_.clear();
    for (auto &[digest, runtime] : runtimes_) {
      for (auto &symbol : runtime.spec->symbols) {
        // An unresolved member address is no node: nothing to subscribe to
        // (the rule stays unarmed until a gateway announces the member).
        if (symbol.at == config_.node || !certs_.find(symbol.at)) continue;
        auto &list = want[symbol.at];
        if (list.empty() || list.back() != digest) list.push_back(digest);
        if (symbol.access & ACCESS_READ) wanted_[key(symbol.at, symbol.at_topic)] = symbol.kind;
      }
    }
    for (auto it = subscriptions_.begin(); it != subscriptions_.end();)
      it = want.count(it->first) || certs_.find(it->first) ? std::next(it) : subscriptions_.erase(it);
    for (auto &[peer, sub] : subscriptions_)
      if (!want.count(peer) && !sub.drop) {
        sub = {};
        sub.hash = digest_hash({});
        sub.drop = platform_.now() + config_.timing.lease;
      }
    for (auto &[peer, list] : want) {
      auto found = subscriptions_.find(peer);
      if (found != subscriptions_.end() && found->second.digests == list) continue;
      auto &sub = subscriptions_[peer];
      sub = {};
      sub.digests = list; sub.hash = digest_hash(list);
    }
    for (auto it = inputs_.begin(); it != inputs_.end();)
      it = wanted_.count(it->first) ? std::next(it) : inputs_.erase(it);
  }
  void service_subscriptions(uint64_t now) {
    for (auto it = subscriptions_.begin(); it != subscriptions_.end();) {
      auto peer = it->first;
      auto &sub = it->second;
      if (sub.drop && now >= sub.drop) { it = subscriptions_.erase(it); continue; }
      ++it;
      if (now < sub.next) continue;
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u32(epoch()); w.u8(uint8_t(sub.digests.size()));
      for (auto &d : sub.digests) w.bytes(d);
      bool sent = w.good() && send_secure(peer, Inner::SUB, inner);
      sub.next = now + (sent && sub.acked ? config_.timing.sub_refresh : config_.timing.retry);
    }
  }
  void on_sub_ack(NodeId src, Reader &in) {
    auto their_epoch = in.u32();
    auto result = in.u8();
    auto hash = in.u32();
    if (!in.complete() || result > 2) { ++counters_.rejected; return; }
    auto it = subscriptions_.find(src);
    if (it == subscriptions_.end() || it->second.hash != hash) return;  // Answer to an older request.
    auto &sub = it->second;
    auto now = platform_.now();
    sub.result = SubResult(result);
    if (sub.digests.empty() && sub.result == SubResult::OK) { subscriptions_.erase(it); return; }
    if (sub.result == SubResult::OK) {
      if (!sub.acked) sub.next = now + config_.timing.sub_refresh;
      sub.acked = true;
      return;
    }
    sub.acked = false;
    if (their_epoch > epoch()) request_catalog(src);
    sub.next = now + (sub.result == SubResult::PENDING ? config_.timing.retry * 2 : config_.timing.sub_refresh);
  }

  // ------------------------------------------------- leases (publisher) ----
  // The executor may use this node's topics only as the rule itself says, only
  // if it is one of the rule's candidates, and only as this node's own topic
  // configuration and certificate allow.
  bool grantable(NodeId executor, const RuleSpec &rule) const {
    if (!rule.candidate(executor) || (rule.open() && !willing(executor)) || !rule.references(config_.node))
      return false;
    for (auto &symbol : rule.symbols) {
      if (symbol.at != config_.node) continue;
      auto *t = topic_config(symbol.at_topic);
      if (!t || t->entity != symbol.key || t->kind != symbol.kind) return false;
      if (t->foreign && !(own_cert_.roles & ROLE_GATEWAY)) return false;
      if ((symbol.access & ACCESS_READ) && !t->readable) return false;
      if ((symbol.access & ACCESS_COMMAND) && !t->commandable) return false;
    }
    return true;
  }
  SubResult grant(NodeId executor, const Vec<RuleDigest> &digests, Lease &lease) const {
    auto result = SubResult::OK;
    for (auto &digest : digests) {
      auto it = rules_.find(digest);
      if (it == rules_.end()) {
        // Listed but not fetched yet: it will be. Unknown: maybe a newer catalog.
        if (result == SubResult::OK) result = SubResult::PENDING;
        continue;
      }
      auto &rule = *it->second.spec;
      if (!grantable(executor, rule) || !entries_consistent(lease.entries, rule, config_.node)) {
        result = SubResult::REFUSED;
        continue;
      }
      lease.digests.push_back(digest);
      rule_entries(rule, config_.node, lease.entries);
    }
    return result;
  }
  void on_sub(NodeId src, Reader &in) {
    auto their_epoch = in.u32();
    auto count = in.u8();
    Vec<RuleDigest> digests;
    for (size_t i = 0; i < count && in.good() && count <= MAX_MESH_RULES; ++i) digests.push_back(in.bytes<16>());
    if (count > MAX_MESH_RULES || !in.complete() || !std::is_sorted(digests.begin(), digests.end()) ||
        std::adjacent_find(digests.begin(), digests.end()) != digests.end()) { ++counters_.rejected; return; }
    if (their_epoch > epoch()) request_catalog(src);
    Lease lease;
    auto result = digests.empty() ? SubResult::OK : grant(src, digests, lease);
    if (result == SubResult::PENDING && their_epoch < epoch()) result = SubResult::REFUSED;  // Stale executor.
    if (result == SubResult::REFUSED) ++counters_.subscriptions_refused;
    auto it = leases_.find(src);
    bool changed = it == leases_.end() ? !lease.digests.empty()
                                       : it->second.digests != lease.digests || it->second.expired;
    if (lease.digests.empty()) {
      if (it != leases_.end()) leases_.erase(it);
    } else {
      lease.expires = platform_.now() + config_.timing.lease;
      leases_[src] = std::move(lease);
    }
    if (changed) subscribers_changed();
    std::vector<uint8_t> ack;
    Writer w(ack);
    w.u32(epoch()); w.u8(uint8_t(result)); w.u32(digest_hash(digests));
    send_secure(src, Inner::SUB_ACK, ack);
  }
  // Re-derive every lease after the catalog or this node's certificate changed.
  void revalidate_leases() {
    bool changed = false;
    for (auto it = leases_.begin(); it != leases_.end();) {
      Lease fresh;
      grant(it->first, it->second.digests, fresh);
      if (fresh.digests != it->second.digests) changed = true;
      if (fresh.digests.empty()) { it = leases_.erase(it); continue; }
      fresh.expires = it->second.expires; fresh.expired = it->second.expired;
      it->second = std::move(fresh);
      ++it;
    }
    if (changed) subscribers_changed();
  }
  void expire_leases(uint64_t now) {
    bool changed = false;
    for (auto &[_, lease] : leases_) {
      bool live = now < lease.expires;
      if (!live && !lease.expired) { lease.expired = true; changed = true; }
      if (live && lease.expired) { lease.expired = false; changed = true; }
    }
    if (changed) subscribers_changed();
  }
  std::vector<NodeId> subscribers_of(uint8_t topic, Direction direction) const {
    std::vector<NodeId> out;
    auto now = platform_.now();
    for (auto &[executor, lease] : leases_) {
      if (now >= lease.expires || !certs_.usable(executor)) continue;  // Lapsed lease or revoked executor.
      for (auto &e : lease.entries)
        if (e.direction == direction && e.topic == topic) { out.push_back(executor); break; }
    }
    return out;
  }
  // Rotate a topic's group key whenever someone lost access; new subscribers
  // just receive the current key.
  void subscribers_changed() {
    for (auto &[topic, state] : topics_) {
      auto current = subscribers_of(topic, Direction::SUBSCRIBE);
      bool removed = false;
      for (auto node : state.keyed_for)
        if (std::find(current.begin(), current.end(), node) == current.end()) removed = true;
      if (removed) {
        state.keyed = false;
        state.keyed_for.clear();
        ++counters_.key_rotations;
      }
      if (!current.empty() && !state.keyed) {
        if (!crypto_.random(state.key.data(), state.key.size()) ||
            !crypto_.random(reinterpret_cast<uint8_t *>(&state.key_id), sizeof(state.key_id))) continue;
        state.keyed = true;
      }
      for (auto node : current)
        if (std::find(state.keyed_for.begin(), state.keyed_for.end(), node) == state.keyed_for.end() &&
            send_key(node, topic)) state.keyed_for.push_back(node);
      // Events still queued for removed subscribers are abandoned, not delivered.
      events_.erase(std::remove_if(events_.begin(), events_.end(), [&](const PendingEvent &e) {
        return e.topic == topic && std::find(current.begin(), current.end(), e.subscriber) == current.end();
      }), events_.end());
    }
  }

  // ------------------------------------------------------------- topology --
  std::vector<uint8_t> header(PacketType type, uint8_t hops, NodeId dst, NodeId next) {
    uint32_t ident = 0;
    crypto_.random(reinterpret_cast<uint8_t *>(&ident), sizeof(ident));
    return {'E', 'N', VERSION, uint8_t(type), hops, config_.node, dst, next,
            uint8_t(ident >> 24), uint8_t(ident >> 16), uint8_t(ident >> 8), uint8_t(ident)};
  }
  // The link destination is the packet's next hop, `to` for a sync addressed to
  // one neighbour, and LINK_DISCOVERY for HELLO.
  void transmit(size_t index, const std::vector<uint8_t> &packet, NodeId to = BROADCAST) {
    if (!mesh_usable()) return;
    if (packet[3] == uint8_t(PacketType::HELLO)) to = LINK_DISCOVERY;
    else if (to == BROADCAST) to = packet[7];
    Vec<std::vector<uint8_t>> datagrams;
    auto &scope = config_.scopes[index];
    if (!frame_link(scope.scope, config_.node, scope.mtu, links_[index].fragment_id, packet, datagrams)) {
      ++counters_.dropped; return;
    }
    for (auto &d : datagrams) platform_.send(scope.scope, d, to);
    ++counters_.sent;
  }
  void flood(const std::vector<uint8_t> &packet) {
    for (size_t i = 0; i < links_.size(); ++i) transmit(i, packet);
  }
  // An unsigned discovery packet may prompt a proposal, never supply its proof.
  // Only current applicable VERIFIED records enter this bounded graph. Nothing
  // here installs authority, changes route semantics, or treats heard as signed.
  bool admit_bridge(size_t index, const Hello &hello, uint64_t now) {
    auto &link = links_[index];
    if (!has_lsa_ || now > last_lsa_ + config_.timing.lsa_lifetime || link.neighbours.find(hello.node) ||
        link.neighbours.entries().size() != config_.neighbours) return false;
    auto current = [&](NodeId node) -> const Lsa * {
      for (auto &e : lsas_.entries())
        if (e.lsa.node == node && now <= e.received + config_.timing.lsa_lifetime && LsaDb::applicable(e, certs_))
          return &e.lsa;
      return nullptr;
    };
    auto *candidate = current(hello.node);
    if (!candidate || candidate->boot != hello.boot || !lsa_scope(*candidate, hello.scope)) return false;
    // No second swap against a batched/stale local advertisement, nor against
    // missing authority on any of the local signed edges used by the proof.
    for (size_t i = 0; i < links_.size(); ++i) {
      auto *s = lsa_scope(own_lsa_, config_.scopes[i].scope);
      if (!s || s->neighbours != links_[i].neighbours.two_way(now, config_.timing.hold)) return false;
      for (auto node : s->neighbours) if (!current(node)) return false;
    }
    LsaDb graph = lsas_;
    graph.expire(certs_, now, config_.timing.lsa_lifetime);
    auto before = compute_routes(own_lsa_, graph, nullptr, &certs_);
    if (link.bridge_pending) {
      // Timeout/repeated claims/authority replacement cannot unlock more
      // evictions. Only a real reciprocal signed path fulfils this proposal.
      if (!find_route(before, link.bridge_pending)) return false;
      link.bridge_pending = 0; link.bridge_admitted = 0;
    }
    if (hello.node <= config_.node || find_route(before, hello.node)) return false;
    // One initiator per observed reachable set, directed toward higher IDs.
    // This serializes the measured clique merge without assuming a complete DB.
    for (auto &r : before) if (r.destination < config_.node) return false;
    Lsa reduced = own_lsa_;
    auto &adj = reduced.scopes[index].neighbours;
    // Highest ID first, independent of table order/HELLO claims. A necessary
    // articulation/bridge (or a hop-bound-critical edge) fails the subset proof.
    const auto &victims = own_lsa_.scopes[index].neighbours;
    for (auto victim = victims.rbegin(); victim != victims.rend(); ++victim) {
      auto *n = link.neighbours.find(*victim);
      if (!n || !n->two_way || now > n->seen + config_.timing.hold || !find_route(before, *victim)) continue;
      auto saved = adj;
      adj.erase(std::find(adj.begin(), adj.end(), *victim));
      auto after = compute_routes(reduced, graph, nullptr, &certs_);
      bool preserves = true;
      for (auto &r : before) if (!find_route(after, r.destination)) { preserves = false; break; }
      adj = std::move(saved);
      if (!preserves) continue;
      bool lists_me = std::find(hello.heard.begin(), hello.heard.end(), config_.node) != hello.heard.end();
      *n = Neighbour{hello.node, hello.boot, now, lists_me, hello.relay, now};
      link.bridge_pending = hello.node; link.bridge_admitted = now;
      // Even a one-way proposal removed a signed two-way adjacency. The normal
      // batched LSA will record removal; the new edge still needs BOTH signatures.
      return true;
    }
    return false;
  }
  void send_hello(size_t index) {
    Hello hello{config_.node, boot_, relay(), config_.scopes[index].scope, summary(), epoch(),
                links_[index].neighbours.heard(platform_.now(), config_.timing.hold)};
    auto packet = header(PacketType::HELLO, 1, BROADCAST, BROADCAST);
    if (encode_hello(hello, packet)) transmit(index, packet);
  }
  void flood_cert(const Cert &cert) {
    auto packet = header(PacketType::CERT, MAX_HOPS, BROADCAST, BROADCAST);
    auto body = encode_cert(cert);
    packet.insert(packet.end(), body.begin(), body.end());
    seen(packet);
    flood(packet);
  }
  bool lsa_budget(uint64_t now) {
    auto &t = config_.timing;
    if (lsa_tokens_ >= t.lsa_burst) lsa_tokens_ = t.lsa_burst, lsa_refill_at_ = now;  // Refill counts from the first spent.
    while (lsa_tokens_ < t.lsa_burst && now >= lsa_refill_at_ + t.lsa_sustained) {
      ++lsa_tokens_; lsa_refill_at_ += t.lsa_sustained;
    }
    return lsa_tokens_ > 0;
  }
  void originate_lsa(bool refresh) {
    if (!mesh_usable()) return;
    Lsa lsa;
    lsa.node = config_.node; lsa.boot = boot_; lsa.relay = relay(); lsa.steady = steady(platform_.now()); lsa.keeping = keeper(); lsa.storeless = store_failed_;
    if (own_cert_.roles & ROLE_GATEWAY) lsa.hosted = hosted_;
    auto now = platform_.now();
    for (size_t i = 0; i < links_.size(); ++i)
      lsa.scopes.push_back({config_.scopes[i], links_[i].neighbours.two_way(now, config_.timing.hold)});
    bool changed = !has_lsa_ || !lsa.same_content(own_lsa_);
    if (!changed && !refresh) { lsa_dirty_ = false; return; }
    lsa.counter = has_lsa_ ? own_lsa_.counter + 1 : 1;
    std::vector<uint8_t> body;
    if (!encode_lsa_body(lsa, body) || !crypto_.sign(private_, body.data(), body.size(), lsa.signature)) {
      ++counters_.dropped; return;
    }
    if (changed && lsa_budget(now)) --lsa_tokens_;  // A refresh/boot LSA is never held back.
    own_lsa_ = lsa; has_lsa_ = true; lsa_dirty_ = false; last_lsa_ = now;
    if (changed) routes_dirty_ = true;
    auto packet = header(PacketType::LSA, MAX_HOPS, BROADCAST, BROADCAST);
    std::vector<uint8_t> encoded;
    encode_lsa(lsa, encoded);
    packet.insert(packet.end(), encoded.begin(), encoded.end());
    seen(packet);
    flood(packet);
  }
  // Order-independent digest over (node, generation, roles) of every certificate
  // and (node, version) of every LSA including our own.
  uint32_t summary() const {
    uint32_t total = 0;
    auto mix = [](uint64_t v) {
      v ^= v >> 33; v *= 0xff51afd7ed558ccdULL; v ^= v >> 33; v *= 0xc4ceb9fe1a85ec53ULL; v ^= v >> 33;
      return uint32_t(v);
    };
    for (size_t i = 0; i < certs_.size(); ++i) {
      auto &c = certs_.at(i);
      total += mix(uint64_t(1) << 62 | uint64_t(c.node) << 40 | uint64_t(c.roles) << 32 | c.generation);
    }
    for (auto &e : lsas_.entries()) total += mix(uint64_t(e.lsa.node) << 56 ^ e.lsa.version() * 0x9e3779b97f4a7c15ULL);
    if (has_lsa_) total += mix(uint64_t(own_lsa_.node) << 56 ^ own_lsa_.version() * 0x9e3779b97f4a7c15ULL);
    return total;
  }
  // A two-way neighbour whose HELLO summary differs from ours gets our whole
  // database (sync_neighbour), but sparingly. A rebooted node is two-way with
  // every node on its link within one HELLO, and a node verifying a backlog
  // (~0.15 s per LSA on a BK72xx) differs from all of them for seconds; when
  // each pushed ~40 datagrams at once, and again each sync_interval, the house
  // channel saturated and the storm fed itself (2026-10-25). So the neighbour
  // it lists first goes first and the others wait sync_stagger per place.
  // Changing summaries and our own verify backlog defer catch-up, but only up
  // to 8 * sync_interval after the first mismatch or last sync: unrelated LSA
  // churn is not proof that a missing old entry is making progress. A stable
  // mismatch retries every sync_interval at rank zero, up to 8x at higher ranks
  // (important for small, lossy links). HELLO only schedules; loop chooses
  // eligible peers round-robin so arrival order cannot monopolise the link's
  // one-sync-per-sync_interval budget. A deadline bounds eligibility, not the
  // wait for that shared budget when many peers are behind.
  void consider_sync(Neighbour &n, const Hello &hello, uint64_t now) {
    bool moving = n.summary_known && n.summary != hello.summary;
    n.summary = hello.summary; n.summary_known = true;
    if (!n.two_way || hello.summary == summary()) { n.sync_at = n.sync_deadline = 0; return; }
    auto &timing = config_.timing;
    auto rank = uint64_t(std::find(hello.heard.begin(), hello.heard.end(), config_.node) - hello.heard.begin());
    auto turn = rank * timing.sync_stagger;
    n.sync_rank = uint8_t(std::min<uint64_t>(rank, 7));
    if (!n.sync_at) {
      n.sync_deadline = now + timing.sync_interval * 8;
      n.sync_at = std::min(n.sync_deadline, now + turn + 1);
    }
    if (moving) n.sync_at = std::min(n.sync_deadline, std::max(n.sync_at, now + timing.sync_interval + turn));
  }
  void service_syncs(uint64_t now) {
    std::optional<uint32_t> current_summary;  // Compute only if a link has pending work.
    for (size_t index = 0; index < links_.size(); ++index) {
      auto &link = links_[index];
      const auto rx = platform_.take_rx_observation(config_.scopes[index].scope);
      auto &episode = link.repair_rx;
      // A replacement transport is a new link incarnation, never stale scope metadata.
      if (rx.supported && episode.incarnation != rx.incarnation) episode = {};
      if (episode.state == RxEpisode::OBSERVING) {
        episode.remaining -= std::min(episode.remaining, rx.consumed);
        if (episode.turns) --episode.turns;  // Once per subsequent core turn, even zero RX.
        if (!rx.supported || rx.visited_negative || !episode.remaining || !episode.turns)
          episode.state = RxEpisode::RELEASED;
      }
      if (now < link.next_sync && episode.state == RxEpisode::IDLE) continue;
      Neighbour *first = nullptr, *next = nullptr;
      bool pending = false;
      for (auto &n : link.neighbours.entries()) {
        if (!n.sync_at) continue;
        if (!current_summary) current_summary = summary();
        if (n.summary == *current_summary) { n.sync_at = n.sync_deadline = 0; continue; }
        pending = true;
        if (!n.two_way || now < link.next_sync || now < n.sync_at ||
            (!pending_lsas_.empty() && now < n.sync_deadline)) continue;
        if (!first || n.node < first->node) first = &n;
        if (n.node > link.sync_cursor && (!next || n.node < next->node)) next = &n;
      }
      if (!pending) { episode = {}; continue; }
      auto *n = next ? next : first;
      if (!n) continue;  // Temporary ineligibility never renews the episode.
      if (episode.state == RxEpisode::IDLE && rx.supported && !rx.visited_negative) {
        const auto q = repair_rx_allowance(config_.scopes[index].mtu);
        if (q) {
          episode = {rx.incarnation, uint16_t(q), uint16_t(MAX_SCOPES * q), RxEpisode::OBSERVING};
        }
      }
      if (episode.state == RxEpisode::OBSERVING) continue;
      // Even at the deadline sync_neighbour sends only our verified database,
      // not pending_lsas_. The queue stays bounded and verifies keep their gap.
      sync_neighbour(index, n->node);
      episode = {};  // Only actual atomic repair (or cancellation/reset) permits a new episode.
      link.sync_cursor = n->node;
      auto sent_at = platform_.now();
      n->sync_at = sent_at + config_.timing.sync_interval * (n->sync_rank + 1);
      n->sync_deadline = sent_at + config_.timing.sync_interval * 8;
    }
  }
  void sync_neighbour(size_t index, NodeId neighbour) {
    links_[index].next_sync = platform_.now() + config_.timing.sync_interval;
    if (has_lsa_) {
      auto packet = header(PacketType::LSA, MAX_HOPS, BROADCAST, BROADCAST);
      std::vector<uint8_t> body;
      if (encode_lsa(own_lsa_, body)) { packet.insert(packet.end(), body.begin(), body.end()); transmit(index, packet, neighbour); }
    }
    for (size_t i = 0; i < certs_.size(); ++i) {
      // Full hop budget: when two partitions merge, entries new to the neighbour
      // are re-flooded by it (NEW only), so its side converges immediately too.
      auto packet = header(PacketType::CERT, MAX_HOPS, BROADCAST, BROADCAST);
      auto body = encode_cert(certs_.at(i));
      packet.insert(packet.end(), body.begin(), body.end());
      transmit(index, packet, neighbour);
    }
    for (auto &e : lsas_.entries()) {
      auto packet = header(PacketType::LSA, MAX_HOPS, BROADCAST, BROADCAST);
      std::vector<uint8_t> body;
      if (!encode_lsa(e.lsa, body)) continue;
      packet.insert(packet.end(), body.begin(), body.end());
      transmit(index, packet, neighbour);
    }
  }
  void recompute() {
    routes_dirty_ = false;
    if (!mesh_usable()) { quiesce(); return; }
    routes_ = has_lsa_ ? compute_routes(own_lsa_, lsas_, nullptr, &certs_) : Vec<Route>{};
    views_.clear();
    elect_keepers();
    reconcile();  // Liveness of candidates follows reachability.
  }

  // Duplicate suppression for flooded and routed packets, keyed by origin and
  // packet identity. Multicast copies also hash their destination subset so a
  // branch that converges with another is not discarded.
  bool seen(const std::vector<uint8_t> &packet, uint32_t salt = 0) {
    uint64_t id = uint64_t(packet[5]) << 40 | uint64_t(packet[3]) << 32 |
                  (uint32_t(packet[8]) << 24 | uint32_t(packet[9]) << 16 | uint32_t(packet[10]) << 8 | packet[11]);
    id ^= uint64_t(salt) << 8;
    for (auto value : seen_) if (value == id) return true;
    seen_[seen_next_] = id;
    seen_next_ = (seen_next_ + 1) % seen_.size();
    return false;
  }

  void handle_packet(size_t index, NodeId sender, std::vector<uint8_t> &packet) {
    if (packet.size() < PACKET_HEADER || packet[0] != 'E' || packet[1] != 'N' || packet[2] != VERSION ||
        packet[4] == 0 || packet[4] > MAX_HOPS || !valid_node(packet[5])) { ++counters_.rejected; return; }
    auto type = PacketType(packet[3]);
    NodeId src = packet[5], dst = packet[6], next = packet[7];
    const uint8_t *body = packet.data() + PACKET_HEADER;
    size_t body_size = packet.size() - PACKET_HEADER;
    ++counters_.received;
    if (src == config_.node && type != PacketType::CERT) return;
    switch (type) {
      case PacketType::HELLO: {
        Hello hello;
        if (packet[4] != 1 || src != sender || !decode_hello(body, body_size, hello) || hello.node != src ||
            hello.scope != config_.scopes[index].scope) { ++counters_.rejected; return; }
        auto now = platform_.now();
        auto &link = links_[index];
        if (link.neighbours.hear(hello, config_.node, now, config_.timing.hold, config_.neighbours,
                                 link.bridge_pending, link.bridge_admitted))
          lsa_dirty_ = true;
        if (admit_bridge(index, hello, now)) lsa_dirty_ = true;
        auto *n = links_[index].neighbours.find(src);
        if (n) consider_sync(*n, hello, now);
        heard_epochs_[src] = {hello.epoch, now};
        if (n && n->two_way && hello.epoch > epoch()) request_catalog(src);
        return;
      }
      case PacketType::CERT: {
        Cert cert;
        if (!decode_cert(body, body_size, cert)) { ++counters_.rejected; return; }
        // Own signed generation is its suppression/floor key; an invalid outer
        // identity/packet-ID collision must not hide later genuine supersession.
        if (cert.node != config_.node && seen(packet)) { ++counters_.duplicates; return; }
        auto result = accept_cert(cert);
        if (!mesh_usable()) return;
        if (result == Accept::NEW) {
          reflood(packet, index, sender);
        } else if (result == Accept::INVALID || result == Accept::CONFLICT) {
          ++counters_.rejected;
        }
        return;
      }
      case PacketType::LSA: {
        if (seen(packet)) { ++counters_.duplicates; return; }
        Lsa lsa;
        if (!decode_lsa(body, body_size, lsa) || lsa.node == config_.node) { ++counters_.rejected; return; }
        auto result = lsas_.precheck(certs_, lsa, platform_.now());
        if (result == Accept::INVALID || result == Accept::CONFLICT) { ++counters_.rejected; return; }
        if (result != Accept::NEW) return;
        // The signature check costs ~0.1 s on a BK72xx; verified later, one at a
        // time (see verify_lsas), and a newer copy from the same node replaces
        // a queued one, so a burst of changes costs one verify.
        auto queued = std::find_if(pending_lsas_.begin(), pending_lsas_.end(),
                                   [&](const PendingLsa &p) { return p.lsa.node == lsa.node; });
        if (queued == pending_lsas_.end()) {
          pending_lsas_.push_back({lsa, packet, index, sender});
        } else if (lsa.version() > queued->lsa.version()) {
          *queued = {lsa, packet, index, sender};
          ++counters_.lsas_superseded;
        }
        return;
      }
      case PacketType::SECURE:
      case PacketType::PUB:
        break;
      default:
        ++counters_.rejected;
        return;
    }
    // Routed traffic. Overheard unicast meant for another hop is ignored without
    // being marked as seen, so a later copy addressed to us is still handled.
    if (type == PacketType::SECURE) {
      if (dst != config_.node && next != config_.node && next != BROADCAST) return;
      if (seen(packet)) { ++counters_.duplicates; return; }
      if (dst == config_.node) { receive_secure(packet); return; }
      forward(packet, dst);
      return;
    }
    // PUB: explicit destination list.
    if (body_size < 1 || body[0] == 0 || body[0] > MAX_MULTICAST || body_size < size_t(1 + body[0])) {
      ++counters_.rejected; return;
    }
    std::vector<NodeId> dests(body + 1, body + 1 + body[0]);
    bool mine = std::find(dests.begin(), dests.end(), config_.node) != dests.end();
    if (!mine && next != config_.node && next != BROADCAST) return;
    if (seen(packet, subset_hash(dests))) { ++counters_.duplicates; return; }
    if (mine) receive_pub(packet, dests.size());
    dests.erase(std::remove(dests.begin(), dests.end(), config_.node), dests.end());
    if (!dests.empty()) forward_multicast(packet, dests, true);
  }
  // On the scope it arrived on, a copy goes only to our neighbours the sender's
  // LSA does not list there: on one WiFi network every node hears every other,
  // and a full re-flood by each relay would cost the air time of every node
  // squared. A stale LSA can leave a neighbour out; its HELLO summary then
  // differs and sync repairs it.
  void reflood(std::vector<uint8_t> packet, size_t arrival, NodeId sender) {
    if (!relay() || packet[4] <= 1) return;
    --packet[4];
    ++counters_.flooded;
    auto *lsa = lsas_.find(sender);
    for (size_t i = 0; i < links_.size(); ++i) {
      const std::vector<NodeId> *covered = nullptr;
      if (i == arrival && lsa) {
        for (auto &s : lsa->scopes) if (s.config.scope == config_.scopes[i].scope) covered = &s.neighbours;
      }
      if (!covered) { transmit(i, packet); continue; }
      std::vector<NodeId> missing;
      for (auto n : links_[i].neighbours.two_way(platform_.now(), config_.timing.hold)) {
        if (n != sender && !std::binary_search(covered->begin(), covered->end(), n)) missing.push_back(n);
      }
      // One neighbour is addressed directly; more get one ordinary copy, which a
      // broadcast-only link (BLE) sends once.
      if (missing.size() == 1) transmit(i, packet, missing[0]);
      else if (!missing.empty()) transmit(i, packet);
    }
  }
  static uint32_t subset_hash(const std::vector<NodeId> &dests) {
    uint32_t h = 2166136261u;
    for (auto d : dests) { h ^= d; h *= 16777619u; }
    return h;
  }

  // Forward someone else's packet (relays only) or send our own.
  void forward(std::vector<uint8_t> packet, NodeId dst) {
    bool own = packet[5] == config_.node;
    if (!own) {
      if (!relay()) { ++counters_.transit_refused; return; }
      if (packet[4] <= 1) { ++counters_.dropped; return; }
      --packet[4];
      ++counters_.forwarded;
    }
    auto *route = find_route(routes_, dst);
    Vec<Route> bounded;
    // Outgoing TTL includes the next edge. A cached full-budget optimum is
    // still optimal if feasible; otherwise reoptimize with THIS packet's
    // remaining budget, after the transit decrement (never reset it to8).
    if (route && route->hops > packet[4]) {
      bounded = compute_routes(own_lsa_, lsas_, nullptr, &certs_, packet[4]);
      route = find_route(bounded, dst);
    }
    if (route) {
      packet[7] = route->next;
      transmit(size_t(link_index(route->scope)), packet);
      return;
    }
    // A relay with no route drops it: the originator's flood already reached
    // every node in range, and re-flooding by each relay toward a node that is
    // gone or out of reach would cost the air time of every node squared.
    if (!own) { ++counters_.dropped; return; }
    // Our own packet without a route yet: one bounded flood.
    packet[7] = BROADCAST;
    ++counters_.flooded;
    flood(packet);
  }
  void forward_multicast(const std::vector<uint8_t> &original, const std::vector<NodeId> &dests, bool transit) {
    std::vector<uint8_t> base = original;
    if (transit) {
      if (!relay()) { ++counters_.transit_refused; return; }
      if (base[4] <= 1) { ++counters_.dropped; return; }
      --base[4];
      ++counters_.forwarded;
    }
    size_t old_count = base[PACKET_HEADER];
    std::vector<uint8_t> tail(base.begin() + PACKET_HEADER + 1 + old_count, base.end());
    Map<std::pair<NodeId, uint8_t>, std::vector<NodeId>> groups;
    std::vector<NodeId> unrouted;
    Vec<Route> bounded;
    const Vec<Route> *available = &routes_;
    for (auto d : dests) {
      auto *route = find_route(routes_, d);
      if (route && route->hops > base[4]) {
        bounded = compute_routes(own_lsa_, lsas_, nullptr, &certs_, base[4]);
        available = &bounded;
        break;
      }
    }
    for (auto d : dests) {
      auto *route = find_route(*available, d);
      if (route) groups[{route->next, route->scope}].push_back(d);
      else unrouted.push_back(d);
    }
    auto build = [&](NodeId next, const std::vector<NodeId> &subset) {
      std::vector<uint8_t> packet(base.begin(), base.begin() + PACKET_HEADER);
      packet[7] = next;
      packet.push_back(uint8_t(subset.size()));
      packet.insert(packet.end(), subset.begin(), subset.end());
      packet.insert(packet.end(), tail.begin(), tail.end());
      return packet;
    };
    for (auto &[hop, subset] : groups) transmit(size_t(link_index(hop.second)), build(hop.first, subset));
    if (!unrouted.empty()) { ++counters_.flooded; flood(build(BROADCAST, unrouted)); }
  }

  // ------------------------------------------------------- secure channel --
  // Key agreement is never run here: callers sit deep in packet and rule
  // handling, and the ref10 scalar multiplication alone takes ~4.4 KB of stack,
  // which overflows BK72xx's 8 KB main task (whose overflow hook spins forever).
  // A missing key is queued for derive_keys(); the protocols retry.
  bool pair_key(NodeId peer, SymmetricKey &out) {
    auto it = pair_keys_.find(peer);
    if (it != pair_keys_.end()) { out = it->second; return true; }
    want_key(peer);
    return false;
  }
  void want_key(NodeId peer) {
    if (peer == config_.node || pair_keys_.count(peer) || !certs_.usable(peer)) return;
    if (std::find(wanted_keys_.begin(), wanted_keys_.end(), peer) == wanted_keys_.end()) wanted_keys_.push_back(peer);
  }
  // From loop() only, one per pass, at the top of the stack.
  void derive_keys() {
    while (!wanted_keys_.empty()) {
      NodeId peer = wanted_keys_.front();
      wanted_keys_.erase(wanted_keys_.begin());
      if (pair_keys_.count(peer)) continue;
      auto *cert = certs_.usable(peer);
      if (!cert) continue;
      SymmetricKey shared{};
      if (crypto_.ecdh(private_, cert->key, shared)) derive_pair(peer, shared);
      return;
    }
  }
  void derive_pair(NodeId peer, const SymmetricKey &shared) {
    NodeId lo = std::min(peer, config_.node), hi = std::max(peer, config_.node);
    const uint8_t salt[] = {'e', 'd', 'g', 'e', '-', 'n', 'e', 't', ' ', 'p', 'a', 'i', 'r', ' ', 'v', '1'};
    const uint8_t info[] = {'E', 'N', 'K', '1', lo, hi};
    pair_keys_[peer] = crypto_.hkdf(salt, sizeof(salt), shared.data(), shared.size(), info);
  }
  uint32_t peer_boot(NodeId peer) const {
    auto *lsa = lsas_.find(peer);
    return lsa ? lsa->boot : 0;
  }
  static void aad_header(const std::vector<uint8_t> &packet, uint32_t sender_boot, uint32_t receiver_boot,
                         std::vector<uint8_t> &aad) {
    aad = {packet[2], packet[3], packet[5], packet[6], packet[8], packet[9], packet[10], packet[11]};
    Writer w(aad);
    w.u32(sender_boot); w.u32(receiver_boot);
  }
  // Pairwise messages carry both boots: the receiver rejects anything bound to
  // an earlier boot of either side, so captured control traffic cannot be replayed
  // after a restart even though in-memory high-water marks were lost.
  bool send_secure(NodeId peer, Inner type, const std::vector<uint8_t> &inner) {
    if (!mesh_usable()) return false;
    SymmetricKey k;
    uint32_t receiver = peer_boot(peer);
    if (!receiver || !pair_key(peer, k) || inner.size() + 1 > MAX_PACKET - PACKET_HEADER - 36) return false;
    auto packet = header(PacketType::SECURE, MAX_HOPS, peer, 0);
    std::vector<uint8_t> aad, plain{uint8_t(type)};
    plain.insert(plain.end(), inner.begin(), inner.end());
    aad_header(packet, boot_, receiver, aad);
    std::array<uint8_t, 12> nonce{};
    if (!crypto_.random(nonce.data(), nonce.size())) return false;
    Writer w(packet);
    w.u32(boot_); w.u32(receiver); w.bytes(nonce);
    size_t offset = packet.size();
    packet.resize(offset + plain.size() + 16);
    if (!crypto_.seal(k, nonce.data(), aad.data(), aad.size(), plain.data(), plain.size(), packet.data() + offset))
      return false;
    seen(packet);
    forward(packet, peer);
    return true;
  }
  void receive_secure(const std::vector<uint8_t> &packet) {
    NodeId src = packet[5];
    Reader r(packet.data() + PACKET_HEADER, packet.size() - PACKET_HEADER);
    uint32_t sender_boot = r.u32(), receiver_boot = r.u32();
    auto nonce = r.bytes<12>();
    SymmetricKey k;
    uint32_t known = peer_boot(src);
    if (!r.good() || r.remaining() < 17 || receiver_boot != boot_ || sender_boot < known || !pair_key(src, k)) {
      ++counters_.rejected; return;
    }
    std::vector<uint8_t> aad, plain(r.remaining() - 16);
    aad_header(packet, sender_boot, receiver_boot, aad);
    if (!crypto_.open(k, nonce.data(), aad.data(), aad.size(), r.cursor(), r.remaining(), plain.data()) ||
        plain.empty()) { ++counters_.rejected; return; }
    ++counters_.delivered;
    Reader in(plain.data() + 1, plain.size() - 1);
    switch (Inner(plain[0])) {
      case Inner::CAT_REQ: on_catalog_request(src, in); break;
      case Inner::CAT: on_catalog(plain.data() + 1, plain.size() - 1); break;
      case Inner::RULE_REQ: on_rule_request(src, in); break;
      case Inner::RULE_PART: on_rule_part(src, in); break;
      case Inner::SUB: on_sub(src, in); break;
      case Inner::SUB_ACK: on_sub_ack(src, in); break;
      case Inner::CMD: on_command(src, sender_boot, in); break;
      case Inner::CMD_ACK: on_command_ack(src, in); break;
      case Inner::KEY: on_key(src, in); break;
      case Inner::KEY_REQ: on_key_request(src, in); break;
      case Inner::EV_ACK: on_event_ack(src, in); break;
      case Inner::TIME_REQ: on_time_request(src, in); break;
      case Inner::TIME_RSP: on_time_response(src, sender_boot, in); break;
      case Inner::DESIRED: on_desired(src, in); break;
      default: ++counters_.rejected; break;
    }
  }
  void peer_rebooted(NodeId peer) {
    // Its group keys, leases and catch-up state are gone; ask again for everything.
    for (auto &[k, input] : inputs_) if ((k >> 8) == peer) { input.keyed = false; input.next_request = 0; }
    auto sub = subscriptions_.find(peer);
    if (sub != subscriptions_.end()) { sub->second.acked = false; sub->second.next = 0; }
    for (auto &[topic, state] : topics_) {
      auto &list = state.keyed_for;
      list.erase(std::remove(list.begin(), list.end(), peer), list.end());
    }
    // Its desired states are gone too (RAM only): a rebooted actuator gets back
    // what the keepers hold for it, a rebooted keeper everything held here.
    bool peer_keeper = is_keeper(peer);
    for (auto &[k, d] : desired_) {
      if (!d.held || ((k >> 8) != peer && !peer_keeper)) continue;
      if (std::find(d.pending.begin(), d.pending.end(), peer) == d.pending.end()) d.pending.push_back(peer);
      d.next = 0; d.attempts = 0;
    }
  }

  bool send_key(NodeId subscriber, uint8_t topic) {
    auto &state = topics_[topic];
    if (!state.keyed) return false;
    std::vector<uint8_t> inner;
    Writer w(inner);
    // Catch-up flags: bit 0 value present, bit 1 the value is a live transition
    // this subscriber has not acknowledged yet (it may have missed the PUB).
    bool live = std::any_of(events_.begin(), events_.end(), [&](const PendingEvent &e) {
      return e.subscriber == subscriber && e.topic == topic && e.seq == state.seq && e.live;
    });
    // A topic without a value since boot still carries this boot's floor, so a
    // subscriber that knew a value from an earlier boot accepts the new key.
    w.u8(topic); w.u32(state.key_id); w.bytes(state.key); w.u64(state.known ? state.seq : uint64_t(boot_) << 32);
    w.u8(state.known ? (live ? 3 : 1) : 0);
    if (state.known) w.text(state.value, MAX_VALUE);
    return send_secure(subscriber, Inner::KEY, inner);
  }
  void on_key_request(NodeId src, Reader &in) {
    auto topic = in.u8();
    if (!in.complete()) { ++counters_.rejected; return; }
    auto subs = subscribers_of(topic, Direction::SUBSCRIBE);
    if (std::find(subs.begin(), subs.end(), src) == subs.end()) { ++counters_.rejected; return; }
    if (!topics_[topic].keyed) subscribers_changed();
    if (send_key(src, topic)) {
      auto &list = topics_[topic].keyed_for;
      if (std::find(list.begin(), list.end(), src) == list.end()) list.push_back(src);
    }
  }
  void service_keys(uint64_t now) {
    // Subscriber side: ask for missing keys (also the catch-up path after boot).
    for (auto &[k, kind] : wanted_) {
      NodeId peer = NodeId(k >> 8);
      auto sub = subscriptions_.find(peer);
      if (sub == subscriptions_.end() || !sub->second.acked) continue;
      auto &input = inputs_[k];
      if (input.keyed || now < input.next_request) continue;
      std::vector<uint8_t> inner{uint8_t(k)};
      send_secure(peer, Inner::KEY_REQ, inner);
      input.next_request = now + config_.timing.retry * 2;
    }
  }

  // ------------------------------------------------------------- publish --
  void publish(uint8_t topic, bool fresh) {
    auto &state = topics_[topic];
    if (!state.known) return;
    auto subs = subscribers_of(topic, Direction::SUBSCRIBE);
    if (subs.empty()) return;
    if (!state.keyed) subscribers_changed();
    if (!state.keyed) return;
    auto *config = topic_config(topic);
    // Events are never refreshed. Every fresh publication (event or state change)
    // is retried until acknowledged; a newer state supersedes a pending older one.
    if (config->kind == TopicKind::EVENT && !fresh) return;
    if (fresh) {
      for (auto s : subs) {
        if (config->kind == TopicKind::STATE)
          events_.erase(std::remove_if(events_.begin(), events_.end(), [&](const PendingEvent &e) {
            return e.subscriber == s && e.topic == topic;
          }), events_.end());
        if (events_.size() >= 32) { events_.erase(events_.begin()); ++counters_.events_lost; }
        events_.push_back({s, topic, state.seq, state.value, state.live, 1, platform_.now() + config_.timing.retry,
                           state.origin});
      }
    }
    send_pub(topic, state.seq, state.value, fresh && state.live, state.origin, subs);
  }
  void send_pub(uint8_t topic, uint64_t seq, const std::string &value, bool live, uint64_t origin,
                std::vector<NodeId> dests) {
    auto &state = topics_[topic];
    small_sort(dests.begin(), dests.end());
    while (!dests.empty()) {
      std::vector<NodeId> batch(dests.begin(), dests.begin() + std::min(dests.size(), MAX_MULTICAST));
      dests.erase(dests.begin(), dests.begin() + batch.size());
      auto packet = header(PacketType::PUB, MAX_HOPS, MULTICAST, 0);
      packet.push_back(uint8_t(batch.size()));
      packet.insert(packet.end(), batch.begin(), batch.end());
      std::vector<uint8_t> plain, aad{packet[2], packet[3], config_.node, topic};
      Writer pw(plain);
      pw.u64(seq); pw.text(value, MAX_VALUE); pw.u8(live ? 1 : 0); pw.u64(origin);
      Writer aw(aad);
      aw.u32(state.key_id);
      std::array<uint8_t, 12> nonce{};
      if (!crypto_.random(nonce.data(), nonce.size())) return;
      Writer w(packet);
      w.u8(topic); w.u32(state.key_id); w.bytes(nonce);
      size_t offset = packet.size();
      packet.resize(offset + plain.size() + 16);
      if (!crypto_.seal(state.key, nonce.data(), aad.data(), aad.size(), plain.data(), plain.size(),
                        packet.data() + offset)) return;
      seen(packet, subset_hash(batch));
      ++counters_.published;
      forward_multicast(packet, batch, false);
    }
  }
  void receive_pub(const std::vector<uint8_t> &packet, size_t dest_count) {
    NodeId src = packet[5];
    Reader r(packet.data() + PACKET_HEADER + 1 + dest_count, packet.size() - PACKET_HEADER - 1 - dest_count);
    auto topic = r.u8();
    auto key_id = r.u32();
    auto nonce = r.bytes<12>();
    if (!r.good() || r.remaining() < 17 || !subscribed(src, topic)) { ++counters_.rejected; return; }
    auto &input = inputs_[key(src, topic)];
    if (!input.keyed || input.key_id != key_id) {
      // Unknown or rotated key: request the current one (rate-limited).
      auto now = platform_.now();
      if (now >= input.next_request) {
        std::vector<uint8_t> inner{topic};
        send_secure(src, Inner::KEY_REQ, inner);
        input.next_request = now + config_.timing.retry;
      }
      return;
    }
    std::vector<uint8_t> aad{packet[2], packet[3], src, topic}, plain(r.remaining() - 16);
    Writer aw(aad);
    aw.u32(key_id);
    if (!crypto_.open(input.key, nonce.data(), aad.data(), aad.size(), r.cursor(), r.remaining(), plain.data())) {
      ++counters_.rejected; return;
    }
    Reader in(plain.data(), plain.size());
    auto seq = in.u64();
    auto value = in.text(MAX_VALUE);
    auto live = in.u8();
    auto origin = in.u64();  // Publisher's clock.
    if (!in.complete() || live > 1) { ++counters_.rejected; return; }
    ++counters_.delivered;
    auto kind = subscribed_kind(src, topic);
    std::vector<uint8_t> ack{topic};
    Writer w(ack);
    w.u64(seq);
    send_secure(src, Inner::EV_ACK, ack);  // Re-acknowledge duplicates and refreshes too.
    accept_input(src, topic, seq, value, kind, live, local_time(src, origin));
  }
  void on_key(NodeId src, Reader &in) {
    auto topic = in.u8();
    auto key_id = in.u32();
    auto k = in.bytes<32>();
    auto seq = in.u64();
    auto has = in.u8();
    std::string value;
    if (has & 1) value = in.text(MAX_VALUE);
    if (!in.complete() || (has != 0 && has != 1 && has != 3) || !subscribed(src, topic)) { ++counters_.rejected; return; }
    auto &input = inputs_[key(src, topic)];
    if (seq < input.seq) { ++counters_.rejected; return; }  // Replayed older key material.
    input.keyed = true; input.key_id = key_id; input.key = k;
    // The key doubles as catch-up for state topics (e.g. after either side booted).
    if (has && subscribed_kind(src, topic) == TopicKind::STATE) {
      ++counters_.catchups;
      accept_input(src, topic, seq, value, TopicKind::STATE, has == 3, {platform_.now(), false});
    }
    else input.seq = std::max(input.seq, seq);
  }
  void on_event_ack(NodeId src, Reader &in) {
    auto topic = in.u8();
    auto seq = in.u64();
    if (!in.complete()) return;
    events_.erase(std::remove_if(events_.begin(), events_.end(), [&](const PendingEvent &e) {
      return e.subscriber == src && e.topic == topic && e.seq <= seq;
    }), events_.end());
  }
  void service_events(uint64_t now) {
    Map<std::pair<uint8_t, uint64_t>, std::vector<NodeId>> retries;
    for (auto it = events_.begin(); it != events_.end();) {
      if (now < it->next) { ++it; continue; }
      if (it->attempts >= config_.timing.max_retries) { ++counters_.events_lost; it = events_.erase(it); continue; }
      ++it->attempts;
      it->next = now + (config_.timing.retry << std::min<uint8_t>(it->attempts, 4));
      retries[{it->topic, it->seq}].push_back(it->subscriber);
      ++it;
    }
    for (auto &[k, subs] : retries) {
      for (auto &e : events_)
        if (e.topic == k.first && e.seq == k.second) { send_pub(k.first, k.second, e.value, e.live, e.origin, subs); break; }
    }
  }
  bool subscribed(NodeId publisher, uint8_t topic) const { return wanted_.count(key(publisher, topic)) > 0; }
  TopicKind subscribed_kind(NodeId publisher, uint8_t topic) const {
    auto it = wanted_.find(key(publisher, topic));
    return it == wanted_.end() ? TopicKind::STATE : it->second;
  }
  void accept_input(NodeId src, uint8_t topic, uint64_t seq, const std::string &value, TopicKind kind, bool live,
                    Origin origin) {
    auto &input = inputs_[key(src, topic)];
    if (input.known && seq <= input.seq) return;  // Old or duplicate publication.
    bool had = input.known;
    std::string old = input.value;
    input.seq = seq; input.value = value; input.known = true;
    if (kind == TopicKind::STATE && had && old == value) return;
    if (!had && kind == TopicKind::STATE && !live) ++counters_.baselines;
    input.changed = platform_.now();
    input_changed(src, topic, seq, had, old, value, kind, live, origin);
  }

  // One queued LSA per pass, at least verify_gap apart: the WiFi stack of a
  // single-core BK72xx/ESP8266 needs the CPU between the long signature checks.
  void verify_lsas(uint64_t now) {
    if (pending_lsas_.empty() || now < next_verify_) return;
    auto pending = std::move(pending_lsas_.front());
    pending_lsas_.erase(pending_lsas_.begin());
    auto previous = lsas_.find(pending.lsa.node);
    uint32_t previous_boot = previous ? previous->boot : 0;
    auto result = lsas_.accept(crypto_, certs_, pending.lsa, now);
    if (result == Accept::NEW || result == Accept::INVALID) next_verify_ = platform_.now() + config_.timing.verify_gap;
    if (result == Accept::NEW) {
      routes_dirty_ = true;
      if (previous_boot && previous_boot != pending.lsa.boot) peer_rebooted(pending.lsa.node);
      want_key(pending.lsa.node);
      reflood(pending.packet, pending.index, pending.sender);
    } else if (result == Accept::INVALID || result == Accept::CONFLICT) {
      ++counters_.rejected;
    }
  }

  // --------------------------------------------------------------- clocks --
  // A peer's timestamp on this clock. Unsynced (the arrival time) until the
  // offset is known; a stamp past now is clamped (half a round trip of error).
  Origin local_time(NodeId peer, uint64_t stamp) {
    auto now = platform_.now();
    want_clock(peer, now);
    if (!clock_valid(peer)) return {now, false};
    int64_t local = int64_t(stamp) - clocks_[peer].offset;
    if (local > int64_t(now)) return {now, true};
    if (local < 0 || now - uint64_t(local) > MAX_EVENT_AGE) return {now, false};
    return {uint64_t(local), true};
  }
  bool clock_valid(NodeId peer) const {
    auto it = clocks_.find(peer);
    return it != clocks_.end() && it->second.valid && it->second.boot == peer_boot(peer) &&
           platform_.now() - it->second.measured < CLOCK_EXPIRY;
  }
  void want_clock(NodeId peer, uint64_t now) {
    if (peer == config_.node || !valid_node(peer)) return;
    auto it = clocks_.find(peer);
    if (it == clocks_.end()) {
      if (clocks_.size() >= MAX_CLOCKS) return;
      it = clocks_.emplace(peer, Clock{}).first;
      it->second.next = now;
    }
    it->second.used = now;
  }
  // Every peer a rule running here reads or commands, refreshed while used.
  void service_clocks(uint64_t now) {
    if (now >= next_clock_scan_) {
      next_clock_scan_ = now + config_.timing.retry * 5;
      for (auto &[_, runtime] : runtimes_)
        for (auto &symbol : runtime.spec->symbols) want_clock(symbol.at, now);
      for (auto it = clocks_.begin(); it != clocks_.end();)
        it = now - it->second.used > CLOCK_EXPIRY ? clocks_.erase(it) : std::next(it);
    }
    for (auto &[peer, c] : clocks_) {
      if (now < c.next) continue;
      bool synced = clock_valid(peer);
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u64(now);
      bool sent = find_route(routes_, peer) && send_secure(peer, Inner::TIME_REQ, inner);
      c.next = now + (sent && synced ? CLOCK_REFRESH : config_.timing.retry * 2);
    }
  }
  void on_time_request(NodeId src, Reader &in) {
    auto t1 = in.u64();
    if (!in.complete()) { ++counters_.rejected; return; }
    std::vector<uint8_t> inner;
    Writer w(inner);
    w.u64(t1); w.u64(platform_.now());
    send_secure(src, Inner::TIME_RSP, inner);
  }
  void on_time_response(NodeId src, uint32_t sender_boot, Reader &in) {
    auto t1 = in.u64(), t2 = in.u64();
    auto t3 = platform_.now();
    auto it = clocks_.find(src);
    if (!in.complete() || it == clocks_.end() || t1 > t3 || t3 - t1 > MAX_CLOCK_RTT) return;
    auto &c = it->second;
    uint32_t rtt = uint32_t(t3 - t1);
    int64_t offset = int64_t(t2) - int64_t((t1 + t3) / 2);
    bool adopt = !c.valid || c.boot != sender_boot || rtt <= c.rtt + CLOCK_SLACK;
    if (!adopt && rtt < c.candidate_rtt) { c.candidate_rtt = rtt; c.candidate_offset = offset; }
    if (!adopt && t3 - c.measured > CLOCK_RENEW) { rtt = c.candidate_rtt; offset = c.candidate_offset; adopt = true; }
    if (!adopt) return;
    c.offset = offset; c.rtt = rtt; c.measured = t3; c.boot = sender_boot; c.valid = true;
    c.candidate_rtt = UINT32_MAX;
  }

  // ------------------------------------------------------------- commands --
  // Actuator-side memory of applied dedupe keys, shared by local and remote
  // executors, so two executors acting on one event apply it once.
  bool remember(uint64_t dedupe) {
    if (!dedupe) return true;
    for (auto value : applied_) if (value == dedupe) return false;
    applied_[applied_next_] = dedupe;
    applied_next_ = (applied_next_ + 1) % applied_.size();
    return true;
  }
  bool command(const RuleSpec &rule, const Symbol &symbol, const char *value) {
    if (!mesh_usable()) return false;
    uint64_t dedupe = 0;
    if (current_tag_) {
      dedupe = mix(ref_value(rule.ref) ^ mix(current_tag_->event) ^ (uint64_t(++current_tag_->step) << 1));
      if (!dedupe) dedupe = 1;
    }
    if (symbol.at == config_.node) {
      auto *t = topic_config(symbol.at_topic);
      if (!t || !command_allowed(symbol.at_topic)) return false;
      if (!remember(dedupe)) { ++counters_.commands_deduped; return true; }
      applied_desired(symbol.at_topic, value);
      platform_.command(symbol.at_topic, value);
      ++counters_.commands_applied;
      if (auto *trace = traced()) { trace->issued = trace->applied = std::max(trace->applied, platform_.now()); }
      return true;
    }
    if (commands_.size() >= 32) return false;
    uint64_t seq = (uint64_t(boot_) << 32) | ++command_sequence_;
    auto now = platform_.now();
    uint64_t event = current_tag_ ? current_tag_->event : 0;
    commands_.push_back({symbol.at, symbol.at_topic, seq, dedupe, value, rule.digest, 0, 0, now, event,
                         rule.mode == RuleMode::ACTION ? now + ACTION_DEADLINE : 0});
    want_clock(symbol.at, now);
    if (auto *trace = traced()) { trace->issued = now; ++trace->outstanding; }
    service_commands(now);  // Sent now, not on the next loop pass.
    return true;
  }
  // The trace of the event the current run serves, if it is still the latest.
  Trace *traced() {
    if (!current_runtime_ || !current_tag_) return nullptr;
    auto &trace = current_runtime_->trace;
    return trace.open && trace.event == current_tag_->event ? &trace : nullptr;
  }
  Trace *traced(const PendingCommand &c) {
    auto runtime = runtimes_.find(c.rule);
    if (runtime == runtimes_.end()) return nullptr;
    auto &trace = runtime->second.trace;
    return trace.open && c.event && trace.event == c.event && trace.outstanding ? &trace : nullptr;
  }
  // Record the run once nothing it issued is in flight; commands applied later
  // by the same run (after a delay) replace the sample.
  void settle(RuleRuntime &runtime) {
    auto &t = runtime.trace;
    if (!t.open || t.outstanding || !t.issued) return;
    if (t.failed) {
      if (!t.recorded) ++runtime.timing.failed;
      t.open = false;
      return;
    }
    if (t.applied < t.issued) return;
    uint64_t total = t.applied - std::min(t.origin, t.applied);
    if (t.recorded) {
      runtime.timing.total.replace_last(total);
    } else {
      runtime.timing.total.add(total);
      t.recorded = true;
    }
    t.issued = 0;  // Until the run issues another command.
  }
  void service_commands(uint64_t now) {
    for (auto it = commands_.begin(); it != commands_.end();) {
      if (now < it->next) { ++it; continue; }
      if (it->attempts >= config_.timing.max_retries || (it->deadline && now >= it->deadline)) {
        ++counters_.commands_lost;
        // The actuator applies and records what arrives; what never did becomes
        // desired state the keepers deliver when it is back.
        if (!it->deadline) write_desired(it->peer, it->topic, it->value, it->issued);
        lost(*it);
        it = commands_.erase(it);
        continue;
      }
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u64(it->seq); w.u64(it->dedupe); w.u8(it->topic); w.text(it->value, MAX_VALUE);
      ++it->attempts;
      it->next = now + (config_.timing.retry << std::min<uint8_t>(it->attempts, 4));
      send_secure(it->peer, Inner::CMD, inner);
      ++it;
    }
  }
  // Sliding window: retries of one sequence number are duplicates, reordering
  // within 64 commands is allowed, anything older is refused.
  static bool fresh(Window &w, uint32_t boot, uint64_t seq) {
    if (boot != w.boot) w = {boot, 0, 0};
    if (seq > w.high) {
      auto shift = seq - w.high;
      w.bits = (shift >= 64 ? 0 : w.bits << shift) | 1;
      w.high = seq;
      return true;
    }
    auto age = w.high - seq;
    if (age >= 64 || (w.bits >> age & 1)) return false;
    w.bits |= uint64_t(1) << age;
    return true;
  }
  void on_command(NodeId src, uint32_t sender_boot, Reader &in) {
    auto seq = in.u64();
    auto dedupe = in.u64();
    auto topic = in.u8();
    auto value = in.text(MAX_VALUE);
    if (!in.complete()) { ++counters_.rejected; return; }
    CommandResult result = CommandResult::FORBIDDEN;
    auto allowed = subscribers_of(topic, Direction::COMMAND);
    if (command_allowed(topic) && std::find(allowed.begin(), allowed.end(), src) != allowed.end() &&
        (seq >> 32) == sender_boot) {
      auto &latest = latest_command_[{src, topic}];
      if (!fresh(windows_[src], sender_boot, seq)) {
        result = CommandResult::DUPLICATE;
      } else if (seq < latest) {
        // Commands set absolute values: a retry of an older command from the
        // same executor must not undo a newer one already applied.
        ++counters_.commands_stale;
        result = CommandResult::DUPLICATE;
      } else if (!remember(dedupe)) {
        ++counters_.commands_deduped;
        result = CommandResult::DUPLICATE;
      } else {
        applied_desired(topic, value);
        platform_.command(topic, value);
        ++counters_.commands_applied;
        latest = seq;
        result = CommandResult::OK;
        applied_at_ = platform_.now();
      }
    } else {
      ++counters_.commands_forbidden;
    }
    std::vector<uint8_t> ack;
    Writer w(ack);
    // When it was applied, on this clock (a duplicate: the last command applied).
    w.u64(seq); w.u8(uint8_t(result)); w.u64(applied_at_ ? applied_at_ : platform_.now());
    send_secure(src, Inner::CMD_ACK, ack);
  }
  void on_command_ack(NodeId src, Reader &in) {
    auto seq = in.u64();
    auto result = in.u8();
    auto stamp = in.u64();  // Actuator's clock.
    if (!in.complete()) return;
    for (auto it = commands_.begin(); it != commands_.end(); ++it) {
      if (it->peer != src || it->seq != seq) continue;
      auto c = *it;
      commands_.erase(it);
      if (result == uint8_t(CommandResult::FORBIDDEN)) { ++counters_.commands_lost; lost(c); return; }
      auto *trace = traced(c);
      if (!trace) return;
      // Applied between issue and this acknowledgement; without the
      // actuator's clock, at the acknowledgement.
      auto applied = local_time(src, stamp);
      trace->applied = std::max(trace->applied, std::max(c.issued, applied.at));
      --trace->outstanding;
      settle(runtimes_[c.rule]);
      return;
    }
    if (result == uint8_t(CommandResult::FORBIDDEN)) ++counters_.commands_lost;
  }
  void lost(const PendingCommand &c) {
    auto *trace = traced(c);
    if (!trace) return;
    trace->failed = true;
    --trace->outstanding;
    settle(runtimes_[c.rule]);
  }

  // -------------------------------------------------------------- keepers --
  // Log2 bucket of whole minutes since boot (0 under a minute), capped.
  uint8_t steady(uint64_t now) const {
    uint64_t minutes = (now - boot_at_) / 60000;
    uint8_t bucket = 0;
    while (minutes && bucket < MAX_STEADY) { minutes >>= 1; ++bucket; }
    return bucket;
  }
  // Every node ranks the same database the same way: relaying nodes it can
  // reach, steadiest first (capped, so nodes up for a day or more stop
  // reordering), then the lowest ID. A partition elects its own keepers.
  void elect_keepers() {
    Vec<std::pair<uint8_t, NodeId>> ranked;  // (instability, node)
    // A sitting keeper (as its own LSA says) counts KEEPER_BONUS buckets steadier.
    auto rank = [](const Lsa &lsa) {
      auto steady = std::min<uint8_t>(lsa.steady + (lsa.keeping ? KEEPER_BONUS : 0), STEADY_ESTABLISHED);
      return uint8_t(STEADY_ESTABLISHED - steady);
    };
    if (relay() && has_lsa_ && !store_failed_) ranked.push_back({rank(own_lsa_), config_.node});
    for (auto &e : lsas_.entries())
      if (e.lsa.node != config_.node && !e.lsa.storeless && willing(e.lsa.node) && find_route(routes_, e.lsa.node))
        ranked.push_back({rank(e.lsa), e.lsa.node});
    small_sort(ranked.begin(), ranked.end());
    std::vector<NodeId> next;
    for (size_t i = 0; i < ranked.size() && i < KEEPERS; ++i) next.push_back(ranked[i].second);
    small_sort(next.begin(), next.end());
    if (next == keepers_) return;
    auto old = std::move(keepers_);
    keepers_ = std::move(next);
    if (has_lsa_ && keeper() != own_lsa_.keeping) lsa_dirty_ = true;
    keepers_since_ = platform_.now();
    ++counters_.keeper_changes;
    // Desired states follow the keepers: new ones are pushed what this node
    // holds; one that stops being a keeper keeps only its own entities.
    for (auto &[k, d] : desired_) {
      if (!keeper() && (k >> 8) != config_.node) { d.held = false; continue; }
      if (!d.held) continue;
      for (auto p : keepers_)
        if (p != config_.node && std::find(old.begin(), old.end(), p) == old.end() &&
            std::find(d.pending.begin(), d.pending.end(), p) == d.pending.end()) {
          d.pending.push_back(p); d.next = 0; d.attempts = 0;
        }
    }
  }
  // A persisted rule set on a node the mesh has not elected for
  // KEEPER_HANDOVER is dropped: by then the elected keepers persisted theirs.
  void service_keepers(uint64_t now) {
    if (has_lsa_ && steady(now) != own_lsa_.steady) lsa_dirty_ = true;
    // Equally old nodes cross an uptime bucket at slightly different moments,
    // so an election can flap briefly; only a settled one counts either way.
    if (holding()) {
      unelected_since_ = 0;
      persist_rules();  // No-op once the copy is current.
      return;
    }
    if (keeper()) return;
    if (!persisted_epoch_) { unelected_since_ = 0; return; }
    if (!unelected_since_) unelected_since_ = now;
    if (now - unelected_since_ < KEEPER_HANDOVER) return;
    if (!save("rules", {})) return lose_store();
    persisted_epoch_ = 0;
  }

  // -------------------------------------------------------- desired state --
  // A STATE rule's commands are also the desired state of what they command,
  // kept in RAM on the actuator (owner) and on every keeper. A newer write wins
  // (last writer wins); the owner's answer is authoritative, so near-
  // simultaneous writes settle on what the actuator really applied. A rebooted
  // actuator gets the keepers' entries pushed back and converges; until it has
  // heard from them (or DESIRED_SYNC passed) its restored state is no write.
  bool is_keeper(NodeId node) const {
    if (node == config_.node) return keeper();
    return std::find(keepers_.begin(), keepers_.end(), node) != keepers_.end();
  }
  std::vector<NodeId> keeper_peers() const {
    std::vector<NodeId> out;
    for (auto k : keepers_) if (k != config_.node) out.push_back(k);
    return out;
  }
  // A STATE rule commands this entity (from `writer`, when given).
  bool managed(NodeId node, uint8_t topic, NodeId writer = 0) const {
    for (auto &[_, held] : rules_) {
      auto &rule = *held.spec;
      if (rule.mode != RuleMode::STATE || (writer && (!rule.candidate(writer) || (rule.open() && !willing(writer)))))
        continue;
      for (auto &s : rule.symbols)
        if (s.at == node && s.at_topic == topic && (s.access & ACCESS_COMMAND)) return true;
    }
    return false;
  }
  // This node's own topic whose state the mesh keeps without a rule.
  bool kept(uint8_t topic) const {
    auto *t = topic_config(topic);
    return t && t->keep && t->commandable && t->kind == TopicKind::STATE;
  }
  bool desired_here(NodeId node, uint8_t topic) const {
    return managed(node, topic) || (node == config_.node && kept(topic));
  }
  size_t kept_entries(NodeId owner) const {
    size_t n = 0;
    for (auto &[k, d] : desired_) n += (k >> 8) == owner && d.kept;
    return n;
  }
  bool owns(NodeId node, uint8_t topic) const {
    if (node != config_.node) return false;
    auto *t = topic_config(topic);
    return t && command_allowed(topic);
  }
  // A kept topic's entry carries a tag of the entity it was written for ("on:80#3fa2"),
  // so a firmware that renumbers its topics (an entity added before the lights) does
  // not apply a stale entry to another entity. Holders store and forward the text
  // unchanged; only the owner writes and checks the tag.
  static constexpr size_t TAG_SIZE = 5;
  std::string topic_tag(uint8_t topic) const {
    auto *t = topic_config(topic);
    uint16_t h = 0x811c;
    if (t) for (unsigned char c : t->entity) h = uint16_t((h ^ c) * 0x0193u);
    static const char *hex = "0123456789abcdef";
    return std::string{'#', hex[h >> 12], hex[(h >> 8) & 15], hex[(h >> 4) & 15], hex[h & 15]};
  }
  // What the owner stores for its own topic: kept topics are tagged.
  std::string own_entry(uint8_t topic, const std::string &value) const {
    if (managed(config_.node, topic) || !kept(topic) || value.size() + TAG_SIZE > MAX_VALUE) return value;
    return value + topic_tag(topic);
  }
  // The value of an entry for this node's own topic, or false when it was written
  // for another entity (or by a firmware that did not tag kept entries).
  bool own_value(uint8_t topic, const std::string &entry, std::string &value) const {
    if (managed(config_.node, topic) || !kept(topic)) {
      value = entry;
      return entry.find('#') == std::string::npos;
    }
    auto tag = topic_tag(topic);
    if (entry.size() <= TAG_SIZE || entry.compare(entry.size() - TAG_SIZE, TAG_SIZE, tag) != 0) return false;
    value = entry.substr(0, entry.size() - TAG_SIZE);
    return !value.empty();
  }
  // "on" agrees with "on:80": a light reports on/off, its command carries the brightness.
  static bool agrees(const std::string &state, const std::string &desired) {
    return desired == state || (desired.size() > state.size() && desired.compare(0, state.size(), state) == 0 &&
                                desired[state.size()] == ':');
  }
  static bool newer(int64_t at, NodeId stamper, uint32_t id, const Desired &d) {
    if (at != d.at) return at > d.at;
    if (stamper != d.stamper) return stamper > d.stamper;
    return id > d.id;
  }
  Desired *desired_slot(uint16_t k) {
    auto it = desired_.find(k);
    if (it != desired_.end()) return &it->second;
    if (desired_.size() >= MAX_DESIRED) {
      // Full: forget the oldest entry nobody waits on; refuse while all are in flight.
      auto victim = desired_.end();
      for (auto i = desired_.begin(); i != desired_.end(); ++i)
        if (i->second.pending.empty() && (victim == desired_.end() || i->second.at < victim->second.at)) victim = i;
      if (victim == desired_.end()) return nullptr;
      desired_.erase(victim);
    }
    return &desired_[k];
  }
  // Store a write and queue it for the holders that do not have it: a write made
  // here goes to every keeper and the owner; an owner passes what it took over
  // to the other keepers, a keeper to the owner.
  bool store_desired(uint16_t k, const std::string &value, int64_t at, NodeId stamper, uint32_t id, NodeId from) {
    auto *d = desired_slot(k);
    if (!d) { ++counters_.desired_refused; return false; }
    NodeId owner = k >> 8;
    bool own = owner == config_.node;
    d->value = value; d->at = at; d->stamper = stamper; d->id = id;
    d->held = own || keeper();
    d->kept = !managed(owner, uint8_t(k));
    d->pending.clear();
    if (own || from == config_.node)
      for (auto p : keeper_peers()) if (p != from) d->pending.push_back(p);
    if (!own && owner != from && (keeper() || from == config_.node)) d->pending.push_back(owner);
    d->next = 0; d->attempts = 0;
    return true;
  }
  // Executor side: a STATE rule's command to a remote entity was lost.
  void write_desired(NodeId node, uint8_t topic, const std::string &value, uint64_t now) {
    store_desired(key(node, topic), value, int64_t(now), config_.node, ++desired_seq_, config_.node);
  }
  // Owner side: a command (from any rule) was applied here.
  void applied_desired(uint8_t topic, const std::string &value) {
    if (!desired_here(config_.node, topic)) return;
    store_desired(key(config_.node, topic), own_entry(topic, value), int64_t(platform_.now()), config_.node,
                  ++desired_seq_, config_.node);
  }
  // Owner side: the entity changed. Its own echo of a command agrees; anything
  // else is a manual change (wall switch, HA, physical button) and a write,
  // except a state restored at boot or reported by a reconnecting gateway
  // device, which the mesh's desired state overrides (a change made at a member
  // while it was cut off is indistinguishable from its restored state).
  void local_desired(uint8_t topic, const std::string &value) {
    if (value == "unavailable" || value == "unknown" || !owns(config_.node, topic) ||
        !desired_here(config_.node, topic))
      return;
    auto k = key(config_.node, topic);
    auto it = desired_.find(k);
    std::string wanted;
    bool valid = it != desired_.end() && own_value(topic, it->second.value, wanted);
    bool agreed = valid && agrees(value, wanted);
    bool resynced = resync_.erase(topic);
    if (!resynced && claim_power_on(topic, value)) return;
    if (resynced || !desired_synced_) {
      // Applied from loop(): this runs inside the entity's own state callback.
      if (valid && !agreed) reconcile_.push_back({topic, wanted});
      return;
    }
    if (agreed) return;
    ++counters_.desired_manual;
    store_desired(k, own_entry(topic, value), int64_t(platform_.now()), config_.node, ++desired_seq_, config_.node);
  }
  // A power-on boot's state of each own kept light is a write, newer than
  // anything the keepers hold, only while the boot is young. Until this node is
  // synced each change replaces it: the light first reports its restored state,
  // then a boot script may switch it, and the last one is what power-on meant.
  bool claim_power_on(uint8_t topic, const std::string &value) {
    if (!power_on_ || !kept(topic) || managed(config_.node, topic) || value == "unavailable" ||
        value == "unknown" || !mesh_usable() || platform_.now() >= boot_at_ + DESIRED_SYNC_MAX)
      return false;
    if (power_claimed_.count(topic)) {
      if (desired_synced_) return false;
      auto it = desired_.find(key(config_.node, topic));
      std::string held;
      if (it != desired_.end() && own_value(topic, it->second.value, held) && agrees(value, held)) return true;
    } else {
      power_claimed_.insert(topic);
    }
    reconcile_.erase(std::remove_if(reconcile_.begin(), reconcile_.end(),
                                    [&](const auto &r) { return r.first == topic; }), reconcile_.end());
    ++counters_.desired_manual;
    return store_desired(key(config_.node, topic), own_entry(topic, value), int64_t(platform_.now()), config_.node,
                         ++desired_seq_, config_.node);
  }
  void claim_power_on_all() {
    if (!power_on_ || desired_synced_) return;
    for (auto &[topic, state] : topics_)
      if (state.known && !power_claimed_.count(topic)) claim_power_on(topic, state.value);
  }
  void on_desired(NodeId src, Reader &in) {
    claim_power_on_all();  // Before a keeper's older entry could be adopted over it.
    struct Entry { NodeId node; uint8_t topic; std::string value; uint32_t age; NodeId stamper; uint32_t id; };
    auto flags = in.u8();
    auto count = in.u8();
    if (!in.good() || flags > 1 || !count || count > MAX_DESIRED_BATCH) { ++counters_.rejected; return; }
    Vec<Entry> entries(count);
    for (auto &e : entries) {
      e.node = in.u8(); e.topic = in.u8(); e.value = in.text(MAX_VALUE);
      e.age = in.u32(); e.stamper = in.u8(); e.id = in.u32();
    }
    if (!in.complete()) { ++counters_.rejected; return; }
    bool reply = flags & 1;  // The sender wants this node's resulting entries back.
    auto now = int64_t(platform_.now());
    Vec<uint16_t> answer;
    Vec<size_t> echo;  // Refused entries for this node's own topics, sent back as received.
    for (size_t i = 0; i < entries.size(); ++i) {
      auto &e = entries[i];
      auto k = key(e.node, e.topic);
      auto it = desired_.find(k);
      bool own = owns(e.node, e.topic), authorised;
      if (!valid_node(e.node) || !valid_node(e.stamper) || !e.topic || e.topic > MAX_TOPICS || e.value.empty() ||
          e.value.find('\0') != std::string::npos) authorised = false;
      else if (own) authorised = desired_here(e.node, e.topic) && (is_keeper(src) || managed(e.node, e.topic, src));
      else if (keeper() && managed(e.node, e.topic))
        authorised = src == e.node || is_keeper(src) || managed(e.node, e.topic, src);
      else if (keeper())
        // A kept topic: only its owner and the other keepers speak for it, and
        // one owner cannot crowd the others out of this table.
        authorised = (src == e.node || is_keeper(src)) &&
                     ((it != desired_.end() && it->second.kept) || kept_entries(e.node) < MAX_KEPT_PER_NODE);
      else authorised = !reply && it != desired_.end() && (src == e.node || is_keeper(src));  // An answer to our push.
      std::string wanted;
      bool superseded = false;
      if (authorised && own && !own_value(e.topic, e.value, wanted)) {
        // Written for the entity this topic number used to be (or untagged by an
        // older firmware): never applied. The owner's current state supersedes it.
        authorised = false;
        auto state = topics_.find(e.topic);
        if (state != topics_.end() && state->second.known && desired_synced_)
          superseded = store_desired(k, own_entry(e.topic, state->second.value), now, config_.node, ++desired_seq_,
                                     config_.node);
      }
      if (!authorised) {
        ++counters_.desired_refused;
        // A sender that wants an answer retries until it gets one, so an entry
        // never taken here (a topic this owner no longer keeps, one written for
        // another entity, an owner over its share of a keeper's table) would be
        // retried forever: echoed unchanged, it settles the sender without
        // changing what it holds (the same write is never adopted twice).
        // Not after a newer write here: an owner's answer is adopted even when it
        // looks older, so the echo could overtake that write and restore the entry.
        bool owner_to_keeper = e.node == config_.node && is_keeper(src) && !superseded;
        bool keeper_to_owner = keeper() && src == e.node;
        if (reply && valid_node(e.stamper) && (owner_to_keeper || keeper_to_owner)) echo.push_back(i);
        continue;
      }
      int64_t at = now - int64_t(e.age);
      bool same = it != desired_.end() && it->second.stamper == e.stamper && it->second.id == e.id;
      // The owner's answer is what it applied: taken even when it looks older.
      bool adopt = !same && (it == desired_.end() || newer(at, e.stamper, e.id, it->second) || (!reply && src == e.node));
      if (adopt && store_desired(k, e.value, at, e.stamper, e.id, src)) {
        ++counters_.desired_adopted;
        if (own) {
          desired_synced_ = true;  // The keepers are pushing; later changes here are writes.
          ++counters_.desired_reconciled;
          platform_.command(e.topic, wanted);
        }
        it = desired_.find(k);
      }
      if (it == desired_.end()) continue;
      // An answer settles that holder, whatever it kept.
      if (!reply) it->second.pending.erase(std::remove(it->second.pending.begin(), it->second.pending.end(), src),
                                           it->second.pending.end());
      else if (it->second.held) answer.push_back(k);
    }
    if (!answer.empty()) send_desired(src, false, answer);
    if (!echo.empty()) {
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u8(0); w.u8(uint8_t(echo.size()));
      for (auto i : echo) {
        auto &e = entries[i];
        w.u8(e.node); w.u8(e.topic); w.text(e.value, MAX_VALUE); w.u32(e.age); w.u8(e.stamper); w.u32(e.id);
      }
      send_secure(src, Inner::DESIRED, inner);
    }
  }
  void send_desired(NodeId peer, bool reply, const Vec<uint16_t> &keys) {
    auto now = int64_t(platform_.now());
    for (size_t i = 0; i < keys.size(); i += MAX_DESIRED_BATCH) {
      size_t n = std::min(MAX_DESIRED_BATCH, keys.size() - i);
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u8(reply ? 1 : 0); w.u8(uint8_t(n));
      for (size_t j = i; j < i + n; ++j) {
        auto &d = desired_[keys[j]];
        w.u8(uint8_t(keys[j] >> 8)); w.u8(uint8_t(keys[j])); w.text(d.value, MAX_VALUE);
        w.u32(uint32_t(std::min<int64_t>(std::max<int64_t>(now - d.at, 0), UINT32_MAX)));
        w.u8(d.stamper); w.u32(d.id);
      }
      send_secure(peer, Inner::DESIRED, inner);
    }
  }
  void service_desired(uint64_t now) {
    claim_power_on_all();
    if (!desired_synced_ && now >= boot_at_ + DESIRED_SYNC) {
      auto keepers = keeper_peers();
      bool reachable = false;
      for (auto p : keepers) reachable |= find_route(routes_, p) != nullptr;
      if (keepers.empty() || reachable || now >= boot_at_ + DESIRED_SYNC_MAX) desired_synced_ = true;
    }
    for (auto &[topic, value] : reconcile_) {
      if (!command_allowed(topic)) continue;
      ++counters_.desired_reconciled;
      platform_.command(topic, value);
    }
    reconcile_.clear();
    Map<NodeId, Vec<uint16_t>> batches;
    for (auto it = desired_.begin(); it != desired_.end();) {
      auto &d = it->second;
      // A node that is neither the owner nor a keeper any more refuses the entry
      // and would be retried forever; it is given up after a dozen tries (a
      // keeper election flaps briefly around a reboot, so not at once).
      NodeId owner = NodeId(it->first >> 8);
      d.pending.erase(std::remove_if(d.pending.begin(), d.pending.end(), [&](NodeId p) {
                        return !certs_.usable(p) || (p != owner && !is_keeper(p) && d.attempts >= DESIRED_GIVE_UP);
                      }), d.pending.end());
      if (!d.held && (d.pending.empty() || d.attempts >= 12)) { it = desired_.erase(it); continue; }
      if (d.pending.empty() || now < d.next) { ++it; continue; }
      for (auto p : d.pending) if (find_route(routes_, p)) batches[p].push_back(it->first);
      if (d.attempts < 250) ++d.attempts;
      d.next = now + std::min<uint64_t>(config_.timing.retry << std::min<uint8_t>(d.attempts, 5), DESIRED_RETRY_CAP);
      ++it;
    }
    for (auto &[peer, keys] : batches) send_desired(peer, true, keys);
  }

  // ---------------------------------------------------------------- rules --
  bool read_input(const Symbol &symbol, std::string &value, uint64_t &changed) const {
    if (symbol.at == config_.node) {
      auto it = topics_.find(symbol.at_topic);
      if (it == topics_.end() || !it->second.known) return false;
      value = it->second.value; changed = it->second.changed;
      return true;
    }
    auto it = inputs_.find(key(symbol.at, symbol.at_topic));
    if (it == inputs_.end() || !it->second.known) return false;
    value = it->second.value; changed = it->second.changed;
    return true;
  }
  static bool matches(const Trigger &t, bool had, const std::string &old, const std::string &value, TopicKind kind,
                      bool live) {
    // First observation of a state after boot is not a transition (as HA at
    // startup) unless the publisher marks it live: it changed from a known
    // value and this subscriber missed it, e.g. because it was rebooting. A
    // `from` constraint then cannot be checked and does not match. Every event
    // is an occurrence, including the first one.
    if (!had && kind == TopicKind::STATE && !live) return false;
    if (had && kind == TopicKind::STATE && old == value) return false;
    if (t.has_from && t.from && (!had || old != *t.from)) return false;
    if (t.has_to && t.to && value != *t.to) return false;
    return true;
  }
  // Match the resolved publication location, not the member's canonical
  // address. Keep the event key in the publisher's namespace (node, exported
  // topic, sequence): local and remote executors see that same tuple, whereas
  // a member address combined with a gateway-local sequence is not unique.
  void input_changed(NodeId node, uint8_t topic, uint64_t seq, bool had, const std::string &old,
                     const std::string &value, TopicKind kind, bool live, Origin origin) {
    auto now = platform_.now();
    for (auto &[_, runtime] : runtimes_) {
      auto &rule = *runtime.spec;
      for (size_t i = 0; i < rule.triggers.size(); ++i) {
        auto &t = rule.triggers[i];
        auto *symbol = rule.symbol(t.entity);
        if (!symbol || symbol->at != node || symbol->at_topic != topic) continue;
        ++counters_.trigger_checks;
        // Any change cancels a pending hold for this trigger.
        runtime.holds.erase(std::remove_if(runtime.holds.begin(), runtime.holds.end(),
                                           [&](const Hold &h) { return h.trigger == i; }), runtime.holds.end());
        if (!matches(t, had, old, value, kind, live)) continue;
        ++counters_.trigger_matches;
        uint64_t event = mix(uint64_t(node) << 56 ^ uint64_t(topic) << 48 ^ uint64_t(i) << 40 ^ mix(seq));
        if (t.hold_ms) runtime.holds.push_back({i, now + t.hold_ms, event, origin});
        else fire(runtime, i, event, origin);
      }
    }
  }
  void fire(RuleRuntime &runtime, size_t trigger, uint64_t event, Origin origin) {
    using edge_rules::native::Result;
    using edge_rules::native::Truth;
    auto &rule = *runtime.spec;
    NetContext context(*this, rule);
    auto &id = rule.triggers[trigger].id;
    bool met = edge_rules::native::evaluate(rule.program, rule.program.admission, id, context) == Truth::YES;
    auto receipt = runtime.ledger->begin(runtime.fence, edge_rules::native::Producer::TRIGGER, ++runtime.sequence, met, id);
    if (receipt.result != Result::STARTED && receipt.result != Result::QUEUED) { ++counters_.runs_refused; return; }
    if (rule.program.mode == edge_rules::native::Mode::RESTART) { runtime.frames.clear(); runtime.tags.clear(); }
    edge_rules::native::Frame frame;
    if (!edge_rules::native::start_frame(*runtime.ledger, runtime.fence, receipt, frame)) { ++counters_.rule_errors; return; }
    runtime.tags[frame.run] = {event, 0};
    if (!runtime.trace.open || runtime.trace.event != event) {
      // A newer event takes over the trace; an unfinished older run goes unmeasured.
      runtime.trace = {};
      runtime.trace.event = event; runtime.trace.origin = origin.at; runtime.trace.open = true;
    }
    runtime.frames.push_back(std::move(frame));
    ++counters_.rule_runs;
  }
  void run_rules(uint64_t now) {
    using edge_rules::native::Tick;
    for (auto &[_, runtime] : runtimes_) {
      for (auto it = runtime.holds.begin(); it != runtime.holds.end();) {
        if (now < it->deadline) { ++it; continue; }
        auto hold = *it;
        it = runtime.holds.erase(it);
        fire(runtime, hold.trigger, hold.event, hold.origin);
      }
      NetContext context(*this, *runtime.spec);
      current_runtime_ = &runtime;
      for (auto &frame : runtime.frames) {
        current_tag_ = &runtime.tags[frame.run];
        for (int step = 0; step < 16 && !frame.done; ++step) {
          auto result = edge_rules::native::tick(runtime.spec->program, *runtime.ledger, frame, now, context);
          if (result == Tick::ERROR) ++counters_.rule_errors;
          if (result != Tick::READY) break;
        }
        current_tag_ = nullptr;
        if (frame.done) runtime.tags.erase(frame.run);
      }
      current_runtime_ = nullptr;
      settle(runtime);
      runtime.frames.erase(std::remove_if(runtime.frames.begin(), runtime.frames.end(),
                                          [](const edge_rules::native::Frame &f) { return f.done; }),
                           runtime.frames.end());
    }
  }

  Platform &platform_;
  Store &store_;
  Crypto &crypto_;
  NodeConfig config_;
  NodeId requested_node_{0};
  bool fault_{false}, configured_{false}, downgraded_{false}, ready_{false};
  // The rule store refused a write: the node leaves the keeper election until
  // it reboots, but keeps relaying and executing from RAM like any other node.
  bool store_failed_{false};
  std::string fault_reason_;
  PrivateKey private_{};
  PublicKey public_{}, anchor_{};
  uint32_t boot_{0};
  uint64_t boot_at_{0};
  uint32_t sequence_{0}, command_sequence_{0}, fences_{0};
  struct PendingLocal { uint8_t topic; std::string value; uint32_t age_ms; };
  std::deque<PendingLocal> pending_locals_;  // Reports made while the node was working (set_local).
  uint8_t depth_{0};
  struct Entered {
    explicit Entered(Node &node) : node(node) { ++node.depth_; }
    ~Entered() {
      // Applied one level deep, so what they set off queues behind them; a
      // bounded batch per unwind keeps a feedback loop from spinning here.
      for (size_t n = 0; node.depth_ == 1 && n < MAX_PENDING_LOCALS && !node.pending_locals_.empty(); ++n) {
        auto local = std::move(node.pending_locals_.front());
        node.pending_locals_.pop_front();
        node.apply_local(local.topic, local.value, local.age_ms);
      }
      --node.depth_;
    }
    Node &node;
  };
  Cert own_cert_{}, observed_cert_{};
  uint8_t own_flags_{0};
  bool credentials_legacy_{false};
  CertTable certs_;
  LsaDb lsas_;
  Lsa own_lsa_;
  Vec<Hosted> hosted_;
  bool has_lsa_{false}, lsa_dirty_{false}, routes_dirty_{false};
  uint8_t lsa_tokens_{UINT8_MAX};  // Changed-LSA budget (lsa_budget), capped at lsa_burst.
  uint64_t lsa_refill_at_{0};
  uint64_t last_lsa_{0}, next_cert_{0}, next_state_refresh_{0}, next_catalog_request_{0};
  Vec<Route> routes_;
  Map<NodeId, Vec<Route>> views_;  // Other nodes' routes, for elect(); reset on recompute.
  Vec<Link> links_;
  std::array<uint64_t, 256> seen_{};
  size_t seen_next_{0};
  Map<NodeId, SymmetricKey> pair_keys_;
  std::vector<NodeId> wanted_keys_;  // Pair keys derive_keys() still has to agree.
  Map<uint8_t, TopicState> topics_;
  // Rule memory.
  Catalog catalog_;
  bool has_catalog_{false};
  uint32_t persisted_epoch_{0};
  Map<RuleDigest, HeldRule> rules_;
  Set<RuleDigest> broken_;
  Map<RuleDigest, Fetch> fetches_;
  struct HeardEpoch { uint32_t epoch; uint64_t seen; };
  Map<NodeId, HeardEpoch> heard_epochs_;
  // Execution.
  Map<RuleDigest, RuleRuntime> runtimes_;
  RunTag *current_tag_{nullptr};
  RuleRuntime *current_runtime_{nullptr};
  Map<NodeId, Clock> clocks_;
  struct PendingLsa { Lsa lsa; std::vector<uint8_t> packet; size_t index; NodeId sender; };
  Vec<PendingLsa> pending_lsas_;  // At most one per node.
  uint64_t next_verify_{0};
  uint64_t next_clock_scan_{0};
  Map<NodeId, Subscription> subscriptions_;
  Map<uint16_t, TopicKind> wanted_;
  Map<uint16_t, InputState> inputs_;
  Vec<PendingCommand> commands_;
  uint64_t applied_at_{0};  // Last command this actuator applied.
  std::vector<NodeId> keepers_;  // Elected from the link state (elect_keepers), sorted.
  uint64_t unelected_since_{0}, keepers_since_{0};
  Map<uint16_t, Desired> desired_;  // By key(node, topic).
  uint32_t desired_seq_{0};
  bool desired_synced_{false};  // This actuator's own changes count as writes.
  bool power_on_{false};
  Set<uint8_t> power_claimed_;  // Own kept topics this power-on boot already wrote.
  Set<uint8_t> resync_;   // Gateway topics whose device reconnected: next report is reconciled.
  Vec<std::pair<uint8_t, std::string>> reconcile_;  // Desired states to apply on the next loop.
  // Publishing and actuation.
  Map<NodeId, Lease> leases_;
  Map<NodeId, Window> windows_;
  // Highest command sequence applied per (executor, topic); sequences include
  // the sender's boot, so they only grow.
  Map<std::pair<NodeId, uint8_t>, uint64_t> latest_command_;
  std::array<uint64_t, 64> applied_{};
  size_t applied_next_{0};
  Vec<PendingEvent> events_;
  Counters counters_;
};
}  // namespace esphome::edge_net
