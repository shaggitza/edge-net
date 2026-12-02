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
//   BOOTSTRAP  one-hop challenge     REPAIR  one-hop pairwise-authenticated control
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
#include <bitset>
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
constexpr uint8_t DESIRED_WANT_REPLY = 1, DESIRED_HAS_PROPOSAL_BASE = 4;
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
enum class PacketType : uint8_t {
  HELLO = 1, CERT = 2, LSA = 3, SECURE = 4, PUB = 5, BOOTSTRAP = 6, REPAIR = 7
};
enum class Inner : uint8_t {
  CAT_REQ = 1, CAT = 2, CMD = 3, CMD_ACK = 4, KEY = 5, KEY_REQ = 6, EV_ACK = 7,
  RULE_REQ = 8, RULE_PART = 9, SUB = 10, SUB_ACK = 11, TIME_REQ = 12, TIME_RSP = 13, DESIRED = 14,
  CMD2 = 15, DESIRED2 = 16, KEEP_QUERY = 19, KEEP_RECEIPT = 20, INV_PAGE = 21, GET_RECORD = 22, RECORD_RESULT = 23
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
  // Topology repair scheduling and cooldown after a sweep through the donors.
  uint64_t sync_interval{6000}, sync_stagger{2000};
  // Startup quiet gives a rejoining node time to fetch a signed catalog.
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
// lsas_superseded (legacy name): conflicting arrivals refused while an origin
// has a pinned LSA. Desired state: entries taken over from another holder, applied to an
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
    tx_link_ = 0; tx_budget_ = TX_BUDGET;
    links_ = Vec<Link>(config.scopes.size());  // Not assign(n, {}): no fill copy of a Link.
    reset_repair_state();
    topics_.clear();
    for (auto &t : config.topics) topics_[t.id] = {};
    return true;
  }

  // Boot never resumes earlier execution: the new boot counter is part of every
  // run fence, sequence number and pairwise envelope.
  void boot() {
    fault_ = configured_ = store_failed_ = false;
    own_flags_ = 0; credentials_legacy_ = false;
    reset_repair_state();
    clear_rules();
    retired_epoch_ = 0;
    boot_at_ = last_now_ = platform_.now();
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
      if (read == StoreRead::OK && (!save("credentials", {}) || !save("revocations", {}) ||
                                   !save("rules", {}) || !save("custody", {}) || !clear_retirement()))
        return set_fault("identity not persisted");
    }
    if (!crypto_.public_key(private_, public_)) return set_fault("identity invalid");
    ++boot_;
    std::vector<uint8_t> out;
    Writer w(out);
    w.raw(reinterpret_cast<const uint8_t *>("ENI2"), 4); w.bytes(private_); w.u32(boot_);
    if (!save("identity", out)) return set_fault("identity not persisted");
    lsa_counter_ = 0;
    // Desired-state write ids are (stamper, id): a counter restarting at zero
    // would repeat an earlier boot's id, and a keeper takes that write for the
    // one it already holds. Each boot numbers its writes in its own range.
    desired_seq_ = custody_sequence_ = 0; custody_ = {};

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
    read = read_store("retired", record);
    if (read == StoreRead::ERROR) return set_fault("retired unreadable");
    if (read == StoreRead::OK) {
      uint32_t epoch = 0;
      if (!restore_retired(record, epoch)) return set_fault("retired corrupt");
      if (epoch && !activate_retirement()) return set_fault("retired witness not persisted");
      retired_epoch_ = epoch;
    } else if (own_flags_ & FLOOR_ACTIVE) {
      return set_fault("retired missing");
    }
    read = load("rules", record);
    if (read == StoreRead::ERROR) return set_fault("rules unreadable");
    // Kept by a node that was a keeper when it last ran. Restored whatever it is
    // now (a newer catalog from neighbours supersedes it); a node the mesh does
    // not elect drops it once it has seen the mesh (service_keepers).
    if (read == StoreRead::OK && !restore_rules(record)) return set_fault("rules corrupt");
    if (!restore_custody()) return set_fault("custody journal corrupt");
    if (!restore_owner_values()) return set_fault("desired state corrupt");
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
      bool resuming = same && !mesh_usable();
      if (resuming) quiesce();
      uint8_t flags = same ? own_flags_ & FLOOR_ACTIVE : 0;
      if (!save_credentials(anchor, cert, cert, flags))
        return set_fault("credentials not persisted"), Install::STORAGE_FAILED;
      if (!same) certs_.clear();
      anchor_ = anchor; own_cert_ = observed_cert_ = cert; configured_ = true; config_.node = cert.node;
      own_flags_ = flags; credentials_legacy_ = false;
      certs_.accept(crypto_, anchor_, cert);
      if (resuming && !restore_owner_values()) return set_fault("desired state corrupt"), Install::STORAGE_FAILED;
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
    return install_bundle(bytes, nullptr);
  }
  // The adapter reserves space for the legacy store digest when upload begins.
  Install install_uploaded_bundle(std::vector<uint8_t> &bytes) {
    return install_bundle(bytes, &bytes);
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
    service_tx(now);
    bool topology = false;
    for (size_t i = 0; i < links_.size(); ++i) {
      if (links_[i].neighbours.expire(now, config_.timing.hold)) topology = true;
      if (now >= links_[i].next_hello) { send_hello(i); links_[i].next_hello = now + config_.timing.hello; }
    }
    derive_keys();
    expire_lsas(now);
    verify_lsas(now);
    if (topology) lsa_dirty_ = true;
    if (lsa_dirty_ && now >= last_lsa_ + config_.timing.lsa_min_interval && lsa_budget(now)) originate_lsa(false);
    else if (now >= last_lsa_ + config_.timing.lsa_refresh) originate_lsa(true);
    if (now >= next_cert_) { flood_cert(own_cert_); next_cert_ = now + config_.timing.cert_refresh; }
    service_syncs(now);
    if (routes_dirty_) recompute();
    if (rules_changed_ || ready(now) != ready_) reconcile();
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
  // The epoch of the rule copy in flash (0: none).
  uint32_t persisted_epoch() const { return persisted_epoch_; }
  uint32_t retired_epoch() const { return retired_epoch_; }
  const char *fault_reason() const { return fault_reason_; }
  bool configured() const { return mesh_usable(); }
  bool credential_present() const { return configured_; }
  bool suspended() const { return configured_ && (own_flags_ & SUSPENDED) && !revoked(); }
  bool reset_pending() const { return configured_ && (own_flags_ & RESET_PENDING); }
  uint32_t observed_generation() const { return configured_ ? observed_cert_.generation : 0; }
  uint32_t retained_epoch() const { return has_catalog_ ? catalog_.epoch : 0; }
  bool mesh_usable() const { return configured_ && !fault_ && !(own_flags_ & STATE_FLAGS) && !revoked(); }
  bool command_allowed(uint8_t topic) const {
    auto *t = topic_config(topic);
    return mesh_usable() && t && t->commandable && !topics_.at(topic).desired_blocked && (!t->foreign || (own_cert_.roles & ROLE_GATEWAY));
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
  // An elected keeper whose election has settled for background persistence.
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
  bool armed(const RuleDigest &digest) const {
    auto now = platform_.now();
    if (!mesh_usable() || !ready(now)) return false;
    auto runtime = runtimes_.find(digest);
    if (runtime == runtimes_.end()) return false;
    for (auto &symbol : runtime->second.spec->symbols) {
      bool read = symbol.access & ACCESS_READ;
      bool state = symbol.kind == TopicKind::STATE;
      if (symbol.at == config_.node) {
        if (read && state) {
          auto topic = topics_.find(symbol.at_topic);
          if (topic == topics_.end() || !topic->second.known) return false;
        }
        continue;
      }
      auto sub = subscriptions_.find(symbol.at);
      if (sub == subscriptions_.end() || !subscription_live(sub->second, now) ||
          !std::binary_search(sub->second.digests.begin(), sub->second.digests.end(), digest)) return false;
      if (!read) continue;
      auto input = inputs_.find(key(symbol.at, symbol.at_topic));
      if (input == inputs_.end() || !input->second.keyed ||
          (state && (!input->second.known || input->second.needs_baseline))) return false;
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
    for (auto &[peer, sub] : subscriptions_) f(SubscriptionView{peer, sub.digests.size(), subscription_live(sub, platform_.now()), sub.result});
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
    for (auto &[k, d] : desired_) {
      if ((k >> 8) == config_.node && !d.held) continue;
      f(DesiredView{NodeId(k >> 8), uint8_t(k), d.value, uint32_t(std::max<int64_t>(now - d.at, 0)), d.stamper,
                     d.pending.size(), d.held});
    }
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
    uint16_t remaining{0}, turns{0};
    RxEpisode state{RxEpisode::IDLE};
  };
  enum class TxResult : uint8_t { SENT, QUEUED, FULL, INVALID };
  struct TxJob {
    Vec<std::vector<uint8_t>> frames;
    size_t cursor{0};
    uint64_t started{0}, expires{0};
    uint32_t ticket{0}, repair_boot{0};
    NodeId to{0};
  };
  enum class RecordKind : uint8_t { CERT, LSA };
  enum class PageType : uint8_t { REQUEST, PAGE, BUSY, RESTART };
  enum class RecordStatus : uint8_t { INSTALLED, HELD, SUPERSEDED, MISSING, BUSY };
  static constexpr uint8_t INVENTORY_END = 255, INVENTORY_PAGE_SIZE = 8;
  static constexpr uint64_t TX_RETRY = 100, TX_JOB_TIMEOUT = 8000;
  static constexpr uint64_t RECORD_REQUEST_INTERVAL = 100;
  // Pace receiver requests on shared IP links, including successive pages.
  static constexpr uint64_t IP_REPAIR_INTERVAL = 500;
  static constexpr size_t IP_REPAIR_PACE_NEIGHBOURS = 12;
  static constexpr size_t TX_BUDGET = 32, TX_QUEUE = 8;
  struct Record {
    RecordKind kind{RecordKind::CERT};
    NodeId node{0};
    uint64_t version{0};
    bool before(const Record &other) const {
      return kind < other.kind || (kind == other.kind && node < other.node);
    }
    bool valid() const {
      return valid_node(node) && (kind == RecordKind::LSA || (kind == RecordKind::CERT && version <= UINT32_MAX));
    }
  };
  struct Inventory {
    Vec<Record> records;
    uint64_t expires{0};
    size_t link{0};
    NodeId peer{0};
    uint32_t boot{0}, session{0}, token{0};
  };
  struct Repair {
    size_t link{0};
    NodeId peer{0};
    uint32_t boot{0}, session{0}, snapshot{0}, ticket{0};
    uint64_t next{0}, next_record{0}, received_version{0}, tx_deadline{0}, enqueue_deadline{0};
    uint8_t cursor{0}, next_cursor{0}, count{0}, item{0}, attempts{0}, busy{0};
    bool direct{false}, requesting_record{false};
    Record previous;
    std::array<Record, INVENTORY_PAGE_SIZE> page{};
  };
  struct Bootstrap {
    NodeId peer{0};
    RecordKind kind{RecordKind::CERT};
    uint32_t requester_boot{0}, donor_boot{0}, ticket{0};
    std::array<uint8_t, 12> challenge{};
    uint64_t next{0};
  };
  struct Link {
    NeighbourTable neighbours;
    Reassembler reassembler;
    uint64_t next_hello{0}, next_sync{0};
    uint64_t bridge_admitted{0};  // Fixed proposal time; unsigned observations never renew it.
    NodeId bridge_pending{0};  // One proposal until actual signed reciprocal reachability.
    uint16_t fragment_id{0};
    RepairObservation repair_rx;
    RxObservation rx;
    uint64_t incarnation{0}, tx_retry{0}, bootstrap_serve_at{0};
    NodeId bootstrap_cursor{0};
    bool tx_observed{false};
    Bootstrap bootstrap, bootstrap_reply;
    std::bitset<256> tried;
    std::vector<TxJob> tx;
  };
  struct TopicState {
    bool desired_blocked{false};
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
    bool known{false}, needs_baseline{true};  // Only remote inputs use this cache.
    std::string value;
    uint64_t seq{0}, key_seq{0}, changed{0};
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
    uint32_t epoch;
    uint8_t symbol;
    uint64_t token, write_id;
    uint64_t deadline;  // ACTION rules: not sent after this; 0 = retries only.
    uint64_t base_version;  // The owner's committed version observed when issued.
  };
  // The stamper and its ID identify a write. Age is used for replica ordering
  // and eviction. Only the owner assigns a committed version.
  struct ProducerFloor { NodeId producer; PublicKey key; uint64_t id; };
  struct Desired {
    std::string value;
    int64_t at{0};
    NodeId stamper{0};
    uint64_t id{0};
    uint64_t owner_version{0};
    Vec<ProducerFloor> floors;
    uint32_t proposal_epoch{0};
    RuleDigest proposal_rule{};
    uint8_t proposal_symbol{0};
    uint64_t proposal_base{0};
    std::vector<NodeId> pending;  // Holders still to be told (until they answer).
    uint64_t next{0};
    uint8_t attempts{0};
    bool held{true};  // Owners can also retain an inactive commit for its version and floors.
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
    EncodedBytes bytes;
    std::unique_ptr<RuleSpec> spec;  // Stable address: runtimes point at it.
    NodeId elected{0};
  };
  struct RuleEntry {
    RuleDigest first;
    HeldRule second;
  };
  using RuleTable = Vec<RuleEntry>;
  template<class Table> static auto rule_slot(Table &table, const RuleDigest &digest) {
    if (table.empty()) return table.end();
    return std::lower_bound(table.begin(), table.end(), digest,
                            [](const RuleEntry &entry, const RuleDigest &key) { return entry.first < key; });
  }
  RuleTable::const_iterator find_rule(const RuleDigest &digest) const {
    auto entry = rule_slot(rules_, digest);
    return entry != rules_.end() && entry->first == digest ? entry : rules_.end();
  }

  struct Fetch {
    std::vector<uint8_t> data;
    uint16_t total{0};
    NodeId source{0};
    std::vector<NodeId> tried;
    uint8_t attempts{0};
    uint16_t chunk{RULE_CHUNK};  // Shrinks on timeouts: small lossy links lose big parts.
    uint64_t next{0};
  };
  // The SECURE pair key and the two authenticated boot numbers scope the
  // revision to an enrollment session. Legacy SUBs have no trailing version.
  static constexpr uint8_t SUB_GRANT_VERSION = 1;
  struct Activation {
    uint64_t revision{0};
    std::array<uint8_t, 16> nonce{};
    std::array<uint8_t, 32> request_hash{};
    uint32_t epoch{0};
  };
  struct SubReceipt {
    Activation request;
    SubResult result{SubResult::PENDING};
    uint64_t token{0};
  };
  // Publisher grant; retain the receipt separately through withdrawal/expiry.
  struct Lease {
    Vec<RuleDigest> digests;
    Vec<BindingEntry> entries;
    uint64_t expires{0}, token{0};
    bool expired{false};
  };
  struct Subscription {
    Vec<RuleDigest> digests;
    Activation request;
    SubResult result{SubResult::PENDING};
    uint64_t next{0}, first_send{0}, expires{0}, token{0};
    uint64_t drop{0};  // Abandon an unanswered withdrawal when its old grant lapses.
    Vec<std::pair<uint8_t, uint64_t>> desired_bases;
  };
  bool subscription_live(const Subscription &sub, uint64_t now) const {
    return sub.result == SubResult::OK && now < sub.expires && !grant_clock_discontinuous(now);
  }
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
    custody_ = {};
    verified_copy_epoch_ = 0;  // A failed operation cannot attest to or erase the last committed copy.
    lsa_dirty_ = true;
    elect_keepers();
  }
  static bool reserve_store_bytes(std::vector<uint8_t> &bytes, size_t size) {
#ifdef __cpp_exceptions
    try {
#endif
      bytes.reserve(size);
      return true;
#ifdef __cpp_exceptions
    } catch (const std::bad_alloc &) {
      return false;
    }
#endif
  }
  StoreRead read_store(const char *name, std::vector<uint8_t> &out) {
#ifdef __cpp_exceptions
    try {
#endif
      return store_.read(name, out);
#ifdef __cpp_exceptions
    } catch (const std::bad_alloc &) {
      return StoreRead::ERROR;
    }
#endif
  }
  Install write_store(const char *name, const std::vector<uint8_t> &data) {
#ifdef __cpp_exceptions
    try {
#endif
      return store_.write(name, data) ? Install::OK : Install::STORAGE_FAILED;
#ifdef __cpp_exceptions
    } catch (const std::bad_alloc &) {
      return Install::FULL;
    }
#endif
  }
  StoreRead load(const char *name, std::vector<uint8_t> &out) {
    auto read = read_store(name, out);
    if (read != StoreRead::OK) return read;
    if (out.empty()) return StoreRead::MISSING;  // Explicitly cleared record.
    if (out.size() < 32 || (!std::strcmp(name, "credentials") && out.size() > OWN_RECORD_CAP))
      return StoreRead::ERROR;
    auto length = out.size() - 32;
    auto digest = crypto_.sha256(out.data(), length);
    if (!std::equal(digest.begin(), digest.end(), out.begin() + length)) return StoreRead::ERROR;
    out.resize(length);
    return StoreRead::OK;
  }
  // Preserve the on-flash SHA-256 trailer used by existing installations.
  Install write_framed(const char *name, std::vector<uint8_t> &bytes) {
    auto length = bytes.size();
    auto digest = crypto_.sha256(bytes.data(), length);
    bytes.insert(bytes.end(), digest.begin(), digest.end());  // Caller reserved the trailer.
    auto result = write_store(name, bytes);
    bytes.resize(length);
    return result;
  }
  Install save_record(const char *name, const std::vector<uint8_t> &data) {
    if (data.empty()) return write_store(name, data);
    std::vector<uint8_t> framed;
    if (data.size() > MAX_BUNDLE || !reserve_store_bytes(framed, data.size() + 32)) return Install::FULL;
    framed.insert(framed.end(), data.begin(), data.end());
    return write_framed(name, framed);
  }
  bool save(const char *name, const std::vector<uint8_t> &data) {
    return save_record(name, data) == Install::OK;
  }
  static constexpr uint8_t SUSPENDED = 1, RESET_PENDING = 2;
  static constexpr uint8_t FLOOR_ACTIVE = 4;
  static constexpr uint8_t STATE_FLAGS = SUSPENDED | RESET_PENDING;
  static constexpr size_t OWN_BODY = 4 + PUBLIC_KEY + 2 * CERT_SIZE + 1, OWN_RECORD_CAP = 320;
  static_assert(OWN_BODY == 249 && OWN_BODY + 32 <= OWN_RECORD_CAP, "bounded ENK2");
  bool save_credentials(const PublicKey &anchor, const Cert &installed, const Cert &observed, uint8_t flags) {
    // Encode both certificates and the flags directly into one framed buffer.
    std::vector<uint8_t> out;
    if (!reserve_store_bytes(out, OWN_BODY + 32)) return false;
    Writer w(out, OWN_BODY + 32);
    w.raw(reinterpret_cast<const uint8_t *>("ENK2"), 4); w.bytes(anchor);
    for (auto *cert : {&installed, &observed}) {
      w.raw(reinterpret_cast<const uint8_t *>("ENC1"), 4);
      w.u8(cert->node); w.u8(cert->roles); w.u32(cert->generation);
      w.bytes(cert->key); w.bytes(cert->signature);
    }
    w.u8(flags);
    if (!w.good() || out.size() != OWN_BODY) return false;
    auto digest = crypto_.sha256(out.data(), out.size()); w.bytes(digest);
    return out.size() == OWN_BODY + 32 && write_store("credentials", out) == Install::OK;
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
    uint8_t state = flags & STATE_FLAGS;
    if (!r.complete() || (requested_node_ && installed.node != requested_node_) || installed.key != public_ ||
        installed.node != observed.node || !verify_cert(crypto_, anchor, installed) ||
        !verify_cert(crypto_, anchor, observed) || observed.generation < installed.generation ||
        (flags & ~(STATE_FLAGS | FLOOR_ACTIVE)) || (state != 0 && state != SUSPENDED && state != RESET_PENDING))
      return false;
    if (state == SUSPENDED) {
      if (observed.generation <= installed.generation) return false;
    } else if (!(installed == observed) || (state == RESET_PENDING && installed.revoked())) return false;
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
    windows_.clear(); latest_command_.clear(); desired_.clear(); resync_.clear();
    desired_synced_ = false; pending_lsas_ = {}; pending_lsa_count_ = 0; catalog_hints_ = {};
    routes_.clear(); views_.clear(); keepers_.clear(); hosted_.clear();
    lsas_.withdraw_bodies(); has_lsa_ = false;
    reset_repair_state();
    for (auto &link : links_) {
      link.neighbours = {}; link.reassembler = {}; link.next_hello = 0;
      link.bridge_pending = 0; link.bridge_admitted = 0;
    }
    for (auto &[_, state] : topics_) { state.keyed = false; state.keyed_for.clear(); state.live = false; }
    for (auto &[_, held] : rules_) held.elected = 0;
    platform_.mesh_quiesced();
  }
  bool finish_reset() {
    // Valid pending record alone authorizes this idempotent boot-time completion.
    quiesce();
    custody_ = {}; custody_pins_.clear();
    if (!save("rules", {}) || !save("custody", {}) || !save("revocations", {}) || !clear_retirement()) {
      set_fault("trust reset failed"); return false;
    }
    retired_epoch_ = 0;
    clear_rules(); certs_.clear();
    lsas_.clear(); sub_receipts_.clear();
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
      own_flags_ = SUSPENDED | (own_flags_ & FLOOR_ACTIVE);
      quiesce();
      if (!save_credentials(anchor_, own_cert_, cert, own_flags_)) {
        set_fault("credentials not persisted"); return Accept::INVALID;
      }
      observed_cert_ = cert; credentials_legacy_ = false;
      certs_.accept(crypto_, anchor_, cert);
      lsas_.on_key_replaced(cert.node, cert.key);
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
    auto slot = certs_.slot(node);
    if (slot >= 0) {
      auto &pending = pending_lsas_[slot];
      if (!pending.packet.empty()) { pending = {}; --pending_lsa_count_; }
      if (key_changed) {
        catalog_hints_[slot] = {};
        lsas_.on_key_replaced(node, certs_.at(slot).key);
      }
    }
    lsas_.expire(certs_, platform_.now(), config_.timing.lsa_lifetime);
    pair_keys_.erase(node);
    wanted_keys_.erase(std::remove(wanted_keys_.begin(), wanted_keys_.end(), node), wanted_keys_.end());
    want_key(node);
    if (key_changed || !certs_.usable(node)) {
      cancel_peer_repair(node);
      // Leases/group keys and sequence windows belong to an identity, not just
      // its numeric address. A replacement may legitimately start at boot 1.
      if (key_changed) {
        sub_receipts_.erase(node);
      }
      for (auto &[digest, held] : rules_)
        for (auto &symbol : held.spec->symbols)
          if (symbol.at == node && (symbol.access & ACCESS_COMMAND)) { stop_runtime(digest); break; }
      peer_rebooted(node);
    }
    revalidate_leases();  // Current RELAY eligibility, including remote open-rule grants.
    if (gateway_lost) {
      // Cancel queued member/foreign work at the actual adapter as well.
      for (auto &link : links_) link.tx.clear();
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
          observed_cert_ = cert; own_flags_ = SUSPENDED | (own_flags_ & FLOOR_ACTIVE); credentials_legacy_ = true;
          certs_.accept(crypto_, anchor_, cert);
        }
        // A verified superseded own ENV is not a second authority or corruption.
      } else if (certs_.accept(crypto_, anchor_, cert) != Accept::NEW) return false;
    }
    return r.complete();
  }

  // ---------------------------------------------------------- rule memory --
  static constexpr size_t RETIRED_BYTES = 12;
  // Some stores represent an erase as a zero-length write. Use an explicit
  // reset marker so a zero-length retirement record always faults at boot.
  static constexpr std::array<uint8_t, 4> RETIRED_CLEARED{'E', 'R', 'F', '0'};
  bool clear_retirement() {
    std::vector<uint8_t> record;
    auto read = read_store("retired", record);
    if (read == StoreRead::MISSING) return true;
    if (read != StoreRead::OK) return false;
    if (std::equal(RETIRED_CLEARED.begin(), RETIRED_CLEARED.end(), record.begin(), record.end())) return true;
    if (!reserve_store_bytes(record, RETIRED_CLEARED.size())) return false;
    record.assign(RETIRED_CLEARED.begin(), RETIRED_CLEARED.end());
    return write_store("retired", record) == Install::OK;
  }
  std::array<uint8_t, RETIRED_BYTES> retired_record(uint32_t epoch) {
    std::array<uint8_t, RETIRED_BYTES> record{'E', 'R', 'F', '1'};
    std::array<uint8_t, PUBLIC_KEY + 4> context{};
    std::copy(anchor_.begin(), anchor_.end(), context.begin());
    for (size_t i = 0; i < 4; ++i) context[PUBLIC_KEY + i] = record[8 + i] = uint8_t(epoch >> (24 - 8 * i));
    // Bind the floor to its anchor and detect accidental epoch corruption.
    auto hash = crypto_.sha256(context.data(), context.size());
    std::copy_n(hash.begin(), 4, record.begin() + 4);
    return record;
  }
  bool restore_retired(const std::vector<uint8_t> &record, uint32_t &epoch) {
    if (std::equal(RETIRED_CLEARED.begin(), RETIRED_CLEARED.end(), record.begin(), record.end()))
      return !(own_flags_ & FLOOR_ACTIVE);
    if (!configured_ || record.size() != RETIRED_BYTES) return false;
    Reader epoch_field(record.data() + 8, 4);
    epoch = epoch_field.u32();
    auto expected = retired_record(epoch);
    if (!epoch || epoch > MAX_EPOCH || !std::equal(expected.begin(), expected.end(), record.begin())) return false;
    return true;
  }
  bool activate_retirement() {
    if (own_flags_ & FLOOR_ACTIVE) return true;
    uint8_t next_flags = own_flags_ | FLOOR_ACTIVE;
    if (!save_credentials(anchor_, own_cert_, observed_cert_, next_flags)) return false;
    own_flags_ = next_flags; credentials_legacy_ = false;
    return true;
  }
  struct Retirement {
    std::vector<uint8_t> record, readback;
  };
  bool prepare_retirement(uint32_t epoch, Retirement &floor) {
    if (epoch <= retired_epoch_) return true;
    if (!reserve_store_bytes(floor.record, RETIRED_BYTES) ||
        !reserve_store_bytes(floor.readback, RETIRED_BYTES)) return false;
    auto record = retired_record(epoch);
    floor.record.assign(record.begin(), record.end());
    return true;
  }
  Install commit_retirement(uint32_t epoch, Retirement &floor) {
    if (floor.record.empty()) return Install::OK;
    auto result = write_store("retired", floor.record);
    if (result != Install::OK) return result;
    if (read_store("retired", floor.readback) != StoreRead::OK || floor.readback != floor.record)
      return Install::STORAGE_FAILED;
    if (!activate_retirement()) return Install::STORAGE_FAILED;
    retired_epoch_ = epoch;
    return Install::OK;
  }
  // Validate a complete bundle without touching the rules or any live runtime.
  Install stage_bundle(const std::vector<uint8_t> &bytes, Catalog &catalog, RuleTable &staged) {
    if (bytes.empty() || bytes.size() > MAX_BUNDLE) return Install::INVALID;
    EncodedBytes backing;
    if (!backing.try_copy(bytes.data(), bytes.size())) return Install::FULL;
    Bundle bundle;
    if (!decode_bundle(backing, bundle) || !verify_catalog(crypto_, anchor_, bundle.catalog) ||
        bundle.rules.size() != bundle.catalog.rules.size()) return Install::INVALID;
    catalog = std::move(bundle.catalog);
    if (catalog.epoch < retired_epoch_ || (has_catalog_ && catalog.epoch < catalog_.epoch)) return Install::STALE;
    if (has_catalog_ && catalog.epoch == catalog_.epoch && catalog.rules != catalog_.rules) return Install::CONFLICT;
    if (!staged.try_reserve(catalog.rules.size())) return Install::FULL;
    for (auto &digest : catalog.rules) staged.try_push_back(RuleEntry{digest, {}});
    for (auto &bytes : bundle.rules) {
      HeldRule held;
      held.bytes = std::move(bytes);
      held.spec.reset(new (std::nothrow) RuleSpec);
      if (!held.spec) return Install::FULL;
      if (!decode_rule(crypto_, held.bytes, *held.spec) || !held.spec->version) return Install::INVALID;
      const auto &digest = held.spec->digest;
      auto slot = rule_slot(staged, digest);
      if (slot == staged.end() || slot->first != digest || slot->second.spec) return Install::INVALID;
      for (auto &entry : staged)
        if (entry.second.spec && entry.second.spec->automation_id == held.spec->automation_id) return Install::INVALID;
      slot->second = std::move(held);
    }
    return Install::OK;
  }
  bool restore_rules(const std::vector<uint8_t> &record) {
    Catalog catalog;
    RuleTable staged;
    if (!configured_) return false;
    auto result = stage_bundle(record, catalog, staged);
    if (result == Install::STALE) {
      // Remember the authenticated flash epoch for custody without executing it.
      persisted_epoch_ = catalog.epoch;
      return true;
    }
    if (result != Install::OK) return false;
    // Legacy records and a complete keeper write interrupted before the floor
    // write are both verified and fenced before they can execute.
    Retirement floor;
    if (!prepare_retirement(catalog.epoch, floor) || commit_retirement(catalog.epoch, floor) != Install::OK)
      return false;
    persisted_epoch_ = catalog.epoch;
    publish_bundle(std::move(catalog), std::move(staged));
    return true;
  }
  Install install_bundle(const std::vector<uint8_t> &bytes, std::vector<uint8_t> *upload) {
    Entered entered(*this);
    if (fault_) return Install::STORAGE_FAILED;
    if (!mesh_usable()) return Install::UNCONFIGURED;
    Catalog catalog;
    RuleTable staged;
    auto result = stage_bundle(bytes, catalog, staged);
    if (result != Install::OK) return result;
    bool changed = !complete() || catalog.epoch != catalog_.epoch;
    Retirement floor;
    if (!prepare_retirement(catalog.epoch, floor)) return Install::FULL;
    bool persist = keeper() && persisted_epoch_ != catalog.epoch;
    if (persist) {
      if (store_failed_) return Install::STORAGE_FAILED;
      // The signed complete record can recover a floor write interrupted by
      // power loss. A refused rule write leaves the old floor and RAM intact.
      result = upload && upload->capacity() - upload->size() >= 32 ? write_framed("rules", *upload)
                                                                   : save_record("rules", bytes);
      if (result == Install::STORAGE_FAILED) lose_store();
      if (result != Install::OK) return result;
    }
    result = commit_retirement(catalog.epoch, floor);
    if (result != Install::OK) {
      if (result == Install::STORAGE_FAILED || persist) set_fault("retired write failed");
      return result;
    }
    if (persist) { persisted_epoch_ = catalog.epoch; lsa_dirty_ = true; }
    if (!changed) return Install::DUPLICATE;
    publish_bundle(std::move(catalog), std::move(staged));
    // Publication is already durable. If the host cannot build execution
    // state, keep effects stopped and retry reconciliation on the next loop.
#ifdef __cpp_exceptions
    try {
#endif
      reconcile();
#ifdef __cpp_exceptions
    } catch (const std::bad_alloc &) {
      stop_rules();
      subscriptions_.clear(); wanted_.clear(); inputs_.clear();
      rules_changed_ = true;
    }
#endif
    return Install::OK;
  }
  void publish_bundle(Catalog &&catalog, RuleTable &&staged) {
    accept_catalog(std::move(catalog));
    for (auto &entry : staged) {
      auto previous = rule_slot(rules_, entry.first);
      if (previous == rules_.end() || previous->first != entry.first) continue;
      auto &old = previous->second;
      auto &replacement = entry.second;
      // Preserve current bindings and the RuleSpec address used by runs.
      for (size_t i = 0; i < old.spec->symbols.size(); ++i) {
        replacement.spec->symbols[i].at = old.spec->symbols[i].at;
        replacement.spec->symbols[i].at_topic = old.spec->symbols[i].at_topic;
      }
      *old.spec = std::move(*replacement.spec);
      replacement.spec = std::move(old.spec);
      replacement.elected = old.elected;
    }
    rules_ = std::move(staged);
    fetches_.clear();
    rules_changed_ = true;
  }
  void clear_rules() {
    stop_rules();
    rules_.clear(); fetches_.clear(); leases_.clear(); subscriptions_.clear(); wanted_.clear();
    catalog_ = {}; has_catalog_ = false; verified_copy_epoch_ = persisted_epoch_ = 0; rules_changed_ = false;
  }
  // Adopt a newer verified catalog: removed rules and their pending effects
  // are fenced before releasing the bytes their runtimes reference.
  void accept_catalog(Catalog &&catalog) {
    if (has_catalog_ && catalog.epoch == catalog_.epoch) return;
    catalog_ = std::move(catalog); has_catalog_ = true;
    for (auto &[peer, sub] : subscriptions_) invalidate_subscription(peer, sub);
    // Previous grant tokens are epoch-bound. Rotate the affected keys and
    // abandon queued events before any subsequent receive or local callback.
    leases_.clear();
    events_.clear();
    for (auto &[_, topic] : topics_) {
      if (!topic.keyed_for.empty()) ++counters_.key_rotations;
      topic.keyed = false; topic.keyed_for.clear();
    }
    clear_unarmed_holds();
    for (auto it = rules_.begin(); it != rules_.end();) {
      if (catalog_.contains(it->first)) { ++it; continue; }
      stop_runtime(it->first);
      it = rules_.erase(it);
    }
    for (auto it = fetches_.begin(); it != fetches_.end();)
      it = catalog_.contains(it->first) ? std::next(it) : fetches_.erase(it);
  }
  bool add_rule(const RuleDigest &digest, const std::vector<uint8_t> &bytes) {
    size_t used = bytes.size();
    for (auto &[_, held] : rules_) used += held.bytes.size();
    if (used > MAX_RULE_MEMORY || !catalog_.contains(digest) || find_rule(digest) != rules_.end()) return false;
    HeldRule held;
    if (!held.bytes.try_copy(bytes.data(), bytes.size())) return false;
    held.spec.reset(new (std::nothrow) RuleSpec);
    if (!held.spec) return false;
    // The decoder reports malformed input and resource refusal together.
    // Either may be retried, so do not mark the digest permanently broken.
    if (!decode_rule(crypto_, held.bytes, *held.spec) || held.spec->digest != digest || !held.spec->version) return false;
    for (auto &entry : rules_)
      if (entry.second.spec->automation_id == held.spec->automation_id) return false;
    size_t index = rules_.empty() ? 0 : rule_slot(rules_, digest) - rules_.begin();
    if (!rules_.try_push_back(RuleEntry{digest, std::move(held)})) return false;
    std::rotate(rules_.begin() + index, rules_.end() - 1, rules_.end());
    return true;
  }
  // Keepers persist only complete sets. Encode directly into the store buffer.
  bool persist_rules() {
    if (!mesh_usable()) return false;
    if (!holding() || !complete() || persisted_epoch_ == catalog_.epoch) return true;
    if (store_failed_) return false;
    size_t catalog_size = 9 + RuleDigest{}.size() * catalog_.rules.size() + SIGNATURE;
    size_t size = 7 + catalog_size;
    for (auto &[_, held] : rules_) size += 2 + held.bytes.size();
    std::vector<uint8_t> record;
    if (!reserve_store_bytes(record, size + 32)) return false;
    Writer w(record);
    w.raw(reinterpret_cast<const uint8_t *>("ENU1"), 4); w.u16(uint16_t(catalog_size));
    w.raw(reinterpret_cast<const uint8_t *>("ENM1"), 4); w.u32(catalog_.epoch); w.u8(uint8_t(catalog_.rules.size()));
    for (auto &digest : catalog_.rules) w.bytes(digest);
    w.bytes(catalog_.signature); w.u8(uint8_t(rules_.size()));
    for (auto &[_, held] : rules_) { w.u16(uint16_t(held.bytes.size())); w.raw(held.bytes.data(), held.bytes.size()); }
    if (!w.good()) return false;
    auto result = write_framed("rules", record);
    if (result == Install::STORAGE_FAILED) lose_store();
    if (result != Install::OK) return false;
    persisted_epoch_ = catalog_.epoch;
    lsa_dirty_ = true;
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
    if (catalog.epoch < retired_epoch_ || (has_catalog_ && catalog.epoch <= catalog_.epoch)) return;
    if (!verify_catalog(crypto_, anchor_, catalog)) { ++counters_.rejected; return; }
    Retirement floor;
    if (!prepare_retirement(catalog.epoch, floor)) return;
    auto result = commit_retirement(catalog.epoch, floor);
    if (result == Install::FULL) return;
    if (result != Install::OK) return set_fault("retired write failed");
    accept_catalog(std::move(catalog));
    persist_rules();  // Only an empty catalog is complete at once; a failure only ends keeping.
    reconcile();
  }
  // Pull missing rules, a bounded number at a time, from neighbours that already
  // advertise this epoch, then from any reachable node.
  void service_fetches(uint64_t now) {
    if (!has_catalog_) return;
    for (auto &digest : catalog_.rules) {
      if (find_rule(digest) != rules_.end()) continue;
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
    for (size_t i = 0; i < certs_.size(); ++i) {
      auto node = certs_.at(i).node;
      const auto &hint = catalog_hints_[i];
      if (hint.epoch == catalog_.epoch && now - hint.seen <= config_.timing.hold && untried(node) && lsas_.find(node))
        return node;
    }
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
    auto it = find_rule(digest);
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
    return now >= boot_at_ + config_.timing.quiet;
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
      auto cost = inbound + outbound;
      if (cost < best_cost || (rule.open() && cost == best_cost && candidate < best)) {
        best = candidate;
        best_cost = cost;
      }
    };
    if (!rule.open()) {
      for (auto candidate : rule.candidates) consider(candidate);
      return best;
    }
    // The cost comparison breaks open-rule ties by node ID.
    consider(config_.node);
    for (auto &e : lsas_.entries()) if (e.lsa.node != config_.node) consider(e.lsa.node);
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
      if (rule_moved) {
        stop_runtime(digest);
        for (auto &[peer, sub] : subscriptions_)
          if (std::binary_search(sub.digests.begin(), sub.digests.end(), digest)) invalidate_subscription(peer, sub);
        changed = true;
      }
    }
    return changed;
  }
  void reconcile() {
    rules_changed_ = false;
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
      bool by_rule = managed(owner, topic);
      if (owner == config_.node) {
        bool by_topic = kept(topic);
        bool active = by_rule || by_topic;
        if (d.held != active || (!by_rule && by_topic && !d.kept)) {
          d.held = active;
          d.pending.clear();
          if (active) for (auto p : keeper_peers()) d.pending.push_back(p);
          d.next = 0; d.attempts = 0;
        }
        d.kept = !by_rule && by_topic;
        ++it;
        continue;
      }
      if (by_rule || d.kept) { ++it; continue; }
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
        sub.drop = platform_.now() + config_.timing.lease;
      }
    for (auto &[peer, list] : want) {
      auto found = subscriptions_.find(peer);
      if (found != subscriptions_.end() && found->second.digests == list) continue;
      auto &sub = subscriptions_[peer];
      sub = {};
      sub.digests = list;
      invalidate_input_baselines(peer);
    }
    for (auto it = inputs_.begin(); it != inputs_.end();)
      it = wanted_.count(it->first) ? std::next(it) : inputs_.erase(it);
    clear_unarmed_holds();
  }
  void invalidate_input_baselines(NodeId peer) {
    for (auto &[k, input] : inputs_) {
      if ((k >> 8) != peer) continue;
      input.keyed = input.known = false;
      input.needs_baseline = true;
      input.next_request = 0;
    }
  }
  void invalidate_subscription(NodeId peer, Subscription &sub) {
    sub.request = {};
    sub.result = SubResult::PENDING;
    sub.next = sub.expires = sub.token = 0;
    sub.desired_bases.clear();
    invalidate_input_baselines(peer);
  }
  void clear_unarmed_holds() {
    for (auto &[digest, runtime] : runtimes_)
      if (!runtime.holds.empty() && !armed(digest)) runtime.holds.clear();
  }
  std::array<uint8_t, 32> subscription_session(const PublicKey &remote, bool outgoing) const {
    // Bind the ordered grant to both enrollment keys and the anchor. The
    // pairwise envelope authenticates the addresses and both boot numbers.
    std::array<uint8_t, 3 * PUBLIC_KEY> context{};
    auto field = std::copy(anchor_.begin(), anchor_.end(), context.begin());
    auto &sender = outgoing ? public_ : remote;
    auto &receiver = outgoing ? remote : public_;
    field = std::copy(sender.begin(), sender.end(), field);
    std::copy(receiver.begin(), receiver.end(), field);
    return crypto_.sha256(context.data(), context.size());
  }
  static uint64_t grant_window(uint32_t duration) {
    // Allow a 1% relative rate difference and one millisecond of quantization.
    // Hardware timer bounds must be qualified before enabling this guarantee.
    auto scaled = uint64_t(duration) * 990 / 1000;
    return scaled ? scaled - 1 : 0;
  }
  bool grant_clock_discontinuous(uint64_t now) const {
    return now < last_now_ ||
           now - last_now_ > grant_window(uint32_t(std::min<uint64_t>(config_.timing.lease, UINT32_MAX)));
  }
  void observe_grant_clock(uint64_t now) {
    if (now == last_now_) return;
    bool discontinuous = grant_clock_discontinuous(now);
    last_now_ = now;
    bool unarmed = discontinuous;
    for (auto &[peer, sub] : subscriptions_) {
      if (discontinuous) {
        invalidate_subscription(peer, sub);
        if (sub.drop) sub.drop = now + config_.timing.lease;
      } else if (sub.result == SubResult::OK && now >= sub.expires) {
        // Keep any renewal in flight, but require a new key and baseline.
        sub.result = SubResult::PENDING;
        sub.expires = 0;
        invalidate_input_baselines(peer);
        unarmed = true;
      }
    }
    if (unarmed) clear_unarmed_holds();
    if (discontinuous && !leases_.empty()) {
      leases_.clear();
      subscribers_changed();
    }
  }
  void service_subscriptions(uint64_t now) {
    for (auto it = subscriptions_.begin(); it != subscriptions_.end();) {
      auto peer = it->first;
      auto &sub = it->second;
      if (sub.drop && now >= sub.drop) { it = subscriptions_.erase(it); continue; }
      ++it;
      auto *cert = certs_.usable(peer);
      if (now < sub.next || !cert || !find_route(routes_, peer)) continue;
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u32(epoch()); w.u8(uint8_t(sub.digests.size()));
      for (auto &d : sub.digests) w.bytes(d);
      bool new_request = !sub.request.revision || now - sub.first_send >= config_.timing.lease;
      if (new_request) {
        if (activation_revision_ == UINT64_MAX) continue;
        Activation request;
        request.revision = activation_revision_ + 1;
        request.epoch = epoch();
        if (!crypto_.random(request.nonce.data(), request.nonce.size())) continue;
        // The revision prefix guarantees nonce uniqueness within this session.
        for (size_t i = 0; i < 8; ++i) request.nonce[i] = uint8_t(request.revision >> (56 - 8 * i));
        activation_revision_ = request.revision;
        sub.request = request;
        sub.first_send = now;
      }
      w.u8(SUB_GRANT_VERSION); w.u64(sub.request.revision); w.bytes(sub.request.nonce);
      w.bytes(subscription_session(cert->key, true));
      if (new_request) sub.request.request_hash = crypto_.sha256(inner.data(), inner.size());
      send_secure(peer, Inner::SUB, inner);
      sub.next = now + config_.timing.retry;
    }
  }
  static void remember_desired_base(Vec<std::pair<uint8_t, uint64_t>> &bases, uint8_t topic, uint64_t version) {
    auto base = std::find_if(bases.begin(), bases.end(), [&](const auto &entry) { return entry.first == topic; });
    if (base == bases.end()) bases.try_push_back({topic, version});
    else base->second = std::max(base->second, version);
  }
  void on_sub_ack(NodeId src, Reader &in) {
    auto their_epoch = in.u32();
    auto result = in.u8();
    auto version = in.u8();
    auto request_epoch = in.u32();
    auto revision = in.u64();
    auto nonce = in.bytes<16>();
    auto hash = in.bytes<32>();
    auto token = in.u64();
    auto duration = in.u32();
    Vec<std::pair<uint8_t, uint64_t>> desired_bases;
    if (in.remaining()) {
      auto count = in.u8();
      std::bitset<MAX_TOPICS + 1> seen;
      if (count > MAX_TOPICS || !desired_bases.try_reserve(count)) return;
      for (uint8_t i = 0; i < count; ++i) {
        auto topic = in.u8();
        auto base = in.u64();
        if (!topic || topic > MAX_TOPICS || !base || seen.test(topic) ||
            !desired_bases.try_push_back({topic, base})) return;
        seen.set(topic);
      }
    }
    if (!in.complete() || version != SUB_GRANT_VERSION || result > uint8_t(SubResult::REFUSED)) {
      ++counters_.rejected; return;
    }
    auto now = platform_.now();
    observe_grant_clock(now);
    auto it = subscriptions_.find(src);
    if (it == subscriptions_.end()) return;
    auto &sub = it->second;
    auto &request = sub.request;
    if (!request.revision || request.revision != revision || request.nonce != nonce ||
        request.request_hash != hash || request.epoch != request_epoch || request_epoch != epoch()) return;
    if (their_epoch > epoch()) request_catalog(src);
    if (SubResult(result) == SubResult::OK) {
      if (their_epoch != epoch()) return;
      if (sub.digests.empty() && !token && !duration) { subscriptions_.erase(it); return; }
      auto expires = sub.first_send + grant_window(duration);
      if (sub.digests.empty() || !token || !duration || now >= expires) return;
      sub.token = token;
      sub.expires = expires;
      for (const auto &[topic, base] : sub.desired_bases) remember_desired_base(desired_bases, topic, base);
      sub.desired_bases = std::move(desired_bases);
      sub.next = now + std::min(config_.timing.sub_refresh, (expires - now) / 2);
    } else {
      sub.expires = 0;
      invalidate_input_baselines(src);
      sub.next = now + (SubResult(result) == SubResult::PENDING ? config_.timing.retry * 2 : config_.timing.sub_refresh);
    }
    sub.result = SubResult(result);
    sub.request = {};  // Consume the reply once. Renewal creates a new revision.
    clear_unarmed_holds();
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
      auto it = find_rule(digest);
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
  void send_sub_receipt(NodeId src, const SubReceipt &receipt) {
    auto result = receipt.result;
    uint64_t token = receipt.token;
    uint32_t remaining = 0;
    auto now = platform_.now();
    if (token) {
      auto it = leases_.find(src);
      if (it != leases_.end() && it->second.token == token && now < it->second.expires) {
        remaining = uint32_t(it->second.expires - now);
      } else {
        result = SubResult::REFUSED;
        token = 0;
      }
    }
    std::vector<uint8_t> ack;
    Writer w(ack);
    w.u32(epoch()); w.u8(uint8_t(result)); w.u8(SUB_GRANT_VERSION);
    w.u32(receipt.request.epoch); w.u64(receipt.request.revision);
    w.bytes(receipt.request.nonce); w.bytes(receipt.request.request_hash);
    w.u64(token); w.u32(remaining);
    if (token) {
      const auto count_at = ack.size();
      std::bitset<MAX_TOPICS + 1> included;
      for (const auto &entry : leases_.at(src).entries) {
        if (entry.direction != Direction::COMMAND || included.test(entry.topic) ||
            !managed(config_.node, entry.topic, src)) continue;
        auto d = desired_.find(key(config_.node, entry.topic));
        if (d == desired_.end() || !d->second.owner_version) continue;
        if (ack.size() == count_at) w.u8(0);
        ++ack[count_at];
        included.set(entry.topic);
        w.u8(entry.topic); w.u64(d->second.owner_version);
      }
    }
    send_secure(src, Inner::SUB_ACK, ack);
  }
  void on_sub(NodeId src, Reader &in) {
    auto *begin = in.cursor();
    auto their_epoch = in.u32();
    auto count = in.u8();
    Vec<RuleDigest> digests;
    for (size_t i = 0; i < count && in.good() && count <= MAX_MESH_RULES; ++i) digests.push_back(in.bytes<16>());
    bool legacy = in.complete();
    Activation request;
    request.epoch = their_epoch;
    if (!legacy) {
      if (in.u8() != SUB_GRANT_VERSION) { ++counters_.rejected; return; }
      request.revision = in.u64(); request.nonce = in.bytes<16>();
      auto session = in.bytes<32>();
      auto *cert = certs_.usable(src);
      if (!in.good() || !cert || session != subscription_session(cert->key, false)) {
        ++counters_.rejected; return;
      }
    }
    if (count > MAX_MESH_RULES || !in.complete() || (!legacy && !request.revision) ||
        !std::is_sorted(digests.begin(), digests.end()) ||
        std::adjacent_find(digests.begin(), digests.end()) != digests.end()) { ++counters_.rejected; return; }
    auto previous = sub_receipts_.find(src);
    if (previous != sub_receipts_.end() && (legacy || request.revision < previous->second.request.revision)) {
      ++counters_.rejected; return;
    }
    if (their_epoch > epoch()) request_catalog(src);
    if (!legacy) {
      request.request_hash = crypto_.sha256(begin, in.offset());
      bool retry = previous != sub_receipts_.end() && request.revision == previous->second.request.revision;
      if (retry && request.request_hash != previous->second.request.request_hash) { ++counters_.rejected; return; }
      if (their_epoch != epoch()) {
        auto result = their_epoch > epoch() ? SubResult::PENDING : SubResult::REFUSED;
        send_sub_receipt(src, {request, result, 0});
        return;
      }
      if (retry) {
        send_sub_receipt(src, previous->second);
        return;
      }
    }

    Lease lease;
    auto result = digests.empty() ? SubResult::OK : grant(src, digests, lease);
    if (result == SubResult::PENDING && their_epoch < epoch()) result = SubResult::REFUSED;
    if (result == SubResult::REFUSED) ++counters_.subscriptions_refused;
    if (!legacy && result != SubResult::OK) lease = {};  // Ordered grants cover the entire digest set.
    if (!legacy && !lease.digests.empty()) {
      if (grant_token_ == UINT64_MAX) { lease = {}; result = SubResult::REFUSED; }
      else lease.token = ++grant_token_;
    }
    auto token = lease.token;
    auto it = leases_.find(src);
    bool changed = it == leases_.end() ? !lease.digests.empty()
                                       : it->second.digests != lease.digests || it->second.expired ||
                                         platform_.now() >= it->second.expires;
    if (lease.digests.empty()) {
      leases_.erase(src);
    } else {
      // An ordered grant that admits ACTION is also its pre-acquired permit.
      // Its unique token is replaced, never extended, at renewal.
      uint64_t limit = UINT32_MAX;
      for (const auto &digest : lease.digests)
        if (find_rule(digest)->second.spec->mode == RuleMode::ACTION) limit = ACTION_DEADLINE;
      lease.expires = platform_.now() + std::min(config_.timing.lease, limit);
      leases_[src] = std::move(lease);
    }
    if (changed) subscribers_changed();
    if (!legacy) {
      auto &receipt = sub_receipts_[src];
      receipt = {request, result, token};
      send_sub_receipt(src, receipt);
    } else {
      std::vector<uint8_t> ack;
      Writer w(ack);
      w.u32(epoch()); w.u8(uint8_t(result)); w.u32(digest_hash(digests));
      send_secure(src, Inner::SUB_ACK, ack);
    }
  }
  static bool same_binding(const BindingEntry &a, const BindingEntry &b) {
    return a.direction == b.direction && a.topic == b.topic && a.kind == b.kind &&
           a.key == b.key && a.rules == b.rules;
  }
  // Re-derive leases after authority or bindings change. An ordered grant
  // cannot survive an epoch change or a change to any of its entries.
  void revalidate_leases() {
    bool changed = false;
    for (auto it = leases_.begin(); it != leases_.end();) {
      auto &old = it->second;
      Lease fresh;
      auto result = grant(it->first, old.digests, fresh);
      if (old.token && (sub_receipts_.at(it->first).request.epoch != epoch() || result != SubResult::OK ||
          fresh.entries.size() != old.entries.size() ||
          !std::equal(fresh.entries.begin(), fresh.entries.end(), old.entries.begin(), same_binding))) fresh = {};
      if (fresh.digests != old.digests) changed = true;
      if (fresh.digests.empty()) { it = leases_.erase(it); continue; }
      fresh.expires = old.expires; fresh.expired = old.expired; fresh.token = old.token;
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
  void reset_repair_state() {
    repair_ = {}; inventories_ = {}; next_record_request_ = {}; direct_hole_ = inventory_hole_ = 0; next_ip_repair_ = 0;
    for (auto &link : links_) {
      link.tx.clear();
      link.tx_retry = link.bootstrap_serve_at = link.next_sync = 0;
      link.bootstrap = {}; link.bootstrap_reply = {}; link.tried.reset();
      link.bootstrap_cursor = 0;
      link.repair_rx = {};
    }
  }
  static bool accepted(TxResult result) { return result == TxResult::SENT || result == TxResult::QUEUED; }
  bool tx_pending(size_t index, uint32_t ticket) const {
    if (!ticket) return false;
    const auto &jobs = links_[index].tx;
    return std::any_of(jobs.begin(), jobs.end(), [&](const TxJob &job) { return job.ticket == ticket; });
  }
  void cancel_tx(size_t index, uint32_t ticket) {
    if (!ticket) return;
    auto &jobs = links_[index].tx;
    jobs.erase(std::remove_if(jobs.begin(), jobs.end(), [&](const TxJob &job) { return job.ticket == ticket; }),
               jobs.end());
  }
  bool emit_fragment(size_t index, uint64_t now) {
    auto &link = links_[index];
    if (!tx_budget_ || link.tx.empty() || now < link.tx_retry) return false;
    auto &job = link.tx.front();
    // Bound a job's time at the head even if some fragments make progress.
    if (!job.expires) job.expires = now + TX_JOB_TIMEOUT;
    if (now >= job.expires) {
      ++counters_.dropped;
      link.tx.erase(link.tx.begin());
      return true;
    }
    if (job.cursor && now - job.started >= REASSEMBLY_TIMEOUT_MS) {
      // The receiver may have discarded the prefix. Start a fresh fragment group.
      auto id = ++link.fragment_id;
      for (auto &frame : job.frames) { frame[5] = uint8_t(id >> 8); frame[6] = uint8_t(id); }
      job.cursor = 0;
    }
    --tx_budget_;
    if (!platform_.send(config_.scopes[index].scope, job.frames[job.cursor], job.to)) {
      link.tx_retry = now + TX_RETRY;
      return false;
    }
    if (!job.cursor) job.started = now;
    if (++job.cursor == job.frames.size()) {
      ++counters_.sent;
      link.tx.erase(link.tx.begin());
    }
    return true;
  }
  void service_tx(uint64_t now) {
    tx_budget_ = TX_BUDGET;
    for (size_t index = 0; index < links_.size(); ++index) {
      auto &link = links_[index];
      link.rx = platform_.take_rx_observation(config_.scopes[index].scope);
      // The first loop has polled the adapter since setup-time emissions.
      if (!std::exchange(link.tx_observed, true)) link.tx_retry = 0;
      if (!link.rx.incarnation || link.rx.incarnation == link.incarnation) continue;
      if (link.incarnation) {
        link.tx.clear();
        link.tx_retry = link.next_sync = 0; link.reassembler = {};
        link.bootstrap = {}; link.bootstrap_reply = {}; link.tried.reset();
        if (repair_.peer && repair_.link == index) repair_ = {};
        inventory_hole_ = 0;
        for (auto &inventory : inventories_) if (inventory.link == index) inventory = {};
      }
      link.incarnation = link.rx.incarnation;
      link.repair_rx = {};
    }
    for (size_t idle = 0; tx_budget_ && idle < links_.size();) {
      const auto index = tx_link_;
      tx_link_ = (tx_link_ + 1) % links_.size();
      idle = emit_fragment(index, now) ? 0 : idle + 1;
    }
  }
  TxResult transmit(size_t index, const std::vector<uint8_t> &packet, NodeId to = BROADCAST,
                    uint32_t repair_boot = 0, uint32_t *ticket = nullptr) {
    if (!mesh_usable() || index >= links_.size() || packet.size() < PACKET_HEADER) return TxResult::INVALID;
    if (packet[3] == uint8_t(PacketType::HELLO)) to = LINK_DISCOVERY;
    else if (to == BROADCAST) to = packet[7];
    auto &link = links_[index];
    if (link.tx.size() >= TX_QUEUE - (repair_boot ? 0 : 2)) { ++counters_.dropped; return TxResult::FULL; }
    TxJob job;
    auto &scope = config_.scopes[index];
    if (!frame_link(scope.scope, config_.node, scope.mtu, link.fragment_id, packet, job.frames)) {
      ++counters_.dropped; return TxResult::INVALID;
    }
    if (!++tx_ticket_) ++tx_ticket_;
    job.ticket = tx_ticket_; job.to = to; job.repair_boot = repair_boot;
    if (ticket) *ticket = job.ticket;
    bool immediate = link.tx.empty();
    link.tx.push_back(std::move(job));
    if (immediate) {
      auto now = platform_.now();
      while (emit_fragment(index, now)) {}
    }
    return link.tx.empty() ? TxResult::SENT : TxResult::QUEUED;
  }
  bool flood(const std::vector<uint8_t> &packet) {
    bool queued = false;
    for (size_t i = 0; i < links_.size(); ++i) queued |= accepted(transmit(i, packet));
    return queued;
  }
  // An unsigned discovery packet may prompt a proposal, never supply its proof.
  // Only current applicable VERIFIED records enter this bounded graph. Nothing
  // here installs authority, changes route semantics, or treats heard as signed.
  bool admit_bridge(size_t index, const Hello &hello, uint64_t now) {
    auto &link = links_[index];
    if (!has_lsa_ || now - last_lsa_ >= config_.timing.lsa_lifetime || link.neighbours.find(hello.node) ||
        link.neighbours.entries().size() != config_.neighbours) return false;
    auto current = [&](NodeId node) -> const Lsa * {
      for (auto &e : lsas_.entries())
        if (e.lsa.node == node && now - e.received < config_.timing.lsa_lifetime && LsaDb::applicable(e, certs_))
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
    if (lsa_counter_ == UINT32_MAX) return set_fault("LSA counter exhausted; reboot required");
    lsa.counter = lsa_counter_ + 1;
    std::vector<uint8_t> body;
    if (!encode_lsa_body(lsa, body) || !crypto_.sign(private_, body.data(), body.size(), lsa.signature)) {
      ++counters_.dropped; return;
    }
    if (changed && lsa_budget(now)) --lsa_tokens_;  // A refresh/boot LSA is never held back.
    lsa_counter_ = lsa.counter;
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
  // HELLO supplies a scheduling hint. Only verified records change the database.
  void consider_sync(Neighbour &n, const Hello &hello, uint64_t now) {
    bool moving = n.summary_known && n.summary != hello.summary;
    n.summary = hello.summary; n.summary_known = true;
    if (!n.two_way || hello.summary == summary()) { n.sync_at = n.sync_deadline = 0; return; }
    const auto &timing = config_.timing;
    auto rank = size_t(std::find(hello.heard.begin(), hello.heard.end(), config_.node) - hello.heard.begin());
    auto stagger = std::min<uint64_t>(rank, 7) * timing.sync_stagger;
    if (!n.sync_at) {
      n.sync_deadline = now + timing.sync_interval * 8;
      n.sync_at = std::min(n.sync_deadline, now + stagger + 1);
    }
    if (moving) n.sync_at = std::min(n.sync_deadline, std::max(n.sync_at, now + timing.sync_interval + stagger));
  }

  const Lsa *repair_lsa(NodeId node) const {
    if (node == config_.node) return has_lsa_ ? &own_lsa_ : nullptr;
    auto now = platform_.now();
    for (const auto &entry : lsas_.entries())
      if (entry.lsa.node == node && now - entry.received < config_.timing.lsa_lifetime &&
          LsaDb::applicable(entry, certs_)) return &entry.lsa;
    return nullptr;
  }
  uint64_t record_version(Record record) const {
    if (record.kind == RecordKind::CERT) {
      auto *cert = certs_.find(record.node);
      return cert ? cert->generation : 0;
    }
    auto *lsa = repair_lsa(record.node);
    return lsa ? lsa->version() : 0;
  }
  bool encode_record(Record record, std::vector<uint8_t> &body) const {
    if (record.kind == RecordKind::CERT) {
      auto *cert = certs_.find(record.node);
      if (!cert) return false;
      body = encode_cert(*cert);
      return true;
    }
    auto *lsa = repair_lsa(record.node);
    return lsa && encode_lsa(*lsa, body);
  }
  uint32_t next_repair_token() {
    if (!++repair_token_) ++repair_token_;
    return repair_token_;
  }
  static void write_record(Writer &w, Record record) {
    w.u8(uint8_t(record.kind)); w.u8(record.node); w.u64(record.version);
  }
  static Record read_record(Reader &r) {
    return {RecordKind(r.u8()), r.u8(), r.u64()};
  }
  uint8_t repair_link_cost(size_t index, NodeId peer, uint32_t boot) const {
    auto *n = links_[index].neighbours.find(peer);
    if (!n || platform_.now() - n->seen > config_.timing.hold) return 0;
    auto *lsa = repair_lsa(peer);
    if (!lsa || lsa->boot != boot) return 0;
    const auto &local = config_.scopes[index];
    auto *remote = lsa_scope(*lsa, local.scope);
    return remote ? std::max(local.cost, remote->config.cost) : 0;
  }
  void cancel_peer_repair(NodeId peer, uint32_t current_boot = 0) {
    for (auto &link : links_) {
      link.tried.reset(peer);
      if (link.bootstrap.peer == peer && link.bootstrap.donor_boot != current_boot) link.bootstrap = {};
      if (link.bootstrap_reply.peer == peer && link.bootstrap_reply.requester_boot != current_boot)
        link.bootstrap_reply = {};
      auto &jobs = link.tx;
      jobs.erase(std::remove_if(jobs.begin(), jobs.end(), [&](const TxJob &job) {
        return job.repair_boot && job.repair_boot != current_boot && job.to == peer;
      }), jobs.end());
    }
    if (repair_.peer == peer && repair_.boot != current_boot) repair_ = {};
    inventory_hole_ = 0;
    for (auto &inv : inventories_) if (inv.peer == peer && inv.boot != current_boot) inv = {};
  }
  bool release_repair_rx(size_t index, uint64_t now, bool eligible, bool pending) {
    auto &link = links_[index];
    auto &episode = link.repair_rx;
    const auto &rx = link.rx;
    if (episode.state == RxEpisode::OBSERVING) {
      episode.remaining -= std::min(episode.remaining, rx.consumed);
      if (episode.turns) --episode.turns;
      if (!rx.supported || rx.visited_negative || !episode.remaining || !episode.turns)
        episode.state = RxEpisode::RELEASED;
    }
    if (!pending) episode = {};
    if (!eligible || now < link.next_sync) return false;
    if (episode.state == RxEpisode::IDLE && rx.supported && !rx.visited_negative) {
      const auto q = repair_rx_allowance(config_.scopes[index].mtu);
      episode = {uint16_t(q), uint16_t(MAX_SCOPES * q), RxEpisode::OBSERVING};
    }
    return episode.state != RxEpisode::OBSERVING;
  }
  void send_inventory(size_t index, NodeId peer, PageType type, uint32_t session, uint32_t token,
                      uint8_t cursor, uint8_t next, const Record *records = nullptr, uint8_t count = 0) {
    std::vector<uint8_t> body;
    Writer w(body);
    w.u8(uint8_t(type)); w.u32(session); w.u32(token); w.u8(cursor); w.u8(next); w.u8(count);
    for (uint8_t i = 0; i < count; ++i) write_record(w, records[i]);
    send_repair_control(index, peer, Inner::INV_PAGE, body);
  }
  void end_repair() {
    auto &r = repair_;
    cancel_tx(r.link, r.ticket);
    if (r.snapshot && repair_link_cost(r.link, r.peer, r.boot))
      send_inventory(r.link, r.peer, PageType::REQUEST, r.session, r.snapshot, INVENTORY_END, 0);
    r = {};
  }
  void advance_repair() {
    auto &r = repair_;
    cancel_tx(r.link, r.ticket);
    r.ticket = 0; r.next = r.tx_deadline = r.enqueue_deadline = 0;
    r.attempts = r.busy = 0; r.received_version = 0;
    while (r.item < r.count) {
      auto record = r.page[r.item];
      if (record_version(record) < record.version &&
          (record.kind == RecordKind::CERT || (record.node != config_.node && certs_.usable(record.node)))) {
        r.requesting_record = true;
        return;
      }
      ++r.item;
    }
    if (r.next_cursor == INVENTORY_END) { end_repair(); return; }
    r.cursor = r.next_cursor;
    r.requesting_record = false;
  }
  void record_result(size_t index, NodeId peer, uint32_t session, uint32_t token, Record record,
                     RecordStatus status) {
    std::vector<uint8_t> body;
    Writer w(body);
    w.u32(session); w.u32(token); write_record(w, record); w.u8(uint8_t(status));
    send_repair_control(index, peer, Inner::RECORD_RESULT, body);
  }
  void service_repair(uint64_t now) {
    auto &r = repair_;
    auto *peer = links_[r.link].neighbours.find(r.peer);
    if (!peer || !peer->two_way || !repair_link_cost(r.link, r.peer, r.boot)) { end_repair(); return; }
    if (r.requesting_record) {
      auto record = r.page[r.item];
      auto local = record_version(record);
      if (local && local >= std::max(record.version, r.received_version)) {
        record_result(r.link, r.peer, r.session, r.snapshot, record,
                      r.received_version ? RecordStatus::INSTALLED : RecordStatus::HELD);
        if (r.direct) { end_repair(); return; }
        ++r.item;
        advance_repair();
        return;
      }
    }
    const auto &scope = config_.scopes[r.link];
    // BLE loses a whole control message when any fragment is lost. Keep its
    // retry window short while preserving the number of attempts per donor.
    uint8_t backoff_limit = scope.type == LinkType::BLE ? 1 : 2;
    bool shared_ip = scope.type == LinkType::IP && links_[r.link].neighbours.entries().size() > IP_REPAIR_PACE_NEIGHBOURS;
    if (shared_ip && !peer->sync_at && peer->summary_known) { end_repair(); return; }
    if (tx_pending(r.link, r.ticket)) {
      if (now >= r.tx_deadline) end_repair();
      return;
    }
    auto retry = config_.timing.retry;
    if (r.tx_deadline) {
      // Start the remote retry window once the transport accepted the last fragment.
      r.tx_deadline = 0;
      r.next = std::max(r.next, now + (retry << std::min<uint8_t>(r.attempts - 1, backoff_limit)));
    }
    if (now < r.next) return;
    if (r.attempts == 4 || (r.enqueue_deadline && now >= r.enqueue_deadline)) { end_repair(); return; }
    if (shared_ip && now < next_ip_repair_) return;
    // Pace consecutive pulls within a snapshot so the donor can serve each one.
    if (r.requesting_record && now < r.next_record) return;
    std::vector<uint8_t> body;
    Writer w(body);
    if (r.requesting_record) {
      w.u32(r.session); w.u32(r.snapshot); write_record(w, r.page[r.item]);
    } else {
      w.u8(uint8_t(PageType::REQUEST)); w.u32(r.session); w.u32(r.snapshot);
      w.u8(r.cursor); w.u8(0); w.u8(0);
    }
    if (!send_repair_control(r.link, r.peer, r.requesting_record ? Inner::GET_RECORD : Inner::INV_PAGE,
                             body, &r.ticket)) {
      if (!r.enqueue_deadline) r.enqueue_deadline = now + REASSEMBLY_TIMEOUT_MS;
      r.next = now + TX_RETRY;
      return;
    }
    r.enqueue_deadline = 0;
    if (shared_ip) next_ip_repair_ = now + IP_REPAIR_INTERVAL;
    if (r.requesting_record) r.next_record = now + RECORD_REQUEST_INTERVAL;
    r.next = now + (retry << std::min(r.attempts, backoff_limit));
    ++r.attempts;
    if (tx_pending(r.link, r.ticket)) r.tx_deadline = now + REASSEMBLY_TIMEOUT_MS + config_.timing.retry * 12;
  }

  NodeId single_lsa_hole() const {
    NodeId hole = 0;
    for (size_t i = 0; i < certs_.size(); ++i) {
      const auto &cert = certs_.at(i);
      if (cert.node == config_.node || !cert.relay_allowed() || repair_lsa(cert.node)) continue;
      if (hole) return 0;
      hole = cert.node;
    }
    return hole;
  }
  void service_syncs(uint64_t now) {
    std::optional<uint32_t> local;
    const bool active = repair_.peer != 0;
    size_t chosen = links_.size();
    Neighbour *donor = nullptr;
    uint8_t donor_cost = 0;
    bool pending = false, untried = false;
    for (size_t index = 0; index < links_.size(); ++index) {
      auto &link = links_[index];
      Neighbour *candidate = nullptr, *first_bootstrap = nullptr, *next_bootstrap = nullptr;
      uint8_t candidate_cost = 0;
      bool pending_link = false;
      for (auto &n : link.neighbours.entries()) {
        if (!n.sync_at || !n.two_way) continue;
        if (!local) local = summary();
        if (n.summary == *local) { n.sync_at = n.sync_deadline = 0; continue; }
        pending_link = true;
        auto cost = repair_link_cost(index, n.node, n.boot);
        bool due = now >= n.sync_at && (!pending_lsa_count_ || now >= n.sync_deadline);
        if (cost) {
          pending = true;
          if (link.tried[n.node]) continue;
          untried = true;
          if (!due) continue;
          if (!candidate || std::pair(cost, n.node) < std::pair(candidate_cost, candidate->node)) {
            candidate = &n; candidate_cost = cost;
          }
        } else if (due && needs_bootstrap(n)) {
          if (!first_bootstrap || n.node < first_bootstrap->node) first_bootstrap = &n;
          if (n.node > link.bootstrap_cursor && (!next_bootstrap || n.node < next_bootstrap->node)) next_bootstrap = &n;
        }
      }
      auto *bootstrap = next_bootstrap ? next_bootstrap : first_bootstrap;
      bool released = release_repair_rx(index, now, !active && (candidate || bootstrap), pending_link);
      service_bootstrap_reply(index, now);
      if (active || !released) continue;
      if (!candidate && bootstrap) service_bootstrap(index, now, *bootstrap);
      if (candidate && (!donor || std::pair(candidate_cost, candidate->node) < std::pair(donor_cost, donor->node))) {
        chosen = index; donor = candidate; donor_cost = candidate_cost;
      }
    }
    if (active) { service_repair(now); return; }
    if (!untried) {
      for (auto &link : links_) {
        if (pending && link.tried.any()) link.next_sync = now + config_.timing.sync_interval;
        link.tried.reset();
      }
      // A direct lookup round that did not find the hole falls back to inventory.
      if (pending && direct_hole_) inventory_hole_ = direct_hole_;
      if (!pending) inventory_hole_ = 0;
      direct_hole_ = 0;
      return;
    }
    if (!donor) return;
    auto &link = links_[chosen];
    link.tried.set(donor->node);
    link.repair_rx = {};
    repair_ = {};
    repair_.link = chosen; repair_.peer = donor->node; repair_.boot = donor->boot;
    repair_.session = next_repair_token();
    auto hole = single_lsa_hole();
    if (hole != inventory_hole_) inventory_hole_ = 0;
    if (hole && !inventory_hole_) {
      direct_hole_ = hole;
      repair_.direct = repair_.requesting_record = true;
      repair_.page[0] = {RecordKind::LSA, hole, 0};
    }
    service_repair(now);
  }

  Inventory *find_inventory(size_t index, NodeId peer, uint32_t boot, uint32_t session, uint64_t now) {
    for (auto &inv : inventories_) {
      if (inv.peer && now >= inv.expires) inv = {};
      if (inv.peer == peer && inv.boot == boot && inv.link == index && inv.session == session) return &inv;
    }
    return nullptr;
  }
  void on_inventory(size_t index, NodeId peer, uint32_t boot, Reader &in) {
    auto type = PageType(in.u8());
    auto session = in.u32(), token = in.u32();
    auto cursor = in.u8(), next = in.u8(), count = in.u8();
    if (!in.good() || !session || count > INVENTORY_PAGE_SIZE || in.remaining() != count * size_t(10)) return;
    auto now = platform_.now();
    if (type == PageType::REQUEST) {
      if (count || next || (!token && cursor) || (cursor > 2 * MAX_NODES && cursor != INVENTORY_END)) return;
      auto *inv = find_inventory(index, peer, boot, session, now);
      if (cursor == INVENTORY_END) {
        if (inv && token == inv->token) *inv = {};
        return;
      }
      if (!inv && !token) {
        for (auto &slot : inventories_) {
          if (slot.peer == peer) { inv = &slot; break; }
          if (!slot.peer) inv = &slot;
        }
        if (!inv) { send_inventory(index, peer, PageType::BUSY, session, token, cursor, 0); return; }
        *inv = {};
        inv->peer = peer; inv->link = index; inv->boot = boot; inv->session = session;
        inv->token = next_repair_token();
        for (size_t i = 0; i < certs_.size(); ++i) {
          const auto &cert = certs_.at(i);
          inv->records.push_back({RecordKind::CERT, cert.node, cert.generation});
        }
        for (const auto &entry : lsas_.entries()) {
          auto node = entry.lsa.node;
          if (auto *lsa = repair_lsa(node)) inv->records.push_back({RecordKind::LSA, node, lsa->version()});
        }
        if (has_lsa_) inv->records.push_back({RecordKind::LSA, config_.node, own_lsa_.version()});
        small_sort(inv->records.begin(), inv->records.end(), [](const Record &a, const Record &b) { return a.before(b); });
      }
      if (!inv || (token && inv->token != token) || cursor >= inv->records.size()) {
        send_inventory(index, peer, PageType::RESTART, session, token, cursor, 0);
        return;
      }
      inv->expires = now + config_.timing.retry * 12 + config_.timing.verify_gap * MAX_NODES;
      // The compact BLE page takes fewer fragments to deliver. Each requested
      // record still uses the same inventory and selective pull.
      size_t page_size = config_.scopes[index].type == LinkType::BLE ? 2 : INVENTORY_PAGE_SIZE;
      count = uint8_t(std::min(page_size, inv->records.size() - cursor));
      next = cursor + count == inv->records.size() ? INVENTORY_END : cursor + count;
      send_inventory(index, peer, PageType::PAGE, session, inv->token, cursor, next, &inv->records[cursor], count);
      return;
    }
    auto &r = repair_;
    if (r.peer != peer || r.link != index || r.boot != boot || r.session != session || !r.attempts ||
        r.requesting_record || cursor != r.cursor || (r.snapshot && token != r.snapshot)) return;
    if (type == PageType::BUSY && !count && !next) {
      if (++r.busy == 3) end_repair();
      return;
    }
    if (type == PageType::RESTART && !count && !next) { end_repair(); return; }
    if (type != PageType::PAGE || !token || !count || cursor + count > 2 * MAX_NODES ||
        (next != INVENTORY_END && (next != cursor + count || next >= 2 * MAX_NODES))) return;
    auto previous = r.previous;
    std::array<Record, INVENTORY_PAGE_SIZE> page{};
    for (uint8_t i = 0; i < count; ++i) {
      auto record = read_record(in);
      if (!record.valid() || !record.version || ((cursor || i) && !previous.before(record))) return;
      page[i] = previous = record;
    }
    r.previous = previous; r.page = page; r.snapshot = token;
    r.next_cursor = next; r.count = count; r.item = 0;
    advance_repair();
  }

  // Keep the MAC and control messages small on links that fragment at MTU 27.
  // The envelope binds packet type, endpoints, scope and both verified boots.
  // Record replies also bind the request fields known to both endpoints.
  static constexpr size_t REPAIR_TAG = 16;
  Digest repair_mac(const SymmetricKey &key, size_t index, uint32_t from_boot, uint32_t to_boot,
                    const std::vector<uint8_t> &packet, size_t size, uint32_t token, uint64_t version) {
    std::vector<uint8_t> authenticated{'E', 'N', 'R', '1', config_.scopes[index].scope};
    Writer w(authenticated);
    w.u32(from_boot); w.u32(to_boot); w.u32(token); w.u64(version);
    w.raw(packet.data(), size);
    return crypto_.hmac(key.data(), key.size(), authenticated.data(), authenticated.size());
  }
  bool verify_repair_mac(size_t index, NodeId peer, uint32_t boot, const std::vector<uint8_t> &packet,
                         uint32_t token = 0, uint64_t version = 0) {
    SymmetricKey key;
    if (!pair_key(peer, key)) return false;
    auto size = packet.size() - REPAIR_TAG;
    auto expected = repair_mac(key, index, boot, boot_, packet, size, token, version);
    uint8_t difference = 0;
    for (size_t i = 0; i < REPAIR_TAG; ++i) difference |= expected[i] ^ packet[size + i];
    return !difference;
  }
  bool send_repair_control(size_t index, NodeId peer, Inner type, const std::vector<uint8_t> &body,
                           uint32_t *ticket = nullptr) {
    uint32_t receiver = peer_boot(peer);
    SymmetricKey key;
    if (!receiver || !pair_key(peer, key)) return false;
    auto packet = header(PacketType::REPAIR, 1, peer, peer);
    Writer w(packet);
    w.u8(uint8_t(type)); w.raw(body.data(), body.size());
    auto tag = repair_mac(key, index, boot_, receiver, packet, packet.size(), 0, 0);
    w.raw(tag.data(), REPAIR_TAG);
    return accepted(transmit(index, packet, peer, receiver, ticket));
  }
  void on_repair_control(size_t index, NodeId peer, const std::vector<uint8_t> &packet) {
    auto boot = peer_boot(peer);
    if (packet.size() <= PACKET_HEADER + REPAIR_TAG || !repair_link_cost(index, peer, boot) ||
        !verify_repair_mac(index, peer, boot, packet) || seen(packet)) return;
    Reader in(packet.data() + PACKET_HEADER, packet.size() - PACKET_HEADER - REPAIR_TAG);
    switch (Inner(in.u8())) {
      case Inner::INV_PAGE: on_inventory(index, peer, boot, in); break;
      case Inner::GET_RECORD: on_record_request(index, peer, boot, in); break;
      case Inner::RECORD_RESULT: on_record_result(index, peer, boot, in); break;
      default: ++counters_.rejected; break;
    }
  }
  void on_record_request(size_t index, NodeId peer, uint32_t boot, Reader &in) {
    auto session = in.u32(), token = in.u32();
    auto record = read_record(in);
    if (!in.complete() || !session || !record.valid()) return;
    auto now = platform_.now();
    auto slot = certs_.slot(peer);
    if (slot < 0 || now < next_record_request_[slot]) return;
    next_record_request_[slot] = now + RECORD_REQUEST_INTERVAL;
    const auto &jobs = links_[index].tx;
    if (std::any_of(jobs.begin(), jobs.end(), [&](const TxJob &job) { return job.repair_boot == boot && job.to == peer; })) return;
    if (token) {
      auto *inv = find_inventory(index, peer, boot, session, now);
      if (!inv || inv->token != token || !record.version ||
          std::none_of(inv->records.begin(), inv->records.end(), [&](const Record &entry) {
            return entry.kind == record.kind && entry.node == record.node && entry.version == record.version;
          })) {
        record_result(index, peer, session, token, record, RecordStatus::MISSING);
        return;
      }
      inv->expires = now + config_.timing.retry * 12 + config_.timing.verify_gap * MAX_NODES;
    } else if (record.kind != RecordKind::LSA || record.version) {
      return;
    }
    auto local = record_version(record);
    if (!local || (record.version && local != record.version)) {
      record_result(index, peer, session, token, record,
                    local > record.version ? RecordStatus::SUPERSEDED : RecordStatus::MISSING);
      return;
    }
    SymmetricKey key;
    if (!pair_key(peer, key)) return;
    std::vector<uint8_t> body;
    if (!encode_record(record, body)) return;
    auto packet = header(record.kind == RecordKind::CERT ? PacketType::CERT : PacketType::LSA, 1, peer, peer);
    packet.resize(8);
    Writer w(packet);
    w.u32(session); w.raw(body.data(), body.size());
    auto tag = repair_mac(key, index, boot_, boot, packet, packet.size(), token, record.version);
    w.raw(tag.data(), REPAIR_TAG);
    transmit(index, packet, peer, boot);
  }
  void on_record_result(size_t index, NodeId peer, uint32_t boot, Reader &in) {
    auto session = in.u32(), token = in.u32();
    auto record = read_record(in);
    auto status = RecordStatus(in.u8());
    auto &r = repair_;
    if (!in.complete() || r.peer != peer || r.link != index || r.boot != boot || r.session != session ||
        r.snapshot != token || !r.requesting_record || !r.attempts) return;
    auto wanted = r.page[r.item];
    if (wanted.kind != record.kind || wanted.node != record.node || wanted.version != record.version) return;
    if (status == RecordStatus::BUSY) {
      if (++r.busy == 3) end_repair();
    } else if (status == RecordStatus::MISSING || status == RecordStatus::SUPERSEDED) {
      // Only a newer verified local record can satisfy a superseded request.
      if (r.direct || (status == RecordStatus::SUPERSEDED && record_version(record) <= record.version)) end_repair();
      else { ++r.item; advance_repair(); }
    }
  }
  void on_repair_record(size_t index, NodeId peer, std::vector<uint8_t> &packet, RecordKind kind) {
    auto &r = repair_;
    if (r.peer != peer || r.link != index || !r.requesting_record || !r.attempts ||
        packet.size() <= PACKET_HEADER + REPAIR_TAG || !repair_link_cost(index, peer, r.boot)) return;
    Reader id(packet.data() + 8, 4);
    if (id.u32() != r.session) return;
    auto record = r.page[r.item];
    if (kind != record.kind || !verify_repair_mac(index, peer, r.boot, packet, r.snapshot, record.version)) return;
    accept_repair_record(index, peer, packet.data() + PACKET_HEADER, packet.size() - PACKET_HEADER - REPAIR_TAG,
                         record, false);
  }
  void accept_repair_record(size_t index, NodeId peer, const uint8_t *body, size_t size, Record record,
                            bool bootstrap) {
    if (record.kind == RecordKind::CERT) {
      Cert cert;
      if (!decode_cert(body, size, cert) || cert.node != record.node ||
          (record.version && cert.generation != record.version)) return;
      auto accepted = accept_cert(cert);
      if (!bootstrap && (accepted == Accept::NEW || accepted == Accept::SAME) && repair_.peer == peer)
        repair_.received_version = cert.generation;
      return;
    }
    Lsa lsa;
    if (!decode_lsa(body, size, lsa) || lsa.node != record.node ||
        (record.version && lsa.version() != record.version) ||
        (bootstrap && (!lsa_scope(lsa, config_.scopes[index].scope) ||
                       lsa.boot != links_[index].bootstrap.donor_boot))) return;
    // Use the ordinary bounded verification queue. Hop one suppresses reflood.
    auto packet = header(PacketType::LSA, 1, config_.node, config_.node);
    packet.insert(packet.end(), body, body + size);
    queue_lsa(index, peer, packet);
    if (!bootstrap) {
      repair_.received_version = lsa.version();
      repair_.next = std::max(repair_.next, platform_.now() + config_.timing.verify_gap * pending_lsa_count_);
    }
  }

  static void write_bootstrap(Writer &w, const Bootstrap &request) {
    w.u8(uint8_t(request.kind)); w.u32(request.requester_boot); w.u32(request.donor_boot);
    w.bytes(request.challenge);
  }
  std::vector<uint8_t> bootstrap_proof(size_t index, NodeId requester, NodeId donor,
                                        const Bootstrap &request, const uint8_t *body, size_t size) {
    std::vector<uint8_t> proof{'E', 'N', 'B', '1', config_.scopes[index].scope, requester, donor};
    Writer w(proof);
    write_bootstrap(w, request);
    w.bytes(crypto_.sha256(body, size));
    return proof;
  }
  bool needs_bootstrap(const Neighbour &n) const {
    auto *cert = certs_.find(n.node);
    if (cert && cert->revoked()) return false;
    auto *lsa = repair_lsa(n.node);
    return !lsa || lsa->boot < n.boot;
  }
  void service_bootstrap(size_t index, uint64_t now, const Neighbour &peer) {
    auto &link = links_[index];
    auto &request = link.bootstrap;
    if (tx_pending(index, request.ticket) || now < request.next) return;
    Bootstrap fresh;
    fresh.peer = peer.node;
    fresh.kind = certs_.usable(peer.node) ? RecordKind::LSA : RecordKind::CERT;
    fresh.requester_boot = boot_; fresh.donor_boot = peer.boot;
    if (!crypto_.random(fresh.challenge.data(), fresh.challenge.size())) return;
    auto packet = header(PacketType::BOOTSTRAP, 1, fresh.peer, fresh.peer);
    Writer w(packet);
    w.u8(0); write_bootstrap(w, fresh);
    if (!accepted(transmit(index, packet, fresh.peer, fresh.donor_boot, &fresh.ticket))) return;
    link.bootstrap_cursor = fresh.peer;
    fresh.next = now + config_.timing.retry * 2;
    request = fresh;
    link.repair_rx = {};
  }
  void service_bootstrap_reply(size_t index, uint64_t now) {
    auto &link = links_[index];
    auto &request = link.bootstrap_reply;
    if (!request.peer || now < link.bootstrap_serve_at) return;
    auto *peer = link.neighbours.find(request.peer);
    if (!peer || peer->boot != request.requester_boot) { request = {}; return; }
    if (link.tx.size() >= TX_QUEUE) return;
    std::vector<uint8_t> body;
    if (!encode_record({request.kind, config_.node, 0}, body)) { request = {}; return; }
    auto proof = bootstrap_proof(index, request.peer, config_.node, request, body.data(), body.size());
    Signature signature{};
    if (!crypto_.sign(private_, proof.data(), proof.size(), signature)) { request = {}; return; }
    auto packet = header(PacketType::BOOTSTRAP, 1, request.peer, request.peer);
    Writer w(packet);
    w.u8(1); write_bootstrap(w, request); w.raw(body.data(), body.size()); w.bytes(signature);
    if (accepted(transmit(index, packet, request.peer, request.requester_boot))) {
      request = {};
      link.bootstrap_serve_at = now + TX_RETRY;
    }
  }
  void on_bootstrap(size_t index, NodeId peer, const uint8_t *body, size_t size) {
    Reader in(body, size);
    auto type = in.u8();
    Bootstrap incoming;
    incoming.peer = peer;
    incoming.kind = RecordKind(in.u8());
    incoming.requester_boot = in.u32(); incoming.donor_boot = in.u32();
    incoming.challenge = in.bytes<12>();
    if (!in.good() || !incoming.requester_boot || !incoming.donor_boot ||
        (incoming.kind != RecordKind::CERT && incoming.kind != RecordKind::LSA)) return;
    auto &link = links_[index];
    if (type == 0) {
      auto *n = link.neighbours.find(peer);
      if (in.complete() && incoming.donor_boot == boot_ && n && n->boot == incoming.requester_boot &&
          !link.bootstrap_reply.peer) link.bootstrap_reply = incoming;
      return;
    }
    const auto &request = link.bootstrap;
    if (type != 1 || request.peer != peer || request.kind != incoming.kind ||
        request.requester_boot != incoming.requester_boot || request.donor_boot != incoming.donor_boot ||
        request.challenge != incoming.challenge || in.remaining() <= SIGNATURE) return;
    auto *record = in.cursor();
    auto record_size = in.remaining() - SIGNATURE;
    Signature signature{};
    std::memcpy(signature.data(), record + record_size, signature.size());
    Cert cert;
    auto *held = certs_.usable(peer);
    if (request.kind == RecordKind::CERT) {
      if (!decode_cert(record, record_size, cert) || cert.node != peer || cert.revoked() ||
          !verify_cert(crypto_, anchor_, cert)) return;
      held = &cert;
    }
    if (!held) return;
    auto proof = bootstrap_proof(index, config_.node, peer, request, record, record_size);
    if (!crypto_.verify(held->key, proof.data(), proof.size(), signature)) return;
    accept_repair_record(index, peer, record, record_size, {incoming.kind, peer, 0}, true);
    // Keep an LSA request quiet until its deferred verification has had a turn.
    link.bootstrap.peer = 0;
    link.bootstrap.next = platform_.now() + (incoming.kind == RecordKind::CERT ? 0 : config_.timing.retry);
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
        // Unsigned epochs can select a fetch donor or prompt a bounded
        // solicitation. Only adopting a verified catalog can fence rules.
        int slot = certs_.slot(src);
        if (slot >= 0) catalog_hints_[slot] = {hello.epoch, now};
        auto minimum = has_catalog_ ? catalog_.epoch + 1 : std::max<uint32_t>(1, retired_epoch_);
        if (n && n->two_way && certs_.usable(src) && hello.epoch >= minimum) request_catalog(src);
        return;
      }
      case PacketType::REPAIR:
        if (packet[4] == 1 && src == sender && dst == config_.node && next == config_.node)
          on_repair_control(index, sender, packet);
        return;
      case PacketType::BOOTSTRAP:
        if (packet[4] == 1 && src == sender && dst == config_.node && next == config_.node)
          on_bootstrap(index, sender, body, body_size);
        return;
      case PacketType::CERT: {
        if (dst != BROADCAST) {
          if (packet[4] == 1 && src == sender && dst == config_.node && next == config_.node)
            on_repair_record(index, sender, packet, RecordKind::CERT);
          return;
        }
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
      case PacketType::LSA:
        if (dst != BROADCAST) {
          if (packet[4] == 1 && src == sender && dst == config_.node && next == config_.node)
            on_repair_record(index, sender, packet, RecordKind::LSA);
          return;
        }
        if (next != BROADCAST && next != config_.node) {
          ++counters_.rejected; return;
        }
        queue_lsa(index, sender, packet);
        return;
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
  bool forward(std::vector<uint8_t> packet, NodeId dst) {
    bool own = packet[5] == config_.node;
    if (!own) {
      if (!relay()) { ++counters_.transit_refused; return false; }
      if (packet[4] <= 1) { ++counters_.dropped; return false; }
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
      return accepted(transmit(size_t(link_index(route->scope)), packet));
    }
    // A relay with no route drops it: the originator's flood already reached
    // every node in range, and re-flooding by each relay toward a node that is
    // gone or out of reach would cost the air time of every node squared.
    if (!own) { ++counters_.dropped; return false; }
    // Our own packet without a route yet: one bounded flood.
    packet[7] = BROADCAST;
    ++counters_.flooded;
    return flood(packet);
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
    return lsas_.verified_boot(peer);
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
    return forward(packet, peer);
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
    auto type = Inner(plain[0]);
    if ((type == Inner::KEEP_QUERY || type == Inner::KEEP_RECEIPT || type == Inner::CMD2 || type == Inner::CMD_ACK || type == Inner::DESIRED2 ||
         type == Inner::SUB || type == Inner::SUB_ACK || type == Inner::KEY ||
         type == Inner::KEY_REQ || type == Inner::EV_ACK) && (!known || sender_boot != known)) {
      ++counters_.rejected; return;
    }
    ++counters_.delivered;
    Reader in(plain.data() + 1, plain.size() - 1);
    switch (type) {
      case Inner::KEEP_QUERY: on_custody(src, in, false); break;
      case Inner::KEEP_RECEIPT: on_custody(src, in, true); break;
      case Inner::CAT_REQ: on_catalog_request(src, in); break;
      case Inner::CAT: on_catalog(plain.data() + 1, plain.size() - 1); break;
      case Inner::RULE_REQ: on_rule_request(src, in); break;
      case Inner::RULE_PART: on_rule_part(src, in); break;
      case Inner::SUB: on_sub(src, in); break;
      case Inner::SUB_ACK: on_sub_ack(src, in); break;
      case Inner::CMD2: on_command(src, sender_boot, in); break;
      case Inner::CMD_ACK: on_command_ack(src, in); break;
      case Inner::KEY: on_key(src, in); break;
      case Inner::KEY_REQ: on_key_request(src, in); break;
      case Inner::EV_ACK: on_event_ack(src, in); break;
      case Inner::TIME_REQ: on_time_request(src, in); break;
      case Inner::TIME_RSP: on_time_response(src, sender_boot, in); break;
      case Inner::DESIRED2: on_desired(src, in); break;
      default: ++counters_.rejected; break;
    }
  }
  void peer_rebooted(NodeId peer) {
    if (is_keeper(peer) && custody_.phase == CustodyPhase::ACQUIRE) custody_phase(CustodyPhase::CANCEL);
    for (auto &[k, kind] : wanted_) {
      if ((k >> 8) != peer) continue;
      auto &input = inputs_[k];
      input = {};
      input.needs_baseline = kind == TopicKind::STATE;
    }
    auto sub = subscriptions_.find(peer);
    if (sub != subscriptions_.end()) invalidate_subscription(peer, sub->second);
    clear_unarmed_holds();
    clocks_.erase(peer);
    windows_.erase(peer);
    for (auto it = latest_command_.begin(); it != latest_command_.end();)
      it = it->first.first == peer ? latest_command_.erase(it) : std::next(it);
    // Drop the incoming grant and rotate before discarding keyed_for evidence.
    if (leases_.erase(peer)) subscribers_changed();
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
      if (sub == subscriptions_.end() || !subscription_live(sub->second, now)) continue;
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
    if (!in.complete() || live > 1 || (seq >> 32) != peer_boot(src)) { ++counters_.rejected; return; }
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
    if (!in.complete() || (has != 0 && has != 1 && has != 3) || !subscribed(src, topic) ||
        (seq >> 32) != peer_boot(src)) { ++counters_.rejected; return; }
    auto &input = inputs_[key(src, topic)];
    if (seq < std::max(input.seq, input.key_seq)) { ++counters_.rejected; return; }
    input.keyed = true; input.key_id = key_id; input.key = k;
    input.key_seq = seq;  // Track key freshness separately from delivered occurrences.
    // The key doubles as catch-up for state topics (e.g. after either side booted).
    if (has && subscribed_kind(src, topic) == TopicKind::STATE) {
      ++counters_.catchups;
      accept_input(src, topic, seq, value, TopicKind::STATE, has == 3, {platform_.now(), false});
    }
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
    if (seq < input.seq || (seq == input.seq && (input.known || kind == TopicKind::EVENT))) return;
    bool baseline = kind == TopicKind::STATE && input.needs_baseline;
    input.needs_baseline = false;
    bool had = input.known;
    std::string old = input.value;
    input.seq = seq; input.value = value; input.known = true;
    if (kind == TopicKind::STATE && had && old == value) return;
    if (!had && kind == TopicKind::STATE && (!live || baseline)) ++counters_.baselines;
    input.changed = platform_.now();
    if (baseline) return;
    input_changed(src, topic, seq, had, old, value, kind, live, origin);
  }

  void expire_lsas(uint64_t now) {
    if (lsas_.expire(certs_, now, config_.timing.lsa_lifetime)) recompute();
  }

  void queue_lsa(size_t ingress, NodeId sender, std::vector<uint8_t> &packet) {
    auto *body = packet.data() + PACKET_HEADER;
    auto size = packet.size() - PACKET_HEADER;
    if (packet.size() > MAX_PACKET || size < 15 + SIGNATURE || std::memcmp(body, "ENL1", 4) != 0) {
      ++counters_.rejected; return;
    }
    auto origin = body[4];  // Sync donors can wrap a different signed origin.
    auto slot = certs_.slot(origin);
    if (slot < 0 || origin == config_.node || certs_.at(slot).revoked()) {
      ++counters_.rejected; return;
    }
    auto &pending = pending_lsas_[slot];
    if (!pending.packet.empty()) {
      // Preserve the first envelope and ingress even when a relay sends an identical body.
      if (pending.packet.size() == packet.size() &&
          std::memcmp(pending.packet.data() + PACKET_HEADER, body, size) == 0) {
        ++counters_.duplicates;
      } else {
        ++counters_.lsas_superseded;
      }
      return;
    }

    Lsa lsa;
    if (!decode_lsa(body, size, lsa)) { ++counters_.rejected; return; }
    expire_lsas(platform_.now());
    auto result = lsas_.classify(certs_, lsa);
    if (result == Accept::INVALID || result == Accept::CONFLICT) { ++counters_.rejected; return; }
    if (result == Accept::SAME) { ++counters_.duplicates; return; }
    if (result != Accept::NEW) return;
    pending = {std::move(packet), certs_.at(slot).generation, ingress, sender};
    ++pending_lsa_count_;
  }

  // Verify at most one candidate per pass and give the WiFi stack time between
  // signature checks. A continuously busy origin cannot jump the cursor.
  void verify_lsas(uint64_t now) {
    if (!pending_lsa_count_ || now < next_verify_) return;
    for (size_t offset = 0; offset < pending_lsas_.size(); ++offset) {
      auto slot = (verify_cursor_ + offset) % pending_lsas_.size();
      auto &entry = pending_lsas_[slot];
      if (entry.packet.empty()) continue;
      auto pending = std::exchange(entry, {});
      --pending_lsa_count_;
      verify_cursor_ = (slot + 1) % pending_lsas_.size();
      Lsa lsa;
      if (slot >= certs_.size()) return;
      auto &cert = certs_.at(slot);
      if (cert.revoked() || cert.generation != pending.generation ||
          !decode_lsa(pending.packet.data() + PACKET_HEADER, pending.packet.size() - PACKET_HEADER, lsa) ||
          lsa.node != cert.node) return;

      uint32_t previous_boot = peer_boot(lsa.node);
      auto result = lsas_.accept(crypto_, certs_, lsa, now);
      if (result == Accept::NEW || result == Accept::INVALID)
        next_verify_ = platform_.now() + config_.timing.verify_gap;
      if (result == Accept::NEW) {
        routes_dirty_ = true;
        if (previous_boot && previous_boot < lsa.boot) {
          cancel_peer_repair(lsa.node, lsa.boot);
          sub_receipts_.erase(lsa.node);
          peer_rebooted(lsa.node);
        }
        want_key(lsa.node);
        seen(pending.packet);
        reflood(std::move(pending.packet), pending.ingress, pending.sender);
      } else if (result == Accept::INVALID || result == Accept::CONFLICT) {
        ++counters_.rejected;
      }
      return;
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
  bool remembered(uint64_t dedupe) const {
    return dedupe && std::find(applied_.begin(), applied_.end(), dedupe) != applied_.end();
  }
  void remember(uint64_t dedupe) {
    if (!dedupe) return;
    applied_[applied_next_] = dedupe;
    applied_next_ = (applied_next_ + 1) % applied_.size();
  }
  bool command(const RuleSpec &rule, const Symbol &symbol, const char *value) {
    // The trigger already checked input readiness. A running frame can act on
    // an independent output after a READ lease or baseline is invalidated.
    if (!mesh_usable() || !catalog_.contains(rule.digest)) return false;
    uint64_t dedupe = 0;
    if (current_tag_) {
      dedupe = mix(ref_value(rule.ref) ^ mix(current_tag_->event) ^ (uint64_t(++current_tag_->step) << 1));
      if (!dedupe) dedupe = 1;
    }
    if (symbol.at == config_.node) {
      auto *t = topic_config(symbol.at_topic);
      if (!t || t->entity != symbol.key || t->kind != symbol.kind || !command_allowed(symbol.at_topic)) return false;
      if (remembered(dedupe)) { ++counters_.commands_deduped; return true; }
      if (!applied_desired(symbol.at_topic, value)) return false;
      remember(dedupe);
      platform_.command(symbol.at_topic, value);
      ++counters_.commands_applied;
      if (auto *trace = traced()) { trace->issued = trace->applied = std::max(trace->applied, platform_.now()); }
      return true;
    }
    auto sub = subscriptions_.find(symbol.at);
    if (commands_.size() >= 32 || command_sequence_ == UINT32_MAX || sub == subscriptions_.end() ||
        !subscription_live(sub->second, platform_.now()) || !sub->second.token ||
        !std::binary_search(sub->second.digests.begin(), sub->second.digests.end(), rule.digest)) return false;
    uint64_t write_id = rule.mode == RuleMode::STATE ? next_desired_id() : 0;
    if (rule.mode == RuleMode::STATE && !write_id) return false;
    uint64_t seq = (uint64_t(boot_) << 32) | ++command_sequence_;
    auto now = platform_.now();
    uint64_t event = current_tag_ ? current_tag_->event : 0;
    uint64_t base_version = 0;
    if (write_id)
      for (const auto &[topic, base] : sub->second.desired_bases)
        if (topic == symbol.at_topic) { base_version = base; break; }
    commands_.push_back({symbol.at, symbol.at_topic, seq, dedupe, value, rule.digest, 0, 0, now, event, epoch(),
                         uint8_t(&symbol - rule.symbols.data()), sub->second.token, write_id,
                         rule.mode == RuleMode::ACTION ? now + ACTION_DEADLINE : 0, base_version});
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
        if (it->write_id && it->epoch == epoch() && catalog_.contains(it->rule)) write_desired(*it);
        lost(*it);
        it = commands_.erase(it);
        continue;
      }
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u32(it->epoch); w.bytes(it->rule); w.u8(it->symbol); w.u8(it->topic);
      // This word carries the STATE base or the ACTION permit, depending on mode.
      w.u64(it->seq); w.u64(it->dedupe); w.u64(it->write_id ? it->base_version : it->token);
      w.text(it->value, MAX_VALUE); w.u64(it->token);
      if (it->write_id) w.u64(it->write_id);
      ++it->attempts;
      it->next = now + (config_.timing.retry << std::min<uint8_t>(it->attempts, 4));
      send_secure(it->peer, Inner::CMD2, inner);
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
    auto issued_epoch = in.u32();
    auto digest = in.bytes<16>();
    auto index = in.u8();
    auto topic = in.u8();
    auto seq = in.u64();
    auto dedupe = in.u64();
    auto base_or_permit = in.u64();
    auto value = in.text(MAX_VALUE);
    auto token = in.u64();
    bool state = in.remaining() == sizeof(uint64_t);
    auto write_id = state ? in.u64() : 0;
    if (!in.complete() || (state && ((write_id >> 32) != sender_boot || !uint32_t(write_id)))) {
      ++counters_.rejected; return;
    }
    CommandResult result = CommandResult::FORBIDDEN;
    auto now = platform_.now();
    observe_grant_clock(now);
    auto lease = leases_.find(src);
    auto held = find_rule(digest);
    bool authorised = false;
    if (issued_epoch == epoch() && held != rules_.end() && lease != leases_.end() && token &&
        token == lease->second.token && now < lease->second.expires && command_allowed(topic) &&
        std::find(lease->second.digests.begin(), lease->second.digests.end(), digest) != lease->second.digests.end()) {
      const auto &rule = *held->second.spec;
      if (grantable(src, rule) && index < rule.symbols.size() &&
          (rule.mode == RuleMode::STATE ? state : !state && base_or_permit == token)) {
        const auto &symbol = rule.symbols[index];
        for (const auto &entry : lease->second.entries)
          if (symbol.at == config_.node && symbol.at_topic == topic && (symbol.access & ACCESS_COMMAND) &&
              entry.direction == Direction::COMMAND && entry.topic == topic && entry.kind == symbol.kind &&
              entry.key == symbol.key && std::binary_search(entry.rules.begin(), entry.rules.end(), rule.ref))
            authorised = true;
      }
    }
    if (authorised && (seq >> 32) == sender_boot) {
      auto &latest = latest_command_[{src, topic}];
      auto window = windows_[src];
      if (!fresh(window, sender_boot, seq)) {
        result = CommandResult::DUPLICATE;
      } else if (seq < latest) {
        // Commands set absolute values: a retry of an older command from the
        // same executor must not undo a newer one already applied.
        ++counters_.commands_stale;
        result = CommandResult::DUPLICATE;
      } else if (remembered(dedupe)) {
        ++counters_.commands_deduped;
        result = CommandResult::DUPLICATE;
      } else {
        auto k = key(config_.node, topic);
        auto current = desired_.find(k);
        if (state && !current_state_base(current == desired_.end() ? nullptr : &current->second,
                                         src, write_id, base_or_permit)) {
          ++counters_.commands_forbidden;
        } else {
          if (state) {
            if (!store_desired(k, own_entry(topic, value), int64_t(now), src, write_id, config_.node)) return;
          } else if (!applied_desired(topic, value)) return;
          remember(dedupe);
          platform_.command(topic, value);
          ++counters_.commands_applied;
          latest = seq;
          result = CommandResult::OK;
          applied_at_ = platform_.now();
        }
      }
      windows_[src] = window;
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
    if (!in.complete() || result > uint8_t(CommandResult::FORBIDDEN)) return;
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
    lsa_dirty_ = true;
    if (custody_.phase == CustodyPhase::ACQUIRE) custody_phase(CustodyPhase::CANCEL);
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
  bool verify_custody() {
    // The advertisement attests to the complete framed flash record.
    std::vector<uint8_t> bytes;
    Bundle disk;
    if (retired_epoch_ != epoch() || load("rules", bytes) != StoreRead::OK ||
        !decode_bundle(bytes.data(), bytes.size(), disk) || disk.catalog.signature != catalog_.signature ||
        disk.catalog.epoch != epoch() || disk.catalog.rules != catalog_.rules ||
        disk.rules.size() != catalog_.rules.size()) return false;
    std::array<bool, MAX_MESH_RULES> seen{};
    for (const auto &rule : disk.rules) {
      auto digest = rule_digest(crypto_, rule.data(), rule.size());
      auto it = std::lower_bound(catalog_.rules.begin(), catalog_.rules.end(), digest);
      if (it == catalog_.rules.end() || *it != digest || seen[it - catalog_.rules.begin()]) return false;
      seen[it - catalog_.rules.begin()] = true;
    }
    bytes.clear();
    if (!encode_catalog(catalog_, bytes)) return false;
    verified_copy_hash_ = crypto_.sha256(bytes.data(), bytes.size());
    verified_copy_epoch_ = epoch();
    return true;
  }
  enum class CustodyPhase : uint8_t { IDLE, ACQUIRE, CANCEL, DELETE_RULES, RELEASE };
  struct CustodyRound {
    CustodyPhase phase{CustodyPhase::IDLE};
    uint64_t challenge{0}, next{0};
    uint32_t epoch{0};
    std::array<uint8_t, 32> hash{};
    std::array<NodeId, KEEPERS> peers{};
    std::array<uint32_t, KEEPERS> boots{};
    std::array<PublicKey, KEEPERS> keys{};
    std::array<bool, KEEPERS> confirmed{};
  };
  struct CustodyPin {
    PublicKey holder{};
    uint64_t transaction{0};
    bool active{false};
  };
  bool pinned() const {
    for (const auto &entry : custody_pins_) if (entry.second.active) return true;
    return false;
  }
  bool journal_custody() {
    std::vector<uint8_t> bytes, readback;
    Writer w(bytes);
    w.u32(0x454b4a31); w.bytes(anchor_); w.bytes(public_); w.u8(config_.node);
    w.u8(uint8_t(custody_.phase));
    if (custody_.phase != CustodyPhase::IDLE) {
      w.u64(custody_.challenge); w.u32(custody_.epoch); w.bytes(custody_.hash);
      for (size_t i = 0; i < KEEPERS; ++i) {
        w.u8(custody_.peers[i]); w.u32(custody_.boots[i]); w.bytes(custody_.keys[i]); w.u8(custody_.confirmed[i]);
      }
    }
    w.u8(uint8_t(custody_pins_.size()));
    for (const auto &[id, pin] : custody_pins_) {
      w.u8(id); w.bytes(pin.holder); w.u64(pin.transaction); w.u8(pin.active);
    }
    if (w.good() && save("custody", bytes) && load("custody", readback) == StoreRead::OK && readback == bytes)
      return true;
    lose_store();
    return false;
  }
  bool custody_phase(CustodyPhase phase) {
    custody_.phase = phase;
    // COMMIT_DELETE records the three acquisition proofs. Cleanup ACKs can
    // be reconstructed by retrying every participant after a restart.
    if (phase != CustodyPhase::DELETE_RULES) custody_.confirmed.fill(false);
    custody_.next = 0;
    return journal_custody();
  }
  bool restore_custody() {
    custody_ = {}; custody_pins_.clear();
    std::vector<uint8_t> bytes;
    auto read = load("custody", bytes);
    if (read == StoreRead::MISSING) return true;
    if (read != StoreRead::OK) return false;
    Reader r(bytes.data(), bytes.size());
    if (r.u32() != 0x454b4a31 || r.bytes<PUBLIC_KEY>() != anchor_ || r.bytes<PUBLIC_KEY>() != public_ ||
        r.u8() != config_.node) return false;
    auto phase = r.u8();
    if (phase > uint8_t(CustodyPhase::RELEASE)) return false;
    custody_.phase = CustodyPhase(phase);
    if (custody_.phase != CustodyPhase::IDLE) {
      custody_.challenge = r.u64(); custody_.epoch = r.u32(); custody_.hash = r.bytes<32>();
      if (!custody_.challenge || !custody_.epoch) return false;
      for (size_t i = 0; i < KEEPERS; ++i) {
        auto id = r.u8(); custody_.peers[i] = id; custody_.boots[i] = r.u32(); custody_.keys[i] = r.bytes<PUBLIC_KEY>();
        auto confirmed = r.u8();
        if (!valid_node(id) || id == config_.node || (i && custody_.peers[i-1] >= id) || !custody_.boots[i] ||
            confirmed > 1 || (custody_.phase == CustodyPhase::DELETE_RULES && !confirmed)) return false;
        custody_.confirmed[i] = confirmed;
      }
    }
    auto count = r.u8();
    if (count > MAX_NODES) return false;
    for (size_t i = 0; i < count; ++i) {
      auto id = r.u8(); auto holder = r.bytes<PUBLIC_KEY>(); auto txn = r.u64(); auto active = r.u8();
      if (!valid_node(id) || !txn || active > 1 || custody_pins_.count(id)) return false;
      custody_pins_[id] = {holder, txn, bool(active)};
    }
    if (!r.complete()) return false;
    if (pinned() && !persisted_epoch_) return false;
    return custody_.phase != CustodyPhase::ACQUIRE || custody_phase(CustodyPhase::CANCEL);
  }
  bool custody_view() const {
    if (custody_.epoch != epoch() || !complete() || !persisted_epoch_ || persisted_epoch_ > custody_.epoch || pinned() ||
        keepers_.size() != KEEPERS || !std::equal(keepers_.begin(), keepers_.end(), custody_.peers.begin()))
      return false;
    for (size_t i = 0; i < KEEPERS; ++i) {
      auto id = custody_.peers[i]; auto *lsa = lsas_.find(id); auto *cert = certs_.usable(id);
      if (!cert || cert->key != custody_.keys[i] || !lsa || !lsa->keeping || lsa->storeless ||
          lsa->boot != custody_.boots[i] || !find_route(routes_, id)) return false;
    }
    return true;
  }
  void on_custody(NodeId peer, Reader &in, bool receipt) {
    auto op = in.u8(); auto holder = in.u8(); auto original_boot = in.u32();
    auto txn = in.u64(); auto epoch = in.u32(); auto hash = in.bytes<32>(); auto peers = in.bytes<KEEPERS>();
    auto *cert = certs_.usable(peer);
    if (!cert || store_failed_ || !original_boot || original_boot != (txn >> 32) || !uint32_t(txn) ||
        !epoch || op > 2 || !(peers[0] < peers[1] && peers[1] < peers[2]) ||
        !std::all_of(peers.begin(), peers.end(), valid_node)) return;
    if (receipt) {
      auto issuer_boot = in.u32(); auto generation = in.u64(); auto committed = in.u32();
      auto committed_hash = in.bytes<32>(); auto status = in.u8();
      auto it = std::find(peers.begin(), peers.end(), peer);
      if (!in.complete() || it == peers.end() || holder != config_.node || txn != custody_.challenge ||
          epoch != custody_.epoch || hash != custody_.hash || peers != custody_.peers ||
          issuer_boot != peer_boot(peer) || generation != txn || op != status ||
          cert->key != custody_.keys[size_t(it - peers.begin())]) return;
      if ((op == 0 && custody_.phase == CustodyPhase::ACQUIRE && committed == epoch && committed_hash == hash &&
           issuer_boot == custody_.boots[size_t(it - peers.begin())]) ||
          (op == 1 && custody_.phase == CustodyPhase::CANCEL) || (op == 2 && custody_.phase == CustodyPhase::RELEASE))
        custody_.confirmed[size_t(it - peers.begin())] = true;
      return;
    }
    if (!in.complete() || holder != peer || !std::binary_search(peers.begin(), peers.end(), config_.node)) return;
    if (!op && (original_boot != peer_boot(peer) || !holding() || !complete() || epoch != this->epoch() ||
        epoch != persisted_epoch_ || epoch != verified_copy_epoch_ || hash != verified_copy_hash_ || keepers_.size() != KEEPERS ||
        !std::equal(keepers_.begin(), keepers_.end(), peers.begin()) || is_keeper(peer) ||
        custody_.phase == CustodyPhase::DELETE_RULES)) return;
    auto it = custody_pins_.find(holder);
    if (it == custody_pins_.end() && custody_pins_.size() >= MAX_NODES) return;
    auto &pin = custody_pins_[holder];
    if (pin.holder != cert->key) {
      if (pin.active) return;
      pin = {cert->key, 0, false};
    }
    if (!op && (txn < pin.transaction || (txn == pin.transaction && !pin.active))) return;
    if (txn > pin.transaction || (txn == pin.transaction && op && pin.active)) {
      if (pin.active && txn != pin.transaction) return;
      pin = {cert->key, txn, !op};
      if (!journal_custody()) return;
    }
    std::vector<uint8_t> reply;
    Writer w(reply);
    w.u8(op); w.u8(holder); w.u32(original_boot); w.u64(txn); w.u32(epoch); w.bytes(hash); w.bytes(peers);
    w.u32(boot_); w.u64(txn); w.u32(persisted_epoch_); w.bytes(verified_copy_hash_); w.u8(op);
    send_secure(peer, Inner::KEEP_RECEIPT, reply);
  }
  void service_custody(uint64_t now) {
    if (store_failed_) return;
    if (custody_.phase == CustodyPhase::ACQUIRE && !custody_view())
      if (!custody_phase(CustodyPhase::CANCEL)) return;
    bool all = std::all_of(custody_.confirmed.begin(), custody_.confirmed.end(), [](bool b) { return b; });
    if (all && custody_.phase == CustodyPhase::ACQUIRE)
      if (!custody_phase(CustodyPhase::DELETE_RULES)) return;
    if (custody_.phase == CustodyPhase::DELETE_RULES) {
      // A newer flash copy or a newly elected holder retains its copy. After a
      // crash the decision can finish an interrupted erase or already-cleared key.
      if (persisted_epoch_ && persisted_epoch_ <= custody_.epoch && !keeper() && !pinned()) {
        std::vector<uint8_t> readback;
        if (!save("rules", {}) || load("rules", readback) != StoreRead::MISSING) return lose_store();
        verified_copy_epoch_ = persisted_epoch_ = 0;
      }
      if (!custody_phase(CustodyPhase::RELEASE)) return;
    } else if (all && custody_.phase != CustodyPhase::ACQUIRE) {
      custody_ = {};
      journal_custody();
      return;
    }
    if (now < custody_.next) return;
    custody_.next = now + std::max<uint64_t>(config_.timing.retry, 1000);
    uint8_t op = custody_.phase == CustodyPhase::ACQUIRE ? 0 : custody_.phase == CustodyPhase::CANCEL ? 1 : 2;
    std::vector<uint8_t> query;
    Writer w(query);
    w.u8(op); w.u8(config_.node); w.u32(uint32_t(custody_.challenge >> 32)); w.u64(custody_.challenge);
    w.u32(custody_.epoch); w.bytes(custody_.hash); w.bytes(custody_.peers);
    for (size_t i = 0; i < KEEPERS; ++i) {
      auto peer = custody_.peers[i]; auto *cert = certs_.usable(peer);
      if (!custody_.confirmed[i] && cert && cert->key == custody_.keys[i]) send_secure(peer, Inner::KEEP_QUERY, query);
    }
  }
  void service_keepers(uint64_t now) {
    if (has_lsa_ && steady(now) != own_lsa_.steady) lsa_dirty_ = true;
    if (custody_.phase != CustodyPhase::IDLE) service_custody(now);
    // Equally old nodes cross an uptime bucket at slightly different moments,
    // so an election can flap briefly; only a settled one counts either way.
    if (holding()) {
      unelected_since_ = 0;
      if (!persist_rules()) return;
      if (complete() && epoch() && persisted_epoch_ == epoch() && verified_copy_epoch_ != epoch()) {
        if (!verify_custody()) return lose_store();
      }
      return;
    }
    if (keeper()) return;
    if (!persisted_epoch_) { unelected_since_ = 0; return; }
    if (!unelected_since_) unelected_since_ = now;
    if (keepers_.size() != KEEPERS || !complete() || now - keepers_since_ < KEEPER_HANDOVER ||
        now - unelected_since_ < KEEPER_HANDOVER) return;
    if (epoch() < persisted_epoch_) return;
    if (custody_.phase != CustodyPhase::IDLE || pinned() || store_failed_ || custody_sequence_ == UINT32_MAX) return;
    CustodyRound next;
    for (size_t i = 0; i < KEEPERS; ++i) {
      auto id = keepers_[i]; auto *cert = certs_.usable(id); auto *lsa = lsas_.find(id);
      if (!cert || !lsa || !lsa->keeping || lsa->storeless || !find_route(routes_, id)) return;
      next.peers[i] = id; next.keys[i] = cert->key; next.boots[i] = lsa->boot;
    }
    // The local flash copy may predate the catalog in RAM. All successors
    // must verify the same complete catalog at or above that flash epoch.
    std::vector<uint8_t> catalog;
    if (!encode_catalog(catalog_, catalog)) return;
    next.epoch = epoch(); next.hash = crypto_.sha256(catalog.data(), catalog.size());
    next.challenge = (uint64_t(boot_) << 32) | ++custody_sequence_;
    custody_ = next;
    if (custody_phase(CustodyPhase::ACQUIRE)) service_custody(now);
  }

  // -------------------------------------------------------- desired state --
  // STATE commands become desired state. The owner commits each physical
  // change and keepers hold replicas in RAM. After boot, local observations
  // are not writes until desired-state sync finishes.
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
  uint64_t next_desired_id() {
    if (desired_seq_ == UINT32_MAX) return 0;
    return (uint64_t(boot_) << 32) | ++desired_seq_;
  }
  static bool newer_replica(int64_t at, NodeId stamper, uint64_t id, const Desired &d) {
    if (stamper == d.stamper) return id > d.id;
    if (at != d.at) return at > d.at;
    return stamper > d.stamper;
  }
  Desired *desired_slot(uint16_t k) {
    auto it = desired_.find(k);
    if (it != desired_.end()) return &it->second;
    if (desired_.size() >= MAX_DESIRED) {
      // Full: forget the oldest entry nobody waits on; refuse while all are in flight.
      auto victim = desired_.end();
      for (auto i = desired_.begin(); i != desired_.end(); ++i)
        if ((i->first >> 8) != config_.node && !i->second.held && i->second.pending.empty() &&
            (victim == desired_.end() || i->second.at < victim->second.at)) victim = i;
      if (victim == desired_.end()) return nullptr;
      desired_.erase(victim);
    }
    return &desired_[k];
  }
  static std::array<char, 5> desired_key(uint8_t topic) {
    constexpr char digits[] = "0123456789abcdef";
    return {'d', 'v', digits[topic >> 4], digits[topic & 15], 0};
  }
  bool commit_owner(uint8_t topic, const std::string &value, NodeId producer, uint64_t id,
                    const Vec<ProducerFloor> &floors, uint64_t version) {
    const auto *t = topic_config(topic);
    if (!t) return false;
    std::vector<uint8_t> bytes, readback;
    Writer w(bytes);
    w.u32(0x45445632); w.bytes(anchor_); w.bytes(public_); w.u8(config_.node);
    w.u8(topic); w.text(t->entity, MAX_KEY); w.text(value, MAX_VALUE); w.u8(producer); w.u64(id);
    w.u8(uint8_t(floors.size()));
    for (const auto &floor : floors) { w.u8(floor.producer); w.bytes(floor.key); w.u64(floor.id); }
    w.u64(version);
    auto name = desired_key(topic);
    if (w.good() && save(name.data(), bytes) && load(name.data(), readback) == StoreRead::OK && readback == bytes)
      return true;
    topics_.at(topic).desired_blocked = true;
    ++counters_.desired_refused;
    return false;
  }
  bool restore_owner_values() {
    if (!mesh_usable()) return true;
    for (const auto &t : config_.topics) {
      if (!t.commandable) continue;
      std::vector<uint8_t> bytes;
      auto status = load(desired_key(t.id).data(), bytes);
      if (status == StoreRead::MISSING) continue;
      if (status != StoreRead::OK) return false;
      Reader r(bytes.data(), bytes.size());
      if (r.u32() != 0x45445632) return false;
      auto anchor = r.bytes<PUBLIC_KEY>(), owner_key = r.bytes<PUBLIC_KEY>();
      auto owner = r.u8(), topic = r.u8();
      auto entity = r.text(MAX_KEY), value = r.text(MAX_VALUE);
      auto producer = r.u8();
      auto id = r.u64();
      auto count = r.u8();
      Vec<ProducerFloor> floors;
      if (!count || count > MAX_NODES || !floors.try_reserve(count)) return false;
      for (size_t i = 0; i < count; ++i) {
        auto source = r.u8(); auto source_key = r.bytes<PUBLIC_KEY>(); auto floor = r.u64();
        if (!valid_node(source) || !floor || !floors.try_push_back({source, source_key, floor})) return false;
      }
      // Older records have no owner version. Reserve sequence zero of this
      // boot for their initial base until the next successful commit.
      auto version = r.remaining() ? r.u64() : uint64_t(boot_) << 32;
      if (!r.complete() || !valid_node(producer) || !id || !(version >> 32)) return false;
      if (owner != config_.node || owner_key != public_ || anchor != anchor_ || topic != t.id || entity != t.entity)
        continue;
      if ((version >> 32) > boot_) return false;
      auto &d = desired_[key(owner, topic)];
      d.floors = std::move(floors);
      d.value = value; d.id = id; d.stamper = producer; d.owner_version = version; d.held = false;
    }
    return true;
  }
  // Store a write and queue it for the holders that do not have it: a write made
  // here goes to every keeper and the owner; an owner passes what it took over
  // to the other keepers, a keeper to the owner.
  bool store_desired(uint16_t k, const std::string &value, int64_t at, NodeId stamper, uint64_t id, NodeId from) {
    if (!id) return false;
    auto *d = desired_slot(k);
    if (!d) { ++counters_.desired_refused; return false; }
    NodeId owner = k >> 8;
    bool own = owner == config_.node;
    if (own && !command_allowed(uint8_t(k))) return false;
    auto *cert = certs_.usable(stamper);
    if (!cert) return false;
    auto floor = std::find_if(d->floors.begin(), d->floors.end(),
                              [&](const auto &f) { return f.producer == stamper; });
    if (floor != d->floors.end() && floor->key == cert->key && id <= floor->id) return false;
    uint64_t version = 0;
    if (own) {
      version = stamper == config_.node ? id : next_desired_id();
      if (!version) return false;
    }
    bool added = floor == d->floors.end();
    ProducerFloor previous{};
    if (added) {
      if (d->floors.size() >= MAX_NODES || !d->floors.try_push_back({stamper, cert->key, id})) return false;
    } else {
      previous = *floor;
      *floor = {stamper, cert->key, id};
    }
    if (own && !commit_owner(uint8_t(k), value, stamper, id, d->floors, version)) {
      if (added) d->floors.pop_back(); else *floor = previous;
      return false;
    }
    d->value = value; d->at = at; d->stamper = stamper; d->id = id; d->owner_version = version;
    d->proposal_epoch = 0;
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
  void write_desired(const PendingCommand &c) {
    auto k = key(c.peer, c.topic);
    auto prior = desired_.find(k);
    if (prior != desired_.end() && !newer_replica(c.issued, config_.node, c.write_id, prior->second)) return;
    if (!store_desired(k, c.value, int64_t(c.issued), config_.node, c.write_id, config_.node)) return;
    auto &d = desired_.at(k);
    d.proposal_epoch = c.epoch; d.proposal_rule = c.rule; d.proposal_symbol = c.symbol;
    d.proposal_base = c.base_version;
  }
  // Owner side: a command (from any rule) was applied here.
  bool applied_desired(uint8_t topic, const std::string &value) {
    if (!desired_here(config_.node, topic)) return true;
    return store_desired(key(config_.node, topic), own_entry(topic, value), int64_t(platform_.now()), config_.node,
                  next_desired_id(), config_.node);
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
      // A boot or reconnect observation cannot authorize a physical write.
      return;
    }
    if (agreed) return;
    ++counters_.desired_manual;
    store_desired(k, own_entry(topic, value), int64_t(platform_.now()), config_.node, next_desired_id(), config_.node);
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
    ++counters_.desired_manual;
    return store_desired(key(config_.node, topic), own_entry(topic, value), int64_t(platform_.now()), config_.node,
                         next_desired_id(), config_.node);
  }
  void claim_power_on_all() {
    if (!power_on_ || desired_synced_) return;
    for (auto &[topic, state] : topics_)
      if (state.known && !power_claimed_.count(topic)) claim_power_on(topic, state.value);
  }
  // Same-producer proposals are ordered by write ID. Other producers must
  // name the exact owner commit they observed when issuing the proposal.
  static bool current_state_base(const Desired *current, NodeId producer, uint64_t id, uint64_t base) {
    if (!current) return base == 0;
    return current->stamper == producer ? id > current->id : base == current->owner_version;
  }
  void on_desired(NodeId src, Reader &in) {
    struct Entry { NodeId node; uint8_t topic; std::string value; uint32_t age; NodeId stamper; uint64_t id;
                   uint32_t epoch; RuleDigest rule{}; uint8_t symbol{0}; uint64_t base{0}; };
    auto flags = in.u8();
    auto count = in.u8();
    if (!in.good() || (flags & ~(DESIRED_WANT_REPLY | DESIRED_HAS_PROPOSAL_BASE)) ||
        !count || count > MAX_DESIRED_BATCH) { ++counters_.rejected; return; }
    bool has_proposal_base = flags & DESIRED_HAS_PROPOSAL_BASE;
    Vec<Entry> entries(count);
    for (auto &e : entries) {
      e.node = in.u8(); e.topic = in.u8(); e.value = in.text(MAX_VALUE);
      e.age = in.u32(); e.stamper = in.u8(); e.id = in.u64(); e.epoch = in.u32();
      if (e.epoch) {
        e.rule = in.bytes<16>(); e.symbol = in.u8();
        if (has_proposal_base) e.base = in.u64();
      }
    }
    if (!in.complete()) { ++counters_.rejected; return; }
    claim_power_on_all();
    bool reply = flags & DESIRED_WANT_REPLY;
    auto now = int64_t(platform_.now());
    Vec<uint16_t> answer;
    Vec<size_t> echo;  // Refused entries for this node's own topics, sent back as received.
    for (size_t i = 0; i < entries.size(); ++i) {
      auto &e = entries[i];
      auto k = key(e.node, e.topic);
      auto it = desired_.find(k);
      bool own = owns(e.node, e.topic), authorised;
      if (!(e.id >> 32) || !uint32_t(e.id) || !valid_node(e.node) || !valid_node(e.stamper) || !e.topic || e.topic > MAX_TOPICS || e.value.empty() ||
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
      if (authorised && own && !own_value(e.topic, e.value, wanted)) authorised = false;
      if (!authorised) {
        ++counters_.desired_refused;
        // A sender that wants an answer retries until it gets one, so an entry
        // never taken here (a topic this owner no longer keeps, one written for
        // another entity, an owner over its share of a keeper's table) would be
        // retried forever: echoed unchanged, it settles the sender without
        // changing what it holds (the same write is never adopted twice).
        // Not after a newer write here: an owner's answer is adopted even when it
        // looks older, so the echo could overtake that write and restore the entry.
        bool owner_to_keeper = e.node == config_.node && is_keeper(src);
        bool keeper_to_owner = keeper() && src == e.node;
        if (reply && valid_node(e.stamper) && (owner_to_keeper || keeper_to_owner)) echo.push_back(i);
        continue;
      }
      // A direct owner announcement of its own commit also refreshes this
      // topic's base between subscription receipts. Keeper replicas cannot.
      if (src == e.node && src == e.stamper && !e.epoch && managed(e.node, e.topic, config_.node)) {
        auto sub = subscriptions_.find(src);
        if (sub != subscriptions_.end()) remember_desired_base(sub->second.desired_bases, e.topic, e.id);
      }
      int64_t at = now - int64_t(e.age);
      bool same = it != desired_.end() && it->second.stamper == e.stamper && it->second.id == e.id;
      // Only the producer may originate a physical change at this owner.
      // Its own records coming back from keepers are replication metadata.
      bool proposal = false;
      if (own && reply && e.epoch == epoch() && src == e.stamper && src != e.node &&
          (e.id >> 32) == peer_boot(src)) {
        auto held = find_rule(e.rule);
        auto lease = leases_.find(src);
        if (held != rules_.end() && held->second.spec->mode == RuleMode::STATE &&
            grantable(src, *held->second.spec) && e.symbol < held->second.spec->symbols.size() &&
            lease != leases_.end() && lease->second.token && platform_.now() < lease->second.expires &&
            std::binary_search(lease->second.digests.begin(), lease->second.digests.end(), e.rule)) {
          const auto &symbol = held->second.spec->symbols[e.symbol];
          proposal = symbol.at == config_.node && symbol.at_topic == e.topic && (symbol.access & ACCESS_COMMAND);
        }
      }
      bool adopt;
      if (own) {
        adopt = proposal && current_state_base(it == desired_.end() ? nullptr : &it->second, e.stamper, e.id, e.base);
      } else {
        adopt = !same && (it == desired_.end() || newer_replica(at, e.stamper, e.id, it->second));
      }
      if (adopt && store_desired(k, e.value, own ? now : at, e.stamper, e.id, src)) {
        if (!own && e.epoch) {
          auto &copy = desired_.at(k);
          copy.proposal_epoch = e.epoch; copy.proposal_rule = e.rule; copy.proposal_symbol = e.symbol;
          copy.proposal_base = e.base;
        }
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
      if (!reply && same && e.value == it->second.value) it->second.pending.erase(std::remove(it->second.pending.begin(), it->second.pending.end(), src),
                                           it->second.pending.end());
      else if (reply && it->second.held) answer.push_back(k);
    }
    if (!answer.empty()) send_desired(src, false, answer);
    if (!echo.empty()) {
      std::vector<uint8_t> inner;
      Writer w(inner);
      w.u8(flags & DESIRED_HAS_PROPOSAL_BASE); w.u8(uint8_t(echo.size()));
      for (auto i : echo) {
        auto &e = entries[i];
        w.u8(e.node); w.u8(e.topic); w.text(e.value, MAX_VALUE); w.u32(e.age); w.u8(e.stamper); w.u64(e.id); w.u32(e.epoch);
        if (e.epoch) {
          w.bytes(e.rule); w.u8(e.symbol);
          if (has_proposal_base) w.u64(e.base);
        }
      }
      send_secure(src, Inner::DESIRED2, inner);
    }
  }
  void send_desired(NodeId peer, bool reply, const Vec<uint16_t> &keys) {
    auto now = int64_t(platform_.now());
    for (size_t i = 0; i < keys.size(); i += MAX_DESIRED_BATCH) {
      size_t n = std::min(MAX_DESIRED_BATCH, keys.size() - i);
      std::vector<uint8_t> inner;
      Writer w(inner);
      bool has_proposal_base = false;
      for (size_t j = i; j < i + n; ++j) {
        const auto &d = desired_.at(keys[j]);
        has_proposal_base |= d.proposal_epoch && d.proposal_base;
      }
      w.u8((reply ? DESIRED_WANT_REPLY : 0) | (has_proposal_base ? DESIRED_HAS_PROPOSAL_BASE : 0));
      w.u8(uint8_t(n));
      for (size_t j = i; j < i + n; ++j) {
        auto &d = desired_[keys[j]];
        w.u8(uint8_t(keys[j] >> 8)); w.u8(uint8_t(keys[j])); w.text(d.value, MAX_VALUE);
        w.u32(uint32_t(std::min<int64_t>(std::max<int64_t>(now - d.at, 0), UINT32_MAX)));
        w.u8(d.stamper); w.u64(d.id); w.u32(d.proposal_epoch);
        if (d.proposal_epoch) {
          w.bytes(d.proposal_rule); w.u8(d.proposal_symbol);
          if (has_proposal_base) w.u64(d.proposal_base);
        }
      }
      send_secure(peer, Inner::DESIRED2, inner);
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
    Map<NodeId, Vec<uint16_t>> batches;
    for (auto it = desired_.begin(); it != desired_.end();) {
      auto &d = it->second;
      // A node that is neither the owner nor a keeper any more refuses the entry
      // and would be retried forever; it is given up after a dozen tries (a
      // keeper election flaps briefly around a reboot, so not at once).
      NodeId owner = NodeId(it->first >> 8);
      if (owner == config_.node && !d.held) { ++it; continue; }
      d.pending.erase(std::remove_if(d.pending.begin(), d.pending.end(), [&](NodeId p) {
                        return !certs_.usable(p) || (p != owner && !is_keeper(p) && d.attempts >= DESIRED_GIVE_UP);
                      }), d.pending.end());
      if (!d.held && (d.pending.empty() || d.attempts >= 12)) { it = desired_.erase(it); continue; }
      if (d.pending.empty() || now < d.next) { ++it; continue; }
      for (auto p : d.pending) {
        if (!find_route(routes_, p)) continue;
        if (p == owner && d.stamper == config_.node && d.proposal_epoch) {
          // A rebooted owner needs its ordered grant before it can apply this
          // proposal. An early refused echo would settle the pending delivery.
          auto sub = subscriptions_.find(owner);
          if (sub == subscriptions_.end() || !subscription_live(sub->second, now) || !sub->second.token ||
              !std::binary_search(sub->second.digests.begin(), sub->second.digests.end(), d.proposal_rule)) continue;
        }
        batches[p].push_back(it->first);
      }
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
    clear_unarmed_holds();
    for (auto &[digest, runtime] : runtimes_) {
      auto &rule = *runtime.spec;
      for (size_t i = 0; i < rule.triggers.size(); ++i) {
        auto &t = rule.triggers[i];
        auto *symbol = rule.symbol(t.entity);
        if (!symbol || symbol->at != node || symbol->at_topic != topic) continue;
        if (!armed(digest)) break;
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
    if (!armed(rule.digest)) return;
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
  const char *fault_reason_{""};
  PrivateKey private_{};
  PublicKey public_{}, anchor_{};
  uint32_t boot_{0};
  uint64_t boot_at_{0}, last_now_{0};
  uint32_t sequence_{0}, command_sequence_{0}, fences_{0};
  struct PendingLocal { uint8_t topic; std::string value; uint32_t age_ms; };
  std::deque<PendingLocal> pending_locals_;  // Reports made while the node was working (set_local).
  uint8_t depth_{0};
  struct Entered {
    explicit Entered(Node &node) : node(node) {
      if (++node.depth_ == 1) node.observe_grant_clock(node.platform_.now());
    }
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
  uint32_t lsa_counter_{0};  // Last signed counter in this durable boot.
  uint8_t lsa_tokens_{UINT8_MAX};  // Changed-LSA budget (lsa_budget), capped at lsa_burst.
  uint64_t lsa_refill_at_{0};
  uint64_t last_lsa_{0}, next_cert_{0}, next_state_refresh_{0}, next_catalog_request_{0};
  Vec<Route> routes_;
  Map<NodeId, Vec<Route>> views_;  // Other nodes' routes, for elect(); reset on recompute.
  Vec<Link> links_;
  size_t tx_budget_{TX_BUDGET}, tx_link_{0};
  uint32_t tx_ticket_{0}, repair_token_{0};
  uint64_t next_ip_repair_{0};
  Repair repair_;
  std::array<Inventory, 2> inventories_{};
  std::array<uint64_t, MAX_NODES> next_record_request_{};  // Indexed by enrollment slot across scopes.
  NodeId direct_hole_{0}, inventory_hole_{0};
  std::array<uint64_t, 256> seen_{};
  size_t seen_next_{0};
  Map<NodeId, SymmetricKey> pair_keys_;
  std::vector<NodeId> wanted_keys_;  // Pair keys derive_keys() still has to agree.
  Map<uint8_t, TopicState> topics_;
  // Rule memory.
  Catalog catalog_;
  bool has_catalog_{false}, rules_changed_{false};
  uint32_t persisted_epoch_{0}, retired_epoch_{0}, verified_copy_epoch_{0};
  std::array<uint8_t, 32> verified_copy_hash_{};
  CustodyRound custody_;
  Map<NodeId, CustodyPin> custody_pins_;
  uint32_t custody_sequence_{0};
  RuleTable rules_;
  Map<RuleDigest, Fetch> fetches_;
  struct CatalogHint { uint32_t epoch{0}; uint64_t seen{0}; };
  std::array<CatalogHint, MAX_NODES> catalog_hints_{};
  // Execution.
  Map<RuleDigest, RuleRuntime> runtimes_;
  RunTag *current_tag_{nullptr};
  RuleRuntime *current_runtime_{nullptr};
  Map<NodeId, Clock> clocks_;
  struct PendingLsa {
    std::vector<uint8_t> packet;
    uint32_t generation{0};
    size_t ingress{0};
    NodeId sender{0};
  };
  std::array<PendingLsa, MAX_NODES> pending_lsas_{};  // Indexed by stable certificate slot.
  size_t pending_lsa_count_{0}, verify_cursor_{0};
  uint64_t next_verify_{0};
  uint64_t next_clock_scan_{0};
  Map<NodeId, Subscription> subscriptions_;
  Map<NodeId, SubReceipt> sub_receipts_;
  uint64_t activation_revision_{0}, grant_token_{0};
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
