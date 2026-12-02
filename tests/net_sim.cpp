// Deterministic multi-node simulation of edge_net_core with real crypto.
// Usage: net_sim <image-dir> <scenario>  (images are written by test_net_sim.py)
//        net_sim check <anchor-public-hex> <bundle-file>
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_node.h"
#include <cstdio>
#include <deque>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <random>
#include <set>

using namespace esphome::edge_net;
namespace native = esphome::edge_rules::native;

#define CHECK(condition)                                                                  \
  do {                                                                                    \
    if (!(condition)) {                                                                   \
      std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #condition); \
      std::exit(1);                                                                       \
    }                                                                                     \
  } while (0)

static std::vector<uint8_t> read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  CHECK(in.good());
  return {std::istreambuf_iterator<char>(in), {}};
}

class MemoryStore : public Store {
 public:
  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    if (fail_reads) return StoreRead::ERROR;
    auto it = records.find(name);
    if (it == records.end()) return StoreRead::MISSING;
    out = it->second;
    return StoreRead::OK;
  }
  bool write(const char *name, const std::vector<uint8_t> &data) override {
    if (fail_writes) return false;
    // A flash partition too small for a rule bundle and a broken durable-floor
    // slot are different faults: A01 fails closed only on the floor.
    std::string record(name);
    if ((fail_rules && record == "rules") || (fail_floor && record == "retired")) return false;
    records[name] = data;
    return true;
  }
  std::map<std::string, std::vector<uint8_t>> records;
  bool fail_reads{false}, fail_writes{false}, fail_rules{false}, fail_floor{false};
};

struct Sim;
class SimPlatform : public Platform {
 public:
  SimPlatform(Sim &sim, NodeId node) : sim_(sim), node_(node) {}
  uint64_t now() override;
  bool send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) override;
  void command(uint8_t topic, const std::string &value) override;
  std::vector<std::pair<uint8_t, std::string>> commands;
  static inline uint8_t max_depth = 0;  // Deepest node call a command or datagram came from.

 private:
  Sim &sim_;
  NodeId node_;
};

struct SimNode {
  SimNode(Sim &sim, NodeId id, SodiumCrypto &crypto) : platform(sim, id), node(platform, store, crypto) {}
  SimPlatform platform;
  MemoryStore store;
  Node node;
  bool up{true};
  // Bulbs follow commands by reporting the commanded state.
  bool follow_commands{true};
};

// `to`: the link destination the node chose; a unicast reaches only that node,
// so a wrong next-hop hint shows up as lost traffic.
struct Datagram { uint64_t at; NodeId from; uint8_t scope; std::vector<uint8_t> data; NodeId to; };

struct Sim {
  SodiumCrypto crypto;
  PrivateKey anchor_private{};
  PublicKey anchor{};
  uint64_t clock{1000};
  std::map<NodeId, uint64_t> skew;  // Each node's clock runs this far ahead (they boot at different times).
  std::map<NodeId, std::unique_ptr<SimNode>> nodes;
  std::map<uint8_t, std::set<NodeId>> segments;
  std::map<uint8_t, double> loss;
  std::set<std::pair<NodeId, NodeId>> cut;  // Directed links that drop everything.
  std::deque<Datagram> air;
  uint64_t discovery_not_hello{0};  // Only HELLO may leave as a link broadcast.
  ~Sim() { CHECK(discovery_not_hello == 0); }
  std::mt19937 random{1234};
  std::map<uint8_t, uint64_t> sent_by_scope;
  std::map<uint8_t, uint64_t> sent_by_type;  // First fragments only, by packet type.
  std::map<uint8_t, size_t> max_datagram;
  uint8_t neighbours{DEFAULT_NEIGHBOURS};  // Table size of the nodes add() creates.

  Sim() {
    CHECK(crypto.generate(anchor_private));
    CHECK(crypto.public_key(anchor_private, anchor));
  }
  Cert sign_cert(NodeId id, uint8_t roles, uint32_t generation, const PublicKey &key) {
    Cert cert{id, roles, generation, key, {}};
    std::vector<uint8_t> body;
    encode_cert_body(cert, body);
    CHECK(crypto.sign(anchor_private, body.data(), body.size(), cert.signature));
    return cert;
  }
  SimNode &add(NodeId id, Vec<ScopeConfig> scopes, Vec<TopicConfig> topics, uint8_t roles = ROLE_RELAY,
               bool willing = true) {
    auto sim_node = std::make_unique<SimNode>(*this, id, crypto);
    NodeConfig config;
    config.node = id; config.scopes = scopes; config.topics = topics; config.relay_willing = willing;
    config.neighbours = neighbours;
    CHECK(sim_node->node.configure(config));
    sim_node->node.boot();
    CHECK(!sim_node->node.fault());
    auto cert = sign_cert(id, roles, 1, sim_node->node.public_key());
    CHECK(sim_node->node.install_credentials(anchor, encode_cert(cert)) == Install::OK);
    for (auto &s : scopes) segments[s.scope].insert(id);
    auto &ref = *sim_node;
    nodes[id] = std::move(sim_node);
    return ref;
  }
  Node &at(NodeId id) { return nodes.at(id)->node; }
  void reboot(NodeId id, bool power_on = false) {
    auto &n = *nodes.at(id);
    auto config = n.node.config();
    auto store = n.store.records;
    nodes[id] = std::make_unique<SimNode>(*this, id, crypto);
    nodes[id]->store.records = store;
    CHECK(nodes[id]->node.configure(config));
    nodes[id]->node.set_power_on(power_on);
    nodes[id]->node.boot();
  }
  // A firmware update: the node restarts with another topic layout.
  void reflash(NodeId id, Vec<TopicConfig> topics) {
    auto &n = *nodes.at(id);
    auto config = n.node.config();
    config.topics = std::move(topics);
    auto store = n.store.records;
    nodes[id] = std::make_unique<SimNode>(*this, id, crypto);
    nodes[id]->store.records = store;
    CHECK(nodes[id]->node.configure(config));
    nodes[id]->node.boot();
  }
  void step(uint64_t ms = 10) {
    clock += ms;
    while (!air.empty() && air.front().at <= clock) {
      auto d = std::move(air.front());
      air.pop_front();
      for (auto id : segments[d.scope]) {
        if (id == d.from || !nodes.count(id) || !nodes[id]->up || cut.count({d.from, id})) continue;
        if (valid_node(d.to) && d.to != BROADCAST && d.to != id) continue;
        if (std::uniform_real_distribution<double>(0, 1)(random) < loss[d.scope]) continue;
        nodes[id]->node.receive(d.scope, d.data.data(), d.data.size());
      }
    }
    for (auto &[_, n] : nodes) if (n->up) n->node.loop();
  }
  void run(uint64_t ms) { for (uint64_t t = 0; t < ms; t += 10) step(); }
  template<typename F> bool until(F done, uint64_t limit) {
    for (uint64_t t = 0; t < limit; t += 10) { if (done()) return true; step(); }
    return done();
  }
  // Test-only HA side, encoding exactly like net_model.py: ENR2/ENR3 rules, a signed
  // ENM1 catalog and an ENU1 bundle.
  static std::vector<uint8_t> encode_rule(RuleSpec rule) {
    std::sort(rule.symbols.begin(), rule.symbols.end(),
              [](const Symbol &a, const Symbol &b) { return a.entity < b.entity; });
    std::vector<uint8_t> out;
    Writer w(out);
    w.raw(reinterpret_cast<const uint8_t *>(rule.mode == RuleMode::STATE ? "ENR3" : "ENR2"), 4);
    w.text(rule.automation_id, 255); w.u32(rule.version);
    if (rule.mode == RuleMode::STATE) w.u8(uint8_t(RuleMode::STATE));
    w.u8(uint8_t(rule.candidates.size()));
    for (auto c : rule.candidates) w.u8(c);
    w.u16(uint16_t(rule.image.size())); w.raw(rule.image.data(), rule.image.size());
    w.u8(uint8_t(rule.triggers.size()));
    for (auto &t : rule.triggers) {
      w.text(t.id, 255); w.text(t.entity, 255);
      w.u8(uint8_t(t.has_from | t.has_to << 1 | (t.has_from && !t.from) << 2 | (t.has_to && !t.to) << 3));
      if (t.has_from && t.from) w.text(*t.from, 255);
      if (t.has_to && t.to) w.text(*t.to, 255);
      w.u32(t.hold_ms);
    }
    w.u8(uint8_t(rule.symbols.size()));
    for (auto &sym : rule.symbols) {
      w.text(sym.entity, 255); w.text(sym.key, MAX_KEY);
      w.u8(sym.node); w.u8(sym.topic); w.u8(uint8_t(sym.kind)); w.u8(sym.access);
    }
    CHECK(w.good());
    return out;
  }
  Catalog catalog(uint32_t epoch, const std::vector<std::vector<uint8_t>> &rules) {
    Catalog c;
    c.epoch = epoch;
    for (auto &r : rules) c.rules.push_back(rule_digest(crypto, r.data(), r.size()));
    std::sort(c.rules.begin(), c.rules.end());
    std::vector<uint8_t> body;
    CHECK(encode_catalog_body(c, body));
    CHECK(crypto.sign(anchor_private, body.data(), body.size(), c.signature));
    return c;
  }
  std::vector<uint8_t> bundle(uint32_t epoch, const Vec<RuleSpec> &rules, bool tamper = false) {
    std::vector<std::vector<uint8_t>> encoded;
    for (auto &r : rules) encoded.push_back(encode_rule(r));
    auto c = catalog(epoch, encoded);
    if (tamper && !encoded.empty()) encoded[0][encoded[0].size() - 1] ^= 1;
    Vec<const std::vector<uint8_t> *> list;
    for (auto &e : encoded) list.push_back(&e);
    std::vector<uint8_t> out;
    CHECK(encode_bundle(c, list, out));
    return out;
  }
};

uint64_t SimPlatform::now() { return sim_.clock + (sim_.skew.count(node_) ? sim_.skew[node_] : 0); }
bool SimPlatform::send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) {
  sim_.sent_by_scope[scope]++;
  if (auto n = sim_.nodes.find(node_); n != sim_.nodes.end()) max_depth = std::max(max_depth, n->second->node.depth());
  sim_.max_datagram[scope] = std::max(sim_.max_datagram[scope], datagram.size());
  // The packet type: byte 3 of the packet, after the link header (5 bytes) or,
  // in the first fragment, the fragment header (9). Later fragments carry none.
  bool fragment = datagram.size() > 4 && datagram[4];
  size_t type_at = fragment ? 12 : 8;
  bool first = !fragment || (datagram.size() > 7 && datagram[7] == 0);
  if (first && datagram.size() > type_at) sim_.sent_by_type[datagram[type_at]]++;
  if (to == LINK_DISCOVERY && first && (datagram.size() <= type_at || datagram[type_at] != uint8_t(PacketType::HELLO)))
    sim_.discovery_not_hello++;
  sim_.air.push_back({sim_.clock + 5, node_, scope, datagram, to});
  return true;
}
void SimPlatform::command(uint8_t topic, const std::string &value) {
  commands.push_back({topic, value});
  if (auto n = sim_.nodes.find(node_); n != sim_.nodes.end()) max_depth = std::max(max_depth, n->second->node.depth());
  // Like an ESPHome entity: the state callback reports the new state from
  // inside the command, so the node is re-entered mid-iteration.
  auto it = sim_.nodes.find(node_);
  if (it != sim_.nodes.end() && it->second->follow_commands) it->second->node.set_local(topic, value);
}

static std::string image_dir;
static std::vector<uint8_t> image(const std::string &name) { return read_file(image_dir + "/" + name + ".bin"); }

static Trigger trig(const std::string &id, const std::string &entity, std::optional<std::string> to,
                    uint32_t hold = 0) {
  Trigger t;
  t.id = id; t.entity = entity; t.has_to = true; t.to = to; t.hold_ms = hold;
  return t;
}
static Symbol sym(const std::string &entity, NodeId node, uint8_t topic, uint8_t access,
                  TopicKind kind = TopicKind::STATE, std::string key = {}) {
  return {entity, key.empty() ? entity : key, node, topic, kind, access};
}
static RuleSpec rule(const std::string &id, const std::string &image_name, std::vector<NodeId> candidates,
                     Vec<Trigger> triggers, Vec<Symbol> symbols) {
  RuleSpec r;
  r.automation_id = id; r.version = 1; r.candidates = candidates; r.image = image(image_name);
  r.triggers = triggers; r.symbols = symbols;
  return r;
}

constexpr uint8_t IP = 1, BLE = 2, THREAD = 3, IP2 = 4;
static ScopeConfig scope(uint8_t id, LinkType type, uint16_t mtu, uint8_t cost) { return {id, type, mtu, cost}; }
static TopicConfig topic(uint8_t id, const char *entity, bool commandable = false, TopicKind kind = TopicKind::STATE) {
  return {id, kind, true, commandable, entity};
}

static bool converged(Sim &sim) {
  for (auto &[id, n] : sim.nodes) {
    if (!n->up) continue;
    for (auto &[other, m] : sim.nodes)
      if (other != id && m->up && !find_route(n->node.routes(), other)) return false;
  }
  return true;
}

// The house: wall switch (1), bulbs (2, 3), a two-radio relay and keeper (4)
// and a BLE leaf motion sensor (5). The bulb on Thread is reachable only
// through the relay.
static const std::vector<NodeId> HOUSE_KEEPERS{1, 2, 4};
static void house(Sim &sim) {
  auto ip = scope(IP, LinkType::IP, 508, 1), ble = scope(BLE, LinkType::BLE, 27, 5),
       thread = scope(THREAD, LinkType::IEEE802154, 100, 2);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  sim.add(3, {thread}, {topic(1, "light.bulb_b", true)});
  sim.add(4, {ip, ble, thread}, {}, ROLE_RELAY | ROLE_KEEPER);
  sim.add(5, {ble}, {topic(1, "binary_sensor.motion"), topic(2, "event.motion_pulse", false, TopicKind::EVENT)},
          ROLE_RELAY, /*willing=*/false);
  // The relay has run for a day; the rest just booted. The mesh elects the
  // steadiest relaying nodes as keepers, then the lowest IDs: {1, 2, 4}.
  sim.skew[4] = 24 * 3600 * 1000ull;
}

// Candidates are ordered like the planner orders them: an actuator owner first.
// The relay is left out of the switch rules here so bulb A executes them (path
// cost 4 against 6 for bulb B); scenario_election covers the relay.
static Vec<RuleSpec> house_rules() {
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 3, 1, ACCESS_COMMAND);
  auto b_read = sym("light.bulb_b", 3, 1, ACCESS_READ | ACCESS_COMMAND);
  auto motion = sym("binary_sensor.motion", 5, 1, ACCESS_READ);
  return {rule("switch-on", "switch_on", {2, 3}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b}),
          rule("switch-off", "switch_off", {2, 3}, {trig("release", "binary_sensor.wall_switch", "off")}, {sw, a, b}),
          rule("motion-light", "motion", {3, 4}, {trig("motion", "binary_sensor.motion", "on", 300)}, {motion, b_read})};
}

static void scenario_routing() {
  Sim sim;
  house(sim);
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto *r = find_route(sim.at(2).routes(), 3);
  CHECK(r && r->next == 4 && r->hops == 2 && r->scope == IP);
  r = find_route(sim.at(3).routes(), 5);
  CHECK(r && r->next == 4 && r->scope == THREAD);
  // The leaf is advertised as non-relay even though its certificate allows relaying.
  CHECK(!sim.at(5).relay() && sim.at(4).relay());
  CHECK(sim.at(4).lsas().find(5) && !sim.at(4).lsas().find(5)->relay);
  // MTU respected on every link; BLE packets were fragmented.
  CHECK(sim.max_datagram[BLE] <= 27 && sim.max_datagram[THREAD] <= 100 && sim.max_datagram[IP] <= 508);
  std::puts("PASS routing");
}

static void scenario_leaf_never_transits() {
  Sim sim;
  auto s1 = scope(IP, LinkType::IP, 508, 1), s2 = scope(IP2, LinkType::IP, 508, 1);
  sim.add(1, {s1}, {});
  sim.add(2, {s1, s2}, {}, ROLE_RELAY, /*willing=*/false);
  sim.add(3, {s2}, {});
  sim.run(15000);
  // The leaf bridges both segments, but nobody may route through it.
  CHECK(find_route(sim.at(1).routes(), 2) && !find_route(sim.at(1).routes(), 3));
  CHECK(find_route(sim.at(3).routes(), 2) && !find_route(sim.at(3).routes(), 1));
  // A node whose certificate forbids relaying cannot claim to be one.
  Sim sim2;
  sim2.add(1, {s1}, {});
  sim2.add(2, {s1, s2}, {}, /*roles=*/0, /*willing=*/true);
  sim2.add(3, {s2}, {});
  sim2.run(15000);
  CHECK(!sim2.at(2).relay() && !find_route(sim2.at(1).routes(), 3));
  // Adding a real relay to both segments restores reachability around the leaf.
  sim.add(4, {s1, s2}, {});
  CHECK(sim.until([&] { return find_route(sim.at(1).routes(), 3) != nullptr; }, 20000));
  CHECK(find_route(sim.at(1).routes(), 3)->next == 4);
  std::puts("PASS leaf_never_transits");
}

static void scenario_forged_hello_and_revocation() {
  Sim sim;
  auto s1 = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {s1}, {});
  sim.add(2, {s1}, {});
  sim.run(10000);
  // An attacker on the segment claims to be node 9 and to hear node 1.
  Hello forged{9, 1, true, IP, 0, 0, {1}};
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(PacketType::HELLO), 1, 9, BROADCAST, BROADCAST, 0, 0, 0, 1};
  CHECK(encode_hello(forged, packet));
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t id = 0;
  CHECK(frame_link(IP, 9, 508, id, packet, datagrams));
  for (int i = 0; i < 5; ++i) { sim.at(1).receive(IP, datagrams[0].data(), datagrams[0].size()); sim.run(1000); }
  // Node 1 lists 9 as a hello neighbour, but without a certificate and signed
  // LSA from 9 there is no route to it.
  CHECK(!find_route(sim.at(1).routes(), 9) && !find_route(sim.at(2).routes(), 9));
  // Forged LSA for node 2 (attacker key) is rejected.
  Lsa lsa;
  lsa.node = 2; lsa.boot = 99; lsa.counter = 1; lsa.relay = true;
  lsa.scopes.push_back({s1, {1, 9}});
  PrivateKey evil{};
  CHECK(sim.crypto.generate(evil));
  std::vector<uint8_t> body;
  CHECK(encode_lsa_body(lsa, body) && sim.crypto.sign(evil, body.data(), body.size(), lsa.signature));
  std::vector<uint8_t> lp{'E', 'N', VERSION, uint8_t(PacketType::LSA), 8, 2, BROADCAST, BROADCAST, 0, 0, 0, 7};
  std::vector<uint8_t> encoded;
  CHECK(encode_lsa(lsa, encoded));
  lp.insert(lp.end(), encoded.begin(), encoded.end());
  CHECK(frame_link(IP, 2, 508, id, lp, datagrams));
  auto rejected = sim.at(1).counters().rejected;
  for (auto &d : datagrams) sim.at(1).receive(IP, d.data(), d.size());
  sim.run(500);  // Signatures are verified after receipt, one per loop pass.
  CHECK(sim.at(1).counters().rejected >= rejected + 1 && sim.at(1).lsas().find(2)->boot != 99);
  // Revocation: HA floods a higher-generation revoked cert for node 2.
  auto revoked = sim.sign_cert(2, ROLE_REVOKED, 2, sim.at(2).public_key());
  std::vector<uint8_t> cp{'E', 'N', VERSION, uint8_t(PacketType::CERT), 8, 7, BROADCAST, BROADCAST, 0, 0, 0, 9};
  auto cb = encode_cert(revoked);
  cp.insert(cp.end(), cb.begin(), cb.end());
  CHECK(frame_link(IP, 7, 508, id, cp, datagrams));
  for (auto &d : datagrams) sim.at(1).receive(IP, d.data(), d.size());
  sim.run(3000);
  CHECK(!find_route(sim.at(1).routes(), 2) && !sim.at(1).lsas().find(2));
  // A stale (generation 1) cert flood cannot resurrect it.
  sim.run(70000);
  CHECK(!find_route(sim.at(1).routes(), 2));
  std::puts("PASS forged_hello_and_revocation");
}

static void scenario_fragmentation_under_loss() {
  Sim sim;
  sim.loss[BLE] = 0.15;
  sim.loss[IP] = 0.05;
  sim.loss[THREAD] = 0.10;
  house(sim);
  // The leaf's BLE link fragments each LSA into MTU-27 pieces at 15 % loss; a
  // whole one lands by sync about one try in three, so allow a few rounds.
  CHECK(sim.until([&] { return converged(sim); }, 180000));
  // Random fragment corruption never yields a wrong packet; it is rejected end to end.
  Reassembler r;
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t id = 0;
  std::vector<uint8_t> packet(300, 7);
  CHECK(frame_link(BLE, 4, 27, id, packet, datagrams));
  CHECK(datagrams.size() == (300 + 17) / 18);
  LinkHeader header;
  std::vector<uint8_t> out;
  for (size_t i = datagrams.size(); i-- > 0;) {
    auto result = r.receive(datagrams[i].data(), datagrams[i].size(), BLE, 27, 0, header, out);
    CHECK(result == (i ? Reassembler::Result::PENDING : Reassembler::Result::COMPLETE));
  }
  CHECK(out == packet);
  auto bad = datagrams[3];
  bad.back() ^= 1;
  CHECK(r.receive(datagrams[3].data(), datagrams[3].size(), BLE, 27, 0, header, out) == Reassembler::Result::PENDING);
  CHECK(r.receive(bad.data(), bad.size(), BLE, 27, 0, header, out) == Reassembler::Result::INVALID);
  CHECK(r.receive(datagrams[0].data(), datagrams[0].size(), THREAD, 100, 0, header, out) == Reassembler::Result::INVALID);
  std::puts("PASS fragmentation_under_loss");
}

static bool replicated(Sim &sim, uint32_t epoch) {
  for (auto &[_, n] : sim.nodes)
    if (n->up && !n->node.revoked() && (n->node.epoch() != epoch || !n->node.complete())) return false;
  return true;
}
static NodeId elected(Sim &sim, NodeId at, const std::string &automation) {
  for (auto &r : sim.at(at).rules()) if (r.automation_id == automation) return r.elected;
  return 0;
}
static bool running(Sim &sim, NodeId at, const std::string &automation) {
  for (auto &r : sim.at(at).rules()) if (r.automation_id == automation) return r.running;
  return false;
}
static bool armed(Sim &sim, NodeId at, const std::string &automation) {
  for (auto &r : sim.at(at).rules()) if (r.automation_id == automation) return r.armed;
  return false;
}
// Every executor's subscriptions are acknowledged.
static bool subscribed(Sim &sim) {
  for (auto &[_, n] : sim.nodes) {
    if (!n->up) continue;
    for (auto &s : n->node.subscriptions()) if (!s.acked || !s.rules) return false;
  }
  return true;
}
// Replicated, out of every quiet period, and every subscription acknowledged.
static bool settled(Sim &sim, uint32_t epoch) {
  for (auto &[_, n] : sim.nodes) if (n->up && !n->node.revoked() && !n->node.executing()) return false;
  return replicated(sim, epoch) && subscribed(sim);
}
static size_t lease_rules(Sim &sim, NodeId at, NodeId executor) {
  for (auto &l : sim.at(at).leases()) if (l.executor == executor && l.live) return l.rules;
  return 0;
}
static std::string local(Sim &sim, NodeId node, uint8_t topic) {
  std::string value;
  return sim.at(node).local(topic, value) ? value : "<unknown>";
}
static void deploy(Sim &sim, NodeId via, uint32_t epoch, const Vec<RuleSpec> &rules) {
  auto installed = sim.at(via).install_bundle(sim.bundle(epoch, rules));
  if (installed != Install::OK) std::printf("install_bundle: %d\n", int(installed));
  CHECK(installed == Install::OK);
}
static Catalog persisted(Sim &sim, NodeId node) {
  auto record = sim.nodes.at(node)->store.records["rules"];
  Bundle b;
  if (record.size() < 32 || !decode_bundle(record.data(), record.size() - 32, b)) return {};
  return b.catalog;
}

static bool stores_rules(Sim &sim, NodeId n) {
  auto it = sim.nodes[n]->store.records.find("rules");
  return it != sim.nodes[n]->store.records.end() && !it->second.empty();
}

// HA uploads the bundle to one node; the rest of the mesh pulls it, elects the
// same executors and subscribes on its own.
static void scenario_rules_and_subscriptions(double loss) {
  Sim sim;
  for (auto s : {IP, BLE, THREAD}) sim.loss[s] = loss;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  auto routing_start = sim.clock;
  bool routes_ready = sim.until([&] { return converged(sim); }, 60000);
  if (loss > 0) std::printf("transport routing loss=%.2f elapsed_ms=%llu original_budget_ms=60000 ready=%u\n",
    loss, (unsigned long long)(sim.clock - routing_start), unsigned(routes_ready));
  if (!routes_ready) {
    std::printf("routing convergence failed at ORIGINAL 60000ms limit loss=%.2f clock=%llu\n", loss, (unsigned long long)sim.clock);
    for (auto &[id, n] : sim.nodes) {
      std::printf(" node=%u certs=%zu LSAs=", id, n->node.certs().size());
      for (auto &e : n->node.lsas().entries()) std::printf("%u:%llu,", e.lsa.node, (unsigned long long)e.lsa.version());
      std::printf(" routes="); for (auto &r : n->node.routes()) std::printf("%u,", r.destination);
      std::puts("");
    }
    std::fflush(stdout);
  }
  CHECK(routes_ready);
  // Invalid bundles: a rule that does not hash to its catalog entry, a foreign anchor.
  CHECK(sim.at(4).install_bundle(sim.bundle(1, house_rules(), true)) == Install::INVALID);
  Sim other;
  CHECK(sim.at(4).install_bundle(other.bundle(1, house_rules())) == Install::INVALID);
  deploy(sim, 4, 1, house_rules());
  CHECK(!armed(sim, 4, "switch-on") && !armed(sim, 2, "switch-on"));
  CHECK(sim.at(4).install_bundle(sim.bundle(1, house_rules())) == Install::DUPLICATE);
  CHECK(sim.until([&] { return settled(sim, 1); }, 120000));
  // Only the keepers the mesh elected persisted it.
  for (NodeId n : {1, 2, 3, 4, 5}) CHECK(sim.at(n).keepers() == HOUSE_KEEPERS);
  // They write flash once their election has held KEEPER_SETTLE.
  CHECK(sim.until([&] {
    for (NodeId n : HOUSE_KEEPERS) if (persisted(sim, n).epoch != 1) return false;
    return true;
  }, KEEPER_SETTLE + 30000));
  // Under loss a node may briefly see an incomplete mesh and elect itself; it
  // drops its copy once KEEPER_HANDOVER has passed.
  CHECK(sim.until([&] { return !stores_rules(sim, 3) && !stores_rules(sim, 5); },
                  KEEPER_HANDOVER + 60000));
  // Every node elects the same executors.
  for (NodeId n : {1, 2, 3, 4, 5}) {
    CHECK(elected(sim, n, "switch-on") == 2 && elected(sim, n, "motion-light") == 3);
  }
  CHECK(running(sim, 2, "switch-on") && running(sim, 2, "switch-off") && !running(sim, 3, "switch-on"));
  CHECK(running(sim, 3, "motion-light") && !running(sim, 4, "motion-light"));
  // The switch grants executor 2 one lease covering both switch rules; the motion
  // sensor grants executor 3; bulb B grants executor 2 the command.
  CHECK(lease_rules(sim, 1, 2) == 2 && lease_rules(sim, 5, 3) == 1 && lease_rules(sim, 3, 2) == 2);
  CHECK(sim.at(1).subscribers(1) == std::vector<NodeId>{2});
  // Catch-up: executors learn current remote states through KEY; then the rules are armed.
  CHECK(sim.until([&] { return armed(sim, 2, "switch-on") && armed(sim, 2, "switch-off") &&
                               armed(sim, 3, "motion-light"); }, 30000));
  CHECK(!armed(sim, 3, "switch-on"));  // Not running there.
  { std::string v; CHECK(sim.at(2).input(1, 1, v) && v == "off" && sim.at(3).input(5, 1, v) && v == "off"); }
  // Wall switch on -> both bulbs on (local bulb A directly, bulb B via relay 4).
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "off" && local(sim, 3, 1) == "off"; }, 30000));
  CHECK(sim.at(3).counters().commands_forbidden == 0);
  // Motion with hold: a short blip does not fire; a sustained one does.
  if (loss == 0) {  // Under loss the "off" may arrive after the hold expires, as with any transport.
    sim.at(5).set_local(1, "on");
    sim.run(100);
    sim.at(5).set_local(1, "off");
    sim.run(2000);
    CHECK(local(sim, 3, 1) == "off");
  }
  sim.at(5).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  std::printf("PASS rules_and_subscriptions loss=%.2f\n", loss);
}

static void scenario_rule_change_and_leases() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 1, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  CHECK(sim.until([&] { std::string v; return sim.at(3).input(5, 1, v); }, 30000));
  // A pending hold timer is cancelled when its rule is removed.
  sim.at(5).set_local(1, "on");
  sim.run(100);
  auto rules = house_rules();
  rules.pop_back();
  deploy(sim, 3, 2, rules);
  sim.run(2000);
  CHECK(local(sim, 3, 1) == "off");
  CHECK(sim.until([&] { return replicated(sim, 2) && sim.at(5).leases().empty(); }, 30000));
  CHECK(sim.at(3).rules().size() == 2 && sim.at(5).counters().key_rotations >= 1);
  // Older or conflicting catalogs are refused.
  CHECK(sim.at(2).install_bundle(sim.bundle(1, house_rules())) == Install::STALE);
  CHECK(sim.at(2).install_bundle(sim.bundle(2, house_rules())) == Install::CONFLICT);
  // Every automation switched off: an empty catalog, every lease dropped.
  deploy(sim, 2, 3, {});
  CHECK(sim.until([&] { return replicated(sim, 3) && sim.at(1).leases().empty() && sim.at(3).leases().empty(); },
                  30000));
  CHECK(sim.until([&] { return persisted(sim, 4).epoch == 3; }, KEEPER_SETTLE + 30000));
  // Leases are soft state: a silent executor's lease lapses at the publisher,
  // and the next candidate takes over in the meantime.
  deploy(sim, 4, 4, house_rules());
  CHECK(sim.until([&] { return settled(sim, 4); }, 30000));
  CHECK(sim.at(1).subscribers(1) == std::vector<NodeId>{2});
  sim.nodes[2]->up = false;
  CHECK(sim.until([&] { return elected(sim, 1, "switch-on") == 3; }, 30000));
  sim.run(100000);
  CHECK(sim.at(1).subscribers(1) == std::vector<NodeId>{3});
  // Back up: it pulls the rules, waits out its quiet period, takes over again,
  // and the stand-in unsubscribes at once.
  sim.reboot(2);
  CHECK(sim.until([&] { return sim.at(1).subscribers(1) == std::vector<NodeId>{2}; }, 60000));
  CHECK(sim.at(2).complete() && !running(sim, 3, "switch-on"));
  std::puts("PASS rule_change_and_leases");
}

// The executor dies; the next live candidate takes over and keeps the house
// working without HA.
static void scenario_failover() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 2, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  sim.nodes[2]->up = false;  // Power cut at bulb A, the executor.
  CHECK(sim.until([&] { return running(sim, 3, "switch-on") && lease_rules(sim, 1, 3) == 2; }, 30000));
  for (NodeId n : {1, 3, 4}) CHECK(elected(sim, n, "switch-on") == 3);
  sim.at(1).set_local(1, "off");
  sim.run(30000);
  // Bulb B is elected, but its mixed rule stays unarmed without a grant from A.
  CHECK(local(sim, 3, 1) == "on" && !armed(sim, 3, "switch-off"));
  // A revoked candidate is skipped too: with bulb A down, nobody is left.
  auto revoked = encode_cert(sim.sign_cert(3, ROLE_REVOKED, 2, sim.at(3).public_key()));
  CHECK(sim.at(1).install_cert(revoked) == Install::OK);
  CHECK(sim.until([&] { return elected(sim, 1, "switch-on") == 0 && !running(sim, 3, "switch-on"); }, 30000));
  std::puts("PASS failover");
}

// The mesh elects by critical path over the link state, without HA: a rule
// commanding both bulbs runs on the relay between them (switch -> 4: 1, then
// 4 -> bulb A 1 and bulb B 2 = 3, against 4 on bulb A and 6 on bulb B); a
// one-actuator rule ties (7) and keeps HA's order. When the relay dies the next
// cheapest live candidate takes over, and gives the rule back when it returns.
static void scenario_election() {
  Sim sim;
  house(sim);
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND), b = sym("light.bulb_b", 3, 1, ACCESS_COMMAND);
  auto both = rule("switch-on", "switch_on", {2, 3, 4}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b});
  auto motion = rule("motion-light", "motion", {3, 4}, {trig("motion", "binary_sensor.motion", "on", 300)},
                     {sym("binary_sensor.motion", 5, 1, ACCESS_READ), sym("light.bulb_b", 3, 1, ACCESS_READ | ACCESS_COMMAND)});
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, {both, motion});
  CHECK(sim.until([&] { return replicated(sim, 1) && running(sim, 4, "switch-on") && subscribed(sim); }, 60000));
  for (NodeId n : {1, 2, 3, 4, 5}) CHECK(elected(sim, n, "switch-on") == 4 && elected(sim, n, "motion-light") == 3);
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  sim.nodes[4]->up = false;  // Bulb B is cut off with the relay; bulb A is next.
  CHECK(sim.until([&] { return running(sim, 2, "switch-on") && elected(sim, 1, "switch-on") == 2; }, 30000));
  sim.at(1).set_local(1, "off");
  sim.run(2000);
  sim.at(1).set_local(1, "on");
  sim.run(30000);
  // The failover executor cannot apply only the local half of the mixed rule.
  CHECK(sim.nodes[2]->platform.commands.size() == 1 && !armed(sim, 2, "switch-on"));
  sim.nodes[4]->up = true;
  CHECK(sim.until([&] { return running(sim, 4, "switch-on") && !running(sim, 2, "switch-on"); }, 60000));
  for (NodeId n : {1, 2, 3, 4, 5}) CHECK(elected(sim, n, "switch-on") == 4);
  std::puts("PASS election");
}

static const Node::DesiredView *desired(Sim &sim, NodeId at, NodeId node, uint8_t topic) {
  static Vec<Node::DesiredView> held;
  held = sim.at(at).desired();
  for (auto &d : held) if (d.node == node && d.topic == topic && d.held) return &d;
  return nullptr;
}

// STATE rules: what a rule commanded is the desired state, kept by the actuator
// and the keeper. An actuator that missed a command converges when it is back,
// a manual change at it is the newest write, and a rebooted keeper leaves the
// entry with the keepers the mesh elects. An ACTION rule's command is dropped
// after its deadline instead.
static void scenario_desired() {
  Sim sim;
  house(sim);
  auto rules = house_rules();
  for (auto &r : rules) r.mode = RuleMode::STATE;
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, rules);
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  // Applied commands are recorded by the actuators and held by the keeper.
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && d->value == "on" && !d->pending; }, 30000));
  sim.nodes[3]->up = false;
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "off"; }, 30000));
  // The command to bulb B is lost; the executor hands it to the keeper.
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && d->value == "off"; }, 120000));
  CHECK(sim.at(2).counters().commands_lost > 0);
  sim.reboot(3);
  sim.nodes[3]->up = true;
  sim.at(3).set_local(1, "on");  // Restored at boot: not a write.
  CHECK(sim.until([&] { return local(sim, 3, 1) == "off"; }, 90000));
  CHECK(sim.at(3).counters().desired_reconciled > 0 && sim.at(3).counters().desired_manual == 0);
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  // A manual change at the bulb is the newest write.
  sim.at(3).set_local(1, "on");
  CHECK(sim.at(3).counters().desired_manual == 1);
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && d->value == "on" && !d->pending; }, 30000));
  // Its reboot resets the uptime bucket, so the relay loses its keeper role:
  // the entry stays with the keepers the mesh elects now, and the bulb keeps
  // converging from them rather than from the rebooted memory.
  sim.reboot(4);
  CHECK(sim.until([&] {
    if (sim.at(4).keeper()) return false;
    auto keepers = sim.at(1).keepers();
    if (keepers.size() != KEEPERS) return false;
    for (auto k : keepers) {
      auto *d = desired(sim, k, 3, 1);
      if (!d || d->value != "on") return false;
    }
    return true;
  }, 90000));
  CHECK(local(sim, 3, 1) == "on");
  // ACTION rules: a command not delivered within the deadline is dropped and
  // never becomes desired state.
  auto actions = house_rules();
  for (auto &r : actions) r.version = 2;
  deploy(sim, 4, 2, actions);
  CHECK(sim.until([&] { return settled(sim, 2); }, 60000));
  sim.nodes[3]->up = false;
  auto lost = sim.at(2).counters().commands_lost;
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_lost > lost && sim.at(2).pending_commands() == 0; }, 60000));
  sim.at(1).set_local(1, "off");
  sim.run(ACTION_DEADLINE + 1000);
  CHECK(sim.at(2).pending_commands() == 0);
  sim.nodes[3]->up = true;
  sim.run(60000);
  CHECK(local(sim, 3, 1) == "on" && sim.at(4).desired().empty());
  std::puts("PASS desired");
}

// Once settled, nothing keeps pushing desired entries nobody takes: the refused
// count stays put for ten minutes (a holder retried every 30 s otherwise; a
// former keeper is given up after DESIRED_GIVE_UP tries).
static void quiet(Sim &sim, const Vec<NodeId> &nodes) {
  sim.run(600000);
  Vec<uint32_t> before;
  for (auto n : nodes) before.push_back(sim.at(n).counters().desired_refused);
  sim.run(600000);
  for (size_t i = 0; i < nodes.size(); ++i) {
    auto now = sim.at(nodes[i]).counters().desired_refused;
    if (now > before[i] + 2) {
      std::printf("node %u refused %u more; keepers seen by:", nodes[i], unsigned(now - before[i]));
      for (auto n : nodes) {
        std::printf(" %u={", n);
        for (auto k : sim.at(n).keepers()) std::printf("%u ", k);
        std::printf("}%s", sim.at(n).keeper() ? "K" : "");
      }
      std::printf("\n");
    }
    CHECK(now <= before[i] + 2);
  }
}

// A kept entry is "<value>#<entity tag>"; holders store the owner's text as is.
static bool is(const std::string &entry, const std::string &value) {
  return entry == value ||
         (entry.size() == value.size() + 5 && entry.compare(0, value.size(), value) == 0 && entry[value.size()] == '#');
}

// Kept topics: a light HA or a remote switches, commanded by no mesh rule. Its
// owner records each change as the desired state and the keepers hold it; a
// rebooted bulb that came back on (its boot guess) is set back to what it was.
// A light that is not kept leaves nothing, a rule change keeps the entry, and
// one owner holds at most MAX_KEPT_PER_NODE entries at a keeper.
static void scenario_kept() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  auto kept = [](uint8_t id, const char *entity) { auto t = topic(id, entity, true); t.keep = true; return t; };
  Vec<TopicConfig> many;
  for (uint8_t i = 1; i <= MAX_KEPT_PER_NODE + 2; ++i) {
    static std::string names[16];
    names[i] = "light.strip_" + std::to_string(i);
    many.push_back(kept(i, names[i].c_str()));
  }
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)});
  sim.add(3, {ip}, {kept(1, "light.dressing"), topic(2, "sensor.temperature")});
  sim.add(4, {ip}, {}, ROLE_RELAY | ROLE_KEEPER);
  sim.add(5, {ip}, many);
  sim.skew[4] = 24 * 3600 * 1000ull;
  for (NodeId n : {1, 2}) sim.at(n).set_local(1, "off");
  sim.at(3).set_local(1, "on");
  CHECK(sim.until([&] { return converged(sim) && sim.at(3).desired_synced() && sim.at(4).keeper(); }, 90000));
  // HA turns the dressing light off: a write the keepers hold.
  sim.at(3).set_local(1, "off");
  sim.at(3).set_local(2, "21.5");
  sim.at(2).set_local(1, "on");
  CHECK(sim.at(3).counters().desired_manual == 1);
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && is(d->value, "off") && !d->pending; }, 30000));
  CHECK(!desired(sim, 4, 3, 2) && !desired(sim, 4, 2, 1));
  // The bulb reboots and its boot script turns it on. The keepers hold the
  // owner's OFF record, but only the owner may dispatch a physical change from
  // it: replica delivery restores nothing, so the boot state stays and no
  // adapter command is issued.
  sim.reboot(3);
  sim.at(3).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  CHECK(local(sim, 3, 1) == "on");
  {
    auto *d = desired(sim, 4, 3, 1);
    CHECK(d && is(d->value, "off"));  // The keeper still holds the owner's write.
  }
  CHECK(sim.nodes[3]->platform.commands.empty() && sim.at(3).counters().commands_applied == 0);
  CHECK(sim.at(3).counters().desired_reconciled == 0 && sim.at(3).counters().desired_manual == 0);
  // Power switched back on at the wall: the bulb came up on, and that is a
  // write the keepers take, not a restored state for the mesh to override.
  // It first reports its restored state, then its boot script switches it on.
  sim.reboot(3, true);
  sim.at(3).set_local(1, "off");
  sim.run(400);
  sim.at(3).set_local(1, "on");
  CHECK(sim.at(3).counters().desired_manual == 2);
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && is(d->value, "on") && !d->pending; }, 60000));
  CHECK(local(sim, 3, 1) == "on" && sim.at(3).counters().desired_reconciled == 0);
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  // Only the boot state: a later change in the same boot is an ordinary write.
  sim.at(3).set_local(1, "off");
  CHECK(sim.at(3).counters().desired_manual == 3);
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 1); return d && is(d->value, "off") && !d->pending; }, 30000));
  // A crash afterwards is no more authoritative than the reboot above: the
  // restored state stays, the keeper keeps the OFF write and nothing writes it.
  sim.reboot(3);
  sim.at(3).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  CHECK(local(sim, 3, 1) == "on");
  {
    auto *d = desired(sim, 4, 3, 1);
    CHECK(d && is(d->value, "off"));
  }
  CHECK(sim.nodes[3]->platform.commands.empty() && sim.at(3).counters().commands_applied == 0);
  // A rule change that does not touch the light keeps its entry.
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 2, 2, ACCESS_COMMAND);
  auto only_a = rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b});
  only_a.mode = RuleMode::STATE;
  deploy(sim, 4, 1, {only_a});
  CHECK(sim.until([&] { return settled(sim, 1); }, 60000));
  CHECK(desired(sim, 4, 3, 1) && is(desired(sim, 4, 3, 1)->value, "off"));
  // Its reboot resets the uptime bucket, so the relay stops being a keeper: it
  // is not refilled, and custody stays with the elected keepers.
  sim.reboot(4);
  sim.run(90000);
  CHECK(!sim.at(4).keeper());
  CHECK(!desired(sim, 4, 3, 1));
  NodeId holder = 0;
  for (auto k : sim.at(3).keepers()) if (k != 3) { holder = k; break; }
  CHECK(holder && desired(sim, holder, 3, 1) && is(desired(sim, holder, 3, 1)->value, "off"));
  // One owner cannot fill a keeper's table.
  CHECK(sim.until([&] { return sim.at(5).desired_synced(); }, 90000));
  for (uint8_t i = 1; i <= MAX_KEPT_PER_NODE + 2; ++i) sim.at(5).set_local(i, "on");
  sim.run(60000);
  // The rebooted relay is no longer the steadiest node, so ask who keeps now.
  NodeId keeper = 0;
  for (auto k : sim.at(5).keepers()) if (k != 5) { keeper = k; break; }
  CHECK(keeper && sim.at(keeper).keeper());
  size_t held = 0;
  for (auto &d : sim.at(keeper).desired()) held += d.node == 5 && d.held;
  CHECK(held == MAX_KEPT_PER_NODE);
  CHECK(sim.at(keeper).counters().desired_refused > 0);
  // The keepers changed when the relay rebooted: nobody keeps pushing to a node
  // that stopped being a keeper.
  quiet(sim, {1, 2, 3, 4, 5});
  std::puts("PASS kept");
}

// A firmware update adds an entity before the lights (a switch registers
// first), so every light moves to the next topic number. The keepers still hold
// the entries written for the old numbers: the white light's "on" now sits at
// the RGB channel's number. The bulb never applies an entry written for another
// entity; its own state supersedes it, and kept state works on the new layout.
static void scenario_renumber() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  auto kept = [](uint8_t id, const char *entity) { auto t = topic(id, entity, true); t.keep = true; return t; };
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(3, {ip}, {kept(1, "light.light_rgb"), kept(2, "light.light")});
  sim.add(4, {ip}, {}, ROLE_RELAY | ROLE_KEEPER);
  sim.at(1).set_local(1, "off");
  sim.at(3).set_local(1, "off");
  sim.at(3).set_local(2, "off");
  CHECK(sim.until([&] { return converged(sim) && sim.at(3).desired_synced() && sim.at(4).keeper(); }, 90000));
  // HA: white on, RGB on and off again. The keepers hold both.
  sim.at(3).set_local(2, "on");
  sim.at(3).set_local(1, "on");
  sim.at(3).set_local(1, "off");
  CHECK(sim.until([&] {
    auto *w = desired(sim, 4, 3, 2);
    if (!w || !is(w->value, "on") || w->pending) return false;
    auto *c = desired(sim, 4, 3, 1);  // Each call reuses one buffer: check before the next.
    return c && is(c->value, "off") && !c->pending;
  }, 30000));
  // Reflash: Radio map (1), RGB (2), white (3). Boot script: RGB blinks, white on.
  sim.reflash(3, {topic(1, "switch.radio_map", true), kept(2, "light.light_rgb"), kept(3, "light.light")});
  sim.at(3).set_local(1, "on");
  sim.at(3).set_local(2, "on");
  sim.at(3).set_local(2, "off");
  sim.at(3).set_local(3, "on");
  sim.run(120000);
  for (auto &[topic, value] : sim.nodes[3]->platform.commands)
    CHECK(!(topic == 2 && value.compare(0, 2, "on") == 0) && topic != 1);
  CHECK(local(sim, 3, 2) == "off" && local(sim, 3, 3) == "on");
  CHECK(sim.at(3).counters().desired_refused > 0);
  // The stale entry at the RGB number carries the old white tag: the bulb
  // refuses it and keeps its own state. After the sync gate, an explicit
  // change is a real write and reaches the keeper with the new tag.
  std::string stale;
  {
    auto *d = desired(sim, 4, 3, 2);
    CHECK(d);
    stale = d->value;
  }
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  auto manual = sim.at(3).counters().desired_manual;
  sim.at(3).set_local(2, "on");
  CHECK(sim.at(3).counters().desired_manual == manual + 1);
  CHECK(sim.until([&] {
    auto *d = desired(sim, 4, 3, 2);
    return d && d->value != stale && d->value.compare(0, 3, "on#") == 0 && !d->pending;
  }, 60000));
  // Kept state works on the new layout: HA turns the white light off. Its
  // rebooted boot script turns it on, but a replica may not write the owner,
  // so the white light stays on with the OFF write still held.
  sim.at(3).set_local(3, "off");
  CHECK(sim.until([&] { auto *d = desired(sim, 4, 3, 3); return d && is(d->value, "off") && !d->pending; }, 30000));
  sim.reboot(3);
  sim.at(3).set_local(2, "off");
  sim.at(3).set_local(3, "on");
  CHECK(sim.until([&] { return sim.at(3).desired_synced(); }, 90000));
  CHECK(local(sim, 3, 3) == "on" && local(sim, 3, 2) == "off");
  CHECK(sim.nodes[3]->platform.commands.empty() && sim.at(3).counters().commands_applied == 0);
  {
    auto *d = desired(sim, 4, 3, 3);
    CHECK(d && is(d->value, "off"));
  }
  // The keepers still hold the old RGB entry at number 1, now a switch the bulb
  // does not keep: it is settled, not retried forever.
  quiet(sim, {1, 3, 4});
  std::puts("PASS renumber");
}

// Two executors run one rule at once (a partition hides them from each other):
// the actuator applies each triggering event once.
static void scenario_dedupe(bool member = false) {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  uint8_t publisher_topic = member ? 2 : 1;
  auto button = topic(publisher_topic, "binary_sensor.wall_switch");
  button.foreign = member;
  sim.add(1, {ip}, {button}, member ? ROLE_RELAY | ROLE_GATEWAY : ROLE_RELAY, false);
  if (member) sim.at(1).set_hosted({{9, publisher_topic, 1}});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)}, ROLE_RELAY, false);
  sim.add(3, {ip}, {});
  sim.add(4, {ip}, {});
  sim.at(1).set_local(publisher_topic, "off");
  sim.at(2).set_local(1, "off");
  sim.at(2).set_local(2, "off");
  for (auto [a, b] : {std::pair<NodeId, NodeId>{3, 4}, {4, 3}}) sim.cut.insert({a, b});
  CHECK(sim.until([&] { return find_route(sim.at(1).routes(), 3) && find_route(sim.at(1).routes(), 4); }, 30000));
  auto toggle = rule("switch-on", "switch_on", {3, 4}, {trig("press", "binary_sensor.wall_switch", "on")},
                     {sym("binary_sensor.wall_switch", member ? 9 : 1, 1, ACCESS_READ), sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                      sym("light.bulb_b", 2, 2, ACCESS_COMMAND)});
  deploy(sim, 1, 1, {toggle});
  CHECK(sim.until([&] { return replicated(sim, 1) && running(sim, 3, "switch-on") && running(sim, 4, "switch-on") &&
                               lease_rules(sim, 2, 3) && lease_rules(sim, 2, 4) && subscribed(sim); }, 60000));
  CHECK(sim.until([&] { std::string v; return sim.at(3).input(1, publisher_topic, v) &&
                                            sim.at(4).input(1, publisher_topic, v); }, 30000));
  sim.nodes[2]->follow_commands = false;
  sim.at(1).set_local(publisher_topic, "on");
  CHECK(sim.until([&] { return sim.at(3).pending_commands() == 0 && sim.at(4).pending_commands() == 0 &&
                               sim.at(2).counters().commands_deduped == 2; }, 30000));
  CHECK(sim.at(2).counters().commands_applied == 2);  // bulb_a and bulb_b once each.
  // Each executor timed both acknowledgements (applied or deduplicated).
  for (NodeId executor : {3, 4})
    for (auto &r : sim.at(executor).rules())
      if (r.automation_id == "switch-on")
        CHECK(r.runs == 1 && r.failed == 0 && r.avg_ms == r.last_ms && r.last_ms < 30000);
  CHECK(sim.nodes[2]->platform.commands.size() == 2);
  // A new event is a new key, including a member publication at its entry.
  sim.at(1).set_local(publisher_topic, "off");
  sim.run(1000);
  sim.at(1).set_local(publisher_topic, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_applied == 4; }, 30000));
  sim.run(5000);
  CHECK(sim.at(2).counters().commands_applied == 4 && sim.at(2).counters().commands_deduped == 4);
  // Healing the partition: the second candidate steps down.
  sim.cut.clear();
  CHECK(sim.until([&] { return !running(sim, 4, "switch-on") && running(sim, 3, "switch-on"); }, 30000));
  std::puts(member ? "PASS member_dedupe" : "PASS dedupe");
}

// A retried older command must not undo a newer one: the switch goes on while
// the executor's path to the bulb drops packets, then off once it is back. The
// "on" retry arrives after the "off" and is refused as stale.
static void scenario_ordering() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")}, ROLE_RELAY, false);
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)}, ROLE_RELAY, false);
  sim.add(3, {ip}, {});
  sim.at(1).set_local(1, "off");
  sim.at(2).set_local(1, "off");
  sim.at(2).set_local(2, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND), b = sym("light.bulb_b", 2, 2, ACCESS_COMMAND);
  deploy(sim, 3, 1, {rule("switch-on", "switch_on", {3}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b}),
                     rule("switch-off", "switch_off", {3}, {trig("release", "binary_sensor.wall_switch", "off")},
                          {sw, a, b})});
  CHECK(sim.until([&] { return settled(sim, 1) && lease_rules(sim, 2, 3) == 2; }, 60000));
  CHECK(sim.until([&] { std::string v; return sim.at(3).input(1, 1, v) && v == "off"; }, 30000));
  sim.cut.insert({3, 2});
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(3).pending_commands() == 2; }, 5000));
  sim.run(300);
  sim.cut.clear();
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_applied == 2; }, 5000));
  CHECK(local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off");
  CHECK(sim.until([&] { return sim.at(3).pending_commands() == 0; }, 30000));
  sim.run(5000);
  CHECK(local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off");
  CHECK(sim.at(2).counters().commands_stale == 2 && sim.at(2).counters().commands_applied == 2);
  std::puts("PASS ordering");
}

// The mesh elects its keepers from the link state: the steadiest relaying
// nodes, then the lowest IDs. A lost keeper is replaced, the replacement
// persists once the election settles, and a node no longer elected drops its
// copy after KEEPER_HANDOVER. Nothing here involves HA.
static void scenario_keepers() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  auto holds = [&](std::vector<NodeId> keepers) {
    for (auto &[id, n] : sim.nodes)
      if (n->up && n->node.keepers() != keepers) return false;
    for (NodeId k : keepers) if (persisted(sim, k).epoch != sim.at(k).epoch()) return false;
    return true;
  };
  CHECK(sim.until([&] { return holds({1, 2, 4}); }, KEEPER_SETTLE + 30000));
  // The leaf never keeps: it does not relay.
  CHECK(!stores_rules(sim, 5));
  // Bulb A loses power: the mesh elects bulb B in its place.
  sim.nodes[2]->up = false;
  CHECK(sim.until([&] { return holds({1, 3, 4}); }, 120000));
  CHECK(sim.at(1).counters().keeper_changes >= 2);
  // A rule change reaches the new keeper set's flash.
  auto rules = house_rules();
  rules.pop_back();
  deploy(sim, 1, 2, rules);
  CHECK(sim.until([&] { return replicated(sim, 2) && holds({1, 3, 4}); }, 60000));
  // Bulb A returns (no reboot, so just as steady as bulb B): the lower ID wins
  // back. It persisted epoch 1 and catches up; bulb B keeps its copy for
  // KEEPER_HANDOVER, then drops it.
  sim.nodes[2]->up = true;
  CHECK(sim.until([&] { return holds({1, 2, 4}) && persisted(sim, 2).epoch == 2; }, 120000));
  CHECK(stores_rules(sim, 3));
  sim.run(KEEPER_HANDOVER - 60000);
  CHECK(stores_rules(sim, 3));
  CHECK(sim.until([&] { return !stores_rules(sim, 3); }, 120000));
  // The relay reboots: its uptime starts over and it ranks like the rest; it
  // restores its copy at boot and drops it only after KEEPER_HANDOVER.
  sim.reboot(4);
  CHECK(sim.at(4).epoch() == 2);
  CHECK(sim.until([&] { return holds({1, 2, 3}); }, 120000));
  CHECK(stores_rules(sim, 4));
  CHECK(sim.until([&] { return !stores_rules(sim, 4); }, KEEPER_HANDOVER + 60000));
  CHECK(sim.until([&] { return replicated(sim, 2); }, 30000));
  {
    // Four nodes up for about an hour, one a little longer: it reaches the
    // 64-minute bucket first, but sitting keepers count steadier, so the
    // election does not swap a keeper out and back.
    Sim same;
    auto ip = scope(IP, LinkType::IP, 508, 1);
    for (NodeId n : {1, 2, 3, 4}) {
      same.add(n, {ip}, {});
      same.skew[n] = (63 * 60 + 20) * 1000ull;
    }
    same.skew[4] += 30000;
    auto agreed = [&](std::vector<NodeId> keepers) {
      for (auto &[_, n] : same.nodes) if (n->node.keepers() != keepers) return false;
      return true;
    };
    CHECK(same.until([&] { return converged(same) && agreed({1, 2, 3}); }, 20000));
    auto changes = same.at(1).counters().keeper_changes;
    for (uint64_t t = 0; t < 120000; t += 1000) { same.run(1000); CHECK(agreed({1, 2, 3})); }
    CHECK(same.at(1).counters().keeper_changes == changes);
  }
  std::puts("PASS keepers");
}

// A keeper whose rule store refuses writes (a flash partition too small for the
// bundle) only stops keeping: it never acknowledges, the mesh elects keepers
// without it, and it keeps relaying and executing. After a total power cut in
// which every would-be keeper fails the same way, the mesh still re-forms.
static void scenario_store_failure() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  auto agreed = [&](std::vector<NodeId> keepers) {
    for (auto &[_, n] : sim.nodes) if (n->up && n->node.keepers() != keepers) return false;
    return true;
  };
  CHECK(sim.until([&] { return agreed(HOUSE_KEEPERS) && persisted(sim, 2).epoch == 1; }, KEEPER_SETTLE + 30000));
  // Bulb A's rule partition is too small for the next bundle; its durable
  // retirement-floor slot still works, so it only stops keeping.
  sim.nodes[2]->store.fail_rules = true;
  auto rules = house_rules();
  rules.pop_back();
  deploy(sim, 1, 2, rules);
  CHECK(sim.until([&] { return replicated(sim, 2) && agreed({1, 3, 4}); }, 60000));
  CHECK(!sim.at(2).fault() && sim.at(2).store_failed() && !sim.at(2).keeper());
  CHECK(sim.until([&] { return persisted(sim, 3).epoch == 2 && persisted(sim, 4).epoch == 2; }, KEEPER_SETTLE + 30000));
  // It stays out of the election although it has the lower ID, and still acts.
  sim.run(KEEPER_SETTLE + 10000);
  CHECK(agreed({1, 3, 4}));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  // Total power cut, and no relaying node can write its rule store any more
  // (the tiny floor slot is still writable, so A01 does not quarantine them).
  // Nobody faults: the mesh re-forms and the switch still works from the rules
  // the old keepers had persisted.
  for (NodeId n : {1, 2, 3, 4, 5}) sim.reboot(n);
  for (auto &[id, n] : sim.nodes) n->store.fail_rules = true;
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim) && replicated(sim, 2) && subscribed(sim); }, 120000));
  sim.run(KEEPER_SETTLE + 10000);
  for (auto &[id, n] : sim.nodes) CHECK(!n->node.fault());
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  // A01: a floor-save failure is not a rule-store failure. Every eligible
  // executor must publish the durable retirement floor before it executes a
  // newer catalog, so a node that cannot write it fails closed and stops
  // acting instead of continuing on the old catalog.
  {
    Sim floor;
    house(floor);
    for (NodeId n : {1, 2, 3, 5}) floor.at(n).set_local(1, "off");
    CHECK(floor.until([&] { return converged(floor); }, 30000));
    deploy(floor, 4, 1, house_rules());
    CHECK(floor.until([&] { return settled(floor, 1); }, 60000));
    floor.nodes[2]->store.fail_floor = true;
    auto rules = house_rules();
    rules.pop_back();
    deploy(floor, 1, 2, rules);
    CHECK(floor.until([&] { return floor.at(2).fault(); }, 60000));
    CHECK(floor.at(2).epoch() == 0 && !floor.at(2).executing());
    // The healthy nodes still converge; the quarantined executor takes no part.
    CHECK(floor.until([&] {
      return floor.at(1).epoch() == 2 && floor.at(3).epoch() == 2 &&
             floor.at(4).epoch() == 2 && floor.at(5).epoch() == 2 && floor.at(5).complete();
    }, 120000));
  }
  std::puts("PASS store_failure");
}

// Nodes lose RAM on reboot and pull their rules back; the keeper restores the
// house after a total power cut; a keeper that slept through a change neither
// acts on nor persists the old set.
static void scenario_rejoin_and_keeper() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  // Persistence before acknowledgement on the keeper.
  sim.nodes[4]->store.fail_writes = true;
  CHECK(sim.at(4).install_bundle(sim.bundle(1, house_rules())) == Install::STORAGE_FAILED);
  CHECK(!sim.at(4).fault() && sim.at(4).store_failed() && !sim.at(4).keeper());
  sim.nodes[4]->store.fail_writes = false;
  sim.reboot(4);
  CHECK(!sim.at(4).fault() && sim.at(4).epoch() == 0);
  deploy(sim, 4, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  // The relay's reboot reset its steadiness: the mesh now elects {1, 2, 3}.
  CHECK(sim.until([&] { return sim.at(5).keepers() == std::vector<NodeId>{1, 2, 3} && persisted(sim, 3).epoch == 1; },
                  30000));
  // A node that never keeps reboots with empty RAM and pulls everything back.
  sim.reboot(5);
  CHECK(sim.at(5).epoch() == 0);
  CHECK(sim.until([&] { return sim.at(5).complete() && sim.at(5).epoch() == 1 && subscribed(sim); }, 30000));
  CHECK(sim.at(5).counters().rules_fetched == 3);
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  // A node joining later learns the rules too.
  auto &late = sim.add(6, {scope(IP, LinkType::IP, 508, 1)}, {});
  CHECK(sim.until([&] { return late.node.complete() && late.node.epoch() == 1; }, 30000));
  // Total power cut: only the keepers have the rules; everyone recovers from them.
  CHECK(!stores_rules(sim, 5) && !stores_rules(sim, 6));
  for (auto &[id, _] : sim.nodes) sim.reboot(id);
  CHECK(sim.at(3).complete() && sim.at(3).epoch() == 1 && sim.at(5).epoch() == 0);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return settled(sim, 1) && running(sim, 2, "switch-on"); }, 60000));
  CHECK(sim.until([&] { std::string v; return sim.at(2).input(1, 1, v); }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  // Keeper bulb B misses epoch 2 (motion rule removed) while down.
  sim.nodes[3]->up = false;
  auto rules = house_rules();
  rules.pop_back();
  deploy(sim, 2, 2, rules);
  CHECK(sim.until([&] { return sim.at(1).epoch() == 2 && sim.at(6).epoch() == 2; }, 30000));
  sim.reboot(3);
  CHECK(sim.at(3).epoch() == 1);
  // A rejoining keeper keeps executing its persisted epoch-1 catalog until a
  // signed newer one is verified: an unsigned HELLO neither pauses it nor
  // fences its rules (R04). The authenticated epoch-2 catalog then retires
  // epoch 1 before execution, and the removed motion rule is gone.
  CHECK(sim.until([&] { return sim.at(3).epoch() == 2 && sim.at(3).complete(); }, 30000));
  CHECK(sim.at(3).retired_epoch() == 2);
  CHECK(sim.at(3).rules().size() == 2);
  // Elected keepers wait for KEEPER_SETTLE before writing a new flash bundle
  // (D01); once settled, rejoined keeper 3 persists epoch 2 on flash.
  CHECK(sim.until([&] { return replicated(sim, 2) && settled(sim, 2) && persisted(sim, 3).epoch == 2; }, 30000));
  // Both surviving rules run again through the rejoined keeper.
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "off" && local(sim, 3, 1) == "off"; }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  // Corrupt persisted rules fail closed.
  auto &record = sim.nodes[3]->store.records["rules"];
  record[record.size() / 2] ^= 0x55;
  sim.reboot(3);
  CHECK(sim.at(3).fault());
  std::puts("PASS rejoin_and_keeper");
}

// Full rule run time: event origin on its source (a member's age included) to
// the last command applied, across nodes whose clocks are far apart.
static void scenario_timing() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.skew[1] = 5000000; sim.skew[2] = 123456;  // Node 3 (the executor) at 0.
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")}, ROLE_RELAY, false);
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)}, ROLE_RELAY, false);
  sim.add(3, {ip}, {topic(1, "light.bulb_c", true)});
  sim.at(1).set_local(1, "off");
  sim.at(2).set_local(1, "off"); sim.at(2).set_local(2, "off"); sim.at(3).set_local(1, "off");
  auto toggle = rule("switch-three", "switch_three", {3}, {trig("press", "binary_sensor.wall_switch", "on")},
                     {sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ), sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                      sym("light.bulb_b", 2, 2, ACCESS_COMMAND), sym("light.bulb_c", 3, 1, ACCESS_COMMAND)});
  deploy(sim, 1, 1, {toggle});
  auto clocks_synced = [&] {
    size_t synced = 0;
    for (auto &c : sim.at(3).clocks()) synced += c.synced;
    return synced == 2;
  };
  CHECK(sim.until([&] { return running(sim, 3, "switch-three") && armed(sim, 3, "switch-three") && clocks_synced(); }, 60000));
  for (auto &c : sim.at(3).clocks()) {
    // One 5 ms hop each way, 10 ms loop steps: the offset is right to within them.
    int64_t truth = c.peer == 1 ? 5000000 : 123456;
    CHECK(c.rtt_ms <= 30 && std::llabs(c.offset_ms - truth) <= 15);
  }
  auto view = [&] {
    for (auto &r : sim.at(3).rules()) if (r.automation_id == "switch-three") return r;
    CHECK(false);
    return Node::RuleView{};
  };
  // The switch is a member's value reported 300 ms after it changed.
  sim.at(1).set_local(1, "on", 300);
  CHECK(sim.until([&] { return view().runs == 1; }, 30000));
  auto r = view();
  std::printf("timing: total %u ms\n", r.last_ms);
  // From the switch's own change (300 ms before its report, on its skewed
  // clock): only right through the clock offsets; from arrival it would be < 120 ms.
  CHECK(r.last_ms >= 300 && r.last_ms <= 420 && r.failed == 0);
  CHECK(sim.nodes[2]->platform.commands.size() == 2 && sim.nodes[3]->platform.commands.size() == 1);
  // A run that cannot reach an actuator is counted as failed, not timed.
  sim.at(1).set_local(1, "off");
  sim.run(1000);
  sim.cut.insert({3, 2});
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return view().failed == 1; }, 120000));
  CHECK(view().runs == 1);
  std::puts("PASS timing");
}

static void scenario_commands_and_reboot() {
  {  // Actuators accept only on, off and on:<1-100> (brightness percent).
    bool on = false;
    uint8_t pct = 0;
    CHECK(parse_command("on", on, pct) && on && !pct);
    CHECK(parse_command("off", on, pct) && !on && !pct);
    CHECK(parse_command("on:80", on, pct) && on && pct == 80);
    CHECK(parse_command("on:100", on, pct) && pct == 100);
    for (const char *bad : {"", "On", "on:", "on:0", "on:08", "on:101", "on:1000", "on:8x", "off:80", "on:-5"})
      CHECK(!parse_command(bad, on, pct));
  }
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  // The switch holds no COMMAND grant at bulb B: only the executor of a rule
  // that commands it does.
  CHECK(lease_rules(sim, 3, 1) == 0 && sim.at(3).leases().size() == 1);
  // Reboot the executor: rules pulled back, fenced with the new boot.
  sim.reboot(2);
  CHECK(sim.at(2).boot_count() == 2);
  sim.at(2).set_local(1, "on");
  CHECK(sim.until([&] { return converged(sim) && running(sim, 2, "switch-on") && subscribed(sim); }, 30000));
  CHECK(sim.until([&] { std::string v; return sim.at(2).input(1, 1, v) && v == "off"; }, 30000));
  // Catch-up of an unchanged state after the executor's boot is not a transition.
  auto applied = sim.at(3).counters().commands_applied;
  sim.run(20000);
  CHECK(sim.at(3).counters().commands_applied == applied);
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  // A transition skipped while the executor is down must not replay as it rearms.
  sim.reboot(2);
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return armed(sim, 2, "switch-off"); }, 60000));
  CHECK(sim.at(2).counters().rule_runs == 0 && local(sim, 3, 1) == "on");
  // An empty KEY from a rebooted publisher supplies no STATE baseline.
  sim.reboot(1);
  CHECK(sim.until([&] {
    auto inputs = sim.at(2).inputs();
    return lease_rules(sim, 1, 2) == 2 && !inputs.empty() && inputs.front().keyed && !inputs.front().known;
  }, 60000));
  CHECK(!armed(sim, 2, "switch-on"));
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return armed(sim, 2, "switch-on"); }, 30000));
  auto commands = sim.nodes[3]->platform.commands.size();
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.nodes[3]->platform.commands.size() == commands + 1; }, 30000));
  std::puts("PASS commands_and_reboot");
}

// ESPHome entities report their new state from inside the command, so one
// rule's local command used to run the next rule (and its crypto) nested in
// the first, mid-iteration. Reports made while the node works are queued.
static void scenario_reentry() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(2, {ip}, {topic(1, "binary_sensor.wall_switch", true), topic(2, "light.bulb_a", true),
                    topic(3, "light.bulb_b", true)});
  sim.add(3, {ip}, {topic(1, "light.c", true)});
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  // switch-on (node 2) turns on a and b locally; motion triggers on a (also on
  // node 2, so on a report made inside switch-on's command) and turns on c.
  auto first = rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
                    {sym("binary_sensor.wall_switch", 2, 1, ACCESS_READ), sym("light.bulb_a", 2, 2, ACCESS_COMMAND),
                     sym("light.bulb_b", 2, 3, ACCESS_COMMAND)});
  auto second = rule("motion-light", "motion", {2}, {trig("motion", "binary_sensor.motion", "on", 300)},
                     {sym("binary_sensor.motion", 2, 2, ACCESS_READ, TopicKind::STATE, "light.bulb_a"),
                      sym("light.bulb_b", 3, 1, ACCESS_READ | ACCESS_COMMAND, TopicKind::STATE, "light.c")});
  for (uint8_t t = 1; t <= 3; ++t) sim.at(2).set_local(t, "off");
  sim.at(3).set_local(1, "off");
  deploy(sim, 2, 1, {first, second});
  CHECK(sim.until([&] { return settled(sim, 1) && running(sim, 2, "motion-light"); }, 30000));
  SimPlatform::max_depth = 0;
  sim.at(2).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 10000));
  CHECK(local(sim, 2, 2) == "on" && local(sim, 2, 3) == "on");
  CHECK(SimPlatform::max_depth == 1);
  std::puts("PASS reentry");
}

static void scenario_events() {
  Sim sim;
  // Per-datagram loss on an unacknowledged 27-byte link; a 9-fragment cert
  // survives ~39% of attempts, so this relies on summary-driven resync.
  sim.loss[BLE] = 0.1;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 120000));
  auto pulse = sym("event.motion_pulse", 5, 2, ACCESS_READ, TopicKind::EVENT);
  auto b = sym("light.bulb_b", 3, 1, ACCESS_COMMAND);
  Trigger t;
  t.id = "pulse"; t.entity = "event.motion_pulse";
  deploy(sim, 4, 1, {rule("pulse-light", "pulse", {3}, {t}, {pulse, b})});
  CHECK(sim.until([&] { return settled(sim, 1); }, 60000));
  // Events with the same value are each delivered (at-least-once, deduped by seq).
  auto runs = sim.at(3).counters().rule_runs;
  sim.at(5).set_local(2, "pressed");
  CHECK(sim.until([&] { return sim.at(3).counters().rule_runs == runs + 1; }, 30000));
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  sim.at(3).set_local(1, "off");
  runs = sim.at(3).counters().rule_runs;
  sim.at(5).set_local(2, "pressed");
  CHECK(sim.until([&] { return sim.at(3).counters().rule_runs == runs + 1; }, 30000));
  CHECK(sim.until([&] { return sim.at(5).pending_events() == 0; }, 30000));
  CHECK(sim.until([&] { return local(sim, 3, 1) == "on"; }, 30000));
  std::puts("PASS events");
}

// HA injects a revocation through one node. Every node persists it before it
// acts on it, so rebooting cannot re-admit the revoked node from its own
// (older) certificate; a newer certificate re-enrols it everywhere.
static void scenario_revocation_persists() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId n : {1, 2, 3}) sim.add(n, {ip}, {});
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto own = sim.sign_cert(1, ROLE_RELAY, 2, sim.at(1).public_key());
  CHECK(sim.at(1).install_cert(encode_cert(own)) == Install::INVALID);  // Own certs use credentials.
  auto revoked = encode_cert(sim.sign_cert(3, ROLE_REVOKED, 2, sim.at(3).public_key()));
  auto stale = encode_cert(sim.sign_cert(3, ROLE_REVOKED, 1, sim.at(3).public_key()));
  sim.nodes[1]->store.fail_writes = true;
  CHECK(sim.at(1).install_cert(revoked) == Install::STORAGE_FAILED && sim.at(1).fault());
  sim.nodes[1]->store.fail_writes = false;
  sim.reboot(1);
  CHECK(!sim.at(1).fault() && sim.at(1).install_cert(revoked) == Install::OK);
  CHECK(sim.at(1).install_cert(revoked) == Install::DUPLICATE);
  CHECK(sim.at(1).install_cert(stale) == Install::STALE);
  CHECK(sim.until([&] { return sim.at(3).revoked() && !find_route(sim.at(2).routes(), 3) &&
                               !find_route(sim.at(1).routes(), 3); }, 20000));
  CHECK(sim.nodes[2]->store.records.count("revocations") && !sim.at(3).relay());
  // Rebooting everyone: node 3 keeps flooding nothing, the others refuse its gen-1 cert.
  for (NodeId n : {1, 2, 3}) sim.reboot(n);
  CHECK(sim.at(3).revoked());
  sim.run(20000);
  CHECK(!find_route(sim.at(1).routes(), 3) && !find_route(sim.at(2).routes(), 3));
  CHECK(sim.at(1).certs().find(3) && sim.at(1).certs().find(3)->revoked());
  // Re-enrolment needs a newer generation than the revocation.
  auto again = sim.sign_cert(3, ROLE_RELAY, 2, sim.at(3).public_key());
  CHECK(sim.at(3).install_credentials(sim.anchor, encode_cert(again)) == Install::STALE);
  again = sim.sign_cert(3, ROLE_RELAY, 3, sim.at(3).public_key());
  CHECK(sim.at(3).install_credentials(sim.anchor, encode_cert(again)) == Install::OK && !sim.at(3).revoked());
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  for (NodeId n : {1, 2, 3}) sim.reboot(n);
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  CHECK(!sim.nodes[1]->store.records.count("revocations") || sim.nodes[1]->store.records["revocations"].empty());
  std::puts("PASS revocation_persists");
}

// Foreign topics (gateway devices) are granted only while the certificate
// carries ROLE_GATEWAY; withdrawing the role drops the lease at once. A rule
// whose key does not name the node's own entity is refused.
static void scenario_gateway_role() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  auto zigbee = topic(1, "light.zigbee_bulb", true);
  zigbee.foreign = true;
  sim.add(3, {ip}, {zigbee}, ROLE_RELAY);
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto wrong = sym("light.bulb_b", 3, 1, ACCESS_COMMAND, TopicKind::STATE, "light.other");
  deploy(sim, 2, 1, {rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
                          {sw, a, wrong})});
  sim.run(20000);
  CHECK(sim.at(3).leases().empty() && sim.at(3).counters().subscriptions_refused > 0);
  // HA's entity light.bulb_b is the gateway's light.zigbee_bulb.
  auto b = sym("light.bulb_b", 3, 1, ACCESS_COMMAND, TopicKind::STATE, "light.zigbee_bulb");
  deploy(sim, 2, 2, {rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
                          {sw, a, b})});
  sim.run(20000);
  CHECK(sim.at(3).leases().empty());
  auto gateway = sim.sign_cert(3, ROLE_RELAY | ROLE_GATEWAY, 2, sim.at(3).public_key());
  CHECK(sim.at(3).install_credentials(sim.anchor, encode_cert(gateway)) == Install::OK);
  CHECK(sim.until([&] { return subscribed(sim) && lease_rules(sim, 3, 2) == 1; }, 30000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000));
  auto plain = sim.sign_cert(3, ROLE_RELAY, 3, sim.at(3).public_key());
  CHECK(sim.at(3).install_credentials(sim.anchor, encode_cert(plain)) == Install::OK);
  CHECK(sim.at(3).leases().empty());
  std::puts("PASS gateway_role");
}

// A member's canonical address/topic differ from its entry's publication.
// Run on the entry itself as well as a remote executor, then move to an entry
// with a different topic base. Only the resolved entry may drive the rule.
static void scenario_member_triggers(bool local_executor) {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  for (NodeId n : {3, 4}) {
    uint8_t base = n == 3 ? 3 : 2;
    auto button = topic(base, "binary_sensor.member_button");
    auto relay = topic(base + 1, "light.member_bulb", true);
    button.foreign = relay.foreign = true;
    sim.add(n, {ip}, {topic(1, "sensor.entry"), button, relay}, ROLE_RELAY | ROLE_GATEWAY);
    sim.at(n).set_local(base, "off");
    sim.at(n).set_local(base + 1, "off");
  }
  sim.at(2).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  NodeId executor = local_executor ? 4 : 2;
  auto sw = sym("binary_sensor.wall_switch", 9, 1, ACCESS_READ, TopicKind::STATE, "binary_sensor.member_button");
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 9, 2, ACCESS_COMMAND, TopicKind::STATE, "light.member_bulb");
  sim.at(4).set_hosted({{9, 2, 2}});
  deploy(sim, 2, 1, {
    rule("switch-on", "switch_on", {executor}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b}),
    rule("switch-off", "switch_off", {executor}, {trig("release", "binary_sensor.wall_switch", "off")}, {sw, a, b})});
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  sim.run(1000);  // Initial state/key catch-up is a baseline, not a press.
  CHECK(sim.at(executor).counters().rule_runs == 0);
  for (const char *value : {"on", "off"}) {
    auto runs = sim.at(executor).counters().rule_runs;
    auto lamp = sim.nodes[2]->platform.commands.size(), relay = sim.nodes[4]->platform.commands.size();
    if (!local_executor) {
      // Drop the publication acknowledgement (and relay command) long enough
      // for an actual PUB retry. It must not fire the rule a second time.
      sim.cut.insert({executor, 4});
      auto delivered = sim.at(executor).counters().delivered;
      sim.at(4).set_local(2, value);
      CHECK(sim.until([&] { return sim.at(executor).counters().delivered >= delivered + 2; }, 3000));
      CHECK(sim.at(executor).counters().rule_runs == runs + 1);
      sim.cut.clear();
    } else sim.at(4).set_local(2, value);
    CHECK(sim.until([&] { return local(sim, 2, 1) == value && local(sim, 4, 3) == value; }, 10000));
    sim.at(4).set_local(2, value);  // Repeated member report is not another state transition.
    sim.run(5000);  // Includes state refreshes and subscription/key refreshes.
    CHECK(sim.at(executor).counters().rule_runs == runs + 1);
    CHECK(sim.nodes[2]->platform.commands.size() == lamp + 1);
    CHECK(sim.nodes[4]->platform.commands.size() == relay + 1);
  }

  // Both entries announce: the lower ID wins, including its different topic base.
  sim.at(3).set_hosted({{9, 3, 2}});
  CHECK(sim.until([&] { return lease_rules(sim, 3, executor) == 2 && lease_rules(sim, 4, executor) == 0; }, 30000));
  sim.run(1000);
  auto runs = sim.at(executor).counters().rule_runs;
  sim.at(4).set_local(2, "on");  // The old entry's local or remote report no longer matches.
  sim.run(1000);
  CHECK(sim.at(executor).counters().rule_runs == runs);
  for (const char *value : {"on", "off"}) {
    auto lamp = sim.nodes[2]->platform.commands.size(), relay = sim.nodes[3]->platform.commands.size();
    sim.at(3).set_local(3, value);
    CHECK(sim.until([&] { return local(sim, 2, 1) == value && local(sim, 3, 4) == value; }, 10000));
    sim.run(5000);
    CHECK(sim.at(executor).counters().rule_runs == ++runs);
    CHECK(sim.nodes[2]->platform.commands.size() == lamp + 1);
    CHECK(sim.nodes[3]->platform.commands.size() == relay + 1);
  }
  // Losing the mapping must not fall back to matching the canonical topic.
  sim.at(3).set_hosted({}); sim.at(4).set_hosted({});
  sim.run(5000);
  sim.at(3).set_local(3, "on"); sim.at(4).set_local(2, "off");
  sim.run(1000);
  CHECK(sim.at(executor).counters().rule_runs == runs);
  std::puts(local_executor ? "PASS member_local" : "PASS member_remote");
}

// Moving a symbol is a configuration change even when the elected executor
// stays the same: old holds, delayed action frames and command retries may not
// resume against the new mapping.
static void scenario_member_mapping() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  for (NodeId n : {3, 4}) {
    auto button = topic(2, "binary_sensor.member_button");
    auto relay = topic(3, "light.member_bulb", true);
    button.foreign = relay.foreign = true;
    sim.add(n, {ip}, {button, relay}, ROLE_RELAY | ROLE_GATEWAY);
    // Entry 3 has no button value yet: moving there supplies no catch-up
    // that could accidentally cancel the old hold on behalf of reconciliation.
    if (n == 4) sim.at(n).set_local(2, "off");
    sim.at(n).set_local(3, "off");
  }
  sim.at(2).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto sw = sym("binary_sensor.wall_switch", 9, 1, ACCESS_READ, TopicKind::STATE, "binary_sensor.member_button");
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 9, 2, ACCESS_COMMAND, TopicKind::STATE, "light.member_bulb");
  sim.at(4).set_hosted({{9, 2, 2}});
  deploy(sim, 2, 1, {
    rule("member-hold", "member_hold", {2}, {trig("press", "binary_sensor.wall_switch", "on", 10000)}, {sw, a, b}),
    rule("member-delayed", "member_delayed", {2}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b})});
  CHECK(sim.until([&] { return settled(sim, 1); }, 30000));
  sim.at(4).set_local(2, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().trigger_matches == 2 && sim.at(2).counters().rule_runs == 1; }, 3000));
  sim.at(3).set_hosted({{9, 2, 2}});
  CHECK(sim.until([&] { return lease_rules(sim, 3, 2) == 2 && lease_rules(sim, 4, 2) == 0; }, 5000));
  sim.run(12000);
  CHECK(sim.at(2).counters().rule_runs == 1);  // The old entry's hold never fires.
  CHECK(sim.nodes[2]->platform.commands.empty());  // Nor does the old delayed frame.
  CHECK(sim.nodes[3]->platform.commands.empty() && sim.nodes[4]->platform.commands.empty());
  // New entry transitions still arm both the hold and the delayed run.
  sim.at(3).set_local(2, "off");
  sim.run(1000);
  sim.at(3).set_local(2, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().trigger_matches == 4; }, 3000));
  CHECK(sim.until([&] { return sim.nodes[2]->platform.commands.size() == 2 &&
                               sim.nodes[3]->platform.commands.size() == 2; }, 15000));

  // Queue a retry for the member actuator, then remove its mapping while the
  // executor remains elected. Reappearing may not revive the old retry.
  deploy(sim, 2, 2, {rule("switch-off", "switch_off", {2},
                        {trig("release", "binary_sensor.wall_switch", "off")}, {sw, a, b})});
  CHECK(sim.until([&] { return settled(sim, 2); }, 30000));
  sim.cut.insert({2, 3});
  sim.at(3).set_local(2, "off");
  CHECK(sim.until([&] { return sim.at(2).pending_commands() == 1; }, 3000));
  sim.at(3).set_hosted({}); sim.at(4).set_hosted({});
  CHECK(sim.until([&] { return sim.at(2).pending_commands() == 0; }, 3000));
  sim.cut.clear();
  auto applied = sim.nodes[3]->platform.commands.size();
  sim.at(3).set_hosted({{9, 2, 2}});
  sim.run(5000);
  CHECK(sim.nodes[3]->platform.commands.size() == applied);
  std::puts("PASS member_mapping");
}

// A roaming member (mesh address 9) is carried by whichever gateway holds its
// session and announces it (LSA hosted); every node resolves the member's
// symbols to the lowest-ID announcing gateway, so a rule keeps driving the
// member after its entry dies, without HA.
static void scenario_roaming() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  for (NodeId n : {3, 4}) {
    // The member's relay comes after the entry's own topic.
    auto relay = topic(2, "light.member_bulb", true);
    relay.foreign = true;
    sim.add(n, {ip}, {topic(1, n == 3 ? "sensor.entry_3" : "sensor.entry_4"), relay}, ROLE_RELAY | ROLE_GATEWAY);
    sim.at(n).set_local(2, "off");
  }
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 9, 1, ACCESS_COMMAND, TopicKind::STATE, "light.member_bulb");
  auto press = [&](const char *value) { sim.at(1).set_local(1, value); };
  auto commanded = [&](NodeId n, const char *value) {
    for (auto &c : sim.nodes.at(n)->platform.commands) if (c.first == 2 && c.second == value) return true;
    return false;
  };
  sim.at(4).set_hosted({{9, 2, 1}});
  deploy(sim, 2, 1, {rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b}),
                     rule("switch-off", "switch_off", {2}, {trig("release", "binary_sensor.wall_switch", "off")},
                          {sw, a, b})});
  CHECK(sim.until([&] {
    return settled(sim, 1) && lease_rules(sim, 4, 2) == 2 && armed(sim, 2, "switch-on");
  }, 30000));
  press("on");
  CHECK(sim.until([&] { return commanded(4, "on"); }, 10000));
  CHECK(!commanded(3, "on"));

  // Both announce while the member moves: the lowest ID wins everywhere.
  sim.at(3).set_hosted({{9, 2, 1}});
  CHECK(sim.until([&] {
    return lease_rules(sim, 3, 2) == 2 && lease_rules(sim, 4, 2) == 0 && armed(sim, 2, "switch-off");
  }, 30000));
  press("off");
  CHECK(sim.until([&] { return commanded(3, "off"); }, 10000));
  CHECK(!commanded(4, "off"));

  // Entry 3 dies; the member re-handshakes with 4, which announces it.
  sim.nodes.at(3)->up = false;
  sim.at(4).set_hosted({{9, 2, 1}});
  CHECK(sim.until([&] {
    return !find_route(sim.at(2).routes(), 3) && lease_rules(sim, 4, 2) == 2 && armed(sim, 2, "switch-on");
  }, 60000));
  sim.nodes.at(4)->platform.commands.clear();
  press("on");
  CHECK(sim.until([&] { return commanded(4, "on") && local(sim, 2, 1) == "on"; }, 10000));

  // Without a member binding the mixed rule cannot apply its local output either.
  sim.at(4).set_hosted({});
  sim.run(5000);
  sim.nodes.at(4)->platform.commands.clear();
  press("off");
  sim.run(2000);
  CHECK(local(sim, 2, 1) == "on" && !armed(sim, 2, "switch-off"));
  CHECK(sim.nodes.at(4)->platform.commands.empty());
  // Commands and member-originated triggers both survive the mapping change.
  scenario_member_triggers(true);
  scenario_member_triggers(false);
  std::puts("PASS roaming");
}

// Zero-config: a node configured without an ID takes it from its certificate.
static void scenario_zero_config() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  auto node = std::make_unique<SimNode>(sim, 7, sim.crypto);
  NodeConfig config;
  config.scopes = {ip};
  CHECK(node->node.configure(config));
  node->node.boot();
  CHECK(!node->node.configured() && node->node.id() == 0);
  auto cert = sim.sign_cert(7, ROLE_RELAY, 1, node->node.public_key());
  CHECK(node->node.install_credentials(sim.anchor, encode_cert(cert)) == Install::OK && node->node.id() == 7);
  sim.segments[IP].insert(7);
  sim.nodes[7] = std::move(node);
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  auto store = sim.nodes[7]->store.records;
  sim.nodes[7] = std::make_unique<SimNode>(sim, 7, sim.crypto);
  sim.nodes[7]->store.records = store;
  CHECK(sim.at(7).configure(config));
  sim.at(7).boot();
  CHECK(sim.at(7).configured() && sim.at(7).id() == 7);
  // A pinned ID refuses another node's certificate.
  auto pinned = std::make_unique<SimNode>(sim, 8, sim.crypto);
  config.node = 8;
  CHECK(pinned->node.configure(config));
  pinned->node.boot();
  auto other = sim.sign_cert(9, ROLE_RELAY, 1, pinned->node.public_key());
  CHECK(pinned->node.install_credentials(sim.anchor, encode_cert(other)) == Install::INVALID);
  std::puts("PASS zero_config");
}

// Cross-check for Python: decode and verify a bundle, print what each node derives.
static int check_bundle(const std::string &anchor_hex, const std::string &path) {
  SodiumCrypto crypto;
  PublicKey anchor{};
  CHECK(anchor_hex.size() == 2 * PUBLIC_KEY);
  for (size_t i = 0; i < anchor.size(); ++i) anchor[i] = uint8_t(std::stoi(anchor_hex.substr(i * 2, 2), nullptr, 16));
  auto bytes = read_file(path);
  Bundle bundle;
  if (!decode_bundle(bytes.data(), bytes.size(), bundle)) { std::puts("DECODE_FAILED"); return 0; }
  if (!verify_catalog(crypto, anchor, bundle.catalog)) { std::puts("INVALID"); return 0; }
  Vec<RuleSpec> rules(bundle.rules.size());
  for (size_t i = 0; i < rules.size(); ++i) {
    if (!decode_rule(crypto, bundle.rules[i].data(), bundle.rules[i].size(), rules[i]) ||
        !bundle.catalog.contains(rules[i].digest)) { std::puts("RULE_INVALID"); return 0; }
  }
  std::printf("VALID epoch=%u rules=%zu\n", bundle.catalog.epoch, rules.size());
  std::set<NodeId> nodes;
  for (auto &rule : rules) {
    std::printf("RULE %s digest=", rule.automation_id.c_str());
    for (auto b : rule.digest) std::printf("%02x", b);
    std::printf(" candidates=");
    for (size_t i = 0; i < rule.candidates.size(); ++i) std::printf("%s%u", i ? "," : "", rule.candidates[i]);
    std::printf(" triggers=%zu mode=%u\n", rule.triggers.size(), unsigned(rule.mode));
    for (auto &s : rule.symbols) nodes.insert(s.node);
  }
  for (auto node : nodes) {
    Vec<BindingEntry> entries;
    for (auto &rule : rules) {
      if (!entries_consistent(entries, rule, node)) { std::printf("CONFLICT node=%u\n", node); return 0; }
      rule_entries(rule, node, entries);
    }
    std::sort(entries.begin(), entries.end(), [](const BindingEntry &a, const BindingEntry &b) {
      return std::make_pair(a.direction, a.topic) < std::make_pair(b.direction, b.topic);
    });
    for (auto &e : entries) {
      std::printf("ENTRY node=%u dir=%u topic=%u kind=%u key=%s refs=", node, unsigned(e.direction), e.topic,
                  unsigned(e.kind), e.key.c_str());
      for (size_t i = 0; i < e.rules.size(); ++i) {
        if (i) std::printf(",");
        for (auto b : e.rules[i]) std::printf("%02x", b);
      }
      std::puts("");
    }
  }
  return 0;
}

// Boundaries and replacement rules are independent of discovery ordering:
// abandoned one-way entries can yield a slot, live two-way ones cannot.
static void scenario_neighbours() {
  NeighbourTable table;
  auto hello = [](NodeId node, bool two_way = false) {
    return Hello{node, 1, true, IP, 123, 0, two_way ? std::vector<NodeId>{10} : std::vector<NodeId>{}};
  };
  CHECK(!table.hear(hello(1), 10, 1000, 100, 2));
  CHECK(!table.hear(hello(2), 10, 1001, 100, 2));
  CHECK(table.hear(hello(3, true), 10, 1002, 100, 2));
  CHECK(!table.find(1) && table.find(2) && table.find(3));
  CHECK(!table.hear(hello(4), 10, 1003, 100, 2));
  CHECK(!table.find(4));  // A fresh one-way neighbour cannot churn the table.
  CHECK(!table.hear(hello(2), 10, 1090, 100, 2));
  CHECK(!table.hear(hello(3, true), 10, 1090, 100, 2));
  CHECK(!table.hear(hello(4), 10, 1102, 100, 2));
  CHECK(!table.find(2) && table.find(4));  // Still heard, but one-way past hold.
  CHECK(table.hear(hello(5, true), 10, 1103, 100, 2));
  CHECK(!table.find(4));
  CHECK(!table.hear(hello(6, true), 10, 1104, 100, 2));
  CHECK(!table.find(6) && table.two_way(1104, 100) == std::vector<NodeId>({3, 5}));
  table.find(3)->summary_known = true;
  table.find(3)->sync_at = 9999;
  table.find(3)->sync_deadline = 12000;
  table.find(3)->sync_rank = 7;
  auto rebooted = hello(3);
  rebooted.boot = 2;
  CHECK(table.hear(rebooted, 10, 1105, 100, 2));
  CHECK(!table.find(3)->summary_known && !table.find(3)->sync_at);
  CHECK(!table.find(3)->sync_deadline && !table.find(3)->sync_rank);
  CHECK(table.expire(1204, 100));  // Only the remaining two-way node expires.
  CHECK(!table.find(5) && table.find(3));

  NeighbourTable pinned;
  CHECK(pinned.hear(hello(1, true), 10, 1000, 100, 2));
  CHECK(!pinned.hear(hello(2), 10, 1000, 100, 2));
  CHECK(!pinned.hear(hello(1, true), 10, 1090, 100, 2, 2, 1000));
  CHECK(!pinned.hear(hello(2), 10, 1090, 100, 2, 2, 1000));
  CHECK(!pinned.hear(hello(3, true), 10, 1100, 100, 2, 2, 1000));
  CHECK(pinned.find(2) && !pinned.find(3));
  CHECK(pinned.hear(hello(3, true), 10, 1101, 100, 2, 2, 1000));
  CHECK(!pinned.find(2) && pinned.find(3));  // No timeout extension by claims.

  // Protection deadline alone crosses uint64 rollover. Other ordinary timers
  // are deliberately kept in the current epoch; this is not a claim that the
  // whole protocol's existing additive lifetime checks handle uint64 rollover.
  NeighbourTable wrapped;
  auto proposal_at = std::numeric_limits<uint64_t>::max() - 50;
  CHECK(wrapped.hear(hello(1, true), 10, 40, 100, 2));
  CHECK(!wrapped.hear(hello(2), 10, 40, 100, 2));
  CHECK(!wrapped.hear(hello(3, true), 10, 49, 100, 2, 2, proposal_at));
  CHECK(wrapped.find(2) && !wrapped.find(3));
  CHECK(wrapped.hear(hello(3, true), 10, 50, 100, 2, 2, proposal_at));
  CHECK(!wrapped.find(2) && wrapped.find(3));

  Hello full = hello(200);
  for (NodeId id = 1; id <= MAX_NEIGHBOURS; ++id) full.heard.push_back(id);
  std::vector<uint8_t> body;
  CHECK(encode_hello(full, body));
  Hello decoded;
  CHECK(decode_hello(body.data(), body.size(), decoded) && decoded.heard == full.heard);
  full.heard.push_back(MAX_NEIGHBOURS + 1);
  body.clear();
  CHECK(!encode_hello(full, body));
  // A malicious count or duplicate must not evade the decoder's bound.
  full.heard.resize(MAX_NEIGHBOURS);
  full.heard.back() = full.heard.front();
  CHECK(encode_hello(full, body));
  CHECK(!decode_hello(body.data(), body.size(), decoded));

  Sim sim;
  SimNode node(sim, 1, sim.crypto);
  NodeConfig config;
  config.node = 1;
  config.scopes = {scope(IP, LinkType::IP, 508, 1)};
  config.neighbours = 0;
  CHECK(!node.node.configure(config));
  config.neighbours = MAX_NEIGHBOURS + 1;
  CHECK(!node.node.configure(config));
  for (uint8_t capacity : {uint8_t(1), uint8_t(DEFAULT_NEIGHBOURS), uint8_t(MAX_NEIGHBOURS)}) {
    config.neighbours = capacity;
    CHECK(node.node.configure(config));
  }
  std::puts("PASS neighbours");
}

static void inject_hello(Sim &sim, NodeId target, const Hello &hello) {
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(PacketType::HELLO), 1, hello.node,
                              BROADCAST, BROADCAST, 0, 0, 0, 1};
  CHECK(encode_hello(hello, packet));
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t fragment = 0;
  CHECK(frame_link(hello.scope, hello.node, 508, fragment, packet, datagrams));
  for (auto &d : datagrams) sim.at(target).receive(hello.scope, d.data(), d.size());
}

// A moving digest need not mean that catch-up is progressing: a gateway can
// keep changing unrelated, valid hosted-member LSAs while a neighbour is still
// missing an old certificate/LSA. Do not restart that neighbour's wait forever.
// T02 uses real signatures, framed receive paths and no external probe fixture.
static PrivateKey identity_seed(Sim &sim, NodeId id) {
  auto &record = sim.nodes.at(id)->store.records.at("identity");
  PrivateKey seed{};
  std::copy_n(record.begin() + 4, PRIVATE_KEY, seed.begin());
  return seed;
}
static Lsa signed_topology(Sim &sim, NodeId id, std::vector<NodeId> neighbours,
                           uint32_t boot = 1, uint32_t counter = 1, const PrivateKey *replacement = nullptr) {
  Lsa lsa;
  lsa.node = id; lsa.boot = boot; lsa.counter = counter; lsa.relay = true;
  lsa.scopes.push_back({scope(IP, LinkType::IP, 508, 1), neighbours});
  auto seed = replacement ? *replacement : identity_seed(sim, id);
  std::vector<uint8_t> body;
  CHECK(encode_lsa_body(lsa, body));
  CHECK(sim.crypto.sign(seed, body.data(), body.size(), lsa.signature));
  return lsa;
}
static void inject_topology_packet(Sim &sim, NodeId target, NodeId sender, PacketType type,
                                    const std::vector<uint8_t> &body, uint8_t scope_id = IP,
                                    NodeId destination = BROADCAST) {
  static uint32_t ident = 2000000;
  ++ident;
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(type), MAX_HOPS, sender,
                              destination, target, uint8_t(ident >> 24), uint8_t(ident >> 16),
                              uint8_t(ident >> 8), uint8_t(ident)};
  packet.insert(packet.end(), body.begin(), body.end());
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t fragment = uint16_t(ident);
  CHECK(frame_link(scope_id, sender, 508, fragment, packet, datagrams));
  for (auto &d : datagrams) sim.at(target).receive(scope_id, d.data(), d.size());
}
static void inject_signed_lsa(Sim &sim, NodeId target, const Lsa &lsa) {
  std::vector<uint8_t> bytes;
  CHECK(encode_lsa(lsa, bytes));
  inject_topology_packet(sim, target, lsa.node, PacketType::LSA, bytes);
}
// No wire delivery/RNG loss here: exact observed K17 + K6 signed graph and
// real Node receive/verification/admission, independently of send ordinals.
static std::vector<NodeId> clique(NodeId id, NodeId first, NodeId last) {
  std::vector<NodeId> out;
  for (NodeId n = first; n <= last; ++n) if (n != id) out.push_back(n);
  return out;
}
static void admission_setup(Sim &sim, bool star = false, bool articulation = false, bool connected = false,
                            bool missing_candidate = false) {
  for (NodeId id = 1; id <= 23; ++id) sim.add(id, {scope(IP, LinkType::IP, 508, 1)}, {});
  // Only observer1 is driven. Other nodes supply real synthetic identities,
  // not a second admission model. No queued simulator wire is ever delivered.
  // Replay storm23_16.trace.log ADMISSION_EVENT t=100/2100: first
  // one-way2..17 at20..90ms, then fresh two-way ages40,40,30..0ms.
  for (NodeId id = 2; id <= 17; ++id) {
    sim.clock = 1000 + 10 * (id / 2 + 1);
    inject_hello(sim, 1, Hello{id, 1, true, IP, 0, 0, {}});
  }
  sim.clock = 1100;
  inject_hello(sim, 1, Hello{18, 1, true, IP, 0, 0, {}});
  for (NodeId id = 2; id <= 17; ++id) {
    sim.clock = 3060 + 10 * (id / 4);
    inject_hello(sim, 1, Hello{id, 1, true, IP, 0, 0, {1}});
  }
  sim.at(1).loop();
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));
  // The exact2100ms rejection remains a rejection without signed authority.
  inject_hello(sim, 1, Hello{18, 1, true, IP, 0, 0, {1}});
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));
  for (NodeId id = 2; id <= 23; ++id) {
    auto cert = *sim.at(id).certs().find(id);
    if (id == 18) {
      cert.signature[0] ^= 1;
      CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::INVALID);
      inject_hello(sim, 1, Hello{id, 1, true, IP, 0, 0, {1}});
      CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));
      cert.signature[0] ^= 1;
    }
    CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::OK);
    auto adj = id <= 17 ? clique(id, 1, 17) : clique(id, 18, 23);
    if (star && id <= 17) adj = {1};
    if (articulation && id <= 17) adj = id == 17 ? std::vector<NodeId>{1} : clique(id, 1, 16);
    if (connected && id == 2) { adj = clique(id, 1, 16); adj.push_back(18); }
    if (connected && id == 18) { adj = {2, 19, 20, 21, 22, 23}; }
    if (id != 18 || !missing_candidate) inject_signed_lsa(sim, 1, signed_topology(sim, id, adj));
  }
  // Pending signatures cannot authorize a swap, even with trusted cert18.
  inject_hello(sim, 1, Hello{18, 1, true, IP, 0, 0, {1}});
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));
  for (unsigned t = 0; t < 4000; t += 10) { sim.clock += 10; sim.at(1).loop(); }
  CHECK(sim.at(1).lsas().entries().size() == (missing_candidate ? 21 : 22));
  CHECK(sim.at(1).routes().size() == (connected ? 22 : 16));
}
static void admission_claim(Sim &sim, NodeId id = 18, bool lists_me = true, uint32_t boot = 1) {
  inject_hello(sim, 1, Hello{id, boot, true, IP, 0, 0, lists_me ? std::vector<NodeId>{1} : std::vector<NodeId>{}});
}
static void scenario_admission_bridge() {
  {
    Sim sim; admission_setup(sim);
    // Wrong unsigned boot cannot upgrade old signed evidence.
    admission_claim(sim, 18, true, 2);
    CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));
    // Current signed evidence is now present. Do NOT rely on HELLO reciprocity:
    // node18's observed signed K6 LSA does not list1. A one-way proposal is safe.
    admission_claim(sim, 18, false);
    CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 16));
    CHECK(!find_route(sim.at(1).routes(), 18));
    sim.clock += 2010; sim.at(1).loop();
    for (NodeId id = 2; id <= 17; ++id) CHECK(find_route(sim.at(1).routes(), id));
    // Repeated/simultaneous unsigned claims cannot evict the pending proposal
    // or another live adjacency. This includes the still-necessary victim17.
    for (unsigned repeat = 0; repeat < 4; ++repeat)
      for (NodeId id = 19; id <= 23; ++id) admission_claim(sim, id);
    CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 16));
    admission_claim(sim); sim.clock += 2010; sim.at(1).loop();
    CHECK(sim.at(1).neighbours(IP) == (std::vector<NodeId>{2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,18}));
    CHECK(!find_route(sim.at(1).routes(), 18));  // Fake heard1 is NOT a signature.
    inject_signed_lsa(sim, 1, signed_topology(sim, 18, {1,19,20,21,22,23}, 1, 2));
    sim.clock += 160; sim.at(1).loop();
    CHECK(sim.at(1).routes().size() == 22);  // Genuine reciprocal signed bridge.
    auto stable = sim.at(1).neighbours(IP);
    for (NodeId id = 17; id <= 23; ++id) admission_claim(sim, id);
    CHECK(sim.at(1).neighbours(IP) == stable);  // Connected full table is stable.
    std::printf("admission exact K17+K6: earliest missing-evidence refusal; later verified one-way proposal victim17; signed reciprocal routes22; Node=%zu Lsa=%zu Entry=%zu Neighbour=%zu\n",
                sizeof(Node), sizeof(Lsa), sizeof(LsaDb::Entry), sizeof(Neighbour));
  }
  {
    Sim sim; admission_setup(sim, true);
    admission_claim(sim);
    CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 17));  // Every spoke necessary.
  }
  {
    Sim sim; admission_setup(sim, false, true);
    admission_claim(sim);
    auto expected = clique(1, 1, 17); expected.erase(std::find(expected.begin(), expected.end(), 16)); expected.push_back(18);
    CHECK(sim.at(1).neighbours(IP) == expected);  // Protect17, choose next safe16.
  }
  {
    Sim sim; admission_setup(sim, false, false, true);
    auto stable = sim.at(1).neighbours(IP);
    for (NodeId id = 18; id <= 23; ++id) admission_claim(sim, id);
    CHECK(sim.at(1).neighbours(IP) == stable);  // Same component via2, no churn.
  }
  std::puts("PASS admission_bridge");
}
// Real Node::receive pin lifetime, with no wire delivery or random loss.
// Unsigned boot/two-way transitions remain ordinary neighbour observations,
// never signed authority and never a new admission timestamp.
static void scenario_admission_pin(unsigned mode) {
  Sim sim; admission_setup(sim);
  auto admitted_at = sim.clock;
  auto hold = sim.at(1).config().timing.hold;
  admission_claim(sim, 18, false);
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 16));
  sim.clock += 2010; sim.at(1).loop();
  auto refresh_others = [&] {
    for (NodeId id = 2; id <= 16; ++id) admission_claim(sim, id);
  };
  if (mode == 1) {
    for (unsigned n = 1; n <= 4; ++n) {
      sim.clock = admitted_at + n * (hold / 5);
      refresh_others(); admission_claim(sim, 18, false, n % 2 ? 2 : 1);
    }
  } else if (mode == 2) {
    sim.clock = admitted_at + hold - 20;
    refresh_others(); admission_claim(sim, 18, true);
    CHECK(sim.at(1).neighbours(IP).back() == 18);
  }
  sim.clock = admitted_at + hold - 10;
  refresh_others(); admission_claim(sim, 18, false, mode == 2 ? 1 : 2);
  CHECK(sim.at(1).lsas().find(18)->boot == 1);
  CHECK(!find_route(sim.at(1).routes(), 18));
  admission_claim(sim, 19);  // Still pinned BEFORE original deadline.
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 16));
  sim.clock = admitted_at + hold;
  refresh_others(); admission_claim(sim, 19);
  CHECK(sim.at(1).neighbours(IP) == clique(1, 1, 16));  // Inclusive boundary.
  sim.clock = admitted_at + hold + 1;
  refresh_others(); admission_claim(sim, 19);
  auto expected = clique(1, 1, 16); expected.push_back(19);
  bool replaced_at_original_deadline = sim.at(1).neighbours(IP) == expected;
  std::printf("pin Node::receive mode=%u admitted=%llu hold=%llu ordinary19_at_original_deadline_plus1=%u signed18_boot=%u\n",
              mode, (unsigned long long)admitted_at, (unsigned long long)hold,
              replaced_at_original_deadline, sim.at(1).lsas().find(18)->boot);
  CHECK(replaced_at_original_deadline);
  // Ordinary replacement/expired protection MUST NOT clear an unfulfilled
  // per-scope bridge latch, granting another exceptional live-edge eviction.
  sim.clock += 2010; sim.at(1).loop();
  admission_claim(sim, 20);
  CHECK(sim.at(1).neighbours(IP) == expected);
  CHECK(!find_route(sim.at(1).routes(), 18));
  CHECK(!find_route(sim.at(1).routes(), 19));
  std::puts("PASS admission_pin");
}
static void scenario_admission_pin_lifecycle() {
  Sim sim; admission_setup(sim);
  auto first_at = sim.clock, hold = sim.at(1).config().timing.hold;
  admission_claim(sim, 18, false);
  sim.clock += 2010; sim.at(1).loop();
  admission_claim(sim, 18);
  inject_signed_lsa(sim, 1, signed_topology(sim, 18, {1,19,20,21,22,23}, 1, 2));
  sim.clock += 2010; sim.at(1).loop();
  CHECK(sim.at(1).routes().size() == 22);
  sim.add(24, {scope(IP, LinkType::IP, 508, 1)}, {});
  CHECK(sim.at(1).install_cert(encode_cert(*sim.at(24).certs().find(24))) == Install::OK);
  inject_signed_lsa(sim, 1, signed_topology(sim, 24, {}));
  sim.clock += 160; sim.at(1).loop();
  auto second_at = sim.clock;
  admission_claim(sim, 24, false);
  auto expected = clique(1, 1, 15); expected.push_back(18);
  CHECK(sim.at(1).neighbours(IP) == expected);  // Necessary18 kept; redundant16 yields.
  sim.clock += 2010; sim.at(1).loop();
  auto refresh_others = [&] { for (auto id : expected) admission_claim(sim, id); };
  CHECK(first_at + hold + 1 < second_at + hold);
  sim.clock = first_at + hold + 1;
  refresh_others(); admission_claim(sim, 25);
  CHECK(sim.at(1).neighbours(IP) == expected);  // New proposal has its OWN pin.
  sim.clock = second_at + hold - 10;
  refresh_others(); admission_claim(sim, 24, false, 2);
  sim.clock = second_at + hold + 1;
  refresh_others(); admission_claim(sim, 25);
  expected.push_back(25);
  CHECK(sim.at(1).neighbours(IP) == expected);
  CHECK(sim.at(1).lsas().find(24)->boot == 1);
  std::printf("PASS admission_pin_lifecycle signed_fulfilment18 new_proposal24 first_at=%llu second_at=%llu original_second_deadline_replacement=1\n",
              (unsigned long long)first_at, (unsigned long long)second_at);
}
static void scenario_admission_multiscope() {
  Sim sim; sim.neighbours = 2;
  auto ip = scope(IP, LinkType::IP, 508, 1), ip2 = scope(IP2, LinkType::IP, 508, 1);
  for (NodeId id = 1; id <= 7; ++id) sim.add(id, {ip, ip2}, {});
  sim.clock = 3100;
  for (NodeId id : {2, 3}) inject_hello(sim, 1, Hello{id, 1, true, IP, 0, 0, {1}});
  for (NodeId id : {4, 5}) inject_hello(sim, 1, Hello{id, 1, true, IP2, 0, 0, {1}});
  sim.at(1).loop();
  for (NodeId id = 2; id <= 7; ++id) {
    CHECK(sim.at(1).install_cert(encode_cert(*sim.at(id).certs().find(id))) == Install::OK);
    std::vector<NodeId> adj;
    if (id == 2) adj = {1, 3};
    else if (id == 3) adj = {1, 2};
    else if (id == 4) adj = {1, 5};
    else if (id == 5) adj = {4};  // Node4 is NECESSARY to reach5 on scope4.
    else adj = {NodeId(id == 6 ? 7 : 6)};
    auto lsa = signed_topology(sim, id, adj);
    if (id == 4 || id == 5) {
      lsa.scopes[0].config = ip2;
      auto seed = identity_seed(sim, id); std::vector<uint8_t> body;
      CHECK(encode_lsa_body(lsa, body) && sim.crypto.sign(seed, body.data(), body.size(), lsa.signature));
    }
    inject_signed_lsa(sim, 1, lsa);
  }
  for (unsigned t = 0; t < 2000; t += 10) { sim.clock += 10; sim.at(1).loop(); }
  CHECK(sim.at(1).routes().size() == 4);
  auto other_scope = sim.at(1).neighbours(IP2);
  CHECK(other_scope == std::vector<NodeId>({4, 5}));
  inject_hello(sim, 1, Hello{6, 1, true, IP2, 0, 0, {1}});
  CHECK(sim.at(1).neighbours(IP2) == other_scope);  // No signed candidate scope4.
  admission_claim(sim, 6, false);
  CHECK(sim.at(1).neighbours(IP) == std::vector<NodeId>({2}));
  CHECK(sim.at(1).neighbours(IP2) == other_scope);
  sim.clock += 2010; sim.at(1).loop();
  for (NodeId id : {2, 3, 4, 5}) CHECK(find_route(sim.at(1).routes(), id));
  CHECK(find_route(sim.at(1).routes(), 5)->next == 4);
  CHECK(find_route(sim.at(1).routes(), 5)->scope == IP2);
  admission_claim(sim, 6);
  inject_signed_lsa(sim, 1, signed_topology(sim, 6, {1, 7}, 1, 2));
  sim.clock += 2010; sim.at(1).loop();
  CHECK(sim.at(1).routes().size() == 6);
  CHECK(sim.at(1).neighbours(IP2) == other_scope);
  std::puts("PASS admission_multiscope prior4vertices preserved; necessary scope4 bridge4 retained; signed scope1 bridge6/7");
}
static void scenario_admission_authority() {
  for (unsigned mode = 0; mode < 9; ++mode) {
    Sim sim; admission_setup(sim, false, false, false, mode == 6 || mode == 7);
    PrivateKey replacement{}; PublicKey key{};
    if (mode == 0) {
      // Expiry checked at the actual receive seam, BEFORE loop garbage collects.
      sim.clock += sim.at(1).config().timing.lsa_lifetime + 1;
      for (NodeId id = 2; id <= 17; ++id) admission_claim(sim, id);
    } else if (mode == 1) {
      auto revoked = sim.sign_cert(18, ROLE_REVOKED, 2, sim.at(18).public_key());
      CHECK(sim.at(1).install_cert(encode_cert(revoked)) == Install::OK);
    } else if (mode == 2) {
      CHECK(sim.crypto.generate(replacement) && sim.crypto.public_key(replacement, key));
      CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(18, ROLE_RELAY, 2, key))) == Install::OK);
    } else if (mode == 3) {
      CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(18, 0, 2, sim.at(18).public_key()))) == Install::OK);
    } else if (mode == 4) {
      // Scope-inapplicable signed evidence cannot authorize this link's swap.
      auto lsa = signed_topology(sim, 18, clique(18, 18, 23), 1, 2);
      lsa.scopes[0].config.scope = IP2;
      auto seed = identity_seed(sim, 18); std::vector<uint8_t> body;
      CHECK(encode_lsa_body(lsa, body) && sim.crypto.sign(seed, body.data(), body.size(), lsa.signature));
      inject_signed_lsa(sim, 1, lsa); sim.clock += 160; sim.at(1).loop();
    } else if (mode == 5) {
      // Replacement key plus a corrupt replacement-key LSA: old signed bytes
      // must not be inherited as proof, nor pending/failed verification used.
      CHECK(sim.crypto.generate(replacement) && sim.crypto.public_key(replacement, key));
      CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(18, ROLE_RELAY, 2, key))) == Install::OK);
      auto invalid = signed_topology(sim, 18, clique(18, 18, 23), 1, 1, &replacement);
      invalid.signature[0] ^= 1;
      inject_signed_lsa(sim, 1, invalid); sim.clock += 160; sim.at(1).loop();
    } else if (mode == 7) {
      auto invalid = signed_topology(sim, 18, clique(18, 18, 23));
      invalid.signature[0] ^= 1;
      inject_signed_lsa(sim, 1, invalid); sim.clock += 160; sim.at(1).loop();
    } else if (mode == 8) {
      // Candidate-only expiry: all self/adjacent evidence remains fresh while
      // the candidate body is still physically present. Refresh every adjacent
      // LSA first (strictly newer counters), then deliver the candidate HELLO
      // exactly at its lifetime boundary, before the loop sweeps the database.
      // The receive-time check must refuse the swap on the stale body itself;
      // sweeping first would test garbage collection instead of admission.
      uint64_t received = 0;
      for (auto &e : sim.at(1).lsas().entries()) if (e.lsa.node == 18) received = e.received;
      CHECK(received);
      const uint64_t boundary = received + sim.at(1).config().timing.lsa_lifetime;
      sim.clock = boundary - 5000;  // Candidate still inside its lifetime.
      for (NodeId id = 2; id <= 17; ++id) {
        inject_signed_lsa(sim, 1, signed_topology(sim, id, clique(id, 1, 17), 1, 2));
        admission_claim(sim, id);  // Keep the unsigned adjacency table fresh too.
      }
      for (unsigned t = 0; t < 4000; t += 10) { sim.clock += 10; sim.at(1).loop(); }
      CHECK(sim.at(1).lsas().find(18));
      sim.clock = boundary;
      auto before_sweep = sim.at(1).neighbours(IP);
      admission_claim(sim);
      CHECK(sim.at(1).neighbours(IP) == before_sweep);
      CHECK(sim.at(1).lsas().find(18));  // Not collected before the HELLO.
      sim.at(1).loop(); ++sim.clock;
      CHECK(!sim.at(1).lsas().find(18));
    }
    auto stable = sim.at(1).neighbours(IP);
    admission_claim(sim);
    CHECK(sim.at(1).neighbours(IP) == stable);
    if (mode == 2 || mode == 5 || mode == 6 || mode == 7) {
      // Later TRUE eligibility, including replacement-key authority, not a
      // relaxation that lets missing/invalid/old-key evidence initiate a swap.
      auto valid = signed_topology(sim, 18, clique(18, 18, 23), 1, 1, mode < 6 ? &replacement : nullptr);
      inject_signed_lsa(sim, 1, valid); sim.clock += 160; sim.at(1).loop();
      admission_claim(sim);
      CHECK(sim.at(1).neighbours(IP) != stable);
    }
  }
  {
    Sim sim; admission_setup(sim);
    admission_claim(sim, 18, false); sim.clock += 2010; sim.at(1).loop();
    auto stable = sim.at(1).neighbours(IP);
    CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(18, ROLE_REVOKED, 2, sim.at(18).public_key()))) == Install::OK);
    for (NodeId id = 19; id <= 23; ++id) admission_claim(sim, id);
    CHECK(sim.at(1).neighbours(IP) == stable);  // Authority loss is not a retry token.
  }
  std::puts("PASS admission_authority");
}
static void scenario_cert_db_roles() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId n : {1, 2, 3}) sim.add(n, {ip}, {});
  CertTable certs;
  LsaDb db;
  for (NodeId n : {2, 3}) {
    CHECK(certs.accept(sim.crypto, sim.anchor, *sim.at(n).certs().find(n)) == Accept::NEW);
    CHECK(db.accept(sim.crypto, certs, signed_topology(sim, n, n == 2 ? std::vector<NodeId>{1, 3}
                                                                                : std::vector<NodeId>{2}), 1000) == Accept::NEW);
  }
  auto self = signed_topology(sim, 1, {2});
  CHECK(find_route(compute_routes(self, db), 3));
  auto withdrawn = sim.sign_cert(2, 0, 2, sim.at(2).public_key());
  CHECK(certs.accept(sim.crypto, sim.anchor, withdrawn) == Accept::NEW);
  db.expire(certs, 1001, 950000);
  CHECK(!find_route(compute_routes(self, db), 3));
  CHECK(!db.find(2));
  std::puts("PASS cert_db_roles");
}
static void scenario_cert_db_rotation() {
  Sim sim;
  sim.add(2, {scope(IP, LinkType::IP, 508, 1)}, {});
  CertTable certs;
  LsaDb db;
  CHECK(certs.accept(sim.crypto, sim.anchor, *sim.at(2).certs().find(2)) == Accept::NEW);
  auto old = signed_topology(sim, 2, {1}, 100, 500);
  CHECK(db.accept(sim.crypto, certs, old, 1000) == Accept::NEW);
  auto renewal = sim.sign_cert(2, ROLE_RELAY, 2, sim.at(2).public_key());
  CHECK(certs.accept(sim.crypto, sim.anchor, renewal) == Accept::NEW);
  db.expire(certs, 1001, 950000);
  CHECK(db.find(2) && db.precheck(certs, old, 1001) == Accept::SAME);
  PrivateKey seed{}; PublicKey key{};
  CHECK(sim.crypto.generate(seed) && sim.crypto.public_key(seed, key));
  CHECK(certs.accept(sim.crypto, sim.anchor, sim.sign_cert(2, ROLE_RELAY, 3, key)) == Accept::NEW);
  CHECK(db.precheck(certs, old, 1002) == Accept::NEW);
  CHECK(db.accept(sim.crypto, certs, old, 1002) == Accept::INVALID);
  auto fresh = signed_topology(sim, 2, {1}, 1, 1, &seed);
  CHECK(db.accept(sim.crypto, certs, fresh, 1003) == Accept::NEW);
  CHECK(db.find(2)->boot == 1 && db.find(2)->counter == 1);
  CHECK(db.accept(sim.crypto, certs, old, 1004) == Accept::INVALID);
  CHECK(db.find(2)->boot == 1 && db.entries().size() == 1);
  std::printf("RAM LsaDb::Entry=%zu Node=%zu max_entries=%zu\n", sizeof(LsaDb::Entry), sizeof(Node), MAX_NODES);
  std::puts("PASS cert_db_rotation");
}
static void cert_chain(Sim &sim) {
  auto ip = scope(IP, LinkType::IP, 508, 1), ip2 = scope(IP2, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  sim.add(2, {ip, ip2}, {topic(1, "binary_sensor.wall_switch"), topic(2, "light.bulb_a", true),
                        topic(3, "light.bulb_b", true)});
  sim.add(3, {ip2}, {});
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto r = rule("switch-on", "switch_on", {}, {trig("press", "binary_sensor.wall_switch", "on")},
                {sym("binary_sensor.wall_switch", 2, 1, ACCESS_READ), sym("light.bulb_a", 2, 2, ACCESS_COMMAND),
                 sym("light.bulb_b", 2, 3, ACCESS_COMMAND)});
  auto bundle = sim.bundle(1, {r});
  for (NodeId n : {1, 2, 3}) CHECK(sim.at(n).install_bundle(bundle) == Install::OK);
  sim.run(10000);
  CHECK(sim.at(1).rules()[0].elected == 2);
}
static void scenario_cert_node_roles() {
  Sim sim;
  cert_chain(sim);
  auto old = *sim.at(1).lsas().find(2);
  auto cert = sim.sign_cert(2, 0, 2, sim.at(2).public_key());
  // Certificate-only delivery: no replacement LSA or loop/tick.
  CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::OK);
  CHECK(!find_route(sim.at(1).routes(), 3));
  CHECK(sim.at(1).rules()[0].elected != 2);
  CHECK(std::find(sim.at(1).keepers().begin(), sim.at(1).keepers().end(), 2) == sim.at(1).keepers().end());
  inject_signed_lsa(sim, 1, old);
  sim.at(1).loop();
  CHECK(!find_route(sim.at(1).routes(), 3));
  std::puts("PASS cert_node_roles");
}
static void scenario_cert_own_roles() {
  Sim sim;
  cert_chain(sim);
  auto before = sim.at(2).counters().forwarded;
  inject_topology_packet(sim, 2, 1, PacketType::SECURE, {}, IP, 3);
  CHECK(sim.at(2).counters().forwarded == before + 1);
  auto cert = sim.sign_cert(2, 0, 2, sim.at(2).public_key());
  inject_topology_packet(sim, 2, 1, PacketType::CERT, encode_cert(cert));
  CHECK(!sim.at(2).relay() && sim.at(2).roles() == 0);
  CHECK(sim.at(2).certs().find(2)->generation == 2);
  CHECK(sim.at(2).rules()[0].elected != 2);
  before = sim.at(2).counters().transit_refused;
  inject_topology_packet(sim, 2, 1, PacketType::SECURE, {}, IP, 3);
  inject_topology_packet(sim, 2, 1, PacketType::PUB, {1, 3}, IP, BROADCAST);
  CHECK(sim.at(2).counters().transit_refused == before + 2);
  CHECK(!sim.at(2).fault());
  sim.reboot(2);
  CHECK(!sim.at(2).fault() && sim.at(2).roles() == 0 && !sim.at(2).relay());
  CHECK(sim.at(2).certs().find(2)->generation == 2);
  std::puts("PASS cert_own_roles");
}
static void scenario_cert_node_rotation() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId n : {1, 2}) sim.add(n, {ip}, {});
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto old = signed_topology(sim, 2, {1}, 100, 500);
  inject_signed_lsa(sim, 1, old);
  sim.clock += 200; sim.at(1).loop();
  CHECK(sim.at(1).lsas().find(2)->boot == 100);
  inject_signed_lsa(sim, 1, signed_topology(sim, 2, {1}, 101, 501));
  PrivateKey seed{}; PublicKey key{};
  CHECK(sim.crypto.generate(seed) && sim.crypto.public_key(seed, key));
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(2, ROLE_RELAY, 2, key))) == Install::OK);
  CHECK(!sim.at(1).lsas().find(2) && !find_route(sim.at(1).routes(), 2));
  auto fresh = signed_topology(sim, 2, {1}, 1, 1, &seed);
  inject_signed_lsa(sim, 1, fresh);
  sim.clock += 200; sim.at(1).loop();
  CHECK(sim.at(1).lsas().find(2) && sim.at(1).lsas().find(2)->boot == 1);
  inject_signed_lsa(sim, 1, old);
  sim.clock += 200; sim.at(1).loop();
  CHECK(sim.at(1).lsas().find(2)->boot == 1);
  inject_signed_lsa(sim, 1, fresh);
  CHECK(sim.at(1).lsas().find(2)->boot == 1);
  std::puts("PASS cert_node_rotation");
}
// Construct a real legacy pair envelope, independently of Node's key cache.
static void inject_pair_request(Sim &sim, const PrivateKey &seed, uint32_t sender_boot,
                                std::vector<uint8_t> plain = {uint8_t(Inner::CAT_REQ)}) {
  static uint32_t ident = 3000000;
  ++ident;
  SymmetricKey shared{};
  CHECK(sim.crypto.ecdh(seed, sim.at(1).public_key(), shared));
  const uint8_t salt[] = {'e', 'd', 'g', 'e', '-', 'n', 'e', 't', ' ', 'p', 'a', 'i', 'r', ' ', 'v', '1'};
  const uint8_t info[] = {'E', 'N', 'K', '1', 1, 2};
  auto key = sim.crypto.hkdf(salt, sizeof(salt), shared.data(), shared.size(), info);
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(PacketType::SECURE), MAX_HOPS, 2, 1, 1,
                              uint8_t(ident >> 24), uint8_t(ident >> 16), uint8_t(ident >> 8), uint8_t(ident)};
  std::vector<uint8_t> aad{packet[2], packet[3], 2, 1, packet[8], packet[9], packet[10], packet[11]};
  Writer a(aad); a.u32(sender_boot); a.u32(sim.at(1).boot_count());
  std::array<uint8_t, 12> nonce{};
  CHECK(sim.crypto.random(nonce.data(), nonce.size()));
  Writer w(packet); w.u32(sender_boot); w.u32(sim.at(1).boot_count()); w.bytes(nonce);
  auto offset = packet.size(); packet.resize(offset + plain.size() + 16);
  CHECK(sim.crypto.seal(key, nonce.data(), aad.data(), aad.size(), plain.data(), plain.size(), packet.data() + offset));
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t fragment = uint16_t(ident);
  CHECK(frame_link(IP, 2, 508, fragment, packet, datagrams));
  for (auto &d : datagrams) sim.at(1).receive(IP, d.data(), d.size());
}
static void scenario_cert_session() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId n : {1, 2}) sim.add(n, {ip}, {});
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  sim.at(1).loop();  // The verified peer has requested its pair key.
  auto old_seed = identity_seed(sim, 2);
  auto delivered = sim.at(1).counters().delivered;
  inject_pair_request(sim, old_seed, 100);
  CHECK(sim.at(1).counters().delivered == delivered + 1);
  PrivateKey seed{}; PublicKey key{};
  CHECK(sim.crypto.generate(seed) && sim.crypto.public_key(seed, key));
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(2, ROLE_RELAY, 2, key))) == Install::OK);
  inject_signed_lsa(sim, 1, signed_topology(sim, 2, {1}, 1, 1, &seed));
  sim.clock += 200; sim.at(1).loop();
  delivered = sim.at(1).counters().delivered;
  inject_pair_request(sim, old_seed, 100);
  CHECK(sim.at(1).counters().delivered == delivered);
  inject_pair_request(sim, seed, 1);
  CHECK(sim.at(1).counters().delivered == delivered + 1);
  std::puts("PASS cert_session");
}
static void scenario_cert_gateway() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  auto foreign = topic(1, "light.zigbee_bulb", true); foreign.foreign = true;
  sim.add(3, {ip}, {foreign}, ROLE_RELAY | ROLE_GATEWAY);
  sim.at(3).set_hosted({{9, 1, 1}});
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  deploy(sim, 2, 1, {rule("switch-on", "switch_on", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
                        {sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ), sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                         sym("light.bulb_b", 9, 1, ACCESS_COMMAND, TopicKind::STATE, "light.zigbee_bulb")})});
  CHECK(sim.until([&] { return subscribed(sim) && lease_rules(sim, 3, 2) == 1; }, 30000));
  auto withdrawn = sim.sign_cert(3, ROLE_RELAY, 2, sim.at(3).public_key());
  // Observer-only gateway withdrawal immediately unarms the mapped rule.
  CHECK(sim.at(2).rules()[0].armed);
  CHECK(sim.at(2).install_cert(encode_cert(withdrawn)) == Install::OK);
  CHECK(!sim.at(2).rules()[0].armed);
  // Own certificate-only delivery must revoke actual foreign-topic leases,
  // not just the topology observer's cached claim.
  inject_topology_packet(sim, 3, 1, PacketType::CERT, encode_cert(withdrawn));
  CHECK(sim.at(3).roles() == ROLE_RELAY && sim.at(3).leases().empty());
  sim.reboot(3);
  CHECK(!sim.at(3).fault() && sim.at(3).roles() == ROLE_RELAY);
  std::puts("PASS cert_gateway");
}
static void scenario_cert_negative() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId n : {1, 2}) sim.add(n, {ip}, {});
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto old = *sim.at(1).lsas().find(2);
  auto count = sim.at(1).lsas().entries().size();
  auto cert = sim.sign_cert(2, ROLE_RELAY, 2, sim.at(2).public_key());
  CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::OK);
  CHECK(sim.at(1).lsas().find(2) && sim.at(1).lsas().find(2)->signature == old.signature);
  CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::DUPLICATE);
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(2, 0, 2, sim.at(2).public_key()))) == Install::CONFLICT);
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(2, 0, 1, sim.at(2).public_key()))) == Install::STALE);
  auto bad = sim.sign_cert(2, 0, 3, sim.at(2).public_key()); bad.signature[0] ^= 1;
  CHECK(sim.at(1).install_cert(encode_cert(bad)) == Install::INVALID);
  CHECK(sim.at(1).lsas().entries().size() == count && sim.at(1).lsas().find(2)->signature == old.signature);
  CHECK(find_route(sim.at(1).routes(), 2));
  for (NodeId n = 3; n <= MAX_NODES; ++n)
    CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(n, ROLE_RELAY, 1, sim.at(2).public_key()))) == Install::OK);
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(MAX_NODES + 1, ROLE_RELAY, 1,
                                                       sim.at(2).public_key()))) == Install::FULL);
  CHECK(sim.at(1).certs().size() == MAX_NODES && sim.at(1).lsas().find(2)->signature == old.signature);
  CHECK(find_route(sim.at(1).routes(), 2));
  PrivateKey seed{}; PublicKey key{};
  CHECK(sim.crypto.generate(seed) && sim.crypto.public_key(seed, key));
  auto credentials = sim.nodes[1]->store.records.at("credentials");
  inject_topology_packet(sim, 1, 2, PacketType::CERT, encode_cert(sim.sign_cert(1, ROLE_RELAY, 2, key)));
  CHECK(!sim.at(1).configured() && !sim.at(1).relay());
  CHECK(sim.nodes[1]->store.records.at("credentials") != credentials);
  credentials = sim.nodes[1]->store.records.at("credentials");
  auto withdrawn = sim.sign_cert(1, 0, 3, sim.at(1).public_key());
  sim.nodes[1]->store.fail_writes = true;
  CHECK(sim.at(1).install_credentials(sim.anchor, encode_cert(withdrawn)) == Install::STORAGE_FAILED);
  CHECK(sim.at(1).fault());
  CHECK(sim.nodes[1]->store.records.at("credentials") == credentials);
  std::puts("PASS cert_negative");
}

static void scenario_sync_churn() {
  for (bool churn : {false, true}) {
    Sim sim;
    auto ip = scope(IP, LinkType::IP, 508, 1);
    sim.add(1, {ip}, {});
    sim.add(2, {ip}, {}, ROLE_RELAY | ROLE_GATEWAY);
    sim.run(10000);
    CHECK(converged(sim));
    sim.cut.insert({1, 3});  // Node 3 hears node 1 only through node 2.
    sim.add(3, {ip}, {});
    CHECK(sim.at(3).install_cert(encode_cert(*sim.at(2).certs().find(2))) == Install::OK);
    CHECK(!sim.at(3).certs().find(1) && !sim.at(3).lsas().find(1));
    auto start = sim.clock;
    uint64_t recovered = 0;
    for (unsigned second = 0; second < 120; ++second) {
      if (churn && second % 2 == 0)
        sim.at(2).set_hosted(second % 4 ? Vec<Hosted>{{30, 1, 1}} : Vec<Hosted>{});
      sim.run(1000);
      if (!recovered && sim.at(3).certs().find(1) && sim.at(3).lsas().find(1)) recovered = sim.clock - start;
      // The quiet baseline repairs within 20 s; unrelated churn must not push
      // catch-up past the 48 s eligibility deadline plus discovery/service slack.
      if (second == (churn ? 59u : 19u)) CHECK(recovered);
    }
    CHECK(converged(sim));
    // Two minutes of changes spent node 2's LSA budget: the last one may wait
    // up to lsa_sustained.
    CHECK(sim.until([&] { return sim.at(3).lsas().find(2) && sim.at(3).lsas().find(2)->hosted == sim.at(2).hosted(); },
                    sim.at(2).config().timing.lsa_sustained + 2000));
    std::printf("  churn=%d: missing certificate/LSA recovered in %llums\n", churn,
                (unsigned long long) recovered);
  }
  std::puts("PASS sync_churn");
}

// HELLO arrival order must not choose the recipient of the shared bootstrap
// budget. These two stationary mismatches always arrive 2 then 3, and both
// list us first (rank zero); neither may monopolise the rotating provisional
// slot. R01 replaced the whole-database push with one receiver-driven
// conversation, so an unknown neighbour gets one direct bootstrap request per
// slot: no record body, no fragmentation, one recipient at a time.
static void scenario_sync_fairness() {
  Sim sim;
  sim.add(1, {scope(IP, LinkType::IP, 508, 1)}, {});
  sim.air.clear();
  auto start = sim.clock;
  auto interval = 2 * sim.at(1).config().timing.retry;  // Bootstrap retry cadence.
  uint64_t last_sync = 0;
  unsigned sync2 = 0, sync3 = 0;
  for (uint64_t elapsed = 0; elapsed <= 60000; elapsed += 10) {
    if (elapsed % 2000 == 0) {
      inject_hello(sim, 1, Hello{2, 1, true, IP, 0, 0, {1}});
      inject_hello(sim, 1, Hello{3, 1, true, IP, 0, 0, {1}});
    }
    sim.at(1).loop();
    NodeId recipient = 0;
    unsigned packets = 0;
    for (auto &d : sim.air) {
      if (d.to != 2 && d.to != 3) continue;
      CHECK(!recipient || recipient == d.to);  // At most one recipient per slot.
      recipient = d.to;
      CHECK(d.data.size() > 8 && !d.data[4]);  // No fragmentation at MTU 508.
      CHECK(d.data[8] == uint8_t(PacketType::BOOTSTRAP));
      ++packets;
    }
    if (recipient) {
      CHECK(packets == 1);  // One bootstrap request; the donor answers.
      CHECK(!last_sync || sim.clock - last_sync >= interval);
      last_sync = sim.clock;
      if (recipient == 2) ++sync2;
      else ++sync3;
      CHECK(sync2 <= sync3 + 1 && sync3 <= sync2 + 1);
    }
    sim.air.clear();
    sim.clock += 10;
  }
  CHECK(sync2 >= 4 && sync3 >= 4);
  CHECK(sync2 + sync3 <= 1 + (sim.clock - start) / interval);
  std::printf("  stationary mismatches: syncs to2=%u to3=%u\n", sync2, sync3);
  std::puts("PASS sync_fairness");
}

// A high HELLO rank and a continuously nonempty verification queue must not
// make a mismatch ineligible forever. R01 makes the donor answer, so the
// deadline request is one direct bootstrap control: it carries no record body,
// and the newer LSAs still waiting for their checks never ride along. Its
// retries stay on the bounded bootstrap cadence.
static void scenario_sync_backlog() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  std::array<PrivateKey, 2> keys{};
  for (size_t i = 0; i < keys.size(); ++i) {
    PublicKey public_key{};
    CHECK(sim.crypto.generate(keys[i]) && sim.crypto.public_key(keys[i], public_key));
    auto cert = sim.sign_cert(NodeId(4 + i), ROLE_RELAY, 1, public_key);
    CHECK(sim.at(1).install_cert(encode_cert(cert)) == Install::OK);
  }
  Hello hello{2, 1, true, IP, 0, 0, {}};
  for (NodeId id = 3; id < 3 + MAX_NEIGHBOURS - 1; ++id) hello.heard.push_back(id);
  hello.heard.push_back(1);  // Rank 31: the uncapped initial stagger is 62 s.
  sim.air.clear();
  auto start = sim.clock;
  auto deadline = 8 * sim.at(1).config().timing.sync_interval;
  uint64_t first_sync = 0;
  uint64_t last = 0;
  unsigned syncs = 0;
  for (uint64_t elapsed = 0; elapsed <= 60000; elapsed += 10) {
    if (elapsed % 100 == 0) {
      // Two valid updates arrive per 100 ms; only one can be verified per
      // 150 ms. Supersession bounds the queue, but it never drains.
      for (size_t i = 0; i < keys.size(); ++i) {
        Lsa lsa;
        lsa.node = NodeId(4 + i); lsa.boot = 1; lsa.counter = uint32_t(elapsed / 100 + 1); lsa.relay = true;
        lsa.scopes.push_back({ip, {}});
        std::vector<uint8_t> body;
        CHECK(encode_lsa_body(lsa, body) && sim.crypto.sign(keys[i], body.data(), body.size(), lsa.signature));
        std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(PacketType::LSA), MAX_HOPS, lsa.node,
                                    BROADCAST, BROADCAST, 0, 0, uint8_t(lsa.counter >> 8), uint8_t(lsa.counter)};
        body.clear();
        CHECK(encode_lsa(lsa, body));
        packet.insert(packet.end(), body.begin(), body.end());
        Vec<std::vector<uint8_t>> datagrams;
        uint16_t fragment = 0;
        CHECK(frame_link(IP, lsa.node, 508, fragment, packet, datagrams));
        for (auto &d : datagrams) sim.at(1).receive(IP, d.data(), d.size());
      }
    }
    if (elapsed % 2000 == 0) inject_hello(sim, 1, hello);
    sim.at(1).loop();
    bool synced = false;
    for (auto &d : sim.air) {
      // A sync originates here (packet source at link byte 5 + packet byte 5);
      // ordinary forwarding of node 4/5's floods is not a sync budget slot.
      if (d.to != 2 || d.data.size() <= 10 || d.data[10] != 1) continue;
      constexpr size_t BODY_AT = 5 + PACKET_HEADER;
      // Node 2 has no certificate here: the only progress is one direct
      // bootstrap request for its own record, with no payload and no fragments.
      CHECK(d.data[8] == uint8_t(PacketType::BOOTSTRAP) && !d.data[4]);
      CHECK(d.data.size() == BODY_AT + 1 + 1 + 4 + 4 + 12);
      CHECK(d.data[BODY_AT] == 0);  // Request, not a reply carrying record bytes.
      CHECK(d.data[BODY_AT + 1] == 0);  // Kind CERT: its signed certificate first.
      if (!last) {
        Reader boots(d.data.data() + BODY_AT + 2, 8);
        CHECK(boots.u32() == 1 && boots.u32() == 1);  // This boot, the HELLO's boot.
      }
      CHECK(!last || sim.clock - last >= 2 * sim.at(1).config().timing.retry);
      last = sim.clock;
      synced = true;
    }
    if (synced) {
      if (!syncs++) first_sync = sim.clock - start;
      CHECK(first_sync >= deadline && first_sync <= deadline + 10);
    }
    sim.air.clear();
    sim.clock += 10;
  }
  // One rotating provisional slot, on its retry cadence, before and after the
  // deadline; the backlog bounds supersession but never starves or fattens it.
  CHECK(syncs >= 1 && syncs <= 1 + (sim.clock - start) / (2 * sim.at(1).config().timing.retry));
  CHECK(sim.at(1).counters().lsas_superseded > 0);
  CHECK(sim.at(1).lsas().find(4) && sim.at(1).lsas().find(5));
  std::printf("  continuous verification backlog: first sync in %llums\n", (unsigned long long) first_sync);
  std::puts("PASS sync_backlog");
}

// One WiFi network of always-powered nodes (the house has 20): nodes that
// vanish past `hold` and return, a reboot and a lossy minute must not turn into
// a resync storm. Every re-established adjacency used to push the whole
// database (all certificates and LSAs) at once, and every summary mismatch
// again each sync interval, from every neighbour together: a disturbance cost
// ~12x the steady traffic and, on a congested channel, fed itself. With the
// default 16-entry table, 17 nodes is the most one link holds as a full mesh;
// 20 need the 32-entry table, where a 16-entry one leaves nodes outside.
// A node whose LSA content keeps changing (here every second) sends lsa_burst
// changed LSAs at lsa_min_interval, then one per lsa_sustained; a quiet spell
// refills the budget. Refresh LSAs are never held back.
static void scenario_lsa_budget() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId id : {1, 2}) sim.add(id, {ip}, {topic(1, "light.bulb", true)});
  CHECK(sim.until([&] { return converged(sim); }, 20000));
  sim.run(120000);  // Spend nothing, refill whatever boot spent.
  auto counter = [&] { return sim.at(2).lsas().find(1)->counter; };
  auto flap = [&](uint64_t ms) {
    auto start = counter();
    for (uint64_t t = 0; t < ms; t += 1000) { sim.at(1).set_downgraded(t / 1000 % 2 == 0); sim.run(1000); }
    sim.at(1).set_downgraded(false);
    return counter() - start;
  };
  auto &timing = sim.at(1).config().timing;
  auto burst = flap(12000);
  CHECK(burst + 1 >= timing.lsa_burst && burst <= timing.lsa_burst);
  auto sustained = flap(160000);
  std::printf("  burst %u in 12 s, then %u in 160 s\n", unsigned(burst), unsigned(sustained));
  CHECK(sustained >= 9 && sustained <= 11);
  sim.run(timing.lsa_sustained * timing.lsa_burst + 2000);
  CHECK(flap(12000) + 1 >= timing.lsa_burst);
  std::puts("PASS lsa_budget");
}

static void scenario_storm(NodeId count, uint8_t table) {
  Sim sim;
  sim.neighbours = table;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId id = 1; id <= count; ++id) sim.add(id, {ip}, {topic(1, "light.bulb", true)});
  CHECK(sim.until([&] { return converged(sim); }, 120000));
  sim.run(60000);
  auto window = [&](uint64_t ms) {
    auto before = sim.sent_by_scope[IP];
    auto lsa = sim.sent_by_type[uint8_t(PacketType::LSA)], cert = sim.sent_by_type[uint8_t(PacketType::CERT)];
    uint64_t peak = 0;
    for (uint64_t t = 0; t < ms; t += 1000) {
      auto start = sim.sent_by_scope[IP];
      sim.run(1000);
      peak = std::max(peak, sim.sent_by_scope[IP] - start);
    }
    std::printf("  %llus: %.1f datagrams/s, peak 1s %llu, lsa %llu cert %llu\n",
                (unsigned long long) (ms / 1000), double(sim.sent_by_scope[IP] - before) * 1000 / double(ms),
                (unsigned long long) peak,
                (unsigned long long) (sim.sent_by_type[uint8_t(PacketType::LSA)] - lsa),
                (unsigned long long) (sim.sent_by_type[uint8_t(PacketType::CERT)] - cert));
    // A low 30-second average must not hide a short resync storm. These are
    // fixed one-second windows, not radio airtime or an instantaneous rate.
    CHECK(peak <= uint64_t(count) * 10);
    return double(sim.sent_by_scope[IP] - before) * 1000 / double(ms);
  };
  double steady = window(60000);
  // Three nodes lose power past `hold` on a channel losing 20 %; they return
  // and another node reboots.
  for (NodeId id : {5, 9, 13}) sim.nodes.at(id)->up = false;
  sim.loss[IP] = 0.2;
  double down = window(20000);
  for (NodeId id : {5, 9, 13}) sim.nodes.at(id)->up = true;
  sim.reboot(17);
  double back = window(30000);
  sim.loss[IP] = 0;
  CHECK(sim.until([&] { return converged(sim); }, 60000));
  double after = window(60000);
  std::printf("%d nodes, table %d: steady %.1f down %.1f back %.1f after %.1f datagrams/s\n", count, table, steady,
              down, back, after);
  CHECK(back < 6 * steady && after < 1.5 * steady);
  // Every database agrees again: each node holds the same LSA of every other.
  for (NodeId other = 1; other <= count; ++other) {
    auto *reference = sim.at(other == 1 ? 2 : 1).lsas().find(other);
    CHECK(reference);
    for (NodeId id = 1; id <= count; ++id) {
      auto *lsa = id == other ? nullptr : sim.at(id).lsas().find(other);
      CHECK(id == other || (lsa && lsa->version() == reference->version()));
    }
  }
  std::puts("PASS storm");
}

// The whole house on one AP loses power: every node reboots at once on a lossy
// channel, with more nodes than neighbour-table entries (2026-10-27 storms came
// from topology churn like this), at the MAX_NODES limit. One more node never
// converges: the cap on held certificates/LSAs/routes, which HA enrolment must respect.
// Traffic must settle back to steady state.
static void scenario_blackout(NodeId count) {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  for (NodeId id = 1; id <= count; ++id) sim.add(id, {ip}, {topic(1, "light.bulb", true)});
  const auto boot_at = sim.clock;
  CHECK(sim.until([&] { return converged(sim); }, 180000));
  auto rate = [&](uint64_t ms, uint64_t &peak) {
    auto before = sim.sent_by_scope[IP];
    peak = 0;
    for (uint64_t t = 0; t < ms; t += 1000) {
      auto start = sim.sent_by_scope[IP];
      sim.run(1000);
      peak = std::max(peak, sim.sent_by_scope[IP] - start);
    }
    return double(sim.sent_by_scope[IP] - before) * 1000 / double(ms);
  };
  // Nodes that booted together cross their power-of-two uptime buckets together
  // and flood a synchronized LSA refresh. Measure a quiet minute after that
  // burst has drained, and separately a bucket-aligned minute to compare the
  // post-blackout minute on equal terms. The quiet window is the strict
  // denominator: a bucket update must never be able to hide a regression.
  auto elapsed = [&] { return sim.clock - boot_at; };
  uint64_t next_bucket = 60000;
  while (boot_at + next_bucket < sim.clock + 1000) next_bucket *= 2;
  if (elapsed() < next_bucket + 30000) sim.run(boot_at + next_bucket + 30000 - sim.clock);
  uint64_t quiet_peak = 0, aligned_peak = 0, back_peak = 0, after_peak = 0;
  double quiet = rate(60000, quiet_peak);
  uint64_t aligned_start = boot_at + 2 * next_bucket - 30000;
  if (sim.clock < aligned_start) sim.run(aligned_start - sim.clock);
  double aligned = rate(60000, aligned_peak);
  const auto reboot_at = sim.clock;
  sim.loss[IP] = 0.1;
  for (NodeId id = 1; id <= count; ++id) sim.reboot(id);
  double back = rate(60000, back_peak);
  uint64_t start = sim.clock;
  bool settled = sim.until([&] { return converged(sim); }, 300000);
  uint64_t converge_ms = sim.clock - start;
  sim.loss[IP] = 0;
  // After the recovery minute, compare a minute that contains the same single
  // uptime-bucket refresh the steady sample had.
  uint64_t after_start = reboot_at + 120000 - 30000;
  if (sim.clock < after_start) sim.run(after_start - sim.clock);
  double after = rate(60000, after_peak);
  std::printf("%d nodes blackout: quiet %.1f (peak %llu) aligned %.1f (peak %llu) back %.1f (peak %llu) converged %s +%llus after %.1f (peak %llu) datagrams/s\n",
              count, quiet, (unsigned long long) quiet_peak, aligned, (unsigned long long) aligned_peak,
              back, (unsigned long long) back_peak, settled ? "yes" : "NO",
              (unsigned long long) (converge_ms / 1000), after, (unsigned long long) after_peak);
  CHECK(settled);
  // Strict baseline and absolute caps, independent of any bucket alignment.
  CHECK(quiet < uint64_t(count));
  CHECK(quiet_peak <= uint64_t(count) * 3);
  // One-second peaks reach ~30-40 datagrams per node while every node resyncs;
  // the sustained rate must stay bounded (no storm).
  CHECK(back < uint64_t(count) * 5);
  CHECK(back_peak <= uint64_t(count) * 50);
  CHECK(after < uint64_t(count) * 1.5);
  // And the like-for-like bucket-aligned comparison: recovery and post-recovery
  // rates must stay within the original 4x / 1.5x bounds.
  CHECK(back < 4 * aligned && after < 1.5 * aligned);
  std::puts("PASS blackout");
}

// R2 maintained signed regressions; no private probe dependency.
// One ordered SUB (grant version 1) from node 2 to node 1, carrying the rule
// digest and the session hash bound to both enrollment keys and the anchor.
// The publisher's receipt carries the grant token a CMD2 must present; the
// fixture owns the executor identity, so it opens the same pairwise frame the
// node did and reads the token. A missing pair key at the publisher drops the
// first receipt, so the identical request is repeated until one is captured.
static uint64_t subscribe_ordered(Sim &sim, const PrivateKey &seed, const RuleDigest &digest,
                                  uint64_t revision) {
  std::array<uint8_t, 3 * PUBLIC_KEY> context{};
  auto field = std::copy(sim.anchor.begin(), sim.anchor.end(), context.begin());
  auto executor_key = sim.at(2).public_key();
  field = std::copy(executor_key.begin(), executor_key.end(), field);
  auto publisher_key = sim.at(1).public_key();
  std::copy(publisher_key.begin(), publisher_key.end(), field);
  auto session = sim.crypto.sha256(context.data(), context.size());
  std::vector<uint8_t> sub{uint8_t(Inner::SUB)};
  Writer sw(sub);
  sw.u32(1); sw.u8(1); sw.bytes(digest);
  sw.u8(1);  // SUB_GRANT_VERSION
  sw.u64(revision);
  std::array<uint8_t, 16> nonce{};
  CHECK(sim.crypto.random(nonce.data(), nonce.size()));
  sw.bytes(nonce); sw.bytes(session);
  // The pair key is derived on demand from node 2's signed certificate.
  SymmetricKey shared{};
  CHECK(sim.crypto.ecdh(seed, publisher_key, shared));
  const uint8_t salt[] = {'e', 'd', 'g', 'e', '-', 'n', 'e', 't', ' ', 'p', 'a', 'i', 'r', ' ', 'v', '1'};
  const uint8_t info[] = {'E', 'N', 'K', '1', 1, 2};
  auto key = sim.crypto.hkdf(salt, sizeof(salt), shared.data(), shared.size(), info);
  auto boot = sim.at(2).boot_count();
  for (int attempt = 0; attempt < 20; ++attempt) {
    sim.air.clear();
    inject_pair_request(sim, seed, boot, sub);
    sim.at(1).loop();
    for (auto &d : sim.air) {
      if (d.from != 1 || d.to != 2 || d.data.size() < 37 + 17 || d.data[8] != uint8_t(PacketType::SECURE))
        continue;
      std::vector<uint8_t> aad{d.data[7], d.data[8], d.data[10], d.data[11],
                               d.data[13], d.data[14], d.data[15], d.data[16]};
      Writer aw(aad);
      aw.u32(boot); aw.u32(sim.at(1).boot_count());
      std::vector<uint8_t> plain(d.data.size() - 37);
      if (!sim.crypto.open(key, d.data.data() + 25, aad.data(), aad.size(), d.data.data() + 37,
                           plain.size(), plain.data()) || plain.empty() ||
          plain[0] != uint8_t(Inner::SUB_ACK))
        continue;
      Reader r(plain.data() + 1, plain.size() - 1);
      r.u32(); r.u8(); r.u8(); r.u32(); r.u64(); r.bytes<16>(); r.bytes<32>();
      auto token = r.u64();
      if (r.good()) return token;
    }
  }
  CHECK(false);
  return 0;
}
static void scenario_lease_role(bool explicit_leaf = false, bool renewal = false) {
  Sim sim; auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(3, {ip}, {}); sim.add(2, {ip}, {});
  sim.add(1, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true),
                    topic(3, "binary_sensor.wall_switch")});
  sim.at(1).set_local(3, "off"); sim.at(1).set_local(1, "off"); sim.at(1).set_local(2, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto r = rule("switch-on", "switch_on", explicit_leaf ? std::vector<NodeId>{2} : std::vector<NodeId>{},
    {trig("press", "binary_sensor.wall_switch", "on")},
    {sym("binary_sensor.wall_switch", 1, 3, ACCESS_READ), sym("light.bulb_a", 1, 1, ACCESS_COMMAND),
     sym("light.bulb_b", 1, 2, ACCESS_COMMAND)});
  deploy(sim, 1, 1, {r}); CHECK(sim.until([&] { return sim.at(1).complete() && sim.at(2).complete(); }, 30000));
  auto raw = Sim::encode_rule(r); auto digest = rule_digest(sim.crypto, raw.data(), raw.size());
  sim.run(2000); auto seed = identity_seed(sim, 2);
  auto token = subscribe_ordered(sim, seed, digest, 1000000);
  CHECK(token && lease_rules(sim, 1, 2) == 1);
  auto rotations = sim.at(1).counters().key_rotations;
  sim.at(1).set_local(3, "on"); CHECK(sim.at(1).pending_events() > 0);
  CHECK(sim.at(1).install_cert(encode_cert(sim.sign_cert(2, renewal ? ROLE_RELAY : 0, 2,
                                                                    sim.at(2).public_key()))) == Install::OK);
  bool allowed = explicit_leaf || renewal;
  CHECK(sim.at(1).counters().key_rotations == rotations + (allowed ? 0 : 1));
  if (!allowed) CHECK(sim.at(1).pending_events() == 0 && sim.at(1).subscribers(3).empty());
  sim.air.clear(); sim.clock += 200; sim.at(1).loop(); sim.air.clear();
  auto before = sim.at(1).counters().commands_applied;
  // CMD2: catalog epoch, rule digest, canonical symbol index, topic, producer
  // sequence, dedupe key, the ACTION permit (the grant token), value and grant
  // token. Symbol 0 is the sorted wall switch, so bulb_a is index 1.
  std::vector<uint8_t> cmd{uint8_t(Inner::CMD2)}; Writer cw(cmd);
  cw.u32(1); cw.bytes(digest); cw.u8(1); cw.u8(1);
  cw.u64((uint64_t(1) << 32) | 999); cw.u64(999991); cw.u64(token);
  cw.text("on", MAX_VALUE); cw.u64(token);
  inject_pair_request(sim, seed, 1, cmd);
  CHECK(sim.at(1).counters().commands_applied == before + (allowed ? 1 : 0));
  CHECK(lease_rules(sim, 1, 2) == (allowed ? 1 : 0));
  std::puts("PASS current-role encrypted CMD2/read grant; explicit leaf/renewal controls");
}
static void scenario_input_delay(bool change, bool replace = false, bool extended = false) {
  Sim sim; auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)});
  sim.at(1).set_local(1, "off"); sim.at(2).set_local(1, "on"); sim.at(2).set_local(2, "on");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto r = rule("delay-off", "delay_off", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
    {sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ), sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
     sym("light.bulb_b", 2, 2, ACCESS_COMMAND)});
  Vec<RuleSpec> rules{r};
  if (extended) {
    auto second = r; second.automation_id = "delay-off-second"; second.image = image("delay_off_second");
    rules.push_back(second);
    auto conditional = r; conditional.automation_id = "delay-condition"; conditional.image = image("delay_condition");
    rules.push_back(conditional);
    auto hold = r; hold.automation_id = "member-hold"; hold.image = image("member_hold");
    hold.triggers[0].hold_ms = 10000; rules.push_back(hold);
  }
  deploy(sim, 2, 1, rules); CHECK(sim.until([&] { return armed(sim, 2, "delay-off"); }, 30000));
  sim.at(1).set_local(1, "on"); sim.run(1000);
  CHECK(sim.at(2).counters().rule_runs == (extended ? 3 : 1) && sim.nodes[2]->platform.commands.empty());
  auto pk = sim.at(1).public_key();
  if (change) { PrivateKey seed{}; CHECK(sim.crypto.generate(seed) && sim.crypto.public_key(seed, pk)); }
  CHECK(sim.at(2).install_cert(encode_cert(sim.sign_cert(1, ROLE_RELAY, 2, pk))) == Install::OK);
  CHECK(sim.at(2).rules()[0].elected == 2 && sim.at(2).rules()[0].running);
  if (replace) { r.version = 2; deploy(sim, 2, 2, {r}); }
  sim.air.clear(); sim.nodes[1]->up = false;
  for (int i = 0; i < 1100; ++i) { sim.clock += 10; sim.at(2).loop(); sim.air.clear(); }
  CHECK(sim.nodes[2]->platform.commands.size() == (replace ? 0 : extended ? 4 : 2));
  if (!replace) CHECK(local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off");
  if (change) { std::string value; CHECK(!sim.at(2).input(1, 1, value)); }
  std::puts("PASS input-only replacement preserves admitted independent OFF");
}
static void scenario_gateway_local(bool flooded) {
  Sim sim; auto ip = scope(IP, LinkType::IP, 508, 1);
  auto a = topic(2, "light.bulb_a", true), b = topic(3, "light.bulb_b", true); a.foreign = b.foreign = true;
  sim.add(3, {ip}, {topic(1, "binary_sensor.wall_switch"), a, b}, ROLE_RELAY | ROLE_GATEWAY);
  sim.at(3).set_local(1, "off"); sim.at(3).set_local(2, "off"); sim.at(3).set_local(3, "off");
  auto r = rule("switch-on", "switch_on", {3}, {trig("press", "binary_sensor.wall_switch", "on")},
    {sym("binary_sensor.wall_switch", 3, 1, ACCESS_READ), sym("light.bulb_a", 3, 2, ACCESS_COMMAND),
     sym("light.bulb_b", 3, 3, ACCESS_COMMAND)});
  deploy(sim, 3, 1, {r}); sim.run(10000); CHECK(armed(sim, 3, "switch-on"));
  auto cert = sim.sign_cert(3, ROLE_RELAY, 2, sim.at(3).public_key());
  if (flooded) inject_topology_packet(sim, 3, 1, PacketType::CERT, encode_cert(cert));
  else CHECK(sim.at(3).install_credentials(sim.anchor, encode_cert(cert)) == Install::OK);
  auto before = sim.at(3).counters().commands_applied;
  sim.at(3).set_local(1, "on"); sim.run(100);
  CHECK(sim.at(3).counters().commands_applied == before);
  std::puts("PASS own GATEWAY loss gates direct local foreign submission");
}
class R2Store : public MemoryStore {
 public:
  size_t writes{0}, fail_at{0}; bool commit_false{false};
  std::string fail_name;
  std::vector<std::pair<std::string, size_t>> trace;
  std::vector<std::map<std::string, std::vector<uint8_t>>> committed;
  bool write(const char *name, const std::vector<uint8_t> &data) override {
    ++writes; trace.push_back({name, data.size()});
    bool fail = writes == fail_at || fail_name == name;
    if (fail && !commit_false) return false;
    records[name] = data;
    committed.push_back(records);
    return !fail;
  }
};
class R2Platform : public Platform {
 public:
  uint64_t clock{1000}; size_t sent{0}, effects{0};
  uint64_t now() override { return clock; }
  bool send(uint8_t, const std::vector<uint8_t> &, NodeId) override { ++sent; return true; }
  void command(uint8_t, const std::string &) override { ++effects; }
};
struct R2Identity {
  Sim signer; R2Store store; R2Platform platform; NodeConfig config; std::unique_ptr<Node> node;
  R2Identity() {
    config.node = 1; config.scopes = {scope(IP, LinkType::IP, 508, 1)};
    config.topics = {topic(1, "light.local", true)}; reboot();
    CHECK(node->install_credentials(signer.anchor, encode_cert(own(1))) == Install::OK);
  }
  Cert own(uint32_t generation, uint8_t roles = ROLE_RELAY) {
    return signer.sign_cert(1, roles, generation, node->public_key());
  }
  void reboot() {
    node = std::make_unique<Node>(platform, store, signer.crypto);
    CHECK(node->configure(config)); node->boot();
  }
  void inject(const Cert &cert, NodeId sender = 2) {
    static uint32_t ident = 900000; ++ident;
    std::vector<uint8_t> p{'E','N',VERSION,uint8_t(PacketType::CERT),MAX_HOPS,sender,BROADCAST,BROADCAST,
      uint8_t(ident >> 24),uint8_t(ident >> 16),uint8_t(ident >> 8),uint8_t(ident)};
    auto b = encode_cert(cert); p.insert(p.end(), b.begin(), b.end());
    Vec<std::vector<uint8_t>> frames; uint16_t seq = uint16_t(ident);
    CHECK(frame_link(IP, sender, 508, seq, p, frames));
    for (auto &d : frames) node->receive(IP, d.data(), d.size());
  }
  Cert replacement(uint32_t generation) {
    PrivateKey seed{}; PublicKey pk{};
    CHECK(signer.crypto.generate(seed) && signer.crypto.public_key(seed, pk));
    return signer.sign_cert(1, ROLE_RELAY, generation, pk);
  }
};
static void scenario_own_suspend() {
  R2Identity f; auto pk = f.node->public_key(); auto boot = f.node->boot_count();
  auto writes = f.store.writes; auto bad = f.replacement(8); bad.signature[0] ^= 1;
  f.inject(bad); f.inject(f.own(1, 0));
  CHECK(f.node->relay() && f.store.writes == writes);
  auto replacement = f.replacement(2); auto sent = f.platform.sent;
  f.inject(replacement, 1);
  CHECK(!f.node->configured() && !f.node->relay() && !f.node->revoked() && !f.node->fault());
  CHECK(f.platform.sent == sent && f.node->public_key() == pk && f.node->boot_count() == boot);
  CHECK(f.store.records["credentials"].size() == 281);
  f.inject(f.own(3)); CHECK(!f.node->configured());
  CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(f.own(3))) != Install::OK);
  f.reboot(); CHECK(!f.node->configured() && !f.node->fault() && f.node->public_key() == pk);
  CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(f.own(4))) == Install::OK);
  f.reboot(); CHECK(f.node->configured() && f.node->relay() && !f.node->fault());
  std::puts("PASS own-ID collision suspension, observation floor and explicit recovery");
}
static std::vector<uint8_t> r2_record(Sim &sim, const char *magic, const std::vector<Cert> &certs) {
  std::vector<uint8_t> out; Writer w(out); w.raw(reinterpret_cast<const uint8_t *>(magic), 4);
  if (!std::memcmp(magic, "ENV1", 4)) w.u8(uint8_t(certs.size()));
  else w.bytes(sim.anchor);
  for (auto &cert : certs) { auto bytes = encode_cert(cert); w.raw(bytes.data(), bytes.size()); }
  auto hash = sim.crypto.sha256(out.data(), out.size()); out.insert(out.end(), hash.begin(), hash.end());
  return out;
}
static void scenario_own_storage(bool reset = true) {
  if (reset) {
  R2Identity f; CHECK(f.node->install_cert(encode_cert(f.own(2, ROLE_REVOKED))) == Install::OK);
  Sim other; auto next = other.sign_cert(1, ROLE_RELAY, 1, f.node->public_key());
  f.store.fail_name = "credentials";
  CHECK(f.node->install_credentials(other.anchor, encode_cert(next)) == Install::STORAGE_FAILED);
  CHECK(f.node->fault()); f.store.fail_name.clear(); f.reboot();
  CHECK(!f.node->fault() && f.node->revoked() && !f.node->relay() && f.node->anchor() == f.signer.anchor);
  } else {
  R2Identity g; auto old = g.own(2, ROLE_REVOKED);
  CHECK(g.node->install_cert(encode_cert(old)) == Install::OK);
  auto env = r2_record(g.signer, "ENV1", {old});
  CHECK(g.node->install_credentials(g.signer.anchor, encode_cert(g.own(3))) == Install::OK);
  g.store.records["revocations"] = env; g.reboot();
  CHECK(!g.node->fault() && !g.node->revoked() && g.node->relay());
  }
  std::puts("PASS reset precommit preserves revocation; stale own ENV permits recovery");
}

static void scenario_own_validation() {
  R2Identity f;
  auto original = f.store.records["credentials"]; CHECK(original.size() == 281);
  CHECK(!std::memcmp(original.data(), "ENK2", 4));
  auto writes = f.store.writes;
  f.inject(f.own(1)); f.inject(f.own(1, 0));
  auto bad = f.own(99); bad.signature[1] ^= 1; f.inject(bad);
  f.platform.clock += 100; f.node->loop(); f.node->set_local(1, "on");
  CHECK(f.store.writes == writes); // No ordinary packet/local/loop write.
  CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(f.own(1))) == Install::DUPLICATE);
  auto pk = f.node->public_key();
  for (int variant = 0; variant < 8; ++variant) {
    auto bytes = original;
    if (variant == 0) bytes.resize(280); // partial/digest fail
    else if (variant == 1) bytes[40] ^= 1; // integrity failure
    else {
      if (variant == 2) bytes[248] = 4; // unknown flags
      if (variant == 3) bytes[248] = 3; // pending+suspended
      if (variant == 4) bytes[248] = 1; // suspended requires strictly greater evidence
      if (variant == 5) bytes[142 + 42] ^= 1; // bad observed signature, valid integrity
      if (variant == 6) bytes[36 + 10] ^= 1; // unowned installed key
      if (variant == 7) bytes[142 + 9] = 0; // invalid generation/signature
      auto h = f.signer.crypto.sha256(bytes.data(), 249);
      std::copy(h.begin(), h.end(), bytes.begin() + 249);
    }
    f.store.records["credentials"] = bytes; f.reboot();
    CHECK(f.node->fault() && !f.node->configured() && f.node->epoch() == 0 && f.node->public_key() == pk);
    CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(f.own(4))) == Install::STORAGE_FAILED);
  }
  f.store.records["credentials"] = original; f.reboot(); CHECK(!f.node->fault());
  f.inject(f.replacement(UINT32_MAX)); CHECK(!f.node->configured() && !f.node->revoked());
  writes = f.store.writes;
  CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(f.own(1))) == Install::STALE);
  f.inject(f.own(2)); CHECK(f.store.writes == writes);
  f.reboot(); CHECK(!f.node->configured() && !f.node->fault());
  // Valid stale own ENV accepted, but invalid or duplicate/remote ENV remains strict.
  for (int variant = 0; variant < 3; ++variant) {
    R2Identity g;
    auto cert = g.own(1, ROLE_REVOKED);
    if (variant == 0) cert.signature[0] ^= 1;
    if (variant == 1) cert = g.signer.sign_cert(2, ROLE_REVOKED, 1, g.node->public_key()), cert.signature[0] ^= 1;
    g.store.records["revocations"] = r2_record(g.signer, "ENV1", variant == 2 ? std::vector<Cert>{cert,cert} : std::vector<Cert>{cert});
    g.reboot(); CHECK(g.node->fault() && !g.node->configured());
  }
  std::printf("PASS bounded ENK2=281 cap320 sizeof(Cert)=%zu sizeof(Node)=%zu strict state/corruption/exhaustion, no packet writes\n", sizeof(Cert), sizeof(Node));
}

static void scenario_own_crashes() {
  // Own transitions: renewal, suspension, inactive signed-floor advance, explicit
  // recovery and real revocation. A false result never claims persisted bytes.
  for (int transition = 0; transition < 5; ++transition) for (bool after : {false, true}) {
    R2Identity f;
    if (transition == 2 || transition == 3) f.inject(f.replacement(2));
    auto old = f.store.records["credentials"], pk = f.store.records["identity"];
    auto candidate = transition == 1 || transition == 2 ? f.replacement(3) :
                     f.own(transition == 0 ? 2 : 3, transition == 4 ? ROLE_REVOKED : ROLE_RELAY);
    auto sent = f.platform.sent;
    f.store.fail_at = f.store.writes + 1; f.store.commit_false = after;
    if (transition == 3)
      CHECK(f.node->install_credentials(f.signer.anchor, encode_cert(candidate)) == Install::STORAGE_FAILED);
    else f.inject(candidate);
    CHECK(f.node->fault() && !f.node->configured() && f.platform.sent == sent);
    CHECK((f.store.records["credentials"] != old) == after);
    f.store.fail_at = 0; f.reboot();
    CHECK(!f.node->fault());
    bool inactive = transition == 2 || (transition == 3 ? !after : (transition == 1 || transition == 4) && after);
    CHECK(f.node->configured() != inactive);
    CHECK(std::equal(pk.begin(), pk.begin() + 36, f.store.records["identity"].begin()));
    f.reboot(); CHECK(!f.node->fault() && f.node->configured() != inactive);
  }
  // ENK1 migration, including a genuine legacy own revocation. No boot may
  // enable authority before the coherent ENK2 write/verified legacy ENV merge.
  for (bool revoked : {false, true}) for (bool after : {false, true}) {
    R2Identity f;
    f.store.records["credentials"] = r2_record(f.signer, "ENK1", {f.own(1)});
    if (revoked) f.store.records["revocations"] = r2_record(f.signer, "ENV1", {f.own(2, ROLE_REVOKED)});
    f.store.fail_at = f.store.writes + 2; f.store.commit_false = after; // ENI2, then migration.
    f.reboot(); CHECK(f.node->fault() && !f.node->configured());
    CHECK(f.store.records["credentials"].size() == (after ? 281 : 174));
    f.store.fail_at = 0; f.reboot();
    CHECK(!f.node->fault() && f.node->revoked() == revoked && f.store.records["credentials"].size() == 281);
    auto writes = f.store.writes; f.reboot(); CHECK(f.store.writes == writes + 1); // ENI2 only.
  }
  // Each reset write: pending switch, rules clear, custody clear, ENV clear,
  // final switch. A01's floor clear adds a write only when a floor exists.
  for (size_t step = 1; step <= 5; ++step) for (bool after : {false, true}) {
    R2Identity f; CHECK(f.node->install_cert(encode_cert(f.own(2, ROLE_REVOKED))) == Install::OK);
    Sim other; auto next = other.sign_cert(1, ROLE_RELAY, 1, f.node->public_key());
    auto old = f.store.records["credentials"];
    f.store.fail_at = f.store.writes + step; f.store.commit_false = after;
    CHECK(f.node->install_credentials(other.anchor, encode_cert(next)) == Install::STORAGE_FAILED);
    CHECK(f.node->fault() && !f.node->configured());
    bool switched = step != 1 || after;
    CHECK((f.store.records["credentials"] != old) == switched);
    f.store.fail_at = 0; f.reboot();
    CHECK(!f.node->fault() && f.node->anchor() == (switched ? other.anchor : f.signer.anchor));
    CHECK(f.node->revoked() != switched && f.node->configured() == switched);
    if (switched) CHECK(f.store.records["rules"].empty() && f.store.records["revocations"].empty());
    f.reboot(); CHECK(!f.node->fault() && f.node->configured() == switched);
  }
  // Abrupt crashes after each successful reset write use captured actual bytes,
  // not the operation return code. A pending boot must retry cleanup first.
  R2Identity f; Sim other; auto next = other.sign_cert(1, ROLE_RELAY, 1, f.node->public_key());
  f.store.committed.clear(); CHECK(f.node->install_credentials(other.anchor, encode_cert(next)) == Install::OK);
  // Pending switch, rules clear, custody clear, ENV clear, final switch.
  auto snapshots = f.store.committed; CHECK(snapshots.size() == 5);
  for (auto &bytes : snapshots) {
    f.store.records = bytes; f.reboot();
    CHECK(!f.node->fault() && f.node->configured() && f.node->anchor() == other.anchor && f.node->epoch() == 0);
    CHECK(f.store.records["rules"].empty() && f.store.records["revocations"].empty());
  }
  std::puts("PASS own atomic transition/migration/reset false-before/false-after and crash matrix");
}

int main(int argc, char **argv) {
  if (argc == 4 && std::string(argv[1]) == "check") return check_bundle(argv[2], argv[3]);
  CHECK(argc == 3);
  image_dir = argv[1];
  std::string name = argv[2];
  if (name == "routing") scenario_routing();
  else if (name == "leaf") scenario_leaf_never_transits();
  else if (name == "security") scenario_forged_hello_and_revocation();
  else if (name == "fragmentation") scenario_fragmentation_under_loss();
  else if (name == "rules") scenario_rules_and_subscriptions(0);
  else if (name == "rules_lossy") scenario_rules_and_subscriptions(0.1);
  else if (name == "change") scenario_rule_change_and_leases();
  else if (name == "failover") scenario_failover();
  else if (name == "election") scenario_election();
  else if (name == "desired") scenario_desired();
  else if (name == "kept") scenario_kept();
  else if (name == "renumber") scenario_renumber();
  else if (name == "dedupe") scenario_dedupe();
  else if (name == "member_dedupe") scenario_dedupe(true);
  else if (name == "ordering") scenario_ordering();
  else if (name == "rejoin") scenario_rejoin_and_keeper();
  else if (name == "keepers") scenario_keepers();
  else if (name == "store_failure") scenario_store_failure();
  else if (name == "reentry") scenario_reentry();
  else if (name == "commands") scenario_commands_and_reboot();
  else if (name == "events") scenario_events();
  else if (name == "timing") scenario_timing();
  else if (name == "revocation") scenario_revocation_persists();
  else if (name == "cert_db_roles") scenario_cert_db_roles();
  else if (name == "cert_db_rotation") scenario_cert_db_rotation();
  else if (name == "cert_node_roles") scenario_cert_node_roles();
  else if (name == "cert_own_roles") scenario_cert_own_roles();
  else if (name == "cert_node_rotation") scenario_cert_node_rotation();
  else if (name == "cert_negative") scenario_cert_negative();
  else if (name == "cert_session") scenario_cert_session();
  else if (name == "cert_gateway") scenario_cert_gateway();
  else if (name == "lease_role") scenario_lease_role();
  else if (name == "lease_leaf") scenario_lease_role(true);
  else if (name == "lease_renew") scenario_lease_role(false, true);
  else if (name == "own_suspend") scenario_own_suspend();
  else if (name == "own_storage") scenario_own_storage();
  else if (name == "own_env") scenario_own_storage(false);
  else if (name == "own_crashes") scenario_own_crashes();
  else if (name == "own_validation") scenario_own_validation();
  else if (name == "input_delay_key") scenario_input_delay(true);
  else if (name == "input_delay_extended") scenario_input_delay(true, false, true);
  else if (name == "input_delay_renew") scenario_input_delay(false);
  else if (name == "input_delay_rule") scenario_input_delay(false, true);
  else if (name == "gateway_local_direct") scenario_gateway_local(false);
  else if (name == "gateway_local_flood") scenario_gateway_local(true);
  else if (name == "gateway") scenario_gateway_role();
  else if (name == "zero_config") scenario_zero_config();
  else if (name == "roaming") scenario_roaming();
  else if (name == "member_local") scenario_member_triggers(true);
  else if (name == "member_remote") scenario_member_triggers(false);
  else if (name == "member_mapping") scenario_member_mapping();
  else if (name == "neighbours") scenario_neighbours();
  else if (name == "admission_bridge") scenario_admission_bridge();
  else if (name == "admission_authority") scenario_admission_authority();
  else if (name == "admission_pin_boot") scenario_admission_pin(0);
  else if (name == "admission_pin_toggles") scenario_admission_pin(1);
  else if (name == "admission_pin_twoway") scenario_admission_pin(2);
  else if (name == "admission_pin_lifecycle") scenario_admission_pin_lifecycle();
  else if (name == "admission_multiscope") scenario_admission_multiscope();
  else if (name == "sync_churn") scenario_sync_churn();
  else if (name == "sync_fairness") scenario_sync_fairness();
  else if (name == "sync_backlog") scenario_sync_backlog();
  else if (name == "lsa_budget") scenario_lsa_budget();
  else if (name == "storm") scenario_storm(17, DEFAULT_NEIGHBOURS);
  else if (name == "storm_large") scenario_storm(20, MAX_NEIGHBOURS);
  else if (name == "blackout") scenario_blackout(MAX_NODES);
  else { std::fprintf(stderr, "unknown scenario\n"); return 2; }
  return 0;
}
