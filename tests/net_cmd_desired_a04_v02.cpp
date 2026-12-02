// Failing-first regression harness for protocol-safety design 4e:
//   A04 - receiver-enforced rule/binding fence and the 30 s ACTION horizon.
//         Exercised as two independent fences: rule removal inside the window
//         (sibling rule still authorising the topic) and permit expiry past the
//         horizon with the epoch, rule and grant unchanged.
//   V02 - a delayed same-producer desired write must not beat a newer write
//         through its arrival-relative age, and a delayed cross-producer
//         proposal must not beat an intervening manual owner write that closed
//         its base.
//   V01 - reboot-safe monotonic desired-write identity (boot/seq), including
//         isolated owner recovery against a stale keeper replica; the owner's
//         recovered version is asserted before healing and the keeper must
//         converge to that exact one.
//
// The file owns its own miniature deterministic mesh (the same model as
// tests/net_sim.cpp) so it can hold real encrypted datagrams in flight and
// deliver them later. Every CHECK states the property the 4e slice must add;
// on the 851a81e baseline these scenarios fail by design.
//
// Usage: net_cmd_desired <image-dir> <a04|v02|v01_collision|v01_recovery>
#include "components/edge_net_core/net_binding.h"
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_frag.h"
#include "components/edge_net_core/net_map.h"

#include <algorithm>
#include <array>
#include <bitset>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

// A desired record's boot/seq version and its per-producer floors are only
// visible through net_node.h's private tables; the public DesiredView hides
// them on purpose. Reach them for assertions only, as net_authority_a01 does.
#define private public
#include "components/edge_net_core/net_node.h"
#undef private

using namespace esphome::edge_net;

#define CHECK(condition)                                                                  \
  do {                                                                                    \
    if (!(condition)) {                                                                   \
      std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #condition); \
      std::exit(1);                                                                       \
    }                                                                                     \
  } while (0)

static std::string image_dir;

// The on-wire footprint of one unfragmented CMD2 to a remote symbol:
//   link frame 5 + packet header 12 + sender/receiver boots 8 + nonce 12 +
//   plaintext (inner type 1 + body) + tag 16.
// Body: epoch 4 + digest 16 + symbol 1 + topic 1 + seq 8 + dedupe 8 +
// permit 8 + length-prefixed text + grant token 8, plus the state write id 8.
// The SECURE payload is opaque here, so the fixture pins this exact envelope
// for the packet it just caused instead of holding every routed datagram.
static size_t cmd2_size(size_t value_len, bool state) {
  constexpr size_t body = 4 + 16 + 1 + 1 + 8 + 8 + 8 + 1 + 8;
  return 5 + 12 + 4 + 4 + 12 + 1 + body + value_len + 16 + (state ? 8 : 0);
}

static std::vector<uint8_t> image(const std::string &name) {
  std::ifstream in(image_dir + "/" + name + ".bin", std::ios::binary);
  CHECK(in.good());
  return {std::istreambuf_iterator<char>(in), {}};
}

class MemoryStore : public Store {
 public:
  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    auto it = records.find(name);
    if (it == records.end()) return StoreRead::MISSING;
    out = it->second;
    return StoreRead::OK;
  }
  bool write(const char *name, const std::vector<uint8_t> &data) override {
    records[name] = data;
    return true;
  }
  std::map<std::string, std::vector<uint8_t>> records;
};

struct Sim;

class SimPlatform : public Platform {
 public:
  SimPlatform(Sim &sim, NodeId node) : sim_(sim), node_(node) {}
  uint64_t now() override;
  bool send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) override;
  void command(uint8_t topic, const std::string &value) override;
  // What the actuator's physical entity was told to do.
  std::vector<std::pair<uint8_t, std::string>> commands;

 private:
  Sim &sim_;
  NodeId node_;
};

struct SimNode {
  SimNode(Sim &sim, NodeId id, Crypto &crypto) : platform(sim, id), node(platform, store, crypto) {}
  SimPlatform platform;
  MemoryStore store;
  Node node;
  bool up{true};
  // The entity reports the state it was commanded to, from inside the command.
  bool follow_commands{true};
};

struct Datagram {
  uint64_t at;
  NodeId from;
  uint8_t scope;
  std::vector<uint8_t> data;
  NodeId to;
};

// A datagram removed from the air and kept for a later, explicitly ordered
// delivery. It was never delivered before, so the receiver's duplicate cache
// and replay windows see it for the first time whenever we choose.
struct Held {
  uint8_t scope;
  std::vector<uint8_t> data;
};

struct Sim {
  SodiumCrypto crypto;
  PrivateKey anchor_private{};
  PublicKey anchor{};
  uint64_t clock{1000};
  std::map<NodeId, std::unique_ptr<SimNode>> nodes;
  std::map<uint8_t, std::set<NodeId>> segments;
  std::set<std::pair<NodeId, NodeId>> cut;
  std::deque<Datagram> air;
  bool capturing{false};
  bool capture_commands{false};
  bool capture_size{false};
  size_t capture_bytes{0};
  NodeId capture_from{0}, capture_to{0};
  std::vector<Held> held;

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

  SimNode &add(NodeId id, Vec<ScopeConfig> scopes, Vec<TopicConfig> topics, uint8_t roles = ROLE_RELAY) {
    auto sim_node = std::make_unique<SimNode>(*this, id, crypto);
    NodeConfig config;
    config.node = id;
    config.scopes = std::move(scopes);
    config.topics = std::move(topics);
    CHECK(sim_node->node.configure(config));
    sim_node->node.boot();
    CHECK(!sim_node->node.fault());
    auto cert = sign_cert(id, roles, 1, sim_node->node.public_key());
    CHECK(sim_node->node.install_credentials(anchor, encode_cert(cert)) == Install::OK);
    for (auto &s : config.scopes) segments[s.scope].insert(id);
    auto &ref = *sim_node;
    nodes[id] = std::move(sim_node);
    return ref;
  }

  Node &at(NodeId id) { return nodes.at(id)->node; }
  SimNode &sim_node(NodeId id) { return *nodes.at(id); }

  // Reboot keeps the durable store (identity/boot counter, credentials, flash
  // rule copy) and drops every RAM structure, exactly like a power cut.
  void reboot(NodeId id) {
    auto &n = *nodes.at(id);
    auto config = n.node.config();
    auto store = n.store.records;
    nodes[id] = std::make_unique<SimNode>(*this, id, crypto);
    nodes[id]->store.records = std::move(store);
    CHECK(nodes[id]->node.configure(config));
    nodes[id]->node.boot();
    CHECK(!nodes[id]->node.fault());
  }

  void cut_link(NodeId a, NodeId b) {
    cut.insert({a, b});
    cut.insert({b, a});
  }
  void heal_link(NodeId a, NodeId b) {
    cut.erase({a, b});
    cut.erase({b, a});
  }

  void capture(NodeId from, NodeId to) {
    capturing = true;
    capture_commands = false;
    capture_size = false;
    capture_from = from;
    capture_to = to;
    held.clear();
  }
  // Hold exactly the CMD2 datagrams this fixture causes: a SECURE datagram the
  // sender emits while it still has a command in flight, matching the CMD2
  // envelope for that value (ACTION unless `state`).
  void capture_cmd2(NodeId from, NodeId to, size_t value_len, bool state) {
    capturing = true;
    capture_commands = true;
    capture_size = true;
    capture_bytes = cmd2_size(value_len, state);
    capture_from = from;
    capture_to = to;
    held.clear();
  }
  void stop_capture() { capturing = false; }

  void release_held(NodeId to) {
    auto &node = at(to);
    for (auto &h : held) node.receive(h.scope, h.data.data(), h.data.size());
    held.clear();
  }

  void step(uint64_t ms = 10) {
    clock += ms;
    while (!air.empty() && air.front().at <= clock) {
      auto d = std::move(air.front());
      air.pop_front();
      for (auto id : segments[d.scope]) {
        if (id == d.from || !nodes.count(id) || !nodes[id]->up || cut.count({d.from, id})) continue;
        if (valid_node(d.to) && d.to != BROADCAST && d.to != id) continue;
        nodes[id]->node.receive(d.scope, d.data.data(), d.data.size());
      }
    }
    for (auto &[_, n] : nodes)
      if (n->up) n->node.loop();
  }
  void run(uint64_t ms) {
    for (uint64_t t = 0; t < ms; t += 10) step();
  }
  template<typename F> bool until(F done, uint64_t limit) {
    for (uint64_t t = 0; t < limit; t += 10) {
      if (done()) return true;
      step();
    }
    return done();
  }

  // ------------------------------------------------------------ HA side ----
  static std::vector<uint8_t> encode_rule(RuleSpec rule) {
    std::sort(rule.symbols.begin(), rule.symbols.end(),
              [](const Symbol &a, const Symbol &b) { return a.entity < b.entity; });
    std::vector<uint8_t> out;
    Writer w(out);
    w.raw(reinterpret_cast<const uint8_t *>(rule.mode == RuleMode::STATE ? "ENR3" : "ENR2"), 4);
    w.text(rule.automation_id, 255);
    w.u32(rule.version);
    if (rule.mode == RuleMode::STATE) w.u8(uint8_t(RuleMode::STATE));
    w.u8(uint8_t(rule.candidates.size()));
    for (auto c : rule.candidates) w.u8(c);
    w.u16(uint16_t(rule.image.size()));
    w.raw(rule.image.data(), rule.image.size());
    w.u8(uint8_t(rule.triggers.size()));
    for (auto &t : rule.triggers) {
      w.text(t.id, 255);
      w.text(t.entity, 255);
      w.u8(uint8_t(t.has_from | t.has_to << 1 | (t.has_from && !t.from) << 2 | (t.has_to && !t.to) << 3));
      if (t.has_from && t.from) w.text(*t.from, 255);
      if (t.has_to && t.to) w.text(*t.to, 255);
      w.u32(t.hold_ms);
    }
    w.u8(uint8_t(rule.symbols.size()));
    for (auto &sym : rule.symbols) {
      w.text(sym.entity, 255);
      w.text(sym.key, MAX_KEY);
      w.u8(sym.node);
      w.u8(sym.topic);
      w.u8(uint8_t(sym.kind));
      w.u8(sym.access);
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

  std::vector<uint8_t> bundle(uint32_t epoch, const Vec<RuleSpec> &rules) {
    std::vector<std::vector<uint8_t>> encoded;
    for (auto &r : rules) encoded.push_back(encode_rule(r));
    auto c = catalog(epoch, encoded);
    Vec<const std::vector<uint8_t> *> list;
    for (auto &e : encoded) list.push_back(&e);
    std::vector<uint8_t> out;
    CHECK(encode_bundle(c, list, out));
    return out;
  }
};

uint64_t SimPlatform::now() { return sim_.clock; }

bool SimPlatform::send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) {
  // Hold only routed SECURE datagrams: control-plane floods (HELLO/LSA/CERT)
  // must still reach the node, or it cannot authenticate the held envelope.
  bool fragment = datagram.size() > 4 && datagram[4];
  size_t type_at = fragment ? 12 : 8;
  auto type = type_at < datagram.size() ? datagram[type_at] : 0;
  bool in_flight = false;
  if (sim_.capture_commands) {
    auto it = sim_.nodes.find(node_);
    in_flight = it != sim_.nodes.end() && it->second->node.pending_commands() > 0;
  }
  if (sim_.capturing && node_ == sim_.capture_from && to == sim_.capture_to &&
      type == uint8_t(PacketType::SECURE) && (!sim_.capture_commands || in_flight) &&
      (!sim_.capture_size || datagram.size() == sim_.capture_bytes)) {
    sim_.held.push_back({scope, datagram});
    return true;
  }
  sim_.air.push_back({sim_.clock + 5, node_, scope, datagram, to});
  return true;
}

void SimPlatform::command(uint8_t topic, const std::string &value) {
  commands.push_back({topic, value});
  auto it = sim_.nodes.find(node_);
  if (it != sim_.nodes.end() && it->second->follow_commands) it->second->node.set_local(topic, value);
}

// ---------------------------------------------------------------- helpers --
static ScopeConfig scope(uint8_t id, LinkType type, uint16_t mtu, uint8_t cost) { return {id, type, mtu, cost}; }

static TopicConfig topic(uint8_t id, const char *entity, bool commandable = false,
                         TopicKind kind = TopicKind::STATE) {
  return {id, kind, true, commandable, entity};
}

static TopicConfig kept_topic(uint8_t id, const char *entity) {
  auto t = topic(id, entity, true);
  t.keep = true;
  return t;
}

static Trigger trig(const std::string &id, const std::string &entity, std::optional<std::string> to) {
  Trigger t;
  t.id = id;
  t.entity = entity;
  t.has_to = true;
  t.to = to;
  return t;
}

static Symbol sym(const std::string &entity, NodeId node, uint8_t topic_id, uint8_t access) {
  return {entity, entity, node, topic_id, TopicKind::STATE, access};
}

static RuleSpec rule(const std::string &id, const std::string &image_name, std::vector<NodeId> candidates,
                     Vec<Trigger> triggers, Vec<Symbol> symbols) {
  RuleSpec r;
  r.automation_id = id;
  r.version = 1;
  r.candidates = std::move(candidates);
  r.image = image(image_name);
  r.triggers = std::move(triggers);
  r.symbols = std::move(symbols);
  return r;
}

static bool converged(Sim &sim) {
  for (auto &[id, n] : sim.nodes) {
    if (!n->up) continue;
    for (auto &[other, m] : sim.nodes)
      if (other != id && m->up && !find_route(n->node.routes(), other)) return false;
  }
  return true;
}

static bool armed(Sim &sim, NodeId at, const std::string &automation) {
  for (auto &r : sim.at(at).rules())
    if (r.automation_id == automation) return r.armed;
  return false;
}

static bool subscribed(Sim &sim) {
  for (auto &[_, n] : sim.nodes) {
    if (!n->up) continue;
    for (auto &s : n->node.subscriptions())
      if (!s.acked || !s.rules) return false;
  }
  return true;
}

static bool settled(Sim &sim, uint32_t epoch) {
  for (auto &[_, n] : sim.nodes) {
    if (!n->up) continue;
    if (n->node.epoch() != epoch || !n->node.complete() || !n->node.executing()) return false;
  }
  return subscribed(sim);
}

static size_t lease_rules(Sim &sim, NodeId at, NodeId executor) {
  for (auto &l : sim.at(at).leases())
    if (l.executor == executor && l.live) return l.rules;
  return 0;
}

static std::string local(Sim &sim, NodeId node, uint8_t topic_id) {
  std::string value;
  return sim.at(node).local(topic_id, value) ? value : "<unknown>";
}

static void deploy(Sim &sim, NodeId via, uint32_t epoch, const Vec<RuleSpec> &rules) {
  auto installed = sim.at(via).install_bundle(sim.bundle(epoch, rules));
  if (installed != Install::OK) std::fprintf(stderr, "install_bundle on %u: %d\n", unsigned(via), int(installed));
  CHECK(installed == Install::OK);
}

static const Node::DesiredView *desired(Sim &sim, NodeId at, NodeId node, uint8_t topic_id) {
  static Vec<Node::DesiredView> held;
  held = sim.at(at).desired();
  for (auto &d : held)
    if (d.node == node && d.topic == topic_id && d.held) return &d;
  return nullptr;
}

// The full record, including the (boot, seq) version the public view omits.
static const Node::Desired *desired_record(Node &node, NodeId owner, uint8_t topic_id) {
  auto it = node.desired_.find(uint16_t(uint16_t(owner) << 8 | topic_id));
  return it == node.desired_.end() ? nullptr : &it->second;
}

// The owner's durable desired record ("dv0<topic>", commit_owner's EDV2
// layout): the recovered version lives in flash even before any keeper push.
struct OwnerRecord {
  uint8_t owner{0}, topic{0}, producer{0};
  uint64_t id{0};
  std::string entity, value;
};

static std::string desired_name(uint8_t topic_id) {
  constexpr char digits[] = "0123456789abcdef";
  std::string name = "dv00";
  name[2] = digits[topic_id >> 4];
  name[3] = digits[topic_id & 15];
  return name;
}

static OwnerRecord owner_record(SimNode &node, uint8_t topic_id) {
  auto it = node.store.records.find(desired_name(topic_id));
  CHECK(it != node.store.records.end());
  Reader r(it->second.data(), it->second.size());
  CHECK(r.u32() == 0x45445632u);
  CHECK(r.bytes<PUBLIC_KEY>() == node.node.anchor());
  CHECK(r.bytes<PUBLIC_KEY>() == node.node.public_key());
  OwnerRecord record;
  record.owner = r.u8();
  record.topic = r.u8();
  record.entity = r.text(MAX_KEY);
  record.value = r.text(MAX_VALUE);
  record.producer = r.u8();
  record.id = r.u64();
  CHECK(r.good());
  CHECK(record.owner == node.node.id() && record.topic == topic_id);
  return record;
}

// A holder keeps the owner's text unchanged; a kept owner entry carries the
// entity tag ("on#3fa2").
static bool is(const std::string &entry, const std::string &value) {
  return entry == value ||
         (entry.size() == value.size() + 5 && entry.compare(0, value.size(), value) == 0 &&
          entry[value.size()] == '#');
}

// ------------------------------------------------------- A04 (fence + horizon)
// Rule 1 and rule 2 both authorise executor 1 to command actuator 2's topics.
// The two fences are exercised separately so neither can mask the other:
//
//   (a) rule removal *inside* the 30 s window. A CMD issued under rule 1 is
//       held while both ends adopt epoch 2, which removes rule 1 but keeps the
//       sibling rule granting COMMAND on the same topics. Delivering it well
//       inside ACTION_DEADLINE must still refuse it.
//   (b) permit expiry *after* the 30 s horizon with the epoch, rule and grant
//       unchanged. Every retry is held; once past ACTION_DEADLINE none may
//       apply, while a fresh command under the same rule still does.
static Vec<RuleSpec> a04_rules() {
  Vec<Symbol> on_symbols{
      sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
      sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
      sym("light.bulb_b", 2, 2, ACCESS_COMMAND),
  };
  Vec<Symbol> off_symbols{
      sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
      sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
      sym("light.bulb_b", 2, 2, ACCESS_COMMAND),
  };
  Vec<RuleSpec> rules;
  rules.push_back(rule("switch-on", "switch_on", {1},
                       {trig("press", "binary_sensor.wall_switch", "on")}, on_symbols));
  rules.push_back(rule("switch-off", "switch_off", {1},
                       {trig("release", "binary_sensor.wall_switch", "off")}, off_symbols));
  return rules;
}

static void a04_house(Sim &sim) {
  auto ip = scope(1, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)});
  sim.at(1).set_local(1, "off");
  sim.at(2).set_local(1, "off");
  sim.at(2).set_local(2, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
}

// Both bulbs are off at the actuator and the switch is off. Returns the applied
// command count baseline after a control ON then OFF has reached the actuator.
static void a04_controls(Sim &sim) {
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_applied >= 2; }, 30000));
  CHECK(local(sim, 2, 1) == "on" && local(sim, 2, 2) == "on");
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off"; }, 30000));
}

// (a) Removal inside the horizon, sibling rule still granting the topics.
static void a04_removal_inside_window() {
  Sim sim;
  a04_house(sim);
  auto epoch_one = a04_rules();
  deploy(sim, 1, 1, epoch_one);
  deploy(sim, 2, 1, epoch_one);
  CHECK(sim.until([&] { return settled(sim, 1) && armed(sim, 1, "switch-on") &&
                               armed(sim, 1, "switch-off"); }, 60000));
  a04_controls(sim);
  auto applied = sim.at(2).counters().commands_applied;
  auto effects = sim.sim_node(2).platform.commands.size();

  // Hold exactly rule 1's two ON CMD2s; the actuator is off, so applying one
  // would be visible in both the counter and the entity state.
  sim.capture_cmd2(1, 2, 2, false);  // value "on", ACTION rule
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.held.size() >= 2; }, 30000));
  sim.stop_capture();
  CHECK(sim.held.size() == 2);
  for (auto &h : sim.held) CHECK(h.data.size() == cmd2_size(2, false));
  uint64_t issued = sim.clock;

  // Both ends adopt epoch 2 without rule 1; the sibling rule still grants
  // COMMAND for executor 1 on exactly the topics the stale ON targets.
  Vec<RuleSpec> epoch_two;
  epoch_two.push_back(a04_rules()[1]);
  deploy(sim, 1, 2, epoch_two);
  deploy(sim, 2, 2, epoch_two);
  CHECK(sim.until([&] { return settled(sim, 2) && lease_rules(sim, 2, 1) > 0 &&
                               armed(sim, 1, "switch-off"); }, 60000));
  CHECK(sim.clock - issued < ACTION_DEADLINE);  // strictly inside the permit window

  sim.release_held(2);
  sim.run(2000);
  if (sim.at(2).counters().commands_applied != applied ||
      sim.sim_node(2).platform.commands.size() != effects)
    std::fprintf(stderr,
                 "A04(a): a CMD under the removed rule crossed the epoch fence inside the "
                 "30 s window (applied %u -> %u, effects %zu -> %zu)\n",
                 applied, sim.at(2).counters().commands_applied, effects,
                 sim.sim_node(2).platform.commands.size());
  CHECK(sim.at(2).counters().commands_applied == applied);
  CHECK(sim.sim_node(2).platform.commands.size() == effects);
  CHECK(local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off");

  // Control: the sibling rule's authority is live, so the refusal above came
  // from the removed rule and not from a dead binding.
  sim.at(2).set_local(1, "on");
  sim.at(2).set_local(2, "on");
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_applied >= applied + 2 &&
                               local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off"; }, 30000));
  std::puts("PASS a04_removal_inside_window");
}

// (b) Permit expiry after the horizon; epoch, rule and grant stay current.
static void a04_expiry_after_deadline() {
  Sim sim;
  a04_house(sim);
  auto epoch_one = a04_rules();
  deploy(sim, 1, 1, epoch_one);
  deploy(sim, 2, 1, epoch_one);
  CHECK(sim.until([&] { return settled(sim, 1) && armed(sim, 1, "switch-on"); }, 60000));
  a04_controls(sim);
  auto applied = sim.at(2).counters().commands_applied;
  auto effects = sim.sim_node(2).platform.commands.size();

  // Hold every ON CMD2, including the executor's retries, so nothing reaches
  // the actuator before the horizon lapses. Epoch and rule stay at 1.
  sim.capture_cmd2(1, 2, 2, false);
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.held.size() >= 2; }, 30000));
  uint64_t issued = sim.clock;
  sim.run(ACTION_DEADLINE + 5000);
  sim.stop_capture();
  CHECK(sim.held.size() >= 2);
  CHECK(sim.clock - issued > ACTION_DEADLINE);

  // The originating rule and a live grant are still current at the actuator.
  CHECK(sim.at(2).epoch() == 1);
  CHECK(armed(sim, 1, "switch-on"));
  CHECK(lease_rules(sim, 2, 1) > 0);

  sim.release_held(2);
  sim.run(3000);
  if (sim.at(2).counters().commands_applied != applied ||
      sim.sim_node(2).platform.commands.size() != effects)
    std::fprintf(stderr,
                 "A04(b): a CMD past the 30 s ACTION horizon applied while its rule and grant "
                 "were current (applied %u -> %u, effects %zu -> %zu)\n",
                 applied, sim.at(2).counters().commands_applied, effects,
                 sim.sim_node(2).platform.commands.size());
  CHECK(sim.at(2).counters().commands_applied == applied);
  CHECK(sim.sim_node(2).platform.commands.size() == effects);
  CHECK(local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off");

  // Control: the same rule's fresh command at this epoch still applies, so the
  // refusal was the horizon, not lost authority.
  sim.at(1).set_local(1, "off");
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().commands_applied >= applied + 4 &&
                               local(sim, 2, 1) == "on" && local(sim, 2, 2) == "on"; }, 30000));
  std::puts("PASS a04_expiry_after_deadline");
}

static void scenario_a04() {
  a04_removal_inside_window();
  a04_expiry_after_deadline();
  std::puts("PASS a04");
}

// ------------------------------------------- V02 (cross-producer base chain)
// A STATE proposal from a second producer is held in flight. The owner then
// takes an intervening manual write, which closes the base chain. The delayed
// proposal must not outrank it through arrival age or a per-producer floor.
// Once the producer holds the new base, its next proposal is accepted (control).
static void v02_cross_producer() {
  Sim sim;
  auto ip = scope(1, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  sim.add(2, {ip}, {kept_topic(1, "light.bulb_a"), kept_topic(2, "light.bulb_b")});
  sim.add(3, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.at(2).set_local(1, "off");
  sim.at(2).set_local(2, "off");
  sim.at(3).set_local(1, "on");
  CHECK(sim.until([&] { return converged(sim); }, 30000));

  Vec<Symbol> symbols{
      sym("binary_sensor.wall_switch", 3, 1, ACCESS_READ),
      sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
      sym("light.bulb_b", 2, 2, ACCESS_COMMAND)};
  auto proposal = rule("switch-off", "switch_off", {3},
                       {trig("release", "binary_sensor.wall_switch", "off")}, symbols);
  proposal.mode = RuleMode::STATE;  // Its commands are desired writes.
  Vec<RuleSpec> rules{proposal};
  deploy(sim, 1, 1, rules);
  deploy(sim, 2, 1, rules);
  deploy(sim, 3, 1, rules);
  CHECK(sim.until([&] { return settled(sim, 1) && armed(sim, 3, "switch-off") &&
                               sim.at(2).desired_synced(); }, 90000));

  // Owner baseline: a committed "dim" record the second producer has seen.
  sim.at(2).set_local(1, "dim");
  sim.at(2).set_local(2, "dim");
  uint64_t base = 0;
  CHECK(sim.until([&] {
    auto *d = desired_record(sim.at(3), 2, 1);
    if (!d || !d->held || d->stamper != 2 || !is(d->value, "dim")) return false;
    base = d->id;
    return true;
  }, 60000));
  CHECK(base != 0);
  auto *owner_before = desired_record(sim.at(2), 2, 1);
  CHECK(owner_before != nullptr && owner_before->id == base && is(owner_before->value, "dim"));

  // Producer 3 proposes OFF against that base; its two CMD2s are held.
  sim.capture_cmd2(3, 2, 3, true);  // value "off", STATE rule
  sim.at(3).set_local(1, "off");
  CHECK(sim.until([&] { return sim.held.size() >= 2; }, 30000));
  sim.stop_capture();
  CHECK(sim.held.size() == 2);
  for (auto &h : sim.held) CHECK(h.data.size() == cmd2_size(3, true));

  // Intervening manual owner write: a newer committed record closes the chain.
  sim.at(2).set_local(1, "on");
  sim.at(2).set_local(2, "on");
  auto *owner_after = desired_record(sim.at(2), 2, 1);
  CHECK(owner_after != nullptr && is(owner_after->value, "on") && owner_after->id > base);
  uint64_t manual = owner_after->id;
  std::string manual_value = owner_after->value;
  auto applied = sim.at(2).counters().commands_applied;
  auto effects = sim.sim_node(2).platform.commands.size();

  // The delayed cross-producer proposal arrives after the manual write.
  sim.release_held(2);
  sim.run(3000);
  auto *settled_owner = desired_record(sim.at(2), 2, 1);
  if (!settled_owner || settled_owner->stamper != 2 || settled_owner->id != manual ||
      settled_owner->value != manual_value)
    std::fprintf(stderr,
                 "V02: owner record changed after the delayed cross-producer proposal "
                 "(stamper %u id %llu value %s; want stamper 2 id %llu value %s)\n",
                 settled_owner ? unsigned(settled_owner->stamper) : 0u,
                 settled_owner ? static_cast<unsigned long long>(settled_owner->id) : 0ull,
                 settled_owner ? settled_owner->value.c_str() : "<none>",
                 static_cast<unsigned long long>(manual), manual_value.c_str());
  CHECK(settled_owner != nullptr && settled_owner->stamper == 2 &&
        settled_owner->id == manual && settled_owner->value == manual_value);
  CHECK(local(sim, 2, 1) == "on" && local(sim, 2, 2) == "on");
  if (sim.at(2).counters().commands_applied != applied ||
      sim.sim_node(2).platform.commands.size() != effects)
    std::fprintf(stderr,
                 "V02: a delayed cross-producer proposal beat the intervening manual owner "
                 "write (applied %u -> %u, effects %zu -> %zu)\n",
                 applied, sim.at(2).counters().commands_applied, effects,
                 sim.sim_node(2).platform.commands.size());
  CHECK(sim.at(2).counters().commands_applied == applied);
  CHECK(sim.sim_node(2).platform.commands.size() == effects);

  // Control: once the producer holds the new base, the same rule's fresh
  // proposal is accepted, so the refusal was the closed chain, not the sender.
  CHECK(sim.until([&] {
    auto *d = desired_record(sim.at(3), 2, 1);
    return d && d->held && d->stamper == 2 && d->id == manual;
  }, 60000));
  sim.at(3).set_local(1, "on");
  sim.at(3).set_local(1, "off");
  CHECK(sim.until([&] { return local(sim, 2, 1) == "off" && local(sim, 2, 2) == "off"; }, 60000));
  std::puts("PASS v02_cross_producer");
}

// ------------------------------------------------------------- V02 (arrival age)
// The owner writes ON (write 1); its keeper answer is held. A newer OFF (write
// 2) is applied at the actuator and answered normally. The delayed answer for
// write 1 then arrives with a fresh, arrival-relative age. It must not be
// ordered ahead of the newer write: the actuator stays OFF with no dispatch.
static void scenario_v02() {
  Sim sim;
  auto ip = scope(1, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  sim.add(2, {ip}, {kept_topic(1, "light.bulb_a")});
  sim.at(2).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  CHECK(sim.until([&] { return sim.at(1).keeper() && sim.at(2).desired_synced(); }, 70000));

  sim.capture(1, 2);
  sim.at(2).set_local(1, "on");  // write 1
  CHECK(sim.until([&] { return !sim.held.empty(); }, 60000));
  sim.stop_capture();

  sim.at(2).set_local(1, "off");  // write 2, newer
  sim.run(5000);
  CHECK(local(sim, 2, 1) == "off");
  auto effects = sim.sim_node(2).platform.commands.size();

  // The delayed write 1 arrives after write 2 was accepted; a small age field
  // must not make it newer.
  sim.release_held(2);
  sim.run(3000);

  if (sim.sim_node(2).platform.commands.size() != effects || local(sim, 2, 1) != "off")
    std::fprintf(stderr,
                 "V02: delayed write 1 beat newer write 2 through arrival age "
                 "(effects %zu -> %zu, value %s)\n",
                 effects, sim.sim_node(2).platform.commands.size(), local(sim, 2, 1).c_str());
  CHECK(sim.sim_node(2).platform.commands.size() == effects);
  CHECK(local(sim, 2, 1) == "off");

  // The cross-producer variant: a proposal from a different producer whose
  // owner base was closed by an intervening manual write.
  v02_cross_producer();
  std::puts("PASS v02");
}

// --------------------------------------- V01 (monotonic identity: seq wrap)
// One boot issues 65,537 owner writes, so the legacy (boot << 16) | seq id
// reaches exactly the id that the next boot's first write reuses. After a
// reboot the newer write must still beat the replica the keeper holds.
static void scenario_v01_collision() {
  Sim sim;
  auto ip = scope(1, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  sim.add(2, {ip}, {kept_topic(1, "light.bulb_a")});
  sim.at(2).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  CHECK(sim.until([&] { return sim.at(1).keeper() && sim.at(2).desired_synced(); }, 70000));

  for (uint32_t i = 0; i <= 65536; ++i) sim.at(2).set_local(1, (i % 2) ? "off" : "on");
  CHECK(sim.until([&] {
    auto *d = desired(sim, 1, 2, 1);
    return d && is(d->value, "on");
  }, 30000));

  sim.reboot(2);
  CHECK(sim.at(2).boot_count() == 2);
  CHECK(sim.until([&] { return sim.at(2).desired_synced(); }, 90000));
  // Boot 2's first write, at the id the previous boot's 65,537th write ended on.
  sim.at(2).set_local(1, "off");
  bool took = sim.until([&] {
    auto *d = desired(sim, 1, 2, 1);
    return d && is(d->value, "off");
  }, 30000);
  if (!took) {
    auto *d = desired(sim, 1, 2, 1);
    std::fprintf(stderr,
                 "V01: keeper kept the pre-reboot write %s and never took the boot-2 write "
                 "(colliding legacy id)\n",
                 d ? d->value.c_str() : "<none>");
  }
  CHECK(took);
  std::puts("PASS v01_collision");
}

// ------------------------------------- V01 (isolated owner recovery)
// The keeper holds the older OFF replica. The isolated owner durably commits a
// newer ON, crashes, and reconnects with the light still physically on. The
// stale replica must not fire a physical OFF over the owner's newer state.
static void scenario_v01_recovery() {
  Sim sim;
  auto ip = scope(1, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {});
  sim.add(2, {ip}, {kept_topic(1, "light.bulb_a")});
  sim.at(2).set_local(1, "on");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  CHECK(sim.until([&] { return sim.at(1).keeper() && sim.at(2).desired_synced(); }, 70000));

  sim.at(2).set_local(1, "off");
  CHECK(sim.until([&] {
    auto *d = desired(sim, 1, 2, 1);
    return d && is(d->value, "off");
  }, 30000));

  // The owner is cut off, commits a newer ON, then crashes. The light itself
  // never lost power, so on boot the entity reports ON.
  sim.cut_link(1, 2);
  sim.at(2).set_local(1, "on");
  sim.reboot(2);
  sim.at(2).set_local(1, "on");
  sim.run(1000);
  auto effects = sim.sim_node(2).platform.commands.size();

  // Before healing, the owner has already recovered the exact ON record and
  // version it committed while isolated: RAM and the durable slot agree, and
  // the keeper still holds the older OFF replica.
  auto *recovered = desired_record(sim.at(2), 2, 1);
  CHECK(recovered != nullptr);
  CHECK(recovered->held && recovered->stamper == 2 && is(recovered->value, "on"));
  uint64_t owner_id = recovered->id;
  std::string owner_value = recovered->value;
  CHECK(owner_id != 0);
  auto flash = owner_record(sim.sim_node(2), 1);
  CHECK(flash.producer == 2 && flash.id == owner_id && flash.value == owner_value);
  auto *replica = desired_record(sim.at(1), 2, 1);
  CHECK(replica != nullptr && replica->held && is(replica->value, "off"));
  CHECK(replica->id < owner_id || replica->stamper != 2);

  // Heal: the keeper notices the new boot and pushes its older OFF replica.
  sim.capture(1, 2);
  sim.heal_link(1, 2);
  CHECK(sim.until([&] { return !sim.held.empty(); }, 60000));
  // Let the control plane settle: the rebooted owner needs the keeper's
  // certificate and LSA before it can authenticate and admit the replica.
  CHECK(sim.until([&] { return sim.at(2).lsas().find(1) != nullptr; }, 60000));
  sim.run(1000);
  sim.stop_capture();
  sim.release_held(2);
  sim.run(3000);

  if (sim.sim_node(2).platform.commands.size() != effects || local(sim, 2, 1) != "on")
    std::fprintf(stderr,
                 "V01: stale keeper replica fired a physical write over the owner's newer "
                 "committed state (effects %zu -> %zu, value %s)\n",
                 effects, sim.sim_node(2).platform.commands.size(), local(sim, 2, 1).c_str());
  CHECK(sim.sim_node(2).platform.commands.size() == effects);
  CHECK(local(sim, 2, 1) == "on");

  // The keeper converges on the owner's exact recovered version, not merely on
  // the same text: the same producer and boot/seq id it never held before.
  CHECK(sim.until([&] {
    auto *d = desired_record(sim.at(1), 2, 1);
    return d && d->held && d->stamper == 2 && d->id == owner_id && d->value == owner_value;
  }, 30000));
  std::puts("PASS v01_recovery");
}

int main(int argc, char **argv) {
  CHECK(argc == 3);
  image_dir = argv[1];
  std::string name = argv[2];
  if (name == "a04") scenario_a04();
  else if (name == "v02") scenario_v02();
  else if (name == "v01_collision") scenario_v01_collision();
  else if (name == "v01_recovery") scenario_v01_recovery();
  else {
    std::fprintf(stderr, "unknown scenario\n");
    return 2;
  }
  return 0;
}
