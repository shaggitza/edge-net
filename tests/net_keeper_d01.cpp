// D01 (durable keeper handoff) and R04 (unsigned HELLO epoch hint) host
// regression scenarios.
//
// Deterministic multi-node simulation of edge_net_core with real
// Ed25519/ChaCha20-Poly1305 crypto (libsodium). No radio, ESP32 or production
// device is involved: this only compiles and runs the host simulator that
// net_sim.cpp already provides.
//
// D01: the three initial keepers persist the epoch-1 bundle. Three steadier
// relays are then elected in their place while every secure datagram addressed
// to those successors (catalog / rule-transfer traffic included) is dropped for
// longer than KEEPER_HANDOVER. Without positive evidence that the successors
// durably hold the bundle, a former keeper must NOT erase its flash copy, and a
// total power cut must still recover the mesh rules. Once the successors really
// persist epoch 1, the former keepers may release their redundant copies.
//
// The same fixture runs a partial-evidence variant: successors 4 and 5 confirm
// durable custody, the third successor 6 also holds the bundle but its receipt
// is held back. Two of three receipts are not proof of handoff, so the former
// keepers retain their copies and the rules still survive a total reboot.
//
// R04: an unsigned (unauthenticated) HELLO frame claiming a far higher catalog
// epoch must not suppress execution of a locally held, signed epoch-1 catalog.

#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#define main original_net_sim_main
#include "net_sim.cpp"
#undef main

namespace {

// Datagrams addressed to these nodes, whose final packet is SECURE, are
// dropped. That models "topology passes, rule parts do not": HELLO, CERT and
// LSA keep flowing (types 1..3), so the mesh still elects and routes.
struct RuleDrop {
  bool active{false};
  std::set<NodeId> destinations;
  std::set<std::pair<NodeId, uint16_t>> fragments;
  // Stronger evidence than "nothing arrived": these successors durably hold
  // the bundle and answer, but their KEEP_RECEIPT is held back, so a holder
  // sees positive evidence from only two of three and must retain its copy.
  bool hold_receipts{false};
  std::set<NodeId> receipt_senders;
  std::vector<Datagram> held_receipts;
  // The mesh timers relevant here (HELLO 2 s, retries >=1 s, handover 10 min)
  // are far coarser than this; a 100 ms deterministic tick keeps the long
  // handoff windows cheap under ASan/UBSan without changing the outcome.
  uint64_t step_ms{10};
};

// KEEP_RECEIPT (Inner 20) as one unfragmented SECURE frame: link 5 + packet
// header 12 + boots 8 + nonce 12 + inner type 1 + body 102 + tag 16. The body
// is op, holder, original boot, txn u64, epoch, hash 32, peers 3, issuer boot,
// generation u64, committed epoch, committed hash 32, status. The payload is
// encrypted on the wire, so the fixture pins this exact envelope and the
// sender to identify the receipt it already caused.
constexpr size_t KEEP_RECEIPT_BYTES = 5 + 12 + 8 + 12 + 1 + 102 + 16;

bool held_receipt(const Datagram &datagram, const RuleDrop &drop) {
  if (!drop.hold_receipts || datagram.data.size() != KEEP_RECEIPT_BYTES) return false;
  if (datagram.data[4] != 0 || datagram.data[8] != uint8_t(PacketType::SECURE)) return false;
  return drop.receipt_senders.count(datagram.data[10]) != 0;
}

bool blocked_secure(const Datagram &datagram, RuleDrop &drop) {
  if (!drop.active || datagram.data.size() < 12) return false;
  // Link frame: 'N' 'L' scope sender flags. Whole packet at offset 5; a
  // fragment's first chunk carries the packet header at offset 9.
  if (datagram.data[4] == 0) {
    uint8_t type = datagram.data[8];
    NodeId dst = datagram.data[11];
    return type == uint8_t(PacketType::SECURE) && drop.destinations.count(dst) != 0;
  }
  NodeId sender = datagram.data[3];
  auto id = uint16_t(uint16_t(datagram.data[5]) << 8 | uint16_t(datagram.data[6]));
  auto key = std::make_pair(sender, id);
  if (datagram.data[7] == 0 && datagram.data.size() >= 16) {
    uint8_t type = datagram.data[12];
    NodeId dst = datagram.data[15];
    if (type == uint8_t(PacketType::SECURE) && drop.destinations.count(dst) != 0) {
      drop.fragments.insert(key);
      return true;
    }
    return false;
  }
  return drop.fragments.count(key) != 0;
}

// Sim::step with the rule-transfer filter in place.
void sim_step(Sim &sim, RuleDrop &drop) {
  sim.clock += drop.step_ms;
  while (!sim.air.empty() && sim.air.front().at <= sim.clock) {
    auto datagram = std::move(sim.air.front());
    sim.air.pop_front();
    bool blocked = blocked_secure(datagram, drop);
    if (held_receipt(datagram, drop)) {
      drop.held_receipts.push_back(datagram);
      blocked = true;
    }
    for (auto id : sim.segments[datagram.scope]) {
      if (id == datagram.from || !sim.nodes.count(id) || !sim.nodes[id]->up ||
          sim.cut.count({datagram.from, id}))
        continue;
      if (valid_node(datagram.to) && datagram.to != BROADCAST && datagram.to != id) continue;
      if (blocked) continue;
      if (std::uniform_real_distribution<double>(0, 1)(sim.random) < sim.loss[datagram.scope]) continue;
      sim.nodes[id]->node.receive(datagram.scope, datagram.data.data(), datagram.data.size());
    }
  }
  for (auto &[_, node] : sim.nodes)
    if (node->up) node->node.loop();
}

bool sim_until(Sim &sim, RuleDrop &drop, const std::function<bool()> &done, uint64_t limit) {
  for (uint64_t t = 0; t < limit; t += drop.step_ms) {
    if (done()) return true;
    sim_step(sim, drop);
  }
  return done();
}

void record_failure(const char *what, const Sim &sim, int &failures) {
  std::printf("FAIL %s (clock=%llu)\n", what, static_cast<unsigned long long>(sim.clock));
  ++failures;
}

// Three relays only: lowest IDs win the keeper election, so {1,2,3} persist the
// first bundle. The wall switch and both bulbs live here.
void d01_house(Sim &sim) {
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch")});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true)});
  sim.add(3, {ip}, {topic(1, "light.bulb_b", true)});
}

// The switch rules alone: survival and local execution do not depend on the
// motion rule or on a node that joins later.
Vec<RuleSpec> d01_rules() {
  auto sw = sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ);
  auto a = sym("light.bulb_a", 2, 1, ACCESS_COMMAND);
  auto b = sym("light.bulb_b", 3, 1, ACCESS_COMMAND);
  return {rule("switch-on", "switch_on", {2, 3},
                {trig("press", "binary_sensor.wall_switch", "on")}, {sw, a, b}),
          rule("switch-off", "switch_off", {2, 3},
                {trig("release", "binary_sensor.wall_switch", "off")}, {sw, a, b})};
}

void add_successors(Sim &sim) {
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(4, {ip}, {});
  sim.add(5, {ip}, {});
  sim.add(6, {ip}, {});
  // Set after boot so the uptime bucket (not the clock skew itself) ranks them.
  sim.skew[4] = sim.skew[5] = sim.skew[6] = 24ull * 3600 * 1000;
}

bool keepers_are(Sim &sim, const std::vector<NodeId> &keepers) {
  for (auto &[_, node] : sim.nodes)
    if (node->up && node->node.keepers() != keepers) return false;
  return true;
}

// D01 negative: no positive handoff evidence -> retain custody, survive reboot.
void d01_no_receipts(int &failures) {
  Sim sim;
  RuleDrop drop;
  drop.step_ms = 100;
  d01_house(sim);
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim_until(sim, drop, [&] { return converged(sim); }, 30000));
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {1, 2, 3}); }, 30000));
  deploy(sim, 1, 1, d01_rules());
  CHECK(sim_until(sim, drop, [&] { return settled(sim, 1); }, 60000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    return persisted(sim, 1).epoch == 1 && persisted(sim, 2).epoch == 1 &&
                           persisted(sim, 3).epoch == 1;
                  },
                  KEEPER_SETTLE + 60000));

  // Three steadier relays join. Their topology traffic passes, but every secure
  // datagram addressed to them is dropped: they never receive the catalog or a
  // rule part, so they cannot confirm durable custody of epoch 1.
  drop.active = true;
  drop.destinations = {4, 5, 6};
  add_successors(sim);
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {4, 5, 6}); }, 120000));
  for (NodeId n : {4, 5, 6}) {
    CHECK(sim.at(n).keeper());
    CHECK(persisted(sim, n).epoch == 0);
    CHECK(!sim.at(n).complete());
  }

  // Well past KEEPER_HANDOVER (the baseline's timeout-only erase).
  uint64_t lost_at = sim.clock;
  CHECK(sim_until(sim, drop, [&] { return sim.clock - lost_at >= KEEPER_HANDOVER + 60000; },
                  KEEPER_HANDOVER + 180000));
  for (NodeId n : {1, 2, 3}) {
    if (!stores_rules(sim, n) || persisted(sim, n).epoch != 1)
      record_failure("d01 former keeper erased its durable epoch-1 copy while the "
                     "elected successors had not confirmed durable persistence",
                     sim, failures);
  }

  // Total power cut. The retained copies are the only way the rules survive.
  drop.active = false;
  sim.air.clear();
  for (NodeId id : {1, 2, 3, 4, 5, 6}) sim.reboot(id);
  bool recovered = sim_until(sim, drop, [&] { return replicated(sim, 1); }, 240000);
  if (!recovered)
    record_failure("d01 mesh rules did not survive a total reboot after the handoff window", sim,
                   failures);
  if (recovered) {
    for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
    bool armed_ok = sim_until(sim, drop,
                              [&] {
                                NodeId executor = elected(sim, 1, "switch-on");
                                return executor != 0 && armed(sim, executor, "switch-on") &&
                                       armed(sim, executor, "switch-off");
                              },
                              180000);
    if (!armed_ok) record_failure("d01 recovered rules did not arm after reboot", sim, failures);
    sim.at(1).set_local(1, "on");
    bool ran = sim_until(sim, drop,
                         [&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000);
    if (!ran) record_failure("d01 recovered rules did not execute after reboot", sim, failures);
  }
}

// D01 partial evidence: the elected successors 4 and 5 confirm durable custody
// of epoch 1, the third (6) also holds it but its receipt never reaches the
// former keepers. Two of three is not proof of handoff: the former keepers must
// still retain their flash copies past KEEPER_HANDOVER, and a total reboot must
// still recover the mesh rules from them.
void d01_two_of_three(int &failures) {
  Sim sim;
  RuleDrop drop;
  drop.step_ms = 100;
  d01_house(sim);
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim_until(sim, drop, [&] { return converged(sim); }, 30000));
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {1, 2, 3}); }, 30000));
  deploy(sim, 1, 1, d01_rules());
  CHECK(sim_until(sim, drop, [&] { return settled(sim, 1); }, 60000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    return persisted(sim, 1).epoch == 1 && persisted(sim, 2).epoch == 1 &&
                           persisted(sim, 3).epoch == 1;
                  },
                  KEEPER_SETTLE + 60000));

  // The third successor's receipts are held back from the start. Rule transfer
  // and every other secure datagram pass, so it becomes a settled keeper with
  // the complete bundle in flash; only the receipt is missing.
  drop.hold_receipts = true;
  drop.receipt_senders = {6};
  add_successors(sim);
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {4, 5, 6}); }, 120000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    for (NodeId n : {4, 5, 6})
                      if (!sim.at(n).complete() || persisted(sim, n).epoch != 1) return false;
                    return true;
                  },
                  KEEPER_SETTLE + 180000));

  // Past KEEPER_HANDOVER the holders see 4 and 5 pinned at the same verified
  // target and 6 silent. They must keep their copies.
  uint64_t lost_at = sim.clock;
  CHECK(sim_until(sim, drop, [&] { return sim.clock - lost_at >= KEEPER_HANDOVER + 60000; },
                  KEEPER_HANDOVER + 180000));
  if (drop.held_receipts.empty())
    record_failure("d01 two-of-three: the third successor never answered at all", sim, failures);
  for (NodeId n : {1, 2, 3}) {
    if (!stores_rules(sim, n) || persisted(sim, n).epoch != 1)
      record_failure("d01 two-of-three: a former keeper erased its durable epoch-1 copy "
                     "on only two of three successor receipts",
                     sim, failures);
  }

  // Total power cut: the retained copies are still the way the rules survive.
  drop.active = false;
  drop.hold_receipts = false;
  sim.air.clear();
  for (NodeId id : {1, 2, 3, 4, 5, 6}) sim.reboot(id);
  bool recovered = sim_until(sim, drop, [&] { return replicated(sim, 1); }, 240000);
  if (!recovered)
    record_failure("d01 two-of-three: mesh rules did not survive a total reboot", sim, failures);
  if (recovered) {
    for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
    bool armed_ok = sim_until(sim, drop,
                              [&] {
                                NodeId executor = elected(sim, 1, "switch-on");
                                return executor != 0 && armed(sim, executor, "switch-on") &&
                                       armed(sim, executor, "switch-off");
                              },
                              180000);
    if (!armed_ok)
      record_failure("d01 two-of-three: recovered rules did not arm", sim, failures);
    sim.at(1).set_local(1, "on");
    bool ran = sim_until(sim, drop,
                         [&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 30000);
    if (!ran) record_failure("d01 two-of-three: recovered rules did not execute", sim, failures);
  }
}

// The exact flash bytes a node holds under "rules" (empty when it stores none).
static std::vector<uint8_t> rules_record(Sim &sim, NodeId node) {
  auto &records = sim.nodes.at(node)->store.records;
  auto it = records.find("rules");
  return it == records.end() ? std::vector<uint8_t>{} : it->second;
}

// D01 read-only retention: once a former keeper has adopted a newer catalog in
// RAM its epoch-1 flash record is the last surviving copy of that epoch while
// the elected successors' custody receipts are outstanding. Persisting the
// newer catalog over it would replace the copy the retention rule protects
// before the handoff is proven. The former keeper must advance RAM only, and
// may drop the read-only copy only once all three elected keepers confirm
// durable custody.
void d01_former_keeper_readonly(int &failures) {
  Sim sim;
  RuleDrop drop;
  drop.step_ms = 100;
  d01_house(sim);
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim_until(sim, drop, [&] { return converged(sim); }, 30000));
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {1, 2, 3}); }, 30000));
  deploy(sim, 1, 1, d01_rules());
  CHECK(sim_until(sim, drop, [&] { return settled(sim, 1); }, 60000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    return persisted(sim, 1).epoch == 1 && persisted(sim, 2).epoch == 1 &&
                           persisted(sim, 3).epoch == 1;
                  },
                  KEEPER_SETTLE + 60000));

  // Three steadier relays take over and durably hold epoch 1, but their custody
  // receipts never reach the former keepers: zero receipts is the strongest
  // case of "no positive handoff evidence".
  drop.hold_receipts = true;
  drop.receipt_senders = {4, 5, 6};
  add_successors(sim);
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {4, 5, 6}); }, 120000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    for (NodeId n : {4, 5, 6})
                      if (!sim.at(n).complete() || persisted(sim, n).epoch != 1) return false;
                    return true;
                  },
                  KEEPER_SETTLE + 180000));

  // Past KEEPER_HANDOVER the former keepers hold an open custody round with no
  // confirmation and must still keep their epoch-1 flash copies.
  uint64_t lost_at = sim.clock;
  CHECK(sim_until(sim, drop, [&] { return sim.clock - lost_at >= KEEPER_HANDOVER + 60000; },
                  KEEPER_HANDOVER + 180000));
  if (drop.held_receipts.empty())
    record_failure("d01 read-only: the elected successors never answered at all", sim, failures);
  for (NodeId n : {1, 2, 3}) {
    if (sim.at(n).keeper())
      record_failure("d01 read-only: a former keeper is still elected", sim, failures);
    if (!stores_rules(sim, n) || persisted(sim, n).epoch != 1)
      record_failure("d01 read-only: a former keeper lost its epoch-1 flash copy before "
                     "any successor confirmed custody",
                     sim, failures);
  }

  // Everything each former keeper held in flash before the newer catalog.
  std::map<NodeId, std::vector<uint8_t>> flash;
  for (NodeId n : {1, 2, 3}) flash[n] = rules_record(sim, n);

  // Freeze the elected successors so epoch 2 cannot replace the epoch-1 copies
  // that still have to vouch for the outstanding custody round.
  drop.active = true;
  drop.destinations = {4, 5, 6};

  // A newer catalog at epoch 2 with the same rule bytes: the former keepers can
  // complete it at once, which makes the flash decision observable immediately.
  auto epoch2 = sim.bundle(2, d01_rules());
  for (NodeId n : {1, 2}) {
    auto installed = sim.at(n).install_bundle(epoch2);
    if (installed != Install::OK)
      record_failure("d01 read-only: direct install_bundle of epoch 2 was refused", sim, failures);
    std::printf("install epoch2 on former keeper %u: %s\n", unsigned(n), install_name(installed));
  }
  // Node 3 gets the same catalog only as a peer CAT, the path a neighbour takes.
  bool adopted = sim_until(sim, drop,
                           [&] {
                             for (NodeId n : {1, 2, 3})
                               if (sim.at(n).epoch() != 2 || !sim.at(n).complete()) return false;
                             return true;
                           },
                           120000);
  if (!adopted)
    record_failure("d01 read-only: the epoch-2 catalog did not reach every former keeper", sim,
                   failures);

  for (NodeId n : {1, 2, 3}) {
    if (sim.at(n).epoch() != 2 || !sim.at(n).complete())
      record_failure("d01 read-only: a former keeper did not advance its RAM catalog to epoch 2",
                     sim, failures);
    if (sim.at(n).persisted_epoch() != 1)
      record_failure("d01 read-only: a former keeper advanced its persisted epoch past the "
                     "still-unconfirmed handoff",
                     sim, failures);
    if (!stores_rules(sim, n) || rules_record(sim, n) != flash[n])
      record_failure("d01 read-only: a former keeper overwrote its read-only epoch-1 flash "
                     "record with the newer catalog",
                     sim, failures);
  }

  // Unfreeze the elected keepers: they confirm custody of the catalog the
  // former keepers now advertise, and only then may the read-only epoch-1
  // flash record go.
  drop.active = false;
  drop.hold_receipts = false;
  bool released = sim_until(sim, drop,
                            [&] {
                              for (NodeId n : {1, 2, 3})
                                if (stores_rules(sim, n)) return false;
                              return true;
                            },
                            KEEPER_HANDOVER + 240000);
  if (!released)
    record_failure("d01 read-only: a former keeper never dropped its superannuated epoch-1 "
                   "flash record after three custody confirmations",
                   sim, failures);
  for (NodeId n : {1, 2, 3}) {
    if (stores_rules(sim, n) || sim.at(n).persisted_epoch() != 0)
      record_failure("d01 read-only: a former keeper kept its epoch-1 flash record after the "
                     "handoff was confirmed",
                     sim, failures);
  }
}

void scenario_d01_handoff() {
  int failures = 0;
  d01_no_receipts(failures);
  d01_two_of_three(failures);
  d01_former_keeper_readonly(failures);
  if (failures) {
    std::printf("FAIL keeper_d01_handoff: %d invariant(s) violated\n", failures);
    std::exit(1);
  }
  std::puts("PASS keeper_d01_handoff");
}

// D01 positive: once all elected successors durably hold epoch 1, the former
// keepers release their redundant copies and steady state is three keepers.
void scenario_d01_positive() {
  Sim sim;
  RuleDrop drop;  // Inactive: rule transfer (and receipts) pass normally.
  drop.step_ms = 100;
  d01_house(sim);
  for (NodeId n : {1, 2, 3}) sim.at(n).set_local(1, "off");
  CHECK(sim_until(sim, drop, [&] { return converged(sim); }, 30000));
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {1, 2, 3}); }, 30000));
  deploy(sim, 1, 1, d01_rules());
  CHECK(sim_until(sim, drop, [&] { return settled(sim, 1); }, 60000));
  CHECK(sim_until(sim, drop,
                  [&] {
                    return persisted(sim, 1).epoch == 1 && persisted(sim, 2).epoch == 1 &&
                           persisted(sim, 3).epoch == 1;
                  },
                  KEEPER_SETTLE + 60000));

  add_successors(sim);
  CHECK(sim_until(sim, drop, [&] { return keepers_are(sim, {4, 5, 6}); }, 120000));
  // The successors receive and durably commit the complete epoch-1 bundle.
  CHECK(sim_until(sim, drop,
                  [&] {
                    for (NodeId n : {4, 5, 6})
                      if (!sim.at(n).complete() || persisted(sim, n).epoch != 1) return false;
                    return true;
                  },
                  KEEPER_SETTLE + 180000));
  // Only then may the former keepers drop their copies.
  CHECK(sim_until(sim, drop,
                  [&] {
                    for (NodeId n : {1, 2, 3})
                      if (stores_rules(sim, n)) return false;
                    return true;
                  },
                  KEEPER_HANDOVER + 240000));

  size_t storing = 0;
  for (auto &[id, node] : sim.nodes) {
    (void)id;
    if (node->up && stores_rules(sim, node->node.id())) ++storing;
  }
  CHECK(storing == 3);
  for (NodeId n : {4, 5, 6}) {
    CHECK(stores_rules(sim, n));
    CHECK(persisted(sim, n).epoch == 1);
  }
  for (NodeId n : {1, 2, 3}) CHECK(!stores_rules(sim, n));
  CHECK(keepers_are(sim, {4, 5, 6}));
  std::puts("PASS keeper_d01_positive");
}

// An unsigned HELLO is link-local discovery: it may schedule a catalog request,
// but it must not become an authenticated epoch veto over ready().
void inject_unsigned_hello(Sim &sim, NodeId target, NodeId claimed, uint32_t epoch, uint8_t scope_id) {
  Hello hello;
  hello.node = claimed;
  hello.boot = 1;  // Valid, but no enrollment or signature backs this frame.
  hello.relay = true;
  hello.scope = scope_id;
  hello.summary = 0x5a5a5a5au;
  hello.epoch = epoch;
  hello.heard.push_back(target);  // Keep the existing adjacency two-way.
  std::vector<uint8_t> body;
  CHECK(encode_hello(hello, body));
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(PacketType::HELLO), 1,
                              claimed, BROADCAST, BROADCAST, 0, 0, 0, 1};
  packet.insert(packet.end(), body.begin(), body.end());
  Vec<std::vector<uint8_t>> datagrams;
  uint16_t next_id = 0;
  CHECK(frame_link(scope_id, claimed, 508, next_id, packet, datagrams));
  for (auto &datagram : datagrams)
    sim.at(target).receive(scope_id, datagram.data(), datagram.size());
}

// R04: unsigned higher epoch hints cannot suppress a valid local rule.
void scenario_r04_unsigned_epoch() {
  Sim sim;
  house(sim);
  for (NodeId n : {1, 2, 3, 5}) sim.at(n).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  deploy(sim, 4, 1, house_rules());
  CHECK(sim.until([&] { return settled(sim, 1); }, 60000));
  // The switch-on executor is bulb A; it holds signed epoch 1 and is running.
  CHECK(elected(sim, 1, "switch-on") == 2);
  CHECK(sim.at(2).executing());

  // An unauthenticated peer claims epoch 999. There is no signed catalog for it
  // and no enrollment; only the unsigned HELLO carries the claim.
  inject_unsigned_hello(sim, 2, 9, 999, IP);
  sim.step();  // loop() re-evaluates ready()

  int failures = 0;
  if (!sim.at(2).executing())
    record_failure("r04 unsigned HELLO epoch 999 suppressed ready()/local execution", sim,
                   failures);
  sim.at(1).set_local(1, "on");
  bool ran = sim.until([&] { return local(sim, 2, 1) == "on" && local(sim, 3, 1) == "on"; }, 8000);
  if (!ran)
    record_failure("r04 unsigned HELLO epoch 999 stopped the held rule from executing", sim,
                   failures);
  if (failures) {
    std::printf("FAIL reconcile_r04_unsigned_epoch: %d invariant(s) violated\n", failures);
    std::exit(1);
  }
  std::puts("PASS reconcile_r04_unsigned_epoch");
}

}  // namespace

int main(int argc, char **argv) {
  CHECK(argc == 3);
  image_dir = argv[1];
  std::string name = argv[2];
  if (name == "d01_handoff") scenario_d01_handoff();
  else if (name == "d01_positive") scenario_d01_positive();
  else if (name == "r04_unsigned_epoch") scenario_r04_unsigned_epoch();
  else {
    std::fprintf(stderr, "unknown scenario\n");
    return 2;
  }
  return 0;
}
