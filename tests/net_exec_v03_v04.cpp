// Reuse the signed simulator, rule encoder and fake clock.
#define main mesh_sim_main
#include "net_sim.cpp"
#undef main

using Bytes = std::vector<uint8_t>;

class PairWire {
 public:
  explicit PairWire(Sim &sim) : sim_(sim) {}

  // Extract a genuine pairwise message from the direct IP link without
  // delivering it. The tests below use only single-datagram control messages.
  Bytes take(NodeId from, NodeId to, Inner type) {
    for (auto it = sim_.air.begin(); it != sim_.air.end(); ++it) {
      auto &d = *it;
      if (d.from != from || d.to != to || d.data.size() < LINK_HEADER + PACKET_HEADER + 37 ||
          d.data[4] || d.data[LINK_HEADER + 3] != uint8_t(PacketType::SECURE)) continue;
      const auto *packet = d.data.data() + LINK_HEADER;
      Reader r(packet + PACKET_HEADER, d.data.size() - LINK_HEADER - PACKET_HEADER);
      auto sender_boot = r.u32(), receiver_boot = r.u32();
      auto nonce = r.bytes<12>();
      auto aad = associated(packet, sender_boot, receiver_boot);
      Bytes plain(r.remaining() - 16);
      auto key = pair_key(from, to);
      CHECK(sim_.crypto.open(key, nonce.data(), aad.data(), aad.size(), r.cursor(), r.remaining(), plain.data()));
      if (plain.front() != uint8_t(type)) continue;
      sim_.air.erase(it);
      plain.erase(plain.begin());
      return plain;
    }
    std::fprintf(stderr, "Missing pair message %u from %u to %u\n", unsigned(type), unsigned(from), unsigned(to));
    CHECK(false);
    return {};
  }

  bool have(NodeId from, NodeId to, Inner type) {
    for (auto &d : sim_.air) {
      if (d.from != from || d.to != to || d.data.size() < LINK_HEADER + PACKET_HEADER + 37 ||
          d.data[4] || d.data[LINK_HEADER + 3] != uint8_t(PacketType::SECURE)) continue;
      const auto *packet = d.data.data() + LINK_HEADER;
      Reader r(packet + PACKET_HEADER, d.data.size() - LINK_HEADER - PACKET_HEADER);
      auto sender_boot = r.u32(), receiver_boot = r.u32();
      auto nonce = r.bytes<12>();
      auto aad = associated(packet, sender_boot, receiver_boot);
      Bytes plain(r.remaining() - 16);
      auto key = pair_key(from, to);
      CHECK(sim_.crypto.open(key, nonce.data(), aad.data(), aad.size(), r.cursor(), r.remaining(), plain.data()));
      if (plain.front() == uint8_t(type)) return true;
    }
    return false;
  }

  void deliver(NodeId from, NodeId to, Inner type, const Bytes &inner) {
    auto id = ++ident_;
    Bytes packet{'E', 'N', VERSION, uint8_t(PacketType::SECURE), MAX_HOPS, from, to, to,
                 uint8_t(id >> 24), uint8_t(id >> 16), uint8_t(id >> 8), uint8_t(id)};
    auto sender_boot = sim_.at(from).boot_count(), receiver_boot = sim_.at(to).boot_count();
    auto aad = associated(packet.data(), sender_boot, receiver_boot);
    std::array<uint8_t, 12> nonce{};
    CHECK(sim_.crypto.random(nonce.data(), nonce.size()));
    Writer w(packet);
    w.u32(sender_boot); w.u32(receiver_boot); w.bytes(nonce);
    Bytes plain{uint8_t(type)};
    plain.insert(plain.end(), inner.begin(), inner.end());
    auto offset = packet.size();
    packet.resize(offset + plain.size() + 16);
    CHECK(sim_.crypto.seal(pair_key(from, to), nonce.data(), aad.data(), aad.size(),
                           plain.data(), plain.size(), packet.data() + offset));
    Vec<Bytes> datagrams;
    uint16_t fragment = uint16_t(id);
    CHECK(frame_link(IP, from, 508, fragment, packet, datagrams));
    for (auto &d : datagrams) sim_.at(to).receive(IP, d.data(), d.size());
  }

 private:
  SymmetricKey pair_key(NodeId from, NodeId to) {
    SymmetricKey shared{};
    CHECK(sim_.crypto.ecdh(identity_seed(sim_, from), sim_.at(to).public_key(), shared));
    const uint8_t salt[] = {'e','d','g','e','-','n','e','t',' ','p','a','i','r',' ','v','1'};
    const uint8_t info[] = {'E','N','K','1',std::min(from,to),std::max(from,to)};
    return sim_.crypto.hkdf(salt, sizeof(salt), shared.data(), shared.size(), info);
  }

  static Bytes associated(const uint8_t *packet, uint32_t sender_boot, uint32_t receiver_boot) {
    Bytes aad{packet[2], packet[3], packet[5], packet[6], packet[8], packet[9], packet[10], packet[11]};
    Writer w(aad);
    w.u32(sender_boot); w.u32(receiver_boot);
    return aad;
  }

  Sim &sim_;
  uint32_t ident_{0x90000000};
};

struct GrantAck {
  explicit GrantAck(const Bytes &bytes) {
    Reader in(bytes.data(), bytes.size());
    epoch = in.u32();
    result = SubResult(in.u8());
    CHECK(in.u8() == 1);
    request_epoch = in.u32();
    revision = in.u64();
    nonce = in.bytes<16>();
    hash = in.bytes<32>();
    token = in.u64();
    duration = in.u32();
    CHECK(in.complete());
  }
  Bytes encode() const {
    Bytes out;
    Writer w(out);
    w.u32(epoch); w.u8(uint8_t(result)); w.u8(1); w.u32(request_epoch);
    w.u64(revision); w.bytes(nonce); w.bytes(hash); w.u64(token); w.u32(duration);
    return out;
  }

  uint32_t epoch, request_epoch, duration;
  SubResult result;
  uint64_t revision, token;
  std::array<uint8_t, 16> nonce;
  std::array<uint8_t, 32> hash;
};

static RuleSpec mixed_switch() {
  return rule("switch-on", "switch_on", {1}, {trig("press", "binary_sensor.wall_switch", "on")},
              {sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
               sym("light.bulb_a", 1, 2, ACCESS_COMMAND),
               sym("light.bulb_b", 2, 1, ACCESS_COMMAND)});
}

static void absent_grant() {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch"), topic(2, "light.bulb_a", true)});
  sim.add(2, {ip}, {topic(1, "light.bulb_b", true)});
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  sim.run(6000);
  deploy(sim, 1, 1, {mixed_switch()});
  CHECK(running(sim, 1, "switch-on") && !armed(sim, 1, "switch-on"));
  sim.at(1).set_local(1, "on");
  sim.at(1).loop();
  CHECK(sim.at(1).counters().rule_runs == 0 && sim.at(1).pending_commands() == 0);
  CHECK(sim.nodes[1]->platform.commands.empty());
}

static void mixed() {
  Sim sim;
  PairWire wire(sim);
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch"), topic(2, "light.bulb_a", true),
                   topic(3, "binary_sensor.enabled")});
  sim.add(2, {ip}, {topic(1, "light.bulb_b", true), topic(2, "binary_sensor.motion")});
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  sim.run(6000);
  auto r = mixed_switch();
  r.automation_id = "mixed"; r.image = image("mixed");
  r.symbols.push_back(sym("binary_sensor.motion", 2, 2, ACCESS_READ));
  r.symbols.push_back(sym("binary_sensor.enabled", 1, 3, ACCESS_READ));
  deploy(sim, 2, 1, {r});
  deploy(sim, 1, 1, {r});
  auto pulse = [&] {
    sim.at(1).set_local(1, "off");
    sim.at(1).set_local(1, "on");
    sim.at(1).loop();
  };
  auto no_effects = [&] {
    CHECK(sim.at(1).counters().rule_runs == 0 && sim.at(1).pending_commands() == 0);
    CHECK(sim.nodes[1]->platform.commands.empty() && sim.nodes[2]->platform.commands.empty());
  };
  CHECK(running(sim, 1, "mixed") && !armed(sim, 1, "mixed"));
  pulse();
  no_effects();
  auto request = wire.take(1, 2, Inner::SUB);
  sim.air.clear();
  wire.deliver(1, 2, Inner::SUB, request);
  auto empty_key = wire.take(2, 1, Inner::KEY);
  auto ok = wire.take(2, 1, Inner::SUB_ACK);
  sim.air.clear();

  auto wrong = GrantAck(ok);
  wrong.hash[0] ^= 1;
  wire.deliver(2, 1, Inner::SUB_ACK, wrong.encode());
  CHECK(!sim.at(1).subscriptions().front().acked);
  pulse();
  no_effects();
  auto refused = GrantAck(ok);
  refused.result = SubResult::REFUSED;
  refused.token = refused.duration = 0;
  wire.deliver(2, 1, Inner::SUB_ACK, refused.encode());
  CHECK(sim.at(1).subscriptions().front().result == SubResult::REFUSED);
  pulse();
  no_effects();

  sim.run(sim.at(1).config().timing.sub_refresh - 20);
  sim.clock += 20;
  sim.at(1).loop();
  request = wire.take(1, 2, Inner::SUB);
  sim.air.clear();
  wire.deliver(1, 2, Inner::SUB, request);
  ok = wire.take(2, 1, Inner::SUB_ACK);
  wire.deliver(2, 1, Inner::SUB_ACK, ok);
  wire.deliver(2, 1, Inner::KEY, empty_key);
  CHECK(sim.at(1).subscriptions().front().acked && !armed(sim, 1, "mixed"));
  CHECK(sim.at(1).inputs().front().keyed && !sim.at(1).inputs().front().known);
  sim.at(2).set_local(2, "on");
  CHECK(sim.until([&] {
    std::string value;
    return sim.at(1).input(2, 2, value) && value == "on";
  }, 1000));
  CHECK(!armed(sim, 1, "mixed"));
  pulse();
  no_effects();

  // The local cache supplies the final baseline. The skipped ON stays skipped.
  sim.at(1).set_local(3, "on");
  CHECK(armed(sim, 1, "mixed"));
  no_effects();
  pulse();
  sim.run(200);
  CHECK(sim.at(1).counters().rule_runs == 1);
  CHECK(sim.nodes[1]->platform.commands.size() == 1 && sim.nodes[2]->platform.commands.size() == 1);
}

static void local_event() {
  Sim sim;
  auto output = topic(2, "light.bulb_a", true);
  output.readable = false;
  NodeConfig config;
  config.node = 1;
  config.scopes = {scope(IP, LinkType::IP, 508, 1)};
  config.topics = {topic(1, "event.press", false, TopicKind::EVENT), output, topic(3, "binary_sensor.enabled")};
  auto node = std::make_unique<SimNode>(sim, 1, sim.crypto);
  CHECK(node->node.configure(config));
  node->node.boot();
  node->node.set_local(3, "on");  // Sampled while the mesh is still unenrolled.
  auto cert = sim.sign_cert(1, ROLE_RELAY, 1, node->node.public_key());
  CHECK(node->node.install_credentials(sim.anchor, encode_cert(cert)) == Install::OK);
  sim.nodes.emplace(1, std::move(node));
  sim.segments[IP].insert(1);
  sim.run(6000);
  deploy(sim, 1, 1, {rule("local-event", "local_event", {1}, {trig("press", "event.press", {})},
                       {sym("event.press", 1, 1, ACCESS_READ, TopicKind::EVENT),
                        sym("light.bulb_a", 1, 2, ACCESS_COMMAND),
                        sym("binary_sensor.enabled", 1, 3, ACCESS_READ)})});
  CHECK(armed(sim, 1, "local-event") && sim.at(1).subscriptions().empty());
  CHECK(local(sim, 1, 2) == "<unknown>");
  sim.at(1).set_local(1, "pressed");
  sim.run(100);
  CHECK(sim.at(1).counters().rule_runs == 1 && local(sim, 1, 2) == "on");
}

static void ordered_sub() {
  Sim sim;
  PairWire wire(sim);
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch"), topic(2, "light.bulb_a", true)});
  sim.add(2, {ip}, {topic(1, "light.bulb_b", true)});
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto mixed_rule = mixed_switch();
  // Both nodes hold the same signed catalog, so the publisher authorizes the
  // later reinstall of the identical digest.
  deploy(sim, 2, 1, {mixed_rule});
  deploy(sim, 1, 1, {mixed_rule});
  CHECK(sim.until([&] { return armed(sim, 1, "switch-on"); }, 30000));
  sim.air.clear();

  // Capture an actual withdrawal and the later install through the
  // authenticated catalog. R04 abolished the unsigned HELLO epoch pause, so a
  // signed higher epoch withdraws the rule (epoch 2) and republishes the same
  // digest (epoch 3); no unauthenticated frame can fence execution.
  deploy(sim, 1, 2, {});
  sim.at(1).loop();
  auto withdrawal = wire.take(1, 2, Inner::SUB);
  CHECK(withdrawal[4] == 0 && !running(sim, 1, "switch-on"));
  sim.air.clear();
  deploy(sim, 1, 3, {mixed_rule});
  deploy(sim, 2, 3, {mixed_rule});
  sim.at(1).loop();
  auto install = wire.take(1, 2, Inner::SUB);
  CHECK(install[4] == 1 && !armed(sim, 1, "switch-on"));
  sim.air.clear();
  wire.deliver(1, 2, Inner::SUB, install);
  auto ok = wire.take(2, 1, Inner::SUB_ACK);
  auto grant = GrantAck(ok);
  CHECK(grant.result == SubResult::OK && grant.token && grant.duration);
  CHECK(lease_rules(sim, 2, 1) == 1);

  wire.deliver(1, 2, Inner::SUB, withdrawal);
  CHECK(lease_rules(sim, 2, 1) == 1);
  sim.at(1).set_local(1, "on");
  sim.at(1).loop();
  CHECK(sim.at(1).counters().rule_runs == 0 && sim.nodes[1]->platform.commands.empty());

  sim.clock += 100;
  wire.deliver(1, 2, Inner::SUB, install);
  auto retry = GrantAck(wire.take(2, 1, Inner::SUB_ACK));
  CHECK(retry.token == grant.token && retry.duration + 100 == grant.duration &&
        retry.revision == grant.revision && retry.nonce == grant.nonce && retry.hash == grant.hash);
  auto conflict = install;
  conflict[conflict.size() - 33] ^= 1;
  auto rejects = sim.at(2).counters().rejected;
  wire.deliver(1, 2, Inner::SUB, conflict);
  CHECK(sim.at(2).counters().rejected == rejects + 1 && lease_rules(sim, 2, 1) == 1);

  wire.deliver(2, 1, Inner::SUB_ACK, ok);
  CHECK(armed(sim, 1, "switch-on") && sim.nodes[1]->platform.commands.empty());
  sim.at(1).set_local(1, "off");
  sim.at(1).set_local(1, "on");
  sim.run(200);
  CHECK(sim.nodes[1]->platform.commands.size() == 1 && sim.nodes[2]->platform.commands.size() == 1);
  sim.air.clear();
  sim.clock += grant.duration;
  wire.deliver(2, 1, Inner::SUB_ACK, ok);
  CHECK(!armed(sim, 1, "switch-on"));
}

struct RemoteExecution {
  Sim sim;
  PairWire wire{sim};

  explicit RemoteExecution(bool known_state) {
    auto ip = scope(IP, LinkType::IP, 508, 1);
    sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch"),
                     topic(2, "event.motion_pulse", false, TopicKind::EVENT)});
    sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)});
    if (known_state) sim.at(1).set_local(1, "off");
    sim.at(1).set_local(2, "prime");
    CHECK(sim.until([&] { return converged(sim); }, 30000));
    sim.run(6000);
  }

  void deploy_rule(const RuleSpec &rule) {
    deploy(sim, 1, 1, {rule});
    deploy(sim, 2, 1, {rule});
    sim.air.clear();
    sim.at(2).loop();
  }

  void deliver_sub() {
    auto request = wire.take(2, 1, Inner::SUB);
    sim.air.clear();
    wire.deliver(2, 1, Inner::SUB, request);
  }

  Node::InputView input() {
    auto inputs = sim.at(2).inputs();
    CHECK(inputs.size() == 1);
    return inputs.front();
  }
};

static RuleSpec remote_hold() {
  auto r = rule("member-hold", "member_hold", {2}, {trig("press", "binary_sensor.wall_switch", "on", 10000)},
                {sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
                 sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                 sym("light.bulb_b", 2, 2, ACCESS_COMMAND)});
  // STATE mode keeps the grant at the full lease; an ACTION grant is capped at
  // ACTION_DEADLINE, which cannot outlive a forward continuity window.
  r.mode = RuleMode::STATE;
  return r;
}

static void lapsed_grant_requires_new_key() {
  RemoteExecution probe(true);
  auto &sim = probe.sim;
  auto &wire = probe.wire;
  probe.deploy_rule(remote_hold());
  probe.deliver_sub();
  auto first = GrantAck(wire.take(1, 2, Inner::SUB_ACK));
  first.duration = 4000;
  wire.deliver(1, 2, Inner::SUB_ACK, first.encode());
  auto key = wire.take(1, 2, Inner::KEY);
  wire.deliver(1, 2, Inner::KEY, key);
  CHECK(armed(sim, 2, "member-hold"));

  sim.clock += 2100;
  sim.at(2).loop();
  probe.deliver_sub();
  auto renewal = wire.take(1, 2, Inner::SUB_ACK);
  sim.clock += 2000;  // Original grant lapsed while the renewal was in flight.
  wire.deliver(1, 2, Inner::SUB_ACK, renewal);
  CHECK(sim.at(2).subscriptions().front().acked);
  CHECK(!probe.input().keyed && !probe.input().known && !armed(sim, 2, "member-hold"));

  wire.deliver(2, 1, Inner::KEY_REQ, {1});
  wire.deliver(1, 2, Inner::KEY, wire.take(1, 2, Inner::KEY));
  CHECK(probe.input().known && armed(sim, 2, "member-hold"));
}

static void fresh_remote_state_is_baseline() {
  RemoteExecution probe(false);
  auto &sim = probe.sim;
  auto &wire = probe.wire;
  probe.deploy_rule(remote_hold());
  probe.deliver_sub();
  wire.deliver(1, 2, Inner::SUB_ACK, wire.take(1, 2, Inner::SUB_ACK));
  wire.deliver(1, 2, Inner::KEY, wire.take(1, 2, Inner::KEY));
  CHECK(probe.input().keyed && !probe.input().known);
  CHECK(!armed(sim, 2, "member-hold"));

  sim.at(1).set_local(1, "off");
  sim.air.clear();
  sim.at(1).set_local(1, "on");  // First observed PUB is marked live.
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 1000));
  CHECK(probe.input().value == "on" && sim.at(2).counters().trigger_matches == 0);
  sim.run(10100);
  CHECK(sim.at(2).counters().rule_runs == 0);
  sim.at(1).set_local(1, "off");
  sim.run(100);
  sim.at(1).set_local(1, "on");
  sim.run(10100);
  CHECK(sim.at(2).counters().rule_runs == 1);
}

static void readiness_gap_cancels_hold() {
  RemoteExecution probe(true);
  auto &sim = probe.sim;
  probe.deploy_rule(remote_hold());
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 5000));
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().trigger_matches == 1; }, 1000));
  // R04 abolished unsigned HELLO epoch vetoes. Only an anchor-signed catalog
  // fences execution now: adopting a higher epoch invalidates the grant and
  // clears the pending hold.
  auto catalog = sim.catalog(2, {Sim::encode_rule(remote_hold())});
  std::vector<uint8_t> body;
  CHECK(encode_catalog(catalog, body));
  probe.wire.deliver(1, 2, Inner::CAT, body);
  CHECK(!armed(sim, 2, "member-hold"));
  // The mesh re-establishes the same digest under epoch 2; the stale hold must
  // not survive that authenticated readiness fence.
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 30000));
  sim.run(10100);
  CHECK(sim.at(2).counters().rule_runs == 0 && sim.nodes[2]->platform.commands.empty());
}

static void event_key_preserves_pending_pub() {
  RemoteExecution probe(true);
  auto &sim = probe.sim;
  auto &wire = probe.wire;
  probe.deploy_rule(rule("pulse-light", "pulse", {2}, {trig("pulse", "event.motion_pulse", {})},
                         {sym("event.motion_pulse", 1, 2, ACCESS_READ, TopicKind::EVENT),
                          sym("light.bulb_b", 2, 2, ACCESS_COMMAND)}));
  CHECK(sim.until([&] { return armed(sim, 2, "pulse-light"); }, 5000));
  auto seq = probe.input().seq;
  sim.at(1).set_local(2, "live");
  sim.air.clear();  // Lose the live PUB, then request the key before its retry.
  wire.deliver(2, 1, Inner::KEY_REQ, {2});
  wire.deliver(1, 2, Inner::KEY, wire.take(1, 2, Inner::KEY));
  CHECK(probe.input().keyed && probe.input().seq == seq);
  CHECK(sim.until([&] { return sim.at(2).counters().rule_runs == 1; }, 5000));
  sim.run(2000);
  CHECK(sim.at(2).counters().rule_runs == 1 && local(sim, 2, 2) == "on");
}

static void discontinuity_invalidates_grants(bool backward) {
  RemoteExecution probe(true);
  auto &sim = probe.sim;
  probe.deploy_rule(remote_hold());
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 5000));
  auto &timing = sim.at(2).config().timing;
  // Refresh before arming the hold: a forward discontinuity must fence a lease
  // that still has almost its full lifetime, not merely let it expire.
  CHECK(sim.until([&] { return probe.wire.have(2, 1, Inner::SUB); }, timing.sub_refresh * 2));
  probe.wire.deliver(2, 1, Inner::SUB, probe.wire.take(2, 1, Inner::SUB));
  probe.wire.deliver(1, 2, Inner::SUB_ACK, probe.wire.take(1, 2, Inner::SUB_ACK));
  CHECK(armed(sim, 2, "member-hold"));
  sim.air.clear();
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().trigger_matches == 1; }, 1000));
  sim.air.clear();
  if (backward) {
    --sim.clock;
  } else {
    // Advance just past the 99 % continuity window while the publisher's 90 s
    // lease still has remaining lifetime, so only the discontinuity branch can
    // explain the invalidation.
    sim.clock += timing.lease - timing.lease / 100 + 1;
  }
  CHECK(!armed(sim, 2, "member-hold"));
  // A live grant survives this jump until the next observation; the fenced
  // lease, not expiry, is what the forward-discontinuity path clears.
  CHECK(lease_rules(sim, 1, 2) == 1);
  sim.at(1).loop();
  CHECK(lease_rules(sim, 1, 2) == 0);
  sim.at(2).loop();
  CHECK(!sim.at(2).subscriptions().front().acked && !probe.input().keyed && !probe.input().known);
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 30000));
  sim.run(10100);
  CHECK(sim.at(2).counters().rule_runs == 0 && sim.nodes[2]->platform.commands.empty());
}

static void reboot() {
  Sim sim;
  PairWire wire(sim);
  auto ip = scope(IP, LinkType::IP, 508, 1);
  sim.add(1, {ip}, {topic(1, "binary_sensor.wall_switch"),
                   topic(2, "event.motion_pulse", false, TopicKind::EVENT)});
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true),
                   topic(3, "binary_sensor.enabled"), topic(4, "light.unrelated", true)});
  sim.at(1).set_local(1, "off");
  sim.at(2).set_local(3, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto inputs = Vec<Symbol>{sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
                            sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                            sym("light.bulb_b", 2, 2, ACCESS_COMMAND)};
  auto hold = rule("member-hold", "member_hold", {2}, {trig("press", "binary_sensor.wall_switch", "on", 10000)}, inputs);
  auto delay = rule("delay-off", "delay_off", {2}, {trig("press", "binary_sensor.wall_switch", "on")}, inputs);
  auto other = rule("local-hold", "local_hold", {2}, {trig("enabled", "binary_sensor.enabled", "on", 10000)},
                    {sym("binary_sensor.enabled", 2, 3, ACCESS_READ), sym("light.unrelated", 2, 4, ACCESS_COMMAND)});
  auto event = rule("pulse-light", "pulse", {2}, {trig("pulse", "event.motion_pulse", {})},
                    {sym("event.motion_pulse", 1, 2, ACCESS_READ, TopicKind::EVENT),
                     sym("light.bulb_b", 2, 2, ACCESS_COMMAND)});
  auto dependent = rule("dependent-hold", "dependent_hold", {2},
                        {trig("enabled", "binary_sensor.enabled", "on", 10000)},
                        {sym("binary_sensor.enabled", 2, 3, ACCESS_READ),
                         sym("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
                         sym("light.bulb_a", 2, 1, ACCESS_COMMAND)});
  Vec<RuleSpec> rules{hold, delay, other, event, dependent};
  deploy(sim, 2, 1, rules);
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold") && armed(sim, 2, "local-hold") &&
                               armed(sim, 2, "pulse-light"); }, 30000));
  sim.at(1).set_local(1, "on");
  sim.at(2).set_local(3, "on");
  auto started = sim.clock;
  sim.run(4000);
  CHECK(sim.at(2).counters().rule_runs == 1 && sim.nodes[2]->platform.commands.empty());

  // A HELLO advertising a different boot leaves the authenticated inputs and grant intact.
  Hello hint{1, 99, true, IP, 0, 1, {2}};
  Bytes packet{'E','N',VERSION,uint8_t(PacketType::HELLO),1,1,BROADCAST,BROADCAST,0,0,0,227};
  CHECK(encode_hello(hint, packet));
  Vec<Bytes> datagrams;
  uint16_t fragment = 0;
  CHECK(frame_link(IP, 1, 508, fragment, packet, datagrams));
  for (auto &d : datagrams) sim.at(2).receive(IP, d.data(), d.size());
  CHECK(armed(sim, 2, "member-hold"));

  sim.reboot(1);
  // Restore the same catalog immediately so this probe isolates subscription
  // recovery and reaches the old hold deadlines after it has rearmed.
  deploy(sim, 1, 1, rules);
  CHECK(sim.until([&] {
    for (auto &input : sim.at(2).inputs())
      if (input.publisher == 1 && input.topic == 1)
        return input.keyed && !input.known && input.value.empty() && input.seq == 0;
    return false;
  }, 4000));
  CHECK(!armed(sim, 2, "member-hold") && armed(sim, 2, "local-hold"));
  std::string value;
  CHECK(!sim.at(2).input(1, 1, value));

  // Authenticated envelope from the new boot with old embedded sequence.
  Bytes old_sequence_key;
  Writer k(old_sequence_key);
  k.u8(1); k.u32(41); k.bytes(SymmetricKey{}); k.u64((uint64_t(1) << 32) | 999);
  k.u8(3); k.text("on", MAX_VALUE);
  auto rejected = sim.at(2).counters().rejected;
  wire.deliver(1, 2, Inner::KEY, old_sequence_key);
  CHECK(sim.at(2).counters().rejected == rejected + 1 && !sim.at(2).input(1, 1, value));

  // Drop the first publication so the first observed value is marked live.
  sim.at(1).set_local(1, "off");
  sim.air.clear();
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return armed(sim, 2, "member-hold"); }, 1000));
  CHECK(sim.at(2).counters().rule_runs == 1 && sim.at(2).counters().trigger_matches == 4);
  sim.at(1).set_local(2, "pulse");
  CHECK(sim.until([&] { return sim.nodes[2]->platform.commands.size() == 1; }, 1000));

  // Cross the old deadlines while armed again, with no transition to clear
  // either old hold. Only the unrelated hold and pre-reboot delay may fire.
  CHECK(sim.clock < started + 10000);
  sim.run(started + 10100 - sim.clock);
  auto &applied = sim.nodes[2]->platform.commands;
  CHECK(applied.size() == 4 && sim.at(2).counters().rule_runs == 3);
  CHECK(std::count(applied.begin(), applied.end(), std::make_pair(uint8_t(4), std::string("on"))) == 1);
  CHECK(std::count_if(applied.begin(), applied.end(), [](const auto &command) { return command.second == "off"; }) == 2);

  sim.at(1).set_local(1, "off");
  sim.run(100);
  sim.at(1).set_local(1, "on");
  CHECK(sim.until([&] { return sim.at(2).counters().trigger_matches == 7; }, 1000));
  CHECK(applied.size() == 4 && sim.at(2).counters().rule_runs == 4);
  sim.run(10100);
  CHECK(applied.size() == 8 && sim.at(2).counters().rule_runs == 5);

  // The verified incarnation survives LSA expiry, while this clock jump
  // invalidates the grant. The next boot can still establish a fresh LSA.
  sim.air.clear();
  sim.clock += sim.at(2).config().timing.lsa_lifetime + 1;
  sim.at(2).loop();
  CHECK(!sim.at(2).lsas().find(1) && !sim.at(2).input(1, 1, value));
  CHECK(sim.at(2).lsas().verified_boot(1) == 2);
  sim.reboot(1);
  CHECK(sim.until([&] {
    auto *lsa = sim.at(2).lsas().find(1);
    return lsa && lsa->boot == 3;
  }, 30000));
  CHECK(!sim.at(2).input(1, 1, value));

}

static void cancel_delay(bool remap) {
  Sim sim;
  auto ip = scope(IP, LinkType::IP, 508, 1);
  auto input = topic(1, "binary_sensor.wall_switch");
  input.foreign = true;
  sim.add(1, {ip}, {input}, ROLE_RELAY | ROLE_GATEWAY);
  sim.add(2, {ip}, {topic(1, "light.bulb_a", true), topic(2, "light.bulb_b", true)});
  sim.at(1).set_hosted({{9, 1, 1}});
  sim.at(1).set_local(1, "off");
  CHECK(sim.until([&] { return converged(sim); }, 30000));
  auto delayed = rule("delay-off", "delay_off", {2}, {trig("press", "binary_sensor.wall_switch", "on")},
                      {sym("binary_sensor.wall_switch", 9, 1, ACCESS_READ),
                       sym("light.bulb_a", 2, 1, ACCESS_COMMAND),
                       sym("light.bulb_b", 2, 2, ACCESS_COMMAND)});
  deploy(sim, 2, 1, {delayed});
  CHECK(sim.until([&] { return armed(sim, 2, "delay-off"); }, 30000));
  sim.at(1).set_local(1, "on");
  sim.run(1000);
  CHECK(sim.at(2).counters().rule_runs == 1 && sim.nodes[2]->platform.commands.empty());
  if (remap) {
    sim.at(1).set_hosted({});
    CHECK(sim.until([&] { return !armed(sim, 2, "delay-off"); }, 5000));
    sim.at(1).set_hosted({{9, 1, 1}});
    CHECK(sim.until([&] { return armed(sim, 2, "delay-off"); }, 5000));
  } else {
    auto revoked = sim.sign_cert(2, ROLE_REVOKED, 2, sim.at(2).public_key());
    CHECK(sim.at(2).install_cert(encode_cert(revoked)) == Install::OK);
    CHECK(!running(sim, 2, "delay-off"));
  }
  sim.run(12000);
  CHECK(sim.nodes[2]->platform.commands.empty());
}

int main(int argc, char **argv) {
  CHECK(argc == 3);
  image_dir = argv[1];
  auto scenario = std::string(argv[2]);
  if (scenario == "absent_grant") absent_grant();
  else if (scenario == "mixed") {
    mixed();
    lapsed_grant_requires_new_key();
    fresh_remote_state_is_baseline();
    readiness_gap_cancels_hold();
    event_key_preserves_pending_pub();
    discontinuity_invalidates_grants(true);
    discontinuity_invalidates_grants(false);
  }
  else if (scenario == "local_event") local_event();
  else if (scenario == "ordered_sub") ordered_sub();
  else if (scenario == "reboot") reboot();
  else if (scenario == "remap") cancel_delay(true);
  else if (scenario == "authority") cancel_delay(false);
  else CHECK(false);
}
