// T03/R05 fail-first regressions for protocol-safety-design.md section 4b.
//
// T03: an origin's own freshness. An identical relayed LSA must not renew an
// expired one, the expired bytes must not resurrect a route, while a genuinely
// newer (boot, counter) must, and an origin must never fall back behind the
// counter it already signed in the same boot - not even across an authenticated
// suspension and same-key re-enrolment.
//
// R05: pending LSA verification. A valid candidate pinned before verification
// must install even when an invalid higher-version candidate arrives while the
// verifier is busy; an invalid-first arrival costs one verification turn only,
// and a valid candidate refused by a busy slot must still install when the very
// same packet is retried after the invalid one is rejected.
//
// Section 4b is not implemented at baseline 851a81e, so the reproducing checks
// below fail on purpose. They are plain assertions (no xfail/skip): the same
// binary must pass unchanged once 4b lands. Real Ed25519 signatures over real
// ENL1/ENC1 bytes; no mocked crypto, no hardware.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#define main original_net_sim_main
#include "net_sim.cpp"
#undef main

namespace {

constexpr uint8_t kScope = 1;
constexpr uint64_t kSecond = 1000;
constexpr uint64_t kLifetime = 950000;  // NodeConfig::timing.lsa_lifetime.
constexpr size_t kFlushPackets = 300;   // Node's duplicate cache holds 256 ids.

ScopeConfig one_scope() { return scope(kScope, LinkType::IP, 508, 1); }

Lsa make_lsa(NodeId node, uint32_t boot, uint32_t counter, bool relay, std::vector<NodeId> neighbours) {
  Lsa lsa;
  lsa.node = node;
  lsa.boot = boot;
  lsa.counter = counter;
  lsa.relay = relay;
  lsa.scopes.push_back(LsaScope{one_scope(), std::move(neighbours)});
  return lsa;
}

// Sign with the identity key the owning Node generated at boot.
void sign_lsa(Sim &sim, Lsa &lsa) {
  auto &record = sim.nodes.at(lsa.node)->store.records.at("identity");
  CHECK(record.size() >= 4 + PRIVATE_KEY);
  PrivateKey key{};
  std::copy_n(record.begin() + 4, PRIVATE_KEY, key.begin());
  std::vector<uint8_t> body;
  CHECK(encode_lsa_body(lsa, body));
  CHECK(sim.crypto.sign(key, body.data(), body.size(), lsa.signature));
}

std::vector<uint8_t> make_packet(PacketType type, NodeId from, uint8_t hops, uint32_t ident,
                                 const std::vector<uint8_t> &body) {
  std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(type), hops, from, BROADCAST, BROADCAST,
                              uint8_t(ident >> 24), uint8_t(ident >> 16), uint8_t(ident >> 8), uint8_t(ident)};
  packet.insert(packet.end(), body.begin(), body.end());
  CHECK(packet.size() <= MAX_PACKET);
  return packet;
}

std::vector<uint8_t> lsa_packet(const Lsa &lsa, uint8_t hops, uint32_t ident) {
  std::vector<uint8_t> body;
  CHECK(encode_lsa(lsa, body));
  return make_packet(PacketType::LSA, lsa.node, hops, ident, body);
}

std::vector<uint8_t> cert_packet(const Cert &cert, uint8_t hops, uint32_t ident) {
  return make_packet(PacketType::CERT, cert.node, hops, ident, encode_cert(cert));
}

// One whole (unfragmented) link datagram, addressed to `observer` and handed to
// it by `link_sender` exactly as the link layer would.
void inject(Sim &sim, NodeId observer, NodeId link_sender, const std::vector<uint8_t> &packet) {
  std::vector<uint8_t> datagram{'N', 'L', kScope, link_sender, 0};
  datagram.insert(datagram.end(), packet.begin(), packet.end());
  sim.at(observer).receive(kScope, datagram.data(), datagram.size());
}

// Observer 1 hears relay 4, which forwards origin 2 behind destination 3:
// 1 -- 4 -- 2 -- 3. Only the origin's own signed bytes are ever replayed.
struct Topology {
  Sim sim;
  NodeId observer{1}, origin{2}, dest{3}, forwarder{4};
  uint32_t ident{0x2000};
  uint32_t replay_ident{0x5150};
  Lsa forwarder_lsa, origin_lsa, dest_lsa;
  uint32_t forwarder_counter{1}, origin_counter{1}, dest_counter{1};

  Topology() {
    for (NodeId id : {observer, origin, dest, forwarder})
      sim.add(id, Vec<ScopeConfig>{one_scope()}, Vec<TopicConfig>{});
    install_cert(origin, ROLE_RELAY);
    install_cert(dest, 0);
    install_cert(forwarder, ROLE_RELAY);
    forwarder_lsa = make_lsa(forwarder, 1, forwarder_counter, true, {observer, origin});
    origin_lsa = make_lsa(origin, 1, origin_counter, true, {dest, forwarder});
    dest_lsa = make_lsa(dest, 1, dest_counter, false, {origin});
    for (Lsa *lsa : {&forwarder_lsa, &origin_lsa, &dest_lsa}) sign_lsa(sim, *lsa);
    heartbeat();
    drive(2000, [&] { heartbeat(); });  // Own signed LSA now lists relay 4.
    deliver(forwarder_lsa, MAX_HOPS);
    deliver(origin_lsa, 7);  // Relayed: the origin's own bytes, forwarded once.
    deliver(dest_lsa, MAX_HOPS);
    drive(3000, [&] { heartbeat(); });
  }

  uint32_t next() { return ++ident; }

  void install_cert(NodeId node, uint8_t roles) {
    auto cert = sim.sign_cert(node, roles, 1, sim.at(node).public_key());
    inject(sim, observer, node, cert_packet(cert, MAX_HOPS, next()));
  }

  // Unsigned HELLO from the relay keeps the observer's adjacency (and so its
  // own LSA) alive; it never supplies an LSA.
  void heartbeat() {
    Hello hello;
    hello.node = forwarder;
    hello.boot = 1;
    hello.relay = true;
    hello.scope = kScope;
    hello.summary = 0x1234abcd;
    hello.epoch = 0;
    hello.heard = {observer};
    std::vector<uint8_t> body;
    CHECK(encode_hello(hello, body));
    inject(sim, observer, forwarder, make_packet(PacketType::HELLO, forwarder, 1, next(), body));
  }

  void deliver(const Lsa &lsa, uint8_t hops) { inject(sim, observer, forwarder, lsa_packet(lsa, hops, next())); }
  void deliver_identical(const Lsa &lsa, uint8_t hops, uint32_t ident_value) {
    inject(sim, observer, forwarder, lsa_packet(lsa, hops, ident_value));
  }

  // A live peer signs a fresh counter, as the mesh does every lsa_refresh.
  void republish(Lsa &lsa, uint32_t &counter, uint8_t hops) {
    ++counter;
    lsa.counter = counter;
    sign_lsa(sim, lsa);
    deliver(lsa, hops);
  }

  // 300 distinct CERT candidates from an unenrolled node: each is admitted to
  // the 256-entry duplicate cache and then refused, so the cache has turned
  // over and the replayed origin copy is no longer suppressed as a duplicate.
  void flush_duplicate_cache() {
    Cert bogus{};
    bogus.node = 9;
    bogus.roles = ROLE_RELAY;
    bogus.generation = 1;
    bogus.key.fill(0x5a);
    bogus.signature.fill(0xa5);
    for (size_t i = 0; i < kFlushPackets; ++i) inject(sim, observer, 9, cert_packet(bogus, MAX_HOPS, next()));
  }

  template <typename F> void drive(uint64_t ms, F &&each) {
    for (uint64_t spent = 0; spent < ms; spent += kSecond) {
      sim.clock += kSecond;
      each();
      sim.at(observer).loop();
    }
  }

  const Node &at_observer() const { return sim.nodes.at(observer)->node; }
  const Route *route(NodeId node) const { return find_route(at_observer().routes(), node); }
};

// Replay the identical signed origin copy every 30 s while live peers refresh,
// and require the origin to be gone after one lifetime. Identical repeats are
// bounded to one lifetime; only the tombstone may decide what happens next.
void run_past_expiry(Topology &t) {
  uint64_t started = t.sim.clock;
  uint64_t next_replay = started + 30000;
  uint64_t next_refresh = started + 200000;
  bool expired = false;
  while (t.sim.clock < started + kLifetime + 20000) {
    t.sim.clock += kSecond;
    t.heartbeat();
    if (t.sim.clock >= next_replay) {
      next_replay += 30000;
      t.flush_duplicate_cache();
      t.deliver_identical(t.origin_lsa, 7, t.replay_ident);  // Same signature, same counter.
    }
    if (t.sim.clock >= next_refresh) {
      next_refresh += 200000;
      t.republish(t.forwarder_lsa, t.forwarder_counter, MAX_HOPS);
      t.republish(t.dest_lsa, t.dest_counter, MAX_HOPS);
    }
    t.sim.at(t.observer).loop();
    if (!expired && t.sim.clock > started + kLifetime + 5000) {
      CHECK(t.route(t.forwarder));   // Live, refreshed peers still route.
      CHECK(!t.route(t.dest));       // The replayed origin did not renew.
      expired = true;
    }
  }
  CHECK(expired);
}

void t03_relay_cannot_refresh_expired() {
  Topology t;
  const Route *first = t.route(t.dest);
  CHECK(first && first->next == t.forwarder && first->hops == 3);
  const Lsa *admitted = t.at_observer().lsas().find(t.origin);
  CHECK(admitted && admitted->counter == t.origin_counter);
  CHECK(admitted->signature == t.origin_lsa.signature);

  run_past_expiry(t);
  CHECK(t.at_observer().lsas().find(t.origin) == nullptr);

  // The very same expired bytes, admitted past duplicate-cache turnover.
  t.flush_duplicate_cache();
  t.deliver_identical(t.origin_lsa, 7, t.replay_ident);
  t.drive(5000, [&] { t.heartbeat(); });
  CHECK(t.at_observer().lsas().find(t.origin) == nullptr);  // No resurrection.
  CHECK(!t.route(t.dest));
  CHECK(t.route(t.forwarder));
  std::puts("PASS t03 relay cannot refresh an expired LSA; replay after expiry stays dead");
}

void t03_higher_counter_recovers() {
  Topology t;
  CHECK(t.route(t.dest));
  run_past_expiry(t);
  CHECK(!t.route(t.dest));

  // The origin itself signs a strictly newer counter for the same content and
  // the relay forwards it; that must reactivate immediately.
  ++t.origin_counter;
  t.origin_lsa.counter = t.origin_counter;
  sign_lsa(t.sim, t.origin_lsa);
  t.deliver_identical(t.origin_lsa, 7, t.next());
  t.drive(2000, [&] { t.heartbeat(); });
  const Lsa *recovered = t.at_observer().lsas().find(t.origin);
  CHECK(recovered && recovered->counter == t.origin_counter);
  const Route *route = t.route(t.dest);
  CHECK(route && route->next == t.forwarder && route->hops == 3);
  std::printf("PASS t03 relayed higher counter %u recovers after expiry\n", t.origin_counter);
}

// Boot and counter of the newest own LSA the node put on the air (captured datagram).
struct OwnLsa {
  uint32_t boot{0}, counter{0};
};

OwnLsa own_lsa(Sim &sim, NodeId node) {
  OwnLsa newest;
  for (const auto &datagram : sim.air) {
    if (datagram.from != node || datagram.data[4] != 0 || datagram.data.size() <= LINK_HEADER + PACKET_HEADER)
      continue;
    const uint8_t *packet = datagram.data.data() + LINK_HEADER;
    if (packet[3] != uint8_t(PacketType::LSA)) continue;
    Lsa lsa;
    if (!decode_lsa(packet + PACKET_HEADER, datagram.data.size() - LINK_HEADER - PACKET_HEADER, lsa)) continue;
    if (lsa.node == node && lsa.counter > newest.counter) newest = {lsa.boot, lsa.counter};
  }
  return newest;
}

void t03_same_boot_regrant_monotonic() {
  Sim sim;
  sim.add(2, Vec<ScopeConfig>{one_scope()}, Vec<TopicConfig>{});
  sim.clock += kSecond;
  sim.at(2).loop();
  const OwnLsa before = own_lsa(sim, 2);
  const uint32_t boot = sim.at(2).boot_count();
  CHECK(before.counter >= 1);
  CHECK(before.boot == boot);

  // A real anchor-signed revocation takes the node out of the mesh; this is an
  // authenticated suspension (quiescence), not a role edit by the control plane.
  CHECK(sim.at(2).install_cert(encode_cert(sim.sign_cert(2, ROLE_REVOKED, 2, sim.at(2).public_key()))) ==
        Install::OK);
  CHECK(sim.at(2).revoked());
  CHECK(!sim.at(2).mesh_usable());
  CHECK(!sim.at(2).relay());
  sim.clock += kSecond;
  sim.at(2).loop();
  const OwnLsa suspended = own_lsa(sim, 2);
  CHECK(suspended.counter == before.counter);  // Silent while suspended.
  CHECK(suspended.boot == before.boot);
  CHECK(sim.at(2).boot_count() == boot);

  // Same key, same boot, newer generation: HA re-enrols the node. The first own
  // LSA it originates afterwards must stay strictly ahead of the counter it had
  // already signed before the suspension, or every peer rejects it as stale.
  CHECK(sim.at(2).install_credentials(
            sim.anchor, encode_cert(sim.sign_cert(2, ROLE_RELAY, 3, sim.at(2).public_key()))) == Install::OK);
  CHECK(sim.at(2).mesh_usable());
  CHECK(!sim.at(2).revoked());
  CHECK(sim.at(2).relay());
  const OwnLsa recovered = own_lsa(sim, 2);
  CHECK(sim.at(2).boot_count() == boot);        // No reboot smuggled a fresh counter.
  CHECK(recovered.boot == before.boot);         // The LSA still carries the same boot.
  CHECK(recovered.counter > before.counter);    // Never stranded behind its own watermark.
  CHECK(recovered.counter > suspended.counter);

  sim.clock += kSecond;
  sim.at(2).loop();
  const OwnLsa settled = own_lsa(sim, 2);
  CHECK(settled.counter >= recovered.counter);
  CHECK(settled.boot == before.boot);
  std::printf("PASS t03 same-boot re-enrol after signed suspension: counter %u > %u (boot %u)\n",
              recovered.counter, before.counter, before.boot);
}

// Observer 1 with origin 2 enrolled: only the pending/verified LSA pipeline.
struct Pending {
  Sim sim;
  NodeId observer{1}, origin{2};
  uint32_t ident{0x7000};
  Lsa valid;

  Pending() {
    sim.add(observer, Vec<ScopeConfig>{one_scope()}, Vec<TopicConfig>{});
    sim.add(origin, Vec<ScopeConfig>{one_scope()}, Vec<TopicConfig>{});
    auto cert = sim.sign_cert(origin, ROLE_RELAY, 1, sim.at(origin).public_key());
    inject(sim, observer, origin, cert_packet(cert, MAX_HOPS, next()));
    valid = make_lsa(origin, 1, 7, true, {observer});
    sign_lsa(sim, valid);
  }

  uint32_t next() { return ++ident; }
  void send(const Lsa &lsa, uint32_t ident_value) { inject(sim, observer, origin, lsa_packet(lsa, 7, ident_value)); }
  void send_packet(const std::vector<uint8_t> &packet) { inject(sim, observer, origin, packet); }
  const Lsa *held() const { return sim.nodes.at(observer)->node.lsas().find(origin); }

  void tick(uint64_t ms) {
    for (uint64_t spent = 0; spent < ms; spent += 100) {
      sim.clock += 100;
      sim.at(observer).loop();
    }
  }
};

void r05_invalid_higher_cannot_clobber_valid_pending() {
  Pending p;
  p.send(p.valid, p.next());  // Valid V is admitted first and pinned.
  Lsa bogus = p.valid;
  bogus.counter += 100;  // Higher version, signature no longer covers the body.
  CHECK(bogus.version() > p.valid.version());
  p.send(bogus, p.next());
  CHECK(p.held() == nullptr);  // Nothing verified yet: both candidates are pending.
  p.tick(1000);                // One fair verification round.

  const Lsa *held = p.held();
  CHECK(held != nullptr);  // Baseline: the invalid higher version replaced V.
  CHECK(held->counter == p.valid.counter);
  CHECK(held->signature == p.valid.signature);
  std::puts("PASS r05 invalid higher version cannot clobber a valid pending LSA");
}

void r05_invalid_first_retransmit_recovers() {
  Pending p;
  Lsa bogus = p.valid;
  bogus.counter += 100;
  CHECK(bogus.version() > p.valid.version());
  // One exact outer packet identity for the valid candidate, reused verbatim.
  const auto valid_packet = lsa_packet(p.valid, 7, p.next());
  p.send(bogus, p.next());
  CHECK(p.held() == nullptr);  // The invalid candidate owns the only pending slot.

  // The valid candidate arrives with its own outer packet ID while that slot is
  // still BUSY (no loop pass ran since the invalid send, so it cannot have been
  // verified), and is therefore refused without being queued. That collision
  // must not burn its packet identity into the duplicate cache: it was never
  // verified, so it must still be installable later.
  p.send_packet(valid_packet);
  CHECK(p.held() == nullptr);  // Still nothing verified: the invalid one is first.
  p.tick(1000);                // Invalid first costs one verification turn.
  CHECK(p.held() == nullptr);

  // Retry the identical packet, same outer packet ID: the earlier collision with
  // a busy slot must not leave it permanently suppressed as a duplicate.
  auto duplicates = p.sim.at(p.observer).counters().duplicates;
  p.send_packet(valid_packet);
  p.tick(1000);
  const Lsa *held = p.held();
  CHECK(held != nullptr);  // Not permanently blocked by the seen cache.
  CHECK(held->counter == p.valid.counter);
  CHECK(held->signature == p.valid.signature);
  CHECK(p.sim.at(p.observer).counters().duplicates == duplicates);  // Verified, not suppressed.

  // An identical retransmission is a duplicate, not a second installation.
  duplicates = p.sim.at(p.observer).counters().duplicates;
  p.send_packet(valid_packet);
  p.tick(1000);
  CHECK(p.held() != nullptr && p.held()->counter == p.valid.counter);
  CHECK(p.sim.at(p.observer).counters().duplicates > duplicates);

  // A genuinely later version still installs: the origin is not wedged.
  Lsa next_version = p.valid;
  next_version.counter += 1;
  sign_lsa(p.sim, next_version);
  p.send(next_version, p.next());
  p.tick(1000);
  CHECK(p.held() != nullptr && p.held()->counter == next_version.counter);
  std::puts("PASS r05 busy-slot collision does not poison the packet id; identical retransmit recovers");
}

}  // namespace

int main(int argc, char **argv) {
  CHECK(argc == 2);
  std::string mode = argv[1];
  if (mode == "t03_relay_cannot_refresh_expired") t03_relay_cannot_refresh_expired();
  else if (mode == "t03_higher_counter_recovers") t03_higher_counter_recovers();
  else if (mode == "t03_same_boot_regrant_monotonic") t03_same_boot_regrant_monotonic();
  else if (mode == "r05_invalid_higher_cannot_clobber_valid_pending") r05_invalid_higher_cannot_clobber_valid_pending();
  else if (mode == "r05_invalid_first_retransmit_recovers") r05_invalid_first_retransmit_recovers();
  else CHECK(false);
  return 0;
}
