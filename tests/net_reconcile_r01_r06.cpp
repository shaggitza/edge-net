// W4-DS3 fail-first regressions for protocol-safety-design.md section 4g.
//
// R01: after a node rejoins with one LSA record missing, several complete peers
// hear the HELLO digest mismatch. Repair must be receiver-driven and selective:
// the receiver pulls the missing record instead of every donor dumping its
// whole certificate + LSA database. The second scenario makes the first
// (cheapest) donor responsive but incomplete, so repair must move to another
// donor and converge without a whole-database flood.
//
// The R01 checks are tuple-strict (W9-Astra1 review): a record is identified by
// (kind, origin), so an unnecessary ENC1 for the missing node counts as foreign
// just like any other record. R01b also proves causality instead of assuming it:
// the receiver's own first directed pull goes to donor 1, donor 1 answers, and
// only then does repair rotate to donor 2, whose record arrives as a directed
// reply to a later pull - never as an incidental broadcast flood that happens to
// carry the tuple.
//
// R06: a transport queue accepts only the first N record datagrams and then
// refuses them (queue full / transient EAGAIN). The sender must observe the
// refusal, keep the late records pending and deliver them on later turns once
// the queue drains. At the legacy 27-byte payload the same contract is checked
// per fragment: fragment 0 is accepted, one middle fragment is refused, and the
// sender must resume inside the same fragment group without resending the
// already-accepted prefix. Baseline 851a81e ignores Platform::send()'s result
// and has no receiver-driven inventory, so these scenarios fail on purpose.
//
// Everything here is a deterministic host simulation with real Ed25519
// signatures (system libsodium). No radio, ESP32 or production device is used.
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_node.h"

#include <cstdio>
#include <cstdlib>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace esphome::edge_net;

#define CHECK(condition)                                                                  \
  do {                                                                                    \
    if (!(condition)) {                                                                   \
      std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #condition); \
      std::exit(1);                                                                       \
    }                                                                                     \
  } while (0)

namespace {

constexpr uint8_t kScope = 1;
constexpr uint16_t kMtu = 508;
constexpr uint8_t kNeighbours = 16;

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

// A signed record found inside a datagram. Records keep their existing ENC1 /
// ENL1 framing, whether a donor serves them as an unsolicited sync or in a new
// receiver-driven response. Inventory pages carry tuples only and do not match.
// This is a (kind, origin) tuple on purpose: an ENL1 and an ENC1 for the same
// origin node are different records, and only one of them may be wanted.
struct RecordInfo {
  bool cert{false};
  NodeId node{0};
};

struct WireDatagram {
  uint64_t at{0};
  NodeId from{0};
  uint8_t scope{0};
  std::vector<uint8_t> data;
  NodeId to{0};
};

struct Transfer {
  NodeId from{0};
  NodeId to{0};
  RecordInfo record{};
  uint64_t at{0};
};

struct SendFault {
  bool active{false};
  NodeId sender{0};
  int remaining{0};
  int attempts{0};
  int refused{0};
  uint64_t drained_at{0};
};

// A directed repair control message observed at the link (R01). `to` is the
// unicast peer: a broadcast flood can never appear here, so a query recorded in
// this log is proof that the receiver chose that donor itself.
struct RepairMessage {
  uint64_t at{0};
  NodeId from{0};
  NodeId to{0};
  uint8_t inner{0};
};

// One link fragment offered to the transport (R06, MTU 27), in emission order.
// `refused` marks the attempt the queue rejected; `record` marks a fragment of a
// record-bearing packet (CERT/LSA/BOOTSTRAP), i.e. a repair handover rather than
// a control page. Ordering is positional: the vector is the emission log.
struct FragmentAttempt {
  NodeId to{0};
  uint16_t group{0};
  uint8_t index{0};
  uint8_t count{0};
  bool refused{false};
  bool record{false};
};

// Refuses one middle fragment of a directed record reply at MTU 27. Fragment 0
// is accepted first, so the sender has an already-delivered prefix it must not
// repeat; the rest of the group must follow after the queue drains, under the
// same fragment group id.
struct FragmentFault {
  bool active{false};
  NodeId sender{0};
  NodeId receiver{0};
  int remaining{0};
  bool chosen{false};
  uint16_t group{0};
  uint8_t count{0};
  int refused{0};
};

struct Harness;

class TestPlatform : public Platform {
 public:
  TestPlatform(Harness &harness, NodeId node) : harness_(harness), node_(node) {}
  uint64_t now() override;
  bool send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) override;
  void command(uint8_t, const std::string &) override {}

 private:
  Harness &harness_;
  NodeId node_;
};

struct NodeBox {
  NodeBox(Harness &harness, NodeId id);
  TestPlatform platform;
  MemoryStore store;
  Node node;
  bool up{true};
};

struct Harness {
  SodiumCrypto crypto;
  PrivateKey anchor_private{};
  PublicKey anchor{};
  uint64_t clock{1000};
  std::map<NodeId, std::unique_ptr<NodeBox>> nodes;
  std::deque<WireDatagram> air;
  uint16_t frame_id{0};
  // Keep a node missing one LSA record. A withheld receiver does not repair
  // until the test releases it; a withheld donor stays a responsive but
  // incomplete donor for the whole scenario.
  std::set<std::pair<NodeId, NodeId>> withheld_lsas;
  // Certificates a node must never receive. A donor missing both the
  // certificate and the LSA of one origin is permanently incomplete for that
  // (kind, origin) tuple while staying fully responsive to every request.
  std::set<std::pair<NodeId, NodeId>> withheld_certs;
  bool accounting{false};
  bool log_repairs{false};
  NodeId account_receiver{0};
  std::vector<Transfer> transfers;
  std::map<NodeId, uint32_t> peer_hello_summaries;
  std::optional<uint32_t> receiver_hello_summary;
  bool capture_hellos{false};
  std::map<NodeId, std::vector<uint8_t>> captured_hellos;
  SendFault fault;
  // Transport shape of this harness's links. R01 and R06a use 508; R06b drops
  // to the legacy 27-byte payload so a record reply needs many fragments.
  uint16_t mtu{kMtu};
  // Donor ordering in service_syncs is staggered by the receiver's rank in the
  // peer's HELLO heard list. R01b zeroes that to make the cheapest due donor
  // (lowest ID) deterministic instead of letting arrival order pick it.
  bool immediate_sync{false};
  std::vector<RepairMessage> repair_messages;
  FragmentFault fragment_fault;
  std::vector<FragmentAttempt> fragments;
  bool log_fragments{false};

  Harness() {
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

  NodeBox &add(NodeId id) {
    auto box = std::make_unique<NodeBox>(*this, id);
    NodeConfig config;
    config.node = id;
    config.scopes.push_back(ScopeConfig{kScope, LinkType::IP, mtu, 1});
    config.neighbours = kNeighbours;
    if (immediate_sync) config.timing.sync_stagger = 0;
    CHECK(box->node.configure(config));
    box->node.boot();
    CHECK(!box->node.fault());
    auto cert = sign_cert(id, ROLE_RELAY, 1, box->node.public_key());
    CHECK(box->node.install_credentials(anchor, encode_cert(cert)) == Install::OK);
    auto &ref = *box;
    nodes[id] = std::move(box);
    return ref;
  }

  // A real reboot: topology and every peer record start empty; identity,
  // credentials and rules survive in the store, exactly like the firmware.
  void reboot(NodeId id) {
    auto &old = *nodes.at(id);
    auto config = old.node.config();
    auto records = old.store.records;
    auto fresh = std::make_unique<NodeBox>(*this, id);
    fresh->store.records = records;
    CHECK(fresh->node.configure(config));
    fresh->node.boot();
    CHECK(!fresh->node.fault());
    nodes[id] = std::move(fresh);
  }

  Node &at(NodeId id) { return nodes.at(id)->node; }
  const Node &at(NodeId id) const { return nodes.at(id)->node; }

  void step(uint64_t ms = 10) {
    clock += ms;
    while (!air.empty() && air.front().at <= clock) {
      auto datagram = std::move(air.front());
      air.pop_front();
      deliver(datagram);
    }
    for (auto &[_, box] : nodes)
      if (box->up) box->node.loop();
  }

  void run(uint64_t ms) {
    for (uint64_t elapsed = 0; elapsed < ms; elapsed += 10) step();
  }

  template<typename F> bool until(F done, uint64_t limit) {
    for (uint64_t elapsed = 0; elapsed < limit; elapsed += 10) {
      if (done()) return true;
      step();
    }
    return done();
  }

  void pump(NodeId id, size_t records_expected) {
    for (int i = 0; i < 200 && at(id).lsas().entries().size() < records_expected; ++i) {
      clock += 200;
      at(id).loop();
    }
    CHECK(at(id).lsas().entries().size() >= records_expected);
  }

  void deliver(const WireDatagram &datagram) {
    for (auto &[id, box] : nodes) {
      if (id == datagram.from || !box->up) continue;
      if (datagram.to != LINK_DISCOVERY && datagram.to != BROADCAST && datagram.to != id) continue;
      bool withheld = false;
      for (auto &entry : withheld_lsas)
        if (entry.first == id && datagram_has_record(datagram.data, false, entry.second))
          withheld = true;
      for (auto &entry : withheld_certs)
        if (entry.first == id && datagram_has_record(datagram.data, true, entry.second))
          withheld = true;
      if (withheld) continue;
      box->node.receive(datagram.scope, datagram.data.data(), datagram.data.size());
    }
  }

  struct LinkFragment {
    bool fragment{false};
    uint16_t group{0};
    uint8_t index{0};
    uint8_t count{0};
  };

  // Link framing as the peer sees it: whole or one fragment of a group.
  static LinkFragment link_fragment(const std::vector<uint8_t> &datagram) {
    LinkFragment header;
    if (datagram.size() < LINK_HEADER + 1 || datagram[0] != 'N' || datagram[1] != 'L' ||
        datagram[4] > 1)
      return header;
    header.fragment = datagram[4] == 1;
    if (header.fragment && datagram.size() >= FRAGMENT_HEADER) {
      header.group = uint16_t(datagram[5] << 8 | datagram[6]);
      header.index = datagram[7];
      header.count = datagram[8];
    }
    return header;
  }

  bool on_send(NodeId from, uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) {
    auto records = records_in(datagram);
    auto header = link_fragment(datagram);
    if (fragment_fault.active && from == fragment_fault.sender && header.fragment) {
      // The packet header (and with it the packet type) travels in fragment 0,
      // so the group is classified before any middle fragment is offered. Only a
      // directed reply is targeted: a reflood is no repair.
      if (!fragment_fault.chosen && header.index == 0 && to == fragment_fault.receiver &&
          header.count >= 3 && record_packet(datagram)) {
        fragment_fault.chosen = true;
        fragment_fault.group = header.group;
        fragment_fault.count = header.count;
      }
      if (fragment_fault.chosen && header.group == fragment_fault.group && header.index == 1 &&
          fragment_fault.remaining > 0) {
        --fragment_fault.remaining;
        ++fragment_fault.refused;
        note_fragment(to, header, record_packet(datagram), true);
        return false;  // Middle fragment refused: the accepted prefix stays.
      }
    }
    if (log_fragments && from == fragment_fault.sender && header.fragment)
      note_fragment(to, header, record_packet(datagram), false);
    if (fault.active && from == fault.sender && !records.empty()) {
      ++fault.attempts;
      if (fault.remaining > 0) {
        --fault.remaining;
        ++fault.refused;
        if (fault.remaining == 0) fault.drained_at = clock;
        return false;  // Queue full: the datagram is refused, not transmitted.
      }
    }
    if (log_repairs) {
      if (auto message = repair_message(from, datagram)) {
        message->at = clock;
        repair_messages.push_back(*message);
      }
    }
    if (capture_hellos && hello_summary(datagram)) captured_hellos.emplace(from, datagram);
    if (account_receiver) observe_hello(from, datagram);
    if (accounting && from != account_receiver) {
      bool addressed = to == account_receiver || to == BROADCAST || to == LINK_DISCOVERY;
      if (addressed)
        for (auto &record : records) transfers.push_back(Transfer{from, to, record, clock});
    }
    air.push_back(WireDatagram{clock + 5, from, scope, datagram, to});
    return true;
  }

  void note_fragment(NodeId to, const LinkFragment &header, bool record, bool refused) {
    FragmentAttempt attempt;
    attempt.to = to;
    attempt.group = header.group;
    attempt.index = header.index;
    attempt.count = header.count;
    attempt.refused = refused;
    attempt.record = header.index == 0 && record;
    if (refused) attempt.record = true;  // Chosen groups are record-bearing.
    fragments.push_back(attempt);
  }

  void observe_hello(NodeId from, const std::vector<uint8_t> &datagram) {
    if (auto summary = hello_summary(datagram)) {
      if (from == account_receiver) receiver_hello_summary = summary;
      else peer_hello_summaries[from] = *summary;
    }
  }

  // Starts HELLO-summary observation without counting record traffic yet.
  void start_observing(NodeId receiver) {
    account_receiver = receiver;
    peer_hello_summaries.clear();
    receiver_hello_summary.reset();
  }

  void start_accounting(NodeId receiver) {
    account_receiver = receiver;
    accounting = true;
    transfers.clear();
  }

  // Follows the receiver's own directed repair messages from now on, without
  // counting record traffic yet. The record may still be held back, so the log
  // shows the full donor rotation before anything can install.
  void start_queries(NodeId receiver) {
    account_receiver = receiver;
    log_repairs = true;
    repair_messages.clear();
  }

  static std::optional<uint32_t> hello_summary(const std::vector<uint8_t> &datagram) {
    if (datagram.size() < LINK_HEADER + PACKET_HEADER + 4 || datagram[4] != 0) return std::nullopt;
    const uint8_t *packet = datagram.data() + LINK_HEADER;
    if (packet[0] != 'E' || packet[1] != 'N' || packet[3] != uint8_t(PacketType::HELLO))
      return std::nullopt;
    Hello hello;
    if (!decode_hello(packet + PACKET_HEADER, datagram.size() - LINK_HEADER - PACKET_HEADER, hello))
      return std::nullopt;
    return hello.summary;
  }

  // Packet type of a link datagram (fragment 0 or whole). The 12-byte packet
  // header lives at the chunk start, so it is present in fragment 0 at MTU 27.
  static int packet_type(const std::vector<uint8_t> &datagram) {
    if (datagram.size() < LINK_HEADER + PACKET_HEADER || datagram[0] != 'N' || datagram[1] != 'L' ||
        datagram[4] > 1)
      return -1;
    size_t start = datagram[4] == 1 ? FRAGMENT_HEADER : LINK_HEADER;
    if (datagram.size() < start + PACKET_HEADER) return -1;
    const uint8_t *packet = datagram.data() + start;
    if (packet[0] != 'E' || packet[1] != 'N') return -1;
    return packet[3];
  }

  // A record-bearing packet: a repair record reply (CERT/LSA) or the initial
  // certificate/LSA handover (BOOTSTRAP). REPAIR control pages are not records.
  static bool record_packet(const std::vector<uint8_t> &datagram) {
    auto type = packet_type(datagram);
    return type == int(PacketType::CERT) || type == int(PacketType::LSA) ||
           type == int(PacketType::BOOTSTRAP);
  }

  static std::vector<RecordInfo> records_in(const std::vector<uint8_t> &datagram) {
    std::vector<RecordInfo> out;
    for (size_t i = 0; i + 5 <= datagram.size(); ++i) {
      bool cert = datagram[i] == 'E' && datagram[i + 1] == 'N' &&
                  datagram[i + 2] == 'C' && datagram[i + 3] == '1';
      bool lsa = datagram[i] == 'E' && datagram[i + 1] == 'N' &&
                 datagram[i + 2] == 'L' && datagram[i + 3] == '1';
      if ((!cert && !lsa) || !valid_node(datagram[i + 4])) continue;
      out.push_back(RecordInfo{cert, NodeId(datagram[i + 4])});
      i += 4;
    }
    return out;
  }

  // Tuple-aware delivery filter: (kind, origin), never the origin alone.
  static bool datagram_has_record(const std::vector<uint8_t> &datagram, bool cert, NodeId node) {
    for (auto &record : records_in(datagram))
      if (record.cert == cert && record.node == node) return true;
    return false;
  }

  // A directed repair control message: a one-hop REPAIR packet whose destination
  // and next hop are the same single peer. A flood (BROADCAST/MULTICAST) never
  // matches, so recording one proves that sender chose that peer itself.
  static std::optional<RepairMessage> repair_message(NodeId from,
                                                    const std::vector<uint8_t> &datagram) {
    if (datagram.size() < LINK_HEADER + PACKET_HEADER + 1 || datagram[4] != 0) return std::nullopt;
    const uint8_t *packet = datagram.data() + LINK_HEADER;
    if (packet[0] != 'E' || packet[1] != 'N' || packet[3] != uint8_t(PacketType::REPAIR) ||
        packet[4] != 1 || packet[5] != from)
      return std::nullopt;
    NodeId to = packet[6];
    if (!valid_node(to) || packet[7] != to) return std::nullopt;
    return RepairMessage{0, from, to, packet[PACKET_HEADER]};
  }

  std::vector<uint8_t> make_packet(PacketType type, NodeId from, uint8_t hops,
                                   const std::vector<uint8_t> &body) {
    uint32_t ident = ++frame_id;
    std::vector<uint8_t> packet{'E', 'N', VERSION, uint8_t(type), hops, from, BROADCAST, BROADCAST,
                                uint8_t(ident >> 24), uint8_t(ident >> 16), uint8_t(ident >> 8),
                                uint8_t(ident)};
    packet.insert(packet.end(), body.begin(), body.end());
    CHECK(packet.size() <= MAX_PACKET);
    return packet;
  }

  void inject(NodeId receiver, const std::vector<uint8_t> &packet, NodeId sender) {
    Vec<std::vector<uint8_t>> datagrams;
    CHECK(frame_link(kScope, sender, mtu, frame_id, packet, datagrams));
    for (auto &datagram : datagrams)
      nodes.at(receiver)->node.receive(kScope, datagram.data(), datagram.size());
  }

  void inject_cert(NodeId receiver, const Cert &cert) {
    inject(receiver, make_packet(PacketType::CERT, cert.node, MAX_HOPS, encode_cert(cert)), cert.node);
  }

  void inject_lsa(NodeId receiver, const Lsa &lsa) {
    std::vector<uint8_t> body;
    CHECK(encode_lsa(lsa, body));
    inject(receiver, make_packet(PacketType::LSA, lsa.node, MAX_HOPS, body), lsa.node);
  }

  // Reboot a node and give it back every certificate and every peer LSA except
  // `missing`. This models a rejoining node that lost exactly one record while
  // its neighbours still hold the complete database.
  size_t preload(NodeId receiver, NodeId missing, const std::vector<Cert> &certs,
                 const std::vector<Lsa> &lsas,
                 const std::map<NodeId, std::vector<uint8_t>> &hellos, NodeId missing_cert = 0) {
    reboot(receiver);
    for (auto &cert : certs)
      if (cert.node != receiver && cert.node != missing_cert) inject_cert(receiver, cert);
    size_t injected = 0;
    for (auto &lsa : lsas) {
      if (lsa.node == receiver || lsa.node == missing) continue;
      inject_lsa(receiver, lsa);
      ++injected;
    }
    // Give the rejoining node the peers' last HELLOs before its own first HELLO,
    // so it reports them back and a reboot does not look like a topology change
    // to every neighbour. Their summaries still expose the missing record.
    for (auto &[sender, datagram] : hellos) {
      if (sender == receiver) continue;
      nodes.at(receiver)->node.receive(kScope, datagram.data(), datagram.size());
    }
    pump(receiver, injected);
    CHECK(at(receiver).lsas().entries().size() == injected);
    air.clear();
    return injected;
  }

  bool converged(const std::vector<NodeId> &ids) const {
    for (auto id : ids) {
      auto &node = at(id);
      if (node.lsas().entries().size() + 1 < ids.size()) return false;
      for (auto other : ids)
        if (other != id && !find_route(node.routes(), other)) return false;
    }
    return true;
  }
};

NodeBox::NodeBox(Harness &harness, NodeId id)
    : platform(harness, id), node(platform, store, harness.crypto) {}

uint64_t TestPlatform::now() { return harness_.clock; }

bool TestPlatform::send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) {
  return harness_.on_send(node_, scope, datagram, to);
}

std::vector<NodeId> mesh_ids(size_t count) {
  std::vector<NodeId> ids;
  for (size_t i = 1; i <= count; ++i) ids.push_back(NodeId(i));
  return ids;
}

// Capture one signed LSA per node from a live, converged peer.
std::vector<Lsa> snapshot_lsas(Harness &harness, const std::vector<NodeId> &ids) {
  std::vector<Lsa> out;
  for (auto id : ids) {
    bool found = false;
    for (auto collector : ids) {
      if (collector == id) continue;
      auto *lsa = harness.at(collector).lsas().find(id);
      if (lsa) {
        out.push_back(*lsa);
        found = true;
        break;
      }
    }
    CHECK(found);
  }
  return out;
}

std::vector<Cert> snapshot_certs(Harness &harness, const std::vector<NodeId> &ids) {
  CHECK(!ids.empty());
  std::vector<Cert> out;
  auto &certs = harness.at(ids.front()).certs();
  for (size_t i = 0; i < certs.size(); ++i) out.push_back(certs.at(i));
  return out;
}

// The first transfer of the exact wanted tuple: an LSA for `node`. A stray
// certificate for the same origin node is a different record and must not be
// mistaken for the repair R01 asks for.
const Transfer *first_lsa_transfer_of(const std::vector<Transfer> &transfers, NodeId node) {
  for (auto &transfer : transfers)
    if (!transfer.record.cert && transfer.record.node == node) return &transfer;
  return nullptr;
}

// R01a: the receiver misses one LSA while every neighbour is complete. Only
// that record may cross the wire.
void scenario_r01_selective() {
  Harness harness;
  auto ids = mesh_ids(10);
  for (auto id : ids) harness.add(id);
  CHECK(harness.until([&] { return harness.converged(ids); }, 60000));
  // Let the last boot-time LSA refreshes and HELLO rounds settle before the
  // reset, so only repair traffic is counted.
  harness.capture_hellos = true;
  harness.run(15000);
  harness.capture_hellos = false;
  CHECK(harness.captured_hellos.size() >= ids.size() - 1);

  constexpr NodeId kReceiver = 10;
  constexpr NodeId kMissing = 7;
  auto certs = snapshot_certs(harness, ids);
  auto lsas = snapshot_lsas(harness, ids);

  auto injected = harness.preload(kReceiver, kMissing, certs, lsas, harness.captured_hellos);
  CHECK(injected == ids.size() - 2);
  CHECK(harness.at(kReceiver).lsas().find(kMissing) == nullptr);

  // Let the receiver's new boot LSA and HELLO round settle with the missing
  // record still held back; repair starts only after the reset below. HELLO
  // summaries are observed here, so the mismatch evidence does not depend on
  // how quickly the first donor answers.
  harness.start_observing(kReceiver);
  harness.withheld_lsas.insert({kReceiver, kMissing});
  harness.run(5000);
  harness.withheld_lsas.erase({kReceiver, kMissing});
  CHECK(harness.at(kReceiver).lsas().find(kMissing) == nullptr);

  // Freeze the HELLO evidence before repair: at least eight complete peers
  // advertised a digest different from the receiver's.
  CHECK(harness.receiver_hello_summary.has_value());
  size_t mismatched = 0;
  for (auto &[_, summary] : harness.peer_hello_summaries)
    if (summary != *harness.receiver_hello_summary) ++mismatched;
  std::printf("R01 selective repair: peers_reporting_mismatch=%zu\n", mismatched);
  CHECK(mismatched >= 8);

  harness.start_accounting(kReceiver);
  CHECK(harness.until([&] { return harness.at(kReceiver).lsas().find(kMissing) != nullptr; },
                      60000));

  size_t total = harness.transfers.size();
  size_t foreign = 0;
  for (auto &transfer : harness.transfers)
    if (transfer.record.cert || transfer.record.node != kMissing) ++foreign;
  std::printf("R01 selective repair: record_datagrams=%zu foreign_records=%zu\n", total, foreign);
  if (total > 6 || foreign)
    for (auto &transfer : harness.transfers)
      std::printf("  transfer from=%u to=%u %s node=%u at=%llu\n", unsigned(transfer.from),
                  unsigned(transfer.to), transfer.record.cert ? "cert" : "lsa",
                  unsigned(transfer.record.node), (unsigned long long)transfer.at);
  CHECK(total > 0);
  // A whole-database push from one donor costs one cert + one LSA per node,
  // before every other mismatching donor repeats it. The repair here is one
  // missing LSA (bounded retries), nowhere near that.
  CHECK(total <= 6);
  CHECK(foreign == 0);
  std::puts("PASS r01_selective");
}

// R01b: the first (cheapest) donor is responsive but lacks the missing record.
// Repair must rotate to another donor and converge with bounded traffic.
void scenario_r01_donor_rotation() {
  Harness harness;
  harness.immediate_sync = true;
  auto ids = mesh_ids(10);
  for (auto id : ids) harness.add(id);
  CHECK(harness.until([&] { return harness.converged(ids); }, 60000));
  harness.capture_hellos = true;
  harness.run(15000);
  harness.capture_hellos = false;
  CHECK(harness.captured_hellos.size() >= ids.size() - 1);

  constexpr NodeId kPreferred = 1;
  constexpr NodeId kReceiver = 10;
  constexpr NodeId kMissing = 7;
  auto certs = snapshot_certs(harness, ids);
  auto lsas = snapshot_lsas(harness, ids);

  uint64_t preferred_lsa_version = 0;
  for (auto &lsa : lsas)
    if (lsa.node == kPreferred) preferred_lsa_version = lsa.version();
  CHECK(preferred_lsa_version != 0);

  // The preferred donor must stay incomplete for the missing tuple while still
  // being a live repair peer: it never receives node 7's certificate or LSA, so
  // its digest differs from the receiver's and it keeps answering requests.
  auto injection = harness.preload(kPreferred, kMissing, certs, lsas, harness.captured_hellos,
                                   kMissing);
  CHECK(injection == ids.size() - 2);
  harness.withheld_lsas.insert({kPreferred, kMissing});
  harness.withheld_certs.insert({kPreferred, kMissing});
  // Let its new boot LSA reach the complete peers, then take a fresh snapshot so
  // the receiver is not also missing the donor's new LSA version. The HELLO
  // snapshot is refreshed too: a receiver bootstrapped with donor 1's current
  // boot gives it a live link cost straight away, instead of letting arrival
  // order pick the first donor.
  CHECK(harness.until([&] {
    auto *lsa = harness.at(2).lsas().find(kPreferred);
    return lsa && lsa->version() > preferred_lsa_version;
  }, 20000));
  lsas = snapshot_lsas(harness, ids);
  harness.captured_hellos.clear();
  harness.capture_hellos = true;
  harness.run(4000);
  harness.capture_hellos = false;
  CHECK(harness.captured_hellos.size() >= ids.size() - 1);

  // Reboot the receiver and restore its database minus the missing LSA. Stale
  // pre-reboot datagrams are dropped first, and the hold on the missing LSA is
  // armed before the reboot so nothing can install it while the rotation runs.
  harness.air.clear();
  harness.withheld_lsas.insert({kReceiver, kMissing});
  harness.reboot(kReceiver);
  for (auto &cert : certs)
    if (cert.node != kReceiver) harness.inject_cert(kReceiver, cert);
  size_t restored = 0;
  for (auto &lsa : lsas) {
    if (lsa.node == kReceiver || lsa.node == kMissing) continue;
    harness.inject_lsa(kReceiver, lsa);
    ++restored;
  }
  CHECK(restored == ids.size() - 2);
  harness.pump(kReceiver, restored);
  // HELLOs last: with no neighbour table there is nothing to repair yet, and the
  // receiver's own boot LSA (queued by pump) still reaches its peers, so the
  // preferred donor can authenticate the pull instead of silently dropping it.
  for (auto &[sender, datagram] : harness.captured_hellos) {
    if (sender == kReceiver) continue;
    harness.nodes.at(kReceiver)->node.receive(kScope, datagram.data(), datagram.size());
  }
  CHECK(harness.at(kPreferred).lsas().find(kMissing) == nullptr);
  CHECK(harness.at(kPreferred).certs().find(kMissing) == nullptr);
  CHECK(harness.at(kReceiver).lsas().find(kMissing) == nullptr);
  CHECK(harness.at(kReceiver).certs().find(kMissing) != nullptr);

  // Follow the receiver's directed pulls while the record itself is still held
  // back: no install can short-circuit the rotation this test is about.
  auto is_pull = [](const RepairMessage &message) {
    return message.inner == uint8_t(Inner::INV_PAGE) || message.inner == uint8_t(Inner::GET_RECORD);
  };
  harness.start_queries(kReceiver);
  bool pulled_preferred = false, rotated = false;
  CHECK(harness.until([&] {
    for (auto &message : harness.repair_messages) {
      if (message.from != kReceiver || !is_pull(message)) continue;
      if (message.to == kPreferred) pulled_preferred = true;
      else if (pulled_preferred) rotated = true;
    }
    return pulled_preferred && rotated;
  }, 60000));

  // Release the record and count only the repair traffic that installs it.
  harness.withheld_lsas.erase({kReceiver, kMissing});
  harness.start_accounting(kReceiver);
  CHECK(harness.until([&] { return harness.at(kReceiver).lsas().find(kMissing) != nullptr; },
                      60000));

  size_t total = harness.transfers.size();
  size_t foreign = 0;
  for (auto &transfer : harness.transfers)
    if (transfer.record.cert || transfer.record.node != kMissing) ++foreign;

  // The receiver must drive the repair itself: its first pull is an INV_PAGE /
  // GET_RECORD addressed to the cheapest donor, donor 1.
  const RepairMessage *first_pull = nullptr;
  for (auto &message : harness.repair_messages)
    if (message.from == kReceiver && is_pull(message)) { first_pull = &message; break; }
  CHECK(first_pull != nullptr);
  CHECK(first_pull->to == kPreferred);

  // The installed record must be a directed reply to a later pull of another
  // donor, not an incidental broadcast flood that happens to carry the tuple.
  auto *supplied = first_lsa_transfer_of(harness.transfers, kMissing);
  CHECK(supplied != nullptr);
  CHECK(supplied->to == kReceiver);
  CHECK(supplied->from != kPreferred);
  CHECK(supplied->from != kReceiver);
  const RepairMessage *rotation = nullptr;
  for (auto &message : harness.repair_messages) {
    if (message.at > supplied->at) break;
    if (message.from == kReceiver && is_pull(message) && message.to == supplied->from)
      rotation = &message;
  }
  CHECK(rotation != nullptr);
  CHECK(first_pull < rotation);  // Donor 1 was queried first, then repair rotated.

  // The first non-preferred donor is donor 2: repair rotated onto its next
  // cheapest peer, and only after donor 1 had been asked and answered.
  const RepairMessage *second = nullptr;
  for (auto &message : harness.repair_messages) {
    if (message.from == kReceiver && is_pull(message) && message.to != kPreferred) {
      second = &message;
      break;
    }
  }
  CHECK(second != nullptr);
  CHECK(second->to == NodeId(kPreferred + 1));
  bool preferred_answered = false;
  for (auto &message : harness.repair_messages) {
    if (&message == second) break;
    if (message.from == kPreferred && message.to == kReceiver &&
        message.inner == uint8_t(Inner::RECORD_RESULT))
      preferred_answered = true;
  }
  CHECK(preferred_answered);  // Responsive but incomplete: it reported the miss.

  std::printf("R01 donor rotation: record_datagrams=%zu foreign_records=%zu donor=%u "
              "first_pull=%s->%u rotation=%s->%u reply_to=%u\n",
              total, foreign, unsigned(supplied->from),
              first_pull->inner == uint8_t(Inner::GET_RECORD) ? "GET_RECORD" : "INV_PAGE",
              unsigned(first_pull->to),
              rotation->inner == uint8_t(Inner::GET_RECORD) ? "GET_RECORD" : "INV_PAGE",
              unsigned(rotation->to), unsigned(supplied->to));
  CHECK(total <= 6);
  CHECK(foreign == 0);
  CHECK(supplied->from != kPreferred);
  CHECK(supplied->from != kReceiver);
  std::puts("PASS r01_donor_rotation");
}

// R06: the transport refuses record datagrams after the first N attempts of a
// multi-record sync. Already-delivered work must not make the sender skip the
// refused records: once the queue drains, the remaining records arrive on
// later turns, without waiting for the periodic whole-database sync timer.
void scenario_r06_send_backpressure() {
  Harness harness;
  auto ids = mesh_ids(2);
  for (auto id : ids) harness.add(id);
  CHECK(harness.until([&] { return harness.converged(ids); }, 30000));

  constexpr NodeId kDonor = 1;
  constexpr NodeId kReceiver = 2;
  harness.reboot(kReceiver);
  CHECK(harness.at(kReceiver).lsas().find(kDonor) == nullptr);
  CHECK(harness.at(kReceiver).certs().find(kDonor) == nullptr);

  // Queue full for the first three record datagrams of the repair. Subsequent
  // attempts succeed, so the queue is drained and no refusal remains.
  harness.fault.active = true;
  harness.fault.sender = kDonor;
  harness.fault.remaining = 3;
  harness.start_accounting(kReceiver);

  CHECK(harness.until([&] { return harness.fault.drained_at != 0; }, 30000));
  uint64_t drained_at = harness.fault.drained_at;
  CHECK(harness.fault.refused >= 3);
  CHECK(harness.fault.remaining == 0);
  // The refused records are still missing at the moment the queue drains.
  CHECK(harness.at(kReceiver).certs().find(kDonor) == nullptr ||
        harness.at(kReceiver).lsas().find(kDonor) == nullptr);
  std::printf("R06 backpressure: refused=%d attempts=%d drained_at=%llu\n",
              harness.fault.refused, harness.fault.attempts, (unsigned long long)drained_at);

  // The periodic whole-database sync interval is 6 s; a sender that advanced its
  // cursor on refusal cannot recover inside this bounded post-drain window.
  bool recovered = harness.until([&] {
    return harness.at(kReceiver).certs().find(kDonor) != nullptr &&
           harness.at(kReceiver).lsas().find(kDonor) != nullptr;
  }, 5000);
  std::printf("R06 backpressure: recovered=%d at=%llu\n", recovered,
              (unsigned long long)harness.clock);
  CHECK(recovered);
  CHECK(harness.clock >= drained_at);

  // R06b: at the legacy 27-byte payload a record reply spans many fragments. The
  // transport accepts fragment 0 (the prefix) and refuses one middle fragment.
  // The sender must resume at the refused fragment inside the SAME fragment
  // group: restarting the group would resend the prefix the receiver already
  // holds, and skipping ahead would lose the record.
  Harness narrow;
  narrow.mtu = 27;
  auto pair = mesh_ids(2);
  for (auto id : pair) narrow.add(id);
  CHECK(narrow.until([&] { return narrow.converged(pair); }, 90000));

  constexpr NodeId kNarrowDonor = 1;
  constexpr NodeId kNarrowReceiver = 2;
  narrow.reboot(kNarrowReceiver);
  CHECK(narrow.at(kNarrowReceiver).lsas().find(kNarrowDonor) == nullptr);
  CHECK(narrow.at(kNarrowReceiver).certs().find(kNarrowDonor) == nullptr);

  auto &fragments = narrow.fragment_fault;
  fragments.active = true;
  fragments.sender = kNarrowDonor;
  fragments.receiver = kNarrowReceiver;
  fragments.remaining = 1;
  narrow.log_fragments = true;

  bool refused_seen = narrow.until([&] { return fragments.refused == 1; }, 90000);
  CHECK(refused_seen);
  CHECK(fragments.chosen);
  CHECK(fragments.remaining == 0);
  CHECK(fragments.count >= 3);  // Fragment 1 is a middle fragment, not the tail.

  // Position the refusal in the emission log: fragment 0 of that group must have
  // been offered (and accepted) immediately before the refused middle fragment.
  size_t refusal = narrow.fragments.size();
  for (size_t i = 0; i < narrow.fragments.size(); ++i)
    if (narrow.fragments[i].refused) { refusal = i; break; }
  CHECK(refusal < narrow.fragments.size());
  CHECK(refusal > 0);
  const uint16_t refused_group = narrow.fragments[refusal].group;
  const uint8_t refused_count = narrow.fragments[refusal].count;
  const uint8_t refused_index = narrow.fragments[refusal].index;
  CHECK(refused_index == 1);
  CHECK(refused_group == fragments.group);
  CHECK(refused_count == fragments.count);
  CHECK(!narrow.fragments[refusal - 1].refused);
  CHECK(narrow.fragments[refusal - 1].group == refused_group);
  CHECK(narrow.fragments[refusal - 1].index == 0);  // Prefix accepted before the refusal.
  CHECK(narrow.fragments[refusal - 1].record);       // A record reply, not a control page.

  // Queue drains: the rest of the group must arrive without a fresh donor round.
  CHECK(narrow.until([&] {
    return narrow.at(kNarrowReceiver).certs().find(kNarrowDonor) != nullptr &&
           narrow.at(kNarrowReceiver).lsas().find(kNarrowDonor) != nullptr;
  }, 15000));

  size_t prefix = 0, resumed = 0;
  std::vector<uint8_t> accepted(refused_count, 0);
  for (size_t i = 0; i < narrow.fragments.size(); ++i) {
    const auto &attempt = narrow.fragments[i];
    // Fragments of any other group are irrelevant here. A restarted reply would
    // arrive as a new group, so this group's tail would simply never complete.
    if (attempt.group != refused_group) continue;
    if (i == refusal) continue;  // The refused attempt was never transmitted.
    CHECK(!attempt.refused);     // Exactly one refusal, and only for the middle.
    CHECK(attempt.to == kNarrowReceiver);  // The reply stayed directed at the pull.
    if (i < refusal) {
      ++prefix;
      ++accepted[attempt.index];
      continue;
    }
    ++resumed;
    ++accepted[attempt.index];
  }
  std::printf("R06 fragments: group=%u count=%u prefix=%zu resumed=%zu\n",
              unsigned(refused_group), unsigned(refused_count), prefix, resumed);
  CHECK(prefix == 1);
  CHECK(accepted[0] == 1);  // The accepted prefix was not sent a second time.
  // Every fragment after the prefix, starting with the refused middle one, is
  // delivered once inside the same fragment group id: the cursor resumed.
  CHECK(resumed == size_t(refused_count) - 1);
  for (uint8_t i = 1; i < refused_count; ++i) CHECK(accepted[i] == 1);
  std::puts("PASS r06_send_backpressure");
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <scenario>\n", argv[0]);
    return 2;
  }
  std::string scenario = argv[1];
  if (scenario == "r01_selective") scenario_r01_selective();
  else if (scenario == "r01_donor_rotation") scenario_r01_donor_rotation();
  else if (scenario == "r06_send_backpressure") scenario_r06_send_backpressure();
  else {
    std::fprintf(stderr, "unknown scenario: %s\n", scenario.c_str());
    return 2;
  }
  return 0;
}
