// Member <-> entry protocol (net_member.h) on a simulated lossy broadcast link.
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_member.h"
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #x); std::exit(1); } } while (0)

using namespace esphome::edge_net;

struct Air {
  uint64_t clock{1000};
  double loss{0};
  bool latency{false};  // Entry-to-member frames arrive one tick (20 ms) later, as over real Wi-Fi.
  std::mt19937 random{99};
  std::vector<std::vector<uint8_t>> to_entry, to_member, held, log;
  bool drop() { return std::uniform_real_distribution<double>(0, 1)(random) < loss; }
};

struct Member : MemberPlatform {
  Air &air;
  SodiumSymmetricCrypto crypto;
  MemberClient client;
  std::map<uint8_t, std::string> applied;
  explicit Member(Air &a) : air(a), client(*this, crypto) { client.set_topic_count(2); }
  uint32_t now() override { return uint32_t(air.clock); }
  void send(const uint8_t *data, size_t size) override {
    std::vector<uint8_t> frame(data, data + size);
    air.log.push_back(frame);
    if (!air.drop()) air.to_entry.push_back(frame);
  }
  void command(uint8_t topic, const std::string &value) override {
    applied[topic] = value;
    client.set_local(topic, value);  // A relay reports its new state.
  }
};

struct Entry : MemberHostPlatform {
  Air &air;
  SodiumSymmetricCrypto crypto;
  MemberHost host;
  std::map<uint8_t, std::string> values;
  std::map<uint8_t, uint32_t> ages;
  bool online{false};
  int offline_events{0};
  bool down{false};  // Powered off: hears and sends nothing.
  explicit Entry(Air &a, uint8_t id = 4) : air(a), host(*this, crypto) { host.set_entry(id); }
  uint64_t now() override { return air.clock; }
  void send(const std::vector<uint8_t> &frame) override {
    if (!down && !air.drop()) air.to_member.push_back(frame);
  }
  void member_value(uint8_t member, uint8_t topic, const std::string &value, uint32_t age_ms) override {
    CHECK(member == 17);
    values[topic] = value;
    ages[topic] = age_ms;
  }
  void member_online(uint8_t member, bool value) override {
    CHECK(member == 17);
    online = value;
    if (!value) ++offline_events;
  }
};

static void run(Air &air, Member &m, Entry &e, uint64_t ms) {
  for (uint64_t t = 0; t < ms; t += 20) {
    air.clock += 20;
    m.client.loop();
    e.host.loop();
    auto to_entry = std::move(air.to_entry);
    air.to_entry.clear();
    for (auto &f : to_entry) CHECK(e.host.receive(f.data(), f.size()));
    auto to_member = std::move(air.latency ? air.held : air.to_member);
    if (air.latency) air.held = std::move(air.to_member);
    air.to_member.clear();
    for (auto &f : to_member) m.client.receive(f.data(), f.size());
  }
}

// Several entries on one broadcast medium: each hears every member frame.
static void run(Air &air, Member &m, std::vector<Entry *> entries, uint64_t ms) {
  for (uint64_t t = 0; t < ms; t += 20) {
    air.clock += 20;
    m.client.loop();
    for (auto *e : entries) if (!e->down) e->host.loop();
    auto to_entry = std::move(air.to_entry);
    air.to_entry.clear();
    for (auto &f : to_entry)
      for (auto *e : entries) if (!e->down) CHECK(e->host.receive(f.data(), f.size()));
    auto to_member = std::move(air.to_member);
    air.to_member.clear();
    for (auto &f : to_member) m.client.receive(f.data(), f.size());
  }
}

static MemberCredentials credentials(uint8_t fill = 7, uint16_t generation = 1) {
  MemberCredentials c;
  c.member = 17; c.entry = 4; c.generation = generation;
  c.key.fill(fill);
  return c;
}
static MemberRecord record(uint8_t fill = 7, uint16_t generation = 1) {
  MemberRecord r;
  r.member = 17; r.generation = generation; r.key.fill(fill); r.topics = 2;
  return r;
}

// `start`: the clock at the beginning; near 2^32 the member's 32-bit clock wraps mid-run.
static void scenario(double loss, uint64_t start = 1000, bool latency = false) {
  Air air;
  air.loss = loss;
  air.latency = latency;
  air.clock = start;
  Member m(air);
  Entry e(air);
  e.host.set_members({record()});
  m.client.set_credentials(credentials());
  m.client.set_local(1, "off");
  m.client.set_local(2, "on");
  run(air, m, e, 20000);
  CHECK(m.client.linked() && e.online);
  CHECK(e.values[1] == "off" && e.values[2] == "on");

  // Button press then release: the latest value wins, reported with its age
  // (ms since it changed on the member; retries under loss make it older).
  m.client.set_local(1, "on");
  run(air, m, e, 5000);
  CHECK(e.values[1] == "on" && e.ages[1] <= (loss > 0 ? 4000u : latency ? 60u : 20u));

  // Commands are applied exactly once even though they are resent.
  CHECK(e.host.command(17, 2, "off"));
  run(air, m, e, 6000);
  CHECK(m.applied[2] == "off" && m.client.commands_applied() == 1 && e.values[2] == "off");
  CHECK(!e.host.command(17, 3, "on") && !e.host.command(18, 1, "on"));

  // Replays of everything the member ever sent are refused.
  auto rejected = e.host.rejected();
  auto applied = m.client.commands_applied();
  for (auto &f : air.log) CHECK(e.host.receive(f.data(), f.size()));
  run(air, m, e, 3000);
  CHECK(e.host.rejected() > rejected && e.values[2] == "off" && m.client.commands_applied() == applied);

  // Keepalives keep the member online across a quiet minute, in one session:
  // a keepalive is not mistaken for a lost acknowledgement (that would drop
  // the session and reject the late ACK).
  auto member_rejected = m.client.rejected();
  run(air, m, e, 60000);
  CHECK(e.online && e.offline_events == 0 && m.client.linked());
  CHECK(loss > 0 || m.client.rejected() == member_rejected);

  // The entry reboots (sessions lost): the member re-handshakes on its own.
  Entry rebooted(air);
  rebooted.host.set_members({record()});
  run(air, m, rebooted, 60000);
  CHECK(rebooted.online && rebooted.values[2] == "off");
  CHECK(rebooted.host.command(17, 2, "on"));
  run(air, m, rebooted, 6000);
  CHECK(m.applied[2] == "on");

  // HA re-enrols the member with generation 2: the old credentials stop working.
  rebooted.host.set_members({record(9, 2)});
  CHECK(!rebooted.online);
  run(air, m, rebooted, 120000);
  CHECK(!rebooted.online);
  m.client.set_credentials(credentials(9, 2));
  run(air, m, rebooted, 20000);
  CHECK(rebooted.online && m.client.linked());
  std::printf("PASS member loss=%.2f start=%llu%s\n", loss, (unsigned long long) start, latency ? " latency" : "");
}

static void forged() {
  Air air;
  Member m(air);
  Entry e(air);
  e.host.set_members({record()});
  m.client.set_credentials(credentials(8));  // Wrong key.
  m.client.set_local(1, "on");
  run(air, m, e, 20000);
  CHECK(!e.online && e.values.empty() && e.host.rejected() > 0 && !m.client.linked());
  // A frame for another entry is consumed but ignored; a mesh packet is not a member frame.
  std::vector<uint8_t> mesh{'E', 'N', 3, 1};
  CHECK(!e.host.receive(mesh.data(), mesh.size()));
  std::puts("PASS member forged");
}

// The member's entry dies: a roaming member moves to another entry that
// serves it (and back when that one dies); a non-roaming one waits.
static void roaming(double loss) {
  Air air;
  air.loss = loss;
  Member m(air);
  Entry a(air, 4), b(air, 6);
  auto r = record();
  r.roam = true;
  a.host.set_members({r});
  b.host.set_members({r});
  auto c = credentials();
  c.roam = true;
  m.client.set_credentials(c);
  m.client.set_local(1, "off");
  run(air, m, {&a, &b}, 20000);
  // A HELLO to entry 4 is not answered by 6.
  CHECK(m.client.linked() && m.client.entry() == 4 && a.online && !b.online);

  a.down = true;
  m.client.set_local(1, "on");
  run(air, m, {&a, &b}, 40000);
  CHECK(m.client.linked() && m.client.entry() == 6 && b.online && b.values[1] == "on");
  CHECK(b.host.serving(17) && b.host.command(17, 2, "off"));
  run(air, m, {&a, &b}, 12000);
  CHECK(m.applied[2] == "off" && b.values[2] == "off");

  // Entry 4 returns: the member stays where it is.
  a.down = false;
  run(air, m, {&a, &b}, 120000);
  CHECK(m.client.entry() == 6 && !a.online && !a.host.serving(17) && b.host.serving(17));
  // Entry 4's stale session cannot reach the member either.
  b.down = true;
  run(air, m, {&a, &b}, 40000);
  CHECK(m.client.entry() == 4 && a.online && a.host.serving(17));
  CHECK(a.host.command(17, 2, "on"));
  run(air, m, {&a, &b}, 12000);
  CHECK(m.applied[2] == "on");

  // Without roam neither side uses ANY: the member waits for its entry.
  Member fixed(air);
  Entry x(air, 4), y(air, 6);
  x.host.set_members({record()});
  y.host.set_members({record()});
  fixed.client.set_credentials(credentials());
  fixed.client.set_local(1, "off");
  run(air, fixed, {&x, &y}, 20000);
  CHECK(fixed.client.linked() && x.online);
  x.down = true;
  run(air, fixed, {&x, &y}, 60000);
  CHECK(!fixed.client.linked() && !y.online);
  x.down = false;
  run(air, fixed, {&x, &y}, 60000);
  CHECK(fixed.client.linked() && fixed.client.entry() == 4 && x.online);
  std::printf("PASS member roaming loss=%.2f\n", loss);
}

int main() {
  scenario(0);
  scenario(0.3);
  scenario(0, (uint64_t(1) << 32) - 15000);  // Wraps while linking.
  scenario(0.3, (uint64_t(1) << 32) - 90000);  // Wraps during the keepalive minute.
  scenario(0, 1000, true);
  scenario(0.3, 1000, true);
  forged();
  roaming(0);
  roaming(0.3);
  return 0;
}
