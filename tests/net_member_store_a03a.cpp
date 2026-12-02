// Actual adapter/FileStore regression, real crypto; only SDK endpoints are stubbed.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wreturn-type"
#define main retained_crypto_main
#include "net_crypto.cpp"
#undef main
#pragma GCC diagnostic pop
#include <filesystem>

// Fault only the real FileStore fsync syscall. Regular-file failure is before
// rename; directory failure is after rename. This models old-or-new storage,
// NOT a target power cut and NOT a fabricated management result.
static int fail_sync = 0;
static unsigned sync_calls = 0;
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
  ++sync_calls;
  struct stat s{};
  CHECK(fstat(fd, &s) == 0);
  if ((fail_sync == 1 && S_ISREG(s.st_mode)) || (fail_sync == 2 && S_ISDIR(s.st_mode))) {
    errno = EIO; return -1;
  }
  return __real_fsync(fd);
}
class StoreProbe : public NetComponent {
 public:
  void directory(const std::string &d) { store_.set_directory(d); }
  bool load() { return load_members(); }
  Node &node() { return *node_; }
  MemberHost &host() { return *members_; }
  const std::string &session() const { return session_; }
  size_t count() const { return member_list_.size(); }
  bool has(uint8_t id) const {
    for (auto &m : member_list_) if (m.record.member == id) return true;
    return false;
  }
  uint16_t generation(uint8_t id) const {
    for (auto &m : member_list_) if (m.record.member == id) return m.record.generation;
    return 0;
  }
  void status() { report(); }
  void native(esphome::switch_::Switch &s) {
    config_.topics.push_back({1, TopicKind::STATE, true, true, "switch.native", false});
    sources_.push_back({1, Type::SWITCH, &s, "native"});
  }
  void attach(Link *link) { member_link_ = link; }
};
// H03/H04: an install/remove rebuild completes with one compact correlated ACK
// under the fresh session, never the full diagnostic status report.
static void member_rebuild_ack(const std::string &reply, uint32_t request, const char *result,
                               const std::string &session, uint32_t node, uint32_t epoch) {
  CHECK(session.size() == 16);
  for (char c : session) CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
  auto expected = "{\"schema\":2,\"request\":" + std::to_string(request) +
      ",\"result\":\"" + result + "\",\"session\":\"" + session + "\",\"node\":" +
      std::to_string(node) + ",\"epoch\":" + std::to_string(epoch) + "}";
  CHECK(reply == expected);
  CHECK(reply.find("\"topics\"") == std::string::npos && reply.find("\"counters\"") == std::string::npos);
}
struct Fixture {
  StoreProbe c;
  SodiumCrypto crypto;
  esphome::switch_::Switch native;
  esphome::text_sensor::TextSensor status, reply;
  std::string dir;
  uint32_t request{100};
  explicit Fixture(const std::string &d) : dir(d) {
    std::filesystem::create_directories(dir);
    c.directory(dir); c.set_node(1); c.add_scope(1, uint8_t(LinkType::IP), 508, 1);
    c.native(native); c.set_status(&status); c.set_reply(&reply); c.setup();
    CHECK(!c.node().fault());
    if (!c.node().mesh_usable()) {
      PrivateKey seed{}; PublicKey anchor{};
      CHECK(crypto.generate(seed) && crypto.public_key(seed, anchor));
      Cert cert{1, uint8_t(ROLE_RELAY | ROLE_GATEWAY), 1, c.node().public_key(), {}};
      std::vector<uint8_t> body; encode_cert_body(cert, body);
      CHECK(crypto.sign(seed, body.data(), body.size(), cert.signature));
      CHECK(issue("credentials", ",\"anchor\":\"" + management_hex(anchor) +
                  "\",\"cert\":\"" + management_hex(encode_cert(cert)) + "\"") == "ok");
    }
    c.loop(); CHECK(c.node().mesh_usable());
  }
  std::string issue(const std::string &op, const std::string &fields = "") {
    auto context = c.session(); auto publications = reply.publications;
    auto request_id = ++request;
    c.request("{\"schema\":2,\"request\":" + std::to_string(request_id) + ",\"session\":\"" +
              context + "\",\"op\":\"" + op + "\"" + fields + "}");
    if (context != c.session()) {
      if (op == "member") {
        // A successful rebuild publishes exactly one compact correlated ACK
        // under the fresh session; the ordinary uncorrelated full status still
        // follows (callers keep the historical "unknown" outcome).
        CHECK(reply.publications == publications + 1);
        member_rebuild_ack(reply.state, request_id, "ok", c.session(), c.node().id(), c.node().epoch());
        c.status();
      } else {
        CHECK(reply.publications == publications);
        CHECK(status.state.find("\"request\":0,") != std::string::npos);
      }
      return "unknown";
    }
    CHECK(reply.publications == publications + 1);
    for (const std::string result : {"ok", "duplicate", "failed", "invalid", "full", "conflict"})
      if (reply.state.find("\"result\":\"" + result + "\"") != std::string::npos) return result;
    CHECK(false); return {};
  }
  std::string member(unsigned id, unsigned gen) {
    auto fields = ",\"member\":" + std::to_string(id) + ",\"generation\":" + std::to_string(gen);
    if (gen) fields += ",\"key\":\"" + std::string(64, '7') + "\",\"topics\":\"1switch.m" + std::to_string(id) + "\"";
    return issue("member", fields);
  }
  std::vector<uint8_t> bytes() {
    FileStore store; store.set_directory(dir); std::vector<uint8_t> out;
    CHECK(store.read("members", out) == StoreRead::OK); return out;
  }
};
static void put(const std::string &dir, const std::vector<uint8_t> &bytes) {
  std::filesystem::create_directories(dir); FileStore s; s.set_directory(dir); CHECK(s.write("members", bytes));
}
static std::vector<uint8_t> encoded(bool v2, unsigned id = 17) {
  std::vector<uint8_t> bytes; Writer w(bytes); if (v2) w.u8(0x82); w.u8(1);
  w.u8(uint8_t(id)); w.u16(1); SymmetricKey key{}; key.fill(0x77); w.bytes(key);
  if (v2) w.u8(0); w.u8(1); w.u8(1); w.text("switch.m" + std::to_string(id), MAX_KEY);
  CHECK(w.good()); return bytes;
}
static void unchanged_recovery(Fixture &f) {
  CHECK(f.c.node().mesh_usable() && !f.c.node().fault());
  CHECK(f.issue("status") == "ok");
  f.c.command(1, "on"); CHECK(f.native.state);
}
static void unreadable(const std::string &root) {
  Fixture f(root + "/unreadable"); CHECK(f.member(17, 1) == "unknown");
  CHECK(f.member(18, 1) == "unknown"); auto original = f.bytes();
  auto key = f.c.node().public_key(); auto boot = f.c.node().boot_count(); auto session = f.c.session();
  auto bad = root + "/not-directory"; FILE *file = fopen(bad.c_str(), "w"); CHECK(file); CHECK(fclose(file) == 0);
  f.c.directory(bad); CHECK(!f.c.load()); f.c.directory(f.dir);
  for (int n = 0; n < 3; ++n) {
    CHECK(f.member(99, 0) == "failed"); CHECK(f.member(17, 1) == "failed");
    CHECK(f.member(17, 0) == "failed"); CHECK(f.member(19, 1) == "failed");
  }
  CHECK(f.bytes() == original && f.c.count() == 2);
  CHECK(f.c.node().public_key() == key && f.c.node().boot_count() == boot && f.c.session() == session);
  unchanged_recovery(f);
  Fixture reboot(f.dir); CHECK(reboot.c.has(17) && reboot.c.has(18));
  CHECK(reboot.member(99, 0) == "duplicate"); CHECK(reboot.member(17, 1) == "duplicate");
  // Fresh RAM + actual startup ELOOP read error: own identity remains usable.
  auto record = std::filesystem::path(f.dir) / "edge-net-members.bin";
  auto saved = record; saved += ".saved"; std::filesystem::rename(record, saved);
  std::filesystem::create_symlink(record.filename(), record);
  Fixture startup(f.dir); CHECK(startup.c.count() == 0);
  CHECK(startup.member(17, 0) == "failed" && startup.member(19, 1) == "failed");
  unchanged_recovery(startup);
  std::filesystem::remove(record); std::filesystem::rename(saved, record);
  CHECK(startup.member(17, 0) == "failed"); // No silent automatic reload.
  Fixture clean(f.dir); CHECK(clean.c.count() == 2 && clean.c.has(18));
  std::puts("PASS A03a unreadable startup/ENOTDIR/positive/zero/repeated requests/unrelated retained/reboot/native recovery");
}
static void layouts(const std::string &root) {
  unsigned i = 0;
  for (auto bytes : {std::vector<uint8_t>{}, std::vector<uint8_t>{0}, std::vector<uint8_t>{0x82, 0}}) {
    auto d = root + "/empty" + std::to_string(++i); put(d, bytes); Fixture f(d);
    CHECK(f.c.count() == 0 && f.member(17, 0) == "duplicate");
    CHECK(f.member(17, 1) == "unknown" && f.member(17, 1) == "duplicate");
    // A trusted load of each empty representation clears a nonempty RAM list.
    put(d, bytes); CHECK(f.c.load() && f.c.count() == 0);
    CHECK(f.member(17, 0) == "duplicate");
  }
  Fixture missing(root + "/missing"); CHECK(missing.member(17, 0) == "duplicate");
  CHECK(missing.member(17, 1) == "unknown");
  std::filesystem::remove(missing.dir + "/edge-net-members.bin");
  CHECK(missing.c.load() && missing.c.count() == 0 && missing.member(17, 0) == "duplicate");
  for (bool v2 : {false, true}) {
    auto d = root + (v2 ? "/current" : "/legacy"); put(d, encoded(v2)); Fixture f(d);
    CHECK(f.c.count() == 1 && f.c.has(17) && f.member(17, 1) == "duplicate");
    CHECK(f.member(17, 0) == "unknown" && f.bytes() == std::vector<uint8_t>({0x82, 0}));
    Fixture reboot(d); CHECK(reboot.c.count() == 0 && reboot.member(17, 0) == "duplicate");
  }
  // Every nonempty proper prefix (except the intentional legacy count-zero)
  // and trailing garbage is invalid. No partial parsing may install a member.
  auto valid = encoded(true); std::vector<std::vector<uint8_t>> bad;
  for (size_t n = 1; n < valid.size(); ++n) bad.emplace_back(valid.begin(), valid.begin() + n);
  auto trailing = valid; trailing.push_back(0); bad.push_back(trailing);
  bad.push_back({0, 1}); bad.push_back({0x82, 0, 1}); bad.push_back({0xff});
  auto no_generation = valid; no_generation[3] = no_generation[4] = 0; bad.push_back(no_generation);
  auto two = valid; two[1] = 2; two.insert(two.end(), valid.begin() + 2, valid.end() - 1); bad.push_back(two);
  for (const auto &bytes : bad) {
    auto d = root + "/bad" + std::to_string(++i); put(d, bytes); Fixture f(d);
    CHECK(f.c.count() == 0); auto session = f.c.session();
    CHECK(f.member(17, 0) == "failed" && f.member(17, 1) == "failed" && f.bytes() == bytes);
    CHECK(f.c.session() == session); unchanged_recovery(f);
  }
  // Nonempty valid first member followed by truncated second is atomic even
  // when a preceding trusted list exists in RAM.
  Fixture atomic(root + "/atomic"); CHECK(atomic.member(18, 1) == "unknown");
  put(atomic.dir, two); CHECK(!atomic.c.load()); CHECK(atomic.c.count() == 1 && atomic.c.has(18));
  CHECK(atomic.member(18, 1) == "failed" && atomic.bytes() == two);
  std::puts("PASS A03a missing/legacy-empty/V2-empty/legacy-current nonempty/truncation/atomic publish");
}
static void writes(const std::string &root) {
  for (int failure : {1, 2}) for (const std::string op : {"install", "replace", "remove", "last"}) {
    auto d = root + "/write" + std::to_string(failure) + op; Fixture f(d);
    CHECK(f.member(17, 1) == "unknown");
    if (op != "last") CHECK(f.member(18, 1) == "unknown");
    auto old = f.bytes(); auto key = f.c.node().public_key(); auto boot = f.c.node().boot_count(); auto session = f.c.session();
    unsigned id = op == "install" ? 19 : 17;
    unsigned gen = op == "install" ? 1 : op == "replace" ? 2 : 0;
    if (failure == 2 && op == "remove") std::printf("TRACE failure_before %s\n", f.status.state.c_str());
    fail_sync = failure; auto calls = sync_calls; CHECK(f.member(id, gen) == "failed");
    fail_sync = 0; CHECK(sync_calls > calls);
    if (failure == 2 && op == "remove") std::printf("TRACE failure_reply %s\n", f.reply.state.c_str());
    auto durable = f.bytes(); CHECK((durable == old) == (failure == 1));
    CHECK(f.c.has(17) && !f.c.has(19) && f.c.generation(17) == 1);
    calls = sync_calls;
    for (int n = 0; n < 3; ++n) {
      CHECK(f.member(99, 0) == "failed" && f.member(17, 1) == "failed");
      CHECK(f.member(id, gen) == "failed" && f.member(20, 1) == "failed");
    }
    CHECK(sync_calls == calls && f.bytes() == durable);
    CHECK(f.c.session() == session && f.c.node().boot_count() == boot && f.c.node().public_key() == key);
    unchanged_recovery(f);
    Fixture reboot(d); CHECK(reboot.c.node().public_key() == key);
    if (op != "last") CHECK(reboot.c.has(18));
    if (failure == 1) CHECK(reboot.c.has(17) && !reboot.c.has(19) && reboot.c.generation(17) == 1);
    else if (op == "install") CHECK(reboot.c.has(19));
    else if (op == "replace") CHECK(reboot.c.generation(17) == 2);
    else CHECK(!reboot.c.has(17));
    CHECK(reboot.member(99, 0) == "duplicate");
  }
  std::puts("PASS A03a real fsync before/after rename failures: RAM unchanged/trust invalid/unrelated retained/clean reboot old-or-new");
}
class CaptureLink : public Link {
 public:
  unsigned sends{0}; Vec<std::vector<uint8_t>> frames;
  bool send(const std::vector<uint8_t> &frame, NodeId) override { ++sends; frames.push_back(frame); return true; }
};
static void context(const std::string &root) {
  Fixture f(root + "/context"); CaptureLink link; f.c.attach(&link);
  CHECK(f.member(17, 1) == "unknown" && f.member(18, 1) == "unknown"); f.c.loop();
  SodiumSymmetricCrypto crypto; MemberCodec codec(crypto); SymmetricKey key{}; key.fill(0x77);
  auto hello = [&](unsigned id, unsigned session) {
    MemberHeader h; h.type = MemberType::HELLO; h.member = uint8_t(id); h.entry = 1;
    h.generation = 1; h.session.fill(uint8_t(session)); std::vector<uint8_t> frame;
    CHECK(codec.seal(key, h, 0, {}, frame)); CHECK(f.c.host().receive(frame.data(), frame.size()));
  };
  R3MemberPlatform mp; MemberClient member(mp, crypto);
  member.set_credentials({18, 1, 1, key, false}); member.set_topic_count(1); member.set_local(1, "off");
  auto handshake = [&]() {
    for (int n = 0; n < 2; ++n) {
      member.loop(); auto frames = std::move(mp.frames); mp.frames.clear();
      for (auto &frame : frames) CHECK(f.c.host().receive(frame.data(), frame.size()));
      frames = std::move(link.frames); link.frames.clear();
      for (auto &frame : frames) member.receive(frame.data(), frame.size());
    }
  };
  handshake(); CHECK(member.linked() && f.c.host().serving(18)); hello(17, 1);
  CHECK(f.c.host().command(17, 1, "on") && f.c.host().pending_commands() == 1);
  std::printf("TRACE before %s\n", f.status.state.c_str());
  auto session = f.c.session(); CHECK(f.member(17, 0) == "unknown" && session != f.c.session());
  std::printf("TRACE changed %s\n", f.status.state.c_str());
  std::printf("TRACE mutation {\"request\":%u}\n", f.request);
  CHECK(f.c.host().pending_commands() == 0 && !f.c.host().command(17, 1, "on"));
  f.c.loop(); auto rejected = f.c.host().rejected(); auto sends = link.sends;
  hello(17, 3); CHECK(link.sends == sends && f.c.host().rejected() == rejected + 1);
  // Existing Node reconstruction quiesces all sessions, not credentials. The
  // unrelated retained member can perform its ordinary authenticated rejoin.
  CHECK(f.c.has(18)); member.set_credentials({18, 1, 1, key, false}); handshake();
  CHECK(member.linked() && f.c.host().serving(18));
  session = f.c.session(); CHECK(f.member(17, 0) == "duplicate" && f.c.session() == session);
  std::printf("TRACE duplicate %s\n", f.reply.state.c_str());
  CHECK(f.member(18, 1) == "duplicate");
  std::printf("TRACE current %s\n", f.status.state.c_str());
  std::puts("PASS A03a first changed-session unknown/trusted retry/old HELLO/queue purge/unrelated member rejoin");
}
static void capacity(const std::string &root) {
  static_assert(MAX_MEMBERS == 8 && MAX_MEMBER_TOPICS == 8 && MAX_TOPICS == 64 && MAX_KEY == 64);
  static_assert(MAX_RECORD == MAX_BUNDLE + 64);
  Fixture f(root + "/capacity");
  auto install = [&](unsigned id, unsigned count) {
    auto fields = ",\"member\":" + std::to_string(id) + ",\"generation\":1,\"key\":\"" +
                  std::string(64, '7') + "\",\"topics\":\"";
    for (unsigned t = 0; t < count; ++t) {
      if (t) fields += ',';
      fields += "1switch.m" + std::to_string(id) + "t" + std::to_string(t);
    }
    return f.issue("member", fields + "\"");
  };
  CHECK(install(1, 9) == "invalid");
  for (unsigned id = 1; id < MAX_MEMBERS; ++id) CHECK(install(id, 8) == "unknown");
  CHECK(install(8, 8) == "full" && install(8, 7) == "unknown" && install(8, 7) == "duplicate");
  CHECK(install(9, 1) == "full"); auto original = f.bytes();
  Fixture reboot(f.dir); CHECK(reboot.c.count() == MAX_MEMBERS && reboot.bytes() == original);
  FileStore store; store.set_directory(f.dir); std::vector<uint8_t> boundary(MAX_RECORD, 0x5a), out;
  CHECK(store.write("limit-control", boundary) && store.read("limit-control", out) == StoreRead::OK && out == boundary);
  boundary.push_back(0); CHECK(!store.write("limit-control", boundary));
  CHECK(store.read("limit-control", out) == StoreRead::OK && out.size() == MAX_RECORD);
  std::puts("PASS A03a unchanged member/topic/record limits at and over bounds");
}
int main(int argc, char **argv) {
  CHECK(argc == 3 && sodium_init() >= 0); std::string mode = argv[1], root = argv[2];
  std::filesystem::create_directories(root);
  if (mode == "unreadable") unreadable(root);
  else if (mode == "layouts") layouts(root);
  else if (mode == "writes") writes(root);
  else if (mode == "context") context(root);
  else if (mode == "capacity") capacity(root);
  else CHECK(false);
}
