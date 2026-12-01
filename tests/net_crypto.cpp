#ifdef EDGE_NET_ADAPTER_TEST
// Real component/BLE/MemberHost code; only SDK entities/radio calls are stubs.
#include "components/edge_net/edge_net.cpp"
#include <sodium.h>
#include <map>
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); std::exit(1); } } while (0)
using namespace esphome::edge_net;
class AdapterStore : public Store {
 public:
  std::map<std::string, std::vector<uint8_t>> records;
  size_t writes{0}, fail_at{0}; bool commit_false{false};
  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    if (!records.count(name)) return StoreRead::MISSING;
    out = records[name]; return StoreRead::OK;
  }
  bool write(const char *name, const std::vector<uint8_t> &data) override {
    ++writes;
    if (writes == fail_at && !commit_false) return false;
    records[name] = data; return writes != fail_at;
  }
};
class AdapterProbe : public NetComponent {
 public:
  Node &node() { return *node_; }
  MemberHost &members() { return *members_; }
  bool mesh_usable() const { return node_ && node_->configured() && !node_->fault() && !node_->revoked(); }
  bool member_usable() const { return mesh_usable() && (node_->roles() & ROLE_GATEWAY); }
  const std::string &incarnation() const { return session_; }
  void init(Store &store, esphome::switch_::Switch &native, esphome::text_sensor::TextSensor &status) {
    session_ = "test-initial";
    crypto_ = std::make_unique<SodiumCrypto>();
    config_.node = 1; config_.scopes = {{1, LinkType::IP, 508, 1}, {2, LinkType::BLE, 27, 2}};
    config_.topics = {{1, TopicKind::STATE, true, true, "switch.native", false},
                      {2, TopicKind::STATE, true, true, "switch.member", true}};
    sources_.push_back({1, Type::SWITCH, &native, "native"}); status_ = reply_ = &status;
    member_topics_.push_back({2, 7, 1, "off"});
    members_ = std::make_unique<MemberHost>(member_bridge_, *crypto_);
    members_->set_members({MemberRecord{7, 1, {}, 1, true}});
    node_ = std::make_unique<Node>(*this, store, *crypto_); CHECK(node_->configure(config_)); node_->boot();
  }
  void enable_gateway() {
    set_zigbee("stub-no-network", 1883, "zigbee2mqtt", "test", "test", "test");
    zigbee_->add(2, false, true, "bulb", "state", false);
  }
  ZigbeeGateway &gateway() { return *zigbee_; }
  void attach_member_link(Link *link) { member_link_ = link; }
  void prepare_rebuild(const std::string &directory, const AdapterStore &memory) {
    store_.set_directory(directory);
    for (auto &[name, data] : memory.records) CHECK(store_.write(name.c_str(), data));
    CHECK(load_members());  // Real backing snapshot, as at component startup.
    own_topics_ = 1; own_sources_ = 1;
  }
  void status() { report(); }
  void stage() { staged_ = {1,2,3}; staged_size_ = 3; }
  bool staged() const { return !staged_.empty(); }
};
template<class Host> size_t adapter_pending(const Host &host) {
  if constexpr (requires { host.pending_commands(); }) return host.pending_commands();
  else return 1; // Historical R1 lacks inspection; its boundary assertion fails before purge checks.
}
template<class T> static std::string management_hex(const T &value) {
  std::string out; const char *a = "0123456789abcdef";
  for (auto b : value) { out += a[b >> 4]; out += a[b & 15]; } return out;
}
struct ManagementFixture {
  SodiumCrypto crypto; PrivateKey seed{}; PublicKey anchor{};
  AdapterStore store; AdapterProbe component;
  esphome::switch_::Switch native; esphome::text_sensor::TextSensor status, reply;
  uint32_t request_id{0};
  ManagementFixture() {
    CHECK(crypto.generate(seed) && crypto.public_key(seed, anchor));
    component.init(store, native, status); component.set_reply(&reply);
    auto bytes = own(1);
    CHECK(credentials(anchor, bytes).find("\"result\":\"ok\"") != std::string::npos);
    component.loop();
  }
  std::vector<uint8_t> signed_cert(const PrivateKey &signer, uint32_t generation, const PublicKey &key,
                                  uint8_t roles = ROLE_RELAY | ROLE_GATEWAY, uint8_t node = 1) {
    Cert c{node, roles, generation, key, {}}; std::vector<uint8_t> body; encode_cert_body(c, body);
    CHECK(crypto.sign(signer, body.data(), body.size(), c.signature)); return encode_cert(c);
  }
  std::vector<uint8_t> own(uint32_t generation, uint8_t roles = ROLE_RELAY | ROLE_GATEWAY) {
    return signed_cert(seed, generation, component.node().public_key(), roles);
  }
  std::string issue(const std::string &session, const std::string &op, const std::string &fields = "") {
    auto context = component.incarnation(); auto publications = reply.publications;
    component.request("{\"schema\":2,\"request\":" + std::to_string(++request_id) + ",\"session\":\"" +
                      session + "\",\"op\":\"" + op + "\"" + fields + "}");
    if (component.incarnation() != context) {
      CHECK(reply.publications == publications);
      CHECK(status.state.find("\"request\":0,") != std::string::npos);
      CHECK(status.state.find("\"session\":\"" + component.incarnation() + "\"") != std::string::npos);
      return status.state;
    }
    CHECK(reply.publications == publications + 1);
    return reply.state;
  }
  std::string credentials(const PublicKey &key, const std::vector<uint8_t> &bytes) {
    return issue(component.incarnation(), "credentials", ",\"anchor\":\"" + management_hex(key) +
                 "\",\"cert\":\"" + management_hex(bytes) + "\"");
  }
  void observe(const std::vector<uint8_t> &bytes) {
    static uint32_t ident = 10; ++ident;
    std::vector<uint8_t> packet{'E','N',VERSION,uint8_t(PacketType::CERT),MAX_HOPS,1,BROADCAST,BROADCAST,
      uint8_t(ident >> 24),uint8_t(ident >> 16),uint8_t(ident >> 8),uint8_t(ident)};
    packet.insert(packet.end(), bytes.begin(), bytes.end());
    Vec<std::vector<uint8_t>> frames; uint16_t frag = 0;
    CHECK(frame_link(1, 1, 508, frag, packet, frames));
    for (auto &frame : frames) component.receive(1, frame.data(), frame.size());
  }
  void catalog(uint32_t epoch) {
    Catalog cat; cat.epoch = epoch; std::vector<uint8_t> body, bytes;
    CHECK(encode_catalog_body(cat, body) && crypto.sign(seed, body.data(), body.size(), cat.signature));
    CHECK(encode_bundle(cat, {}, bytes)); CHECK(component.node().install_bundle(bytes) == Install::OK);
  }
  void trace(const char *event) {
    component.status();
    std::printf("TRACE %s %s\n", event, status.state.c_str());
  }
  void stage() {
    std::vector<uint8_t> bytes{1,2,3}; auto hash = crypto.sha256(bytes.data(), bytes.size());
    CHECK(issue(component.incarnation(), "begin", ",\"size\":3,\"sha256\":\"" + management_hex(hash) + "\"")
          .find("\"result\":\"ok\"") != std::string::npos);
    CHECK(issue(component.incarnation(), "chunk", ",\"offset\":0,\"data\":\"010203\"")
          .find("\"result\":\"ok\"") != std::string::npos);
    CHECK(component.staged());
  }
  void reject_old(const std::string &old) {
    auto saved = store.records; auto session = component.incarnation(); auto writes = store.writes;
    std::vector<uint8_t> bytes{1,2,3}; auto hash = crypto.sha256(bytes.data(), bytes.size());
    for (auto &[op, fields] : std::vector<std::pair<std::string,std::string>>{
         {"begin", ",\"size\":3,\"sha256\":\"" + management_hex(hash) + "\""},
         {"chunk", ",\"offset\":0,\"data\":\"010203\""}, {"commit", ""},
         {"credentials", ",\"anchor\":\"" + management_hex(anchor) + "\",\"cert\":\"" + management_hex(own(100)) + "\""},
         {"cert", ",\"cert\":\"" + management_hex(own(101, ROLE_REVOKED)) + "\""}}) {
      CHECK(issue(old, op, fields).find("\"result\":\"conflict\"") != std::string::npos);
      CHECK(store.records == saved && store.writes == writes && component.incarnation() == session && !component.staged());
    }
  }
};
static void management_sessions(bool committed_false) {
  {
    ManagementFixture revoked; auto context = revoked.component.incarnation();
    auto calls = sdk_management_random_calls;
    revoked.stage(); revoked.observe(revoked.own(2, ROLE_REVOKED)); revoked.component.loop();
    CHECK(revoked.component.node().revoked() && !revoked.component.node().suspended() &&
          !revoked.component.mesh_usable() && revoked.component.incarnation() != context && !revoked.component.staged());
    CHECK(sdk_management_random_calls == calls + 2);
    context = revoked.component.incarnation(); revoked.component.mesh_quiesced(); revoked.component.loop();
    CHECK(context == revoked.component.incarnation() && sdk_management_random_calls == calls + 2);
  }
  ManagementFixture f;
  f.catalog(7); f.trace("active");
  auto initial = f.component.incarnation(); auto identity = f.store.records["identity"];
  auto boot = f.component.node().boot_count(); auto pk = f.component.node().public_key();
  auto random_calls = sdk_management_random_calls;
  auto bad = f.own(20); bad.back() ^= 1;
  CHECK(f.credentials(f.anchor, bad).find("\"result\":\"invalid\"") != std::string::npos);
  CHECK(f.credentials(f.anchor, f.own(1)).find("\"result\":\"duplicate\"") != std::string::npos);
  CHECK(f.credentials(f.anchor, f.own(1, ROLE_RELAY)).find("\"result\":\"stale\"") != std::string::npos);
  CHECK(f.component.incarnation() == initial && sdk_management_random_calls == random_calls);
  auto *ble = f.component.add_ble(2);
  f.stage(); CHECK(f.component.members().command(7, 1, "on")); CHECK(ble->send({0xFA,0xCE}, BROADCAST));
  CHECK(f.credentials(f.anchor, f.own(2, ROLE_RELAY)).find("\"result\":\"ok\"") != std::string::npos);
  CHECK(f.component.incarnation() == initial && !f.component.staged() && adapter_pending(f.component.members()) == 0);
  f.credentials(f.anchor, f.own(3)); f.component.loop();
  f.component.mesh_quiesced(); CHECK(f.component.incarnation() == initial); f.component.loop();
  f.stage(); CHECK(f.component.members().command(7, 1, "on")); CHECK(ble->send({0xFA,0xCE}, BROADCAST));
  PrivateKey other{}; PublicKey replacement{};
  CHECK(f.crypto.generate(other) && f.crypto.public_key(other, replacement));
  f.observe(f.signed_cert(f.seed, 4, replacement));
  CHECK(!f.component.mesh_usable() && f.component.incarnation() != initial);
  CHECK(sdk_management_random_calls == random_calls + 2);
  auto inactive = f.component.incarnation();
  f.component.loop();  // Pending incarnation report bypasses the unchanged 5s cadence.
  CHECK(f.status.state.find("\"session\":\"" + inactive + "\"") != std::string::npos &&
        f.status.state.find("\"epoch\":0") != std::string::npos);
  CHECK(!f.component.staged() && adapter_pending(f.component.members()) == 0);
  f.trace("quarantined"); f.reject_old(initial);
  f.observe(f.own(5)); f.observe(f.own(5)); f.observe(bad);
  for (int n = 0; n < 4; ++n) { f.component.mesh_quiesced(); f.component.loop(); }
  CHECK(f.component.incarnation() == inactive && sdk_management_random_calls == random_calls + 2);
  CHECK(f.credentials(f.anchor, f.own(5)).find("\"result\":\"stale\"") != std::string::npos);
  auto inactive_bytes = f.store.records;
  f.trace("inactive_floor"); f.component.status();  // Settle request!=0 -> normal request=0 hash.
  auto publications = f.status.publications;
  for (int n = 0; n < 4; ++n) { f.component.loop(); f.component.status(); }
  CHECK(f.status.publications == publications);  // No repeated session/hash/report churn.
  CHECK(f.credentials(f.anchor, f.own(6)).find("\"result\":\"ok\"") != std::string::npos);
  CHECK(f.component.mesh_usable() && f.component.incarnation() != inactive);
  CHECK(sdk_management_random_calls == random_calls + 4);
  f.component.loop(); CHECK(!ble_marker_seen); f.reject_old(inactive); f.trace("recovered");
  CHECK(f.store.records["identity"] == identity && f.component.node().boot_count() == boot && f.component.node().public_key() == pk);
  // Boot loading a valid inactive record uses just the fresh setup context,
  // never creates repeated random incarnations from load/idle callbacks.
  AdapterStore loaded; loaded.records = inactive_bytes;
  AdapterProbe rebooted; esphome::switch_::Switch native; esphome::text_sensor::TextSensor status;
  auto before_load = sdk_management_random_calls; rebooted.init(loaded, native, status);
  auto loaded_context = rebooted.incarnation();
  for (int n = 0; n < 4; ++n) { rebooted.mesh_quiesced(); rebooted.loop(); }
  CHECK(!rebooted.mesh_usable() && !rebooted.node().fault() && rebooted.incarnation() == loaded_context);
  CHECK(sdk_management_random_calls == before_load && rebooted.node().boot_count() == boot + 1);
  // Both active and inactive explicit different-domain resets are ONE context
  // change, not one per pending/clear/final phase or an extra recovery rotation.
  PrivateKey new_seed{}; PublicKey new_anchor{};
  CHECK(f.crypto.generate(new_seed) && f.crypto.public_key(new_seed, new_anchor));
  auto context = f.component.incarnation(); auto calls = sdk_management_random_calls;
  auto invalid_reset = f.signed_cert(new_seed, 1, pk); invalid_reset.back() ^= 1;
  CHECK(f.credentials(new_anchor, invalid_reset).find("\"result\":\"invalid\"") != std::string::npos);
  CHECK(f.credentials(new_anchor, f.signed_cert(new_seed, 1, pk, ROLE_RELAY, 2))
        .find("\"result\":\"invalid\"") != std::string::npos);
  CHECK(f.component.incarnation() == context && sdk_management_random_calls == calls);
  CHECK(f.credentials(new_anchor, f.signed_cert(new_seed, 1, pk)).find("\"result\":\"ok\"") != std::string::npos);
  CHECK(f.component.incarnation() != context && sdk_management_random_calls == calls + 2);
  f.component.loop(); f.reject_old(context); f.trace("reset_active");
  f.observe(f.signed_cert(new_seed, 2, replacement)); CHECK(!f.component.mesh_usable());
  context = f.component.incarnation(); calls = sdk_management_random_calls;
  CHECK(f.credentials(f.anchor, f.own(2)).find("\"result\":\"ok\"") != std::string::npos);
  CHECK(f.component.incarnation() != context && sdk_management_random_calls == calls + 2);
  f.component.loop(); f.reject_old(context); f.trace("reset_inactive");
  CHECK(f.store.records["identity"] == identity && f.component.node().boot_count() == boot);
  f.catalog(8); f.stage(); context = f.component.incarnation(); calls = sdk_management_random_calls;
  f.store.fail_at = f.store.writes + 1; f.store.commit_false = committed_false;
  CHECK(f.credentials(f.anchor, f.own(3)).find("\"request\":0,") != std::string::npos);
  CHECK(f.component.node().fault() && !f.component.mesh_usable() && f.component.incarnation() != context);
  CHECK(sdk_management_random_calls == calls + 2 && !f.component.staged());
  auto fault_context = f.component.incarnation();
  f.component.mesh_quiesced(); f.component.loop(); f.credentials(new_anchor, f.signed_cert(new_seed, 10, pk));
  CHECK(f.component.incarnation() == fault_context && sdk_management_random_calls == calls + 2);
  f.trace("fault");
  std::puts("PASS actual adapter management incarnation transitions and stale mutation fences");
}
static void management_reset_failures() {
  for (bool inactive : {false, true}) for (bool after : {false, true}) for (size_t step = 1; step <= 4; ++step) {
    ManagementFixture f; PrivateKey next_seed{}; PublicKey next_anchor{}, replacement{};
    CHECK(f.crypto.generate(next_seed) && f.crypto.public_key(next_seed, next_anchor));
    if (inactive) f.observe(f.signed_cert(f.seed, 2, next_anchor));
    auto context = f.component.incarnation(); auto calls = sdk_management_random_calls;
    auto identity = f.store.records["identity"];
    f.store.fail_at = f.store.writes + step; f.store.commit_false = after;
    CHECK(f.credentials(next_anchor, f.signed_cert(next_seed, 1, f.component.node().public_key()))
          .find("\"request\":0,") != std::string::npos);
    CHECK(f.component.node().fault() && f.component.incarnation() != context);
    CHECK(sdk_management_random_calls == calls + 2 && f.store.records["identity"] == identity);
    auto fault_context = f.component.incarnation();
    for (int n = 0; n < 3; ++n) { f.component.mesh_quiesced(); f.component.loop(); }
    CHECK(f.component.incarnation() == fault_context && sdk_management_random_calls == calls + 2);
  }
  std::puts("PASS actual adapter management reset failure matrix active/inactive before/after four writes");
}
#include "net_adapter_r3.inc"
int main(int argc, char **argv) {
  CHECK(sodium_init() >= 0);
  if (argc > 1 && std::string(argv[1]) == "gateway_r3") { gateway_r3(); return 0; }
  if (argc > 1 && std::string(argv[1]) == "completion_r3") { completion_r3(argc > 2 ? argv[2] : ""); return 0; }
  if (argc > 2 && std::string(argv[1]) == "controls_r3") { controls_r3(argv[2]); return 0; }
  if (argc > 1 && std::string(argv[1]) == "sessions") { management_sessions(false); return 0; }
  if (argc > 1 && std::string(argv[1]) == "sessions_after") { management_sessions(true); return 0; }
  if (argc > 1 && std::string(argv[1]) == "reset_failures") { management_reset_failures(); return 0; }
  SodiumCrypto crypto; PrivateKey anchor_seed{}, replacement_seed{}; PublicKey anchor{}, replacement{};
  CHECK(crypto.generate(anchor_seed) && crypto.public_key(anchor_seed, anchor));
  CHECK(crypto.generate(replacement_seed) && crypto.public_key(replacement_seed, replacement));
  AdapterProbe component; AdapterStore store;
  esphome::switch_::Switch native; esphome::text_sensor::TextSensor status;
  component.init(store, native, status);
  auto cert = [&](uint32_t generation, uint8_t roles, PublicKey pk) {
    Cert c{1, roles, generation, pk, {}}; std::vector<uint8_t> body; encode_cert_body(c, body);
    CHECK(crypto.sign(anchor_seed, body.data(), body.size(), c.signature)); return encode_cert(c);
  };
  auto install = [&](uint32_t generation, uint8_t roles) {
    CHECK(component.node().install_credentials(anchor, cert(generation, roles, component.node().public_key())) == Install::OK);
    component.loop();
  };
  install(1, ROLE_RELAY | ROLE_GATEWAY);
  auto *ble = component.add_ble(2);
  component.command(1, "on"); CHECK(native.calls == 1);
  if (argc > 1 && std::string(argv[1]) == "foreign") {
    install(2, ROLE_RELAY);
    component.command(2, "on");
    CHECK(!component.members().command(7, 1, "on"));
    CHECK(adapter_pending(component.members()) == 0);
    component.command(1, "off"); CHECK(native.calls == 2);
    std::puts("PASS actual adapter foreign member submission boundary"); return 0;
  }
  CHECK(component.members().command(7, 1, "on")); CHECK(adapter_pending(component.members()) == 1);
  CHECK(ble->send({0xFA,0xCE}, BROADCAST)); component.stage();
  // Actual component receive boundary with a numeric sender collision.
  auto bytes = cert(2, ROLE_RELAY, replacement);
  std::vector<uint8_t> packet{'E','N',VERSION,uint8_t(PacketType::CERT),MAX_HOPS,1,BROADCAST,BROADCAST,0,0,0,9};
  packet.insert(packet.end(), bytes.begin(), bytes.end());
  Vec<std::vector<uint8_t>> frames; uint16_t frag = 0;
  CHECK(frame_link(1, 1, 508, frag, packet, frames));
  for (auto &frame : frames) component.receive(1, frame.data(), frame.size());
  CHECK(!component.mesh_usable() && !component.node().fault() && !component.staged());
  CHECK(!component.members().command(7, 1, "on") && adapter_pending(component.members()) == 0);
  component.command(1, "off"); component.command(2, "on"); CHECK(native.calls == 1);
  CHECK(!component.send(2, {0xFA,0xCE}, BROADCAST));
  component.status();
  CHECK(status.state.find("\"epoch\":0") != std::string::npos);
  CHECK(status.state.find("\"configured\":false") != std::string::npos);
  CHECK(status.state.find("\"suspended\":true") != std::string::npos);
  CHECK(status.state.find("\"revoked\":false") != std::string::npos);
  // Normal authenticated request path resumes, no special fault bypass.
  auto owned = cert(3, ROLE_RELAY | ROLE_GATEWAY, component.node().public_key());
  auto hex = [](auto &value) { std::string out; const char *a = "0123456789abcdef";
    for (auto b : value) { out += a[b >> 4]; out += a[b & 15]; } return out; };
  component.request("{\"schema\":2,\"request\":1,\"session\":\"" + component.incarnation() +
                    "\",\"op\":\"credentials\",\"anchor\":\"" + hex(anchor) +
                    "\",\"cert\":\"" + hex(owned) + "\"}");
  CHECK(component.mesh_usable()); component.loop(); CHECK(adapter_pending(component.members()) == 0);
  CHECK(!ble_marker_seen); // Old unsent BLE payload was purged, never replayed.
  install(4, ROLE_RELAY); CHECK(!component.member_usable());
  component.command(2, "on"); CHECK(!component.members().command(7, 1, "on"));
  component.command(1, "off"); CHECK(native.calls == 2); // Native local effects remain supported.
  std::puts("PASS actual adapter/member/ BLE queue and effective status boundaries");
}
#else
// The firmware Crypto path (ESPHome's libsodium port ref10 + net_sha512.h)
// against RFC 8032 vectors and against a full system libsodium.
// Built by tests/test_net_crypto.py with the port's ed25519_ref10.c.
#include "components/edge_net_core/net_crypto_sodium.h"
#include <sodium.h>
#include <cstdio>
#include <cstdlib>
#include <string>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #x); std::exit(1); } } while (0)

namespace esphome::edge_net {
bool random_bytes_for_net(uint8_t *out, size_t size) { randombytes_buf(out, size); return true; }
}
using namespace esphome::edge_net;

static std::vector<uint8_t> unhex(const std::string &text) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(uint8_t(std::stoi(text.substr(i, 2), nullptr, 16)));
  return out;
}
template<size_t N> static std::array<uint8_t, N> array(const std::string &text) {
  auto bytes = unhex(text);
  CHECK(bytes.size() == N);
  std::array<uint8_t, N> out;
  std::copy(bytes.begin(), bytes.end(), out.begin());
  return out;
}

int main() {
  CHECK(sodium_init() >= 0);
  SodiumCrypto crypto;

  // RFC 8032 section 7.1, tests 1-3.
  struct Vector { const char *seed, *pk, *msg, *sig; } vectors[] = {
      {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
       "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
       "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
      {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
       "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
       "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
      {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
       "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
       "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
  };
  for (auto &v : vectors) {
    auto seed = array<PRIVATE_KEY>(v.seed);
    auto expected = array<PUBLIC_KEY>(v.pk);
    auto msg = unhex(v.msg);
    PublicKey pk;
    Signature sig;
    CHECK(crypto.public_key(seed, pk) && pk == expected);
    CHECK(crypto.sign(seed, msg.data(), msg.size(), sig) && sig == array<SIGNATURE>(v.sig));
    CHECK(crypto.verify(pk, msg.data(), msg.size(), sig));
    sig[63] ^= 0x10;  // S no longer canonical or no longer valid.
    CHECK(!crypto.verify(pk, msg.data(), msg.size(), sig));
  }

  // SHA-512 streaming against libsodium, every length to 300 in uneven pieces.
  std::vector<uint8_t> data(300);
  randombytes_buf(data.data(), data.size());
  for (size_t length = 0; length <= data.size(); ++length) {
    uint8_t mine[64], theirs[64];
    Sha512 hash;
    for (size_t at = 0, step = 1; at < length; at += step, step = step * 3 % 131 + 1)
      hash.add(data.data() + at, std::min(step, length - at));
    hash.finish(mine);
    crypto_hash_sha512(theirs, data.data(), length);
    CHECK(!std::memcmp(mine, theirs, 64));
  }

  // Random keys and messages: identical signatures, cross verification, and
  // X25519 Diffie-Hellman equal to libsodium's on the converted key, both sides.
  for (int round = 0; round < 64; ++round) {
    PrivateKey a, b;
    PublicKey pa, pb;
    CHECK(crypto.generate(a) && crypto.generate(b) && crypto.public_key(a, pa) && crypto.public_key(b, pb));
    std::vector<uint8_t> msg(size_t(randombytes_uniform(400)));
    if (!msg.empty()) randombytes_buf(msg.data(), msg.size());
    uint8_t spk[32], ssk[64];
    crypto_sign_ed25519_seed_keypair(spk, ssk, a.data());
    CHECK(!std::memcmp(spk, pa.data(), 32));
    Signature mine;
    uint8_t theirs[64];
    CHECK(crypto.sign(a, msg.data(), msg.size(), mine));
    crypto_sign_ed25519_detached(theirs, nullptr, msg.data(), msg.size(), ssk);
    CHECK(!std::memcmp(mine.data(), theirs, 64));
    CHECK(crypto.verify(pa, msg.data(), msg.size(), mine));
    CHECK(!crypto.verify(pb, msg.data(), msg.size(), mine));
    if (!msg.empty()) {
      msg[randombytes_uniform(uint32_t(msg.size()))] ^= 1;
      CHECK(!crypto.verify(pa, msg.data(), msg.size(), mine));
      CHECK(crypto_sign_ed25519_verify_detached(mine.data(), msg.data(), msg.size(), pa.data()) != 0);
    }
    SymmetricKey ab, ba;
    CHECK(crypto.ecdh(a, pb, ab) && crypto.ecdh(b, pa, ba) && ab == ba);
    uint8_t az[64], reference[32];
    crypto_hash_sha512(az, a.data(), 32);
    uint8_t ub[32];
    CHECK(crypto_sign_ed25519_pk_to_curve25519(ub, pb.data()) == 0);
    CHECK(crypto_scalarmult_curve25519(reference, az, ub) == 0);
    CHECK(!std::memcmp(reference, ab.data(), 32));
  }

  // The compact scalar arithmetic against libsodium's, including extreme inputs.
  for (int round = 0; round < 4096; ++round) {
    uint8_t wide[64], mine[64], reference[32], x[32], y[32], z[32], product[32], sum[32];
    if (round == 0) std::memset(wide, 0xff, 64);
    else if (round == 1) std::memset(wide, 0, 64);
    else randombytes_buf(wide, 64);
    std::memcpy(mine, wide, 64);
    sc_reduce(mine);
    crypto_core_ed25519_scalar_reduce(reference, wide);
    CHECK(!std::memcmp(mine, reference, 32));
    for (auto *v : {x, y, z}) {
      randombytes_buf(wide, 64);
      if (round < 2) std::memset(wide, round ? 0 : 0xff, 64);
      crypto_core_ed25519_scalar_reduce(v, wide);
    }
    if (round % 2) y[31] = uint8_t((y[31] & 127) | 64);  // A clamped secret scalar, not reduced.
    sc_muladd(mine, x, y, z);
    crypto_core_ed25519_scalar_mul(product, x, y);
    crypto_core_ed25519_scalar_add(sum, product, z);
    CHECK(!std::memcmp(mine, sum, 32));
  }

  // Small-order and non-canonical keys are refused.
  PrivateKey a;
  CHECK(crypto.generate(a));
  PublicKey identity{};
  identity[0] = 1;
  PublicKey noncanonical;
  noncanonical.fill(0xff);
  noncanonical[31] = 0x7f;
  SymmetricKey out;
  Signature sig{};
  CHECK(!crypto.ecdh(a, identity, out) && !crypto.ecdh(a, noncanonical, out));
  CHECK(!crypto.verify(identity, nullptr, 0, sig) && !crypto.verify(noncanonical, nullptr, 0, sig));

  // AEAD round trip, in place, with tamper detection.
  SymmetricKey key;
  randombytes_buf(key.data(), key.size());
  uint8_t nonce[12] = {1}, aad[5] = {1, 2, 3, 4, 5};
  std::vector<uint8_t> plain(100), box(116), back(100);
  randombytes_buf(plain.data(), plain.size());
  CHECK(crypto.seal(key, nonce, aad, sizeof(aad), plain.data(), plain.size(), box.data()));
  CHECK(crypto.open(key, nonce, aad, sizeof(aad), box.data(), box.size(), back.data()) && back == plain);
  box[3] ^= 1;
  CHECK(!crypto.open(key, nonce, aad, sizeof(aad), box.data(), box.size(), back.data()));
  // HMAC-SHA-256 against libsodium for key lengths around the 64-byte block
  // (a longer key is hashed first) and message lengths up to two blocks.
  for (size_t key_size : {0, 1, 32, 63, 64, 65, 100}) {
    for (size_t size : {0, 1, 55, 64, 100, 129}) {
      std::vector<uint8_t> k(key_size), m(size);
      if (!k.empty()) randombytes_buf(k.data(), k.size());
      if (!m.empty()) randombytes_buf(m.data(), m.size());
      uint8_t expected[32];
      crypto_auth_hmacsha256_state state;
      crypto_auth_hmacsha256_init(&state, k.data(), k.size());
      crypto_auth_hmacsha256_update(&state, m.data(), m.size());
      crypto_auth_hmacsha256_final(&state, expected);
      auto got = crypto.hmac(k.data(), k.size(), m.data(), m.size());
      CHECK(std::equal(got.begin(), got.end(), expected));
    }
  }
  // HKDF: RFC 5869 test case 1; with one output block the key is the first 32 bytes of OKM.
  {
    auto ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), salt = unhex("000102030405060708090a0b0c");
    const uint8_t info[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    CHECK(crypto.hkdf(salt.data(), salt.size(), ikm.data(), ikm.size(), info) ==
          array<32>("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
  }
  std::puts("PASS crypto");
  return 0;
}
#endif
