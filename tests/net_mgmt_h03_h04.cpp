// W4-DS2 (protocol-safety-design.md §4g H03/H04): firmware management compact
// replies and the saturated control lane. Host-only regression probe; no
// hardware, no network.
//
// This binary is deliberately written against the public request/reply surface
// that exists on the current baseline:
//
//   * H03: credentials/cert/member(install,remove)/downgrade mutations must
//     answer with the bounded correlated ACK
//     {schema,request,result,session,node,epoch} instead of serializing the
//     full multi-KB diagnostic status.
//   * H03 low heap: with the full diagnostic buffer unallocatable, a compact
//     correlated ACK (or compact error) must still be emitted; dropping the
//     reply is the bug.
//   * H04: four bounded mutation-result slots hold four distinct authenticated
//     requests; a fifth mutation gets a correlated allocation-free `busy`
//     control reply and cannot corrupt the four held results.
//
// Each mode prints `W4DS2 <mode> <check> PASS|FAIL <detail>` and exits non-zero
// on any failure, so the pytest wrapper can show every violated invariant.
#include "components/edge_net/edge_net.cpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <new>
#include <string>
#include <vector>

using namespace esphome::edge_net;

// --------------------------------------------------------------------------
// Single-allocation ceiling.  The full diagnostic status reserves one block of
// report_size_+256 bytes; the compact lane is contractually bounded to <=512
// bytes and must never need that block.
// --------------------------------------------------------------------------
namespace alloc_probe {
std::size_t ceiling = 0;  // 0: unlimited
bool armed = false;
unsigned refused = 0;
bool refuse(std::size_t size) {
  if (!armed || size <= ceiling) return false;
  ++refused;
  return true;
}
}  // namespace alloc_probe

namespace {
struct alignas(std::max_align_t) Block {
  std::size_t size;
};
void *allocate_block(std::size_t size, bool throwing) {
  if (alloc_probe::refuse(size)) {
    if (throwing) throw std::bad_alloc();
    return nullptr;
  }
  auto *block = static_cast<Block *>(std::malloc(sizeof(Block) + (size ? size : 1)));
  if (!block) {
    if (throwing) throw std::bad_alloc();
    return nullptr;
  }
  block->size = size;
  return block + 1;
}
void release_block(void *pointer) noexcept {
  if (pointer) std::free(static_cast<Block *>(pointer) - 1);
}
}  // namespace

void *operator new(std::size_t size) { return allocate_block(size, true); }
void *operator new[](std::size_t size) { return allocate_block(size, true); }
void *operator new(std::size_t size, const std::nothrow_t &) noexcept {
  return allocate_block(size, false);
}
void *operator new[](std::size_t size, const std::nothrow_t &) noexcept {
  return allocate_block(size, false);
}
void operator delete(void *pointer) noexcept { release_block(pointer); }
void operator delete[](void *pointer) noexcept { release_block(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { release_block(pointer); }
void operator delete[](void *pointer, std::size_t) noexcept { release_block(pointer); }
void operator delete(void *pointer, const std::nothrow_t &) noexcept { release_block(pointer); }
void operator delete[](void *pointer, const std::nothrow_t &) noexcept { release_block(pointer); }

// --------------------------------------------------------------------------
// Reporting
// --------------------------------------------------------------------------
static const char *current_mode = "?";
static unsigned failures = 0;
static void expect(bool condition, const std::string &check, const std::string &detail = "") {
  std::printf("W4DS2 %s %s %s %s\n", current_mode, check.c_str(), condition ? "PASS" : "FAIL", detail.c_str());
  if (!condition) ++failures;
}

static std::string hex_bytes(const std::vector<uint8_t> &bytes) {
  const char *alphabet = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (auto byte : bytes) {
    out.push_back(alphabet[byte >> 4]);
    out.push_back(alphabet[byte & 15]);
  }
  return out;
}
template<typename T> static std::string hex_bytes(const T &bytes) {
  return hex_bytes(std::vector<uint8_t>(bytes.begin(), bytes.end()));
}

// --------------------------------------------------------------------------
// Minimal flat JSON reader for the compact reply.  The component writes a flat
// object of strings/unsigned integers; replies never nest.
// --------------------------------------------------------------------------
static bool field_span(const std::string &body, const char *key, size_t &start, size_t &end) {
  std::string needle = std::string("\"") + key + "\"";
  size_t position = 0;
  while ((position = body.find(needle, position)) != std::string::npos) {
    size_t cursor = position + needle.size();
    bool skip = false;
    while (cursor < body.size() && (body[cursor] == ' ' || body[cursor] == '\t')) ++cursor;
    if (cursor >= body.size() || body[cursor] != ':') {
      skip = true;
    } else {
      ++cursor;
      while (cursor < body.size() && body[cursor] == ' ') ++cursor;
      start = cursor;
      if (cursor < body.size() && body[cursor] == '"') {
        ++cursor;
        while (cursor < body.size() && body[cursor] != '"') ++cursor;
        end = cursor;
        return cursor < body.size();
      }
      while (cursor < body.size() && body[cursor] != ',' && body[cursor] != '}') ++cursor;
      end = cursor;
      return true;
    }
    if (skip) position = cursor;
  }
  return false;
}
static bool json_string(const std::string &body, const char *key, std::string &out) {
  size_t start = 0, end = 0;
  if (!field_span(body, key, start, end) || start >= body.size() || body[start] != '"') return false;
  out = body.substr(start + 1, end - start - 1);
  return true;
}
static bool json_number(const std::string &body, const char *key, uint64_t &out) {
  size_t start = 0, end = 0;
  if (!field_span(body, key, start, end) || start >= end) return false;
  uint64_t value = 0;
  for (size_t i = start; i < end; ++i) {
    if (body[i] < '0' || body[i] > '9') return false;
    value = value * 10 + uint64_t(body[i] - '0');
  }
  out = value;
  return end > start;
}
static std::vector<std::string> json_keys(const std::string &body) {
  std::vector<std::string> keys;
  size_t depth = 0;
  bool in_string = false, escaped = false, expect_key = false;
  for (size_t i = 0; i < body.size(); ++i) {
    char c = body[i];
    if (in_string) {
      if (escaped) escaped = false;
      else if (c == '\\') escaped = true;
      else if (c == '"') {
        in_string = false;
        expect_key = false;
      }
      continue;
    }
    if (c == '"') {
      in_string = true;
      if (depth == 1 && expect_key) {
        size_t close = i + 1;
        while (close < body.size() && body[close] != '"') ++close;
        if (close >= body.size()) return {};
        keys.push_back(body.substr(i + 1, close - i - 1));
        i = close;
        in_string = false;
        expect_key = false;
      }
    } else if (c == '{' || c == '[') {
      ++depth;
      if (depth == 1) expect_key = true;
    } else if (c == '}' || c == ']') {
      --depth;
    } else if (c == ',' && depth == 1) {
      expect_key = true;
    }
  }
  return keys;
}
static bool exact_keys(const std::string &body, const std::vector<std::string> &expected) {
  auto keys = json_keys(body);
  return keys == expected;
}

static bool hex_session(const std::string &value) {
  if (value.size() != 16) return false;
  for (char c : value)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}

// --------------------------------------------------------------------------
// Host fixture (in-memory store, real Node/crypto/member code).
// --------------------------------------------------------------------------
class Probe : public NetComponent {
 public:
  Node &node() { return *node_; }
  const std::string &session() const { return session_; }
  size_t full_status_size() const { return report_size_; }
  void status() { report(); }
  bool trust_members() { return load_members(); }
  std::string open_store() {
    char directory[] = "/tmp/edge_net_w4ds2_XXXXXX";
    if (!mkdtemp(directory)) return {};
    store_.set_directory(directory);
    return directory;
  }
  void init(esphome::text_sensor::TextSensor &status_entity,
            esphome::text_sensor::TextSensor &reply_entity) {
    session_ = "0123456789abcdef";
    crypto_ = std::make_unique<SodiumCrypto>();
    config_.node = 1;
    config_.scopes = {{1, LinkType::IP, 508, 1}, {2, LinkType::BLE, 27, 2}};
    config_.topics = {{1, TopicKind::STATE, true, true, "switch.native", false}};
    sources_.push_back({1, Type::MEMBER, nullptr, "switch.native"});
    own_topics_ = config_.topics.size();
    own_sources_ = sources_.size();
    status_ = &status_entity;
    reply_ = &reply_entity;
    members_ = std::make_unique<MemberHost>(member_bridge_, *crypto_);
    members_->set_members(Vec<MemberRecord>{});
    node_ = std::make_unique<Node>(*this, store_, *crypto_);
    if (!node_->configure(config_)) {
      std::fprintf(stderr, "fixture: node configure failed\n");
      std::exit(2);
    }
    node_->boot();
  }
};

struct Outcome {
  uint32_t request{0};
  std::string payload;
  bool replied{false};
  std::string body;
  bool status_published{false};
  size_t status_size{0};
  std::string request_session;
  std::string current_session;
  bool context_changed{false};
};

struct Fixture {
  SodiumCrypto crypto;
  PrivateKey seed{};
  PrivateKey other_seed{};
  PublicKey anchor{};
  PublicKey other_key{};
  Probe component;
  esphome::text_sensor::TextSensor status, reply;
  std::string directory;
  uint32_t next_id{100};

  Fixture() {
    if (!crypto.generate(seed) || !crypto.public_key(seed, anchor) ||
        !crypto.generate(other_seed) || !crypto.public_key(other_seed, other_key)) {
      std::fprintf(stderr, "fixture: key generation failed\n");
      std::exit(2);
    }
    directory = component.open_store();
    if (directory.empty()) {
      std::fprintf(stderr, "fixture: store directory unavailable\n");
      std::exit(2);
    }
    component.init(status, reply);
    if (!component.trust_members()) {
      std::fprintf(stderr, "fixture: empty member store not trusted\n");
      std::exit(2);
    }
    if (component.node().install_credentials(anchor, own(1)) != Install::OK) {
      std::fprintf(stderr, "fixture: initial credential install failed\n");
      std::exit(2);
    }
  }
  ~Fixture() {
    if (!directory.empty()) std::filesystem::remove_all(directory);
  }

  std::vector<uint8_t> signed_cert(const PrivateKey &signer, uint32_t generation, const PublicKey &key,
                                   uint8_t roles = ROLE_RELAY | ROLE_GATEWAY, uint8_t node = 1) {
    Cert cert{node, roles, generation, key, {}};
    std::vector<uint8_t> body;
    encode_cert_body(cert, body);
    if (!crypto.sign(signer, body.data(), body.size(), cert.signature)) std::exit(2);
    return encode_cert(cert);
  }
  std::vector<uint8_t> own(uint32_t generation, uint8_t roles = ROLE_RELAY | ROLE_GATEWAY) {
    return signed_cert(seed, generation, component.node().public_key(), roles);
  }

  Outcome issue_payload(const std::string &payload) {
    Outcome out;
    out.payload = payload;
    uint64_t parsed = 0;
    (void) json_number(payload, "request", parsed);
    out.request = uint32_t(parsed);
    out.request_session = component.session();
    size_t replies = reply.history.size(), statuses = status.history.size();
    component.request(payload);
    out.current_session = component.session();
    out.context_changed = out.current_session != out.request_session;
    if (reply.history.size() > replies) {
      out.replied = true;
      out.body = reply.state;
    }
    if (status.history.size() > statuses) {
      out.status_published = true;
      out.status_size = status.state.size();
    }
    return out;
  }

  Outcome issue(const std::string &session, const std::string &op, const std::string &fields = "") {
    uint32_t request = next_id++;
    return issue_payload("{\"schema\":2,\"request\":" + std::to_string(request) + ",\"session\":\"" + session +
                         "\",\"op\":\"" + op + "\"" + fields + "}");
  }

  Outcome issue_client(const std::string &session, const std::string &op, const std::string &fields,
                       const std::string &client) {
    uint32_t request = next_id++;
    return issue_payload("{\"schema\":2,\"request\":" + std::to_string(request) + ",\"client\":\"" + client +
                         "\",\"session\":\"" + session + "\",\"op\":\"" + op + "\"" + fields + "}");
  }

  std::string credential_fields(uint32_t generation) {
    return ",\"anchor\":\"" + hex_bytes(anchor) + "\",\"cert\":\"" + hex_bytes(own(generation)) + "\"";
  }
};

// --------------------------------------------------------------------------
// H03: every management mutation answers with the bounded compact ACK, never
// the full diagnostic status, and stays request-correlated.
// --------------------------------------------------------------------------
static void check_compact(const std::string &check, const Outcome &out, const std::string &expected,
                          bool expect_stable_session) {
  expect(out.replied, check, out.replied ? "" : "no correlated reply was published (status-only or dropped)");
  if (!out.replied) return;
  const std::string keys = (std::string(check) + ".keys");
  expect(exact_keys(out.body, {"schema", "request", "result", "session", "node", "epoch"}), keys, out.body);

  std::string result, session;
  uint64_t request = 0, node = 0, epoch = 0;
  bool have_result = json_string(out.body, "result", result);
  bool have_request = json_number(out.body, "request", request);
  bool have_session = json_string(out.body, "session", session);
  bool have_node = json_number(out.body, "node", node);
  bool have_epoch = json_number(out.body, "epoch", epoch);

  expect(have_result && result == expected, check + ".result", result);
  expect(have_request && request == out.request, check + ".request",
         std::to_string(request) + " expected " + std::to_string(out.request));
  expect(have_session && hex_session(session), check + ".session", session);
  if (expect_stable_session)
    expect(session == out.request_session, check + ".stable_session",
           session + " expected " + out.request_session);
  expect(have_node && node == 1, check + ".node", std::to_string(node));
  expect(have_epoch, check + ".epoch", std::to_string(epoch));
  expect(out.body.size() <= 512, check + ".bounded", std::to_string(out.body.size()) + " bytes");
  expect(!out.status_published, check + ".no_full_status",
         out.status_published ? "full diagnostic status was published" : "");
}

static void mode_compact() {
  current_mode = "compact";
  {
    Fixture fixture;
    auto credentials = fixture.issue(fixture.component.session(), "credentials", fixture.credential_fields(2));
    check_compact("credentials", credentials, "ok", true);
  }
  {
    Fixture fixture;
    auto cert = fixture.issue(fixture.component.session(), "cert",
                              ",\"cert\":\"" + hex_bytes(fixture.signed_cert(fixture.seed, 1, fixture.other_key,
                                                                             ROLE_RELAY, 2)) + "\"");
    check_compact("cert", cert, "ok", true);
  }
  {
    Fixture fixture;
    std::vector<uint8_t> member_key(32, 0x11);
    auto install = fixture.issue(fixture.component.session(),
                                 "member", ",\"member\":3,\"generation\":1,\"key\":\"" + hex_bytes(member_key) +
                                               "\",\"topics\":\"1member.relay\"");
    check_compact("member_install", install, "ok", false);
    expect(install.context_changed, "member_install.rotated_context",
           install.context_changed ? "" : "member install did not rotate the management context");

    auto remove = fixture.issue(fixture.component.session(), "member", ",\"member\":3,\"generation\":0");
    check_compact("member_remove", remove, "ok", false);
  }
  {
    Fixture fixture;
    auto downgrade = fixture.issue(fixture.component.session(), "downgrade", ",\"value\":true");
    check_compact("downgrade", downgrade, "ok", true);
  }
}

// --------------------------------------------------------------------------
// H03 low heap: the full diagnostic block cannot be allocated; a compact
// correlated ACK is still published, with no oversized allocation attempted.
// --------------------------------------------------------------------------
static void mode_low_heap() {
  current_mode = "low_heap";
  Fixture fixture;
  fixture.component.status();  // Establish the real full-status size.
  size_t full = fixture.component.full_status_size();
  expect(full > 1024, "low_heap.full_status_is_large", std::to_string(full) + " bytes");
  size_t statuses = fixture.status.history.size();

  alloc_probe::ceiling = full > 512 ? full : 512;
  alloc_probe::refused = 0;
  alloc_probe::armed = true;
  Outcome downgrade = fixture.issue(fixture.component.session(), "downgrade", ",\"value\":true");
  alloc_probe::armed = false;

  check_compact("downgrade", downgrade, "ok", true);
  expect(fixture.status.history.size() == statuses, "low_heap.no_full_status",
         "full diagnostic serialization ran under the heap ceiling");
  expect(alloc_probe::refused == 0, "low_heap.allocation_free",
         std::to_string(alloc_probe::refused) + " allocation(s) above the compact ceiling were attempted");
}

// --------------------------------------------------------------------------
// H04: four held results, fifth client BUSY, held results intact.
// --------------------------------------------------------------------------
static void check_busy(const std::string &check, const Outcome &out, const std::string &session) {
  expect(out.replied, check, out.replied ? "" : "fifth mutation was silently dropped");
  if (!out.replied) return;
  std::string result, reply_session;
  uint64_t request = 0;
  bool have_result = json_string(out.body, "result", result);
  bool have_request = json_number(out.body, "request", request);
  bool have_session = json_string(out.body, "session", reply_session);
  expect(have_result && result == "busy", check + ".busy", result);
  expect(have_request && request == out.request, check + ".request",
         std::to_string(request) + " expected " + std::to_string(out.request));
  expect(have_session && reply_session == session, check + ".session",
         reply_session + " expected " + session);
  expect(out.body.size() <= 512, check + ".bounded", std::to_string(out.body.size()) + " bytes");
  expect(!out.status_published, check + ".no_full_status",
         out.status_published ? "full diagnostic status was published for BUSY" : "");
  expect(out.body.find("\"counters\"") == std::string::npos &&
         out.body.find("\"topics\"") == std::string::npos,
         check + ".control_lane", out.body);
}

static std::string client_id(unsigned index) {
  std::string out;
  for (int i = 0; i < 32; ++i) out.push_back("0123456789abcdef"[(index + unsigned(i)) & 15]);
  return out;
}

static void fill_slots(Fixture &fixture, std::vector<Outcome> &held, bool verify) {
  for (uint32_t generation = 2; generation <= 5; ++generation) {
    auto out = fixture.issue_client(fixture.component.session(), "credentials",
                                    fixture.credential_fields(generation), client_id(generation));
    if (verify) check_compact("held_" + std::to_string(generation), out, "ok", true);
    held.push_back(out);
  }
}

static void mode_saturated() {
  current_mode = "saturated";
  Fixture fixture;
  std::vector<Outcome> held;
  fill_slots(fixture, held, true);

  std::string session = fixture.component.session();
  auto busy = fixture.issue_client(session, "credentials", fixture.credential_fields(6), client_id(6));
  check_busy("fifth", busy, session);
  expect(fixture.component.node().observed_generation() == 5, "fifth.no_side_effect",
         "observed generation " + std::to_string(fixture.component.node().observed_generation()));

  auto replay = fixture.issue_payload(held.front().payload);
  expect(replay.replied && replay.body == held.front().body, "replay.cached",
         replay.replied ? replay.body : "no reply");
  expect(fixture.component.node().observed_generation() == 5, "replay.no_reapply",
         "observed generation " + std::to_string(fixture.component.node().observed_generation()));

  auto sixth = fixture.issue_client(session, "credentials", fixture.credential_fields(7), client_id(7));
  check_busy("sixth", sixth, session);
}

// --------------------------------------------------------------------------
// H04 low heap: the BUSY control reply itself never needs the full-status block.
// --------------------------------------------------------------------------
static void mode_saturated_low_heap() {
  current_mode = "saturated_low_heap";
  Fixture fixture;
  std::vector<Outcome> held;
  fill_slots(fixture, held, true);
  fixture.component.status();
  size_t full = fixture.component.full_status_size();
  expect(full > 1024, "saturated_low_heap.full_status_is_large", std::to_string(full) + " bytes");

  std::string session = fixture.component.session();
  alloc_probe::ceiling = full > 512 ? full : 512;
  alloc_probe::refused = 0;
  alloc_probe::armed = true;
  auto busy = fixture.issue_client(session, "credentials", fixture.credential_fields(6), client_id(6));
  alloc_probe::armed = false;

  check_busy("fifth", busy, session);
  expect(alloc_probe::refused == 0, "fifth.allocation_free",
         std::to_string(alloc_probe::refused) + " allocation(s) above the compact ceiling were attempted");
  expect(fixture.component.node().observed_generation() == 5, "fifth.no_side_effect",
         "observed generation " + std::to_string(fixture.component.node().observed_generation()));
}

int main(int argc, char **argv) {
  if (sodium_init() < 0) {
    std::fprintf(stderr, "sodium_init failed\n");
    return 2;
  }
  std::string mode = argc > 1 ? argv[1] : "";
  if (mode.empty() || mode == "compact") mode_compact();
  if (mode.empty() || mode == "low_heap") mode_low_heap();
  if (mode.empty() || mode == "saturated") mode_saturated();
  if (mode.empty() || mode == "saturated_low_heap") mode_saturated_low_heap();
  if (failures) {
    std::printf("W4DS2 RESULT FAIL %u\n", failures);
    return 1;
  }
  std::puts("W4DS2 RESULT PASS");
  return 0;
}
