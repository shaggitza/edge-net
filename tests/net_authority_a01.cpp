// A01: a keeper must never resurrect a rule after durable relinquishment.
//
// The keeper persists the complete epoch 1 bundle (with rule R), then adopts a
// verified epoch 2 catalog that no longer lists R while the other rule bytes
// are still missing. Epoch 2 is therefore incomplete and epoch 1 remains in
// flash. The node reports that state and reboots with no neighbours: firmware
// without a durable retention floor restores epoch 1 from flash and executes R
// when its trigger fires. A01 requires zero effects.
//
// Host-only regression. Node::on_catalog is the internal path a neighbour's CAT
// takes; the scoped test-only access macro reaches it without changing any
// component source.

#include "components/edge_net_core/net_binding.h"
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_frag.h"
#include "components/edge_net_core/net_map.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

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

class MemoryStore : public Store {
 public:
  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    auto it = records_.find(name);
    if (it == records_.end()) return StoreRead::MISSING;
    out = it->second;
    return StoreRead::OK;
  }
  bool write(const char *name, const std::vector<uint8_t> &data) override {
    records_[name] = data;
    return true;
  }

  std::map<std::string, std::vector<uint8_t>> records_;
};

static std::vector<uint8_t> read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  CHECK(in.good());
  return {std::istreambuf_iterator<char>(in), {}};
}

// One always-powered keeper in an isolated partition: sends are dropped, so a
// reboot has no neighbour to re-fetch epoch 2 from.
class Fixture {
 public:
  SodiumCrypto crypto;

  struct IsolatedPlatform : Platform {
    explicit IsolatedPlatform(Fixture &fixture) : fixture(fixture) {}
    uint64_t now() override { return fixture.clock; }
    bool send(uint8_t, const std::vector<uint8_t> &, NodeId) override { return false; }
    void command(uint8_t topic, const std::string &value) override {
      fixture.commands.emplace_back(topic, value);
    }
    Fixture &fixture;
  };

  explicit Fixture() : platform(*this) {
    CHECK(crypto.generate(anchor_private));
    CHECK(crypto.public_key(anchor_private, anchor));
    config.node = 1;
    config.relay_willing = true;
    config.scopes.push_back({1, LinkType::IP, 508, 1});
    config.topics.push_back({1, TopicKind::STATE, true, false, "binary_sensor.wall_switch", false, false});
    config.topics.push_back({2, TopicKind::STATE, true, true, "light.bulb_a", false, false});
    boot();
    CHECK(!node->fault());
    CHECK(node->mesh_usable());
    CHECK(node->keeper());
  }

  void boot() {
    node = std::make_unique<Node>(platform, store, crypto);
    CHECK(node->configure(config));
    node->boot();
    if (!node->mesh_usable()) install_credentials();
  }

  // Cold boot without the enrolment fallback: a quarantined node must be
  // observed exactly as it booted, never silently re-enrolled.
  void cold_boot() {
    node = std::make_unique<Node>(platform, store, crypto);
    CHECK(node->configure(config));
    node->boot();
  }

  // The durable-floor witness lives beside the node's certificate flags in the
  // ENK2 credentials record. A record written before Section 4d has the flags
  // byte clear (no FLOOR_ACTIVE), which is exactly the legacy upgrade state.
  static constexpr size_t CREDENTIALS_FLAGS_AT = 4 + PUBLIC_KEY + 2 * CERT_SIZE;
  static constexpr size_t CREDENTIALS_TRAILER = Digest{}.size();

  uint8_t credentials_flags() const {
    auto it = store.records_.find("credentials");
    CHECK(it != store.records_.end());
    CHECK(it->second.size() >= CREDENTIALS_FLAGS_AT + 1 + CREDENTIALS_TRAILER);
    return it->second[CREDENTIALS_FLAGS_AT];
  }

  void set_credentials_flags(uint8_t flags) {
    auto it = store.records_.find("credentials");
    CHECK(it != store.records_.end());
    auto &record = it->second;
    CHECK(record.size() >= CREDENTIALS_FLAGS_AT + 1 + CREDENTIALS_TRAILER);
    record[CREDENTIALS_FLAGS_AT] = flags;
    auto digest = crypto.sha256(record.data(), record.size() - CREDENTIALS_TRAILER);
    std::copy(digest.begin(), digest.end(), record.end() - CREDENTIALS_TRAILER);
  }

  void pump(int turns) {
    for (int i = 0; i < turns; ++i) node->loop();
  }

  // What HA reads from the full status report for this slice: the RAM catalog,
  // its completeness, and the separate flash/witness view (epoch 1 persisted,
  // plus the mandatory durable retirement floor).
  std::string status_report() const {
    char buffer[384];
    auto written = std::snprintf(
        buffer, sizeof buffer,
        "\"epoch\":%u,\"complete\":%s,\"missing\":%zu,\"persisted\":%u,\"retained_epoch\":%u,"
        "\"retired_epoch\":%u",
        node->epoch(), node->complete() ? "true" : "false", node->missing_rules(),
        node->persisted_epoch(), node->retained_epoch(), node->retired_epoch());
    CHECK(written > 0 && size_t(written) < sizeof buffer);
    return {buffer, size_t(written)};
  }

  Bundle persisted_bundle() const {
    auto it = store.records_.find("rules");
    CHECK(it != store.records_.end());
    CHECK(it->second.size() > 32);
    Bundle bundle;
    CHECK(decode_bundle(it->second.data(), it->second.size() - 32, bundle));
    return bundle;
  }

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
    for (auto candidate : rule.candidates) w.u8(candidate);
    w.u16(uint16_t(rule.image.size()));
    w.raw(rule.image.data(), rule.image.size());
    w.u8(uint8_t(rule.triggers.size()));
    for (auto &trigger : rule.triggers) {
      w.text(trigger.id, 255);
      w.text(trigger.entity, 255);
      w.u8(uint8_t(trigger.has_from | trigger.has_to << 1 | (trigger.has_from && !trigger.from) << 2 |
                   (trigger.has_to && !trigger.to) << 3));
      if (trigger.has_from && trigger.from) w.text(*trigger.from, 255);
      if (trigger.has_to && trigger.to) w.text(*trigger.to, 255);
      w.u32(trigger.hold_ms);
    }
    w.u8(uint8_t(rule.symbols.size()));
    for (auto &symbol : rule.symbols) {
      w.text(symbol.entity, 255);
      w.text(symbol.key, MAX_KEY);
      w.u8(symbol.node);
      w.u8(symbol.topic);
      w.u8(uint8_t(symbol.kind));
      w.u8(symbol.access);
    }
    CHECK(w.good());
    return out;
  }

  Catalog catalog(uint32_t epoch, const std::vector<std::vector<uint8_t>> &encoded) {
    Catalog result;
    result.epoch = epoch;
    for (auto &rule : encoded) result.rules.push_back(rule_digest(crypto, rule.data(), rule.size()));
    std::sort(result.rules.begin(), result.rules.end());
    return result;
  }

  std::vector<uint8_t> signed_catalog(const Catalog &catalog_value) {
    Catalog signed_copy = catalog_value;
    std::vector<uint8_t> body;
    CHECK(encode_catalog_body(signed_copy, body));
    CHECK(crypto.sign(anchor_private, body.data(), body.size(), signed_copy.signature));
    std::vector<uint8_t> out;
    CHECK(encode_catalog(signed_copy, out));
    return out;
  }

  std::vector<uint8_t> bundle(uint32_t epoch, const Vec<RuleSpec> &rules) {
    std::vector<std::vector<uint8_t>> encoded;
    for (auto &rule : rules) encoded.push_back(encode_rule(rule));
    auto signed_catalog_value = catalog(epoch, encoded);
    std::vector<uint8_t> body;
    CHECK(encode_catalog_body(signed_catalog_value, body));
    CHECK(crypto.sign(anchor_private, body.data(), body.size(), signed_catalog_value.signature));
    Vec<const std::vector<uint8_t> *> list;
    for (auto &rule : encoded) list.push_back(&rule);
    std::vector<uint8_t> out;
    CHECK(encode_bundle(signed_catalog_value, list, out));
    return out;
  }

  void install_credentials() {
    Cert cert{1, uint8_t(ROLE_RELAY | ROLE_GATEWAY), 1, node->public_key(), {}};
    std::vector<uint8_t> body;
    encode_cert_body(cert, body);
    CHECK(crypto.sign(anchor_private, body.data(), body.size(), cert.signature));
    CHECK(node->install_credentials(anchor, encode_cert(cert)) == Install::OK);
  }

  uint64_t clock{10000};
  MemoryStore store;
  IsolatedPlatform platform;
  PrivateKey anchor_private{};
  PublicKey anchor{};
  std::vector<std::pair<uint8_t, std::string>> commands;
  NodeConfig config;
  std::unique_ptr<Node> node;
};

static Symbol symbol(const std::string &entity, NodeId node, uint8_t topic, uint8_t access) {
  return {entity, entity, node, topic, TopicKind::STATE, access};
}

static Trigger trigger(const std::string &id, const std::string &entity, const std::string &to) {
  Trigger result;
  result.id = id;
  result.entity = entity;
  result.has_to = true;
  result.to = to;
  return result;
}

static RuleSpec authority_rule(const std::string &automation_id, const std::vector<uint8_t> &image) {
  RuleSpec rule;
  rule.automation_id = automation_id;
  rule.version = 1;
  rule.candidates = {1};
  rule.image = image;
  rule.triggers = {trigger("press", "binary_sensor.wall_switch", "on")};
  rule.symbols = {symbol("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
                  symbol("light.bulb_a", 1, 2, ACCESS_COMMAND)};
  return rule;
}

// Drive one enrolled keeper to exactly the A01 hazard state: a complete epoch-1
// bundle in flash plus a durable retirement floor at epoch 2. Nothing is
// executed from epoch 2 (its only rule was never delivered), so the flash copy
// is the sole surviving epoch-1 authority. The caller then destroys the floor
// witness and cold-boots.
static void seed_epoch1_under_floor_two(Fixture &fixture, const std::vector<uint8_t> &image) {
  auto rule = authority_rule("switch-on", image);
  CHECK(fixture.node->install_bundle(fixture.bundle(1, {rule})) == Install::OK);
  CHECK(fixture.node->persisted_epoch() == 1);
  auto witness = fixture.store.records_.find("retired");
  CHECK(witness != fixture.store.records_.end() && !witness->second.empty());

  // Epoch 2 removes switch-on and adds bytes that are never delivered, so RAM
  // is incomplete and the epoch-1 record stays in flash.
  auto missing = Fixture::encode_rule(authority_rule("switch-two", image));
  auto epoch2 = fixture.signed_catalog(fixture.catalog(2, {missing}));
  fixture.node->on_catalog(epoch2.data(), epoch2.size());
  CHECK(fixture.node->epoch() == 2);
  CHECK(!fixture.node->complete());
  CHECK(fixture.node->retired_epoch() == 2);
  CHECK(fixture.node->persisted_epoch() == 1);

  // The floor, and the credentials flag that makes it mandatory, are durable.
  CHECK(fixture.credentials_flags() != 0);

  // An ordinary cold boot restores the floor and must not fault.
  fixture.cold_boot();
  CHECK(!fixture.node->fault());
  CHECK(fixture.node->retired_epoch() == 2);
}

// A01 hazard: the durable retirement witness goes missing (or is emptied) while
// epoch-1 rules are still in flash. Before Section 4d the boot path treated that
// as "no floor", restored epoch 1 and let its trigger run. The node must instead
// quarantine itself: faulted, unusable, no rules and no effects at all.
static void missing_or_empty_floor_case(const std::vector<uint8_t> &image, bool empty_witness) {
  Fixture fixture;
  seed_epoch1_under_floor_two(fixture, image);
  auto flash = fixture.store.records_["rules"];
  CHECK(!flash.empty());

  if (empty_witness)
    fixture.store.records_["retired"] = {};
  else
    fixture.store.records_.erase("retired");
  CHECK(fixture.store.records_.find("rules") != fixture.store.records_.end());
  CHECK(fixture.store.records_.at("rules") == flash);

  fixture.cold_boot();
  std::printf("floor witness %s: fault=%d usable=%d persisted=%u rules=%zu\n",
              empty_witness ? "empty" : "missing", int(fixture.node->fault()),
              int(fixture.node->mesh_usable()), fixture.node->persisted_epoch(),
              fixture.node->rules().size());
  CHECK(fixture.node->fault());
  CHECK(!fixture.node->mesh_usable());
  CHECK(fixture.node->rules().empty());

  // The flash record is still epoch 1; it must remain inert, not resurrect.
  CHECK(fixture.store.records_.at("rules") == flash);

  fixture.clock += 7000;
  fixture.node->set_local(1, "off");
  fixture.pump(8);
  fixture.node->set_local(1, "on");
  fixture.pump(8);
  std::printf("quarantined effects: %zu\n", fixture.commands.size());
  CHECK(fixture.commands.empty());
}

// A01 migration: a v0.1.0-alpha.1 keeper has an ENK2 credential without the
// FLOOR_ACTIVE bit and no retirement record, but does hold rules at epoch 1.
// The first v0.2.0-beta.1 boot must adopt it once, commit the floor at 1 and
// from then on treat a missing witness as fatal.
static void legacy_first_migration_case(const std::vector<uint8_t> &image) {
  Fixture fixture;
  auto rule = authority_rule("switch-on", image);
  CHECK(fixture.node->install_bundle(fixture.bundle(1, {rule})) == Install::OK);
  CHECK(fixture.node->persisted_epoch() == 1);

  // Downgrade the durable state to the shipped v0.1.0-alpha.1 layout.
  fixture.store.records_.erase("retired");
  fixture.set_credentials_flags(0);
  CHECK(fixture.credentials_flags() == 0);

  fixture.cold_boot();
  std::printf("legacy migration: fault=%d usable=%d retired=%u\n", int(fixture.node->fault()),
              int(fixture.node->mesh_usable()), fixture.node->retired_epoch());
  CHECK(!fixture.node->fault());
  CHECK(fixture.node->mesh_usable());
  CHECK(fixture.node->retired_epoch() == 1);
  auto witness = fixture.store.records_.find("retired");
  CHECK(witness != fixture.store.records_.end() && !witness->second.empty());

  // The migration is a one-time repair. Losing the witness now is fatal.
  fixture.store.records_.erase("retired");
  fixture.cold_boot();
  CHECK(fixture.node->fault());
  CHECK(!fixture.node->mesh_usable());
  CHECK(fixture.node->rules().empty());
}

int main(int argc, char **argv) {
  CHECK(argc == 2);
  auto image = read_file(argv[1]);
  Fixture fixture;
  CHECK(fixture.node->keeper());

  RuleSpec removed;
  removed.automation_id = "switch-on";
  removed.version = 1;
  removed.candidates = {1};
  removed.image = image;
  removed.triggers = {trigger("press", "binary_sensor.wall_switch", "on")};
  removed.symbols = {symbol("binary_sensor.wall_switch", 1, 1, ACCESS_READ),
                     symbol("light.bulb_a", 1, 2, ACCESS_COMMAND)};
  auto removed_bytes = Fixture::encode_rule(removed);
  auto removed_digest = rule_digest(fixture.crypto, removed_bytes.data(), removed_bytes.size());

  // 1. The keeper persists the complete epoch 1 bundle to flash.
  auto installed = fixture.node->install_bundle(fixture.bundle(1, {removed}));
  std::printf("install epoch1: %s\n", install_name(installed));
  CHECK(installed == Install::OK);
  CHECK(fixture.node->persisted_epoch() == 1);
  auto flash = fixture.persisted_bundle();
  CHECK(flash.catalog.epoch == 1 && flash.rules.size() == 1);
  CHECK(flash.catalog.contains(removed_digest));

  // Positive control: the exact stimulus below executes epoch 1 normally.
  fixture.clock += 7000;
  fixture.node->set_local(1, "off");
  fixture.pump(8);
  auto views = fixture.node->rules();
  CHECK(views.size() == 1 && views[0].armed);
  fixture.node->set_local(1, "on");
  fixture.pump(8);
  CHECK(fixture.commands.size() == 1);
  fixture.commands.clear();

  // 2. Adopt verified epoch 2: R is gone and the new rule's bytes are missing,
  //    so the catalog is incomplete and epoch 1 stays in flash.
  RuleSpec added = removed;
  added.automation_id = "switch-two";
  auto added_bytes = Fixture::encode_rule(added);
  auto epoch2 = fixture.signed_catalog(fixture.catalog(2, {added_bytes}));
  fixture.node->on_catalog(epoch2.data(), epoch2.size());
  CHECK(fixture.node->epoch() == 2);
  CHECK(!fixture.node->complete());
  CHECK(fixture.node->missing_rules() == 1);
  CHECK(fixture.node->rules().empty());
  CHECK(fixture.node->persisted_epoch() == 1);
  auto retained = fixture.persisted_bundle();
  CHECK(retained.catalog.epoch == 1);
  CHECK(retained.catalog.contains(removed_digest));

  // 3. Report status: RAM is epoch 2 and incomplete, while flash still names
  //    epoch 1. The durable floor is mandatory: the isolation floor is exactly
  //    the adopted epoch, not merely some later epoch.
  auto report = fixture.status_report();
  std::printf("STATUS %s\n", report.c_str());
  CHECK(report.find("\"epoch\":2") != std::string::npos);
  CHECK(report.find("\"complete\":false") != std::string::npos);
  CHECK(report.find("\"persisted\":1") != std::string::npos);
  CHECK(fixture.node->retired_epoch() == 2);
  CHECK(report.find("\"retired_epoch\":2") != std::string::npos);

  // 4. Reboot isolated and stimulate the removed rule's trigger. Epoch 1 must
  //    not come back: the durable floor, not the flash copy, decides. The floor
  //    itself survives the reboot at the same value.
  fixture.boot();
  fixture.clock += 7000;
  auto rebooted = fixture.status_report();
  std::printf("REBOOT %s\n", rebooted.c_str());
  CHECK(fixture.node->retired_epoch() == 2);
  CHECK(rebooted.find("\"retired_epoch\":2") != std::string::npos);
  fixture.node->set_local(1, "off");
  fixture.pump(8);
  fixture.node->set_local(1, "on");
  fixture.pump(8);
  std::printf("reboot effects: %zu\n", fixture.commands.size());
  for (auto &[topic, value] : fixture.commands)
    std::printf("  unexpected command topic=%u value=%s\n", topic, value.c_str());
  CHECK(fixture.commands.empty());

  // Section 4d hardening: the floor must be positively witnessed. A missing or
  // emptied record, and a legacy enrollment that never had one, are separate
  // boot paths from the retained-floor case above.
  missing_or_empty_floor_case(image, false);
  missing_or_empty_floor_case(image, true);
  legacy_first_migration_case(image);
  std::puts("PASS A01 missing or empty floor witness quarantines the node");
  std::puts("PASS A01 legacy enrollment migrates its floor exactly once");
  std::puts("PASS A01 durable relinquishment floor");
  return 0;
}
