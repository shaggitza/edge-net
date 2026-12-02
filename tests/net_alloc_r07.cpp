// R07 (protocol-safety-design.md §4c): bounded decoded rule/program expansion
// and checked allocation. Host-only regression probe; no hardware.
//
// This binary is deliberately written against the public Node API that exists
// on the 851a81e baseline.  It measures the live heap requested through the
// C++ allocator while a complete ENU1 bundle is decoded and installed:
//
//   * a valid worst-case catalog (48 rules, 32,768 bytes of rule payload),
//   * one valid rule whose encoded size is exactly MAX_RULE_BYTES (4,096), and
//   * an allocation ceiling injected at each early boundary of decode+install,
//     which must be a clean failure that leaves the previously installed bundle
//     untouched, retries successfully and never aborts.
//
// Budgets are asserted in the pytest wrapper so both the measured bytes and the
// R07 envelope are visible in a failure without this program exiting first.
#include "components/edge_net_core/net_crypto_sodium.h"
#include "components/edge_net_core/net_node.h"

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <new>
#include <string>
#include <vector>

using namespace esphome::edge_net;
namespace native = esphome::edge_rules::native;

// --------------------------------------------------------------------------
// Allocation probe.  Only operator new/delete are replaced (inside this test
// binary) as the slice asks; Vec's malloc path is out of scope here.
// --------------------------------------------------------------------------
namespace alloc_probe {
struct alignas(std::max_align_t) Block {
  std::size_t size;
};
std::size_t live_bytes = 0;
std::size_t window_base = 0;
std::size_t window_peak = 0;
bool measuring = false;
bool failing = false;
std::size_t fail_after = 0;
unsigned injected = 0;

void *allocate(std::size_t size) {
  if (failing) {
    if (fail_after == 0) {
      // A ceiling, not a one-shot: from this boundary on the allocator keeps
      // refusing, so a failure path that allocates cannot hide behind a retry.
      ++injected;
      return nullptr;
    }
    --fail_after;
  }
  auto *block = static_cast<Block *>(std::malloc(sizeof(Block) + size));
  if (!block) return nullptr;
  block->size = size;
  live_bytes += size;
  if (measuring && live_bytes - window_base > window_peak) window_peak = live_bytes - window_base;
  return block + 1;
}

void release(void *pointer) {
  if (!pointer) return;
  auto *block = static_cast<Block *>(pointer) - 1;
  if (block->size <= live_bytes) live_bytes -= block->size;
  std::free(block);
}
}  // namespace alloc_probe

void *operator new(std::size_t size) {
  void *pointer = alloc_probe::allocate(size);
  if (!pointer) throw std::bad_alloc();
  return pointer;
}
void *operator new[](std::size_t size) { return ::operator new(size); }
void *operator new(std::size_t size, const std::nothrow_t &) noexcept { return alloc_probe::allocate(size); }
void *operator new[](std::size_t size, const std::nothrow_t &) noexcept { return alloc_probe::allocate(size); }
void operator delete(void *pointer) noexcept { alloc_probe::release(pointer); }
void operator delete[](void *pointer) noexcept { alloc_probe::release(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { alloc_probe::release(pointer); }
void operator delete[](void *pointer, std::size_t) noexcept { alloc_probe::release(pointer); }
void operator delete(void *pointer, const std::nothrow_t &) noexcept { alloc_probe::release(pointer); }
void operator delete[](void *pointer, const std::nothrow_t &) noexcept { alloc_probe::release(pointer); }

static void measure_begin() {
  alloc_probe::window_base = alloc_probe::live_bytes;
  alloc_probe::window_peak = 0;
  alloc_probe::measuring = true;
}
static std::size_t measure_end() {
  alloc_probe::measuring = false;
  return alloc_probe::live_bytes - alloc_probe::window_base;
}
static void oom_begin(std::size_t after) {
  alloc_probe::fail_after = after;
  alloc_probe::injected = 0;
  alloc_probe::failing = true;
}
static void oom_end() { alloc_probe::failing = false; }

static int failures = 0;
static void expect(bool condition, const char *what) {
  if (!condition) {
    std::printf("CHECK FAILED %s\n", what);
    ++failures;
  }
}

// --------------------------------------------------------------------------
// Deterministic host fixture.
// --------------------------------------------------------------------------
class TestPlatform : public Platform {
 public:
  uint64_t now() override { return clock; }
  bool send(uint8_t, const std::vector<uint8_t> &, NodeId) override { return true; }
  void command(uint8_t, const std::string &) override {}
  uint64_t clock{1000};
};

class TestStore : public Store {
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

struct Fixture {
  SodiumCrypto crypto;
  PrivateKey anchor_private{};
  PublicKey anchor{};
  TestPlatform platform;
  TestStore store;
  Node node;

  Fixture() : node(platform, store, crypto) {
    expect(crypto.generate(anchor_private), "anchor key generated");
    expect(crypto.public_key(anchor_private, anchor), "anchor public key");
    NodeConfig config;
    config.node = 1;
    config.scopes.push_back(ScopeConfig{1, LinkType::IP, MAX_MTU, 1});
    config.topics.push_back(TopicConfig{1, TopicKind::STATE, true, false, "sensor.rule_00", false, false});
    expect(node.configure(config), "node configured");
    node.boot();
    expect(!node.fault(), "node boots");
    Cert cert{1, ROLE_RELAY, 1, node.public_key(), {}};
    std::vector<uint8_t> body;
    encode_cert_body(cert, body);
    expect(crypto.sign(anchor_private, body.data(), body.size(), cert.signature), "certificate signed");
    expect(node.install_credentials(anchor, encode_cert(cert)) == Install::OK, "credentials installed");
  }

  std::vector<uint8_t> bundle(uint32_t epoch, const std::vector<std::vector<uint8_t>> &rules) {
    Catalog catalog;
    catalog.epoch = epoch;
    for (auto &rule : rules) catalog.rules.push_back(rule_digest(crypto, rule.data(), rule.size()));
    small_sort(catalog.rules.begin(), catalog.rules.end());
    std::vector<uint8_t> body;
    expect(encode_catalog_body(catalog, body), "catalog body encoded");
    expect(crypto.sign(anchor_private, body.data(), body.size(), catalog.signature), "catalog signed");
    Vec<const std::vector<uint8_t> *> list;
    for (auto &rule : rules) list.push_back(&rule);
    std::vector<uint8_t> out;
    expect(encode_bundle(catalog, list, out), "bundle encoded");
    return out;
  }
};

// --------------------------------------------------------------------------
// Rule/program construction.  Program images use native_program.h's own layout:
// little-endian words, u16-length strings.
// --------------------------------------------------------------------------
struct LittleWriter {
  std::vector<uint8_t> bytes;
  void u8(uint8_t value) { bytes.push_back(value); }
  void u16(uint16_t value) {
    u8(uint8_t(value));
    u8(uint8_t(value >> 8));
  }
  void u32(uint32_t value) {
    u16(uint16_t(value));
    u16(uint16_t(value >> 16));
  }
  void text(const std::string &value) {
    u16(uint16_t(value.size()));
    bytes.insert(bytes.end(), value.begin(), value.end());
  }
  void code(uint8_t kind, uint16_t a, uint16_t b, uint32_t value) {
    u8(kind);
    u16(a);
    u16(b);
    u32(value);
  }
};

static std::vector<uint8_t> build_program(const std::string &id, const std::string &entity,
                                          const std::string &command,
                                          const std::vector<std::string> &fillers,
                                          unsigned services, unsigned values) {
  LittleWriter w;
  w.bytes.insert(w.bytes.end(), {'E', 'N', 'P', '1'});
  w.text(id);
  for (uint8_t index = 0; index < 32; ++index) w.u8(index);
  w.u8(uint8_t(native::Mode::SINGLE));
  w.u8(1);
  w.u16(uint16_t(3 + fillers.size()));
  w.text(entity);
  w.text("on");
  w.text(command);
  for (auto &filler : fillers) w.text(filler);
  w.u16(1);
  w.code(uint8_t(native::Predicate::STATE), 0, 1, 0);
  w.u16(0);  // admission
  w.u16(uint16_t(services));
  for (unsigned service = 0; service < services; ++service) {
    w.u8(0);  // light.turn_on
    w.u8(1);  // one selector kind
    w.u8(0);  // entity selector
    w.u16(uint16_t(values));
    for (unsigned value = 0; value < values; ++value) w.u16(2);  // command symbol
  }
  w.u16(uint16_t(services + 2));  // TEST + SERVICE... + END
  w.code(uint8_t(native::Op::TEST), 0, 65535, 0);
  for (unsigned service = 0; service < services; ++service)
    w.code(uint8_t(native::Op::SERVICE), uint16_t(service), 0, 0);
  w.code(uint8_t(native::Op::END), 0, 0, 0);
  return w.bytes;
}

// A valid program image of exactly `target` bytes.  Unreferenced filler symbols
// are legal (native_program.h only validates the symbols code actually uses).
static std::vector<uint8_t> image_of_size(const std::string &id, const std::string &entity,
                                          const std::string &command, std::size_t target,
                                          unsigned services, unsigned values) {
  std::vector<std::string> fillers;
  for (unsigned guard = 0; guard < 10000; ++guard) {
    std::vector<uint8_t> image = build_program(id, entity, command, fillers, services, values);
    if (image.size() == target) return image;
    if (image.size() > target) {
      std::fprintf(stderr, "R07 image target %zu unreachable (built %zu)\n", target, image.size());
      std::exit(2);
    }
    std::size_t delta = target - image.size();
    if (delta == 1) {
      bool extended = false;
      for (auto &filler : fillers) {
        if (filler.size() < 255) {
          filler.push_back('x');
          extended = true;
          break;
        }
      }
      if (!extended) {
        std::fprintf(stderr, "R07 image target %zu cannot consume one byte\n", target);
        std::exit(2);
      }
      continue;
    }
    fillers.push_back(std::string(std::min<std::size_t>(255, delta - 2), 'x'));
  }
  std::fprintf(stderr, "R07 image target %zu not reached\n", target);
  std::exit(2);
}

static std::vector<uint8_t> encode_rule(const std::string &id, const std::string &entity,
                                        const std::string &command,
                                        const std::vector<uint8_t> &image) {
  std::vector<uint8_t> out;
  Writer w(out);
  w.raw(reinterpret_cast<const uint8_t *>("ENR2"), 4);
  w.text(id, 255);
  w.u32(1);
  w.u8(0);  // No candidates: the mesh elects the executor.
  w.u16(uint16_t(image.size()));
  w.raw(image.data(), image.size());
  w.u8(1);  // one trigger
  w.text("trig", 255);
  w.text(entity, 255);
  w.u8(0x02);  // has_to
  w.text("on", 255);
  w.u32(0);
  w.u8(2);  // command symbol then read symbol, sorted by entity
  w.text(command, 255);
  w.text(command, MAX_KEY);
  w.u8(1);  // node
  w.u8(2);  // topic
  w.u8(uint8_t(TopicKind::STATE));
  w.u8(ACCESS_COMMAND);
  w.text(entity, 255);
  w.text(entity, MAX_KEY);
  w.u8(1);  // node
  w.u8(1);  // topic
  w.u8(uint8_t(TopicKind::STATE));
  w.u8(ACCESS_READ);
  if (!w.good()) {
    std::fprintf(stderr, "R07 rule encoding overflow\n");
    std::exit(2);
  }
  return out;
}

// An encoded rule of exactly `total` bytes.  The largest selector shape that
// fits is used; the 4,096-byte rule carries the ENP1 maximum of 512 selector
// references (32 services x 16 values).
static std::vector<uint8_t> rule_of_size(const std::string &id, std::size_t total) {
  static const std::string entity = "sensor.rule_00";
  static const std::string command = "light.bulb_00";
  const std::vector<uint8_t> placeholder(48, 0);
  const std::size_t overhead =
      encode_rule(id, entity, command, placeholder).size() - placeholder.size();
  if (total <= overhead + 48) {
    std::fprintf(stderr, "R07 rule target %zu too small\n", total);
    std::exit(2);
  }
  const std::size_t image_size = total - overhead;
  struct Shape {
    unsigned services, values;
  };
  // Largest valid selector shape whose fixed part fits; filler symbols use the
  // remaining bytes.  This keeps every rule byte-valid at exactly `total`.
  static constexpr Shape kShapes[] = {{32, 16}, {8, 8}, {4, 8}, {2, 8}, {1, 8}, {1, 1}};
  bool picked = false;
  unsigned services = 1, values = 1;
  for (auto shape : kShapes) {
    if (build_program(id, entity, command, {}, shape.services, shape.values).size() <= image_size) {
      services = shape.services;
      values = shape.values;
      picked = true;
      break;
    }
  }
  if (!picked) {
    std::fprintf(stderr, "R07 no selector shape fits rule target %zu\n", total);
    std::exit(2);
  }
  auto image = image_of_size(id, entity, command, image_size, services, values);
  auto rule = encode_rule(id, entity, command, image);
  if (rule.size() != total) {
    std::fprintf(stderr, "R07 rule target %zu built %zu\n", total, rule.size());
    std::exit(2);
  }
  return rule;
}

static std::string rule_id(std::size_t index) {
  char buffer[16];
  std::snprintf(buffer, sizeof(buffer), "auto-%02zu", index);
  return buffer;
}

// The design's capacity proof pads each rule with a long automation ID, so text
// handling (not just code bytes) is part of the worst-case expansion.
static std::string padded_rule_id(std::size_t index) { return rule_id(index) + std::string(200, 'x'); }

static std::vector<uint8_t> valid_worst_bundle(Fixture &fixture) {
  std::vector<std::vector<uint8_t>> rules;
  rules.reserve(MAX_MESH_RULES);
  // 32 x 683 + 16 x 682 == 32,768 bytes of rule payload, the R07 cap.
  for (std::size_t index = 0; index < MAX_MESH_RULES; ++index)
    rules.push_back(rule_of_size(padded_rule_id(index), index < 32 ? 683 : 682));
  std::size_t total = 0;
  for (auto &rule : rules) total += rule.size();
  expect(total == MAX_RULE_MEMORY, "worst-case rules exactly fill MAX_RULE_MEMORY");
  return fixture.bundle(1, rules);
}

// --------------------------------------------------------------------------
// Cases.
// --------------------------------------------------------------------------
static void worst_case() {
  Fixture fixture;
  auto bytes = valid_worst_bundle(fixture);
  std::printf("R07 worst bundle_bytes=%zu rules=%zu\n", bytes.size(), size_t(MAX_MESH_RULES));
  measure_begin();
  Install result = fixture.node.install_bundle(bytes);
  std::size_t retained = measure_end();
  std::size_t peak = alloc_probe::window_peak;
  std::printf("R07 worst peak_bytes=%zu retained_bytes=%zu install=%s epoch=%u complete=%d\n", peak,
              retained, install_name(result), unsigned(fixture.node.epoch()),
              fixture.node.complete() ? 1 : 0);
  expect(result == Install::OK, "worst-case bundle installs");
  expect(fixture.node.complete(), "all 48 rules retained");
  expect(fixture.node.epoch() == 1, "catalog epoch retained");
}

static void single_rule() {
  Fixture fixture;
  std::vector<std::vector<uint8_t>> rules;
  rules.push_back(rule_of_size(padded_rule_id(0), MAX_RULE_BYTES));
  auto bytes = fixture.bundle(2, rules);
  std::printf("R07 single bundle_bytes=%zu rule_bytes=%zu\n", bytes.size(), rules.front().size());
  measure_begin();
  Install result = fixture.node.install_bundle(bytes);
  std::size_t retained = measure_end();
  std::size_t peak = alloc_probe::window_peak;
  std::printf("R07 single peak_bytes=%zu retained_bytes=%zu install=%s epoch=%u complete=%d\n", peak,
              retained, install_name(result), unsigned(fixture.node.epoch()),
              fixture.node.complete() ? 1 : 0);
  expect(result == Install::OK, "4,096-byte rule installs");
  expect(fixture.node.complete(), "4,096-byte rule retained");
  expect(fixture.node.epoch() == 2, "single-rule epoch retained");
}

static bool clean_failure(Install result) {
  return result == Install::INVALID || result == Install::STORAGE_FAILED || result == Install::FULL;
}

static void oom_case() {
  // These cutoffs all fall inside validation of the FIRST rule of a four-rule
  // bundle, i.e. before any catalog or rule is admitted.  The probe is a low
  // ceiling during decode/install, not a post-commit storage failure.
  constexpr unsigned kCutoffs = 16;
  unsigned thrown = 0, clean = 0, preserved = 0, injected = 0, no_failure = 0, bad_result = 0;
  for (unsigned cutoff = 1; cutoff <= kCutoffs; ++cutoff) {
    Fixture fixture;
    std::vector<std::vector<uint8_t>> base_rules;
    base_rules.push_back(rule_of_size(rule_id(0), 320));
    base_rules.push_back(rule_of_size(rule_id(1), 320));
    auto base = fixture.bundle(1, base_rules);
    Install base_result = fixture.node.install_bundle(base);
    if (base_result != Install::OK || !fixture.node.complete()) {
      expect(false, "OOM fixture baseline bundle installs");
      return;
    }
    std::vector<std::vector<uint8_t>> next_rules;
    for (std::size_t index = 2; index < 6; ++index) next_rules.push_back(rule_of_size(rule_id(index), 320));
    auto next = fixture.bundle(2, next_rules);

    Install result = Install::OK;
    bool threw = false;
    oom_begin(cutoff);
    try {
      result = fixture.node.install_bundle(next);
    } catch (const std::bad_alloc &) {
      threw = true;
    } catch (...) {
      threw = true;
    }
    oom_end();

    if (alloc_probe::injected) ++injected;
    if (threw) {
      ++thrown;
      std::printf("R07 oom cutoff=%u threw=bad_alloc\n", cutoff);
      expect(false, "allocation failure is returned, not thrown");
      return;  // A throw leaves no trustworthy state to inspect.
    }
    if (!alloc_probe::injected) {
      ++no_failure;
      expect(result == Install::OK, "cutoff beyond every allocation installs");
      continue;
    }
    if (!clean_failure(result)) {
      ++bad_result;
      std::printf("R07 oom cutoff=%u result=%s\n", cutoff, install_name(result));
      expect(false, "allocation failure maps to a clean Install error");
      continue;
    }
    ++clean;
    const bool same = fixture.node.epoch() == 1 && fixture.node.complete() &&
                      fixture.node.missing_rules() == 0 && !fixture.node.fault();
    Install replay = fixture.node.install_bundle(base);
    const bool replay_ok = replay == Install::DUPLICATE;
    if (same && replay_ok) {
      ++preserved;
    } else {
      std::printf("R07 oom cutoff=%u epoch=%u complete=%d missing=%zu replay=%s\n", cutoff,
                  unsigned(fixture.node.epoch()), fixture.node.complete() ? 1 : 0,
                  fixture.node.missing_rules(), install_name(replay));
      expect(false, "failed install preserves the previous active bundle");
    }
    // Resource pressure must not mark a valid digest permanently broken: the
    // same bundle succeeds once the allocator is healthy again.
    Install retry = fixture.node.install_bundle(next);
    if (retry != Install::OK || fixture.node.epoch() != 2 || !fixture.node.complete()) {
      std::printf("R07 oom cutoff=%u retry=%s epoch=%u complete=%d\n", cutoff, install_name(retry),
                  unsigned(fixture.node.epoch()), fixture.node.complete() ? 1 : 0);
      expect(false, "retry after transient allocation failure succeeds");
    }
  }
  std::printf("R07 oom cutoffs=%u injected=%u clean=%u preserved=%u thrown=%u no_failure=%u bad_result=%u\n",
              kCutoffs, injected, clean, preserved, thrown, no_failure, bad_result);
  expect(thrown == 0, "no allocation failure escaped as an exception");
  expect(clean == injected, "every injected failure returned a clean error");
  expect(preserved == injected, "every injected failure preserved the active bundle");
}

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s worst|single|oom\n", argv[0]);
    return 2;
  }
  std::string mode = argv[1];
  if (mode == "worst") {
    worst_case();
  } else if (mode == "single") {
    single_rule();
  } else if (mode == "oom") {
    oom_case();
  } else {
    std::fprintf(stderr, "unknown mode %s\n", mode.c_str());
    return 2;
  }
  if (failures) {
    std::printf("FAIL %s failures=%d\n", mode.c_str(), failures);
    return 1;
  }
  std::printf("PASS %s\n", mode.c_str());
  return 0;
}
