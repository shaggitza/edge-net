// Host test of the LibreTiny FlashDB store against an in-memory FlashDB
// (tests/fdb_fake): records larger than a sector are chunked, and a failed or
// interrupted write always leaves the previous record readable.
#include "components/edge_net/fdb_store.h"
#include <cstdio>
#include <cstdlib>

using namespace esphome::edge_net;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d CHECK(%s)\n", __FILE__, __LINE__, #x); std::exit(1); } } while (0)

static std::vector<uint8_t> blob(size_t size, uint8_t seed) {
  std::vector<uint8_t> out(size);
  for (size_t i = 0; i < size; ++i) out[i] = uint8_t(seed + i * 7 + (i >> 8));
  return out;
}
static std::vector<uint8_t> load(FdbStore &store, const char *name, StoreRead expect = StoreRead::OK) {
  std::vector<uint8_t> out;
  CHECK(store.read(name, out) == expect);
  return out;
}
static size_t chunks(const char *name) {
  std::string prefix = std::string("edge_net.") + name + ".";
  size_t n = 0;
  for (auto &[k, _] : esphome::global_preferences->db.kv) n += k.compare(0, prefix.size(), prefix) == 0;
  return n;
}

int main() {
  auto &db = esphome::global_preferences->db;
  FdbStore store;
  load(store, "rules", StoreRead::MISSING);
  // Small records stay one entry, as before chunking existed.
  auto identity = blob(100, 1);
  CHECK(store.write("identity", identity) && load(store, "identity") == identity && chunks("identity") == 0);
  CHECK(db.kv.at("edge_net.identity") == identity);
  // A bundle larger than a sector is split; no entry exceeds the sector.
  auto first = blob(10000, 2);
  CHECK(store.write("rules", first) && load(store, "rules") == first);
  CHECK(db.largest <= db.sector && chunks("rules") == 4);
  // Rewriting uses the other slot and removes the previous chunks.
  auto second = blob(7000, 3);
  CHECK(store.write("rules", second) && load(store, "rules") == second && chunks("rules") == 3);
  // A write that fails part-way (power loss, full partition) keeps the old record.
  for (int after : {0, 1, 2, 3}) {
    db.fail_after = after;
    CHECK(!store.write("rules", blob(9000, uint8_t(10 + after))));
    db.fail_after = -1;
    CHECK(load(store, "rules") == second && chunks("rules") == 3);
  }
  // A complete rewrite after those failures succeeds.
  auto third = blob(12000, 4);
  CHECK(store.write("rules", third) && load(store, "rules") == third && chunks("rules") == 4);
  // A partition too small for two copies fails closed, the old copy intact.
  db.budget = fdb_used(&db) + 5000;
  CHECK(!store.write("rules", blob(20000, 5)) && load(store, "rules") == third);
  db.budget = 1 << 20;
  // Shrinking back to one entry, then clearing, removes every chunk.
  auto small = blob(500, 6);
  CHECK(store.write("rules", small) && load(store, "rules") == small && chunks("rules") == 0);
  CHECK(store.write("rules", third) && chunks("rules") == 4);
  CHECK(store.write("rules", {}) && chunks("rules") == 0);
  load(store, "rules", StoreRead::MISSING);
  // A lost chunk is a read error, never a shorter record.
  CHECK(store.write("rules", first));
  db.kv.erase(db.kv.lower_bound("edge_net.rules."));
  load(store, "rules", StoreRead::ERROR);
  // A 16-byte value that is not a valid index is returned as it is.
  std::vector<uint8_t> odd{'E', 'N', 'C', '1', 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  CHECK(store.write("odd", odd) && load(store, "odd") == odd);
  // Records above MAX_RECORD are refused outright.
  CHECK(!store.write("rules", blob(MAX_RECORD + 1, 7)));
  std::puts("PASS fdb_store");
  return 0;
}
