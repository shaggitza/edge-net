#pragma once

// LibreTiny (BK72xx, RTL87xx, LN882x) store: FlashDB key-value entries in
// ESPHome's own "kvs" database. FlashDB appends a new entry and only then marks
// the old one deleted, so a power loss leaves the previous or the new value;
// fdb_kv_set_blob() returns after the write, which keeps persistence before
// acknowledgement. Any FlashDB error (including a full partition) is reported.
//
// A FlashDB entry must fit in one flash sector (4 KiB on BK72xx), but the rule
// bundle grows past that, so a record larger than CHUNK is written as chunks
// "edge_net.<name>.<slot><index>" under the other of two slots, and only then
// is "edge_net.<name>" replaced by a 16-byte index naming the slot: a power
// loss before that leaves the previous record whole. Framed records are at
// least 32 bytes (their digest), so an index is never mistaken for one.
#include "esphome/core/defines.h"
#ifdef USE_LIBRETINY
#include "file_store.h"
#include "esphome/core/preferences.h"
#include <cstdio>
#include <cstring>

namespace esphome::edge_net {
class FdbStore : public Store {
 public:
  static constexpr size_t CHUNK = 3072;  // Fits a 4 KiB sector with FlashDB's headers.
  static constexpr size_t MAX_CHUNKS = (MAX_RECORD + CHUNK - 1) / CHUNK;
  static constexpr size_t INDEX = 16;

  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    out.clear();
    char key[32];
    if (!make_key(name, key)) return StoreRead::ERROR;
    std::vector<uint8_t> value;
    auto read = get(key, value);
    if (read != StoreRead::OK) return read;
    Index index;
    if (!parse(value, index)) {
      out = std::move(value);
      return StoreRead::OK;
    }
    out.reserve(index.size);
    for (uint8_t i = 0; i < index.count; ++i) {
      std::vector<uint8_t> chunk;
      if (!make_chunk_key(name, index.slot, i, key) || get(key, chunk) != StoreRead::OK) {
        out.clear();
        return StoreRead::ERROR;
      }
      out.insert(out.end(), chunk.begin(), chunk.end());
    }
    if (out.size() != index.size) {
      out.clear();
      return StoreRead::ERROR;
    }
    return StoreRead::OK;
  }

  bool write(const char *name, const std::vector<uint8_t> &data) override {
    char key[32];
    if (data.size() > MAX_RECORD || !make_key(name, key)) return false;
    auto *db = &global_preferences->db;
    Index old;
    bool chunked = false;
    {
      std::vector<uint8_t> value;
      chunked = get(key, value) == StoreRead::OK && parse(value, old);
    }
    if (data.empty()) {
      struct fdb_kv kv;
      if (fdb_kv_get_obj(db, key, &kv) && fdb_kv_del(db, key) != FDB_NO_ERR) return false;
      if (chunked) drop(name, old.slot, 0);
      return true;
    }
    if (data.size() <= CHUNK) {
      if (!set(key, data.data(), data.size())) return false;
      if (chunked) drop(name, old.slot, 0);
      return true;
    }
    uint8_t slot = chunked ? uint8_t(old.slot ^ 1) : 0;
    uint8_t count = uint8_t((data.size() + CHUNK - 1) / CHUNK);
    for (uint8_t i = 0; i < count; ++i) {
      size_t at = size_t(i) * CHUNK, size = std::min(CHUNK, data.size() - at);
      char chunk[32];
      if (!make_chunk_key(name, slot, i, chunk) || !set(chunk, data.data() + at, size)) {
        drop(name, slot, 0);
        return false;
      }
    }
    drop(name, slot, count);  // Leftovers of an older, longer record in this slot.
    uint8_t index[INDEX] = {'E', 'N', 'C', '1', slot, count, 0, 0};
    uint32_t size = uint32_t(data.size());
    std::memcpy(index + 8, &size, sizeof(size));
    if (!set(key, index, sizeof(index))) {
      drop(name, slot, 0);
      return false;
    }
    if (chunked) drop(name, old.slot, 0);
    return true;
  }

 private:
  struct Index {
    uint8_t slot{0}, count{0};
    uint32_t size{0};
  };
  static bool parse(const std::vector<uint8_t> &value, Index &index) {
    if (value.size() != INDEX || std::memcmp(value.data(), "ENC1", 4)) return false;
    index.slot = value[4];
    index.count = value[5];
    std::memcpy(&index.size, value.data() + 8, sizeof(index.size));
    return index.slot < 2 && index.count && index.count <= MAX_CHUNKS && index.size > CHUNK &&
           index.size <= MAX_RECORD && index.size <= size_t(index.count) * CHUNK &&
           index.size > size_t(index.count - 1) * CHUNK;
  }
  static StoreRead get(const char *key, std::vector<uint8_t> &out) {
    out.clear();
    auto *db = &global_preferences->db;
    struct fdb_kv kv;
    if (!fdb_kv_get_obj(db, key, &kv)) return StoreRead::MISSING;
    if (kv.value_len > MAX_RECORD) return StoreRead::ERROR;
    out.resize(kv.value_len);
    struct fdb_blob blob;
    if (fdb_kv_get_blob(db, key, fdb_blob_make(&blob, out.data(), out.size())) != out.size()) {
      out.clear();
      return StoreRead::ERROR;
    }
    return StoreRead::OK;
  }
  static bool set(const char *key, const uint8_t *data, size_t size) {
    struct fdb_blob blob;
    return fdb_kv_set_blob(&global_preferences->db, key, fdb_blob_make(&blob, data, size)) == FDB_NO_ERR;
  }
  // Best effort: a chunk left behind only costs space until the slot is reused.
  static void drop(const char *name, uint8_t slot, uint8_t from) {
    auto *db = &global_preferences->db;
    for (size_t i = from; i < MAX_CHUNKS; ++i) {
      char key[32];
      struct fdb_kv kv;
      if (!make_chunk_key(name, slot, uint8_t(i), key) || !fdb_kv_get_obj(db, key, &kv)) continue;
      fdb_kv_del(db, key);
    }
  }
  static bool make_key(const char *name, char (&key)[32]) {
    int written = std::snprintf(key, sizeof(key), "edge_net.%s", name);
    return written > 0 && size_t(written) < sizeof(key);
  }
  static bool make_chunk_key(const char *name, uint8_t slot, uint8_t index, char (&key)[32]) {
    int written = std::snprintf(key, sizeof(key), "edge_net.%s.%u.%u", name, unsigned(slot), unsigned(index));
    return written > 0 && size_t(written) < sizeof(key);
  }
};
}  // namespace esphome::edge_net
#endif
