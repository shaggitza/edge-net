#pragma once
// Minimal in-memory FlashDB key-value API for tests/fdb_store.cpp. An entry
// must fit in one 4 KiB sector, the partition has a byte budget, and writes can
// be made to fail after a countdown (a power loss or a full partition).
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

typedef enum { FDB_NO_ERR, FDB_WRITE_ERR, FDB_SAVED_FULL } fdb_err_t;
struct fdb_kv { size_t value_len; };
typedef struct fdb_kv *fdb_kv_t;
struct fdb_blob { void *buf; size_t size; };
typedef struct fdb_blob *fdb_blob_t;
struct fdb_kvdb {
  std::map<std::string, std::vector<uint8_t>> kv;
  size_t sector{4096 - 64}, budget{1 << 20};
  int fail_after{-1};  // Writes left before every later write fails; -1: never.
  size_t largest{0}, writes{0};
};
typedef struct fdb_kvdb *fdb_kvdb_t;

inline fdb_blob_t fdb_blob_make(fdb_blob_t blob, const void *buf, size_t len) {
  blob->buf = const_cast<void *>(buf); blob->size = len; return blob;
}
inline fdb_kv_t fdb_kv_get_obj(fdb_kvdb_t db, const char *key, fdb_kv_t kv) {
  auto it = db->kv.find(key);
  if (it == db->kv.end()) return nullptr;
  kv->value_len = it->second.size();
  return kv;
}
inline size_t fdb_kv_get_blob(fdb_kvdb_t db, const char *key, fdb_blob_t blob) {
  auto it = db->kv.find(key);
  if (it == db->kv.end() || it->second.size() > blob->size) return 0;
  std::copy(it->second.begin(), it->second.end(), static_cast<uint8_t *>(blob->buf));
  return it->second.size();
}
inline size_t fdb_used(fdb_kvdb_t db) {
  size_t used = 0;
  for (auto &[k, v] : db->kv) used += k.size() + v.size() + 32;
  return used;
}
inline fdb_err_t fdb_kv_set_blob(fdb_kvdb_t db, const char *key, fdb_blob_t blob) {
  if (db->fail_after == 0) return FDB_WRITE_ERR;
  if (db->fail_after > 0) --db->fail_after;
  if (blob->size > db->sector) return FDB_SAVED_FULL;
  auto old = db->kv.count(key) ? db->kv[key].size() + std::string(key).size() + 32 : 0;
  if (fdb_used(db) - old + blob->size + std::string(key).size() + 32 > db->budget) return FDB_SAVED_FULL;
  auto *p = static_cast<const uint8_t *>(blob->buf);
  db->kv[key] = std::vector<uint8_t>(p, p + blob->size);
  db->largest = std::max(db->largest, blob->size);
  ++db->writes;
  return FDB_NO_ERR;
}
inline fdb_err_t fdb_kv_del(fdb_kvdb_t db, const char *key) {
  db->kv.erase(key);
  return FDB_NO_ERR;
}

namespace esphome {
struct LibreTinyPreferences { struct fdb_kvdb db; };
inline LibreTinyPreferences *global_preferences = new LibreTinyPreferences();
}  // namespace esphome
