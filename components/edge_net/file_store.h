#pragma once

// Host (lab) store: one atomically replaced file per record. ESP32 uses
// NvsStore (nvs_store.h), LibreTiny FdbStore (fdb_store.h); any other platform
// fails closed: the node reports a
// storage fault instead of generating a fresh identity.
#include "esphome/components/edge_net_core/net_node.h"
#if defined(USE_HOST) || defined(EDGE_NATIVE_HOST_TEST)
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace esphome::edge_net {
constexpr size_t MAX_RECORD = MAX_BUNDLE + 64;

class FileStore : public Store {
 public:
  void set_directory(const std::string &directory) { directory_ = directory; }
  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
#if defined(USE_HOST) || defined(EDGE_NATIVE_HOST_TEST)
    out.clear();
    if (directory_.empty()) return StoreRead::ERROR;
    int fd = ::open(path(name).c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? StoreRead::MISSING : StoreRead::ERROR;
    struct stat metadata{};
    if (fstat(fd, &metadata) || !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
        uint64_t(metadata.st_size) > MAX_RECORD) {
      ::close(fd);
      return StoreRead::ERROR;
    }
    out.resize(size_t(metadata.st_size));
    size_t offset = 0;
    while (offset < out.size()) {
      auto size = ::read(fd, out.data() + offset, out.size() - offset);
      if (size < 0 && errno == EINTR) continue;
      if (size <= 0) { ::close(fd); return StoreRead::ERROR; }
      offset += size_t(size);
    }
    return ::close(fd) == 0 ? StoreRead::OK : StoreRead::ERROR;
#else
    (void) name; (void) out;
    return StoreRead::ERROR;
#endif
  }
  bool write(const char *name, const std::vector<uint8_t> &data) override {
#if defined(USE_HOST) || defined(EDGE_NATIVE_HOST_TEST)
    if (directory_.empty() || data.size() > MAX_RECORD) return false;
    auto target = path(name);
    std::string temporary = target + ".tmp.XXXXXX";
    int fd = mkstemp(temporary.data());
    if (fd < 0) return false;
    bool good = true;
    size_t offset = 0;
    while (offset < data.size()) {
      auto size = ::write(fd, data.data() + offset, data.size() - offset);
      if (size < 0 && errno == EINTR) continue;
      if (size <= 0) { good = false; break; }
      offset += size_t(size);
    }
    if (good && fsync(fd)) good = false;
    if (::close(fd)) good = false;
    if (good && rename(temporary.c_str(), target.c_str())) good = false;
    if (good) {
      int parent = ::open(directory_.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (parent < 0) good = false;
      else { if (fsync(parent)) good = false; if (::close(parent)) good = false; }
    }
    if (!good) unlink(temporary.c_str());
    return good;
#else
    (void) name; (void) data;
    return false;
#endif
  }

 private:
  std::string path(const char *name) const { return directory_ + "/edge-net-" + name + ".bin"; }
  std::string directory_;
};
}  // namespace esphome::edge_net
