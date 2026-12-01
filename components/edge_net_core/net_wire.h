#pragma once

#include "net_types.h"

namespace esphome::edge_net {
// Big-endian, bounds-checked. A short read latches failure; callers check good()
// once and must also require complete() so trailing bytes are never ignored.
class Reader {
 public:
  Reader(const uint8_t *data, size_t size) : data_(data), size_(data ? size : 0), good_(data != nullptr) {}
  uint8_t u8() { return take(1) ? data_[offset_ - 1] : 0; }
  uint16_t u16() { return take(2) ? uint16_t(data_[offset_ - 2] << 8 | data_[offset_ - 1]) : 0; }
  uint32_t u32() {
    if (!take(4)) return 0;
    const uint8_t *p = data_ + offset_ - 4;
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
  }
  uint64_t u64() { uint64_t high = u32(); return high << 32 | u32(); }
  template<size_t N> std::array<uint8_t, N> bytes() {
    std::array<uint8_t, N> out{};
    if (take(N)) std::memcpy(out.data(), data_ + offset_ - N, N);
    return out;
  }
  bool raw(uint8_t *out, size_t size) {
    if (!take(size)) return false;
    if (size) std::memcpy(out, data_ + offset_ - size, size);
    return true;
  }
  // Length-prefixed (u8) string without NUL; maximum excludes the prefix.
  std::string text(size_t maximum) {
    size_t size = u8();
    if (size > maximum || !take(size)) { good_ = false; return {}; }
    std::string out(reinterpret_cast<const char *>(data_ + offset_ - size), size);
    if (out.find('\0') != std::string::npos) good_ = false;
    return out;
  }
  std::string long_text(size_t maximum) {
    size_t size = u16();
    if (size > maximum || !take(size)) { good_ = false; return {}; }
    std::string out(reinterpret_cast<const char *>(data_ + offset_ - size), size);
    if (out.find('\0') != std::string::npos) good_ = false;
    return out;
  }
  const uint8_t *cursor() const { return data_ + offset_; }
  size_t offset() const { return offset_; }
  size_t remaining() const { return good_ ? size_ - offset_ : 0; }
  bool good() const { return good_; }
  bool complete() const { return good_ && offset_ == size_; }
  void fail() { good_ = false; }

 private:
  bool take(size_t size) {
    if (!good_ || size > size_ - offset_) { good_ = false; return false; }
    offset_ += size;
    return true;
  }
  const uint8_t *data_;
  size_t size_, offset_{0};
  bool good_;
};

class Writer {
 public:
  explicit Writer(std::vector<uint8_t> &out, size_t limit = MAX_BUNDLE) : out_(out), limit_(limit) {}
  void u8(uint8_t value) { put(&value, 1); }
  void u16(uint16_t value) { uint8_t b[2] = {uint8_t(value >> 8), uint8_t(value)}; put(b, 2); }
  void u32(uint32_t value) {
    uint8_t b[4] = {uint8_t(value >> 24), uint8_t(value >> 16), uint8_t(value >> 8), uint8_t(value)};
    put(b, 4);
  }
  void u64(uint64_t value) { u32(uint32_t(value >> 32)); u32(uint32_t(value)); }
  void raw(const uint8_t *data, size_t size) { put(data, size); }
  template<size_t N> void bytes(const std::array<uint8_t, N> &value) { put(value.data(), N); }
  void text(const std::string &value, size_t maximum) {
    if (value.size() > maximum || value.size() > 255 || value.find('\0') != std::string::npos) {
      good_ = false; return;
    }
    u8(uint8_t(value.size())); put(reinterpret_cast<const uint8_t *>(value.data()), value.size());
  }
  void long_text(const std::string &value, size_t maximum) {
    if (value.size() > maximum || value.size() > 65535 || value.find('\0') != std::string::npos) {
      good_ = false; return;
    }
    u16(uint16_t(value.size())); put(reinterpret_cast<const uint8_t *>(value.data()), value.size());
  }
  bool good() const { return good_; }

 private:
  void put(const uint8_t *data, size_t size) {
    if (!good_ || size > limit_ || out_.size() > limit_ - size) { good_ = false; return; }
    out_.insert(out_.end(), data, data + size);
  }
  std::vector<uint8_t> &out_;
  size_t limit_;
  bool good_{true};
};
}  // namespace esphome::edge_net
