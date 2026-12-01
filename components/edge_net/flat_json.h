#pragma once

// HA's control channel without a JSON library (ArduinoJson alone is ~12 KB of
// flash on BK72xx). Requests are one flat object of strings (no escapes),
// unsigned integers and booleans; anything else is refused. Reports are
// written directly into a string.
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>

namespace esphome::edge_net {
// A span of the parsed request; valid while the request string is.
class JsonText {
 public:
  JsonText() = default;
  JsonText(const char *data, size_t size) : data_(data), size_(size) {}
  const char *data() const { return data_; }
  size_t size() const { return size_; }
  bool empty() const { return !size_; }
  char operator[](size_t i) const { return data_[i]; }
  size_t find(char c, size_t start) const {
    for (size_t i = start; i < size_; ++i) if (data_[i] == c) return i;
    return std::string::npos;
  }
  bool equals(const char *text, size_t size) const {
    return size == size_ && std::char_traits<char>::compare(data_, text, size) == 0;
  }
  bool operator==(const char *text) const { return equals(text, std::char_traits<char>::length(text)); }
  bool operator!=(const char *text) const { return !(*this == text); }
  bool operator==(const std::string &text) const { return equals(text.data(), text.size()); }
  bool operator!=(const std::string &text) const { return !(*this == text); }

 private:
  const char *data_{nullptr};
  size_t size_{0};
};

// Fields point into the request string, which must outlive the parser: no
// copy per field (a 1 KB bundle chunk is not duplicated on the heap).
class FlatJson {
 public:
  static constexpr size_t MAX_FIELDS = 12;
  bool parse(std::string &&json, size_t max_fields) = delete;  // The fields would dangle.
  bool parse(const std::string &json, size_t max_fields) {
    count_ = 0;
    const char *p = json.data(), *end = p + json.size();
    auto space = [&] { while (p < end && (*p == ' ' || *p == '\n' || *p == '\t')) ++p; };
    auto string = [&](JsonText &out) {
      if (p >= end || *p != '"') return false;
      const char *begin = ++p;
      while (p < end && *p != '"') if (*p++ == '\\') return false;
      if (p >= end) return false;
      out = JsonText(begin, size_t(p++ - begin));
      return true;
    };
    auto literal = [&](const char *w, size_t n) {
      if (size_t(end - p) < n || std::char_traits<char>::compare(p, w, n) != 0) return false;
      p += n;
      return true;
    };
    space();
    if (p >= end || *p++ != '{') return false;
    for (space(); p < end && *p != '}';) {
      if (count_ >= max_fields || count_ >= MAX_FIELDS) return false;
      Field &f = items_[count_];
      if (!string(f.name) || find(f.name)) return false;
      space();
      if (p >= end || *p++ != ':') return false;
      space();
      if (p < end && *p == '"') {
        f.kind = Kind::TEXT;
        if (!string(f.value)) return false;
      } else if (literal("true", 4)) {
        f.kind = Kind::BOOL;
        f.value = JsonText("1", 1);
      } else if (literal("false", 5)) {
        f.kind = Kind::BOOL;
        f.value = JsonText();
      } else {
        f.kind = Kind::NUMBER;
        const char *begin = p;
        while (p < end && *p >= '0' && *p <= '9' && p - begin < 10) ++p;
        if (p == begin) return false;
        f.value = JsonText(begin, size_t(p - begin));
      }
      ++count_;
      space();
      if (p < end && *p == ',') {
        ++p;
        space();
        if (p < end && *p == '}') return false;
      } else if (p < end && *p != '}') {
        return false;
      }
    }
    if (p >= end) return false;
    for (++p; p < end; ++p) if (*p != ' ' && *p != '\n') return false;
    return true;
  }
  const JsonText *text(const char *name) const {
    auto *f = find(name);
    return f && f->kind == Kind::TEXT ? &f->value : nullptr;
  }
  bool number(const char *name, uint32_t &out) const {
    auto *f = find(name);
    if (!f || f->kind != Kind::NUMBER) return false;
    uint64_t value = 0;  // At most 10 digits (parse()).
    for (size_t i = 0; i < f->value.size(); ++i) value = value * 10 + uint64_t(f->value[i] - '0');
    if (value > 0xFFFFFFFFull) return false;
    out = uint32_t(value);
    return true;
  }
  bool boolean(const char *name, bool &out) const {
    auto *f = find(name);
    if (!f || f->kind != Kind::BOOL) return false;
    out = !f->value.empty();
    return true;
  }

 private:
  enum class Kind : uint8_t { TEXT, NUMBER, BOOL };
  struct Field {
    JsonText name, value;
    Kind kind;
  };
  const Field *find(const JsonText &name) const {
    for (size_t i = 0; i < count_; ++i) if (items_[i].name.equals(name.data(), name.size())) return &items_[i];
    return nullptr;
  }
  const Field *find(const char *name) const { return find(JsonText(name, std::char_traits<char>::length(name))); }
  Field items_[MAX_FIELDS];
  size_t count_{0};
};

// Streaming writer; commas are inserted automatically. `key` is nullptr for
// array elements.
class JsonWriter {
 public:
  explicit JsonWriter(std::string &out) : out_(out) {}
  JsonWriter &object(const char *key = nullptr) { return open(key, '{'); }
  JsonWriter &array(const char *key = nullptr) { return open(key, '['); }
  JsonWriter &end_object() { return close('}'); }
  JsonWriter &end_array() { return close(']'); }
  JsonWriter &str(const char *key, const char *value, size_t size) {
    separate(key);
    quote(value, size);
    return *this;
  }
  JsonWriter &str(const char *key, const char *value) { return str(key, value, std::char_traits<char>::length(value)); }
  JsonWriter &str(const char *key, const std::string &value) { return str(key, value.data(), value.size()); }
  // 32-bit values print without 64-bit division (an ESP8266 member writes no other).
  template<class T, std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<T, bool>, int> = 0>
  JsonWriter &num(const char *key, T value) {
    if constexpr (sizeof(T) <= 4) return number<uint32_t>(key, value);
    else return number<uint64_t>(key, value);
  }
  JsonWriter &boolean(const char *key, bool value) {
    separate(key);
    out_ += value ? "true" : "false";
    return *this;
  }
  // A JSON field's type is part of HA's contract: no silent int <-> bool.
  template<class T> JsonWriter &boolean(const char *key, T value) = delete;
  template<class T, std::enable_if_t<std::is_same_v<T, bool>, int> = 0> JsonWriter &num(const char *key, T value) = delete;

 private:
  template<class U> __attribute__((noinline)) JsonWriter &number(const char *key, U value) {
    separate(key);
    char text[21];
    size_t n = sizeof(text);
    do { text[--n] = char('0' + value % 10); value /= 10; } while (value);
    out_.append(text + n, sizeof(text) - n);
    return *this;
  }
  JsonWriter &open(const char *key, char c) {
    separate(key);
    out_ += c;
    comma_ = false;
    return *this;
  }
  JsonWriter &close(char c) {
    out_ += c;
    comma_ = true;
    return *this;
  }
  void separate(const char *key) {
    if (comma_) out_ += ',';
    comma_ = true;
    if (key) {
      quote(key, std::char_traits<char>::length(key));
      out_ += ':';
    }
  }
  void quote(const char *value, size_t size) {
    static const char DIGITS[] = "0123456789abcdef";
    out_ += '"';
    for (size_t i = 0; i < size; ++i) {
      char c = value[i];
      if (c == '"' || c == '\\') {
        out_ += '\\';
        out_ += c;
      } else if (uint8_t(c) < 0x20) {
        out_ += "\\u00";
        out_ += DIGITS[uint8_t(c) >> 4];
        out_ += DIGITS[c & 15];
      } else {
        out_ += c;
      }
    }
    out_ += '"';
  }
  std::string &out_;
  bool comma_{false};
};
}  // namespace esphome::edge_net
