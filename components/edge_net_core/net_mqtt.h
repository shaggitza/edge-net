#pragma once

// Minimal MQTT 3.1.1 codec (QoS 0 only) for gateway nodes: CONNECT, SUBSCRIBE,
// PUBLISH, PINGREQ and an incremental parser for CONNACK/SUBACK/PUBLISH/PINGRESP.
// Platform-independent and bounded; the ESPHome gateway owns the TCP socket.

#include <cstdint>
#include <string>
#include <vector>

namespace esphome::edge_net::mqtt {
constexpr size_t MAX_INBOUND = 4096;  // Larger inbound packets are skipped, never buffered.
constexpr size_t MAX_TOPIC = 128;

enum class Type : uint8_t { CONNECT = 1, CONNACK = 2, PUBLISH = 3, SUBSCRIBE = 8, SUBACK = 9, PINGREQ = 12,
                            PINGRESP = 13, DISCONNECT = 14 };

inline void length(std::vector<uint8_t> &out, size_t value) {
  do {
    uint8_t byte = value % 128;
    value /= 128;
    out.push_back(value ? byte | 0x80 : byte);
  } while (value);
}
inline void text(std::vector<uint8_t> &out, const std::string &value) {
  out.push_back(uint8_t(value.size() >> 8)); out.push_back(uint8_t(value.size()));
  out.insert(out.end(), value.begin(), value.end());
}
inline std::vector<uint8_t> packet(uint8_t first, const std::vector<uint8_t> &body) {
  std::vector<uint8_t> out{first};
  length(out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}
inline bool fits(const std::string &value) { return value.size() <= 0xFFFF; }

inline bool connect(const std::string &client, const std::string &user, const std::string &password,
                    uint16_t keepalive, std::vector<uint8_t> &out) {
  if (client.empty() || !fits(client) || !fits(user) || !fits(password) || (!password.empty() && user.empty()))
    return false;
  std::vector<uint8_t> body;
  text(body, "MQTT");
  body.push_back(4);  // Protocol level 3.1.1.
  body.push_back(uint8_t(0x02 | (user.empty() ? 0 : 0x80) | (password.empty() ? 0 : 0x40)));  // Clean session.
  body.push_back(uint8_t(keepalive >> 8)); body.push_back(uint8_t(keepalive));
  text(body, client);
  if (!user.empty()) text(body, user);
  if (!password.empty()) text(body, password);
  out = packet(uint8_t(Type::CONNECT) << 4, body);
  return true;
}
inline bool subscribe(uint16_t id, const std::vector<std::string> &filters, std::vector<uint8_t> &out) {
  if (!id || filters.empty()) return false;
  std::vector<uint8_t> body{uint8_t(id >> 8), uint8_t(id)};
  for (auto &f : filters) {
    if (f.empty() || f.size() > MAX_TOPIC) return false;
    text(body, f);
    body.push_back(0);  // QoS 0.
  }
  out = packet(uint8_t(Type::SUBSCRIBE) << 4 | 0x02, body);
  return true;
}
inline bool publish(const std::string &topic, const std::string &payload, std::vector<uint8_t> &out) {
  if (topic.empty() || topic.size() > MAX_TOPIC || topic.find_first_of("+#") != std::string::npos) return false;
  std::vector<uint8_t> body;
  text(body, topic);
  body.insert(body.end(), payload.begin(), payload.end());
  out = packet(uint8_t(Type::PUBLISH) << 4, body);
  return true;
}
inline std::vector<uint8_t> pingreq() { return {uint8_t(Type::PINGREQ) << 4, 0}; }
inline std::vector<uint8_t> disconnect() { return {uint8_t(Type::DISCONNECT) << 4, 0}; }

struct Message {
  Type type{};
  uint8_t flags{0};
  std::vector<uint8_t> body;
};

// Incremental parser. Returns false on a protocol violation (the caller drops
// the connection). Oversized packets are consumed and discarded.
class Parser {
 public:
  template<typename F> bool feed(const uint8_t *data, size_t size, F &&deliver) {
    for (size_t i = 0; i < size; ++i) {
      uint8_t byte = data[i];
      switch (state_) {
        case State::HEADER:
          header_ = byte; remaining_ = 0; multiplier_ = 1; length_bytes_ = 0; body_.clear();
          state_ = State::LENGTH;
          break;
        case State::LENGTH:
          remaining_ += size_t(byte & 0x7F) * multiplier_;
          multiplier_ *= 128;
          if (++length_bytes_ > 4) return false;
          if (byte & 0x80) break;
          skip_ = remaining_ > MAX_INBOUND;
          if (!skip_) body_.reserve(remaining_);
          if (remaining_ == 0) { if (!finish(deliver)) return false; } else state_ = State::BODY;
          break;
        case State::BODY:
          if (!skip_) body_.push_back(byte);
          if (--remaining_ == 0 && !finish(deliver)) return false;
          break;
      }
    }
    return true;
  }
  void reset() { state_ = State::HEADER; body_.clear(); }

 private:
  template<typename F> bool finish(F &&deliver) {
    state_ = State::HEADER;
    if (skip_) { skip_ = false; return true; }
    Message m{Type(header_ >> 4), uint8_t(header_ & 15), std::move(body_)};
    body_ = {};
    return deliver(m);
  }
  enum class State : uint8_t { HEADER, LENGTH, BODY } state_{State::HEADER};
  uint8_t header_{0};
  size_t remaining_{0}, multiplier_{1}, length_bytes_{0};
  bool skip_{false};
  std::vector<uint8_t> body_;
};

// PUBLISH body -> topic and payload (QoS 0 has no packet identifier; QoS 1/2
// are never requested and are rejected).
inline bool decode_publish(const Message &m, std::string &topic, std::string &payload) {
  if (m.type != Type::PUBLISH || (m.flags & 0x06) || m.body.size() < 2) return false;
  size_t size = size_t(m.body[0]) << 8 | m.body[1];
  if (m.body.size() < 2 + size || size > MAX_TOPIC) return false;
  topic.assign(m.body.begin() + 2, m.body.begin() + 2 + long(size));
  payload.assign(m.body.begin() + 2 + long(size), m.body.end());
  return true;
}
}  // namespace esphome::edge_net::mqtt
