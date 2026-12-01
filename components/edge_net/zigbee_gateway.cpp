#include "esphome/core/defines.h"
#ifndef USE_EDGE_NET_MEMBER
#include "zigbee_gateway.h"
#ifdef USE_EDGE_NET_ZIGBEE
#include "edge_net.h"
#include "esphome/components/json/json_util.h"
#include "esphome/core/hal.h"
#include "esphome/core/log.h"
#include <cerrno>
#include <cmath>
#include <cstdio>

namespace esphome::edge_net {
static const char *const TAG = "edge_net.zigbee";
static constexpr uint16_t KEEPALIVE = 30;       // Seconds, announced to the broker.
static constexpr uint32_t PING_EVERY = 10000;   // Well inside the keepalive.
static constexpr uint32_t SILENCE = 45000;      // No inbound bytes (not even PINGRESP): reconnect.
static constexpr uint32_t CONNECT_TIMEOUT = 5000;
static constexpr size_t MAX_PENDING = 8192;

void ZigbeeGateway::start() {
  socket_ = socket::socket_ip(SOCK_STREAM, 0);
  if (!socket_) { ESP_LOGW(TAG, "No socket for zigbee2mqtt (errno %d)", errno); return close(); }
  socket_->setblocking(false);
  int one = 1;
  socket_->setsockopt(IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  struct sockaddr_storage address{};
  auto size = socket::set_sockaddr(reinterpret_cast<struct sockaddr *>(&address), sizeof(address), broker_, port_);
  if (!size) { ESP_LOGW(TAG, "Invalid broker address %s", broker_.c_str()); return close(); }
  if (socket_->connect(reinterpret_cast<struct sockaddr *>(&address), size) != 0 && errno != EINPROGRESS) {
    ESP_LOGW(TAG, "Connecting to %s:%u failed (errno %d)", broker_.c_str(), port_, errno);
    return close();
  }
  state_ = State::CONNECTING;
  since_ = millis();
}

void ZigbeeGateway::close() {
  if (socket_) socket_->close();
  socket_.reset();
  if (state_ == State::READY) ESP_LOGW(TAG, "zigbee2mqtt connection lost");
  state_ = State::IDLE;
  parser_.reset();
  pending_.clear();
  pending_actuator_ = false;
  closed_at_ = millis();
  retry_after_ = backoff_;
  backoff_ = std::min<uint32_t>(backoff_ * 2, 30000);
}

void ZigbeeGateway::quiesce() {
  // Dropping a partially written MQTT frame's suffix would corrupt the stream.
  // Close it instead. Pure subscription/refresh/keepalive traffic can continue
  // read-only; repeated inactive adapter loops must not starve that connection.
  if (pending_actuator_) close();
}

bool ZigbeeGateway::send(const std::vector<uint8_t> &bytes, bool actuator) {
  if (!socket_ || pending_.size() + bytes.size() > MAX_PENDING || (actuator && !parent_->member_usable())) return false;
  pending_actuator_ |= actuator;
  pending_.insert(pending_.end(), bytes.begin(), bytes.end());
  last_out_ = millis();
  flush();
  return socket_ != nullptr;
}

void ZigbeeGateway::flush() {
  while (socket_ && !pending_.empty()) {
    // Every gateway actuator mapping is foreign. Initial topic authorization
    // is checked by NetComponent; any topic/Node rebuild quiesces this stream.
    // Recheck current whole-authority/GATEWAY permission at deferred submission.
    if (pending_actuator_ && !parent_->member_usable()) return quiesce();
    auto written = socket_->write(pending_.data(), pending_.size());
    if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (written <= 0) return close();
    pending_.erase(pending_.begin(), pending_.begin() + written);
  }
  if (pending_.empty()) pending_actuator_ = false;
}

void ZigbeeGateway::loop() {
  auto now = millis();
  if (state_ == State::IDLE) {
    // Elapsed time, not a deadline: wrap-safe, and the first attempt is
    // immediate even when millis() is already past 2^31 (Host uptime).
    if (now - closed_at_ >= retry_after_) start();
    return;
  }
  if (state_ == State::CONNECTING) {
    struct sockaddr_storage peer{};
    socklen_t size = sizeof(peer);
    if (socket_->getpeername(reinterpret_cast<struct sockaddr *>(&peer), &size) != 0) {
      int error = 0;
      socklen_t length = sizeof(error);
      socket_->getsockopt(SOL_SOCKET, SO_ERROR, &error, &length);
      if (error || now - since_ > CONNECT_TIMEOUT) {
        ESP_LOGW(TAG, "zigbee2mqtt at %s:%u unreachable (error %d)", broker_.c_str(), port_, error);
        close();
      }
      return;
    }
    std::vector<uint8_t> packet;
    if (!mqtt::connect(client_, user_, password_, KEEPALIVE, packet) || !send(packet)) return close();
    state_ = State::WAIT_CONNACK;
    since_ = last_in_ = now;
    return;
  }
  uint8_t buffer[512];
  for (;;) {
    auto size = socket_->read(buffer, sizeof(buffer));
    if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
    if (size <= 0) return close();
    last_in_ = now;
    if (!parser_.feed(buffer, size_t(size), [this](const mqtt::Message &m) { return handle(m); })) return close();
    if (!socket_) return;  // handle() closed it.
  }
  flush();
  if (!socket_) return;
  if (state_ == State::WAIT_CONNACK && now - since_ > CONNECT_TIMEOUT) return close();
  if (now - last_in_ > SILENCE) return close();
  if (state_ == State::READY && now - last_out_ > PING_EVERY && !send(mqtt::pingreq())) return close();
}

bool ZigbeeGateway::handle(const mqtt::Message &message) {
  switch (message.type) {
    case mqtt::Type::CONNACK: {
      if (state_ != State::WAIT_CONNACK || message.body.size() != 2 || message.body[1] != 0) {
        ESP_LOGW(TAG, "Broker refused the connection");
        return false;
      }
      state_ = State::READY;
      backoff_ = 1000;
      ++connects_;
      std::vector<std::string> filters;
      for (auto &m : mappings_) {
        auto topic = base_ + "/" + m.device;
        if (std::find(filters.begin(), filters.end(), topic) == filters.end()) filters.push_back(topic);
      }
      std::vector<uint8_t> packet;
      if (!mqtt::subscribe(1, filters, packet) || !send(packet)) return false;
      // Ask the bridge for current states; events have nothing to refresh.
      for (auto &m : mappings_) {
        if (m.event || !mqtt::publish(base_ + "/" + m.device + "/get", "{\"" + m.property + "\":\"\"}", packet) ||
            !send(packet)) continue;
      }
      ESP_LOGI(TAG, "Connected to zigbee2mqtt at %s:%u", broker_.c_str(), port_);
      return true;
    }
    case mqtt::Type::PUBLISH: {
      if (state_ != State::READY) return false;
      std::string topic, payload;
      if (!mqtt::decode_publish(message, topic, payload)) return false;
      deliver(topic, payload, message.flags & 1);
      return true;
    }
    case mqtt::Type::SUBACK:
    case mqtt::Type::PINGRESP:
      return state_ == State::READY;
    default:
      return false;  // A broker never sends anything else to a QoS 0 client.
  }
}

void ZigbeeGateway::deliver(const std::string &topic, const std::string &payload, bool retained) {
  auto prefix = base_ + "/";
  if (topic.compare(0, prefix.size(), prefix) != 0) return;
  auto device = topic.substr(prefix.size());
  bool any = false;
  for (auto &m : mappings_) any |= m.device == device;
  if (!any) return;
  JsonDocument doc;
  if (payload.size() > mqtt::MAX_INBOUND || deserializeJson(doc, payload) || !doc.is<JsonObject>()) {
    ++dropped_;
    return;
  }
  ++received_;
  for (auto &m : mappings_) {
    // A retained message replays the past: it can seed a state, never an event.
    if (m.device != device || (m.event && retained)) continue;
    JsonVariant value = doc[m.property];
    if (value.isNull()) continue;
    std::string text;
    if (value.is<bool>()) {
      text = (value.as<bool>() != m.invert) ? "on" : "off";
    } else if (value.is<const char *>()) {
      text = value.as<std::string>();
      if (text == "ON" || text == "OFF") text = ((text == "ON") != m.invert) ? "on" : "off";
    } else if (value.is<long long>()) {
      text = std::to_string(value.as<long long>());
    } else if (value.is<double>() && std::isfinite(value.as<double>())) {
      char number[24];
      std::snprintf(number, sizeof(number), "%.6g", value.as<double>());
      text = number;
    }
    // An empty action is zigbee2mqtt clearing the previous one, not an occurrence.
    if (text.empty() || text.size() > MAX_VALUE) continue;
    parent_->local(m.topic, text);
  }
}

bool ZigbeeGateway::command(uint8_t topic, const std::string &value) {
  for (auto &m : mappings_) {
    if (m.topic != topic) continue;
    std::vector<uint8_t> packet;
    bool on;
    uint8_t pct;
    bool valid = parse_command(value, on, pct);
    // zigbee2mqtt brightness is 0-254, beside a light's "state".
    std::string extra = valid && pct && m.property == "state" ? ",\"brightness\":" + std::to_string(pct * 254 / 100) : "";
    if (!m.commandable || !valid || (pct && extra.empty()) || state_ != State::READY ||
        !mqtt::publish(base_ + "/" + m.device + "/set",
                       "{\"" + m.property + "\":\"" + ((on != m.invert) ? "ON" : "OFF") + "\"" + extra + "}", packet) ||
        !send(packet, true)) {
      ++dropped_;  // Not sent; the state topic keeps reporting the device's real state.
      return true;
    }
    ++commands_;
    return true;
  }
  return false;
}
}  // namespace esphome::edge_net
#endif
#endif  // USE_EDGE_NET_MEMBER
