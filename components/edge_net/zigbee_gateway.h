#pragma once
#include "esphome/core/defines.h"
#ifndef USE_EDGE_NET_MEMBER  // member.h replaces all of this in member mode.

// Gateway adaptor: Zigbee devices of a zigbee2mqtt bridge exported as mesh
// topics. The node never talks to the Zigbee radio or coordinator; it is an
// MQTT client of the bridge. Topics are `foreign`, so they can be bound only
// while HA's certificate grants ROLE_GATEWAY.
//
//   state   <base>/<device>            JSON object; `property` is the value
//   command <base>/<device>/set        {"<property>": "ON" | "OFF"}
//   refresh <base>/<device>/get        {"<property>": ""} after (re)connecting
//
// Plain MQTT over TCP (QoS 0): credentials and values are not encrypted, so the
// broker must sit on a trusted segment. Verified only against a lab broker with
// an emulated bridge (scripts/test_net.py); never against a real coordinator.
#include "esphome/core/defines.h"
#ifdef USE_EDGE_NET_ZIGBEE
#include "esphome/components/edge_net_core/net_mqtt.h"
#include "esphome/components/edge_net_core/net_vec.h"
#include "esphome/components/socket/socket.h"
#include <memory>
#include <string>
#include <vector>

namespace esphome::edge_net {
class NetComponent;

class ZigbeeGateway {
 public:
  ZigbeeGateway(NetComponent *parent, std::string broker, uint16_t port, std::string base, std::string client,
                std::string user, std::string password)
      : parent_(parent), broker_(std::move(broker)), port_(port), base_(std::move(base)), client_(std::move(client)),
        user_(std::move(user)), password_(std::move(password)) {}
  void add(uint8_t topic, bool event, bool commandable, std::string device, std::string property, bool invert) {
    mappings_.push_back({topic, event, commandable, invert, std::move(device), std::move(property)});
  }
  void loop();
  // Discard still-controlled actuator output, never replay it after recovery.
  void quiesce();
  // True if the topic belongs to this gateway (whether or not it could be sent).
  bool command(uint8_t topic, const std::string &value);

  bool connected() const { return state_ == State::READY; }
  uint32_t received() const { return received_; }
  uint32_t commands() const { return commands_; }
  uint32_t dropped() const { return dropped_; }
  uint32_t connects() const { return connects_; }

 private:
  struct Mapping {
    uint8_t topic;
    bool event, commandable, invert;
    std::string device, property;
  };
  enum class State : uint8_t { IDLE, CONNECTING, WAIT_CONNACK, READY };
  void start();
  void close();
  bool send(const std::vector<uint8_t> &bytes, bool actuator = false);
  void flush();
  bool handle(const mqtt::Message &message);
  void deliver(const std::string &topic, const std::string &payload, bool retained);

  NetComponent *parent_;
  std::string broker_;
  uint16_t port_;
  std::string base_, client_, user_, password_;
  Vec<Mapping> mappings_;
  std::unique_ptr<socket::Socket> socket_;
  State state_{State::IDLE};
  mqtt::Parser parser_;
  std::vector<uint8_t> pending_;
  bool pending_actuator_{false};  // Any /set bytes in this stream's unsent suffix.
  uint32_t since_{0}, last_in_{0}, last_out_{0}, closed_at_{0}, retry_after_{0}, backoff_{1000};
  uint32_t received_{0}, commands_{0}, dropped_{0}, connects_{0};
};
}  // namespace esphome::edge_net
#endif
#endif  // USE_EDGE_NET_MEMBER
