#pragma once

// Mesh member (`edge_net: mode: member`, the default on ESP8266): no routing,
// rules, certificates or public-key code. The device's entities (at most
// MAX_MEMBER_TOPICS on/off or value entities) travel over one AEAD session to
// the entry node HA assigns, which exports them to the mesh as gateway topics.
// HA enrols it through the same `edge_net_request` action and diagnostic text
// sensors as a mesh node, with a hand-written JSON subset instead of
// ArduinoJson. COMPILE-ONLY on ESP8266; the protocol runs in tests/member_sim.cpp.
#include "esphome/core/defines.h"
#ifdef USE_EDGE_NET_MEMBER
#include "esphome/core/component.h"
#include <array>
#include "esphome/core/entity_base.h"
#include "esphome/core/hal.h"
#include "esphome/core/preferences.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/components/api/api_server.h"
#include "request_action.h"
#ifdef USE_EDGE_NET_MEMBER_LWIP
struct udp_pcb;
struct pbuf;
#else
#include "esphome/components/udp/udp_component.h"
#endif
#include "esphome/components/edge_net_core/net_crypto_sodium.h"
#include "esphome/components/edge_net_core/net_member.h"

namespace esphome::edge_net {
class MemberComponent : public Component, public MemberPlatform {
 public:
  MemberComponent() : client_(*this, crypto_) {}
  void set_status(text_sensor::TextSensor *status) { status_ = status; }
  void set_reply(text_sensor::TextSensor *reply) { reply_ = reply; }
#ifdef USE_EDGE_NET_MEMBER_LWIP
  void set_link(uint16_t port, uint32_t broadcast) { port_ = port; broadcast_ = broadcast; }
#else
  void set_udp(udp::UDPComponent *udp) { udp_ = udp; }
#endif
  void exclude(EntityBase *entity) { excluded_.push_back(entity); }

  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  void request(const std::string &payload);
  // Sent at once rather than on the next loop pass.
  void local(uint8_t topic, const std::string &value) {
    auto *known = client_.value(topic);
    if (!known || *known != value) changed_ = true;
    client_.set_local(topic, value);
    client_.loop();
  }

  // MemberPlatform
  uint32_t now() override { return millis(); }
#ifdef USE_EDGE_NET_MEMBER_LWIP
  void send(const uint8_t *frame, size_t size) override;
  void queue(pbuf *p, uint32_t from);  // lwIP context; `from` in network byte order.
#else
  void send(const uint8_t *frame, size_t size) override { udp_->send_packet(frame, size); }
#endif
  void command(uint8_t topic, const std::string &value) override;

 protected:
  enum class Type : uint8_t { BINARY_SENSOR, SWITCH, LIGHT, SENSOR, TEXT_SENSOR };
  struct Source {
    Type type;
    EntityBase *entity;
  };
  // Persisted credentials (ESPHome preferences add their own checksum).
  struct Stored {
    uint8_t member, entry;
    uint16_t generation;
    uint8_t key[32];
  };
  void add_source(Type type, EntityBase *entity);
  void watch(uint8_t topic, const Source &source);
  void report(uint32_t request = 0, const char *result = "ok");

  SodiumSymmetricCrypto crypto_;
  MemberClient client_;
#ifdef USE_EDGE_NET_MEMBER_LWIP
  // ESP8266: lwIP's raw UDP API (already linked by the Wi-Fi stack) instead
  // of ESPHome's UDP component (WiFiUDP, UdpContext, DNS, address lists).
  // The receive callback runs in lwIP's context, so it only queues member
  // frames ("EM") for loop(); mesh traffic on the same port is dropped there.
  struct Slot {
    uint8_t size{0};
    uint32_t from{0};  // Sender address, network byte order.
    // One COMMAND (id, topic, length, value) is the largest entry-to-member frame.
    uint8_t data[MEMBER_HEADER + 4 + MAX_VALUE + MEMBER_TAG];
  };
  std::array<Slot, 3> queue_{};
  volatile uint8_t head_{0}, tail_{0};
  udp_pcb *pcb_{nullptr};
  uint16_t port_{0};
  uint32_t broadcast_{0xFFFFFFFF};  // Network byte order.
  // The entry's address, from the last authenticated frame it sent this member;
  // session frames go there unicast. HELLO is always broadcast: a re-assigned
  // member (or one whose entry changed address) finds its entry that way.
  uint32_t entry_address_{0};
#else
  udp::UDPComponent *udp_{nullptr};
#endif
  text_sensor::TextSensor *status_{nullptr}, *reply_{nullptr};
  std::vector<EntityBase *> excluded_;
  std::array<Source, MAX_MEMBER_TOPICS> sources_{};
  uint8_t source_count_{0};
  ESPPreferenceObject pref_, roam_pref_;  // roam_pref_: a separate record, so older credentials still load.
  char session_[17]{};
  bool linked_{false}, changed_{false};
  uint32_t last_report_{0}, reported_counters_{0};
};
}  // namespace esphome::edge_net
#endif
