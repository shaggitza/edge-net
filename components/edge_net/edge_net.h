#pragma once
#include "esphome/core/defines.h"
#ifndef USE_EDGE_NET_MEMBER  // member.h replaces all of this in member mode.

// ESPHome adaptor for edge_net_core: one link per scope (UDP broadcast domain or
// BLE advertisements), every exported ESPHome entity as a mesh topic, and an
// API control channel for HA (credentials, rule bundle, status).
#include "esphome/core/component.h"
#include "esphome/core/defines.h"
#include "esphome/core/entity_base.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/components/api/api_server.h"
#include "request_action.h"
#include "file_store.h"
#include "nvs_store.h"
#include "fdb_store.h"
#include "zigbee_gateway.h"
#include "esphome/components/edge_net_core/net_member.h"
#include "flat_json.h"
#ifdef USE_NETWORK
#include "esphome/components/udp/udp_component.h"
#endif
#if defined(USE_SOCKET_IMPL_BSD_SOCKETS) || defined(USE_SOCKET_IMPL_LWIP_SOCKETS)
#define USE_EDGE_NET_SOCKET_LINK
#include "esphome/components/socket/socket.h"
#include "esphome/components/edge_net_core/net_map.h"
#endif
#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_SWITCH
#include "esphome/components/switch/switch.h"
#endif
#ifdef USE_LIGHT
#include "esphome/components/light/light_state.h"
#endif
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#ifdef USE_ESP32_BLE_TRACKER
#include "esphome/components/esp32_ble_tracker/esp32_ble_tracker.h"
#endif
#include <memory>

namespace esphome::edge_net {
class NetComponent;
// One HA request: a JSON object carrying at most MAX_REQUEST_CHUNK bundle bytes as hex.
constexpr size_t MAX_REQUEST = 2560, MAX_REQUEST_CHUNK = 1024, MAX_REQUEST_FIELDS = 12;

class Link {
 public:
  virtual ~Link() = default;
  // `to`: a neighbour, BROADCAST (every neighbour) or LINK_DISCOVERY (see Platform).
  virtual bool send(const std::vector<uint8_t> &datagram, NodeId to) = 0;
  // An entry's frame to one of its members.
  virtual void send_member(const std::vector<uint8_t> &frame, uint8_t member) { send(frame, LINK_DISCOVERY); }
  virtual void loop() {}
  // Consume at most one UDP datagram. Empty/malformed datagrams still count;
  // non-socket links keep their ordinary loop work and report no RX work here.
  virtual bool receive_one() { return false; }
  virtual bool bounded_polling() const { return false; }
  virtual void quiesce() {}  // Discard unsent component-owned packets.
};

#ifdef USE_EDGE_NET_SOCKET_LINK
// An IP scope on its own UDP socket. A datagram for one neighbour (sync, routed
// next hop) and a frame for a known member go unicast to the address learned from
// what it sends (link header byte 3 is the sender, a member frame's byte 4 the
// member); WiFi acknowledges and retries those. HELLO and floods go out as one
// broadcast: every station receives each of them once either way, but fanning
// them out unicast multiplied the airtime by the number of stations and, with
// more peers than the lwIP ARP table holds (10 on BK72xx), re-ARPed every peer on
// every send (the 2026-10-25/27 storms). A lost broadcast is repaired by database
// sync, and a link survives hold/hello lost HELLOs. Only the address is learned,
// the port is the scope's, so a node sending from another socket is still
// reached. `unicast` is off for an emulated BLE segment, which stays
// broadcast-only like the radio it stands for.
class SocketLink : public Link {
 public:
  SocketLink(NetComponent *parent, uint8_t scope, uint16_t port, const char *broadcast, bool unicast)
      : parent_(parent), scope_(scope), port_(port), broadcast_(broadcast), unicast_(unicast) {}
  bool send(const std::vector<uint8_t> &datagram, NodeId to) override;
  void send_member(const std::vector<uint8_t> &frame, uint8_t member) override;
  bool receive_one() override;
  bool bounded_polling() const override { return true; }

 private:
  static constexpr uint32_t PEER_TIMEOUT_MS = 30000;  // Several HELLO intervals.
  static constexpr size_t LOW_HEAP = 24576;  // ESP32: free heap below which datagrams are dropped.
  struct Peer {
    uint32_t address{0};  // Network byte order.
    uint32_t heard{0};
  };
  bool open();
  void learn(Map<uint8_t, Peer> &table, uint8_t id, uint32_t address);
  const Peer *fresh(const Map<uint8_t, Peer> &table, uint8_t id) const;
  bool transmit(const std::vector<uint8_t> &datagram, uint32_t address);

  NetComponent *parent_;
  uint8_t scope_;
  uint16_t port_;
  const char *broadcast_;
  bool unicast_;
  uint32_t broadcast_address_{0};
  std::unique_ptr<socket::Socket> socket_;
  std::array<uint8_t, MAX_MTU> buffer_{};  // Not on the loop task's stack: receive() runs deep below it.
  Map<uint8_t, Peer> peers_, members_;  // Bounded by the node and member ID ranges.
};
#endif

#ifdef USE_NETWORK
class UdpLink : public Link {
 public:
  UdpLink(NetComponent *parent, uint8_t scope, udp::UDPComponent *udp);
  bool send(const std::vector<uint8_t> &datagram, NodeId) override {
    udp_->send_packet(datagram);
    return true;
  }

 private:
  udp::UDPComponent *udp_;
};
#endif

#ifdef USE_ESP32_BLE_TRACKER
// Non-connectable advertisements carrying one link datagram (<= 27 bytes) as
// manufacturer data. Each datagram is advertised for a short burst, giving the
// repetition an unacknowledged broadcast link needs. COMPILE-ONLY: coexistence
// with other BLE users and the radio timing have not been verified on hardware.
class BleLink : public Link, public esp32_ble_tracker::ESPBTDeviceListener {
 public:
  static constexpr uint16_t COMPANY = 0xFFFF;  // Bluetooth SIG "internal/test" identifier.
  BleLink(NetComponent *parent, uint8_t scope) : parent_(parent), scope_(scope) {}
  bool send(const std::vector<uint8_t> &datagram, NodeId to) override;
  void loop() override;
  bool parse_device(const ble_device_base::ESPBTDevice &device) override;
  void quiesce() override;

 private:
  NetComponent *parent_;
  uint8_t scope_;
  Vec<std::vector<uint8_t>> queue_;
  bool advertising_{false};
  uint32_t started_{0};
};
#endif

// The entry side of mesh members: MemberHost's platform hooks.
class MemberBridge : public MemberHostPlatform {
 public:
  explicit MemberBridge(NetComponent *parent) : parent_(parent) {}
  uint64_t now() override;
  void send(const std::vector<uint8_t> &frame) override;
  void member_value(uint8_t member, uint8_t topic, const std::string &value, uint32_t age_ms) override;
  void member_online(uint8_t member, bool online) override;

 private:
  NetComponent *parent_;
};

class NetComponent : public Component, public Platform {
 public:
  void set_node(uint8_t node) { config_.node = node; }
  void set_relay(bool relay) { config_.relay_willing = relay; }
  void set_neighbours(uint8_t neighbours) { config_.neighbours = neighbours; }
  void set_status(text_sensor::TextSensor *status) { status_ = status; }
  void set_reply(text_sensor::TextSensor *reply) { reply_ = reply; }
  void add_scope(uint8_t scope, uint8_t type, uint16_t mtu, uint8_t cost) {
    config_.scopes.push_back({scope, LinkType(type), mtu, cost});
  }
#ifdef USE_NETWORK
  void add_udp(uint8_t scope, udp::UDPComponent *udp) {
    links_.push_back({scope, std::make_unique<UdpLink>(this, scope, udp), ++link_incarnation_});
    if (!member_link_) member_link_ = links_.back().link.get();  // Members live on the first IP scope.
  }
#endif
#ifdef USE_EDGE_NET_SOCKET_LINK
  void add_ip(uint8_t scope, uint16_t port, const char *broadcast, bool unicast) {
    links_.push_back({scope, std::make_unique<SocketLink>(this, scope, port, broadcast, unicast), ++link_incarnation_});
    if (!member_link_) member_link_ = links_.back().link.get();
  }
#endif
#ifdef USE_ESP32_BLE_TRACKER
  BleLink *add_ble(uint8_t scope) {
    auto link = std::make_unique<BleLink>(this, scope);
    auto *raw = link.get();
    links_.push_back({scope, std::move(link), ++link_incarnation_});
    return raw;
  }
#endif
  void exclude(EntityBase *entity) { excluded_.push_back(entity); }
  void set_event(EntityBase *entity) { events_.push_back(entity); }
  void set_foreign(EntityBase *entity) { foreign_.push_back(entity); }
  void set_keep_lights(bool keep) { keep_lights_ = keep; }
  void set_power_on_is_write(bool write) { power_on_is_write_ = write; }
#ifdef USE_EDGE_NET_ZIGBEE
  void set_zigbee(const char *broker, uint16_t port, const char *base, const char *client, const char *user,
                  const char *password) {
    zigbee_ = std::make_unique<ZigbeeGateway>(this, broker, port, base, client, user, password);
  }
  // A Zigbee device behind zigbee2mqtt; always a foreign topic.
  void add_zigbee_device(const char *key, uint8_t kind, bool commandable, const char *device, const char *property,
                         bool invert) {
    zigbee_devices_.push_back({key, kind, commandable, device, property, invert});
  }
#endif

  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  // HA control channel. JSON, schema 2.
  void request(const std::string &payload);
  void starved() { ++sends_starved_; }  // A datagram dropped for lack of heap.
  void receive(uint8_t scope, const uint8_t *data, size_t size) {
    if (members_ && member_usable() && members_->receive(data, size)) return;
    if (node_) node_->receive(scope, data, size);
    observe_management_authority();
  }
  void local(uint8_t topic, const std::string &value, uint32_t age_ms = 0) {
    if (node_) node_->set_local(topic, value, age_ms);
  }

  // Platform
  uint64_t now() override;
  bool send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) override;
  void command(uint8_t topic, const std::string &value) override;
  void mesh_quiesced() override;
  RxObservation take_rx_observation(uint8_t scope) override;
  bool mesh_usable() const { return node_ && node_->mesh_usable(); }
  bool member_usable() const { return mesh_usable() && (node_->roles() & ROLE_GATEWAY); }

 protected:
  friend class MemberBridge;
  enum class Type : uint8_t { BINARY_SENSOR, SWITCH, LIGHT, SENSOR, TEXT_SENSOR, ZIGBEE, MEMBER };
  struct Source {
    uint8_t topic;
    Type type;
    EntityBase *entity;  // nullptr for Zigbee devices.
    std::string name;
  };
  struct ScopeLink {
    uint8_t scope;
    std::unique_ptr<Link> link;
    uint64_t incarnation{0};
    RxObservation rx{};
  };
  // A member HA assigned to this entry, and its topics' mesh keys (the HA
  // entity IDs), in the member's topic order.
  struct Member {
    MemberRecord record;
    Vec<std::pair<std::string, bool>> topics;  // key, commandable
    // Roaming: the member's own mesh address, which rules name it by; 0 for a
    // member only this entry serves (rules then name the entry's topics).
    NodeId address{0};
    uint8_t base{0}, exported{0};  // Its first topic here, and how many fit (derived).
  };
  struct MemberTopic {
    uint8_t topic, member, index;
    std::string value;  // Last reported, re-seeded when the node restarts.
  };
  struct ZigbeeDevice {
    std::string key;
    uint8_t kind;
    bool commandable;
    std::string device, property;
    bool invert;
  };
  static bool listed(const Vec<EntityBase *> &list, const EntityBase *entity) {
    for (auto *e : list) if (e == entity) return true;
    return false;
  }
  bool add_source(Type type, EntityBase *entity, const char *domain, bool commandable);
  void collect_topics();
  void watch(const Source &source);
  void seed(const Source &source);
  void report(uint32_t request = 0, const char *result = "ok", const JsonText *client = nullptr);
  void acknowledge(uint32_t request, const char *result = "ok");
  void publish_compact(const char *payload);
  const char *apply_mutation(const FlatJson &root, const JsonText &op, const JsonText *client);
  struct MutationReceipt {
    uint64_t completed_at{0};
    uint32_t request{0};
    char session[17]{}, client[33]{};
    Digest digest{};
    char ack[256]{};  // Empty while the request is executing.
  };
  std::array<MutationReceipt, 4> receipts_{};
  const JsonText *compact_client_{nullptr};  // Set only during formatting, before any SDK callback.
  char compact_reply_[256]{};  // Formatting scratch, copied before any SDK callback.
  bool load_members();
  bool save_members(const Vec<Member> &members);
  void add_member_topics();
  void announce_members();
  bool start_node();
  static bool powered_on();
  void rotate_management_session();
  void clear_staged();
  void observe_management_authority();
  void service_rx();
  const char *member_request(const FlatJson &root);

  NodeConfig config_;
  Vec<ScopeLink> links_;
  uint64_t link_incarnation_{0};  // Adapter-local transport lifetime, not peer authority.
  size_t rx_cursor_{0};  // Next link visit, retained across component passes.
  Vec<Source> sources_;
  Vec<EntityBase *> excluded_, events_, foreign_;
  bool keep_lights_{true};
  bool power_on_is_write_{false};
  Vec<ZigbeeDevice> zigbee_devices_;
  Vec<std::string> skipped_;  // Keys not exported (invalid, or over MAX_TOPICS).
#if defined(USE_ESP32)
  NvsStore store_;
#elif defined(USE_LIBRETINY)
  FdbStore store_;
#else
  FileStore store_;
#endif
#ifdef USE_EDGE_NET_ZIGBEE
  std::unique_ptr<ZigbeeGateway> zigbee_;
#endif
  std::unique_ptr<Crypto> crypto_;
  std::unique_ptr<Node> node_;
  MemberBridge member_bridge_{this};
  std::unique_ptr<MemberHost> members_;
  Vec<Member> member_list_;
  // RAM absence/equality is authoritative only after a complete load or a
  // confirmed save; a failed write can have committed. Independent of Node
  // identity/authority so authenticated API/OTA recovery remains available.
  bool member_store_trusted_{false};
  Vec<MemberTopic> member_topics_;
  size_t own_topics_{0}, own_sources_{0};  // Before member topics.
  Link *member_link_{nullptr};
  text_sensor::TextSensor *status_{nullptr}, *reply_{nullptr};
  uint32_t last_millis_{0};
  uint64_t high_{0};
  // The status is several KB; resend it only on change (counters aside) or once a
  // minute, so it never fills the API send buffer of small devices.
  uint32_t last_report_{0}, last_publish_{0}, published_hash_{0}, reports_skipped_{0}, sends_starved_{0};
  size_t report_size_{1024};  // The last status size, reserved up front so it is built in one allocation.
  // Opaque management/control-context incarnation, not an ENI2/mesh boot counter.
  std::string session_;
  bool management_usable_{false}, management_report_pending_{false};
  // Staged bundle transfer.
  std::vector<uint8_t> staged_;
  uint32_t staged_size_{0};
  Digest staged_digest_{};
  char staged_client_[33]{};
  char staged_session_[17]{};
  uint64_t staged_at_ms_{0};
};
}  // namespace esphome::edge_net
#endif  // USE_EDGE_NET_MEMBER
