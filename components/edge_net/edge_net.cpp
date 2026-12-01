#include "esphome/core/defines.h"
#ifndef USE_EDGE_NET_MEMBER
#include "edge_net.h"
#include "esphome/core/application.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"
#include "esphome/components/edge_net_core/net_crypto_sodium.h"
#ifdef USE_EDGE_NET_SOCKET_LINK
#include "esphome/components/network/util.h"
#endif
#ifdef USE_ESP32
#include <esp_system.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <esp_attr.h>
#include <esp_heap_caps.h>
#endif
#ifdef EDGE_NET_PANIC_CAPTURE
#include <esp32-hal.h>
#endif
#ifdef USE_LIBRETINY
#include <FreeRTOS.h>
#include <task.h>
#endif
#ifdef USE_ESP32_BLE_TRACKER
#include <esp_gap_ble_api.h>
#endif
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace esphome::edge_net {
static const char *const TAG = "edge_net";

bool random_bytes_for_net(uint8_t *out, size_t size) { return random_bytes(out, size); }

namespace {
// Hash of the payload without the volatile spans, which change on every report.
uint32_t fnv1a(const std::string &text, const Vec<std::pair<size_t, size_t>> &skip) {
  uint32_t hash = 2166136261u;
  size_t next = 0;
  for (size_t i = 0; i < text.size(); ++i) {
    while (next < skip.size() && i >= skip[next].second) ++next;
    if (next < skip.size() && i >= skip[next].first) continue;
    hash = (hash ^ uint8_t(text[i])) * 16777619u;
  }
  return hash;
}
#ifdef EDGE_NET_PANIC_CAPTURE
// The last panic, kept across the software reset in RTC memory and reported once in the status.
constexpr uint32_t PANIC_MAGIC = 0xED6E7A1C;
constexpr size_t PANIC_DEPTH = 16;
struct PanicRecord {
  uint32_t magic, core, pc, length;
  uint32_t backtrace[PANIC_DEPTH];
};
RTC_NOINIT_ATTR PanicRecord panic_record;
PanicRecord last_panic{};
void IRAM_ATTR capture_panic(arduino_panic_info_t *info, void *) {
  panic_record.core = info->core;
  panic_record.pc = uint32_t(info->pc);
  panic_record.length = info->backtrace_len < PANIC_DEPTH ? info->backtrace_len : PANIC_DEPTH;
  for (size_t i = 0; i < panic_record.length; ++i) panic_record.backtrace[i] = info->backtrace[i];
  panic_record.magic = PANIC_MAGIC;
}
#endif
int nibble(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  return -1;
}
bool unhex(const JsonText &value, std::vector<uint8_t> &out, size_t maximum) {
  if (value.size() % 2 || value.size() / 2 > maximum) return false;
  out.resize(value.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) {
    int hi = nibble(value[i * 2]), lo = nibble(value[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = uint8_t(hi << 4 | lo);
  }
  return true;
}
template<typename T> std::string hex(const T &value) {
  const char *alphabet = "0123456789abcdef";
  std::string out;
  out.reserve(value.size() * 2);
  for (auto byte : value) { out.push_back(alphabet[byte >> 4]); out.push_back(alphabet[byte & 15]); }
  return out;
}
const char *link_name(LinkType type) {
  switch (type) {
    case LinkType::BLE: return "ble";
    case LinkType::IEEE802154: return "ieee802154";
    default: return "ip";
  }
}
}  // namespace

#ifdef USE_NETWORK
UdpLink::UdpLink(NetComponent *parent, uint8_t scope, udp::UDPComponent *udp) : udp_(udp) {
  udp->add_listener([parent, scope](std::span<const uint8_t> packet) { parent->receive(scope, packet.data(), packet.size()); });
}
#endif

#ifdef USE_EDGE_NET_SOCKET_LINK
bool SocketLink::open() {
  if (!network::is_connected()) return false;
  // Loop-monitored: on ESP32 and LibreTiny a datagram wakes the main loop at
  // once instead of waiting out its interval (~16 ms per hop otherwise).
  socket_ = socket::socket_loop_monitored(AF_INET, SOCK_DGRAM, IPPROTO_IP);
  if (!socket_) return false;
  int enable = 1;
  socket_->setsockopt(SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
  socket_->setsockopt(SOL_SOCKET, SO_BROADCAST, &enable, sizeof(enable));
  struct sockaddr_in local {};
  local.sin_family = AF_INET;
  local.sin_port = htons(port_);
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  struct sockaddr_in broadcast {};
  if (socket_->bind(reinterpret_cast<struct sockaddr *>(&local), sizeof(local)) != 0 ||
      socket_->setblocking(false) != 0 ||
      socket::set_sockaddr(reinterpret_cast<struct sockaddr *>(&broadcast), sizeof(broadcast), broadcast_, port_) !=
          sizeof(broadcast)) {
    ESP_LOGW(TAG, "scope %u: UDP port %u unavailable", scope_, port_);
    socket_.reset();
    return false;
  }
  broadcast_address_ = broadcast.sin_addr.s_addr;
  return true;
}

void SocketLink::learn(Map<uint8_t, Peer> &table, uint8_t id, uint32_t address) {
  auto &peer = table[id];
  peer.address = address;
  peer.heard = millis();
}

const SocketLink::Peer *SocketLink::fresh(const Map<uint8_t, Peer> &table, uint8_t id) const {
  auto found = table.find(id);
  if (found == table.end() || millis() - found->second.heard > PEER_TIMEOUT_MS) return nullptr;
  return &found->second;
}

void SocketLink::transmit(const std::vector<uint8_t> &datagram, uint32_t address) {
#ifdef USE_ESP32
  // Unlike TCP, nothing bounds UDP: while the radio is busy (BLE scanning, retries)
  // each datagram holds a heap buffer in the Wi-Fi queue. Below this the node drops
  // its own traffic, which the mesh retransmits, instead of exhausting the heap.
  if (heap_caps_get_free_size(MALLOC_CAP_8BIT) < LOW_HEAP) return parent_->starved();
#endif
  struct sockaddr_in to {};
  to.sin_family = AF_INET;
  to.sin_port = htons(port_);
  to.sin_addr.s_addr = address;
  socket_->sendto(datagram.data(), datagram.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
}

bool SocketLink::send(const std::vector<uint8_t> &datagram, NodeId to) {
  if (!socket_) return false;
  // Only traffic for one neighbour (sync, a routed next hop) goes unicast. A flood
  // or HELLO is one broadcast: unicast to each of ~20 stations on one AP cost every
  // LSA ~20x the airtime, and more peers than the lwIP ARP table (10 on BK72xx)
  // re-ARPed on every send. That fed the 2026-10-25/27 storms. A lost broadcast is
  // repaired by sync, and a link survives `hold` / `hello` lost HELLOs.
  if (unicast_ && to != LINK_DISCOVERY && to != BROADCAST) {
    if (auto *peer = fresh(peers_, to)) return transmit(datagram, peer->address), true;
  }
  transmit(datagram, broadcast_address_);
  return true;
}

void SocketLink::send_member(const std::vector<uint8_t> &frame, uint8_t member) {
  if (!socket_) return;
  auto *peer = unicast_ ? fresh(members_, member) : nullptr;
  transmit(frame, peer ? peer->address : broadcast_address_);
}

bool SocketLink::receive_one() {
  if (!socket_ && !open()) return false;
  auto &buffer = buffer_;
  struct sockaddr_in from {};
  socklen_t length = sizeof(from);
  auto size = socket_->recvfrom(buffer.data(), buffer.size(), reinterpret_cast<struct sockaddr *>(&from), &length);
  if (size < 0) return false;
  if (size >= 5 && from.sin_family == AF_INET) {
    // Mesh datagram "NL" scope sender; member frame "EM" version type member:
    // only a member's own HELLO and STATE say where that member is.
    if (buffer[0] == 'N' && buffer[1] == 'L' && buffer[2] == scope_ && valid_node(buffer[3]))
      learn(peers_, buffer[3], from.sin_addr.s_addr);
    else if (buffer[0] == 'E' && buffer[1] == 'M' &&
             (buffer[3] == uint8_t(MemberType::HELLO) || buffer[3] == uint8_t(MemberType::STATE)))
      learn(members_, buffer[4], from.sin_addr.s_addr);
  }
  parent_->receive(scope_, buffer.data(), size_t(size));
  return true;
}
#endif

#ifdef USE_ESP32_BLE_TRACKER
bool BleLink::send(const std::vector<uint8_t> &datagram, NodeId) {
  if (!parent_->mesh_usable() || datagram.size() > MIN_MTU || queue_.size() >= 64) return false;
  queue_.push_back(datagram);
  return true;
}
void BleLink::quiesce() {
  queue_.clear();
  if (advertising_) esp_ble_gap_stop_advertising();
  advertising_ = false;
}
void BleLink::loop() {
  if (!parent_->mesh_usable()) { quiesce(); return; }
  auto now = millis();
  if (advertising_ && now - started_ < 60) return;
  if (advertising_) { esp_ble_gap_stop_advertising(); advertising_ = false; }
  if (queue_.empty()) return;
  auto &datagram = queue_.front();
  // AD structure: length, 0xFF manufacturer data, company ID (LE), datagram.
  std::array<uint8_t, 31> adv{};
  adv[0] = uint8_t(3 + datagram.size()); adv[1] = 0xFF; adv[2] = COMPANY & 0xFF; adv[3] = COMPANY >> 8;
  std::copy(datagram.begin(), datagram.end(), adv.begin() + 4);
  esp_ble_adv_params_t params{};
  params.adv_int_min = 0x20; params.adv_int_max = 0x30;  // 20-30 ms
  params.adv_type = ADV_TYPE_NONCONN_IND;
  params.own_addr_type = BLE_ADDR_TYPE_PUBLIC;
  params.channel_map = ADV_CHNL_ALL;
  params.adv_filter_policy = ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY;
  if (esp_ble_gap_config_adv_data_raw(adv.data(), 4 + datagram.size()) == ESP_OK &&
      esp_ble_gap_start_advertising(&params) == ESP_OK) {
    advertising_ = true;
    started_ = now;
  }
  queue_.erase(queue_.begin());
}
bool BleLink::parse_device(const ble_device_base::ESPBTDevice &device) {
  for (auto &data : device.get_manufacturer_datas()) {
    if (!(data.uuid == ble_device_base::ESPBTUUID::from_uint16(COMPANY)) || data.data.empty()) continue;
    parent_->receive(scope_, data.data.data(), data.data.size());
  }
  return false;
}
#endif


namespace {
const char *type_domain(uint8_t type) {
  static const char *const DOMAINS[] = {"binary_sensor", "switch", "light", "sensor", "text_sensor", "zigbee",
                                        "member"};
  return DOMAINS[type];
}
#ifdef USE_LIGHT
class LightWatch : public light::LightRemoteValuesListener {
 public:
  LightWatch(NetComponent *parent, uint8_t topic, light::LightState *light) : parent_(parent), topic_(topic), light_(light) {}
  void on_light_remote_values_update() override { parent_->local(topic_, light_->remote_values.is_on() ? "on" : "off"); }

 private:
  NetComponent *parent_;
  uint8_t topic_;
  light::LightState *light_;
};
#endif
#ifdef USE_SENSOR
std::string sensor_value(sensor::Sensor *source, float value) {
  if (std::isnan(value)) return "unknown";
  char text[MAX_VALUE + 1];
  std::snprintf(text, sizeof(text), "%.*f", std::max<int>(0, source->get_accuracy_decimals()), value);
  return text;
}
#endif
}  // namespace

// One topic per exported entity, keyed "<domain>.<object_id>" like the default
// HA entity ID; HA maps its own entity IDs to these keys through the ESPHome
// device registry, so renaming an entity in HA does not break the mapping.
bool NetComponent::add_source(Type type, EntityBase *entity, const char *domain, bool commandable) {
  if (entity->is_internal() || listed(excluded_, entity) || entity == status_ || entity == reply_) return false;
  std::array<char, OBJECT_ID_MAX_LEN> buffer{};
  auto object_id = entity->get_object_id_to(buffer);
  std::string key = std::string(domain) + "." + std::string(object_id.c_str(), object_id.size());
  bool event = listed(events_, entity);
  if (event && type != Type::BINARY_SENSOR && type != Type::TEXT_SENSOR) {
    ESP_LOGW(TAG, "%s: only binary and text sensors can be event topics", key.c_str());
    event = false;
  }
  if (!valid_key(key) || config_.topics.size() >= MAX_TOPICS) {
    skipped_.push_back(key);
    return false;
  }
  uint8_t id = uint8_t(config_.topics.size() + 1);
  TopicConfig topic;
  topic.id = id; topic.kind = event ? TopicKind::EVENT : TopicKind::STATE;
  topic.readable = true; topic.commandable = commandable && !event; topic.entity = key;
  topic.foreign = listed(foreign_, entity);
  topic.keep = keep_lights_ && type == Type::LIGHT && topic.commandable;
  config_.topics.push_back(topic);
  sources_.push_back({id, type, entity, std::string(entity->get_name().c_str(), entity->get_name().size())});
  return true;
}

void NetComponent::collect_topics() {
  // Gateway devices first: they are configured explicitly and never dropped
  // in favour of an automatically exported entity.
#ifdef USE_EDGE_NET_ZIGBEE
  for (auto &d : zigbee_devices_) {
    if (config_.topics.size() >= MAX_TOPICS || !valid_key(d.key)) { skipped_.push_back(d.key); continue; }
    uint8_t id = uint8_t(config_.topics.size() + 1);
    bool event = TopicKind(d.kind) == TopicKind::EVENT;
    config_.topics.push_back({id, TopicKind(d.kind), true, d.commandable && !event, d.key, true});
    sources_.push_back({id, Type::ZIGBEE, nullptr, d.key});
    zigbee_->add(id, event, d.commandable && !event, d.device, d.property, d.invert);
  }
#endif
  // Registration order is the YAML order, which is stable across reboots of
  // one firmware; HA re-reads the mapping from the status after each update.
#ifdef USE_BINARY_SENSOR
  for (auto *e : App.get_binary_sensors()) add_source(Type::BINARY_SENSOR, e, "binary_sensor", false);
#endif
#ifdef USE_SWITCH
  for (auto *e : App.get_switches()) add_source(Type::SWITCH, e, "switch", true);
#endif
#ifdef USE_LIGHT
  for (auto *e : App.get_lights()) add_source(Type::LIGHT, e, "light", true);
#endif
#ifdef USE_SENSOR
  for (auto *e : App.get_sensors()) add_source(Type::SENSOR, e, "sensor", false);
#endif
  for (auto *e : App.get_text_sensors()) add_source(Type::TEXT_SENSOR, e, "text_sensor", false);
}

void NetComponent::watch(const Source &s) {
  uint8_t topic = s.topic;
  switch (s.type) {
#ifdef USE_BINARY_SENSOR
    case Type::BINARY_SENSOR: {
      bool event = listed(events_, s.entity);
      // The full callback also fires for the first state after boot, which plain
      // state callbacks skip (trigger_on_initial_state defaults to false).
      static_cast<binary_sensor::BinarySensor *>(s.entity)->add_full_state_callback(
          [this, topic, event](optional<bool> previous, optional<bool> current) {
            if (!current.has_value()) return;
            if (!event) local(topic, *current ? "on" : "off");
            else if (*current && !previous.value_or(false)) local(topic, "on");  // Each rising edge is one occurrence.
          });
      break;
    }
#endif
#ifdef USE_SWITCH
    case Type::SWITCH:
      static_cast<switch_::Switch *>(s.entity)->add_on_state_callback(
          [this, topic](bool state) { local(topic, state ? "on" : "off"); });
      break;
#endif
#ifdef USE_LIGHT
    case Type::LIGHT: {
      auto *light = static_cast<light::LightState *>(s.entity);
      light->add_remote_values_listener(new LightWatch(this, topic, light));  // Lives as long as the firmware.
      break;
    }
#endif
#ifdef USE_SENSOR
    case Type::SENSOR: {
      auto *sensor = static_cast<sensor::Sensor *>(s.entity);
      sensor->add_on_state_callback([this, topic, sensor](float value) { local(topic, sensor_value(sensor, value)); });
      break;
    }
#endif
    case Type::TEXT_SENSOR:
      static_cast<text_sensor::TextSensor *>(s.entity)->add_on_state_callback([this, topic](const std::string &value) {
        if (value.size() <= MAX_VALUE) local(topic, value);
      });
      break;
    default:
      break;
  }
}

// Current states, so they are published as soon as a rule subscribes. Event
// topics have no current state.
void NetComponent::seed(const Source &s) {
  if (listed(events_, s.entity)) return;
  switch (s.type) {
#ifdef USE_BINARY_SENSOR
    case Type::BINARY_SENSOR: {
      auto *e = static_cast<binary_sensor::BinarySensor *>(s.entity);
      if (e->has_state()) node_->set_local(s.topic, e->state ? "on" : "off");
      break;
    }
#endif
#ifdef USE_SWITCH
    case Type::SWITCH: node_->set_local(s.topic, static_cast<switch_::Switch *>(s.entity)->state ? "on" : "off"); break;
#endif
#ifdef USE_LIGHT
    case Type::LIGHT:
      node_->set_local(s.topic, static_cast<light::LightState *>(s.entity)->remote_values.is_on() ? "on" : "off");
      break;
#endif
#ifdef USE_SENSOR
    case Type::SENSOR: {
      auto *e = static_cast<sensor::Sensor *>(s.entity);
      if (e->has_state()) node_->set_local(s.topic, sensor_value(e, e->state));
      break;
    }
#endif
    case Type::TEXT_SENSOR: {
      auto *e = static_cast<text_sensor::TextSensor *>(s.entity);
      if (e->has_state() && e->state.size() <= MAX_VALUE) node_->set_local(s.topic, e->state);
      break;
    }
    default:
      break;
  }
}

bool NetComponent::start_node() {
  // A fresh node (new boot counter): used at setup and when HA changes the
  // members this entry serves, since that changes its topic table.
  bool replacing = bool(node_);
  if (replacing) mesh_quiesced();
  management_usable_ = false;  // Boot callbacks do not represent repeated transitions.
  node_ = std::make_unique<Node>(*this, store_, *crypto_);
  if (!node_->configure(config_)) {
    node_.reset();
    if (replacing) rotate_management_session();
    return false;
  }
  node_->set_power_on(power_on_is_write_ && !replacing && powered_on());
  node_->boot();
  if (replacing) rotate_management_session();
  management_usable_ = mesh_usable();
  if (node_->fault()) ESP_LOGE(TAG, "Mesh node fault: %s", node_->fault_reason().c_str());
  for (auto &s : sources_) seed(s);
  for (auto &t : member_topics_) if (!t.value.empty()) node_->set_local(t.topic, t.value);
  return true;
}

// This boot followed the supply being switched on (or sagging, as a wall
// switch's contact can), not a crash, watchdog or update restart.
bool NetComponent::powered_on() {
#if defined(USE_ESP32)
  auto reason = esp_reset_reason();
  return reason == ESP_RST_POWERON || reason == ESP_RST_BROWNOUT;
#elif defined(USE_LIBRETINY)
  auto reason = lt_get_reboot_reason();
  return reason == REBOOT_REASON_POWER || reason == REBOOT_REASON_BROWNOUT;
#else
  return false;
#endif
}

// ------------------------------------------------------------ members --
// Record "members": [MEMBERS_V2] count, then per member: id, generation(2),
// key(32), [address,] topic count, and per topic: commandable(1), key length(1),
// key. The first record had no version byte and no address (a count is at most
// MAX_MEMBERS, so the version byte cannot be mistaken for one).
static_assert(MAX_HOSTED == MAX_MEMBERS && MAX_HOSTED_TOPICS == MAX_MEMBER_TOPICS, "LSA hosted limits");
static const uint8_t MEMBERS_V2 = 0x82;
bool NetComponent::load_members() {
  member_store_trusted_ = false;
  std::vector<uint8_t> record;
  auto read = store_.read("members", record);
  // Older target stores deleted the key; FileStore retained a zero-byte file.
  // Both are intentional empty snapshots, not malformed nonempty records.
  if (read == StoreRead::MISSING || (read == StoreRead::OK && record.empty())) {
    member_list_.clear();
    member_store_trusted_ = true;
    return true;
  }
  if (read != StoreRead::OK) return false;
  Reader r(record.data(), record.size());
  Vec<Member> list;
  bool v2 = !record.empty() && record[0] == MEMBERS_V2;
  if (v2) r.u8();
  uint8_t count = r.u8();
  if (!r.good() || count > MAX_MEMBERS) return false;
  for (uint8_t i = 0; i < count; ++i) {
    Member m;
    m.record.member = r.u8(); m.record.generation = r.u16(); m.record.key = r.bytes<32>();
    if (v2) m.address = r.u8();
    uint8_t topics = r.u8();
    if (!r.good() || !m.record.member || !m.record.generation || !topics || topics > MAX_MEMBER_TOPICS ||
        (m.address && !valid_node(m.address)))
      return false;
    m.record.roam = m.address != 0;
    for (uint8_t t = 0; t < topics; ++t) {
      bool commandable = r.u8() != 0;
      auto key = r.text(MAX_KEY);
      if (!r.good() || !valid_key(key)) return false;
      m.topics.push_back({key, commandable});
    }
    m.record.topics = topics;
    list.push_back(std::move(m));
  }
  if (!r.complete()) return false;
  member_list_ = std::move(list);
  member_store_trusted_ = true;
  return true;
}

bool NetComponent::save_members(const Vec<Member> &list) {
  std::vector<uint8_t> record;
  Writer w(record);
  w.u8(MEMBERS_V2);
  w.u8(uint8_t(list.size()));
  for (auto &m : list) {
    w.u8(m.record.member); w.u16(m.record.generation); w.bytes(m.record.key); w.u8(m.address);
    w.u8(uint8_t(m.topics.size()));
    for (auto &t : m.topics) { w.u8(t.second ? 1 : 0); w.text(t.first, MAX_KEY); }
  }
  if (!w.good()) return false;
  // Save even the empty list as MEMBERS_V2/count=0; legacy deleted/zero-byte
  // records remain readable. A false return may follow a committed replacement.
  // Until a trusted startup load, old RAM equality/absence proves nothing.
  member_store_trusted_ = store_.write("members", record);
  return member_store_trusted_;
}

void NetComponent::add_member_topics() {
  config_.topics.resize(own_topics_);
  sources_.resize(own_sources_);
  Vec<MemberTopic> previous = std::move(member_topics_);
  member_topics_.clear();
  Vec<MemberRecord> records;
  for (auto &m : member_list_) {
    records.push_back(m.record);
    m.base = uint8_t(config_.topics.size() + 1);
    m.exported = 0;
    for (size_t i = 0; i < m.topics.size() && config_.topics.size() < MAX_TOPICS; ++i, ++m.exported) {
      uint8_t id = uint8_t(config_.topics.size() + 1);
      config_.topics.push_back({id, TopicKind::STATE, true, m.topics[i].second, m.topics[i].first, true});
      sources_.push_back({id, Type::MEMBER, nullptr, m.topics[i].first});
      MemberTopic topic{id, m.record.member, uint8_t(i + 1), ""};
      for (auto &old : previous)
        if (old.member == topic.member && old.index == topic.index) topic.value = old.value;
      member_topics_.push_back(std::move(topic));
    }
  }
  members_->set_members(records);
}

// A roaming member is announced (LSA hosted) by every entry carrying its
// session now; the mesh resolves the member's address to the lowest-ID one.
void NetComponent::announce_members() {
  Vec<Hosted> hosted;
  for (auto &m : member_list_)
    if (m.address && m.exported && members_->serving(m.record.member)) hosted.push_back({m.address, m.base, m.exported});
  node_->set_hosted(std::move(hosted));
}

// op "member": add or replace one member (generation 0 removes it). Persisted
// before the node restarts with the new topic table and before the reply.
const char *NetComponent::member_request(const FlatJson &root) {
  uint32_t id, generation, address = 0;
  if (!root.number("member", id) || !root.number("generation", generation)) return "invalid";
  if (!id || id > 255 || generation > 0xFFFF) return "invalid";
  // Do not overwrite unread unrelated credentials or acknowledge a no-op on
  // an uncertain snapshot. Recovery is a normal trusted startup, not reload
  // from a management request (which could silently restore old credentials).
  if (!member_store_trusted_) return "failed";
  // Optional: the member's mesh address (it then roams), never this node's own.
  if (root.number("address", address) && (!valid_node(NodeId(address)) || address > 255 || address == config_.node))
    return "invalid";
  Vec<Member> next;
  for (auto &m : member_list_) if (m.record.member != id) next.push_back(m);
  if (generation) {
    Member m;
    m.record.member = uint8_t(id); m.record.generation = uint16_t(generation);
    m.address = NodeId(address);
    m.record.roam = address != 0;
    std::vector<uint8_t> key;
    auto *hex_key = root.text("key");
    if (!hex_key || !unhex(*hex_key, key, 32) || key.size() != 32) return "invalid";
    std::copy(key.begin(), key.end(), m.record.key.begin());
    // "<commandable 0/1><key>,...", e.g. "1switch.relay,0binary_sensor.button".
    auto *topics = root.text("topics");
    if (!topics || topics->empty()) return "invalid";
    for (size_t start = 0; start <= topics->size();) {
      size_t end = std::min(topics->find(',', start), topics->size());
      if (end - start < 2 || m.topics.size() >= MAX_MEMBER_TOPICS) return "invalid";
      char flag = (*topics)[start];
      if (flag != '0' && flag != '1') return "invalid";
      m.topics.push_back({std::string(topics->data() + start + 1, end - start - 1), flag == '1'});
      start = end + 1;
    }
    m.record.topics = uint8_t(m.topics.size());
    for (auto &old : member_list_)
      if (old.record.member == id && old.record.generation == m.record.generation && old.record.key == m.record.key &&
          old.topics == m.topics && old.address == m.address)
        return "duplicate";
    if (next.size() >= MAX_MEMBERS) return "full";
    next.push_back(std::move(m));
  } else if (next.size() == member_list_.size()) {
    return "duplicate";
  }
  // Member keys are unique mesh keys, distinct from this node's own topics.
  Vec<std::string> keys;
  for (size_t i = 0; i < own_topics_; ++i) keys.push_back(config_.topics[i].entity);
  for (auto &m : next)
    for (auto &t : m.topics) {
      if (!valid_key(t.first) || std::find(keys.begin(), keys.end(), t.first) != keys.end()) return "invalid";
      keys.push_back(t.first);
    }
  if (keys.size() > MAX_TOPICS) return "full";
  if (!save_members(next)) return "failed";
  member_list_ = std::move(next);
  add_member_topics();
  if (!start_node()) {
    mark_failed();
    return "failed";
  }
  return "ok";
}

uint64_t MemberBridge::now() { return parent_->now(); }
void MemberBridge::send(const std::vector<uint8_t> &frame) {
  // Byte 4 of a member frame is the member.
  if (parent_->member_usable() && parent_->member_link_ && frame.size() > 4)
    parent_->member_link_->send_member(frame, frame[4]);
}
void MemberBridge::member_value(uint8_t member, uint8_t index, const std::string &value, uint32_t age_ms) {
  if (!parent_->member_usable()) return;
  for (auto &t : parent_->member_topics_) {
    if (t.member != member || t.index != index) continue;
    t.value = value;
    parent_->local(t.topic, value, age_ms);
  }
}
// A silent member's entities are unavailable, as HA shows them.
void MemberBridge::member_online(uint8_t member, bool online) {
  for (auto &t : parent_->member_topics_) {
    if (t.member != member) continue;
    if (online) {
      // Back (or booted): its first report is reconciled with the desired state.
      if (parent_->node_) parent_->node_->resync(t.topic);
      continue;
    }
    t.value = "unavailable";
    parent_->local(t.topic, t.value);
  }
}

void NetComponent::setup() {
#ifdef EDGE_NET_PANIC_CAPTURE
  if (panic_record.magic == PANIC_MAGIC && panic_record.length <= PANIC_DEPTH) last_panic = panic_record;
  panic_record.magic = 0;
  set_arduino_panic_handler(capture_panic, nullptr);
#endif
  rotate_management_session();
  crypto_ = std::make_unique<SodiumCrypto>();
#if defined(USE_HOST)
  const char *directory = std::getenv("ESPHOME_PREFDIR");
  if (directory && *directory) store_.set_directory(directory);
#endif
  if (api::global_api_server) api::global_api_server->register_user_service(new RequestAction<NetComponent>(this));
  collect_topics();
  own_topics_ = config_.topics.size();
  own_sources_ = sources_.size();
  members_ = std::make_unique<MemberHost>(member_bridge_, *crypto_);
  if (!load_members()) ESP_LOGE(TAG, "Member record unreadable; serving no members");
  add_member_topics();
  for (auto &s : sources_) watch(s);
  if (!start_node()) {
    ESP_LOGE(TAG, "Invalid mesh configuration");
    mark_failed();
    return;
  }
  report();
}

void NetComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "Edge net: node %u, %u scopes, %u topics", unsigned(node_ ? node_->id() : config_.node),
                unsigned(config_.scopes.size()), unsigned(config_.topics.size()));
  for (auto &t : config_.topics)
    ESP_LOGCONFIG(TAG, "  topic %u: %s%s%s", t.id, t.entity.c_str(), t.commandable ? " (commandable)" : "",
                  t.foreign ? " (foreign)" : "");
  for (auto &key : skipped_) ESP_LOGW(TAG, "  not exported: %s", key.c_str());
}

void NetComponent::rotate_management_session() {
  char session[17];
  std::snprintf(session, sizeof(session), "%08x%08x", unsigned(random_uint32()), unsigned(random_uint32()));
  session_ = session;
  management_report_pending_ = true;
}
void NetComponent::observe_management_authority() {
  bool usable = mesh_usable();
  if (management_usable_ && !usable) rotate_management_session();
  management_usable_ = usable;
}
void NetComponent::mesh_quiesced() {
  observe_management_authority();
  if (members_) members_->set_entry(0);
  for (auto &l : links_) { l.link->quiesce(); l.rx = {}; }
#ifdef USE_EDGE_NET_ZIGBEE
  if (zigbee_) zigbee_->quiesce();
#endif
  staged_.clear(); staged_size_ = 0; staged_digest_ = {};
}
RxObservation NetComponent::take_rx_observation(uint8_t scope) {
  for (auto &l : links_) if (l.scope == scope) {
    const auto rx = l.rx;
    l.rx = {};  // Never reuse a pass after a core turn or scope disappearance.
    return rx;
  }
  return {};
}
void NetComponent::service_rx() {
  // Initial engineering quantum shared by ALL socket scopes, not per link.
  // The elapsed limit is cooperative: one synchronous handler can exceed it.
  constexpr size_t MAX_RX = 4;
  constexpr uint32_t RX_MS = 4;
  const uint32_t started = millis();
  size_t consumed = 0, empty = 0;
  for (auto &l : links_) l.rx = {l.incarnation, 0, l.link->bounded_polling(), false};
  if (links_.empty()) { rx_cursor_ = 0; return; }
  while (!links_.empty() && consumed < MAX_RX && uint32_t(millis() - started) < RX_MS) {
    rx_cursor_ %= links_.size();
    const size_t visit = rx_cursor_;
    rx_cursor_ = (rx_cursor_ + 1) % links_.size();  // Advance even on no work.
    if (links_[visit].link->receive_one()) {
      ++consumed;
      ++links_[visit].rx.consumed;
      links_[visit].rx.visited_negative = false;
      empty = 0;
    } else {
      links_[visit].rx.visited_negative = true;  // Error/empty/open failure: NOT known empty.
      if (++empty >= links_.size()) break;  // Complete negative sweep, unchanged service policy.
    }
  }
}
void NetComponent::loop() {
  if (!mesh_usable()) mesh_quiesced();
  for (auto &l : links_) l.link->loop();
  service_rx();
#ifdef USE_EDGE_NET_ZIGBEE
  if (zigbee_) zigbee_->loop();
#endif
  if (!node_) return;
  node_->loop();
  // Members address this entry by its certified node ID.
  members_->set_entry(member_usable() ? node_->id() : 0);
  if (member_usable()) { members_->loop(); announce_members(); }
  observe_management_authority();
  if (management_report_pending_ || millis() - last_report_ > 5000) report();
}

uint64_t NetComponent::now() {
  uint32_t value = millis();
  if (value < last_millis_) high_ += uint64_t(1) << 32;  // 49-day wrap.
  last_millis_ = value;
  return high_ | value;
}
bool NetComponent::send(uint8_t scope, const std::vector<uint8_t> &datagram, NodeId to) {
  if (!mesh_usable()) return false;
  for (auto &l : links_) if (l.scope == scope) return l.link->send(datagram, to);
  return false;
}
void NetComponent::command(uint8_t topic, const std::string &value) {
  // Last controlled submission boundary, including direct and mapped member topics.
  if (!node_ || !node_->command_allowed(topic)) return;
#ifdef USE_EDGE_NET_ZIGBEE
  if (zigbee_ && zigbee_->command(topic, value)) return;
#endif
  for (auto &t : member_topics_)
    if (t.topic == topic) { members_->command(t.member, t.index, value); return; }
  bool on;
  uint8_t pct;
  if (!parse_command(value, on, pct)) return;
  for (auto &s : sources_) {
    if (s.topic != topic) continue;
#ifdef USE_SWITCH
    if (s.type == Type::SWITCH && !pct) { auto *e = static_cast<switch_::Switch *>(s.entity); on ? e->turn_on() : e->turn_off(); }
#endif
#ifdef USE_LIGHT
    if (s.type == Type::LIGHT) {
      auto call = static_cast<light::LightState *>(s.entity)->make_call();
      call.set_state(on);
      if (pct) call.set_brightness(pct / 100.0f);
      call.perform();
    }
#endif
  }
}

void NetComponent::report(uint32_t request, const char *result) {
  last_report_ = millis();
  if (!status_) return;
#ifdef USE_ESP32
  // A failed allocation aborts (no exceptions). The status and its copies (text sensor
  // state, API message) need blocks of its size; skip it while the heap is too fragmented.
  if (heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) < 2 * report_size_ + 4096) {
    ++reports_skipped_;
    return;
  }
#endif
  std::string payload;
  payload.reserve(report_size_ + 256);
  uint32_t hash = 0;
  Vec<std::pair<size_t, size_t>> volatile_spans;
  JsonWriter w(payload);
  w.object().num("schema", 2).num("request", request).str("result", result).str("session", session_);
  // Additive firmware identity (net_types.h). The status is full and flat by
  // contract, so an older HA ignores both; no wire or ACK format changes.
  w.num("protocol_version", unsigned(PROTOCOL_VERSION)).str("component_version", COMPONENT_VERSION);
  // "roam": this firmware resolves and announces roaming members (LSA hosted).
  w.num("node", node_ ? node_->id() : config_.node).boolean("roam", true);
  if (!node_) {
    w.str("fault", "configuration").end_object();
  } else {
    w.str("fault", node_->fault() ? node_->fault_reason() : std::string());
    w.num("boot", node_->boot_count()).boolean("configured", node_->configured()).boolean("relay", node_->relay());
    // Willing to relay and execute (always powered); HA grants roles from it.
    w.boolean("willing", config_.relay_willing);
    w.num("neighbours", config_.neighbours);  // Table size per link.
    w.num("roles", node_->roles()).boolean("revoked", node_->revoked());
    // Keepers are elected by the mesh itself; "holding" once the election settled.
    w.boolean("keeper", node_->keeper()).boolean("holding", node_->holding());
    w.boolean("store_failed", node_->store_failed()).num("persisted", node_->persisted_epoch()).array("keepers");
    for (auto k : node_->keepers()) w.num(nullptr, k);
    w.end_array();
    w.str("public_key", hex(node_->public_key()));
    if (node_->credential_present()) w.str("anchor", hex(node_->anchor()));
    w.boolean("credential_present", node_->credential_present()).boolean("suspended", node_->suspended());
    w.boolean("reset_pending", node_->reset_pending()).num("observed_generation", node_->observed_generation());
    w.num("retained_epoch", node_->retained_epoch());
    w.num("epoch", node_->epoch()).boolean("complete", node_->complete());
    w.num("missing", node_->missing_rules()).boolean("executing", node_->executing());
    w.num("staged", staged_.size());
    w.array("scopes");
    for (auto &s : config_.scopes) {
      w.object().num("scope", s.scope).str("type", link_name(s.type)).num("mtu", s.mtu).num("cost", s.cost);
      w.array("neighbours");
      for (auto n : node_->neighbours(s.scope)) w.num(nullptr, n);
      w.end_array().end_object();
    }
    w.end_array().array("routes");
    for (auto &r : node_->routes()) {
      auto *lsa = node_->lsas().find(r.destination);
      w.object().num("to", r.destination).num("via", r.next).num("scope", r.scope).num("cost", r.cost);
      w.num("hops", r.hops).boolean("relay", lsa && lsa->relay).end_object();
    }
    w.end_array().array("topics");
    for (auto &s : sources_) {
      auto *t = &config_.topics[s.topic - 1];
      w.object().num("topic", t->id).str("key", t->entity).str("name", s.name);
      w.str("domain", type_domain(uint8_t(s.type))).str("kind", t->kind == TopicKind::EVENT ? "event" : "state");
      w.boolean("commandable", t->commandable).boolean("foreign", t->foreign);
      std::string value;
      auto start = payload.size();
      if (node_->local(t->id, value)) w.str("value", value);
      // Telemetry changes constantly; on/off states are published at once.
      if (s.type == Type::SENSOR || s.type == Type::TEXT_SENSOR) volatile_spans.emplace_back(start, payload.size());
      w.end_object();
    }
    w.end_array().array("skipped");
    for (auto &key : skipped_) w.str(nullptr, key);
    w.end_array().array("rules");
    node_->each_rule([&](const Node::RuleView &r) {
      w.object().str("automation_id", r.automation_id).str("digest", hex(r.digest)).num("version", r.version);
      w.num("elected", r.elected).boolean("running", r.running).boolean("armed", r.armed);
      w.num("runs", r.runs).num("last_ms", r.last_ms).num("avg_ms", r.avg_ms).num("failed", r.failed).end_object();
    });
    w.end_array().array("subscriptions");
    node_->each_subscription([&](const Node::SubscriptionView &s) {
      w.object().num("peer", s.peer).num("rules", s.rules).boolean("acked", s.acked);
      w.str("result", s.result == SubResult::OK ? "ok" : s.result == SubResult::PENDING ? "pending" : "refused");
      w.end_object();
    });
    w.end_array().array("inputs");
    node_->each_input([&](const Node::InputView &i) {
      w.object().num("publisher", i.publisher).num("topic", i.topic).boolean("keyed", i.keyed).end_object();
    });
    w.end_array();
    if (!member_list_.empty()) {
      w.array("members");
      for (auto &m : member_list_) {
        w.object().num("member", m.record.member).num("generation", m.record.generation).num("address", m.address);
        w.boolean("online", members_->online(m.record.member)).boolean("serving", members_->serving(m.record.member));
        w.num("topics", m.topics.size()).end_object();
      }
      w.end_array();
    }
#ifdef USE_EDGE_NET_ZIGBEE
    if (zigbee_) {
      w.object("zigbee").boolean("connected", zigbee_->connected()).num("connects", zigbee_->connects());
      w.num("received", zigbee_->received()).num("commands", zigbee_->commands()).num("dropped", zigbee_->dropped());
      w.end_object();
    }
#endif
    hash = fnv1a(payload, volatile_spans);  // The counters (below) are volatile too.
    auto &c = node_->counters();
    // One loop over the counter table instead of a call sequence per field.
#define EDGE_NET_COUNTER_NAME(name) #name,
    static const char *const COUNTER_NAMES[] = {EDGE_NET_COUNTERS(EDGE_NET_COUNTER_NAME)};
#undef EDGE_NET_COUNTER_NAME
    constexpr size_t COUNTER_COUNT = sizeof(COUNTER_NAMES) / sizeof(COUNTER_NAMES[0]);
    static_assert(sizeof(Counters) == COUNTER_COUNT * sizeof(uint32_t), "Counters is exactly its uint32_t list");
    uint32_t counter_values[COUNTER_COUNT];
    std::memcpy(counter_values, &c, sizeof(counter_values));
    w.object("counters");
    for (size_t i = 0; i < COUNTER_COUNT; ++i) w.num(COUNTER_NAMES[i], counter_values[i]);
    w.boolean("desired_synced", node_->desired_synced()).boolean("power_on", node_->power_on());
    w.num("member_rejected", members_->rejected()).num("member_commands_lost", members_->commands_lost());
    w.num("reports_skipped", reports_skipped_).num("sends_starved", sends_starved_);
#ifdef USE_ESP32
    w.num("stack_free", uxTaskGetStackHighWaterMark(nullptr));  // Loop task, lowest since boot (bytes).
#elif defined(USE_LIBRETINY)
    TaskStatus_t task;  // BK72xx: an 8 KB main task whose overflow hook hangs the chip.
    vTaskGetInfo(nullptr, &task, pdTRUE, eRunning);
    w.num("stack_free", uint32_t(task.usStackHighWaterMark) * sizeof(StackType_t));
#endif
    w.end_object();
#ifdef EDGE_NET_PANIC_CAPTURE
    if (last_panic.magic == PANIC_MAGIC) {  // Decode with addr2line against this build's firmware.elf.
      char pc[11];
      std::snprintf(pc, sizeof(pc), "0x%08x", unsigned(last_panic.pc));
      w.object("panic").num("core", last_panic.core).str("pc", pc).array("backtrace");
      for (size_t i = 0; i < last_panic.length; ++i) {
        std::snprintf(pc, sizeof(pc), "0x%08x", unsigned(last_panic.backtrace[i]));
        w.str(nullptr, pc);
      }
      w.end_array().end_object();
    }
#endif
    w.end_object();
  }
  report_size_ = payload.size();
  if (request || hash != published_hash_ || millis() - last_publish_ > 60000) {
    published_hash_ = hash;
    last_publish_ = millis();
    status_->publish_state(payload);
  }
  if (request && reply_) reply_->publish_state(payload);
  management_report_pending_ = false;
}

// The bundle transfer's replies: one per 1 KB chunk, so not the whole status (the
// periodic status follows on its own once the epoch changed).
void NetComponent::acknowledge(uint32_t request, const char *result) {
  if (!reply_) return;
  std::string payload;
  JsonWriter w(payload);
  w.object().num("schema", 2).num("request", request).str("result", result).str("session", session_);
  w.num("node", node_->id()).num("epoch", node_->epoch()).end_object();
  reply_->publish_state(payload);
}

void NetComponent::complete_mutation(uint32_t request, const std::string &context, const char *result, bool compact) {
  observe_management_authority();
  // An accepted mutation may commit yet invalidate its caller's context. M1
  // checks negative results before session, so even a truthful negative matching
  // reply would falsely imply definite refusal. Publish only current unbound
  // status; the old caller is fenced by context observation or bounded timeout.
  // Context is request-local: synchronous callbacks/nested requests cannot
  // suppress an unrelated request ID or lend it another caller's incarnation.
  if (context != session_) return report();
  if (compact) return acknowledge(request, result);
  report(request, result);
}

void NetComponent::request(const std::string &payload) {
  if (payload.size() > MAX_REQUEST || !node_) return;
  observe_management_authority();
  FlatJson root;
  uint32_t request = 0, schema = 0, number = 0;
  if (!root.parse(payload, MAX_REQUEST_FIELDS) || !root.number("request", request) || !request ||
      request > 2147483647)
    return;
  auto *op_text = root.text("op");
  if (!root.number("schema", schema) || schema != 2 || !op_text) return report(request, "invalid");
  const JsonText &op = *op_text;
  if (op == "status") return report(request);
  // Mutations are bound to this management/control-context incarnation. It
  // changes on authority loss, explicit recovery/reset or actual Node rebuild,
  // independently of ENI2 boot/mesh counters and native API authentication.
  auto *session = root.text("session");
  if (!session || *session != session_) return report(request, "conflict");
  const std::string context = session_;
  auto *anchor_hex = root.text("anchor"), *cert_hex = root.text("cert");
  if (op == "credentials" && anchor_hex && cert_hex) {
    std::vector<uint8_t> anchor, cert;
    if (!unhex(*anchor_hex, anchor, PUBLIC_KEY) || anchor.size() != PUBLIC_KEY || !unhex(*cert_hex, cert, CERT_SIZE))
      return report(request, "invalid");
    PublicKey key{};
    std::copy(anchor.begin(), anchor.end(), key.begin());
    auto previous_session = session_;
    bool present = node_->credential_present(), usable = mesh_usable(), fault = node_->fault();
    Cert requested;
    bool reset = present && decode_cert(cert.data(), cert.size(), requested) &&
                 (key != node_->anchor() || requested.node != node_->id());
    auto result = node_->install_credentials(key, cert);
    // Actual Node validation/result selects the transaction; invalid/stale
    // requests or preexisting faults never acquire reset/recovery privilege.
    // Active->pending/fault callbacks may already have fenced this transaction.
    bool new_context = present && !fault &&
        ((result == Install::OK && (!usable || reset)) || (result == Install::STORAGE_FAILED && reset));
    if (new_context && session_ == previous_session) rotate_management_session();
    observe_management_authority();
    return complete_mutation(request, context, install_name(result));
  }
  if (op == "cert" && cert_hex) {
    std::vector<uint8_t> cert;
    if (!unhex(*cert_hex, cert, CERT_SIZE)) return report(request, "invalid");
    auto result = node_->install_cert(cert);
    return complete_mutation(request, context, install_name(result));
  }
  // A rule bundle (signed catalog plus every rule) arrives in chunks and is
  // installed whole and persisted before it is acknowledged.
  auto *sha256 = root.text("sha256");
  if (op == "begin" && root.number("size", number) && sha256) {
    std::vector<uint8_t> digest;
    if (!number || number > MAX_BUNDLE || !unhex(*sha256, digest, 32) || digest.size() != 32)
      return acknowledge(request, "invalid");
    staged_.clear();
    staged_.reserve(number);
    staged_size_ = number;
    std::copy(digest.begin(), digest.end(), staged_digest_.begin());
    return complete_mutation(request, context, "ok", true);
  }
  auto *data = root.text("data");
  if (op == "chunk" && root.number("offset", number) && data) {
    std::vector<uint8_t> bytes;
    if (!staged_size_ || number != staged_.size() || !unhex(*data, bytes, MAX_REQUEST_CHUNK) || bytes.empty() ||
        staged_.size() + bytes.size() > staged_size_)
      return acknowledge(request, "invalid");
    staged_.insert(staged_.end(), bytes.begin(), bytes.end());
    return complete_mutation(request, context, "ok", true);
  }
  if (op == "commit") {
    if (!staged_size_ || staged_.size() != staged_size_ || crypto_->sha256(staged_.data(), staged_.size()) != staged_digest_)
      return acknowledge(request, "incomplete");
    auto result = node_->install_bundle(staged_);
    staged_.clear(); staged_.shrink_to_fit(); staged_size_ = 0;
    return complete_mutation(request, context, install_name(result), true);
  }
  if (op == "member") {
    auto result = member_request(root);
    return complete_mutation(request, context, result);
  }
  bool value;
  if (op == "downgrade" && root.boolean("value", value)) {
    node_->set_downgraded(value);
    return complete_mutation(request, context);
  }
  report(request, "invalid");
}
}  // namespace esphome::edge_net
#endif  // USE_EDGE_NET_MEMBER
