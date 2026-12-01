#include "member.h"
#ifdef USE_EDGE_NET_MEMBER
#include "esphome/core/application.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"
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
#ifdef USE_EDGE_NET_MEMBER_LWIP
#include <lwip/ip_addr.h>
#include <lwip/pbuf.h>
#include <lwip/udp.h>
#endif
#include <cmath>
#include "flat_json.h"
#include <cstdio>
#include <cstring>

namespace esphome::edge_net {
static const char *const TAG = "edge_net.member";
// Not a valid preference hash of any ESPHome entity ("edge_net_member").
static const uint32_t PREF_TYPE = 0x6d656e45, ROAM_PREF_TYPE = 0x6d656e52;
static const size_t MAX_MEMBER_REQUEST = 512;
// A changed status at most every 30 s (a sensor may change every second); an
// unchanged one every 5 minutes. A link change is reported at once.
static const uint32_t REPORT_INTERVAL = 30000;
static const uint32_t REPORT_UNCHANGED = 300000;

bool random_bytes_for_net(uint8_t *out, size_t size) { return random_bytes(out, size); }

namespace {
const char *const DOMAINS[] = {"binary_sensor", "switch", "light", "sensor", "text_sensor"};


#ifdef USE_LIGHT
class LightWatch : public light::LightRemoteValuesListener {
 public:
  LightWatch(MemberComponent *parent, uint8_t topic, light::LightState *light)
      : parent_(parent), topic_(topic), light_(light) {}
  void on_light_remote_values_update() override { parent_->local(topic_, light_->remote_values.is_on() ? "on" : "off"); }

 private:
  MemberComponent *parent_;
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



void MemberComponent::add_source(Type type, EntityBase *entity) {
  if (entity->is_internal() || entity == status_ || entity == reply_ || source_count_ >= MAX_MEMBER_TOPICS) return;
  for (auto *e : excluded_) if (e == entity) return;
  sources_[source_count_++] = {type, entity};
}

void MemberComponent::watch(uint8_t topic, const Source &s) {
  switch (s.type) {
#ifdef USE_BINARY_SENSOR
    case Type::BINARY_SENSOR: {
      auto *e = static_cast<binary_sensor::BinarySensor *>(s.entity);
      e->add_full_state_callback([this, topic](optional<bool>, optional<bool> current) {
        if (current.has_value()) local(topic, *current ? "on" : "off");
      });
      if (e->has_state()) local(topic, e->state ? "on" : "off");
      break;
    }
#endif
#ifdef USE_SWITCH
    case Type::SWITCH: {
      auto *e = static_cast<switch_::Switch *>(s.entity);
      e->add_on_state_callback([this, topic](bool state) { local(topic, state ? "on" : "off"); });
      local(topic, e->state ? "on" : "off");
      break;
    }
#endif
#ifdef USE_LIGHT
    case Type::LIGHT: {
      auto *e = static_cast<light::LightState *>(s.entity);
      e->add_remote_values_listener(new LightWatch(this, topic, e));  // Lives as long as the firmware.
      local(topic, e->remote_values.is_on() ? "on" : "off");
      break;
    }
#endif
#ifdef USE_SENSOR
    case Type::SENSOR: {
      auto *e = static_cast<sensor::Sensor *>(s.entity);
      e->add_on_state_callback([this, topic, e](float value) { local(topic, sensor_value(e, value)); });
      if (e->has_state()) local(topic, sensor_value(e, e->state));
      break;
    }
#endif
    case Type::TEXT_SENSOR: {
      auto *e = static_cast<text_sensor::TextSensor *>(s.entity);
      e->add_on_state_callback([this, topic](const std::string &value) {
        if (value.size() <= MAX_VALUE) local(topic, value);
      });
      if (e->has_state() && e->state.size() <= MAX_VALUE) local(topic, e->state);
      break;
    }
    default:
      break;
  }
}

#ifdef USE_EDGE_NET_MEMBER_LWIP
static void on_packet(void *arg, udp_pcb *, pbuf *p, const ip_addr_t *from, u16_t) {
  static_cast<MemberComponent *>(arg)->queue(p, from ? ip4_addr_get_u32(ip_2_ip4(from)) : 0);
}

void MemberComponent::queue(pbuf *p, uint32_t from) {
  uint8_t next = (head_ + 1) % queue_.size();
  auto &slot = queue_[head_];
  // Only frames an entry sends to this member (WELCOME, COMMAND, ACK); the
  // rest of the port's traffic never takes a slot.
  uint8_t type;
  if (p->tot_len >= MEMBER_HEADER + MEMBER_TAG && p->tot_len <= sizeof(slot.data) && next != tail_ &&
      pbuf_copy_partial(p, slot.data, p->tot_len, 0) == p->tot_len && slot.data[0] == 'E' && slot.data[1] == 'M' &&
      ((type = slot.data[3]) == uint8_t(MemberType::WELCOME) || type == uint8_t(MemberType::COMMAND) ||
       type == uint8_t(MemberType::ACK)) &&
      slot.data[4] == client_.credentials().member) {
    slot.size = uint8_t(p->tot_len);
    slot.from = from;
    head_ = next;
    esphome::wake_loop_any_context();  // Handle it now, not after the loop interval.
  }
  pbuf_free(p);
}

void MemberComponent::send(const uint8_t *frame, size_t size) {
  if (!pcb_ || size > 0xFFFF) return;
  pbuf *p = pbuf_alloc(PBUF_TRANSPORT, uint16_t(size), PBUF_RAM);
  if (!p) return;
  std::memcpy(p->payload, frame, size);
  ip_addr_t to;
  uint32_t entry = entry_address_;
  ip_addr_set_ip4_u32(&to, frame[3] != uint8_t(MemberType::HELLO) && entry ? entry : broadcast_);
  udp_sendto(pcb_, p, &to, port_);
  pbuf_free(p);
}
#endif

void MemberComponent::setup() {
  uint32_t words[2] = {random_uint32(), random_uint32()};
  for (size_t i = 0; i < 16; ++i) session_[i] = "0123456789abcdef"[(words[i / 8] >> (28 - 4 * (i % 8))) & 15];
  session_[16] = 0;
  if (api::global_api_server) api::global_api_server->register_user_service(new RequestAction<MemberComponent>(this));
#ifdef USE_BINARY_SENSOR
  for (auto *e : App.get_binary_sensors()) add_source(Type::BINARY_SENSOR, e);
#endif
#ifdef USE_SWITCH
  for (auto *e : App.get_switches()) add_source(Type::SWITCH, e);
#endif
#ifdef USE_LIGHT
  for (auto *e : App.get_lights()) add_source(Type::LIGHT, e);
#endif
#ifdef USE_SENSOR
  for (auto *e : App.get_sensors()) add_source(Type::SENSOR, e);
#endif
  for (auto *e : App.get_text_sensors()) add_source(Type::TEXT_SENSOR, e);
  client_.set_topic_count(uint8_t(source_count_));
  for (size_t i = 0; i < source_count_; ++i) watch(uint8_t(i + 1), sources_[i]);

#ifdef USE_EDGE_NET_MEMBER_LWIP
  pcb_ = udp_new();
  if (!pcb_ || udp_bind(pcb_, IP_ADDR_ANY, port_) != ERR_OK) {
    mark_failed();
    return;
  }
  ip_set_option(pcb_, SOF_BROADCAST);
  udp_recv(pcb_, on_packet, this);
#else
  udp_->add_listener([this](std::span<const uint8_t> packet) { client_.receive(packet.data(), packet.size()); });
#endif
  // In flash: credentials survive a power cut, and change only at enrolment.
  pref_ = global_preferences->make_preference<Stored>(PREF_TYPE, true);
  roam_pref_ = global_preferences->make_preference<uint8_t>(ROAM_PREF_TYPE, true);
  Stored stored{};
  if (pref_.load(&stored)) {
    MemberCredentials c;
    c.member = stored.member; c.entry = stored.entry; c.generation = stored.generation;
    std::memcpy(c.key.data(), stored.key, 32);
    uint8_t roam = 0;
    c.roam = roam_pref_.load(&roam) && roam == 1;
    if (c.valid()) client_.set_credentials(c);
  }
  report();
}

void MemberComponent::dump_config() {
  auto &c = client_.credentials();
  ESP_LOGCONFIG(TAG, "Edge net member %u via entry %u%s (generation %u), %u topics", c.member, c.entry,
                c.roam ? " or any" : "", unsigned(c.generation), unsigned(source_count_));
}


void MemberComponent::loop() {
#ifdef USE_EDGE_NET_MEMBER_LWIP
  while (tail_ != head_) {
    auto &slot = queue_[tail_];
    if (client_.receive(slot.data, slot.size) && slot.from) entry_address_ = slot.from;
    tail_ = (tail_ + 1) % queue_.size();
  }
#endif
  client_.loop();
  uint32_t counters = client_.commands_applied() + client_.rejected(), since = millis() - last_report_;
  bool changed = changed_ || counters != reported_counters_;
  if (client_.linked() != linked_ || (since > REPORT_INTERVAL && (changed || since > REPORT_UNCHANGED))) {
    linked_ = client_.linked();
    report();
  }
}

void MemberComponent::command(uint8_t topic, const std::string &value) {
  bool on;
  uint8_t pct;
  if (!topic || topic > source_count_ || !parse_command(value, on, pct)) return;
  auto &s = sources_[topic - 1];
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

// Same envelope as a mesh node's status (schema 2) with `mode: "member"`.
void MemberComponent::report(uint32_t request, const char *result) {
  last_report_ = millis();
  changed_ = false;
  reported_counters_ = client_.commands_applied() + client_.rejected();
  if (!status_) return;
  auto &c = client_.credentials();
  std::string out;
  out.reserve(256 + 96 * source_count_);
  JsonWriter w(out);
  w.object().num("schema", 2).str("mode", "member").num("node", 0).num("request", request).str("result", result);
  // Additive firmware identity (net_types.h), same as a mesh node's status;
  // the member's compact ACK envelope is untouched.
  w.num("protocol_version", unsigned(PROTOCOL_VERSION)).str("component_version", COMPONENT_VERSION);
  w.str("session", session_, 16).str("fault", "").num("member", c.member).num("entry", c.entry);
  w.num("via", client_.entry()).boolean("roam", c.roam).num("generation", c.generation).boolean("linked", client_.linked()).array("topics");
  for (size_t i = 0; i < source_count_; ++i) {
    auto &s = sources_[i];
    const char *domain = DOMAINS[uint8_t(s.type)];
    std::array<char, OBJECT_ID_MAX_LEN> buffer{};
    auto object_id = s.entity->get_object_id_to(buffer);
    char key[16 + OBJECT_ID_MAX_LEN];  // "<domain>.<object id>"
    size_t n = std::strlen(domain);
    std::memcpy(key, domain, n);
    key[n++] = '.';
    size_t id_size = std::min<size_t>(object_id.size(), sizeof(key) - n);
    std::memcpy(key + n, object_id.c_str(), id_size);
    w.object().num("topic", i + 1).str("key", key, n + id_size).str("name", s.entity->get_name().c_str(), s.entity->get_name().size());
    w.str("domain", domain).str("kind", "state").boolean("commandable", s.type == Type::SWITCH || s.type == Type::LIGHT);
    if (auto *value = client_.value(uint8_t(i + 1))) w.str("value", *value);
    w.end_object();
  }
  w.end_array().object("counters").num("commands_applied", client_.commands_applied());
  w.num("rejected", client_.rejected()).end_object().end_object();
  status_->publish_state(out);
  if (request && reply_) reply_->publish_state(out);
}

void MemberComponent::request(const std::string &payload) {
  FlatJson f;
  uint32_t request = 0, schema = 0;
  if (payload.size() > MAX_MEMBER_REQUEST || !f.parse(payload, 9) || !f.number("request", request) || !request ||
      request > 2147483647)
    return;
  auto *op = f.text("op");
  if (!f.number("schema", schema) || schema != 2 || !op) return report(request, "invalid");
  if (*op == "status") return report(request);
  auto *session = f.text("session");
  if (!session || *session != session_) return report(request, "conflict");
  // HA hands over the member ID, its preferred entry node, the enrolment
  // generation, the 32-byte member key and whether it may roam to any entry
  // (optional, default no); persisted before the reply acknowledges it.
  uint32_t member, entry, generation;
  bool roam = false;
  f.boolean("roam", roam);
  auto *key = f.text("key");
  if (*op != "enrol" || !f.number("member", member) || !f.number("entry", entry) ||
      !f.number("generation", generation) || !key || key->size() != 64 || !member || member > 255 || !entry ||
      entry > 253 || !generation || generation > 0xFFFF)
    return report(request, "invalid");
  Stored stored{};
  stored.member = uint8_t(member); stored.entry = uint8_t(entry); stored.generation = uint16_t(generation);
  if (!parse_hex(key->data(), key->size(), stored.key, 32)) return report(request, "invalid");
  uint8_t roam_stored = roam ? 1 : 0;
  if (!pref_.save(&stored) || !roam_pref_.save(&roam_stored) || !global_preferences->sync())
    return report(request, "failed");
  MemberCredentials c;
  c.member = stored.member; c.entry = stored.entry; c.generation = stored.generation; c.roam = roam;
  std::memcpy(c.key.data(), stored.key, 32);
  client_.set_credentials(c);
  report(request);
}
}  // namespace esphome::edge_net
#endif
