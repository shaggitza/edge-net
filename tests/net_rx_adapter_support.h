#pragma once
// Inert ESPHome services for compiling the real edge_net.cpp adapter. No OS
// sockets, application setup, preferences, environment, or network I/O is used.
#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace rx_fixture {
inline uint32_t clock_ms = 10000;
inline std::vector<unsigned> consumed_order;
struct Attempt {
  uint32_t at, source, destination;
  unsigned port;
  std::vector<uint8_t> bytes;
  ssize_t result;
};
inline std::vector<Attempt> attempts;
inline uint32_t binding_address = 0;
struct Endpoint {
  std::deque<std::vector<uint8_t>> packets;
  std::deque<uint32_t> sources;
  std::deque<ssize_t> outcomes;  // -1 failure, 0..size-1 short, otherwise full.
  unsigned consumed = 0, visits = 0, sends = 0;
  bool fail_next = false;
};
inline std::map<unsigned, Endpoint> endpoints;
inline std::map<std::pair<uint32_t, unsigned>, Endpoint> addressed_endpoints;
inline bool connected = true;
inline bool handler_pending = false;
inline uint32_t handler_cost_ms = 0;
inline uint32_t service_check_cost_ms = 0;  // Deadline reached before the first RX poll.
}  // namespace rx_fixture

namespace esphome {
using StringRef = std::string;
constexpr size_t OBJECT_ID_MAX_LEN = 128;
inline uint32_t millis() {
  rx_fixture::clock_ms += rx_fixture::service_check_cost_ms;
  return rx_fixture::clock_ms;
}
inline uint32_t random_uint32() { return 123; }
inline bool random_bytes(uint8_t *out, size_t size) { std::fill_n(out, size, 42); return true; }
namespace setup_priority { constexpr float AFTER_WIFI = 0; }
class Component {
 public:
  virtual ~Component() = default;
  virtual void setup() {}
  virtual void loop() {}
  virtual void dump_config() {}
  virtual float get_setup_priority() const { return 0; }
  void mark_failed() {}
};
class EntityBase {
 public:
  bool is_internal() const { return false; }
  std::string get_object_id_to(std::array<char, OBJECT_ID_MAX_LEN> &) const { return "fixture"; }
  std::string get_name() const { return "fixture"; }
};
namespace text_sensor {
class TextSensor : public EntityBase {
 public:
  std::string state;
  unsigned publications = 0;
  bool has_state() const { return !state.empty(); }
  void add_on_state_callback(std::function<void(const std::string &)>) {}
  void publish_state(const std::string &value) { state = value; ++publications; }
};
}  // namespace text_sensor
struct Application {
  std::vector<text_sensor::TextSensor *> get_text_sensors() const { return {}; }
};
inline Application App;
namespace api {
namespace enums { constexpr unsigned SERVICE_ARG_TYPE_STRING = 0; }
template<class T> struct List : std::vector<T> {
  void init(size_t size) { this->reserve(size); }
};
struct ServiceArg { unsigned type = 0; StringRef name; };
struct ListEntitiesServicesResponse { StringRef name; uint32_t key = 0; List<ServiceArg> args; };
struct ExecuteArg { std::string string_; };
struct ExecuteServiceRequest { uint32_t key = 0; std::vector<ExecuteArg> args; };
class UserServiceDescriptor {
 public:
  virtual ~UserServiceDescriptor() = default;
  virtual ListEntitiesServicesResponse encode_list_service_response(std::span<char>) = 0;
  virtual bool execute_service(const ExecuteServiceRequest &) = 0;
};
struct APIServer { void register_user_service(UserServiceDescriptor *) {} };
inline APIServer *global_api_server = nullptr;
}  // namespace api
namespace network { inline bool is_connected() { return rx_fixture::connected; } }
namespace socket {
class Socket {
 public:
  int setsockopt(int, int, const void *, socklen_t) { return 0; }
  int bind(const sockaddr *address, socklen_t) {
    port_ = ntohs(reinterpret_cast<const sockaddr_in *>(address)->sin_port);
    address_ = rx_fixture::binding_address;
    return 0;
  }
  int setblocking(bool) { return 0; }
  ssize_t recvfrom(void *buffer, size_t capacity, sockaddr *from, socklen_t *) {
    auto &endpoint = endpoint_();
    ++endpoint.visits;
    if (endpoint.fail_next) { endpoint.fail_next = false; return -1; }
    if (endpoint.packets.empty()) return -1;
    auto packet = std::move(endpoint.packets.front());
    endpoint.packets.pop_front();
    ++endpoint.consumed;
    rx_fixture::handler_pending = true;
    rx_fixture::consumed_order.push_back(port_);
    auto *ip = reinterpret_cast<sockaddr_in *>(from);
    ip->sin_family = AF_INET;
    ip->sin_addr.s_addr = endpoint.sources.empty() ? htonl(0x7f000001) : endpoint.sources.front();
    if (!endpoint.sources.empty()) endpoint.sources.pop_front();
    size_t size = std::min(capacity, packet.size());
    if (size) std::memcpy(buffer, packet.data(), size);
    return ssize_t(size);
  }
  ssize_t sendto(const void *data, size_t size, int, const sockaddr *to, socklen_t) {
    auto &endpoint = endpoint_();
    ++endpoint.sends;
    ssize_t result = ssize_t(size);
    if (!endpoint.outcomes.empty()) {
      result = std::min(result, endpoint.outcomes.front());
      endpoint.outcomes.pop_front();
    }
    auto *bytes = static_cast<const uint8_t *>(data);
    rx_fixture::attempts.push_back({rx_fixture::clock_ms, address_,
        reinterpret_cast<const sockaddr_in *>(to)->sin_addr.s_addr, port_, {bytes, bytes + size}, result});
    return result;
  }
 private:
  rx_fixture::Endpoint &endpoint_() {
    return address_ ? rx_fixture::addressed_endpoints[{address_, port_}] : rx_fixture::endpoints[port_];
  }
  uint32_t address_ = 0;
  unsigned port_ = 0;
};
inline std::unique_ptr<Socket> socket_loop_monitored(int, int, int) { return std::make_unique<Socket>(); }
inline socklen_t set_sockaddr(sockaddr *address, socklen_t size, const char *broadcast, uint16_t port) {
  auto *ip = reinterpret_cast<sockaddr_in *>(address);
  ip->sin_family = AF_INET;
  ip->sin_port = htons(port);
  if (inet_pton(AF_INET, broadcast, &ip->sin_addr) != 1) return 0;
  return size;
}
}  // namespace socket
}  // namespace esphome
namespace rx_fixture { template<class... T> void log(T &&...) {} }
#define ESP_LOGW(...) rx_fixture::log(__VA_ARGS__)
#define ESP_LOGE(...) rx_fixture::log(__VA_ARGS__)
#define ESP_LOGCONFIG(...) rx_fixture::log(__VA_ARGS__)
