#pragma once

// The `edge_net_request` API action of a node and of a member, registered at
// runtime so the YAML needs no `api: actions:` entry. Argument: one JSON
// request (schema 2). A plain descriptor with constant names and key instead of
// UserServiceDynamic: no std::string copies of the names, no runtime hash and
// no per-argument-type tables (−0.6 KB flash on ESP8266).
#include "esphome/core/defines.h"
#include "esphome/components/api/user_services.h"
#include <span>
#include <string>

namespace esphome::edge_net {

template<class Parent> class RequestAction final : public api::UserServiceDescriptor {
 public:
  explicit RequestAction(Parent *parent) : parent_(parent) {}

  // ESPHome 2026.9 passes a scratch buffer for names kept in PROGMEM; 2026.7
  // takes none. Whichever the base declares is overridden; these names are in RAM.
  api::ListEntitiesServicesResponse encode_list_service_response(std::span<char> /*scratch*/) { return list(); }
  api::ListEntitiesServicesResponse encode_list_service_response() { return list(); }
  bool execute_service(const api::ExecuteServiceRequest &req) override { return execute(req); }
#ifdef USE_API_USER_DEFINED_ACTION_RESPONSES
  bool execute_service(const api::ExecuteServiceRequest &req, uint32_t /*action_call_id*/) override {
    return execute(req);
  }
#endif

 private:
  static constexpr uint32_t KEY = 0xdc54f7d8;  // fnv1_hash("edge_net_request"), as ESPHome keys actions.

  static api::ListEntitiesServicesResponse list() {
    api::ListEntitiesServicesResponse msg;
    msg.name = StringRef("edge_net_request");
    msg.key = KEY;
    msg.args.init(1);
    auto &arg = msg.args.emplace_back();
    arg.type = api::enums::SERVICE_ARG_TYPE_STRING;
    arg.name = StringRef("payload");
    return msg;
  }
  bool execute(const api::ExecuteServiceRequest &req) {
    if (req.key != KEY || req.args.size() != 1) return false;
    const auto &payload = req.args[0].string_;
    parent_->request(std::string(payload.c_str(), payload.size()));
    return true;
  }

  Parent *parent_;
};

}  // namespace esphome::edge_net
