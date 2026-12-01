#pragma once

// ESP32 store: one NVS blob per record in the "edge_net" namespace of the
// default `nvs` partition (0x70000 in ESPHome's generated table). NVS writes a
// replacement blob completely before it erases the old one, so a power loss
// leaves either the previous or the new record; nvs_commit() returns only once
// the entry is on flash, which keeps persistence before acknowledgement.
// Any NVS error (including lack of space) is reported, and the node then faults
// instead of acknowledging. COMPILE-ONLY: not yet run on a physical board.
#include "esphome/core/defines.h"
#ifdef USE_ESP32
#include "file_store.h"
#include <nvs.h>

namespace esphome::edge_net {
class NvsStore : public Store {
 public:
  static constexpr const char *NAMESPACE = "edge_net";

  StoreRead read(const char *name, std::vector<uint8_t> &out) override {
    out.clear();
    nvs_handle_t handle;
    auto error = nvs_open(NAMESPACE, NVS_READONLY, &handle);
    if (error == ESP_ERR_NVS_NOT_FOUND) return StoreRead::MISSING;  // Namespace never written.
    if (error != ESP_OK) return StoreRead::ERROR;
    size_t size = 0;
    error = nvs_get_blob(handle, name, nullptr, &size);
    StoreRead result = StoreRead::ERROR;
    if (error == ESP_ERR_NVS_NOT_FOUND) {
      result = StoreRead::MISSING;
    } else if (error == ESP_OK && size <= MAX_RECORD) {
      out.resize(size);
      if (nvs_get_blob(handle, name, out.data(), &size) == ESP_OK && size == out.size()) result = StoreRead::OK;
      else out.clear();
    }
    nvs_close(handle);
    return result;
  }

  bool write(const char *name, const std::vector<uint8_t> &data) override {
    if (data.size() > MAX_RECORD) return false;
    nvs_handle_t handle;
    if (nvs_open(NAMESPACE, NVS_READWRITE, &handle) != ESP_OK) return false;
    esp_err_t error;
    if (data.empty()) {
      error = nvs_erase_key(handle, name);
      if (error == ESP_ERR_NVS_NOT_FOUND) error = ESP_OK;  // Already cleared.
    } else {
      error = nvs_set_blob(handle, name, data.data(), data.size());
    }
    if (error == ESP_OK) error = nvs_commit(handle);
    nvs_close(handle);
    return error == ESP_OK;
  }
};
}  // namespace esphome::edge_net
#endif
