"""W4-DS2 H03/H04 compact management replies and saturated control lane.

Host-only regression probe (``tests/net_mgmt_h03_h04.cpp``): the actual
``components/edge_net/edge_net.cpp`` request path runs with only the ESPHome SDK
entities stubbed, so every reply below is produced by the firmware code, not by
the fixture.

Design reference: ``docs/protocol-safety-design.md`` §4g (compact management,
saturated reply lane).  This slice is deliberately failing-first on the
baseline:

* H03 — ``credentials``, ``cert``, ``member`` (install/remove) and ``downgrade``
  publish the multi-KB diagnostic ``report()`` instead of a bounded, correlated
  ``{schema,request,result,session,node,epoch}`` ACK.  A low-heap build (full
  diagnostic buffer unallocatable) must still emit a compact correlated ACK
  rather than dropping the reply.
* H04 — four unconsumed mutation results fill the four bounded result slots; a
  fifth distinct authenticated request must receive a correlated, allocation-
  free ``busy`` control reply without applying the mutation or corrupting the
  four held results.

Evidence class: compiled host probe with ASan+UBSan.  No hardware, radio, MQTT,
Home Assistant or production device participates.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

STUBS = {
    'esphome/core/defines.h': '#pragma once\n',
    'esphome/core/component.h': '''#pragma once
namespace esphome { namespace setup_priority { constexpr float AFTER_WIFI = 1; }
class Component { public: virtual ~Component() = default; virtual void setup() {} virtual void loop() {}
virtual void dump_config() {} virtual float get_setup_priority() const { return 0; } void mark_failed() {} }; }
''',
    'esphome/core/entity_base.h': '''#pragma once
#include <array>
#include <string>
namespace esphome {
constexpr size_t OBJECT_ID_MAX_LEN = 64;
class EntityBase { public: virtual ~EntityBase() = default; bool is_internal() const { return false; }
template<size_t N> std::string get_object_id_to(std::array<char, N> &) const { return "mock"; }
std::string get_name() const { return "mock"; } };
}  // namespace esphome
''',
    'esphome/components/text_sensor/text_sensor.h': '''#pragma once
#include <functional>
#include <string>
#include <vector>
#include "esphome/core/entity_base.h"
namespace esphome::text_sensor {
class TextSensor : public EntityBase {
 public:
  std::string state;
  unsigned publications = 0;
  std::vector<std::string> history;
  std::function<void(const std::string &)> callback;
  bool has_state() const { return true; }
  template<class F> void add_on_state_callback(F) {}
  void publish_state(const std::string &value) {
    state = value;
    ++publications;
    history.push_back(value);
    auto copy = callback;
    if (copy) copy(value);
  }
};
}  // namespace esphome::text_sensor
''',
    'esphome/components/api/user_services.h': '''#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>
namespace esphome { using StringRef = std::string; namespace api {
namespace enums { constexpr int SERVICE_ARG_TYPE_STRING = 1; }
struct Arg { int type = 0; StringRef name; };
struct Args : std::vector<Arg> { void init(size_t) {} };
struct ListEntitiesServicesResponse { StringRef name; uint32_t key = 0; Args args; };
struct RequestArg { std::string string_; };
struct ExecuteServiceRequest { uint32_t key = 0; std::vector<RequestArg> args; };
class UserServiceDescriptor { public: virtual ~UserServiceDescriptor() = default;
virtual bool execute_service(const ExecuteServiceRequest &) = 0; };
} }
''',
    'esphome/components/api/api_server.h': '''#pragma once
#include "esphome/components/api/user_services.h"
namespace esphome::api {
struct APIServer { void register_user_service(UserServiceDescriptor *) {} };
inline APIServer *global_api_server = nullptr;
}
''',
    'esphome/core/application.h': '''#pragma once
#include <vector>
#include "esphome/components/text_sensor/text_sensor.h"
namespace esphome {
struct Application {
  std::vector<EntityBase *> get_binary_sensors() { return {}; }
  std::vector<EntityBase *> get_switches() { return {}; }
  std::vector<EntityBase *> get_lights() { return {}; }
  std::vector<EntityBase *> get_sensors() { return {}; }
  std::vector<EntityBase *> get_text_sensors() { return {}; }
};
inline Application App;
}  // namespace esphome
''',
    'esphome/core/hal.h': '''#pragma once
#include <cstdint>
namespace esphome {
inline uint32_t sdk_millis = 10000;
inline uint32_t millis() { return sdk_millis; }
}
''',
    'esphome/core/helpers.h': '''#pragma once
#include <cstddef>
#include <cstdint>
namespace esphome {
inline uint32_t sdk_random_state = 1;
inline bool random_bytes(uint8_t *out, size_t size) {
  for (size_t i = 0; i < size; ++i) out[i] = uint8_t(sdk_random_state = sdk_random_state * 1664525u + 1013904223u);
  return true;
}
inline uint32_t random_uint32() { return sdk_random_state = sdk_random_state * 1664525u + 1013904223u; }
}
''',
    'esphome/core/log.h': '''#pragma once
namespace esphome {
template<class... Args> inline void log_sink(const char *, Args &&...) {}
}
#define ESP_LOGI(...) ::esphome::log_sink(__VA_ARGS__)
#define ESP_LOGE(...) ::esphome::log_sink(__VA_ARGS__)
#define ESP_LOGW(...) ::esphome::log_sink(__VA_ARGS__)
#define ESP_LOGCONFIG(...) ::esphome::log_sink(__VA_ARGS__)
''',
}

FLAGS = [
    '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
    '-fno-omit-frame-pointer', '-fno-pie', '-no-pie', '-D_GLIBCXX_ASSERTIONS',
    '-Wno-unused-parameter',
    '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
]


@pytest.fixture(scope='module')
def mgmt_binary(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-mgmt-h03-h04')
    for name, content in STUBS.items():
        path = directory / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    binary = directory / 'net_mgmt_h03_h04'
    result = subprocess.run(
        ['g++', *FLAGS, '-I', str(directory / 'sdk'), '-I', str(ROOT),
         '-I', str(component_include_dir), str(ROOT / 'tests/net_mgmt_h03_h04.cpp'),
         '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, timeout=240, check=False,
    )
    assert result.returncode == 0, result.stderr[-8000:]
    return binary


def run(binary, mode):
    result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=180,
                            check=False)
    output = result.stdout + result.stderr
    checks = {}
    for line in result.stdout.splitlines():
        parts = line.split(' ', 4)
        if len(parts) >= 4 and parts[0] == 'W4DS2' and parts[2] != 'RESULT':
            checks[parts[2]] = parts[3] == 'PASS'
    return result.returncode, output, checks


def test_h03_mutations_publish_bounded_correlated_acks(mgmt_binary):
    code, output, checks = run(mgmt_binary, 'compact')
    assert code == 0, (
        'H03: credentials/cert/member(install,remove)/downgrade must answer with a bounded '
        'correlated {schema,request,result,session,node,epoch} ACK, not the full diagnostic '
        'status and not no reply at all\n' + output
    )
    for name in ('credentials', 'cert', 'member_install', 'member_remove', 'downgrade'):
        assert checks.get(f'{name}.keys') is True, output
        assert checks.get(f'{name}.result') is True, output
        assert checks.get(f'{name}.request') is True, output
        assert checks.get(f'{name}.bounded') is True, output
        assert checks.get(f'{name}.no_full_status') is True, output


def test_h03_low_heap_still_publishes_correlated_reply(mgmt_binary):
    code, output, checks = run(mgmt_binary, 'low_heap')
    assert code == 0, (
        'H03 low heap: when the full diagnostic status cannot be serialized, a compact '
        'correlated ACK must still be emitted instead of dropping the reply\n' + output
    )
    assert checks.get('downgrade.result') is True, output
    assert checks.get('downgrade.request') is True, output
    assert checks.get('low_heap.no_full_status') is True, output
    assert checks.get('low_heap.allocation_free') is True, output


def test_h04_fifth_client_receives_correlated_busy(mgmt_binary):
    code, output, checks = run(mgmt_binary, 'saturated')
    assert code == 0, (
        'H04: four held mutation-result slots must make the fifth distinct request BUSY '
        'without applying it or corrupting the four cached results\n' + output
    )
    for name in ('held_2', 'held_3', 'held_4', 'held_5'):
        assert checks.get(f'{name}.result') is True, output
    assert checks.get('fifth.busy') is True, output
    assert checks.get('fifth.request') is True, output
    assert checks.get('fifth.no_side_effect') is True, output
    assert checks.get('fifth.no_full_status') is True, output
    assert checks.get('replay.cached') is True, output
    assert checks.get('replay.no_reapply') is True, output


def test_h04_busy_reply_is_allocation_free(mgmt_binary):
    code, output, checks = run(mgmt_binary, 'saturated_low_heap')
    assert code == 0, (
        'H04 low heap: the saturated control lane must answer BUSY without the full-status '
        'buffer or any oversized allocation\n' + output
    )
    assert checks.get('fifth.busy') is True, output
    assert checks.get('fifth.allocation_free') is True, output
    assert checks.get('fifth.no_full_status') is True, output
