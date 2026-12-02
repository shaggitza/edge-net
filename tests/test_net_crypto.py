"""Firmware Ed25519 (ESPHome libsodium port ref10 + net_sha512.h) on the host.

tests/net_crypto.cpp is compiled with the port's own ed25519_ref10.c, exactly
the source firmware links, and compared with RFC 8032 and a full system
libsodium. Set EDGE_NET_LIBSODIUM_PORT to the ESPHome libsodium port checkout
to exercise the firmware backend on the host.
"""

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
PORT_FILE = 'libsodium/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c'


def component_constants():
    # The integration package's __init__ needs Home Assistant, so read its
    # constants module straight from the file: the adapter's reported identity
    # must stay the single version the integration and net_types.h declare.
    spec = importlib.util.spec_from_file_location(
        'net_crypto_edge_net_const', ROOT / 'custom_components/edge_net/const.py')
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


COMPONENT_VERSION = component_constants().COMPONENT_VERSION


@pytest.fixture(scope='module')
def firmware_sodium():
    location = os.environ.get('EDGE_NET_LIBSODIUM_PORT')
    if not location:
        pytest.skip('set EDGE_NET_LIBSODIUM_PORT to the ESPHome libsodium port checkout')
    directory = Path(location).resolve()
    assert (directory / PORT_FILE).is_file(), f'Invalid ESPHome libsodium checkout: {directory}'
    return directory


def build_actual_adapter(tmp_path, component_include_dir):
    # Only ESPHome SDK/radio endpoints are stubbed. Compile actual edge_net.cpp,
    # Node, BLE queue and MemberHost; real libsodium signs/opens every certificate.
    stubs = {
        'esphome/core/defines.h': '#pragma once\n#define USE_SWITCH\n#define USE_ESP32_BLE_TRACKER\n#define USE_EDGE_NET_ZIGBEE\n',
        'esphome/core/component.h': '''#pragma once
namespace esphome { namespace setup_priority { constexpr float AFTER_WIFI=1; }
class Component { public: virtual ~Component()=default; virtual void setup(){} virtual void loop(){}
virtual void dump_config(){} virtual float get_setup_priority() const {return 0;} void mark_failed(){} }; }
''',
        'esphome/core/entity_base.h': '''#pragma once
#include <string>
#include <array>
namespace esphome { constexpr size_t OBJECT_ID_MAX_LEN=64;
class EntityBase { public: virtual ~EntityBase()=default; bool is_internal() const {return false;}
template<size_t N> std::string get_object_id_to(std::array<char,N>&) const {return "mock";}
std::string get_name() const {return "mock";} }; }
''',
        'esphome/components/text_sensor/text_sensor.h': '''#pragma once
#include "esphome/core/entity_base.h"
#include <functional>
#include <vector>
namespace esphome::text_sensor { class TextSensor: public EntityBase {public: std::string state;
unsigned publications=0; std::vector<std::string> history;
std::function<void(const std::string&)> callback;
bool has_state() const {return true;} template<class F> void add_on_state_callback(F){}
void publish_state(const std::string &s) {state=s; ++publications; history.push_back(s); auto cb=callback; if(cb)cb(s);} }; }
''',
        'esphome/components/switch/switch.h': '''#pragma once
#include "esphome/core/entity_base.h"
namespace esphome::switch_ { class Switch: public EntityBase {public: bool state=false; unsigned calls=0;
template<class F> void add_on_state_callback(F){} void turn_on(){state=true; ++calls;}
void turn_off(){state=false; ++calls;} }; }
''',
        'esphome/core/application.h': '''#pragma once
#include <vector>
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/components/switch/switch.h"
namespace esphome { struct Application {
std::vector<text_sensor::TextSensor*> get_text_sensors(){return {};}
std::vector<switch_::Switch*> get_switches(){return {};} }; inline Application App; }
''',
        'esphome/core/hal.h': '''#pragma once
#include <cstdint>
namespace esphome { inline uint32_t sdk_millis=10000; inline uint32_t millis(){return sdk_millis;} }
''',
        'esphome/core/helpers.h': '''#pragma once
#include <sodium.h>
namespace esphome { inline bool random_bytes(uint8_t *out,size_t n){randombytes_buf(out,n);return true;}
inline uint32_t sdk_management_random_calls=0;
inline uint32_t random_uint32(){++sdk_management_random_calls; return randombytes_random();} }
using esphome::sdk_management_random_calls;
''',
        'esphome/core/log.h': '''#pragma once
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGE(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#define ESP_LOGCONFIG(...) ((void)0)
''',
        'esphome/components/api/user_services.h': '''#pragma once
#include <string>
#include <vector>
#include <span>
#include <cstdint>
namespace esphome { using StringRef=std::string; namespace api {
namespace enums { constexpr int SERVICE_ARG_TYPE_STRING=1; }
struct Arg {int type=0; StringRef name;};
struct Args:std::vector<Arg> {void init(size_t){} };
struct ListEntitiesServicesResponse {StringRef name; uint32_t key=0; Args args;};
struct RequestArg { std::string string_; };
struct ExecuteServiceRequest {uint32_t key; std::vector<RequestArg> args;};
class UserServiceDescriptor { public: virtual ~UserServiceDescriptor()=default;
virtual bool execute_service(const ExecuteServiceRequest &)=0; }; } }
''',
        'esphome/components/api/api_server.h': '''#pragma once
#include "user_services.h"
namespace esphome::api {struct APIServer {void register_user_service(UserServiceDescriptor*){}};
inline APIServer *global_api_server=nullptr; }
''',
        'esphome/components/esp32_ble_tracker/esp32_ble_tracker.h': '''#pragma once
#include <vector>
#include <cstdint>
namespace esphome::ble_device_base {
struct ESPBTUUID {uint16_t value; static ESPBTUUID from_uint16(uint16_t v){return {v};}
bool operator==(const ESPBTUUID &o)const{return value==o.value;} };
struct ManufacturerData {ESPBTUUID uuid; std::vector<uint8_t> data;};
struct ESPBTDevice {std::vector<ManufacturerData> get_manufacturer_datas()const{return {};} }; }
namespace esphome::esp32_ble_tracker {class ESPBTDeviceListener {public: virtual ~ESPBTDeviceListener()=default;
virtual bool parse_device(const ble_device_base::ESPBTDevice &)=0;};}
''',
        'esp_gap_ble_api.h': '''#pragma once
#include <cstdint>
inline bool ble_marker_seen=false, second_marker=false;
inline unsigned ble_stops=0, ble_configs=0;
struct esp_ble_adv_params_t {int adv_int_min,adv_int_max,adv_type,own_addr_type,channel_map,adv_filter_policy;};
constexpr int ADV_TYPE_NONCONN_IND=0,BLE_ADDR_TYPE_PUBLIC=0,ADV_CHNL_ALL=0,ADV_FILTER_ALLOW_SCAN_ANY_CON_ANY=0,ESP_OK=0;
inline int esp_ble_gap_stop_advertising(){++ble_stops;return 0;}
inline int esp_ble_gap_config_adv_data_raw(uint8_t *p,size_t n){
++ble_configs; if(n==6 && p[4]==0xCA && p[5]==0xFE)second_marker=true;
if(n==6 && p[4]==0xFA && p[5]==0xCE)ble_marker_seen=true;return 0;}
inline int esp_ble_gap_start_advertising(esp_ble_adv_params_t*){return 0;}
''',
        'esphome/components/socket/socket.h': '''#pragma once
#include <cstdint>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <cerrno>
#include <memory>
#include <string>
#include <vector>
#include <limits>
namespace esphome::socket {
// Deterministic endpoint only: never creates a real socket. Each stream starts
// with a broker CONNACK; write_budget controls EAGAIN/partial submission.
inline size_t write_budget=std::numeric_limits<size_t>::max();
inline unsigned closes=0;
inline std::vector<std::vector<uint8_t>> streams;
struct Socket {
 size_t id=streams.size(); bool closed=false; std::vector<uint8_t> inbound{0x20,2,0,0};
 Socket(){streams.emplace_back();}
 int setblocking(bool){return 0;} int setsockopt(int,int,const void*,size_t){return 0;}
 int connect(const sockaddr*,size_t){return 0;} int close(){if(!closed)++closes;closed=true;return 0;}
 int getpeername(sockaddr*,socklen_t*){return 0;} int getsockopt(int,int,void*,socklen_t*){return 0;}
 int read(uint8_t *p,size_t n){if(inbound.empty()){errno=EAGAIN;return -1;}
 n=std::min(n,inbound.size());std::copy_n(inbound.begin(),n,p);inbound.erase(inbound.begin(),inbound.begin()+n);return int(n);}
 int write(const uint8_t*p,size_t n){if(closed){errno=EBADF;return -1;}
 if(!write_budget){errno=EAGAIN;return -1;}n=std::min(n,write_budget);
 streams[id].insert(streams[id].end(),p,p+n);write_budget-=n;return int(n);}
};
inline std::unique_ptr<Socket> socket_ip(int,int){return std::make_unique<Socket>();}
inline size_t set_sockaddr(sockaddr*,size_t,const std::string&,uint16_t){return sizeof(sockaddr_in);}
}
''',
        'esphome/components/json/json_util.h': '''#pragma once
#include <string>
// SDK JSON endpoint only. Inbound JSON values are not asserted in these tests;
// real MQTT parsing, subscription, refresh and all command serialization run.
struct JsonObject{};
struct JsonVariant {bool isNull()const{return true;}template<class T>bool is()const{return false;}
template<class T>T as()const{return T{};}};
struct JsonDocument {template<class T>bool is()const{return false;}JsonVariant operator[](const std::string&){return {};}};
inline bool deserializeJson(JsonDocument&,const std::string&){return true;}
''',
    }
    for name, content in stubs.items():
        path = tmp_path / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    binary = tmp_path / 'adapter'
    command = ['g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
               '-Wno-unused-variable', '-Wno-unused-parameter', '-Wno-misleading-indentation',
               '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-D_GLIBCXX_ASSERTIONS', '-DEDGE_NATIVE_HOST_TEST',
               '-DEDGE_NET_SODIUM_SIGN', '-DEDGE_NET_ADAPTER_TEST', '-I', str(tmp_path / 'sdk'),
               '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/net_crypto.cpp'),
               str(ROOT / 'components/edge_net/zigbee_gateway.cpp'), '-o', str(binary), '-lsodium']
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-6000:]
    return binary


@pytest.fixture(scope='module')
def actual_adapter(tmp_path_factory, component_include_dir):
    return build_actual_adapter(tmp_path_factory.mktemp('net-adapter'), component_include_dir)


def test_actual_adapter_quarantine_and_foreign_boundary(actual_adapter):
    for mode in ('quarantine', 'foreign', 'sessions', 'sessions_after', 'reset_failures'):
        binary = actual_adapter
        result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=120)
        assert result.returncode == 0 and 'PASS actual adapter' in result.stdout, result.stdout + result.stderr[-6000:]


@pytest.mark.asyncio
async def test_actual_adapter_samples_fence_unchanged_m1_parser_and_rpc(actual_adapter, monkeypatch):
    from test_net_controller import controller
    from test_net_transport import FakeAPI, TextState

    result = subprocess.run([str(actual_adapter), 'sessions'], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    samples = {event: json.loads(payload) for line in result.stdout.splitlines() if line.startswith('TRACE ')
               for _, event, payload in [line.split(' ', 2)]}
    active, inactive, recovered = (samples[name] for name in ('active', 'quarantined', 'recovered'))
    for status in (active, inactive, recovered):
        assert status['protocol_version'] == 3
        assert status['component_version'] == COMPONENT_VERSION
    assert active['epoch'] == 7 and inactive['epoch'] == 0 and not inactive['configured']
    assert len({active['session'], inactive['session'], recovered['session']}) == 3
    assert active['boot'] == inactive['boot'] == recovered['boot']
    assert active['public_key'] == inactive['public_key'] == recovered['public_key']
    initial = active

    def factory(*args, **kwargs):
        api = FakeAPI(*args, **kwargs)
        api.initial = initial
        return api

    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=factory, TextSensorState=TextState, APIConnectionError=ConnectionError))

    async def connect(sample):
        nonlocal initial
        initial = sample
        client = controller.NetNodeClient('127.0.0.1', 'test-noise-key', 'test-adapter', timeout=.3)
        await client.connect(attempts=1)
        await client.client.sent.get()
        client.client.auto = False
        return client, client.client

    client, api = await connect(active)
    api.emit(2, inactive)
    assert client.status == inactive  # Real parser accepts new-context epoch0.
    api.emit(2, active)
    assert client.status == inactive  # Old higher-epoch context cannot return.
    api.emit(2, samples['inactive_floor'])
    assert client.status == samples['inactive_floor']
    api.emit(2, recovered)
    assert client.status == recovered
    api.emit(2, inactive)
    assert client.status == recovered
    api.emit(2, samples['reset_active'])
    assert client.status == samples['reset_active'] and client.status['epoch'] == 0
    await client.disconnect()

    # The formerly failing race: a poll sent under old retained epoch crosses a
    # pushed/returned epoch0 incarnation transition. It is unknown, never a
    # successful old-session sample. Only a fresh connection observes anew.
    for op in ('begin', 'status'):
        client, api = await connect(active)
        pending = asyncio.create_task(client.request(op))
        request = await api.sent.get()
        assert (request.get('session') == active['session']) if op != 'status' else 'session' not in request
        api.emit(2, inactive)
        assert client.status == inactive
        api.emit(1, {**active, 'request': request['request']})  # Delayed old ACK/full reply.
        with pytest.raises(controller.NetError, match=r'session changed.*unknown'):
            await pending
        assert api.disconnected and client.status is None and api.sent.empty()
        await client.disconnect()

    # Explicit recovery uses the latest observed inactive incarnation. `credentials`
    # is session-rotating, so the fresh full sample is expected rather than a fence
    # violation: the caller keeps waiting for the correlated compact ACK under the
    # new session. This anonymous reset never sends that ACK, so the outcome is
    # reported unknown only when the (deliberately short) client timeout expires.
    client, api = await connect(inactive)
    pending = asyncio.create_task(client.request('credentials', anchor=inactive['anchor'], cert='test-only'))
    request = await api.sent.get()
    assert request['session'] == inactive['session']
    assert recovered['request'] == 0
    started = time.monotonic()
    api.emit(2, recovered)
    assert client.status == recovered  # The new incarnation is accepted while the ACK is pending.
    with pytest.raises(controller.NetError, match=r'credentials: no reply; outcome may be unknown'):
        await pending
    assert time.monotonic() - started < 2  # Bounded by the client timeout, never an indefinite stall.
    assert api.disconnected and api.sent.empty()  # No mutation retry.
    await client.disconnect()
    client, api = await connect(recovered)
    assert client.status == recovered and api.sent.empty()
    await client.disconnect()


def test_firmware_crypto_matches_rfc8032_and_libsodium(tmp_path, firmware_sodium, component_include_dir):
    port = firmware_sodium
    source = port / 'libsodium/src/libsodium'
    ref10 = tmp_path / 'ref10.o'
    result = subprocess.run(['gcc', '-c', '-O1', '-DCONFIGURED=1', '-I', str(source / 'include/sodium'),
                             '-I', str(port / 'port_include'), '-Wno-unused-function',
                             str(port / PORT_FILE), '-o', str(ref10)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    binary = tmp_path / 'net-crypto'
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
                             '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/net_crypto.cpp'),
                             str(ref10), '-o', str(binary), '-lsodium'], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0 and 'PASS crypto' in result.stdout, result.stdout + result.stderr[-4000:]


def test_member_noise_aead_matches_libsodium(tmp_path, firmware_sodium, component_include_dir):
    port = firmware_sodium
    source = port / 'libsodium/src/libsodium'
    objects = []
    for name in ('crypto_stream/chacha20/ref/chacha20_ref.c', 'crypto_onetimeauth/poly1305/donna/poly1305_donna.c'):
        target = tmp_path / (Path(name).stem + '.o')
        result = subprocess.run(['gcc', '-c', '-O1', '-DCONFIGURED=1', '-I', str(source), '-I',
                                 str(source / 'include/sodium'), '-I', str(port / 'port_include'),
                                 '-Wno-unused-function', str(source / name), '-o', str(target)],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr[-4000:]
        objects.append(str(target))
    binary = tmp_path / 'member-aead'
    # The port's headers come after the system ones: only sodium_esphome.h
    # (and its patch marker) is taken from the port.
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror', '-DUSE_EDGE_NET_MEMBER',
                             '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-I', str(ROOT), '-I', str(component_include_dir), '-idirafter', str(port / 'port_include'),
                             '-idirafter', str(source / 'include'), str(ROOT / 'tests/member_aead.cpp'), *objects,
                             '-o', str(binary), '-lsodium'], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0 and 'PASS member aead' in result.stdout, result.stdout + result.stderr[-4000:]
