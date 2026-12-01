"""Zero-configuration link-state mesh node.

`edge_net:` on its own is a complete configuration: the node joins the mesh over
UDP on its network (broadcast only to discover neighbours, unicast otherwise),
exports every non-internal binary sensor, switch, light, sensor and text sensor as a topic keyed "<domain>.<object_id>", and
registers the `edge_net_request` API action and two diagnostic text sensors HA
uses to enrol it. Rules, subscriptions and command routes are never configured
here: HA plans them from its automations and the mesh replicates them.

Optional settings are for unusual networks (several broadcast domains, BLE,
Thread) and for gateways that represent devices which are not mesh nodes.

`mode: member` (the default on ESP8266) builds a mesh member instead: no
routing, rules or public-key code, just its entities over one encrypted
session to an entry node HA picks, which represents them in the mesh.
"""

import logging
import re

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components import socket, text_sensor, udp
from esphome.const import CONF_ID, CONF_NAME
from esphome.core import CORE

# Header-only cores: ESPHome's generated esphome.h includes every header, but
# nothing a member does not call is compiled into it.
MEMBER_AUTO_LOAD = ["edge_net_core", "edge_native_core", "text_sensor", "udp"]


def AUTO_LOAD(config=None):
    # A falsy config is a tooling probe: report everything a node may load.
    if config and config.get("mode") == "member":
        # ESP8266 members use lwIP's raw UDP API directly (member.h).
        return [c for c in MEMBER_AUTO_LOAD if c != "udp" or not CORE.is_esp8266]
    # JSON only for the zigbee2mqtt bridge; HA's channel uses flat_json.h.
    if config and not config.get("zigbee2mqtt"):
        return [*MEMBER_AUTO_LOAD, "socket"]
    return [*MEMBER_AUTO_LOAD, "json", "socket"]


DEPENDENCIES = ["api"]
ns = cg.esphome_ns.namespace("edge_net")
NetComponent = ns.class_("NetComponent", cg.Component)
MemberComponent = ns.class_("MemberComponent", cg.Component)
NODE_ONLY = ("node_id", "scopes", "events", "foreign", "zigbee2mqtt")
LINK_TYPES = {"ip": 1, "ble": 2, "ieee802154": 3}
DEFAULT_PORT = 19701


def _key(value):
    value = cv.string_strict(value)
    if len(value) > 64 or not re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", value):
        raise cv.Invalid("A key is '<domain>.<object_id>', at most 64 characters")
    return value


def _mqtt_name(value):
    value = cv.string_strict(value)
    if not value or len(value) > 64 or any(c in value for c in "+#\0\"") or value.startswith("/"):
        raise cv.Invalid("Invalid zigbee2mqtt name")
    return value


def _property(value):
    value = cv.string_strict(value)
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", value):
        raise cv.Invalid("A zigbee2mqtt property is a plain identifier")
    return value


def _unique(field):
    def check(values):
        seen = [value[field] for value in values]
        if len(seen) != len(set(seen)):
            raise cv.Invalid(f"Duplicate {field}")
        return values
    return check


def _zigbee_device(config):
    if config["kind"] == "event" and config["commandable"]:
        raise cv.Invalid("Event topics cannot be commanded")
    return config


ZIGBEE_DEVICE_SCHEMA = cv.All(cv.Schema({
    # The node-local key HA's mapping uses for this foreign device.
    cv.Required("key"): _key,
    cv.Required("device"): _mqtt_name,
    # Inserted verbatim into the JSON command, so only a plain identifier.
    cv.Optional("property", default="state"): _property,
    cv.Optional("invert", default=False): cv.boolean,
    cv.Optional("commandable", default=False): cv.boolean,
    cv.Optional("kind", default="state"): cv.one_of("state", "event", lower=True),
}), _zigbee_device)


def _zigbee(config):
    if config["password"] and not config["username"]:
        raise cv.Invalid("A zigbee2mqtt password needs a username")
    socket.consume_sockets(1, "edge_net.zigbee")(config)
    return config


ZIGBEE_SCHEMA = cv.All(cv.Schema({
    cv.Required("broker"): cv.ipaddress,
    cv.Optional("port", default=1883): cv.port,
    cv.Optional("base_topic", default="zigbee2mqtt"): _mqtt_name,
    cv.Optional("client_id"): cv.All(cv.string_strict, cv.Length(min=1, max=23)),
    cv.Optional("username", default=""): cv.string_strict,
    cv.Optional("password", default=""): cv.string_strict,
    cv.Required("devices"): cv.All(cv.ensure_list(ZIGBEE_DEVICE_SCHEMA), cv.Length(min=1, max=16), _unique("key")),
}), _zigbee)


def _udp(port, broadcast):
    # The scope's transport is an ordinary ESPHome UDP component generated
    # here, so the YAML needs no `udp:` block.
    return udp.CONFIG_SCHEMA({"port": port, "addresses": [broadcast]})


def validate_scope(config):
    if config["type"] == "ble":
        if config["mtu"] != 27:
            raise cv.Invalid("BLE advertisement scopes carry exactly 27-byte datagrams")
        if config["emulated"]:
            # Lab only: a UDP segment with the BLE MTU. Never a real radio.
            if "ble_tracker_id" in config:
                raise cv.Invalid("An emulated BLE scope uses UDP, not a tracker")
        elif "ble_tracker_id" not in config or "port" in config or "broadcast" in config:
            raise cv.Invalid("A BLE scope uses advertisements via ble_tracker_id, not UDP")
    elif config["emulated"]:
        raise cv.Invalid("Only BLE scopes are emulated; IP and Thread scopes are real UDP")
    elif "ble_tracker_id" in config:
        raise cv.Invalid("IP and IEEE 802.15.4 (Thread) scopes use UDP")
    if config["type"] != "ble" or config["emulated"]:
        config["udp"] = _udp(config.get("port", DEFAULT_PORT), config.get("broadcast", "255.255.255.255"))
    return config


SCOPE_SCHEMA = cv.All(cv.Schema({
    cv.Required("scope"): cv.int_range(min=1, max=255),
    cv.Optional("type", default="ip"): cv.one_of(*LINK_TYPES, lower=True),
    cv.Optional("mtu", default=508): cv.int_range(min=27, max=508),
    cv.Optional("cost", default=1): cv.int_range(min=1, max=100),
    cv.Optional("emulated", default=False): cv.boolean,
    cv.Optional("port"): cv.port,
    cv.Optional("broadcast"): cv.ipv4address,
    cv.Optional("ble_tracker_id"): cv.use_id(
        cg.esphome_ns.namespace("esp32_ble_tracker").class_("ESP32BLETracker")),
}), validate_scope)


def _default_scopes(config):
    if "scopes" in config:
        if "port" in config or "broadcast" in config:
            raise cv.Invalid("With explicit scopes, set port and broadcast per scope")
        return config
    config["scopes"] = [SCOPE_SCHEMA({"scope": 1, "port": config.get("port", DEFAULT_PORT),
                                      "broadcast": config.get("broadcast", "255.255.255.255")})]
    return config


def _distinct_udp_ports(config):
    # SocketLink binds AF_INET/INADDR_ANY per scope, not an interface. Different
    # scope IDs/broadcast destinations cannot demultiplex shared-port unicast.
    ports = {}
    for scope in config["scopes"]:
        if "udp" not in scope:  # Genuine radio BLE has no local UDP endpoint.
            continue
        port = scope["udp"]["port"]  # Already normalized, including DEFAULT_PORT.
        if port in ports:
            raise cv.Invalid(
                f"Scopes {ports[port]} and {scope['scope']} share local UDP port {port}; "
                "use distinct ports for UDP scopes. Different broadcast addresses "
                "do not isolate wildcard receive sockets.", path=["scopes"])
        ports[port] = scope["scope"]
    return config


def _diagnostic(name):
    return text_sensor.text_sensor_schema(text_sensor.TextSensor, entity_category="diagnostic").extend({
        cv.Optional(CONF_NAME, default=name): cv.string,
        # The JSON exceeds HA's 255-character state limit; HA's plugin reads it
        # over its own API connection, so the HA entity stays disabled.
        cv.Optional("disabled_by_default", default=True): cv.boolean,
    })


def _platform(config):
    if not (CORE.is_host or CORE.is_esp32 or CORE.is_esp8266 or CORE.is_libretiny):
        raise cv.Invalid("edge_net supports Host, ESP32, ESP8266 and LibreTiny (BK72xx, RTL87xx, LN882x)")
    return config


def _member_link(config):
    # An ESP8266 member uses lwIP's raw UDP API, not a UDP component: a declared
    # one would make the device's own `udp:` (packet_transport) ambiguous.
    if config["mode"] == "member" and CORE.is_esp8266:
        for scope in config["scopes"]:
            link = scope.pop("udp")
            scope["lwip"] = {"port": link["port"], "address": str(link["addresses"][0])}
    return config


def _mode(config):
    # ESP8266 (1 MB flash, ~40 KB heap) joins as a member; everything else is a node.
    if config["mode"] == "auto":
        config["mode"] = "member" if CORE.is_esp8266 else "node"
    if config["mode"] == "node" and CORE.is_esp8266:
        # A full node keeps the routing table, certificate and rule state a
        # 40 KB heap cannot hold. Refuse it here rather than fail at link time.
        raise cv.Invalid("ESP8266 supports mode: member only; full node mode requires ESP32, BK72xx, or Host")
    if config["mode"] == "member":
        if used := [key for key in NODE_ONLY if config.get(key) not in (None, [], 0)]:
            raise cv.Invalid(f"A mesh member has no {', '.join(used)} (it is not a mesh node)")
    return config


CONFIG_SCHEMA = cv.All(cv.Schema({
    cv.GenerateID(): cv.declare_id(NetComponent),
    cv.Optional("mode", default="auto"): cv.one_of("auto", "node", "member", lower=True),
    # 0: the node ID comes from the certificate HA issues at enrolment.
    cv.Optional("node_id", default=0): cv.int_range(min=0, max=253),
    cv.Optional("relay", default=True): cv.boolean,
    # Neighbour table per link. Firmware from before 2026-10-25 refuses a HELLO
    # or LSA listing more than 16, so raise it (for more than 17 nodes on one
    # link) only once every node runs newer firmware.
    cv.Optional("neighbours", default=16): cv.int_range(min=1, max=32),
    cv.Optional("port"): cv.port,
    cv.Optional("broadcast"): cv.ipv4address,
    cv.Optional("scopes"): cv.All(cv.ensure_list(SCOPE_SCHEMA), cv.Length(min=1, max=4), _unique("scope")),
    # Entities never exported (in addition to internal ones).
    cv.Optional("exclude", default=[]): cv.ensure_list(cv.use_id(cg.EntityBase)),
    # Binary/text sensors whose changes are occurrences rather than states.
    cv.Optional("events", default=[]): cv.ensure_list(cv.use_id(cg.EntityBase)),
    # Devices that are not mesh nodes (e.g. a plain BLE tag); bindable only
    # while HA's certificate grants ROLE_GATEWAY.
    cv.Optional("foreign", default=[]): cv.ensure_list(cv.use_id(cg.EntityBase)),
    # The mesh keeps every light's on/off state, also when HA or a remote
    # switches it, and restores it after a reboot (a mesh member ignores this).
    cv.Optional("keep_lights", default=True): cv.boolean,
    # Lights fed through a wall switch: switching the power on is a write (the
    # light stays as it came up), not a restored state for the mesh to override.
    cv.Optional("power_on_is_write", default=False): cv.boolean,
    cv.Optional("zigbee2mqtt"): ZIGBEE_SCHEMA,
    cv.Optional("status", default={}): _diagnostic("Edge net status"),
    cv.Optional("reply", default={}): _diagnostic("Edge net reply"),
}).extend(cv.COMPONENT_SCHEMA), _platform, _mode, _default_scopes, _distinct_udp_ports, _member_link)


def _final_validate(config):
    # ESP32 defaults to modem sleep: the AP then holds each datagram for this
    # node until a DTIM beacon, ~100 ms per hop. A full node relays and runs
    # rules, so it is expected to be awake.
    wifi = fv.full_config.get().get("wifi") or {}
    # The default is "light" on ESP32, RP2040 and LN882x: the AP then holds every
    # unicast to the node until its next beacon wake-up.
    if config.get("mode") != "member" and str(wifi.get("power_save_mode", "NONE")).upper() != "NONE":
        logging.getLogger(__name__).warning(
            "edge_net: wifi power_save_mode is not 'none'; every mesh hop to this node waits for a "
            "beacon (~100 ms). Set `wifi: power_save_mode: none` on mains-powered nodes.")
    # One wildcard UDP socket per IP/IEEE 802.15.4 scope and per emulated BLE
    # segment: SocketLink binds one per scope (edge_net.h). AUTO_LOAD has
    # already resolved here, so `socket` is only present in a build that links
    # it. A member registers nothing here: ESP8266 uses lwIP's raw API, and a
    # larger member's `udp:` component declares its own sockets.
    scopes = sum(1 for scope in config["scopes"] if "udp" in scope)
    if scopes and config.get("mode") != "member" and "socket" in CORE.loaded_integrations:
        socket.consume_sockets(scopes, "edge_net", socket.SocketType.UDP)(config)
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


def _action_scratch_size():
    # ESPHome 2026.9-2026.10 build the ESP8266-only PROGMEM scratch buffer that
    # list-entities copies action strings into, sized by this define; the api
    # component emits it only for YAML actions or custom services. The runtime
    # `edge_net_request` action never copies into that buffer, but
    # USE_API_USER_DEFINED_ACTIONS still needs the macro defined on ESP8266, so
    # supply the smallest buffer when the YAML declares no actions. 2026.11
    # dropped the buffer; the macro is then unused, and defining it stays
    # harmless. Never emitted off ESP8266, where nothing reads it.
    if not CORE.is_esp8266:
        return
    api_config = CORE.config.get("api") or {}
    if api_config.get("actions") or api_config.get("custom_services"):
        return  # The api component's own, larger size must win.
    cg.add_define("API_USER_ACTION_STRINGS_SCRATCH_SIZE", 1)


def _request_action():
    # The request action is registered at runtime (setup()), as
    # `api: custom_services: true` would allow.
    cg.add_define("USE_API_USER_DEFINED_ACTIONS")
    cg.add_define("USE_API_CUSTOM_SERVICES")
    _action_scratch_size()
    if "api" in CORE.config:
        # Older api components (2026.7) drop user_services.cpp from the build
        # unless the YAML declares actions or custom services.
        CORE.config["api"]["custom_services"] = True


async def member_to_code(config):
    config[CONF_ID].type = MemberComponent
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add_define("USE_EDGE_NET_MEMBER")
    cg.add(var.set_status(await text_sensor.new_text_sensor(config["status"])))
    cg.add(var.set_reply(await text_sensor.new_text_sensor(config["reply"])))
    _request_action()
    cg.add_library("esphome/libsodium", None)  # Version: see to_code().
    scope = config["scopes"][0]
    if CORE.is_esp8266:
        cg.add_define("USE_EDGE_NET_MEMBER_LWIP")
        address = scope["lwip"]["address"]
        cg.add(var.set_link(scope["lwip"]["port"], int.from_bytes(bytes(int(x) for x in address.split(".")),
                                                                  "little")))
    else:
        await udp.to_code(scope["udp"])
        transport = await cg.get_variable(scope["udp"][CONF_ID])
        cg.add(transport.set_should_listen())
        cg.add(transport.set_should_broadcast())
        cg.add(var.set_udp(transport))
    for entity_id in config["exclude"]:
        cg.add(var.exclude(await cg.get_variable(entity_id)))


async def to_code(config):
    if config["mode"] == "member":
        await member_to_code(config)
        return
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_node(config["node_id"]))
    cg.add(var.set_relay(config["relay"]))
    cg.add(var.set_neighbours(config["neighbours"]))
    cg.add(var.set_status(await text_sensor.new_text_sensor(config["status"])))
    cg.add(var.set_reply(await text_sensor.new_text_sensor(config["reply"])))
    _request_action()
    # Crypto is ESPHome's own libsodium port, already linked for API encryption.
    # No version: the one noise-c requires wins, so each ESPHome release keeps a
    # single copy (2026.7 pins 1.10021.0, 2026.9 1.10021.11).
    cg.add_library("esphome/libsodium", None)
    if CORE.is_bk72xx:
        # LibreTiny builds lwIP from source. Its default ten ARP entries churn
        # on a house-wide unicast mesh (up to 32 nodes, plus HA and gateway).
        # A build flag reaches the SDK's C sources; defines.h does not.
        cg.add_build_flag("-DARP_TABLE_SIZE=40")
    if CORE.is_esp32 and CORE.using_arduino:
        # ESPHome skips its crash handler when Arduino is linked, expecting Arduino's
        # esp_panic_handler wrap, which only its PlatformIO flags enable. Enable it so
        # the last panic's backtrace survives the reset and is reported in the status.
        cg.add_build_flag("-Wl,--wrap=esp_panic_handler")
        cg.add_build_flag("-Wl,-u,__wrap_esp_panic_handler")
        cg.add_define("EDGE_NET_PANIC_CAPTURE")
    for scope in config["scopes"]:
        cg.add(var.add_scope(scope["scope"], LINK_TYPES[scope["type"]], scope["mtu"], scope["cost"]))
        if "udp" in scope and not CORE.is_esp8266:
            # Own socket: unicast to known neighbours, broadcast only for
            # discovery (edge_net.h, SocketLink). An emulated BLE segment stays
            # broadcast-only, like the radio it stands for.
            cg.add(var.add_ip(scope["scope"], scope.get("port", DEFAULT_PORT),
                              str(scope.get("broadcast", "255.255.255.255")), scope["type"] != "ble"))
            continue
        if "udp" in scope:
            await udp.to_code(scope["udp"])
            transport = await cg.get_variable(scope["udp"][CONF_ID])
            cg.add(transport.set_should_listen())
            cg.add(transport.set_should_broadcast())
            cg.add(var.add_udp(scope["scope"], transport))
            continue
        if not CORE.is_esp32:
            raise cv.Invalid("BLE scopes need an ESP32 with esp32_ble_tracker")
        from esphome.components import esp32_ble_tracker

        # add_ble() creates the link; the expression is emitted exactly once,
        # inside the tracker's register_listener() call.
        link = cg.RawExpression(f"{var}->add_ble({scope['scope']})")
        await esp32_ble_tracker.register_ble_device(
            link, {esp32_ble_tracker.CONF_ESP32_BLE_ID: scope["ble_tracker_id"]})
    cg.add(var.set_keep_lights(config["keep_lights"]))
    cg.add(var.set_power_on_is_write(config["power_on_is_write"]))
    for field, method in (("exclude", "exclude"), ("events", "set_event"), ("foreign", "set_foreign")):
        for entity_id in config[field]:
            cg.add(getattr(var, method)(await cg.get_variable(entity_id)))
    if bridge := config.get("zigbee2mqtt"):
        cg.add_define("USE_EDGE_NET_ZIGBEE")  # Without it the gateway is not compiled at all.
        cg.add(var.set_zigbee(str(bridge["broker"]), bridge["port"], bridge["base_topic"],
                              bridge.get("client_id", f"edge-net-{CORE.name}"[:23]),
                              bridge["username"], bridge["password"]))
        for device in bridge["devices"]:
            cg.add(var.add_zigbee_device(device["key"], 2 if device["kind"] == "event" else 1,
                                         device["commandable"], device["device"], device["property"],
                                         device["invert"]))
