"""Real ESPHome scope regression driver; run with an installed ESPHome package.

No sockets, devices, fake validators or dependency changes. Schema-path allows
replaying the same cases against an immutable pre-T05 schema without swapping
checkout files. Full-config cases also run ESPHome's actual C++ code generator.
"""

import argparse
import copy
import importlib.util
import io
import json
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_schema(path):
    spec = importlib.util.spec_from_file_location("edge_scope_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def raw(module, value, platform="host"):
    from esphome.core import CORE

    CORE.reset()
    CORE.data["core"] = {"target_platform": platform, "target_framework": "arduino"}
    return module.CONFIG_SCHEMA(copy.deepcopy(value))


def collisions(module, legacy):
    from esphome import config_validation as cv

    cases = [
        [{"scope": 11}, {"scope": 22}],
        [{"scope": 11, "port": 19701}, {"scope": 22}],
        [{"scope": 11}, {"scope": 22, "port": 19701}],
        [{"scope": 11, "port": 21001}, {"scope": 22, "port": 21001}],
        [{"scope": 11, "broadcast": "192.0.2.255"},
         {"scope": 22, "broadcast": "198.51.100.255"}],
    ]
    for a, b in [("ip", "ieee802154"), ("ieee802154", "ieee802154"),
                 ("ip", "ble"), ("ble", "ieee802154"), ("ble", "ble")]:
        cases.append([{"scope": n, "type": kind,
                       **({"mtu": 27, "emulated": True} if kind == "ble" else {})}
                      for n, kind in [(11, a), (22, b)]])
    count = 0
    for platform in ("host", "esp32", "bk72xx", "esp8266"):
        for mode in ({}, {"mode": "node"}):
            for scopes in cases:
                config = {**mode, "scopes": scopes}
                if platform == "esp8266" and mode and not legacy:
                    rejects_esp8266_node(module, config)
                elif platform == "esp8266" and not mode:
                    # Existing default-member/node-only error takes precedence.
                    try:
                        raw(module, config, platform)
                    except cv.Invalid as error:
                        assert "member" in str(error)
                    else:
                        raise AssertionError("member must reject explicit scopes")
                elif legacy:
                    value = raw(module, config, platform)
                    assert len(value["scopes"]) == 2
                    assert value["scopes"][0]["udp"]["port"] == value["scopes"][1]["udp"]["port"]
                else:
                    try:
                        raw(module, config, platform)
                    except cv.Invalid as error:
                        text = str(error)
                        port = scopes[0].get("port", 19701)
                        assert all(word in text for word in ("11", "22", str(port), "distinct", "UDP")), text
                    else:
                        raise AssertionError(f"ambiguous scope ports accepted: {config}")
                count += 1
    # A later collision must not be missed at the four-scope boundary.
    config = {"scopes": [{"scope": 1, "port": 21001}, {"scope": 11},
                         {"scope": 3, "port": 21003}, {"scope": 22, "port": 19701}]}
    if legacy:
        assert len(raw(module, config)["scopes"]) == 4
    else:
        try:
            raw(module, config)
        except cv.Invalid as error:
            assert all(word in str(error) for word in ("11", "22", "19701", "distinct"))
        else:
            raise AssertionError("four-scope late collision accepted")
    return count + 1


def rejects_esp8266_node(module, config):
    from esphome import config_validation as cv

    try:
        raw(module, config, "esp8266")
    except cv.Invalid as error:
        text = str(error).lower()
        assert "esp8266" in text and "node" in text, text
    else:
        raise AssertionError(f"ESP8266 accepted explicit node mode: {config}")


def positives(module, legacy):
    count = 0
    for platform in ("host", "esp32", "bk72xx", "rtl87xx", "ln882x", "esp8266"):
        modes = ({}, {"mode": "auto"}, {"mode": "member"})
        if platform != "esp8266" or legacy:
            modes += ({"mode": "node"},)
        for mode in modes:
            for port in (None, 1, 19701, 65535):
                value = raw(module, {**mode, **({"port": port} if port else {})}, platform)
                member = mode.get("mode") == "member" or (mode.get("mode", "auto") == "auto" and platform == "esp8266")
                assert value["mode"] == ("member" if member else "node")
                scope = value["scopes"][0]
                assert scope["scope"] == 1 and scope["type"] == "ip" and scope["mtu"] == 508
                if member and platform == "esp8266":
                    assert scope["lwip"] == {"port": port or 19701, "address": "255.255.255.255"}
                    assert "udp" not in scope
                else:
                    assert scope["udp"]["port"] == (port or 19701)
                count += 1
        scoped_modes = ("auto", "node") if platform != "esp8266" else ("node",) if legacy else ()
        for mode in scoped_modes:
            scopes = [{"scope": 1}, {"scope": 2, "port": 1, "mtu": 27},
                      {"scope": 3, "port": 65535, "type": "ieee802154"},
                      {"scope": 255, "port": 21004, "type": "ble", "emulated": True, "mtu": 27}]
            value = raw(module, {"mode": mode, "scopes": scopes, "neighbours": 32,
                                 "node_id": 253}, platform)
            assert len(value["scopes"]) == 4 and value["neighbours"] == 32
            assert value["node_id"] == 253
            assert [s["udp"]["port"] for s in value["scopes"]] == [19701, 1, 65535, 21004]
            count += 1
    # Real BLE does not get a synthetic UDP port, even alongside default UDP.
    for order in (False, True):
        scopes = [{"scope": 11}, {"scope": 22, "type": "ble", "mtu": 27,
                                   "ble_tracker_id": "tracker"}]
        value = raw(module, {"scopes": scopes[::-1] if order else scopes}, "esp32")
        assert sum("udp" in s for s in value["scopes"]) == 1
        count += 1
    # Three UDP scopes plus genuine BLE still fill all four supported slots.
    value = raw(module, {"scopes": [
        {"scope": 1}, {"scope": 2, "port": 19702, "type": "ieee802154"},
        {"scope": 3, "type": "ble", "mtu": 27, "emulated": True, "port": 19703},
        {"scope": 4, "type": "ble", "mtu": 27, "ble_tracker_id": "tracker"},
    ]}, "esp32")
    assert len(value["scopes"]) == 4 and sum("udp" in s for s in value["scopes"]) == 3
    count += 1
    value = raw(module, {"scopes": [
        {"scope": 1, "type": "ble", "mtu": 27, "ble_tracker_id": "tracker"},
        {"scope": 2, "type": "ble", "mtu": 27, "ble_tracker_id": "tracker"},
    ]}, "esp32")
    assert all("udp" not in s for s in value["scopes"])
    count += 1
    value = raw(module, {"port": 21000, "broadcast": "192.0.2.255"})
    assert str(value["scopes"][0]["udp"]["addresses"][0]) == "192.0.2.255"
    assert value["scopes"][0]["udp"]["port"] == 21000
    count += 1
    # SCOPE_SCHEMA itself normalizes raw type and creates real UDP defaults.
    for kind in ("IP", "IEEE802154", "BLE"):
        value = module.SCOPE_SCHEMA({"scope": 1, "type": kind,
                                     **({"mtu": 27, "emulated": True} if kind == "BLE" else {})})
        assert value["type"] == kind.lower() and value["udp"]["port"] == 19701
        count += 1
    return count


def invalids(module, legacy):
    from esphome import config_validation as cv

    scopes = [[], [{"scope": n, "port": 21000 + n} for n in range(1, 6)],
              [{"scope": 1}, {"scope": 1, "port": 21002}],
              [{"scope": 0}], [{"scope": 256}]]
    for fields in ({"port": 0}, {"port": 65536}, {"port": "not-a-port"},
                   {"type": "thread"}, {"type": "ip", "emulated": True},
                   {"type": "ieee802154", "emulated": True},
                   {"type": "ip", "ble_tracker_id": "tracker"},
                   {"type": "ieee802154", "ble_tracker_id": "tracker"},
                   {"mtu": 26}, {"mtu": 509}, {"cost": 0}, {"cost": 101},
                   {"type": "ble", "mtu": 27},
                   {"type": "ble", "mtu": 28, "ble_tracker_id": "tracker"},
                   {"type": "ble", "mtu": 27, "ble_tracker_id": "tracker", "port": 21000},
                   {"type": "ble", "mtu": 27, "ble_tracker_id": "tracker", "broadcast": "192.0.2.255"},
                   {"type": "ble", "mtu": 27, "emulated": True, "ble_tracker_id": "tracker"},
                   {"type": "ble", "mtu": 508, "emulated": True},
                   {"broadcast": "not-an-ip"}, {"broadcast": "2001:db8::1"}):
        scopes.append([{"scope": 1, **fields}])
    configs = [{"scopes": s} for s in scopes]
    configs += [{"scopes": [{"scope": 1}], key: value} for key, value in
                [("port", 21001), ("broadcast", "192.0.2.255")]]
    configs += [{"mode": "member", "scopes": [{"scope": 1}]},
                {"mode": "member", "node_id": 1}, {"mode": "bogus"},
                {"neighbours": 33}, {"neighbours": 0}, {"node_id": 254}]
    for config in configs:
        try:
            raw(module, config)
        except cv.Invalid:
            pass
        else:
            raise AssertionError(f"existing invalid config accepted: {config}")
    try:
        raw(module, {}, "unsupported-platform")
    except cv.Invalid:
        pass
    else:
        raise AssertionError("unsupported platform accepted")
    if not legacy:
        rejects_esp8266_node(module, {"mode": "node"})
    return len(configs) + 1 + (not legacy)


def full_configs(legacy):
    import yaml
    from esphome.__main__ import generate_cpp_contents
    from esphome.config import read_config
    from esphome.core import CORE

    cases = [
        ("default", {"host": {}}, {}, ["set_node(0)", "add_ip(1, 19701"]),
        ("four", {"host": {}}, {"mode": "node", "neighbours": 32, "scopes": [
            {"scope": 1}, {"scope": 2, "type": "ieee802154", "port": 21002},
            {"scope": 3, "type": "ble", "mtu": 27, "emulated": True, "port": 21003},
            {"scope": 255, "port": 65535}]},
         ["set_neighbours(32)", "add_scope(255, 1, 508, 1)", "add_ip(3, 21003", "add_ip(255, 65535"]),
        ("member", {"host": {}}, {"mode": "member", "port": 21005},
         ["MemberComponent()", "set_udp(", "set_listen_port(21005)"]),
        ("8266-member", {"esp8266": {"board": "esp01_1m"},
                         "wifi": {"ssid": "schema-test", "password": "test-only-password"}}, {},
         ["MemberComponent()", "set_link(19701, 4294967295UL)"]),
        ("8266-node", {"esp8266": {"board": "esp01_1m"},
                       "wifi": {"ssid": "schema-test", "password": "test-only-password"}},
         {"mode": "node"}, []),
        ("real-ble", {"esp32": {"board": "esp32dev", "framework": {"type": "esp-idf"}},
                      "esp32_ble_tracker": {"id": "tracker"},
                      "wifi": {"ssid": "schema-test", "password": "test-only-password"}},
         {"scopes": [{"scope": 11}, {"scope": 22, "type": "ble", "mtu": 27,
                                       "ble_tracker_id": "tracker"}]},
         ["add_ip(11, 19701", "register_listener(", "add_ble(22)"]),
        ("collision", {"host": {}}, {"scopes": [{"scope": 11}, {"scope": 22}]}, []),
        ("ble-missing-tracker", {"esp32": {"board": "esp32dev"},
                                 "wifi": {"ssid": "schema-test", "password": "test-only-password"}},
         {"scopes": [{"scope": 1, "type": "ble", "mtu": 27}]}, []),
    ]
    with tempfile.TemporaryDirectory(prefix="edge-scope-full-") as directory:
        for name, platform, edge, expected in cases:
            CORE.reset()
            path = Path(directory) / f"{name}.yaml"
            path.write_text(yaml.safe_dump({
                "esphome": {"name": f"schema-{name}", "build_path": str(Path(directory) / "build")},
                **platform, "api": {}, "logger": {},
                "external_components": [{"source": {"type": "local", "path": str(ROOT / "components")},
                                         "components": ["edge_net", "edge_net_core", "edge_native_core"]}],
                "edge_net": edge,
            }))
            CORE.config_path = path
            diagnostics = io.StringIO()
            with redirect_stdout(diagnostics):
                config = read_config({})
            message = diagnostics.getvalue()
            print(message, end="")
            if name == "8266-node" and not legacy:
                assert config is None, "full normalization accepted ESP8266 node mode"
                assert "esp8266" in message.lower() and "node" in message.lower(), message
                continue
            if name == "ble-missing-tracker" or (name == "collision" and not legacy):
                assert config is None, f"full normalization accepted {name}"
                expected_error = ("A BLE scope uses advertisements via ble_tracker_id, not UDP"
                                  if name == "ble-missing-tracker" else
                                  "Scopes 11 and 22 share local UDP port 19701")
                assert expected_error in message, (name, message)
                continue
            assert config is not None, f"full normalization rejected {name}"
            CORE.config = config
            generate_cpp_contents(config)
            code = CORE.cpp_main_section
            for text in expected:
                assert text in code, (name, text, code)
            if name == "real-ble":
                assert "add_ip(22," not in code
            if name == "four":
                assert code.count("->add_scope(") == 4 and code.count("->add_ip(") == 4
    return len(cases)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema", type=Path, default=ROOT / "components/edge_net/__init__.py")
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--group", choices=["collisions", "positives", "invalids", "full"], required=True)
    args = parser.parse_args()
    if args.group == "full":
        assert args.schema == ROOT / "components/edge_net/__init__.py", "full uses actual external component"
        count = full_configs(args.legacy)
    else:
        module = load_schema(args.schema)
        count = {"collisions": lambda: collisions(module, args.legacy),
                 "positives": lambda: positives(module, args.legacy),
                 "invalids": lambda: invalids(module, args.legacy)}[args.group]()
    from esphome.const import __version__

    print(json.dumps({"group": args.group, "cases": count, "legacy": args.legacy,
                      "esphome": __version__, "result": "PASS"}))


if __name__ == "__main__":
    main()
