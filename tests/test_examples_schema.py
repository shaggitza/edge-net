"""Validate every bundled example with real ESPHome and pin its socket budget.

Each example is loaded through ESPHome's own ``read_config`` path (what
``esphome config`` runs, including final validation) in a fresh interpreter, so
no CORE state leaks between examples. The socket consumer registrations read
back afterwards are exactly what ``socket.consume_sockets`` recorded, which is
the budget ESPHome's platform layer (bsd_sockets, lwip_sockets, lwip_tcp) sizes
its socket pool from.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
EXAMPLES = (
    "host-node",
    "esp32-idf-node",
    "esp32-arduino-node",
    "esp32c3-node",
    "esp32-gateway-zigbee",
    "esp8266-member",
    "bk7231t-node",
)

# Run inside the ESPHome interpreter: validate, then report the socket counts
# registered by component validators plus whether the API key is the reserved
# all-zero Noise key. Printed as JSON on a marked line so log output is free.
VALIDATE_SCRIPT = """
import base64
import json
import sys
from pathlib import Path

from esphome.components import socket
from esphome.config import read_config
from esphome.core import CORE

CORE.config_path = Path(sys.argv[1]).resolve()
config = read_config({}, skip_external_update=True)
result = {"valid": config is not None and not config.errors}
if not result["valid"]:
    result["errors"] = [str(error) for error in getattr(config, "errors", []) or []]
else:
    encryption = (config.get("api") or {}).get("encryption") or {}
    key = encryption.get("key")
    try:
        result["noise_key_all_zero"] = key is not None and (
            base64.b64decode(str(key)) == bytes(32)
        )
    except ValueError:
        result["noise_key_all_zero"] = False
    result["sockets"] = {
        kind: CORE.data.get(consumer_key, {})
        for kind, consumer_key in (
            ("tcp", socket.KEY_SOCKET_CONSUMERS_TCP),
            ("udp", socket.KEY_SOCKET_CONSUMERS_UDP),
            ("tcp_listen", socket.KEY_SOCKET_CONSUMERS_TCP_LISTEN),
        )
    }
print("EDGE_NET_VALIDATION:" + json.dumps(result, sort_keys=True))
"""


def _has_esphome(interpreter):
    result = subprocess.run(
        [*interpreter, "-c", "from esphome.const import __version__"],
        env=ENV, capture_output=True, text=True, timeout=30,
    )
    return result.returncode == 0


@pytest.fixture(scope="module")
def esphome_python():
    if override := os.environ.get("EDGE_NET_ESPHOME_PYTHON"):
        python = shutil.which(override)
        if python:
            interpreter = [str(Path(python).absolute())]
            if _has_esphome(interpreter):
                return interpreter
        pytest.fail("EDGE_NET_ESPHOME_PYTHON must point to a Python with ESPHome installed")

    if cli := shutil.which("esphome"):
        # A console script usually points at its venv interpreter. Also check
        # beside it for entry points wrapped by a shell (e.g. long venv paths).
        entry_point = Path(cli).absolute()
        with entry_point.open("rb") as stream:
            shebang = stream.readline(512).decode("utf-8", errors="replace")
        interpreter = shlex.split(shebang[2:]) if shebang.startswith("#!") else []
        if interpreter and shutil.which(interpreter[0]) and _has_esphome(interpreter):
            return interpreter
        if python := shutil.which("python", path=str(entry_point.parent)):
            if _has_esphome([python]):
                return [python]

    if _has_esphome([sys.executable]):
        return [sys.executable]
    pytest.skip("esphome package not installed in this environment")


def _validate(esphome_python, config_path):
    result = subprocess.run(
        [*esphome_python, "-c", VALIDATE_SCRIPT, str(config_path)],
        cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    marker = "EDGE_NET_VALIDATION:"
    for line in result.stdout.splitlines():
        if line.startswith(marker):
            return json.loads(line[len(marker):])
    pytest.fail(
        f"ESPHome produced no validation result for {config_path}:\n"
        f"{result.stdout}\n{result.stderr}"
    )


def _write_three_scope_example(directory):
    """Derive a three-scope node from the ESP-IDF example, ports kept distinct."""
    path = ROOT / "examples" / "esp32-idf-node.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    config["esphome"]["name"] = "edge-net-three-scope-node"
    config["external_components"][0]["source"]["path"] = str(ROOT / "components")
    config["edge_net"]["scopes"] = [
        {"scope": 1, "type": "ip", "port": 19701},
        {"scope": 2, "type": "ip", "port": 19702},
        {"scope": 3, "type": "ip", "port": 19703},
    ]
    target = directory / "esp32-three-scope-node.yaml"
    target.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return target


@pytest.fixture(scope="module")
def validation_results(esphome_python, tmp_path_factory):
    results = {
        name: _validate(esphome_python, ROOT / "examples" / f"{name}.yaml")
        for name in EXAMPLES
    }
    results["three-scope-node"] = _validate(
        esphome_python, _write_three_scope_example(tmp_path_factory.mktemp("three-scope"))
    )
    return results


def test_example_catalog_is_complete():
    bundled = {path.stem for path in (ROOT / "examples").glob("*.yaml")}
    assert bundled == set(EXAMPLES)


@pytest.mark.parametrize("name", EXAMPLES)
def test_example_validates_with_real_esphome(validation_results, name):
    result = validation_results[name]
    assert result["valid"], f"{name} failed ESPHome validation: {result.get('errors')}"


@pytest.mark.parametrize("name", EXAMPLES)
def test_example_avoids_reserved_all_zero_noise_key(validation_results, name):
    assert validation_results[name].get("noise_key_all_zero") is False, name


@pytest.mark.parametrize(
    "name",
    ["host-node", "esp32-idf-node", "esp32-arduino-node", "esp32c3-node", "bk7231t-node"],
)
def test_single_scope_node_registers_one_udp_socket(validation_results, name):
    result = validation_results[name]
    assert result.get("sockets", {}).get("udp", {}).get("edge_net") == 1, result


def test_three_scope_node_registers_three_udp_sockets(validation_results):
    result = validation_results["three-scope-node"]
    assert result.get("sockets", {}).get("udp", {}).get("edge_net") == 3, result


def test_zigbee_gateway_registers_udp_and_zigbee_tcp_sockets(validation_results):
    result = validation_results["esp32-gateway-zigbee"]
    sockets = result.get("sockets", {})
    assert sockets.get("udp", {}).get("edge_net") == 1, result
    assert sockets.get("tcp", {}).get("edge_net.zigbee") == 1, result


def test_esp8266_member_registers_no_socket_component_edge_net_sockets(validation_results):
    result = validation_results["esp8266-member"]
    assert result["valid"]
    for kind in ("tcp", "udp", "tcp_listen"):
        registered = {
            consumer: count
            for consumer, count in result["sockets"][kind].items()
            if consumer.startswith("edge_net")
        }
        assert registered == {}, (kind, result["sockets"])
