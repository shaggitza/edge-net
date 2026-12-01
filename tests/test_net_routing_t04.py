"""T04 bounded routes and actual signed/encrypted native Node delivery; no hardware."""

import subprocess
from pathlib import Path

import pytest
from test_net_sim import sim as sim

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def routing(tmp_path_factory, sim, component_include_dir):
    binary = tmp_path_factory.mktemp('routing-t04') / 'routing'
    result = subprocess.run(
        ['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
         '-DT04_BUDGET_API', '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/net_routing_t04.cpp'),
         '-o', str(binary), '-lsodium'], capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    return binary, sim.directory


@pytest.mark.parametrize('mode', ['shortcut', 'oracle', 'controls', 'unicast', 'multicast',
                                  'unicast8', 'unicast9', 'multicast8', 'multicast9'])
def test_bounded_routes_and_encrypted_delivery(routing, mode):
    binary, images = routing
    result = subprocess.run([str(binary), str(images), mode], capture_output=True, text=True,
                            timeout=600, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[-1].startswith('PASS')
