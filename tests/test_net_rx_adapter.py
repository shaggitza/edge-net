"""Real edge_net.cpp scheduling with inert sockets/clock and real core/crypto.

No ESPHome installation, OS socket, device, application setup or FileStore I/O.
The shim header only supplies the ESPHome API surface this adapter consumes.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHIM_HEADERS = (
    'core/defines.h',
    'core/component.h',
    'core/entity_base.h',
    'core/application.h',
    'core/hal.h',
    'core/helpers.h',
    'core/log.h',
    'components/text_sensor/text_sensor.h',
    'components/api/api_server.h',
    'components/api/user_services.h',
    'components/socket/socket.h',
    'components/network/util.h',
)


@pytest.fixture(scope='module')
def rx_adapter(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-rx-adapter')
    for name in SHIM_HEADERS:
        header = directory / 'esphome' / name
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text('#pragma once\n#include "net_rx_adapter_support.h"\n')
    binary = directory / 'net-rx-adapter'
    result = subprocess.run(
        ['g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
         '-Wno-unused-parameter', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
         '-fno-pie', '-no-pie', '-DEDGE_NET_SODIUM_SIGN', '-DUSE_SOCKET_IMPL_BSD_SOCKETS',
         '-I', str(directory), '-I', str(ROOT / 'tests'), '-I', str(ROOT), '-I', str(component_include_dir),
         str(ROOT / 'tests/net_rx_adapter.cpp'), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, timeout=180,
    )
    if result.returncode:
        print(result.stderr[-8000:], flush=True)
    assert result.returncode == 0, result.stderr[-8000:]
    return binary


@pytest.mark.parametrize('case', ['budget', 'fairness', 'deadline', 'exact_deadline',
                                  'overshoot', 'wrap', 'changes', 'physical', 'progress', 'merge',
                                  'dependency', 'admission_no_loss', 'storm23_16', 'storm23_32', 'storm24_32', 'storm26_32',
                                  'observation_metadata', 'observation_q', 'observation_mtu27',
                                  'observation_lost', 'observation_b', 'observation_match', 'observation_mismatch',
                                  'observation_error', 'observation_negative', 'observation_vanished',
                                  'observation_unsupported', 'observation_nonrenew',
                                  'observation_lifecycle', 'observation_multiscope',
                                  'observation_member', 'observation_unrelated'])
def test_actual_socket_rx_service(rx_adapter, case):
    result = subprocess.run([str(rx_adapter), case], capture_output=True, text=True, timeout=120)
    print(result.stdout + result.stderr[-8000:], end='', flush=True)
    assert result.returncode == 0, result.stdout + result.stderr[-8000:]
    assert result.stdout.endswith('PASS actual production RX adapter\n')
