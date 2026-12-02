"""Failing-first regression tests for protocol-safety design 4e (A04, V01, V02).

Each scenario runs real ``edge_net_core`` nodes in a deterministic miniature
mesh (``tests/net_cmd_desired_a04_v02.cpp``) with real Ed25519/ChaCha20 crypto
and can hold encrypted datagrams in flight for an ordered late delivery. The
assertions state the invariants the 4e slice must add, so on the 851a81e
baseline every scenario fails:

* ``a04`` — a CMD issued under rule 1 is delivered after both ends adopted an
  epoch that removed rule 1, while a sibling rule still grants the same
  actuator topics, and past the 30 s ACTION horizon. It must not move the
  actuator.
* ``v02`` — a delayed same-producer desired write (ON) arrives after a newer
  write (OFF) with a small arrival-relative age. It must not win.
* ``v01_collision`` — 65,537 writes in one boot then a rebooted write reuse the
  legacy ``(boot << 16) | seq`` id; the keeper must still take the newer write.
* ``v01_recovery`` — an isolated owner commits a newer ON, crashes and
  reconnects; the keeper's older OFF replica must not fire a physical OFF.

Host simulation only: no radio, ESP32 or production device is involved.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS = ['a04', 'v02', 'v01_collision', 'v01_recovery']


@pytest.fixture(scope='module')
def harness(tmp_path_factory, component_include_dir):
    from test_net_sim import PROGRAMS

    directory = tmp_path_factory.mktemp('cmd-desired-a04-v02')
    for name in ('switch_on', 'switch_off'):
        (directory / f'{name}.bin').write_bytes(PROGRAMS[name][1].payload)
    binary = directory / 'cmd-desired'
    command = ['g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
               '-Wno-unused-variable', '-Wno-unused-parameter', '-Wno-misleading-indentation',
               '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-D_GLIBCXX_ASSERTIONS',
               '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
               '-I', str(ROOT), '-I', str(component_include_dir),
               str(ROOT / 'tests/net_cmd_desired_a04_v02.cpp'), '-o', str(binary), '-lsodium']
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    return binary, directory


@pytest.mark.parametrize('scenario', SCENARIOS)
def test_receiver_fence_and_desired_identity(harness, scenario):
    binary, directory = harness
    result = subprocess.run([str(binary), str(directory), scenario],
                            capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, f'{scenario}: ' + result.stdout + result.stderr
    assert f'PASS {scenario}' in result.stdout
