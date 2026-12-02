"""R04: an unsigned HELLO epoch hint must not suppress valid local execution.

The node-level scenario lives in tests/net_keeper_d01.cpp (the only new C++
probe for this slice): it compiles the deterministic mesh simulator with real
Ed25519/ChaCha20-Poly1305 (libsodium). No radio, ESP32 or production device is
involved.
"""

import subprocess
from pathlib import Path

import pytest
from test_net_sim import sim as sim

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def reconcile_binary(tmp_path_factory, sim, component_include_dir):
    binary = tmp_path_factory.mktemp('reconcile-r04') / 'reconcile_r04'
    result = subprocess.run(
        ['g++', '-std=c++20', '-O1', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-pie', '-no-pie',
         '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
         '-I', str(ROOT), '-I', str(component_include_dir),
         str(ROOT / 'tests/net_keeper_d01.cpp'), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr[-4000:]
    return binary, sim.directory


def test_unsigned_hello_epoch_cannot_suppress_local_execution(reconcile_binary):
    binary, images = reconcile_binary
    result = subprocess.run([str(binary), str(images), 'r04_unsigned_epoch'],
                            capture_output=True, text=True, timeout=900, check=False)
    assert result.returncode == 0, result.stdout + result.stderr[-4000:]
    assert result.stdout.splitlines()[-1].startswith('PASS')
