"""R01/R06 fail-first regressions for protocol-safety-design.md section 4g.

R01: a rejoining node missing one LSA must be repaired by a selective,
receiver-driven pull, not by every donor dumping its whole certificate + LSA
database. A responsive but incomplete first donor must make repair rotate.

R06: a transport that refuses record datagrams after the first N sends must not
make the sender skip the refused records; they arrive once the queue drains.

The scenarios run in the deterministic host simulator with real Ed25519
signatures (libsodium). No radio, ESP32 or production device is involved.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS = ['r01_selective', 'r01_donor_rotation', 'r06_send_backpressure']


@pytest.fixture(scope='module')
def reconcile_binary(tmp_path_factory, component_include_dir):
    binary = tmp_path_factory.mktemp('reconcile-r01-r06') / 'reconcile_r01_r06'
    result = subprocess.run(
        ['g++', '-std=c++20', '-O1', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-pie', '-no-pie',
         '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
         '-I', str(ROOT), '-I', str(component_include_dir),
         str(ROOT / 'tests/net_reconcile_r01_r06.cpp'), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr[-4000:]
    return binary


@pytest.mark.parametrize('scenario', SCENARIOS)
def test_reconcile_regression(reconcile_binary, scenario):
    result = subprocess.run([str(reconcile_binary), scenario],
                            capture_output=True, text=True, timeout=900, check=False)
    assert result.returncode == 0, result.stdout + result.stderr[-4000:]
    assert result.stdout.splitlines()[-1].startswith('PASS')
