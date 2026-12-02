"""T03/R05 fail-first: origin freshness and pending LSA verification; no hardware.

The C++ harness drives the real Node LSA receive/verify pipeline with real
Ed25519 signatures over real ENL1 bodies (no mocked crypto). Section 4b is not
implemented at baseline, so the reproducing checks fail as plain assertions -
no xfail, no skip - and the same binary passes once 4b lands.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def freshness(tmp_path_factory, component_include_dir):
    binary = tmp_path_factory.mktemp('freshness-t03-r05') / 'freshness'
    result = subprocess.run(
        ['g++', '-std=c++20', '-O1', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
         '-I', str(ROOT), '-I', str(component_include_dir),
         str(ROOT / 'tests/net_freshness_t03_r05.cpp'), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == '', f'compiler warnings under -Werror: {result.stderr}'
    return binary


@pytest.mark.parametrize('mode', ['t03_relay_cannot_refresh_expired',
                                  't03_higher_counter_recovers',
                                  't03_same_boot_regrant_monotonic',
                                  'r05_invalid_higher_cannot_clobber_valid_pending',
                                  'r05_invalid_first_retransmit_recovers'])
def test_origin_freshness_and_pending_verification(freshness, mode):
    result = subprocess.run([str(freshness), mode], capture_output=True, text=True, timeout=600, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[-1].startswith('PASS')
