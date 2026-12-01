"""Member <-> entry protocol (net_member.h), host simulation with real crypto.

No radio and no device: tests/member_sim.cpp drives one member and one entry
over a simulated broadcast link with loss, replays, a wrong key, an entry
reboot and re-enrolment.
"""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_member_protocol(tmp_path, component_include_dir):
    binary = tmp_path / 'member-sim'
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
                             '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
                             '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/member_sim.cpp'), '-o', str(binary), '-lsodium'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stdout + result.stderr[-4000:]
    assert result.stdout.split('\n')[:9] == [
        'PASS member loss=0.00 start=1000', 'PASS member loss=0.30 start=1000',
        'PASS member loss=0.00 start=4294952296', 'PASS member loss=0.30 start=4294877296',
        'PASS member loss=0.00 start=1000 latency', 'PASS member loss=0.30 start=1000 latency', 'PASS member forged',
        'PASS member roaming loss=0.00', 'PASS member roaming loss=0.30']


def test_request_action_key_is_esphome_hash():
    # ESPHome keys an action by the FNV-1 hash of its name; request_action.h hardcodes it.
    text = (ROOT / 'components/edge_net/request_action.h').read_text()
    key = 2166136261
    for byte in b'edge_net_request':
        key = (key * 16777619) & 0xFFFFFFFF
        key ^= byte
    assert f'KEY = {key:#010x};' in text and '"edge_net_request"' in text
