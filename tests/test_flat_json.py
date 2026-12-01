"""flat_json.h (the node's and member's HA channel without ArduinoJson) on the host."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_flat_json(tmp_path, component_include_dir):
    binary = tmp_path / 'flat-json'
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined', '-fno-pie', '-no-pie',
                             '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/flat_json.cpp'), '-o', str(binary)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr[-4000:]
    assert json.loads(result.stdout) == {
        'n': 18446744073709551615, 'z': 0, 's': 'q"\\\n\x01', 't': True, 'a': [1, 'x', {}, []], 'o': {'f': False},
        'e': []}
