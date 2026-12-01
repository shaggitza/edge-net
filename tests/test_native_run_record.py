"""Native run records through the packaged mesh Host FileStore."""

import subprocess
from pathlib import Path


def test_native_run_record(tmp_path, component_include_dir):
    root = Path(__file__).resolve().parents[1]
    executable = tmp_path / 'native-run-record'
    subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NATIVE_HOST_TEST', '-I', str(root), '-I', str(component_include_dir),
                    str(root / 'tests/native_run_record.cpp'), '-lcrypto', '-o', str(executable)],
                   capture_output=True, text=True, check=True)
    result = subprocess.run([str(executable), str(tmp_path)],
                            capture_output=True, text=True, check=True)
    assert 'PASS native trigger context atomicity' in result.stdout
    assert (tmp_path / 'edge-net-runs.bin').stat().st_mode & 0o777 == 0o600
