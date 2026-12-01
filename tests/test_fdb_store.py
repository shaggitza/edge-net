"""LibreTiny FlashDB rule store (fdb_store.h) against an in-memory FlashDB."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_fdb_store(tmp_path, component_include_dir):
    binary = tmp_path / 'fdb-store'
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
                             '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NET_SODIUM_SIGN',
                             '-I', str(ROOT / 'tests/fdb_fake'), '-I', str(ROOT), '-I', str(component_include_dir),
                             str(ROOT / 'tests/fdb_store.cpp'), '-o', str(binary), '-lsodium'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr[-4000:]
    assert result.stdout.strip() == 'PASS fdb_store'
