"""Sanitized host execution of the bounded native run core."""

import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def run_harness(tmp_path, component_include_dir):
    def run(name):
        executable = tmp_path / name
        subprocess.run(
            ['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=undefined,address', '-fno-pie', '-no-pie',
             '-I', str(ROOT), '-I', str(component_include_dir),
             str(ROOT / 'tests' / f'{name}.cpp'), '-o', str(executable)],
            check=True, capture_output=True, text=True,
        )
        return subprocess.check_output([str(executable)], text=True)

    return run


def test_native_runs(run_harness):
    assert 'PASS native run admission' in run_harness('native_runs')


def test_native_run_mode_traces(run_harness):
    assert json.loads(run_harness('native_run_modes')) == {
        'single': ['start1', 'end1'],
        'restart': ['start1', 'start2', 'start3', 'end3'],
        'queued': ['start1', 'end1', 'start2', 'end2'],
        'parallel': ['start1', 'start2', 'end1', 'end2'],
    }
