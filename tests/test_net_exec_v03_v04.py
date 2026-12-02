"""Host mesh tests for publisher reboot, admission and ordered SUB grants."""

import os
import subprocess
from pathlib import Path

import pytest
from test_net_sim import PROGRAMS, SIM_ONLY, compiled, state_trigger, turn

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def execution_sim(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-exec-v03-v04')
    focused = {
        'mixed': compiled(
            'mixed', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
            [turn(True, 'light.bulb_a', 'light.bulb_b')],
            [{'condition': 'state', 'entity_id': entity, 'state': 'on'}
             for entity in ('binary_sensor.motion', 'binary_sensor.enabled')],
        ),
        'local_event': compiled(
            'local-event', [state_trigger('event.press', None, 'press')],
            [turn(True, 'light.bulb_a')],
            [{'condition': 'state', 'entity_id': 'binary_sensor.enabled', 'state': 'on'}],
        ),
        'dependent_hold': compiled(
            'dependent-hold', [state_trigger('binary_sensor.enabled', 'on', 'enabled', 10000)],
            [turn(True, 'light.bulb_a')],
            [{'condition': 'state', 'entity_id': 'binary_sensor.wall_switch', 'state': 'on'}],
        ),
        'local_hold': compiled(
            'local-hold', [state_trigger('binary_sensor.enabled', 'on', 'enabled', 10000)],
            [turn(True, 'light.unrelated')],
        ),
    }
    for name, (_, image) in (PROGRAMS | SIM_ONLY | focused).items():
        (directory / f'{name}.bin').write_bytes(image.payload)
    binary = directory / 'net-exec'
    result = subprocess.run(
        ['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
         '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-pie', '-no-pie',
         '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
         '-I', str(ROOT), '-I', str(component_include_dir),
         str(ROOT / 'tests/net_exec_v03_v04.cpp'), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    return binary, directory


@pytest.mark.parametrize(
    'scenario', ['reboot', 'absent_grant', 'mixed', 'local_event', 'ordered_sub', 'remap', 'authority'],
)
def test_execution(execution_sim, scenario):
    binary, directory = execution_sim
    result = subprocess.run([binary, directory, scenario], capture_output=True, text=True,
                            timeout=60, env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=1'})
    assert result.returncode == 0, result.stdout + result.stderr
