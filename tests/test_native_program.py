"""Run HA-derived action images through the actual bounded C++ interpreter."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'custom_components/edge_net' / filename)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


compiler = module('native_program_compiler', 'native_compiler.py')
bytecode = module('native_program_bytecode', 'native_bytecode.py')


def image(actions, **options):
    config = {'id': 'original-kitchen-42', 'triggers': [{'trigger': 'state',
              'entity_id': 'binary_sensor.motion', 'to': 'on', 'id': 'motion'}],
              'actions': actions} | options
    result = compiler.analyse(config, entity_id='automation.kitchen', enabled=True)
    assert result.program, result.diagnostics
    return bytecode.lower(result.program)


def service(on=True):
    return {'action': 'light.turn_on' if on else 'light.turn_off',
            'target': {'entity_id': 'light.kitchen'}}


@pytest.fixture(scope='module')
def execute(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('native-program')
    binary = directory / 'native-program'
    subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-I', str(ROOT), '-I', str(component_include_dir),
                    str(ROOT / 'tests/native_program.cpp'), '-o', str(binary)],
                   capture_output=True, text=True, check=True)

    def run(payload, *args):
        path = directory / 'image.bin'
        path.write_bytes(payload)
        return subprocess.check_output([str(binary), str(path), *args], text=True).splitlines()
    return run


def test_service_delay_and_cancel(execute):
    compiled = image([service(), {'delay': {'milliseconds': 50}}, service(False)])
    assert compiled.automation_id == 'original-kitchen-42'
    assert len(compiled.image_digest) == 64 and compiled.image_digest != compiled.program_digest
    assert execute(compiled.payload) == ['SERVICE 0 selector=0:light.kitchen', 'WAIT 50',
                                         'SERVICE 1 selector=0:light.kitchen', 'DONE']
    assert execute(compiled.payload, 'slow') == ['SERVICE 0 selector=0:light.kitchen', 'WAIT 50',
                                                  'SERVICE 1 selector=0:light.kitchen', 'DONE']
    assert execute(compiled.payload, 'motion', 'fault') == ['ERROR']
    assert execute(compiled.payload, 'motion', 'cancel') == [
        'SERVICE 0 selector=0:light.kitchen', 'WAIT 50', 'CANCELLED']


def test_choose_first_match_and_nested_condition_scope(execute):
    compiled = image([{'choose': [
        {'conditions': [{'condition': 'trigger', 'id': 'motion'}], 'sequence': [
            service(), {'condition': 'state', 'entity_id': 'binary_sensor.motion', 'state': 'off'},
            service(False)]},
        {'conditions': [], 'sequence': [service(False)]},
    ], 'default': [service(False)]}, service()])
    assert execute(compiled.payload) == ['SERVICE 0 selector=0:light.kitchen',
                                         'SERVICE 0 selector=0:light.kitchen', 'DONE']
    assert execute(compiled.payload, 'other') == ['SERVICE 1 selector=0:light.kitchen',
                                                  'SERVICE 0 selector=0:light.kitchen', 'DONE']


def test_unknown_condition_not_permission_and_if_else(execute):
    compiled = image([{'if': [{'condition': 'not', 'conditions': [
        {'condition': 'state', 'entity_id': 'binary_sensor.missing', 'state': 'on'}]}],
        'then': [service()], 'else': [service(False)]}, service()])
    assert execute(compiled.payload) == ['SERVICE 1 selector=0:light.kitchen',
                                         'SERVICE 0 selector=0:light.kitchen', 'DONE']
    compiled = image([{'condition': 'state', 'entity_id': 'binary_sensor.missing', 'state': 'on'}, service()])
    assert execute(compiled.payload) == ['DONE']


def test_admission_conditions(execute):
    compiled = image([service()], conditions=[{'condition': 'state',
                     'entity_id': 'binary_sensor.motion', 'state': 'off'}])
    assert execute(compiled.payload) == ['NOT_ADMITTED']


def test_service_data_needs_capable_profile():
    with pytest.raises(bytecode.UnsupportedBytecode, match='Service data'):
        image([service() | {'data': {'brightness': 50}}])
    for data in ({'brightness_pct': 0}, {'brightness_pct': 50.5}, {'brightness_pct': 80, 'transition': 1}):
        with pytest.raises(bytecode.UnsupportedBytecode, match='Service data'):
            image([service() | {'data': data}])


def test_brightness_pct_runs_and_is_bounded(execute):
    compiled = image([service() | {'data': {'brightness_pct': 80}}, service() | {'data': {'brightness_pct': 100.0}}])
    assert execute(compiled.payload) == ['SERVICE 0 brightness_pct=80 selector=0:light.kitchen',
                                         'SERVICE 0 brightness_pct=100 selector=0:light.kitchen', 'DONE']
    # The C++ loader bounds the value itself, and only light.turn_on may carry one.
    payload = bytearray(compiled.payload)
    first = len(payload) - 3 * 9
    assert payload[first] == bytecode.SERVICE and payload[first + 5] == 80
    payload[first + 5] = 101
    assert execute(bytes(payload), 'validate') == ['REJECT']
    off = bytearray(image([service(False)]).payload)
    off[len(off) - 2 * 9 + 5] = 50
    assert execute(bytes(off), 'validate') == ['REJECT']


def test_loader_rejects_truncation_unknown_opcodes_and_trailing_bytes(execute):
    payload = image([service()]).payload
    for length in range(len(payload)):
        assert execute(payload[:length], 'validate') == ['REJECT']
    assert execute(payload + b'\0', 'validate') == ['REJECT']
    assert execute(payload[:-9] + b'\xff' + payload[-8:], 'validate') == ['REJECT']
    assert execute(payload, 'validate') == ['VALID']


def test_loader_bounded_mutation_corpus(execute):
    compiled = image([{'if': [{'condition': 'trigger', 'id': 'motion'}],
                       'then': [service(), {'delay': .05}, service(False)], 'else': []}])
    assert execute(compiled.payload, 'mutations') == ['MUTATIONS_OK']


def test_area_selector_is_preserved_for_action_time_resolution(execute):
    config = {'id': 'area-action', 'triggers': [{'trigger': 'state',
              'entity_id': 'binary_sensor.motion', 'to': 'on'}],
              'actions': [{'delay': .05}, {'action': 'light.turn_on',
                          'target': {'area_id': 'kitchen'}}]}
    result = compiler.analyse(config, entity_id='automation.area_action', enabled=True,
                              resolve=lambda *_: (compiler.Binding('light.original'),))
    assert result.program
    compiled = bytecode.lower(result.program)
    # The executable keeps the area selector; it never substitutes the earlier
    # catalogue expansion. Actual resolution remains the service adapter's job.
    assert execute(compiled.payload) == ['WAIT 50', 'SERVICE 0 selector=2:kitchen', 'DONE']
