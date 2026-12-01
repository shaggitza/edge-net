"""Native HA source identity, semantics, expansion and conservative fallback."""

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[1] / 'custom_components/edge_net/native_compiler.py'
spec = importlib.util.spec_from_file_location('native_compiler_test_core', path)
core = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = core
spec.loader.exec_module(core)


def automation(**changes):
    return {
        'id': 'kitchen-motion-16923421', 'alias': 'Kitchen motion lights',
        'triggers': [{'trigger': 'state', 'entity_id': 'binary_sensor.kitchen_motion', 'to': 'on', 'id': 'motion'}],
        'actions': [{'action': 'light.turn_on', 'target': {'entity_id': 'light.kitchen'}}],
    } | changes


def analyse(config=None, **kwargs):
    return core.analyse(config if config is not None else automation(), entity_id='automation.kitchen',
                        enabled=True, **kwargs)


def test_native_identity_and_default_mode():
    result = analyse()
    assert result.automation_id == 'kitchen-motion-16923421'
    assert result.program.mode == 'single' and result.program.max_runs == 1
    assert result.program.triggers[0]['id'] == 'motion'
    assert result.view()['analysis'] == 'candidate'
    assert result.view()['executor'] == 'ha' and result.view()['deployment'] == 'not_deployed'
    assert 'native_run.manual' in result.program.capabilities
    assert 'native_run.ordering' in result.program.capabilities
    assert 'edge_rules_rule_' not in json.dumps(result.view())


def test_yaml_loaded_trigger_ids_are_static():
    class NodeStr(str):  # HA's YAML loader returns str subclasses carrying line metadata.
        pass
    config = automation()
    config['triggers'][0]['id'] = NodeStr('motion')
    assert analyse(config).program.triggers[0]['id'] == 'motion'
    config['triggers'][0]['id'] = 7
    assert analyse(config).program
    for dynamic in ({'template': 'x'}, ['motion'], True, 1.5):
        config['triggers'][0]['id'] = dynamic
        assert analyse(config).program is None, dynamic


def test_identity_survives_alias_and_entity_id_changes():
    first = analyse()
    changed = core.analyse(automation(alias='Renamed native automation'), entity_id='automation.new_name', enabled=True)
    assert first.program.digest == changed.program.digest
    assert first.automation_id == changed.automation_id
    assert changed.entity_id == 'automation.new_name'


@pytest.mark.parametrize('mode', ['single', 'restart', 'queued', 'parallel'])
def test_preserves_native_modes(mode):
    result = analyse(automation(mode=mode, max=3))
    assert result.program.mode == mode
    assert result.program.max_runs == (3 if mode in ('queued', 'parallel') else 1)
    assert 'mode.' + mode in result.program.capabilities


def test_native_branches_keep_trigger_ids_order_and_defaults():
    raw = automation(triggers=[
        {'trigger': 'state', 'entity_id': 'binary_sensor.kitchen_motion', 'to': 'on', 'id': 'on'},
        {'trigger': 'state', 'entity_id': 'binary_sensor.kitchen_motion', 'to': 'off', 'id': 'off'},
    ], mode='restart', actions=[{'choose': [
        {'conditions': [{'condition': 'trigger', 'id': 'on'}],
         'sequence': [{'action': 'light.turn_on', 'target': {'entity_id': 'light.kitchen'}}]},
        {'conditions': [{'condition': 'trigger', 'id': ['off']}],
         'sequence': [{'delay': '00:00:05'},
                      {'action': 'light.turn_off', 'target': {'entity_id': 'light.kitchen'}}]},
    ], 'default': []}])
    before = copy.deepcopy(raw)
    result = analyse(raw)
    assert result.program is not None
    choose = result.program.actions[0]
    assert choose['kind'] == 'choose' and choose['default'] == []
    assert choose['branches'][0]['conditions'][0]['ids'] == ['on']
    assert choose['branches'][1]['actions'][0]['milliseconds'] == 5000
    assert raw == before


def test_trigger_hold_is_distinct_from_action_delay():
    raw = automation(triggers=[{'trigger': 'state', 'entity_id': 'binary_sensor.motion', 'to': 'off', 'for': 3}],
                     actions=[{'delay': {'milliseconds': 500}},
                              {'action': 'light.turn_off', 'target': {'entity_id': 'light.kitchen'}}])
    result = analyse(raw)
    assert result.program.triggers[0]['for_ms'] == 3000
    assert result.program.actions[0]['milliseconds'] == 500
    assert {'trigger.state.hold', 'script.delay'} <= result.program.capabilities


def test_legacy_native_yaml_aliases_have_equivalent_program():
    first = analyse()
    raw = automation()
    raw['trigger'] = raw.pop('triggers')
    raw['trigger'][0]['platform'] = raw['trigger'][0].pop('trigger')
    raw['action'] = raw.pop('actions')
    raw['action'][0]['service'] = raw['action'][0].pop('action')
    second = analyse(raw)
    assert first.program.digest == second.program.digest


def test_area_and_device_targets_use_resolver_and_affect_digest():
    members = [core.Binding('light.a', 'device-a', 'kitchen')]
    calls = []

    def resolve(selector, domain, path):
        calls.append((selector, domain, path))
        return list(members)

    raw = automation(actions=[{'action': 'light.turn_on', 'target': {'area_id': 'kitchen', 'device_id': ['device-b']}}])
    first = analyse(raw, resolve=resolve)
    assert 'target.native_late_resolution' in first.program.capabilities
    assert calls == [({'area_id': ['kitchen'], 'device_id': ['device-b']}, 'light', 'actions/0')]
    assert first.view()['targets'] == [{'entity_id': 'light.a', 'device_id': 'device-a', 'area_id': 'kitchen'}]
    members.append(core.Binding('light.b', 'device-b', 'kitchen'))
    second = analyse(raw, resolve=resolve)
    assert second.program.digest != first.program.digest
    assert raw['actions'][0]['target']['area_id'] == 'kitchen'


def test_no_global_eight_automation_catalogue_limit():
    results = [analyse(automation(id=f'native-{index}')) for index in range(40)]
    assert len(results) == 40 and all(result.program is not None for result in results)
    assert len({result.automation_id for result in results}) == 40


@pytest.mark.parametrize('changes,code', [
    ({'id': None}, 'identity'),
    ({'variables': {'secret': 'do not copy'}}, 'root_options'),
    ({'use_blueprint': {'path': 'motion.yaml'}}, 'blueprint'),
    ({'mode': 'parallel', 'max': 101}, 'mode_capacity'),
    ({'mode': 'queued', 'max': True}, 'mode_capacity'),
    ({'trigger': []}, 'ambiguous_keys'),
    ({'triggers': [{'trigger': 'sun', 'event': 'sunset'}]}, 'trigger'),
    ({'actions': [{'action': 'notify.mobile_app', 'data': {'message': 'private'}}]}, 'service'),
    ({'actions': [{'action': 'light.turn_on', 'target': {'area_id': 'kitchen'}}]}, 'registry_required'),
    ({'actions': [{'action': 'light.turn_on', 'target': {'entity_id': '{{ secret_target }}'}}]}, 'dynamic_reference'),
    ({'actions': [{'action': 'light.turn_on', 'target': {'entity_id': 'light.kitchen'}, 'data': {'brightness': '{{ 120 }}'}}]}, 'action_data'),
    ({'conditions': [{'condition': 'template', 'value_template': '{{ private }}'}]}, 'condition'),
    ({'actions': [{'delay': .0004}]}, 'duration_precision'),
    ({'actions': [{'delay': {'seconds': -1}}]}, 'duration'),
    ({'actions': [{'delay': 61}]}, 'duration'),
    ({'actions': [{'delay': float('nan')}]}, 'duration'),
    ({'actions': [{'delay': float('inf')}]}, 'duration'),
    ({'actions': [{'delay': 10 ** 1000}]}, 'duration'),
    ({'actions': [{'delay': {'milliseconds': 10 ** 1000}}]}, 'duration'),
    ({'actions': [{'delay': .12300000005}]}, 'duration_precision'),
    ({'actions': [{'delay': '{{ secret_delay }}'}]}, 'duration'),
    ({'actions': [{'repeat': {'count': 3, 'sequence': []}}]}, 'unsupported_fields'),
])
def test_explicit_ha_fallback_without_partial_program(changes, code):
    result = analyse(automation(**changes))
    assert result.program is None and result.diagnostics[0].code == code
    assert result.view()['analysis'] == 'ha_only' and result.view()['executor'] == 'ha'
    assert result.view()['program_digest'] is None
    assert 'private' not in json.dumps(result.view())
    assert 'secret_target' not in json.dumps(result.view())


def test_unsupported_branch_keeps_whole_native_automation_in_ha():
    raw = automation(actions=[{'choose': [
        {'conditions': [], 'sequence': [{'action': 'light.turn_on', 'target': {'entity_id': 'light.kitchen'}}]},
        {'conditions': [{'condition': 'sun', 'after': 'sunset'}], 'sequence': []},
    ]}])
    assert analyse(raw).program is None


def test_disabled_native_automation_is_not_running():
    result = core.analyse(automation(), entity_id='automation.kitchen', enabled=False)
    assert result.program is not None and result.view()['executor'] is None


def test_program_has_independent_parameter_snapshot():
    raw = automation(actions=[{'action': 'light.turn_on', 'target': {'entity_id': 'light.kitchen'},
                               'data': {'rgb_color': [1, 2, 3], 'brightness': 120}}])
    result = analyse(raw)
    digest = result.program.digest
    raw['actions'][0]['data']['rgb_color'][0] = 255
    assert result.program.digest == digest


def test_program_node_and_recursion_bounds():
    assert analyse(automation(actions=[{'delay': 0}] * 257)).diagnostics[0].code == 'program_capacity'
    actions = [{'delay': 0}]
    for _ in range(18):
        actions = [{'if': [], 'then': actions}]
    assert analyse(automation(actions=actions)).diagnostics[0].code == 'program_capacity'


def test_identity_mismatch_does_not_create_new_automation_id():
    result = analyse(automation(), automation_id='another-native-id')
    assert result.program is None and result.diagnostics[0].code == 'identity_mismatch'


def test_native_device_syntax_requires_ha_registry_adapter():
    result = analyse(automation(triggers=[{'trigger': 'device', 'domain': 'binary_sensor',
                                          'type': 'motion', 'device_id': 'd', 'entity_id': 'registry-id'}]))
    assert result.program is None and result.diagnostics[0].code == 'native_device'


def test_native_device_adapter_retains_context_without_expanding_device():
    seen = []

    def normalise(kind, config, path):
        seen.append((kind, config['entity_id'], path))
        metadata = {'device_id': 'device-a', 'entity_registry_id': config['entity_id']}
        if kind == 'trigger':
            return {'trigger': 'state', 'entity_id': 'binary_sensor.motion', 'to': 'on', 'id': 'movement'}, metadata
        return {'action': 'light.turn_on', 'target': {'entity_id': 'light.only_this_one'}}, metadata

    result = analyse(automation(
        triggers=[{'trigger': 'device', 'domain': 'binary_sensor', 'type': 'motion',
                   'device_id': 'device-a', 'entity_id': 'motion-uuid'}],
        actions=[{'domain': 'light', 'type': 'turn_on', 'device_id': 'device-a', 'entity_id': 'light-uuid'}],
    ), normalise_device=normalise)
    assert result.program.triggers[0]['id'] == 'movement'
    assert result.program.triggers[0]['native_device']['entity_registry_id'] == 'motion-uuid'
    assert result.program.actions[0]['targets'] == ['light.only_this_one']
    assert 'trigger.native_device_context' in result.program.capabilities
    assert seen == [('trigger', 'motion-uuid', 'triggers/0'), ('action', 'light-uuid', 'actions/0')]


def test_native_program_reference_budgets_do_not_limit_the_catalogue():
    result = analyse(automation(id='x' * 257))
    assert result.diagnostics[0].code == 'identity_capacity'
    assert result.automation_id == 'x' * 257  # Never invent a truncated native ID.
    raw = automation(triggers=[{'trigger': 'state', 'entity_id': [f'binary_sensor.input_{i}' for i in range(129)], 'to': 'on'}])
    assert analyse(raw).program is None
    raw = automation(actions=[{'action': 'light.turn_on', 'target': {'entity_id': [f'light.target_{i}' for i in range(128)]}},
                              {'action': 'light.turn_off', 'target': {'entity_id': 'light.extra'}}])
    assert analyse(raw).diagnostics[0].code == 'target_capacity'
