"""Simulated mesh (tests/net_sim.cpp) and Python <-> C++ snapshot agreement.

Everything here is host simulation with real Ed25519/ChaCha20-Poly1305 crypto (system libsodium); no radio,
ESP32 or production device is involved.
"""

import dataclasses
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


compiler = module('net_sim_compiler', 'native_compiler.py')
bytecode = module('net_sim_bytecode', 'native_bytecode.py')
net = module('net_sim_model', 'net_model.py')


def compiled(automation_id, triggers, actions, conditions=()):
    config = {'id': automation_id, 'triggers': triggers, 'conditions': list(conditions), 'actions': actions}
    result = compiler.analyse(config, entity_id=f'automation.{automation_id.replace("-", "_")}', enabled=True)
    assert result.program, result.diagnostics
    return result.program, bytecode.lower(result.program)


def turn(on, *entities):
    return {'action': 'light.turn_on' if on else 'light.turn_off', 'target': {'entity_id': list(entities)}}


def state_trigger(entity, to, trigger_id, hold=None):
    value = {'trigger': 'state', 'entity_id': entity, 'id': trigger_id}
    if to is not None:
        value['to'] = to
    if hold:
        value['for'] = {'milliseconds': hold}
    return value


PROGRAMS = {
    'switch_on': compiled('switch-on', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                          [turn(True, 'light.bulb_a', 'light.bulb_b')]),
    'switch_off': compiled('switch-off', [state_trigger('binary_sensor.wall_switch', 'off', 'release')],
                           [turn(False, 'light.bulb_a', 'light.bulb_b')]),
    'motion': compiled('motion-light', [state_trigger('binary_sensor.motion', 'on', 'motion', 300)],
                       [turn(True, 'light.bulb_b')],
                       [{'condition': 'state', 'entity_id': 'light.bulb_b', 'state': 'off'}]),
    'pulse': compiled('pulse-light', [state_trigger('event.motion_pulse', None, 'pulse')],
                      [turn(True, 'light.bulb_b')]),
}
# Only the simulator's own topology runs these (scenario_timing).
SIM_ONLY = {
    'switch_three': compiled('switch-three', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                             [turn(True, 'light.bulb_a', 'light.bulb_b', 'light.bulb_c')]),
    'member_hold': compiled('member-hold', [state_trigger('binary_sensor.wall_switch', 'on', 'press', 10000)],
                            [turn(True, 'light.bulb_a', 'light.bulb_b')]),
    'delay_condition': compiled('delay-condition', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                                [{'delay': {'milliseconds': 10000}},
                                 {'if': [{'condition': 'state', 'entity_id': 'binary_sensor.wall_switch', 'state': 'on'}],
                                  'then': [turn(True, 'light.bulb_a', 'light.bulb_b')]}]),
    'delay_off_second': compiled('delay-off-second', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                                 [{'delay': {'milliseconds': 10000}}, turn(False, 'light.bulb_a', 'light.bulb_b')]),
    'delay_off': compiled('delay-off', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                          [{'delay': {'milliseconds': 10000}}, turn(False, 'light.bulb_a', 'light.bulb_b')]),
    'member_delayed': compiled('member-delayed', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                               [{'delay': {'milliseconds': 10000}}, turn(True, 'light.bulb_a', 'light.bulb_b')]),
}
TOPICS = {
    'binary_sensor.wall_switch': net.Topic(1, 1, 'binary_sensor.wall_switch', 'binary_sensor.wall_switch'),
    'light.bulb_a': net.Topic(2, 1, 'light.bulb_a', 'light.bulb_a', commandable=True),
    # HA calls it light.bulb_b; the node itself names it light.thread_bulb.
    'light.bulb_b': net.Topic(3, 1, 'light.bulb_b', 'light.thread_bulb', commandable=True),
    'binary_sensor.motion': net.Topic(5, 1, 'binary_sensor.motion', 'binary_sensor.motion'),
    'event.motion_pulse': net.Topic(5, 2, 'event.motion_pulse', 'event.motion_pulse', kind=net.EVENT),
}
EXECUTORS = [4, 2, 3, 1]  # Keeper first among the fallbacks; 5 is a battery leaf.


@pytest.fixture(scope='module')
def sim(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-sim')
    for name, (_, image) in (PROGRAMS | SIM_ONLY).items():
        (directory / f'{name}.bin').write_bytes(image.payload)
    binary = directory / 'net-sim'
    result = subprocess.run(['g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
                             '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
                             '-I', str(ROOT), '-I', str(component_include_dir),
                             str(ROOT / 'tests/net_sim.cpp'), '-o', str(binary), '-lsodium'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-4000:]

    def run(*args):
        result = subprocess.run([str(binary), *map(str, args)], capture_output=True, text=True, timeout=600)
        if result.returncode or args[-1] in ('rules_lossy', 'storm', 'storm_large', 'blackout', 'lsa_budget', 'sync_fairness', 'sync_backlog', 'sync_churn',
                                          'admission_bridge', 'admission_authority', 'admission_pin_boot',
                                          'admission_pin_toggles', 'admission_pin_twoway',
                                          'admission_pin_lifecycle', 'admission_multiscope'):
            print(result.stdout + result.stderr[-4000:], flush=True)
        assert result.returncode == 0, result.stdout + result.stderr[-4000:]
        return result.stdout.splitlines()
    run.directory = directory
    return run


@pytest.mark.parametrize('scenario', ['routing', 'leaf', 'security', 'fragmentation', 'rules',
                                      'rules_lossy', 'change', 'failover', 'election', 'desired', 'kept', 'renumber', 'dedupe', 'ordering', 'rejoin', 'keepers', 'store_failure', 'reentry', 'commands',
                                      'events', 'timing', 'revocation', 'gateway', 'zero_config', 'roaming',
                                      'cert_db_roles', 'cert_db_rotation', 'cert_node_roles',
                                      'cert_own_roles', 'cert_node_rotation', 'cert_negative',
                                      'cert_session', 'cert_gateway', 'own_suspend', 'own_storage', 'own_env', 'own_crashes', 'own_validation',
                                      'input_delay_key', 'input_delay_extended', 'input_delay_renew', 'input_delay_rule',
                                      'lease_role', 'lease_leaf', 'lease_renew', 'gateway_local_direct', 'gateway_local_flood',
                                      'member_local', 'member_remote', 'member_mapping', 'member_dedupe',
                                      'neighbours', 'admission_bridge', 'admission_authority',
                                      'admission_pin_boot', 'admission_pin_toggles', 'admission_pin_twoway',
                                      'admission_pin_lifecycle', 'admission_multiscope',
                                      'sync_churn', 'sync_fairness', 'sync_backlog',
                                      'storm', 'storm_large', 'blackout', 'lsa_budget'])
def test_scenario(sim, scenario):
    output = sim(sim.directory, scenario)
    assert output and output[-1].startswith('PASS')


def plan(*names):
    return [net.plan_rule(*PROGRAMS[name], TOPICS, EXECUTORS) for name in names]


def expected_lines(rules):
    lines = []
    for node in sorted({symbol.node for rule in rules for symbol in rule.symbols}):
        for direction, topic, kind, key, refs in net.node_entries(rules, node):
            lines.append(f'ENTRY node={node} dir={direction} topic={topic} kind={kind} key={key} '
                         f'refs={",".join(ref.hex() for ref in refs)}')
    return lines


def check(sim, tmp_path, anchor, bundle):
    path = tmp_path / 'bundle.bin'
    path.write_bytes(bundle)
    return sim('check', anchor.public_key.hex(), path)


def test_python_bundle_is_accepted_by_device_with_identical_derivation(sim, tmp_path):
    anchor = net.Anchor.from_seed(bytes(range(1, 33)))
    rules = plan('switch_on', 'switch_off', 'motion')
    output = check(sim, tmp_path, anchor, net.encode_bundle(anchor, 7, rules))
    assert output[0] == 'VALID epoch=7 rules=3'
    for rule, line in zip(rules, output[1:4], strict=True):
        candidates = ','.join(map(str, rule.candidates))
        assert line.startswith(f'RULE {rule.automation_id} digest={rule.digest.hex()} candidates={candidates}')
    assert [line for line in output if line.startswith('ENTRY')] == expected_lines(rules)
    # Open rules: the mesh elects the executor; the device accepts an empty list.
    assert all(rule.candidates == [] for rule in rules)
    # Shared grant: the switch topic carries both switch rules.
    switch = net.node_entries(rules, 1)
    assert switch == [(net.SUBSCRIBE, 1, net.STATE, 'binary_sensor.wall_switch',
                       sorted([rules[0].ref, rules[1].ref]))]
    # Bulb B: read (motion condition) and command, under its own key.
    assert [entry[:2] + entry[3:4] for entry in net.node_entries(rules, 3)] == [
        (net.SUBSCRIBE, 1, 'light.thread_bulb'), (net.COMMAND, 1, 'light.thread_bulb')]


def test_state_rules_carry_their_mode(sim, tmp_path):
    anchor = net.Anchor.from_seed(bytes(range(1, 33)))
    action = net.plan_rule(*PROGRAMS['switch_on'], TOPICS, EXECUTORS)
    state = net.plan_rule(*PROGRAMS['switch_on'], TOPICS, EXECUTORS, mode=net.MODE_STATE)
    # ACTION keeps the ENR2 bytes (and so the digest) of rules planned before modes existed.
    assert action.encode().startswith(b'ENR2') and state.encode().startswith(b'ENR3')
    assert action.digest != state.digest
    output = check(sim, tmp_path, anchor, net.encode_bundle(anchor, 2, [action]))
    assert output[1].endswith('mode=0')
    output = check(sim, tmp_path, anchor, net.encode_bundle(anchor, 2, [state]))
    assert output[0] == 'VALID epoch=2 rules=1' and output[1].endswith('mode=1')
    with pytest.raises(net.NetModelError):
        net.validate_rule(dataclasses.replace(state, mode=2))


def test_device_rejects_tampering_and_foreign_anchor(sim, tmp_path):
    anchor = net.Anchor.from_seed(bytes(range(1, 33)))
    rules = plan('switch_on', 'motion')
    good = net.encode_bundle(anchor, 3, rules)
    assert check(sim, tmp_path, net.Anchor(), good) == ['INVALID']
    tampered = bytearray(good)
    tampered[-3] ^= 1  # Inside the last rule: its digest is no longer in the catalog.
    assert check(sim, tmp_path, anchor, bytes(tampered)) == ['RULE_INVALID']
    signature = bytearray(good)
    signature[10] ^= 1  # Inside the signed catalog.
    assert check(sim, tmp_path, anchor, bytes(signature))[0] in ('INVALID', 'DECODE_FAILED')


def test_empty_bundle_switches_every_rule_off(sim, tmp_path):
    anchor = net.Anchor.from_seed(bytes(range(1, 33)))
    assert check(sim, tmp_path, anchor, net.encode_bundle(anchor, 1, [])) == ['VALID epoch=1 rules=0']


def test_planner_refuses_unmapped_and_non_entity_targets():
    program, image = PROGRAMS['switch_on']
    with pytest.raises(net.NetModelError, match='not on the mesh'):
        net.plan_rule(program, image, {k: v for k, v in TOPICS.items() if k != 'light.bulb_b'}, EXECUTORS)
    readonly = dict(TOPICS, **{'light.bulb_b': net.Topic(3, 1, 'light.bulb_b', 'light.thread_bulb')})
    with pytest.raises(net.NetModelError, match='not commandable'):
        net.plan_rule(program, image, readonly, EXECUTORS)
    with pytest.raises(net.NetModelError, match='No mesh node'):
        net.plan_rule(program, image, TOPICS, [])


def test_bounds_mirror_device():
    anchor = net.Anchor()
    rules = plan('switch_on')
    with pytest.raises(net.NetModelError):
        net.encode_bundle(anchor, 2**31, rules)
    with pytest.raises(net.NetModelError):
        net.encode_bundle(anchor, 1, rules * 2)  # Duplicate rule.
    with pytest.raises(net.NetModelError):
        net.encode_bundle(anchor, 1, plan('switch_on') * (net.MAX_MESH_RULES + 1))
    kinds = [net.Symbol('binary_sensor.wall_switch', 'binary_sensor.wall_switch', 1, 1, net.EVENT, net.ACCESS_READ),
             net.Symbol('light.bulb_a', 'light.bulb_a', 2, 1, net.STATE, net.ACCESS_COMMAND),
             net.Symbol('light.bulb_b', 'light.thread_bulb', 3, 1, net.STATE, net.ACCESS_COMMAND)]
    conflicting = net.Rule('switch-off', PROGRAMS['switch_off'][1].payload,
                           net.triggers_from_program(PROGRAMS['switch_off'][0]), kinds, [2])
    with pytest.raises(net.NetModelError, match='two kinds'):
        net.encode_bundle(anchor, 1, [rules[0], conflicting])
    long_id = dataclasses.replace(rules[0], triggers=[dataclasses.replace(rules[0].triggers[0], id='t' * 64)])
    with pytest.raises(net.NetModelError, match='Trigger ID too long'):
        net.encode_bundle(anchor, 1, [long_id])
    cert = net.encode_cert(anchor, 4, anchor.public_key, net.ROLE_RELAY | net.ROLE_KEEPER, 1)
    assert len(cert) == 106 and net.verify(anchor.public_key, cert[:42], cert[42:])
    with pytest.raises(net.NetModelError):
        net.encode_cert(anchor, 4, anchor.public_key, 16, 1)
