"""HA-side planning: entity mapping, rule planning and the guard condition.

Pure host tests (custom_components/edge_net/net_controller.py, net_guard.py).
The HA glue and real nodes are exercised by scripts/test_net.py in the lab.
"""

import importlib
import sys
import types

from test_net_sim import EXECUTORS, PROGRAMS, ROOT, TOPICS

package = types.ModuleType('edge_net_test')
package.__path__ = [str(ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', package)
net = importlib.import_module('edge_net_test.net_model')
controller = importlib.import_module('edge_net_test.net_controller')
guard = importlib.import_module('edge_net_test.net_guard')

MAC = '02:00:00:00:00:01'
BY_ID = {program.automation_id: (program, image) for program, image in PROGRAMS.values()}


def topic(number, key, name, domain=None, **extra):
    return {'topic': number, 'key': key, 'name': name, 'domain': domain or key.split('.')[0], 'kind': 'state',
            'commandable': False, **extra}


def registry(entries, states=()):
    """A fake entity registry: {(domain, unique_id): entity_id}."""
    def lookup(domain, unique_ids):
        if domain is None:
            return unique_ids[0] if unique_ids[0] in states else None
        return next((entries[(domain, u)] for u in unique_ids if (domain, u) in entries), None)
    return lookup


def test_topics_follow_the_esphome_entity_registry():
    status = {'node': 1, 'topics': [topic(1, 'binary_sensor.wall_switch', 'Wall switch'),
                                    topic(2, 'light.bulb', 'Bulb', commandable=True),
                                    topic(3, 'sensor.unmapped', 'Unmapped')]}
    lookup = registry({('binary_sensor', f'{MAC}/0/binary_sensor/Wall switch'): 'binary_sensor.hall_switch',
                       # Legacy (object-ID) unique IDs are still recognised.
                       ('light', f'{MAC}-light-bulb'): 'light.kitchen'})
    result = controller.topics([(1, MAC, status)], lookup)
    assert set(result) == {'binary_sensor.hall_switch', 'light.kitchen'}
    kitchen = result['light.kitchen']
    assert (kitchen.node, kitchen.topic, kitchen.key, kitchen.commandable) == (1, 2, 'light.bulb', True)
    # The HA entity ID is what rules name; the node key is what the node checks.
    assert result['binary_sensor.hall_switch'].key == 'binary_sensor.wall_switch'


def test_gateway_and_foreign_topics():
    status = {'node': 4, 'topics': [topic(1, 'light.zigbee_ceiling', 'light.zigbee_ceiling', 'zigbee',
                                          commandable=True, foreign=True),
                                    topic(2, 'light.zigbee_missing', 'light.zigbee_missing', 'zigbee', foreign=True)]}
    lookup = registry({}, states={'light.zigbee_ceiling'})
    assert set(controller.topics([(4, MAC, status)], lookup, gateways={4})) == {'light.zigbee_ceiling'}
    # Without ROLE_GATEWAY the publisher would refuse the lease: not on the mesh.
    assert controller.topics([(4, MAC, status)], lookup, gateways=set()) == {}


def test_an_entity_exported_twice_is_left_out():
    a = {'node': 1, 'topics': [topic(1, 'light.bulb', 'Bulb')]}
    b = {'node': 2, 'topics': [topic(1, 'light.bulb', 'Bulb')]}
    lookup = registry({('light', f'{MAC}/0/light/Bulb'): 'light.bulb',
                       ('light', 'other/0/light/Bulb'): 'light.bulb'})
    assert controller.topics([(1, MAC, a), (2, 'other', b)], lookup) == {}


def test_plan_places_what_fits_and_explains_the_rest():
    topics = {k: v for k, v in TOPICS.items() if k != 'binary_sensor.motion'}
    planned = controller.plan(BY_ID, topics, EXECUTORS)
    assert planned.automation_ids == {'switch-on', 'switch-off', 'pulse-light'}
    assert planned.refused == {'motion-light': 'binary_sensor.motion is not on the mesh'}
    switch = next(r for r in planned.rules if r.automation_id == 'switch-on')
    assert switch.candidates == []  # Open: the mesh elects the executor itself.


def test_plan_respects_the_mesh_rule_memory(monkeypatch):
    sizes = {i: len(net.plan_rule(*BY_ID[i], TOPICS, EXECUTORS).encode()) for i in BY_ID}
    monkeypatch.setattr(net, 'MAX_RULE_MEMORY', sizes['motion-light'] + sizes['pulse-light'])
    planned = controller.plan(BY_ID, TOPICS, EXECUTORS)
    # Deterministic: automation-ID order decides what fits.
    assert planned.automation_ids == {'motion-light', 'pulse-light'}
    assert set(planned.refused) == {'switch-on', 'switch-off'}
    assert all(reason == 'The mesh rule memory is full' for reason in planned.refused.values())


def test_guard_condition_round_trip():
    sensor = guard.guard_entity('Switch-On')
    assert sensor == 'sensor.edge_guard_switch_on'
    config = {'id': 'switch-on', 'triggers': [], 'condition': {'condition': 'state', 'entity_id': 'x.y', 'state': 'on'},
              'actions': []}
    once = guard.with_guard(config, sensor)
    assert guard.with_guard(once, sensor) == once  # Idempotent.
    assert guard.guarded(once, sensor)
    assert once['condition'][0] == guard.guard_condition(sensor)
    assert guard.without_guard(once)['condition'] == [config['condition']]
    assert 'conditions' not in guard.without_guard(guard.with_guard({'id': 'a'}, sensor))
    assert config['condition'] == {'condition': 'state', 'entity_id': 'x.y', 'state': 'on'}  # Never mutated.


def test_a_stale_or_duplicate_guard_is_repaired():
    renamed = 'sensor.my_guard'
    old = guard.with_guard({'id': 'a'}, guard.guard_entity('a'))
    assert not guard.guarded(old, renamed)
    doubled = {'id': 'a', 'conditions': [guard.guard_condition(renamed), guard.guard_condition('sensor.gone')]}
    assert not guard.guarded(doubled, renamed)
    assert guard.with_guard(doubled, renamed)['conditions'] == [guard.guard_condition(renamed)]


def test_member_topics_on_their_entry():
    status = {'node': 2, 'topics': [topic(5, 'switch.hallway_relay', 'switch.hallway_relay', 'member',
                                          commandable=True, foreign=True),
                                    topic(6, 'edge_member.m1_2', 'edge_member.m1_2', 'member', foreign=True)]}
    lookup = registry({}, states={'switch.hallway_relay'})
    result = controller.topics([(2, MAC, status)], lookup, gateways={2})
    # The member's entity is placed on its entry; an unmapped one never is.
    assert set(result) == {'switch.hallway_relay'}
    relay = result['switch.hallway_relay']
    assert (relay.node, relay.topic, relay.commandable) == (2, 5, True)
    # Also while HA starts and the member's entities are not loaded yet.
    assert set(controller.topics([(2, MAC, status)], registry({}), gateways={2})) == {'switch.hallway_relay'}


def test_member_topics_travel_flat():
    """The node parses HA requests without a JSON library: topics are one string."""
    import asyncio
    import json

    client = object.__new__(controller.NetNodeClient)
    sent = []

    async def request(op, accept=('ok',), **fields):
        sent.append(json.loads(json.dumps({'op': op, **fields})))

    client.request = request
    asyncio.run(client.install_member(7, 3, bytes(32), [{'key': 'switch.relay', 'commandable': True},
                                                        {'key': 'binary_sensor.button', 'commandable': False}]))
    asyncio.run(client.install_member(7, 0, None, []))
    assert sent == [{'op': 'member', 'member': 7, 'generation': 3, 'key': '00' * 32,
                     'topics': '1switch.relay,0binary_sensor.button'},
                    {'op': 'member', 'member': 7, 'generation': 0}]
    assert all(not isinstance(v, (dict, list)) for v in sent[0].values())


def test_plan_takes_each_rule_mode():
    modes = {'switch-on': net.MODE_STATE}
    planned = controller.plan(BY_ID, TOPICS, EXECUTORS, lambda i: modes.get(i, net.MODE_ACTION))
    by_id = {r.automation_id: r for r in planned.rules}
    assert by_id['switch-on'].mode == net.MODE_STATE and by_id['switch-on'].encode().startswith(b'ENR3')
    assert by_id['switch-off'].mode == net.MODE_ACTION and by_id['switch-off'].encode().startswith(b'ENR2')
