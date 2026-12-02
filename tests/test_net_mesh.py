"""HA-owned mesh registry: enrolment, keepers, rule epochs and guard states.

Pure host tests of custom_components/edge_net/net_mesh.py with fake node
clients; real nodes are exercised by scripts/test_net.py in the lab.
"""

import asyncio
import importlib
import sys
import types

import pytest
from test_net_sim import EXECUTORS, PROGRAMS, ROOT, TOPICS, compiled, state_trigger, turn

package = types.ModuleType('edge_net_test')
package.__path__ = [str(ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', package)
net = importlib.import_module('edge_net_test.net_model')
controller = importlib.import_module('edge_net_test.net_controller')
mesh = importlib.import_module('edge_net_test.net_mesh')

BY_ID = {program.automation_id: (program, image) for program, image in PROGRAMS.values()}


class FakeClient:
    def __init__(self, key, willing=True, topics=(), refuse=False):
        self.status = {'public_key': key, 'configured': False, 'willing': willing, 'topics': list(topics)}
        self.certs, self.refuse = [], refuse

    async def install_credentials(self, anchor, node, roles, generation):
        if self.refuse:
            raise controller.NetRefused('refused')
        self.status.update(configured=True, anchor=anchor.public_key.hex(), node=node, roles=roles,
                           generation=generation)

    async def install_cert(self, cert):
        if self.refuse:
            raise controller.NetError('offline')
        self.certs.append(cert)


class Saved:
    def __init__(self):
        self.copies = []

    async def __call__(self, data):
        import copy
        self.copies.append(copy.deepcopy(data))


def run(coroutine):
    return asyncio.run(coroutine)


KEYS = {}


def key(number):
    """A distinct, valid P-256 public key per fake node."""
    return KEYS.setdefault(number, net.Anchor().public_key.hex())


def registry():
    saved = Saved()
    return mesh.MeshRegistry(None, saved), saved


def enrolled(*specs):
    """A registry with nodes enrolled in order; spec = (mac, willing, gateway)."""
    reg, saved = registry()
    clients = {}
    for number, (mac, willing, gateway) in enumerate(specs, 1):
        topics = [{'foreign': True}] if gateway else []
        clients[mac] = FakeClient(key(number), willing, topics)
        run(reg.enroll(mac, mac, clients[mac]))
    return reg, saved, clients


def test_enrolment_assigns_ids_and_pins_identity():
    reg, saved, clients = enrolled(('a', True, False), ('b', False, False))
    assert reg.by_id() == {1: 'a', 2: 'b'}
    assert clients['a'].status['node'] == 1 and clients['a'].status['configured']
    # Persisted before the node received its certificate.
    assert saved.copies and saved.copies[-1]['nodes']['b']['node'] == 2
    # Idempotent: a re-enrolment of an unchanged node sends nothing new.
    before = clients['a'].status['generation']
    assert run(reg.enroll('a', 'a', clients['a'])) == 1
    assert clients['a'].status['generation'] == before
    impostor = FakeClient(key(9))
    with pytest.raises(controller.NetError, match='identity changed'):
        run(reg.enroll('a', 'a', impostor))
    assert impostor.status['configured'] is False


def test_a_node_of_another_home_assistant_is_left_alone():
    reg, _ = registry()
    client = FakeClient(key(1))
    client.status.update(configured=True, anchor='00' * 65)
    with pytest.raises(controller.NetError, match='another Home Assistant'):
        run(reg.enroll('a', 'a', client))
    assert reg.nodes() == {}


def test_every_always_powered_node_gets_the_same_roles():
    reg, _, clients = enrolled(('a', True, False), ('leaf', False, False), ('b', True, False),
                               ('c', True, True), ('d', True, False))
    # HA picks no keepers and no executors: the mesh elects both itself.
    assert reg.executors() == [1, 3, 4, 5]  # Never the battery leaf.
    assert reg.gateways() == {1, 3, 4, 5}
    for mac in 'abcd':
        assert clients[mac].status['roles'] == net.ROLE_RELAY | net.ROLE_GATEWAY
        assert not clients[mac].status['roles'] & net.ROLE_KEEPER
    assert clients['leaf'].status['roles'] == 0
    assert reg.stale_roles() == []
    # Revoking one changes nobody else's certificate.
    run(reg.revoke('b', clients))
    assert reg.executors() == [1, 4, 5] and reg.stale_roles() == []
    assert reg.free_id() == 6  # Revoked IDs are never reused.


def test_enrolment_stops_at_the_firmware_node_cap():
    # Revoked nodes keep their certificate-table slot, so they count too.
    reg, _, clients = enrolled(*((f'n{i}', True, False) for i in range(net.MAX_NODES)))
    run(reg.revoke('n0', clients))
    extra = FakeClient(key(net.MAX_NODES + 1), True, [])
    with pytest.raises(controller.NetError, match='mesh full'):
        run(reg.enroll('late', 'late', extra))
    assert 'late' not in reg.data['nodes'] and 'node' not in extra.status
    # An enrolled node still re-enrols.
    assert run(reg.enroll('n1', 'n1', clients['n1'])) == 2


def test_revocation_is_signed_persisted_and_redelivered():
    reg, saved, clients = enrolled(('a', True, False), ('b', True, False), ('c', True, False))
    clients['c'].refuse = True
    assert run(reg.revoke('a', clients)) == [2]
    assert saved.copies[-1]['nodes']['a']['revoked']
    assert reg.check('a', clients['a'].status) == 'revoked'
    assert 'a' not in reg.nodes() and 1 not in reg.by_id()
    clients['c'].refuse = False
    assert run(reg.revoke('a', clients)) == [2, 3]  # Same certificate, re-sent.
    assert clients['b'].certs == [clients['b'].certs[0]] * 2 == reg.revocations() * 2
    with pytest.raises(controller.NetError, match='Unknown'):
        run(reg.revoke('zz', clients))
    # A replacement device behind the same MAC enrols afresh under a new ID;
    # the old revocation is kept and still delivered.
    replacement = FakeClient(key(7))
    assert run(reg.enroll('a', 'a', replacement)) == 4
    assert reg.revocations() == [clients['b'].certs[0]]
    assert reg.check('a', clients['a'].status) == 'identity changed; revoke the old node to enrol the replacement'


def rules(*ids, executors=EXECUTORS):
    return controller.plan({i: BY_ID[i] for i in ids}, TOPICS, executors).rules


def status(reg, node, epoch, held=(), running=(), retired=None):
    """One node's full-status sample, shaped like the firmware's own report.

    ``retired`` is Section 4d's durable retirement witness (``retired_epoch``):
    the epoch below which this enrollment may never execute again. It is
    deliberately independent of the RAM ``epoch``.

    ``public_key`` and ``anchor`` are part of every real full-status report and
    are the identity proof ``retired()`` requires before any floor counts.
    """
    record = next((r for r in reg.data['nodes'].values() if r['node'] == node), None)
    sample = {'node': node, 'epoch': epoch,
              'public_key': record['public_key'] if record else key(node),
              'anchor': reg.anchor.public_key.hex(),
              'rules': [{'digest': r.digest.hex(), 'running': r.automation_id in running} for r in held]}
    if retired is not None:
        sample['retired_epoch'] = retired
    return sample


def test_rules_move_to_the_mesh_only_once_a_node_holds_them():
    reg, saved = registry()
    planned = rules('switch-on')
    assert reg.guards(['switch-on'], []) == {'switch-on': mesh.Guard(mesh.IN_HA)}
    assert reg.changed(planned)
    bundle = run(reg.deploy(planned, [status(reg, 1, 7)]))
    assert reg.data['epoch'] == 8  # Above anything a node reports (restored backup).
    assert saved.copies[-1]['bundle'] == bundle.hex() == reg.bundle().hex()
    assert not reg.changed(planned)
    assert reg.guards(['switch-on'], [status(reg, 1, 7)])['switch-on'].state == mesh.PENDING
    held = [status(reg, 1, 8, planned), status(reg, 2, 8, planned, running={'switch-on'})]
    assert reg.guards(['switch-on'], held)['switch-on'] == mesh.Guard(mesh.ON_DEVICE, executor=2)


def test_a_rule_returns_to_ha_only_after_every_candidate_dropped_it():
    reg, _, _ = enrolled(*((mac, True, False) for mac in 'abcd'))
    planned = rules('switch-on')
    run(reg.deploy(planned, []))
    old = reg.data['epoch']
    candidates = set(planned[0].candidates)
    run(reg.deploy([], []))
    # A01: an open rule snapshots every node that could have run the old
    # version, so a later partition cannot hide a historic holder.
    assert reg.data['leaving']['switch-on'] == {
        'candidates': sorted(candidates), 'epoch': old + 1, 'holders': [1, 2, 3, 4]}
    # Node 4 looks offline: it might still run the rule in a partition.
    partial = [status(reg, n, old + 1) for n in (1, 2, 3)]
    guard = reg.guards(['switch-on'], partial)['switch-on']
    assert guard.state == mesh.PENDING and '4' in guard.reason
    run(reg.release(partial))
    assert 'switch-on' in reg.data['leaving']
    # Every candidate caught up in RAM, but a RAM ``epoch`` alone is never a
    # durable retirement witness (A01): the rule stays pending.
    everyone = [*partial, status(reg, 4, old + 1)]
    guard = reg.guards(['switch-on'], everyone)['switch-on']
    assert guard.state == mesh.PENDING and '4' in guard.reason
    run(reg.release(everyone))
    assert 'switch-on' in reg.data['leaving']
    # Only the durable ``retired_epoch`` floor on every candidate releases it.
    proof = [status(reg, n, old + 1, retired=old + 1) for n in (1, 2, 3, 4)]
    assert reg.guards(['switch-on'], proof)['switch-on'].state == mesh.PENDING
    run(reg.release(proof))
    assert reg.data['leaving'] == {}
    assert reg.guards(['switch-on'], proof)['switch-on'] == mesh.Guard(mesh.IN_HA)


def test_a_revoked_candidate_does_not_hold_a_rule_back():
    reg, _, clients = enrolled(*((mac, True, False) for mac in 'abcd'))
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    epoch = reg.data['epoch']
    # A02: no delivery at all leaves the revoked node in the retirement
    # barrier, since it may still run the rule in a partition.
    assert run(reg.revoke('d', {})) == []
    others = [status(reg, n, epoch, retired=epoch) for n in (1, 2, 3)]
    run(reg.release(others))
    assert 'switch-on' in reg.data['leaving']
    guard = reg.guards(['switch-on'], others)['switch-on']
    assert guard.state == mesh.PENDING and '4' in guard.reason
    # The revoked node acknowledges its own revocation: it is fenced, so only
    # the remaining candidates must durably retire it (A01 + A02).
    assert run(reg.revoke('d', clients)) == [1, 2, 3]
    assert reg.data['nodes']['d']['fenced']
    assert reg.guards(['switch-on'], others)['switch-on'].state == mesh.PENDING
    run(reg.release(others))
    assert reg.data['leaving'] == {}
    assert reg.guards(['switch-on'], others)['switch-on'] == mesh.Guard(mesh.IN_HA)


def test_a_changed_rule_waits_for_the_old_version_to_leave():
    reg, _, _ = enrolled(*((mac, True, False) for mac in 'abcd'))
    run(reg.deploy(rules('switch-on'), []))
    first = reg.data['epoch']
    changed = rules('switch-on', executors=[2, 1, 3, 4])
    assert reg.changed(changed) is False  # Candidate order is not part of the rule digest.
    # A different program for the same automation is a new digest.
    edited = compiled('switch-on', [state_trigger('binary_sensor.wall_switch', 'on', 'press')], [turn(True, 'light.bulb_a')])
    other = controller.plan({'switch-on': edited}, TOPICS, EXECUTORS).rules
    assert reg.changed(other)
    run(reg.deploy(other, []))
    # Node 1 still runs the old version: its durable floor is below the removal
    # epoch, so the old version's holders are not released yet (A01).
    lagging = [status(reg, 1, first, rules('switch-on'), retired=first),
               *(status(reg, n, first + 1, other, retired=first + 1) for n in (2, 3, 4))]
    assert reg.guards(['switch-on'], lagging)['switch-on'].state == mesh.PENDING
    run(reg.release(lagging))
    assert 'switch-on' in reg.data['leaving']
    caught_up = [status(reg, n, first + 1, other, retired=first + 1) for n in (1, 2, 3, 4)]
    assert reg.guards(['switch-on'], caught_up)['switch-on'].state == mesh.PENDING
    run(reg.release(caught_up))
    assert 'switch-on' not in reg.data['leaving']
    assert reg.guards(['switch-on'], caught_up)['switch-on'].state == mesh.ON_DEVICE
    # A node that is switched off does not hold the new version back; it
    # still holds back a return to HA.
    silent = [status(reg, n, first + 1, other) for n in (2, 3, 4)]
    assert reg.guards(['switch-on'], silent)['switch-on'].state == mesh.ON_DEVICE
    run(reg.deploy([], silent))
    assert reg.guards(['switch-on'], [status(reg, n, first + 2) for n in (2, 3, 4)])['switch-on'].state == mesh.PENDING


def test_registry_schema_and_persistence():
    reg, _ = registry()
    assert reg.created
    restored = mesh.MeshRegistry(reg.data, Saved())
    assert not restored.created and restored.anchor.public_key == reg.anchor.public_key
    with pytest.raises(controller.NetError):
        mesh.MeshRegistry({**reg.data, 'schema': 1}, Saved())
    # A protocol 2 (P-256) registry is replaced by a fresh Ed25519 anchor.
    old = mesh.MeshRegistry({**reg.data, 'schema': 2, 'nodes': {'1': {}}}, Saved())
    assert old.created and old.data['nodes'] == {} and old.anchor.public_key != reg.anchor.public_key
    assert len(old.anchor.public_key) == 32


def test_placement_sees_offline_nodes_through_their_last_topic_table():
    switch = {'topic': 1, 'key': 'binary_sensor.wall_switch', 'name': 'Wall switch', 'domain': 'binary_sensor',
              'kind': 'state', 'value': 'on'}
    reg, saved = registry()
    client = FakeClient(key(1), True, [switch])
    run(reg.enroll('a', 'a', client))
    table = mesh.topic_table([switch])
    assert reg.data['nodes']['a']['topics'] == table and 'value' not in table[0]
    assert saved.copies[-1]['nodes']['a']['topics'] == table  # Persisted.
    live = {**client.status, 'topics': [{**switch, 'value': 'off'}]}
    assert reg.topic_sources([live]) == [(1, 'a', live)]
    # Offline, or not reconnected yet after HA started: the stored table.
    restored = mesh.MeshRegistry(reg.data, Saved())
    assert restored.topic_sources([]) == [(1, 'a', {'node': 1, 'topics': table})]
    # Topics that appear after joining (a member's, on its entry) are stored too.
    member = {'topic': 2, 'key': 'switch.member_relay', 'name': 'Relay', 'domain': 'member', 'kind': 'state',
              'commandable': True, 'foreign': True}
    run(reg.remember_topics([{**client.status, 'topics': [switch, member]}]))
    assert saved.copies[-1]['nodes']['a']['topics'] == mesh.topic_table([switch, member])
    # A revoked node contributes nothing.
    run(reg.revoke('a', {}))
    assert reg.topic_sources([]) == []


class FakeEntry(FakeClient):
    def __init__(self, number, willing=True):
        super().__init__(key(number), willing)
        self.served = {}  # member -> (generation, key, topics)

    async def install_member(self, member, generation, member_key, topics, address=0):
        if self.refuse:
            raise controller.NetError('offline')
        if generation:
            self.served[member] = (generation, member_key, topics, address)
        else:
            self.served.pop(member, None)
        self.status['members'] = [{'member': m, 'generation': g, 'address': a, 'online': False, 'topics': len(t)}
                                  for m, (g, _, t, a) in self.served.items()]


class FakeMember:
    def __init__(self, topics):
        self.status = {'mode': 'member', 'node': 0, 'member': 0, 'entry': 0, 'generation': 0, 'topics': topics}
        self.enrolments = []

    async def enrol_member(self, member, entry, generation, member_key, roam=False):
        self.enrolments.append((member, entry, generation, member_key) + ((True,) if roam else ()))
        self.status.update(member=member, entry=entry, generation=generation, roam=roam)


MEMBER_TOPICS = [{'topic': 1, 'key': 'switch.relay', 'name': 'Relay', 'domain': 'switch', 'commandable': True},
                 {'topic': 2, 'key': 'binary_sensor.button', 'name': 'Button', 'domain': 'binary_sensor',
                  'commandable': False}]


def member_lookup(domain, unique_ids):
    known = {('switch', 'm1/0/switch/Relay'): 'switch.hallway_relay'}
    return next((known[(domain, u)] for u in unique_ids if (domain, u) in known), None)


def entry_registry():
    reg, saved = registry()
    entries = {'e1': FakeEntry(1), 'e2': FakeEntry(2), 'battery': FakeEntry(3, willing=False)}
    for mac, client in entries.items():
        run(reg.enroll(mac, mac, client))
    online = {client.status['node']: client for client in entries.values()}
    return reg, saved, entries, online


def test_a_member_is_served_by_an_always_powered_entry():
    reg, saved, entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    assert run(reg.enroll_member('m1', 'Hallway switch', member, online, member_lookup)) == 1
    record = reg.data['members']['m1']
    assert record['entry'] == 1 and record['generation'] == 1 and len(bytes.fromhex(record['key'])) == 32
    # The entry learns the member (topics keyed by HA entity ID, in member
    # order; an entity HA does not know gets a key HA never places) before the
    # member learns its credentials, and both after the record was saved.
    generation, member_key, topics, _ = entries['e1'].served[1]
    assert (generation, member_key.hex()) == (1, record['key'])
    assert topics == [{'key': 'switch.hallway_relay', 'commandable': True},
                      {'key': 'edge_member.m1_2', 'commandable': False}]
    assert member.enrolments == [(1, 1, 1, member_key)]
    assert any(copy['members'].get('m1', {}).get('key') == record['key'] for copy in saved.copies)
    # The entry holds ROLE_GATEWAY for those foreign topics (every always-powered node does).
    assert 1 in reg.entries() and reg.roles_of(reg.nodes()['e1']) & net.ROLE_GATEWAY
    # Idempotent: nothing is re-sent or re-saved for an unchanged member.
    copies = len(saved.copies)
    assert run(reg.enroll_member('m1', 'Hallway switch', member, online, member_lookup)) == 1
    assert len(member.enrolments) == 1 and len(saved.copies) == copies
    # A second member goes to the less loaded entry; never to a battery node.
    other = FakeMember(MEMBER_TOPICS)
    assert run(reg.enroll_member('m2', 'Other', other, online, member_lookup)) == 2
    assert reg.data['members']['m2']['entry'] == 2 and 2 in entries['e2'].served


def test_a_member_moves_entry_only_with_a_new_generation_and_key():
    reg, _, entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    run(reg.enroll_member('m1', 'Hallway switch', member, online, member_lookup))
    first = dict(reg.data['members']['m1'])
    # Offline is not a reason to move: the member waits for its entry.
    entries['e1'].refuse = True
    with pytest.raises(controller.NetError):
        run(reg.enroll_member('m1', 'Hallway switch', member, {2: entries['e2']}, member_lookup))
    assert reg.data['members']['m1']['entry'] == 1 and reg.data['members']['m1']['key'] == first['key']
    # Revoked: the member moves, with a new generation and key; the old entry
    # drops it once it is reachable again.
    run(reg.revoke('e1', online))
    entries['e1'].refuse = False
    run(reg.enroll_member('m1', 'Hallway switch', member, online, member_lookup))
    record = reg.data['members']['m1']
    assert record['entry'] == 2 and record['generation'] == 2 and record['key'] != first['key']
    assert member.status['entry'] == 2 and 1 not in entries['e1'].served and record['retire'] == []
    # A revoked member is dropped by its entry and never served again.
    assert run(reg.revoke_member('m1', online)) == [2] and 1 not in entries['e2'].served
    with pytest.raises(controller.NetError, match='revoked'):
        run(reg.enroll_member('m1', 'Hallway switch', member, online, member_lookup))


def test_no_entry_without_an_always_powered_node():
    reg, _ = registry()
    battery = FakeEntry(1, willing=False)
    run(reg.enroll('b', 'b', battery))
    with pytest.raises(controller.NetError, match='no always-powered'):
        run(reg.enroll_member('m1', 'm', FakeMember(MEMBER_TOPICS), {1: battery}, member_lookup))


def test_a_member_that_does_not_link_tries_the_next_entry():
    reg, _, entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=1000))
    assert reg.data['members']['m1']['entry'] == 1
    # Within LINK_TIMEOUT nothing moves.
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=1000 + mesh.LINK_TIMEOUT))
    assert reg.data['members']['m1']['entry'] == 1
    # Node 1 does not hear it: the next always-powered node, new generation and key.
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=1001 + mesh.LINK_TIMEOUT))
    record = reg.data['members']['m1']
    assert (record['entry'], record['generation'], record['tried']) == (2, 2, [1])
    assert 1 not in entries['e1'].served and 1 in entries['e2'].served and member.status['entry'] == 2
    # Linked through node 2: it stays there.
    member.status['linked'] = True
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=5000))
    assert (record['entry'], record['tried']) == (2, [])
    # Unlinked for a moment (its entry restarting): not a failed entry.
    member.status['linked'] = False
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=5000 + mesh.LINK_TIMEOUT))
    assert (record['entry'], record['generation']) == (2, 2)
    # Node 2 is proven: WiFi dropping the member for minutes moves nothing, since
    # every move re-signs the rules that use its entities.
    assert record['proven'] == 2
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=5000 + mesh.PROVEN_TIMEOUT))
    assert (record['entry'], record['generation']) == (2, 2)
    # Nor while HA does not reach its entry (crashing, rebooting), however long.
    gone = {n: c for n, c in online.items() if n != 2}
    for now in (5100, 5900):
        with pytest.raises(controller.NetError, match='entry node 2 is offline'):
            run(reg.enroll_member('m1', 'm', member, gone, member_lookup, now=now))
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=5900 + mesh.LINK_TIMEOUT))
    assert (record['entry'], record['generation']) == (2, 2)
    # Nor right after HA starts, however long ago it was enrolled.
    restarted = mesh.MeshRegistry(reg.data, reg._save)
    run(restarted.enroll_member('m1', 'm', member, online, member_lookup, now=8000))
    run(restarted.enroll_member('m1', 'm', member, online, member_lookup, now=8000 + mesh.LINK_TIMEOUT))
    assert (record['entry'], record['generation']) == (2, 2)
    # Unlinked for PROVEN_TIMEOUT while HA reaches node 2: it does not hear it
    # any more. Every candidate failed: the round starts again rather than giving up.
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=5901 + mesh.PROVEN_TIMEOUT))
    assert record['entry'] == 1 and record['proven'] == 2
    run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=6000 + mesh.PROVEN_TIMEOUT))
    assert record['entry'] == 2


def test_rules_keep_state_unless_set_to_action():
    reg, _ = registry()
    assert reg.mode('a') == net.MODE_STATE
    run(reg.set_mode('a', 'action'))
    assert reg.mode('a') == net.MODE_ACTION and reg.data['modes'] == {'a': 'action'}
    run(reg.set_mode('a', 'state'))
    assert reg.mode('a') == net.MODE_STATE and reg.data['modes'] == {}
    with pytest.raises(controller.NetError):
        run(reg.set_mode('a', 'toggle'))
    # Registries from before rule modes.
    old = {k: v for k, v in reg.data.items() if k != 'modes'}
    assert mesh.MeshRegistry(old, Saved()).mode('a') == net.MODE_STATE


def test_a_roaming_member_is_hosted_by_every_always_powered_node():
    reg, saved, entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    member.status['via'] = 0  # Member firmware that can roam.
    # One node (the battery one) still runs firmware without member addresses: no roaming yet.
    for mac in ('e1', 'e2'):
        entries[mac].status['roam'] = True
        run(reg.enroll(mac, mac, entries[mac]))
    run(reg.enroll_member('m1', 'm', member, online, member_lookup))
    record = reg.data['members']['m1']
    assert not record.get('address') and member.enrolments[-1] == (1, 1, 1, bytes.fromhex(record['key']))
    entries['battery'].status['roam'] = True
    run(reg.enroll('battery', 'battery', entries['battery']))
    run(reg.enroll_member('m1', 'm', member, online, member_lookup))
    # A mesh address no node holds, and one key on every always-powered node (never the battery one).
    address = record['address']
    assert address not in {r['node'] for r in reg.data['nodes'].values()}
    assert record['hosts'] == [1, 2] and 1 not in entries['battery'].served
    assert entries['e1'].served[1][1:] == entries['e2'].served[1][1:]
    assert entries['e1'].served[1][3] == address and entries['e1'].served[1][0] == record['generation']
    assert member.enrolments[-1] == (1, 1, record['generation'], bytes.fromhex(record['key']), True)
    # Rules name the member's entities by its address, not by a host's topic.
    relay = {'topic': 2, 'key': 'switch.hallway_relay', 'name': 'Relay', 'domain': 'member', 'kind': 'state',
             'commandable': True, 'foreign': True}
    statuses = [{**entries['e1'].status, 'topics': [relay]}, {**entries['e2'].status, 'topics': [{**relay, 'topic': 5}]}]
    mapped = controller.topics(reg.topic_sources(statuses), member_lookup, reg.gateways())
    assert (mapped['switch.hallway_relay'].node, mapped['switch.hallway_relay'].topic) == (address, 1)
    # Idempotent; a new node is never handed the same address.
    copies = len(saved.copies)
    run(reg.enroll_member('m1', 'm', member, online, member_lookup))
    assert len(saved.copies) == copies
    assert reg.free_id() != address
    # Revoked: every host drops it.
    run(reg.revoke_member('m1', online))
    assert not entries['e1'].served and not entries['e2'].served


# C15 uses its real private process fixture, not a second storage/checkpoint model.
from test_net_storage_commit import c15_journal as c15_journal  # noqa: E402
from test_net_storage_commit import mode_fixture as mode_fixture  # noqa: E402


@pytest.mark.asyncio
@pytest.mark.parametrize('case', range(6))
async def test_c15_actual_mesh_set_mode_save_stored_presence(mode_fixture, case):
    stored, requested, changed = [
        ('absent', 'state', False), ('state', 'state', True), ('action', 'state', True),
        ('action', 'action', False), ('absent', 'action', True), ('state', 'action', True)][case]
    fixture = await mode_fixture(stored)
    reg = mesh.MeshRegistry.private_modes(fixture.owner)
    before = fixture.owner.facts()
    assert not hasattr(reg, 'data') and not hasattr(reg, 'anchor')
    assert await reg.set_mode('chosen', requested) == ('committed' if changed else 'unchanged')
    assert (reg.mode('chosen') == net.MODE_ACTION) == (requested == 'action')
    assert (fixture.owner.facts().base != before.base) == changed
    assert reg.view()['nodes'][0]['name'] == 'Synthetic node'
    assert reg.connected_locations() == ('fixture-node',)
    # Dirty/fatal fencing precedes even a stored-target no-write shortcut.
    fixture.owner.stop()
    with pytest.raises(controller.NetError):
        await reg.set_mode('chosen', requested)
    with pytest.raises(controller.NetError):
        await reg.save()


@pytest.mark.asyncio
async def test_c15_private_registry_every_unconverted_surface_refuses_before_effects(mode_fixture):
    fixture = await mode_fixture()
    reg = mesh.MeshRegistry.private_modes(fixture.owner)
    before = fixture.owner.facts()
    names = ('nodes', 'by_id', 'free_id', 'roles_of', 'holders', 'gateways', 'check',
             'enroll', 'remember_topics', 'topic_sources', 'sync_roles', 'stale_roles',
             'revoke', 'revocations', 'members', 'entries', 'roaming', 'roaming_slots',
             'free_member_id', 'pick_entry', 'member_topics', 'enroll_member', 'host_member',
             'revoke_member', 'changed', 'deploy', 'bundle', 'release', 'live', 'reported', 'guards')
    for name in names:
        with pytest.raises(controller.NetError, match='unconverted'):
            getattr(reg, name)(object(), unsupported=object())
    assert fixture.owner.facts() is before and fixture.owner._slot is None


@pytest.mark.asyncio
async def test_c15_legacy_early_visibility_counterexample_is_preserved_not_repaired():
    # CONTROL: legacy production constructor/Store route remains defective and
    # unchanged. This is NOT a paired-green claim for that route.
    entered, release = asyncio.Event(), asyncio.Event()

    async def held_save(data):
        entered.set()
        await release.wait()
        raise controller.NetError('synthetic old save failure')

    reg = mesh.MeshRegistry(None, held_save)
    caller = asyncio.create_task(reg.set_mode('chosen', 'action'))
    await entered.wait()
    assert reg.mode('chosen') == net.MODE_ACTION
    release.set()
    with pytest.raises(controller.NetError):
        await caller
    assert reg.mode('chosen') == net.MODE_ACTION


@pytest.mark.asyncio
async def test_c15_r2_before_admission_cancel_has_no_slot_or_file_effect(mode_fixture):
    fixture = await mode_fixture()
    owner = fixture.owner
    reg = mesh.MeshRegistry.private_modes(owner)
    old = owner.facts()
    await reg.lock.acquire()
    caller = asyncio.create_task(reg.set_mode('chosen', 'action'))
    barrier = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(barrier.set_result, None)
    await barrier
    caller.cancel()
    result = await asyncio.gather(caller, return_exceptions=True)
    reg.lock.release()
    assert isinstance(result[0], asyncio.CancelledError)
    assert owner._slot is None and owner._latest is None and owner.facts() is old
    assert not owner._fenced
    assert await reg.set_mode('chosen', 'action') == 'committed'


@pytest.mark.asyncio
async def test_c15_r2_actual_save_drains_accepted_failed_submission(mode_fixture, monkeypatch):
    from test_net_storage_commit import commit
    fixture = await mode_fixture()
    owner = fixture.owner
    reg = mesh.MeshRegistry.private_modes(owner)
    original_packet = commit._packet

    def packet(value):
        if value[0] == 'MODE':
            raise MemoryError('synthetic mode framing')
        return original_packet(value)

    monkeypatch.setattr(commit, '_packet', packet)
    with pytest.raises(controller.NetError, match='unconfirmed'):
        await reg.set_mode('chosen', 'action')  # Actual M.set_mode -> M.save.
    assert owner._latest is not None and owner._latest.done.done()
    assert owner._capsule.reaped and owner._joined and not owner._ack
    assert reg._mode_job is None and owner._slot is None
