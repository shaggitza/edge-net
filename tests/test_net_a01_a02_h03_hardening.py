"""Fail-first hardening regressions for W6-DS3 (A01/A02/N01) and W6-Astra1 (H03).

Host-only: the real ``MeshRegistry``/``NetIntegration``/``NetNodeClient`` run
against fake node clients, a fake HA surface and the deterministic native API
double. No sockets, devices, production HA or wall clock are involved.
"""

import asyncio
import copy
import importlib
import sys
import types
from types import SimpleNamespace

import pytest
from test_net_mesh import (
    MEMBER_TOPICS,
    FakeClient,
    FakeMember,
    controller,
    entry_registry,
    key,
    member_lookup,
    mesh,
    net,
    registry,
    rules,
)
from test_net_sim import ROOT
from test_net_transport import connected, sample, tick
from test_net_transport import make_client as make_client

MAC_A = '02:00:00:00:00:01'
MAC_B = '02:00:00:00:00:02'

package = types.ModuleType('edge_net_test')
package.__path__ = [str(ROOT / 'custom_components' / 'edge_net')]
sys.modules.setdefault('edge_net_test', package)


def run(coroutine):
    return asyncio.run(coroutine)


# --------------------------------------------------------------- fixtures --
class FakeStatusClient:
    """The identity-bearing part of a native client a connect-time status has."""

    protocol_compatible = True

    def __init__(self, status):
        self.status = status
        self.certs = []

    @property
    def status_report(self):
        return controller.NodeStatus.from_message(self.status)

    @property
    def retired_epoch(self):
        return self.status_report.retired_epoch

    async def install_cert(self, cert):
        self.certs.append(cert)


class FakeLink:
    """Only the Link surface ``joined()``/``statuses()`` consume."""

    def __init__(self, mac, status, client=None):
        self.mac = mac
        self.status = status
        self.client = client or FakeStatusClient(status)
        self.retired = False
        self.error = None
        self.protocol_error = None
        self.name = mac


@pytest.fixture
def glue(monkeypatch):
    """The actual HA glue with inert HA interfaces (no HA server or network)."""

    def module(name, **exports):
        result = types.ModuleType(name)
        result.__dict__.update(exports)
        monkeypatch.setitem(sys.modules, name, result)
        return result

    def identity(function):
        return function

    module('voluptuous', Required=lambda value: value, In=lambda value: value)
    module('homeassistant')
    module('homeassistant.components', automation=SimpleNamespace(),
           persistent_notification=SimpleNamespace(),
           websocket_api=SimpleNamespace(BASE_COMMAND_MESSAGE_SCHEMA={},
                                         websocket_command=lambda schema: identity,
                                         async_response=identity))
    module('homeassistant.config', AUTOMATION_CONFIG_PATH='automations.yaml')
    module('homeassistant.const', EVENT_HOMEASSISTANT_STARTED='started',
           EVENT_STATE_CHANGED='state_changed')
    module('homeassistant.core', callback=identity)
    module('homeassistant.exceptions', HomeAssistantError=RuntimeError, Unauthorized=PermissionError)
    module('homeassistant.helpers', entity_registry=SimpleNamespace(), label_registry=SimpleNamespace())
    module('homeassistant.helpers.event', async_track_time_interval=identity)
    module('homeassistant.helpers.storage', Store=object)
    module('homeassistant.util.file', write_utf8_file_atomic=identity)
    module('homeassistant.util.yaml', dump=identity, load_yaml=identity)
    monkeypatch.delitem(sys.modules, 'edge_net_test.net_integration', raising=False)
    imported = importlib.import_module('edge_net_test.net_integration')
    monkeypatch.setitem(sys.modules, 'edge_net_test.net_integration', imported)
    return imported


def pair():
    """Two enrolled, always-powered nodes (IDs 1 and 2) and their durable store."""
    reg, saved = registry()
    clients = {}
    for number, mac in enumerate((MAC_A, MAC_B), 1):
        clients[mac] = FakeClient(key(number), willing=True)
        run(reg.enroll(mac, mac, clients[mac]))
    assert reg.by_id() == {1: MAC_A, 2: MAC_B}
    return reg, saved, clients


def authenticated(reg, mac, **overrides):
    """A full status proving one authenticated enrollment (Section 4d)."""
    record = reg.data['nodes'][mac]
    status = {
        'mode': 'node', 'node': record['node'], 'public_key': record['public_key'],
        'anchor': reg.anchor.public_key.hex(), 'configured': True, 'credential_present': True,
        'willing': record['willing'], 'revoked': False, 'observed_generation': record['generation'],
        'generation': record['generation'], 'epoch': 0, 'retired_epoch': 0, 'rules': [], 'topics': [],
    }
    status.update(overrides)
    return status


def integration_with(glue, reg, links):
    """A ``NetIntegration`` whose registry and connected links are explicit."""
    integration = glue.NetIntegration(SimpleNamespace(), None)
    integration.registry = reg
    integration.removing = integration.stopping = False
    integration.changed = lambda *_args: None
    integration.links = {f'entry-{mac}': link for mac, link in links.items()}
    return integration


# ------------------------------------------------ A02 target proof (DS3) ---
def test_a02_reconnect_delivers_the_self_revocation_before_enrollment_rejection(glue):
    """A revoked node that has not applied the certificate still receives it."""
    reg, _saved, _clients = pair()
    run(reg.revoke(MAC_B, {}))
    record = reg.data['nodes'][MAC_B]
    cert = bytes.fromhex(record['revocation'])
    assert record['revoked'] and record['fenced'] is False

    reconnecting = FakeClient(record['public_key'], willing=True)
    reconnecting.status.update(authenticated(
        reg, MAC_B, revoked=False, observed_generation=record['generation'] - 1))
    link = FakeLink(MAC_B, reconnecting.status, reconnecting)
    integration = integration_with(glue, reg, {MAC_B: link})

    run(integration.joined(link))

    assert reconnecting.certs == [cert], 'the revoked node never received its own certificate'
    assert record['revoked'] is True, 'the tombstone must survive the reconnect'
    assert MAC_B not in reg.nodes(), 'a revoked node is never re-enrolled'


def test_a02_authenticated_self_revocation_status_fences_and_releases(glue):
    """A revoked holder fences itself through its authenticated full status."""
    reg, saved, _clients = pair()
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    epoch = reg.data['leaving']['switch-on']['epoch']
    assert reg.holders(reg.data['leaving']['switch-on']['candidates']) == [1, 2]
    run(reg.revoke(MAC_B, {}))
    record = reg.data['nodes'][MAC_B]
    assert record['revoked'] and record['fenced'] is False

    node_a = authenticated(reg, MAC_A, epoch=epoch, retired_epoch=epoch)
    proof = authenticated(reg, MAC_B, revoked=True, epoch=epoch, retired_epoch=epoch,
                          observed_generation=record['generation'])
    reconnecting = FakeClient(record['public_key'], willing=True)
    reconnecting.status.update(proof)
    link = FakeLink(MAC_B, proof, reconnecting)
    integration = integration_with(glue, reg, {MAC_B: link})

    # Node 1 durably retired the removal epoch; the unfenced node 2 keeps the rule.
    run(reg.release([node_a]))
    assert 'switch-on' in reg.data['leaving']
    assert reg.guards(['switch-on'], [node_a])['switch-on'].state == mesh.PENDING

    run(integration.joined(link))

    assert reg.data['nodes'][MAC_B]['fenced'] is True
    assert saved.copies[-1]['nodes'][MAC_B]['fenced'] is True, 'the fence must be durable'
    run(reg.release([node_a]))
    assert 'switch-on' not in reg.data['leaving']
    assert reg.guards(['switch-on'], [node_a])['switch-on'] == mesh.Guard(mesh.IN_HA)


def test_a02_session_change_during_delivery_is_not_target_proof():
    """The self-revocation normally rotates the session, so the send may fail."""
    reg, _saved, clients = pair()

    class SessionChanged(FakeClient):
        async def install_cert(self, cert):
            raise controller.NetError('mesh session changed; outcome may be unknown')

    clients[MAC_B] = SessionChanged(reg.data['nodes'][MAC_B]['public_key'])
    run(reg.revoke(MAC_B, clients))
    record = reg.data['nodes'][MAC_B]

    assert record['revoked'] and record['fenced'] is False
    # Peers still relay the certificate; none of them may attest for the target.
    assert clients[MAC_A].certs == [bytes.fromhex(record['revocation'])]


@pytest.mark.parametrize('forgery', ['public_key', 'anchor'])
def test_a02_forged_self_revocation_status_never_fences(glue, forgery):
    """A status bound to another key or anchor is not the revoked enrollment."""
    reg, saved, _clients = pair()
    run(reg.revoke(MAC_B, {}))
    record = reg.data['nodes'][MAC_B]

    forged = authenticated(reg, MAC_B, revoked=True, willing=False, retired_epoch=5,
                           observed_generation=record['generation'])
    forged['public_key' if forgery == 'public_key' else 'anchor'] = (
        'ff' * 32 if forgery == 'public_key' else '00' * 32)
    reconnecting = FakeClient(record['public_key'], willing=False)
    reconnecting.status.update(forged)
    link = FakeLink(MAC_B, forged, reconnecting)
    integration = integration_with(glue, reg, {MAC_B: link})

    run(integration.joined(link))

    assert record['fenced'] is False, 'a status for another identity must not fence'
    for snapshot in saved.copies:
        for name in (MAC_B, f"{MAC_B}#{record['node']}"):
            assert not snapshot['nodes'].get(name, {}).get('fenced')


# --------------------------------------- A01 identity-bound floor (DS3) ---
@pytest.mark.parametrize('forgery', ['public_key', 'anchor', 'unbounded'])
def test_a01_release_requires_an_authenticated_and_bounded_floor(glue, forgery):
    """Only the enrolled identity's own proof of a bounded durable epoch counts."""
    reg, _saved, _clients = pair()
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    epoch = reg.data['leaving']['switch-on']['epoch']
    assert reg.holders(reg.data['leaving']['switch-on']['candidates']) == [1, 2]

    good_a = authenticated(reg, MAC_A, epoch=epoch, retired_epoch=epoch)
    suspect = authenticated(reg, MAC_B, epoch=epoch, retired_epoch=epoch)
    if forgery == 'public_key':
        suspect['public_key'] = '11' * 32
    elif forgery == 'anchor':
        suspect['anchor'] = '22' * 32
    else:
        # Above both the model cap (2**31 - 1) and the 2**31 the spec names.
        suspect['retired_epoch'] = net.MAX_EPOCH + 2

    integration = integration_with(glue, reg, {
        MAC_A: FakeLink(MAC_A, good_a), MAC_B: FakeLink(MAC_B, suspect)})
    run(reg.release(integration.statuses()))
    assert 'switch-on' in reg.data['leaving'], f'{forgery} floor released the rule'
    assert reg.guards(['switch-on'], integration.statuses())['switch-on'].state == mesh.PENDING

    # Control: the same node with its authenticated identity and a bounded epoch.
    integration.links[f'entry-{MAC_B}'] = FakeLink(
        MAC_B, authenticated(reg, MAC_B, epoch=epoch, retired_epoch=epoch))
    run(reg.release(integration.statuses()))
    assert 'switch-on' not in reg.data['leaving']


# ------------------------------- A01 open-rule historic holders (DS3) ------
def test_a01_open_rule_keeps_a_historic_holder_after_willingness_drops():
    """An open rule's holders are snapshotted, not recomputed from willingness."""
    reg, _saved, _clients = pair()
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    leaving = reg.data['leaving']['switch-on']
    epoch = leaving['epoch']
    assert leaving['candidates'] == []  # Open: the mesh elected any willing node.
    assert reg.holders(leaving['candidates']) == [1, 2]

    # Node 2 reconnects as a battery leaf: it could still hold the old version.
    rejoin = FakeClient(key(2), willing=False)
    assert run(reg.enroll(MAC_B, MAC_B, rejoin)) == 2
    assert reg.data['nodes'][MAC_B]['willing'] is False

    node_a = authenticated(reg, MAC_A, epoch=epoch, retired_epoch=epoch)
    run(reg.release([node_a]))
    assert 'switch-on' in reg.data['leaving'], 'a historic holder was forgotten'
    assert reg.guards(['switch-on'], [node_a])['switch-on'].state == mesh.PENDING

    statuses = [node_a, authenticated(reg, MAC_B, epoch=epoch, retired_epoch=epoch - 1)]
    run(reg.release(statuses))
    assert 'switch-on' in reg.data['leaving']

    statuses[-1] = authenticated(reg, MAC_B, epoch=epoch, retired_epoch=epoch)
    run(reg.release(statuses))
    assert 'switch-on' not in reg.data['leaving']
    assert reg.guards(['switch-on'], statuses)['switch-on'] == mesh.Guard(mesh.IN_HA)


# ------------------------------------ N01 persisted member clock (DS3) -----
class Clock:
    """A monotonic clock that starts where a reboot restarts it."""

    def __init__(self, mono):
        self.mono = mono

    def monotonic(self):
        return self.mono


def test_n01_restored_member_since_clamps_to_the_rebooted_clock(monkeypatch):
    """A persisted ``since`` far ahead of the new boot must not park a dead entry."""
    clock = Clock(10.0)
    monkeypatch.setattr(mesh, '_MONOTONIC', clock.monotonic)
    monkeypatch.setattr(mesh, 'time', SimpleNamespace(monotonic=clock.monotonic))

    reg, saved, _entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    assert run(reg.enroll_member('m1', 'm', member, online, member_lookup, now=10.0)) == 1
    assert reg.data['members']['m1']['entry'] == 1
    # Persisted by a previous boot whose monotonic clock ran far ahead.
    reg.data['members']['m1']['since'] = 999999.0
    restored = mesh.MeshRegistry(copy.deepcopy(reg.data), saved)

    # now - since would be -999989.0: the fresh grace period must still start.
    run(restored.enroll_member('m1', 'm', member, online, member_lookup, now=10.0))
    assert restored.data['members']['m1']['entry'] == 1

    # The entry never hears the member: the grace expires and it moves on.
    run(restored.enroll_member('m1', 'm', member, online, member_lookup,
                               now=10.0 + mesh.LINK_TIMEOUT + 1))
    assert restored.data['members']['m1']['entry'] == 2, 'a dead entry parked the member forever'
    assert restored.data['members']['m1']['tried'] == [1]


# ----------------------------------- H03 rotating-op ACK isolation (Astra1) --
def wire_client_id(client):
    """The client incarnation a reply must be bound to."""
    value = getattr(client, '_client_id', None)
    assert value not in (None, ''), 'NetNodeClient must own a distinct _client_id'
    return value.hex() if isinstance(value, bytes) else str(value)


@pytest.mark.asyncio
async def test_h03_wrong_session_negative_reply_does_not_definitively_refuse(make_client):
    """A refusal from another session says nothing about our in-flight request."""
    client, api = await connected(make_client)
    client._client_ack = True  # The compact-ACK handshake binds replies to us.
    client.sequence = 0
    task = asyncio.create_task(client.request('member', member=1, generation=1,
                                             key='00' * 32, topics=''))
    request = await api.sent.get()
    me = wire_client_id(client)
    assert (request['request'], request['session'], request['client']) == (1, 'boot-a', me)

    # The firmware scopes a broadcast reply as "<session>:<recipient>".
    api.ack(request['request'], result='refused', session=f'boot-other:{me}')
    await tick()
    assert not task.done(), 'a mismatched-session refusal was treated as our definitive answer'

    api.ack(request['request'], result='refused', session=f'boot-a:{me}')
    with pytest.raises(controller.NetRefused):
        await task


@pytest.mark.asyncio
async def test_h03_foreign_client_reply_cannot_resolve_our_rotating_request(make_client):
    """Two incarnations both use request 1; only our own reply may resolve ours."""
    ours, theirs = make_client(), make_client()
    for client in (ours, theirs):
        await connected_client(client)
    me, other = wire_client_id(ours), wire_client_id(theirs)
    assert me != other
    ours._client_ack = theirs._client_ack = True  # Bind each broadcast reply to a recipient.

    ours.sequence = theirs.sequence = 0
    mine = asyncio.create_task(ours.request('member', member=1, generation=1,
                                            key='00' * 32, topics=''))
    their = asyncio.create_task(theirs.request('member', member=2, generation=1,
                                               key='11' * 32, topics=''))
    first = await ours.client.sent.get()
    second = await theirs.client.sent.get()
    assert (first['request'], second['request']) == (1, 1)
    assert (first['client'], second['client']) == (me, other)

    # The device broadcasts both replies to both connections; only ours may land.
    ours.client.emit(1, {**sample(request=1, result='ok', session=f'boot-a:{other}')})
    await tick()
    assert not mine.done(), 'a reply carrying another incarnation resolved our request'

    ours.client.emit(1, {**sample(request=1, result='ok', session=f'boot-a:{me}')})
    assert (await mine)['request'] == 1

    theirs.client.emit(1, {**sample(request=1, result='ok', session=f'boot-a:{other}')})
    assert (await their)['request'] == 1
    await ours.disconnect()
    await theirs.disconnect()


async def connected_client(client):
    """Connect without the ``connected()`` helper's single-client assumptions."""
    await client.connect(attempts=1)
    await client.client.sent.get()
    client.client.auto = False
    return client
