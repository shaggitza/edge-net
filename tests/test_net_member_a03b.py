"""HA registry and integration retirement probes with simulated authenticated peers."""

import asyncio
import sys
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_net_lifecycle import glue as glue
from test_net_mesh import MEMBER_TOPICS, FakeEntry, FakeMember, controller, key, member_lookup, mesh
from test_net_transport import FakeAPI, TextState, sample, tick


class Disk:
    def __init__(self):
        self.data = None
        self.fail = False
        self.before_write = None

    async def __call__(self, data):
        if self.before_write:
            self.before_write(data)
        if self.fail:
            raise OSError('injected save failure')
        self.data = deepcopy(data)

    def open(self):
        return mesh.MeshRegistry(deepcopy(self.data), self)


class Host(FakeEntry):
    def __init__(self, number, disk):
        super().__init__(number)
        self.status['roam'] = True
        self.disk = disk
        self.operations = []
        self.lose_install_reply = False
        self.lose_delete_reply = False
        self.store_trusted = True

    async def install_member(self, member, generation, member_key, topics, address=0):
        node = self.status['node']
        record = self.disk.data['members']['member']
        intent = record['host_journal'][str(node)]
        assert intent['public_key'] == self.status['public_key']
        if generation:
            assert intent['generation'] == generation and record['member'] == member
            assert record['key'] == member_key.hex() and record.get('address', 0) == address
        else:
            assert node in record['retire']
        self.operations.append((member, generation))
        if not self.store_trusted:
            raise controller.NetRefused('unreadable store')
        if not generation and member not in self.served:
            return {'result': 'duplicate'}
        await super().install_member(member, generation, member_key, topics, address)
        if (generation and self.lose_install_reply) or (not generation and self.lose_delete_reply):
            raise controller.NetError('member mutation outcome may be unknown')
        return {'result': 'ok'}


async def enrolled():
    disk = Disk()
    registry = disk.open()
    hosts = {node: Host(node, disk) for node in (1, 2)}
    for node, client in hosts.items():
        await registry.enroll(f'host{node}', f'Host {node}', client)
    member = FakeMember(MEMBER_TOPICS)
    member.status['via'] = 0
    return disk, registry, hosts, member


def integration(glue, registry):
    net = glue.NetIntegration(None, None)
    net.registry = registry
    net.changed = lambda _event: None
    return net


def link_for(host, *, mac=None):
    node = host.status['node']
    return SimpleNamespace(mac=mac or f'host{node}', name=f'Host {node}', client=host, status=host.status)


@pytest.mark.asyncio
@pytest.mark.parametrize('order', [(1, 2), (2, 1)])
async def test_offline_revocation_drains_both_hosts_on_join(glue, order):
    disk, registry, hosts, member = await enrolled()
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    registry = disk.open()
    assert await registry.revoke_member('member', {}) == []
    assert disk.data['members']['member']['retire'] == [1, 2]
    net = integration(glue, disk.open())
    for node in order:
        link = link_for(hosts[node])
        net.links[link.mac] = link
        pending = set(net.registry.data['members']['member']['retire'])

        def still_pending(snapshot, node=node, pending=pending):
            if node not in snapshot['members']['member']['retire']:
                assert set(net.registry.data['members']['member']['retire']) == pending

        disk.before_write = still_pending
        await net.joined(link)
        assert not hosts[node].served
        remaining = pending - {node}
        assert set(disk.open().data['members']['member']['retire']) == remaining
        disk.before_write = None
    assert net.registry.free_member_id() != 1
    await net.sync_members()
    assert all(host.operations.count((1, 0)) == 1 for host in hosts.values())


@pytest.mark.asyncio
async def test_lost_roaming_install_reply_is_drained_by_sync_without_member(glue):
    disk, registry, hosts, member = await enrolled()
    hosts[2].lose_install_reply = True
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    assert 1 in hosts[2].served
    registry = disk.open()
    await registry.revoke_member('member', {})
    net = integration(glue, disk.open())
    net.links = {node: link_for(host) for node, host in hosts.items()}
    await net.sync_members()
    assert not any(host.served for host in hosts.values())
    assert disk.data['members']['member']['retire'] == []


@pytest.mark.asyncio
async def test_failed_retirement_save_preserves_the_obligation(glue):
    disk, registry, hosts, member = await enrolled()
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    await registry.revoke_member('member', {})
    net = integration(glue, disk.open())
    net.links[1] = link_for(hosts[1])
    disk.fail = True
    with pytest.raises(OSError, match='injected save failure'):
        await net.sync_members()
    assert not hosts[1].served  # The host applied the delete before the disk failed.
    assert net.registry.data['members']['member']['retire'] == [1, 2]
    assert disk.open().data['members']['member']['retire'] == [1, 2]
    disk.fail = False
    await net.sync_members()
    # With legacy firmware the replay can only report absence in loaded RAM.
    assert disk.open().data['members']['member']['retire'] == [1, 2]


@pytest.mark.asyncio
@pytest.mark.parametrize('node', [1, 2])
async def test_failed_install_journal_save_sends_no_rpc(node):
    disk, registry, hosts, member = await enrolled()

    def fail_journal(snapshot):
        journal = snapshot['members']['member']['host_journal']
        if str(node) in journal:
            raise OSError('injected journal failure')

    disk.before_write = fail_journal
    with pytest.raises(OSError, match='injected journal failure'):
        await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    assert not hosts[node].operations
    for data in (registry.data, disk.open().data):
        assert str(node) not in data['members'].get('member', {}).get('host_journal', {})


@pytest.mark.asyncio
async def test_legacy_history_is_migrated_before_host_mutation(glue):
    disk, registry, hosts, member = await enrolled()
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    legacy = disk.data['members']['member']
    del legacy['host_journal']
    legacy.update(revoked=True, hosts=[], retire=[17])
    disk.data['members']['active'] = dict(legacy, member=2, revoked=False, retire=[])
    net = integration(glue, disk.open())
    net.links[2] = link_for(hosts[2])
    await net.sync_members()
    records = disk.open().data['members']
    assert records['active']['legacy_obligation'] and 'host_journal' in records['active']
    assert records['member']['legacy_obligation'] and records['member']['retire'] == [1, 17]
    assert records['member']['host_journal']['17']['public_key'] is None
    assert hosts[2].operations[-1] == (1, 0)
    assert net.registry.free_member_id() == 3


@pytest.mark.asyncio
async def test_replacement_and_unreadable_store_cannot_clear_old_host(glue):
    disk, registry, hosts, member = await enrolled()
    old = hosts[2]
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    await registry.revoke_member('member', {})
    await registry.revoke('host2', {})
    replacement = Host(3, disk)
    await registry.enroll('host2', 'Replacement', replacement)
    net = integration(glue, disk.open())
    replacement_link = link_for(replacement, mac='host2')
    net.links['replacement'] = replacement_link
    await net.joined(replacement_link)
    assert replacement.operations == []
    old.status.update(configured=False, credential_present=True, revoked=True)
    old.store_trusted = False
    old_link = link_for(old)
    net.links['old'] = old_link
    await net.joined(old_link)
    assert old.operations[-1] == (1, 0)
    assert disk.data['members']['member']['retire'] == [1, 2]
    old.store_trusted = True
    await net.joined(old_link)
    assert old_link.error  # Enrollment still rejects the old host identity.
    assert not old.served
    assert disk.data['members']['member']['retire'] == [1]


@pytest.mark.asyncio
async def test_active_roaming_overlap_never_deletes_the_current_grant():
    disk, registry, hosts, member = await enrolled()
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup, now=100)
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup, now=131)
    record = disk.open().data['members']['member']
    assert record['entry'] == 2 and record['generation'] == 2
    assert record['retire'] == []
    assert all(host.served[1][0] == 2 and (1, 0) not in host.operations for host in hosts.values())


@pytest.mark.asyncio
async def test_lost_active_retirement_reply_fences_reinstall_across_restart():
    disk, registry, hosts, member = await enrolled()
    member.status.pop('via')
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup, now=100)
    hosts[1].lose_delete_reply = True
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup, now=131)
    assert disk.data['members']['member']['host_journal']['1']['deleting']
    registry = disk.open()
    member.status['via'] = 0
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    assert 1 not in hosts[1].served
    assert hosts[1].operations == [(1, 1), (1, 0)]
    assert disk.data['members']['member']['retire'] == [1]


@pytest.mark.asyncio
async def test_legacy_wire_request_is_identity_checked_after_transaction_wait(glue, monkeypatch):
    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=FakeAPI, TextSensorState=TextState, APIConnectionError=ConnectionError))
    client = glue.NetNodeClient('127.0.0.1', 'test-noise', 'host', timeout=.5)
    await client.connect(attempts=1)
    api = client.client
    await api.sent.get()
    api.auto = False
    identity = {'anchor': key(8), 'configured': True}
    api.emit(2, sample(**identity))
    try:
        async with client._transaction:
            pending = asyncio.create_task(client.install_member_checked(
                identity['anchor'], 1, '00' * 32, 1, 0, None, [], 0))
            await tick()
            api.emit(2, {**sample(**identity), 'public_key': key(9)})
        with pytest.raises(controller.NetError, match='enrollment changed'):
            await pending
        assert api.sent.empty()
        api.emit(2, sample(**identity))
        pending = asyncio.create_task(client.install_member_checked(
            identity['anchor'], 1, '00' * 32, 1, 0, None, [], 0))
        request = await api.sent.get()
        assert request == {'schema': 2, 'request': request['request'], 'session': 'boot-a',
                           'op': 'member', 'member': 1, 'generation': 0,
                           'client': client._client_id}
        # A 128-bit correlation token, not a guessable counter (W7-Sol2).
        assert len(request['client']) == 32
        assert set(request['client']) <= set('0123456789abcdef')
        api.ack(request['request'], result='duplicate')
        assert (await pending)['result'] == 'duplicate'
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_cancelled_revoke_publishes_the_committed_revocation_before_unlock():
    disk, registry, hosts, member = await enrolled()
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup)
    entered, finish = asyncio.Event(), asyncio.Event()

    async def gated_save(snapshot):
        entered.set()
        await finish.wait()
        await disk(snapshot)

    registry._save = gated_save
    revoking = asyncio.create_task(registry.revoke_member('member', {}))
    await entered.wait()
    revoking.cancel()
    installing = asyncio.create_task(registry.enroll_member('member', 'Member', member, hosts, member_lookup))
    await tick()
    assert not installing.done() and not registry.data['members']['member']['revoked']
    finish.set()
    with pytest.raises(asyncio.CancelledError):
        await revoking
    with pytest.raises(controller.NetError, match='revoked'):
        await installing
    assert registry.data['members']['member'] == disk.data['members']['member']
    assert registry.data['members']['member']['retire'] == [1, 2]
