"""A fenced entry must not stop a member from failing over to a healthy host.

Three always-powered hosts are enrolled and a non-roaming member is served by
host 1. The member does not link through host 1, so HA moves it to host 2 and
tells host 1 to drop it. That delete's reply is lost, which leaves the
``deleting`` fence in host 1's journal and its obligation in ``retire``. With
host 2 revoked (and offline), the next reconciliation must not keep picking the
fenced host 1 and failing: it must select host 3, install the member there and
leave host 1's pending delete obligation intact until it is really drained.
"""

import pytest
from test_net_member_a03b import Disk, Host
from test_net_mesh import MEMBER_TOPICS, FakeMember, member_lookup, mesh


async def fenced_member():
    """The member was moved to host 2; host 1's delete reply was lost."""
    disk = Disk()
    registry = disk.open()
    hosts = {node: Host(node, disk) for node in (1, 2, 3)}
    for node, host in hosts.items():
        await registry.enroll(f'host{node}', f'Host {node}', host)
    member = FakeMember(MEMBER_TOPICS)  # Non-roaming: it never reports `via`.
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup, now=100)
    assert registry.data['members']['member']['entry'] == 1
    assert hosts[1].served[1][0] == 1

    # Unlinked: host 1 does not hear it, so the entry moves to host 2. The
    # deletion of the member on host 1 is applied but its reply never arrives.
    hosts[1].lose_delete_reply = True
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup,
                                 now=100 + mesh.LINK_TIMEOUT + 1)
    # The member links through host 2; the lost delete is still unresolved.
    member.status['linked'] = True
    await registry.enroll_member('member', 'Member', member, hosts, member_lookup,
                                 now=100 + mesh.LINK_TIMEOUT + 2)

    record = registry.data['members']['member']
    assert (record['entry'], record['generation']) == (2, 2)
    assert record['retire'] == [1]
    assert record['host_journal']['1']['deleting'] is True
    assert not hosts[1].served
    assert hosts[2].served[1][0] == 2
    return disk, registry, hosts, member


def assert_failed_over(registry, hosts, member):
    """Host 2 is gone; the fenced host 1 stays fenced and host 3 serves it."""
    record = registry.data['members']['member']
    assert record['entry'] == 3 and record['generation'] == 3
    assert hosts[3].served[1][0] == 3
    assert member.status['entry'] == 3
    # Nothing was handed to the fenced host: not the move, not the new generation.
    assert not hosts[1].served
    assert all(generation != 3 for _, generation in hosts[1].operations)
    # The pending delete obligation is preserved, not silently discarded.
    assert 1 in record['retire']
    assert record['host_journal']['1']['deleting'] is True


@pytest.mark.asyncio
async def test_member_fails_over_past_a_fenced_entry():
    disk, registry, hosts, member = await fenced_member()
    await registry.revoke('host2', {})
    assert 'host2' not in registry.nodes()
    online = {1: hosts[1], 3: hosts[3]}
    await registry.enroll_member('member', 'Member', member, online, member_lookup, now=200)
    assert_failed_over(registry, hosts, member)
    # Persisted, not just held in memory.
    persisted = disk.open().data['members']['member']
    assert persisted['entry'] == 3 and 1 in persisted['retire']
    assert persisted['host_journal']['1']['deleting'] is True
    # A replay only proves absence in the host's loaded RAM (legacy duplicate):
    # it is no evidence the obligation is drained, so it must not be cleared.
    await registry.enroll_member('member', 'Member', member, online, member_lookup, now=201)
    record = registry.data['members']['member']
    assert 1 in record['retire']
    assert record['host_journal']['1']['deleting'] is True


@pytest.mark.asyncio
async def test_fenced_entry_and_obligation_survive_ha_restart():
    disk, registry, hosts, member = await fenced_member()
    await registry.revoke('host2', {})
    # HA restarts with the fence in private storage; host 2 stays offline.
    registry = disk.open()
    online = {1: hosts[1], 3: hosts[3]}
    await registry.enroll_member('member', 'Member', member, online, member_lookup, now=200)
    assert_failed_over(registry, hosts, member)
    persisted = disk.data['members']['member']
    assert 1 in persisted['retire']
    assert persisted['host_journal']['1']['deleting'] is True
