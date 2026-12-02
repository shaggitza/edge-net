"""HA-owned mesh registry and rule placement state (no HA imports).

HA keeps, in private storage, the network anchor key, every enrolled node
(keyed by MAC: node ID, pinned public key, certificate roles and generation),
the current rule epoch with its exact signed bundle, and the rules that left
the mesh but may still be held by an unreachable node.

Placement is automatic: every enabled, guarded, offloadable automation is in
the bundle. Each automation's guard is one of

* ``in_ha``     HA runs it; no node can hold it.
* ``on_device`` the mesh holds it (the elected node runs it); HA's guard
                condition blocks it.
* ``pending``   moving; nothing guarantees where it runs, so HA stays blocked.

A rule returns to HA only after every enrolled node that could have executed
it reports a later epoch. A node that merely looks offline never makes HA run
a mesh rule (it may still be running it in a partition).

Members (ESP8266-class devices, `mode: member`) are not mesh nodes: HA gives
each one a member ID and a 32-byte key, and assigns it an entry node (an
always-powered mesh node) that represents its entities in the mesh as gateway
topics keyed by their HA entity IDs. The entry keeps the member while it stays
enrolled and willing and the member links through it. HA does not know which
nodes share a broadcast domain with a member, so a member that has not linked
LINK_TIMEOUT after its enrolment (counted while HA reaches the entry) moves on
to the next always-powered node (likewise when its entry is gone). An entry the
member has linked through is proven: home WiFi drops a member for minutes, and
each move re-signs every rule that uses its entities, so a proven entry is left
only after PROVEN_TIMEOUT unlinked. Every move is a new generation with a new
key, and the previous entry is told to drop the member.

Roaming: once every enrolled node runs firmware that resolves member addresses
(status `roam`), a member that can roam gets a mesh address from the node-ID
space and is installed on every always-powered node, all with the same key.
Rules then name the member's entities by that address, and the mesh resolves
it to whichever node carries the member's session (the lowest ID, while the
member moves), so a member that loses its entry links through another without
HA. Its preferred entry stays as above.

Every change is persisted before it is sent to a node.
"""

import asyncio
import contextlib
import logging
import secrets
import time
from collections import Counter
from dataclasses import dataclass

from . import net_controller as controller
from . import net_model as net

_LOGGER = logging.getLogger(__name__)
# Bound at import: member entry timers run on the process monotonic clock and
# never read the wall clock, so NTP/WAN loss cannot move a member (N01).
_MONOTONIC = time.monotonic
SCHEMA = 3  # 3: Ed25519 anchor (protocol 3). Earlier registries are replaced.
MAX_MEMBERS = 255
MEMBER_TOPICS = 8  # MAX_MEMBER_TOPICS in net_member.h.
ENTRY_MEMBERS = 8  # MAX_MEMBERS in net_member.h: members one entry serves.
LINK_TIMEOUT = 30  # Seconds a member gets to link through a newly assigned entry.
PROVEN_TIMEOUT = 3600  # Seconds unlinked before a member leaves an entry it linked through.
UNMAPPED = 'edge_member'  # Key domain of member entities HA has no entity for (never placed).
IN_HA, ON_DEVICE, PENDING = 'in_ha', 'on_device', 'pending'


@dataclass(frozen=True)
class Guard:
    state: str
    reason: str = ''
    executor: int | None = None


TOPIC_FIELDS = ('topic', 'key', 'name', 'domain', 'kind', 'commandable', 'foreign')


def topic_table(topics):
    """What placement needs of a node's exported topics (no values)."""
    return [{k: t.get(k) for k in TOPIC_FIELDS} for t in topics]


def default_data():
    return {'schema': SCHEMA, 'anchor': net.Anchor().pem().decode(), 'epoch': 0, 'bundle': '',
            'rules': {}, 'leaving': {}, 'nodes': {}, 'members': {}, 'modes': {}}


async def wait_owned(task):
    """Wait for an owned task to finish before propagating caller cancellation."""
    cancelled = False
    try:
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
        return task.result()
    finally:
        if cancelled:
            raise asyncio.CancelledError


class MeshRegistry:
    def __init__(self, data, save):
        if data and data.get('schema') == 2:
            # Protocol 2 used P-256: its anchor cannot sign for protocol 3 nodes,
            # which regenerate their identity on upgrade. Every node re-enrols.
            _LOGGER.warning('Mesh registry schema 2 replaced; every mesh node will re-enrol')
            data = None
        self.created = not data
        data = data or default_data()
        if data.get('schema') != SCHEMA:
            raise controller.NetError('Unsupported mesh registry schema')
        data.setdefault('members', {})  # Schema 3 registries from before members.
        data.setdefault('modes', {})  # {automation_id: 'action'}: the rest are STATE rules.
        self.data = data
        # mac -> when HA last saw each member linked (or first saw it at all
        # since HA started): a moment unlinked is not a failed entry.
        self.linked_at = {}
        self.anchor = net.Anchor.from_pem(data['anchor'].encode())
        self._save = save
        self.lock = asyncio.Lock()

    async def save(self, data=None):
        if type(self) is _PrivateModeRegistry:
            try:
                return await self._mode_owner.wait_job(self._mode_job)
            except self._commit_error:
                raise controller.NetError('Private mode commit unconfirmed') from None
        await self._save(self.data if data is None else data)

    @staticmethod
    def private_modes(owner):
        """Explicit UNWIRED construction; never selected by setup/config.

        Existing-file ownership/profile is the caller's prerequisite, NOT HA
        admission. No default Root, Store, Anchor or operational capabilities.
        """
        return _PrivateModeRegistry(owner)

    # ------------------------------------------------------------- nodes --
    def nodes(self):
        """Enrolled, non-revoked nodes: {mac: record}."""
        return {mac: r for mac, r in self.data['nodes'].items() if not r['revoked']}

    def by_id(self):
        return {r['node']: mac for mac, r in self.nodes().items()}

    def free_id(self):
        used = {r['node'] for r in self.data['nodes'].values()}  # Revoked IDs are never reused.
        used |= {m['address'] for m in self.data['members'].values() if m.get('address')}
        for number in range(1, net.MAX_NODE_ID + 1):
            if number not in used:
                return number
        raise controller.NetError('No free mesh node ID')

    def roles_of(self, record):
        """Every always-powered node gets the same roles: it relays, and may
        execute rules and serve gateway topics. Which of them keep the rules in
        flash or run a rule, the mesh decides on its own."""
        gateway = record['willing'] or record['gateway'] or record['node'] in self.entries()
        return (net.ROLE_RELAY if record['willing'] else 0) | (net.ROLE_GATEWAY if gateway else 0)

    def executors(self):
        """Nodes allowed to execute rules: the always-powered ones."""
        return sorted(r['node'] for r in self.nodes().values() if r['willing'])

    def barrier(self):
        """Nodes that may still hold or run a rule: enrolled nodes, plus revoked
        ones until they acknowledge their own revocation (Section 4d A02).

        A revoked node that only heard about its revocation through a peer (or
        heard nothing) may still run a rule in a partition, so it keeps its
        obligations until it reports the fence itself."""
        return {r['node'] for r in self.data['nodes'].values()
                if not r['revoked'] or not r.get('fenced')}

    def holders(self, candidates):
        """Nodes that may hold a rule: its candidates, or for an open rule (no
        candidates: the mesh picks) every always-powered node. Revoked nodes
        stay eligible until they themselves acknowledge revocation."""
        possible = self.barrier()
        if candidates:
            return [node for node in candidates if node in possible]
        return sorted(r['node'] for r in self.data['nodes'].values()
                      if r['willing'] and r['node'] in possible)

    def gateways(self):
        return {r['node'] for r in self.nodes().values() if r['roles'] & net.ROLE_GATEWAY}

    def check(self, mac, status):
        """Why this device must not be configured, or None."""
        record = self.data['nodes'].get(mac)
        if record is not None and record['revoked'] and status['public_key'] != record['public_key']:
            record = None  # A replacement device behind the MAC of a revoked node.
        if record is None:
            if status.get('configured') and status.get('anchor') != self.anchor.public_key.hex():
                return 'holds credentials of another Home Assistant; erase its mesh state first'
            return None
        if record['revoked']:
            return 'revoked'
        if status['public_key'] != record['public_key']:
            # A different device answers for this MAC: never trust or configure it.
            return 'identity changed; revoke the old node to enrol the replacement'
        return None

    async def enroll(self, mac, name, client):
        """Pin a node's identity and keep its certificate current (idempotent).

        Returns the node ID, or raises NetError with the reason it was skipped.
        """
        async with self.lock:
            if not getattr(client, 'protocol_compatible', True):
                version = getattr(client, 'protocol_version', None)
                raise controller.NetError(f'{name}: unsupported protocol version {version}')
            status = client.status
            if reason := self.check(mac, status):
                raise controller.NetError(f'{name}: {reason}')
            topics = status.get('topics', ())
            record = self.data['nodes'].get(mac)
            if record is not None and record['revoked']:
                # Keep the revocation (it is still delivered) under another key.
                self.data['nodes'][f"{mac}#{record['node']}"] = self.data['nodes'].pop(mac)
                record = None
            if record is None:
                # Every node, revoked ones included, holds a slot in each node's
                # certificate table; one more than MAX_NODES never converges.
                if len(self.data['nodes']) >= net.MAX_NODES:
                    raise controller.NetError(f'{name}: mesh full ({net.MAX_NODES} nodes)')
                record = {'node': self.free_id(), 'name': name, 'public_key': status['public_key'],
                          'roles': 0, 'generation': 0, 'revoked': False, 'revocation': None,
                          'fenced': False}
                self.data['nodes'][mac] = record
            table = topic_table(topics)
            moved = record.get('topics') != table or record.get('roam') != bool(status.get('roam'))
            record.update(name=name, willing=bool(status.get('willing', status.get('relay'))),
                          gateway=any(t.get('foreign') for t in topics), topics=table, roam=bool(status.get('roam')))
            if moved:
                await self.save()
            await self.sync_roles(client, mac)
            return record['node']

    async def remember_topics(self, statuses):
        """Keep each node's persisted topic table current: a node's topics
        change after it joined (a member assigned to it as its entry), and an
        HA restart plans from these tables until the node reconnects."""
        records = {r['node']: r for r in self.nodes().values()}
        moved = False
        for status in statuses:
            record = records.get(status.get('node'))
            if record is not None and 'topics' in status:
                table = topic_table(status['topics'])
                if record.get('topics') != table:
                    record['topics'], moved = table, True
        if moved:
            await self.save()

    def topic_sources(self, statuses):
        """[(node, mac, status)] of every enrolled node: its live status, else
        the topic table it last reported. Placement never changes because a
        node is merely offline (or has not reconnected since HA started).

        A roaming member's entities are its own (its address), not those of
        the nodes that host it."""
        live = {s['node']: s for s in statuses if s.get('node')}
        roaming = {mac: m for mac, m in self.members().items() if m.get('address')}
        hosted = {t['key'] for m in roaming.values() for t in m['topics']}
        sources = []
        for mac, r in sorted(self.nodes().items(), key=lambda item: item[1]['node']):
            status = live.get(r['node']) or {'node': r['node'], 'topics': r.get('topics', [])}
            if hosted and any(t.get('domain') == 'member' and t['key'] in hosted for t in status.get('topics', ())):
                status = {**status, 'topics': [t for t in status['topics']
                                               if not (t.get('domain') == 'member' and t['key'] in hosted)]}
            sources.append((r['node'], mac, status))
        for mac, m in sorted(roaming.items(), key=lambda item: item[1]['address']):
            sources.append((m['address'], mac, {'node': m['address'], 'topics': [
                {'topic': i + 1, 'key': t['key'], 'name': t['key'], 'domain': 'member', 'kind': 'state',
                 'commandable': t['commandable'], 'foreign': False} for i, t in enumerate(m['topics'])]}))
        return sorted(sources, key=lambda source: source[0])

    async def sync_roles(self, client, mac):
        record = self.data['nodes'][mac]
        roles = self.roles_of(record)
        status = client.status
        current = (status.get('configured') and status.get('node') == record['node'] and
                   status.get('roles') == roles and record['generation'] and roles == record['roles'])
        if current:
            return
        if roles != record['roles'] or not record['generation']:
            record['roles'], record['generation'] = roles, record['generation'] + 1
        await self.save()  # Before the node can act on the certificate.
        await client.install_credentials(self.anchor, record['node'], record['roles'], record['generation'])

    def stale_roles(self):
        """MACs whose certificate no longer matches the roles they should hold."""
        return [mac for mac, r in self.nodes().items() if self.roles_of(r) != r['roles']]

    def status_matches(self, record, status):
        return (status.get('node') == record['node']
                and status.get('public_key') == record['public_key']
                and status.get('anchor') == self.anchor.public_key.hex())

    def revoked_location(self, mac, status):
        """Find the pinned revocation, including one archived after replacement."""
        key = status.get('public_key')
        for location, record in self.data['nodes'].items():
            if (record['revoked'] and record['public_key'] == key
                    and location in (mac, f"{mac}#{record['node']}")):
                return location
        return None

    async def _save_node(self, mac, record):
        """Publish the node record only after the registry write succeeds."""
        async def commit():
            await self.save({**self.data, 'nodes': {**self.data['nodes'], mac: record}})
            self.data['nodes'][mac] = record

        await wait_owned(asyncio.create_task(commit()))

    async def confirm_revocation_status(self, mac, status):
        """Confirm an authenticated self-revocation report while holding lock."""
        record = self.data['nodes'].get(mac)
        generation = status.get('observed_generation', 0)
        if (record is None or not record['revoked'] or status.get('revoked') is not True
                or status.get('public_key') != record['public_key']
                or status.get('anchor') != self.anchor.public_key.hex()
                or type(generation) is not int or generation < record['generation']):
            return False
        if not record.get('fenced'):
            await self._save_node(mac, {**record, 'fenced': True})
        return True

    async def deliver_revocation(self, mac, client):
        """Retry an existing revocation on its target's connection."""
        async with self.lock:
            await self._deliver_revocation(mac, client)

    async def _deliver_revocation(self, mac, client):
        record = self.data['nodes'].get(mac)
        status = getattr(client, 'status', None)
        if (record is None or not record['revoked'] or record.get('fenced')
                or not status or status.get('public_key') != record['public_key']):
            return
        if await self.confirm_revocation_status(mac, status):
            return
        try:
            await client.install_cert(bytes.fromhex(record['revocation']))
        except controller.NetError:
            pass
        else:
            # Only the target's own ACK attests that it applied the fence.
            if self.status_matches(record, status):
                await self._save_node(mac, {**record, 'fenced': True})
                return
        # Applying a self-revocation can rotate the management session.
        if status := getattr(client, 'status', None):
            await self.confirm_revocation_status(mac, status)

    async def revoke(self, mac, clients):
        """Exclude a node network-wide; idempotent (the same revocation is re-sent).

        Section 4d A02: only the revoked node's own acknowledgement fences it.
        A peer-only delivery, or no delivery at all, leaves it in the retirement
        barrier, so a rule it could still run never returns to HA on peer ACKs.
        """
        async with self.lock:
            record = self.data['nodes'].get(mac)
            if record is None:
                raise controller.NetError('Unknown node')
            if not record['revoked']:
                generation = record['generation'] + 1
                cert = net.encode_cert(self.anchor, record['node'], bytes.fromhex(record['public_key']),
                                       net.ROLE_REVOKED, generation)
                record = dict(record, generation=generation, revoked=True, fenced=False, revocation=cert.hex())
                await self._save_node(mac, record)
            cert = bytes.fromhex(record['revocation'])
            if target := clients.get(mac):
                await self._deliver_revocation(mac, target)
            delivered = []
            for other, client in sorted(clients.items()):
                if other == mac or other not in self.nodes():
                    continue
                with contextlib.suppress(controller.NetError):
                    await client.install_cert(cert)
                    delivered.append(self.data['nodes'][other]['node'])
            return delivered

    def revocations(self):
        return [bytes.fromhex(r['revocation']) for r in self.data['nodes'].values() if r['revocation']]

    # ----------------------------------------------------------- members --
    def members(self):
        """Enrolled, non-revoked members: {mac: record}."""
        return {mac: r for mac, r in self.data['members'].items() if not r['revoked']}

    def entries(self):
        """Nodes that serve (or must still drop) a member."""
        return ({r['entry'] for r in self.members().values() if r['entry']} |
                {h for r in self.members().values() for h in r.get('hosts', ())})

    def roaming(self):
        """Every enrolled node resolves member addresses (old firmware would
        refuse the LSAs that announce them)."""
        nodes = self.nodes()
        return bool(nodes) and all(r.get('roam') for r in nodes.values())

    def roaming_slots(self):
        # Every host serves every roaming member: at most ENTRY_MEMBERS of them.
        return sum(1 for r in self.members().values() if r.get('address')) < ENTRY_MEMBERS

    def free_member_id(self):
        used = {r['member'] for r in self.data['members'].values()}  # Revoked IDs are never reused.
        for number in range(1, MAX_MEMBERS + 1):
            if number not in used:
                return number
        raise controller.NetError('No free mesh member ID')

    def pick_entry(self, current, online, tried=(), fenced=()):
        """A member keeps its entry while that stays an enrolled, always-powered
        node (online or not); otherwise the online one serving the fewest
        members, among those not tried yet and without a pending delete fence.

        A host whose previous delete is unresolved cannot accept a new
        generation, so it never blocks failover to a healthy host (A03b)."""
        nodes = {r['node']: r for r in self.nodes().values()}
        if current in nodes and nodes[current]['willing'] and current not in tried and current not in fenced:
            return current
        load = Counter(r['entry'] for r in self.members().values())
        candidates = [n for n in online if n in nodes and nodes[n]['willing'] and n not in tried
                      and n not in fenced and load[n] - (n == current) < ENTRY_MEMBERS]
        return min(candidates, key=lambda n: (load[n], n)) if candidates else None

    def member_topics(self, mac, record, status, lookup):
        """The entry's topic list for a member, in the member's topic order:
        each entity's HA entity ID, or an UNMAPPED key HA never places."""
        result = []
        for topic in sorted(status.get('topics', ()), key=lambda t: t['topic'])[:MEMBER_TOPICS]:
            entity = lookup(topic['domain'], controller.unique_ids(mac, topic))
            if entity is None or not net.valid_key(entity):
                entity = f"{UNMAPPED}.m{record['member']}_{topic['topic']}"
            result.append({'key': entity, 'commandable': bool(topic.get('commandable'))})
        return result

    async def _save_members(self, updates):
        """Persist the staged records before making them visible under the registry lock."""
        if not updates:
            return

        async def commit():
            members = self.data['members']
            await self.save({**self.data, 'members': {**members, **updates}})
            for mac, record in updates.items():
                # Keep existing registry views current only after the save succeeds.
                self.data['members'].setdefault(mac, {}).update(record)

        await wait_owned(asyncio.create_task(commit()))

    async def _migrate_member_journals(self):
        legacy = {mac: r for mac, r in self.data['members'].items() if 'host_journal' not in r}
        if not legacy:
            return
        updates = {}
        nodes = {r['node']: r['public_key'] for r in self.data['nodes'].values()}
        for mac, record in legacy.items():
            prior = set(record['retire'])
            known = prior | set(record.get('hosts', ()))
            if record['entry']:
                known.add(record['entry'])
            # Old HA saved roaming hosts after RPC and could discard previously
            # used hosts. The current enrollment list is only a lower bound.
            issued = bool(record['generation'] or known)
            candidates = known | (nodes.keys() if issued else set())
            journal = {str(node): {'public_key': nodes.get(node),
                                   'generation': record['generation'] if node in known else 0,
                                   'deleting': node in prior}
                       for node in sorted(candidates)}
            updates[mac] = dict(record, host_journal=journal, legacy_obligation=issued,
                                retire=sorted(candidates if record['revoked'] else prior))
        await self._save_members(updates)

    def member_host_matches(self, client, node, public_key):
        status = client.status
        return bool(
            public_key and status and getattr(client, 'protocol_compatible', True)
            and status.get('mode') != 'member'
            and (status.get('configured') is True or status.get('credential_present') is True)
            and status.get('node') == node and status.get('public_key') == public_key
            and status.get('anchor') == self.anchor.public_key.hex()
        )

    async def _mutate_member_host(self, host, node, public_key, member, generation, key, topics, address=0):
        if not self.member_host_matches(host, node, public_key) or (generation and not host.status.get('configured')):
            raise controller.NetError(f'Mesh host {node}: enrollment identity changed')
        if checked := getattr(host, 'install_member_checked', None):
            return await checked(self.anchor.public_key.hex(), node, public_key,
                                 member, generation, key, topics, address)
        return await host.install_member(member, generation, key, topics, address)

    def _active_member_host_key(self, node, host):
        enrollment = next((r for r in self.nodes().values() if r['node'] == node), None)
        if (enrollment is None or not self.member_host_matches(host, node, enrollment['public_key'])
                or not host.status.get('configured')):
            raise controller.NetError(f'Mesh host {node}: enrollment identity changed')
        return enrollment['public_key']

    def _member_install_journal(self, record, node, public_key):
        journal = record['host_journal']
        previous = journal.get(str(node), {})
        if previous.get('deleting') or (previous and previous['public_key'] != public_key):
            raise controller.NetError(f'Mesh host {node}: prior member retirement is unresolved')
        intent = {'public_key': public_key, 'generation': record['generation']}
        return {**journal, str(node): intent}

    async def _send_member_grant(self, record, node, host, public_key, topics, address):
        await self._mutate_member_host(host, node, public_key, record['member'],
                                       record['generation'], bytes.fromhex(record['key']), topics, address)

    async def _drop_member_host(self, mac, record, node, host):
        journal = record['host_journal']
        intent = journal.get(str(node), {})
        if not self.member_host_matches(host, node, intent.get('public_key')):
            return False
        prior_delete = bool(intent.get('deleting'))
        if not record['revoked'] and not prior_delete:
            # An unordered delete of unknown outcome must fence a later install
            # on this host even if HA restarts or the preferred entry changes.
            intent = dict(intent, deleting=True)
            await self._save_members({mac: dict(record, host_journal={**journal, str(node): intent})})
            journal = record['host_journal']
        try:
            reply = await self._mutate_member_host(host, node, intent['public_key'],
                                                   record['member'], 0, None, [])
        except controller.NetError:
            return False
        if not self.member_host_matches(host, node, intent['public_key']):
            return False
        if reply is not None and reply.get('result') != 'ok':
            # Legacy duplicate means only absent in the host's loaded snapshot.
            # It carries no ordered deletion receipt and can describe no write.
            return False
        # A reply confirms this write. A prior unordered delete can still
        # fence a subsequent install until there is evidence its session drained.
        proof = dict(intent, deleting=prior_delete, retired=True)
        await self._save_members({mac: dict(record, retire=sorted(set(record['retire']) - {node}),
                                            host_journal={**journal, str(node): proof})})
        return True

    async def _drain_member_retirements(self, online, members):
        delivered = []
        for mac, record in members:
            if not record['revoked']:
                continue
            for node in record['retire']:
                if (host := online.get(node)) is not None and await self._drop_member_host(mac, record, node, host):
                    delivered.append(node)
        return delivered

    async def drain_member_retirements(self, online):
        """Drain revoked members for authenticated hosts, independent of active members."""
        async with self.lock:
            await self._migrate_member_journals()
            await self._drain_member_retirements(online, self.data['members'].items())

    async def enroll_member(self, mac, name, client, online, lookup, now=None):
        """Enrol a member and keep its entry and itself in step (idempotent).

        `online` is {node_id: client} of connected nodes; `lookup` maps the
        member's entities to HA entity IDs. The entry learns the member first,
        then the member its credentials, both after the record is saved.
        """
        async with self.lock:
            if not getattr(client, 'protocol_compatible', True):
                version = getattr(client, 'protocol_version', None)
                raise controller.NetError(f'{name}: unsupported protocol version {version}')
            await self._migrate_member_journals()
            status = client.status
            if not status:
                raise controller.NetError(f'{name}: no full member status')
            record = self.data['members'].get(mac)
            if record is not None and record['revoked']:
                raise controller.NetError(f'{name}: revoked')
            before = record
            if record is not None:
                record = dict(record)
            else:
                record = {'member': self.free_member_id(), 'name': name, 'generation': 0, 'key': '', 'entry': None,
                          'topics': [], 'synced': False, 'retire': [], 'tried': [], 'since': 0, 'proven': 0,
                          'revoked': False, 'host_journal': {}}
            now = _MONOTONIC() if now is None else now
            if record['since'] > now:
                record['since'] = now  # The host monotonic clock restarted.
            current = (status.get('member'), status.get('entry'), status.get('generation')) == (
                record['member'], record['entry'], record['generation'])
            seen = self.linked_at.setdefault(mac, now)
            proven = record.get('proven') == record['generation']
            if status.get('linked') and current:
                record['tried'], record['proven'] = [], record['generation']
                self.linked_at[mac] = now
            elif record['entry'] not in online:
                # An entry that is restarting is not one that cannot hear the
                # member: its time starts once HA reaches the entry again.
                self.linked_at[mac] = now
            elif current and record['entry'] and now - max(record['since'], seen) > (
                    PROVEN_TIMEOUT if proven else LINK_TIMEOUT):
                # Never linked (or not for an hour): that entry does not hear it.
                record['tried'] = sorted(set(record['tried']) | {record['entry']})
            # A host with an unresolved delete must not be handed the member
            # again: its fence drains before any new generation is possible.
            fenced = {int(node) for node, intent in record['host_journal'].items()
                      if intent.get('deleting')}
            entry = self.pick_entry(record['entry'], online, record['tried'], fenced)
            if entry is None and record['tried']:
                # Every candidate tried: start the round again with the others.
                record['tried'] = [record['entry']] if record['entry'] else []
                entry = (self.pick_entry(record['entry'], online, record['tried'], fenced)
                         or self.pick_entry(record['entry'], online, fenced=fenced))
            if entry is None:
                if before is None:
                    # Reserve an unassigned ID across reconciliation passes.
                    # No key or host intent exists yet.
                    self.data['members'][mac] = record
                raise controller.NetError(f'{name}: no always-powered mesh node online to be its entry')
            topics = self.member_topics(mac, record, status, lookup)
            # Member firmware that can roam reports `via` (its session's entry).
            if not record.get('address') and 'via' in status and self.roaming() and self.roaming_slots():
                record.update(address=self.free_id(), synced=False)
            address = record.get('address') or 0
            if entry != record['entry'] or not record['generation']:
                if record['entry']:
                    record['retire'] = sorted(set(record['retire']) | {record['entry']})
                record.update(entry=entry, generation=record['generation'] + 1, key=secrets.token_bytes(32).hex(),
                              synced=False)
            if topics != record['topics']:
                record.update(topics=topics, synced=False)
            record['name'] = name
            entry_client = online.get(entry)
            if entry_client is None or not entry_client.status:
                if record != before:
                    await self._save_members({mac: record})
                raise controller.NetError(f'{name}: its entry node {entry} is offline')
            public_key = self._active_member_host_key(entry, entry_client)
            held = next((m for m in entry_client.status.get('members', ()) if m['member'] == record['member']), None)
            install = (not record['synced'] or not held or held['generation'] != record['generation']
                       or held.get('address', 0) != address or entry in record['retire']
                       or str(entry) not in record['host_journal'])
            if install:
                record['host_journal'] = self._member_install_journal(record, entry, public_key)
            if record != before:
                await self._save_members({mac: record})
            record = self.data['members'][mac]
            if install:
                await self._send_member_grant(record, entry, entry_client, public_key, topics, address)
                changes = {'synced': True, 'retire': sorted(set(record['retire']) - {entry})}
                if address:
                    changes['hosts'] = sorted(set(record.get('hosts', ())) | {entry})
                await self._save_members({mac: dict(record, **changes)})
            if address:
                await self._host_member(mac, record, topics, online)
            if (status.get('member'), status.get('entry'), status.get('generation'), bool(status.get('roam'))) != (
                    record['member'], entry, record['generation'], bool(address)):
                await client.enrol_member(record['member'], entry, record['generation'], bytes.fromhex(record['key']),
                                          roam=bool(address))
                await self._save_members({mac: dict(record, since=now)})
            desired = {record['entry']} | (set(self.executors()) if address else set())
            for node in record['retire']:
                if node not in desired and (host := online.get(node)) is not None:
                    await self._drop_member_host(mac, record, node, host)
            return record['member']

    async def host_member(self, record, topics, online):
        """Refresh roaming hosts for an active, registry-owned record."""
        async with self.lock:
            mac = next((mac for mac, active in self.members().items() if active is record), None)
            if mac is not None:
                await self._migrate_member_journals()
                await self._host_member(mac, record, topics, online)

    async def _host_member(self, mac, record, topics, online):
        hosts = set(self.executors())
        installed = set(record.get('hosts', ()))
        possible = {int(node) for node, intent in record['host_journal'].items()
                    if intent['generation'] and not intent.get('retired')}
        retire = set(record['retire']) | ((installed | possible) - hosts)
        if retire != set(record['retire']) or installed - hosts:
            await self._save_members({mac: dict(record, retire=sorted(retire), hosts=sorted(installed & hosts))})
        for node in sorted(hosts - {record['entry']}):
            host = online.get(node)
            if host is None or not host.status:
                continue
            held = next((m for m in host.status.get('members', ()) if m['member'] == record['member']), None)
            if (held and held['generation'] == record['generation'] and held.get('address', 0) == record['address']
                    and node in installed and node not in record['retire']):
                continue
            try:
                public_key = self._active_member_host_key(node, host)
                journal = self._member_install_journal(record, node, public_key)
            except controller.NetError:
                continue
            if journal != record['host_journal']:
                await self._save_members({mac: dict(record, host_journal=journal)})
            try:
                await self._send_member_grant(record, node, host, public_key, topics, record['address'])
            except controller.NetError:
                continue
            await self._save_members({mac: dict(record, hosts=sorted(set(record.get('hosts', ())) | {node}),
                                                retire=sorted(set(record['retire']) - {node}))})

    async def revoke_member(self, mac, online):
        """Persist revocation and every possible host before sending deletions."""
        async with self.lock:
            if mac not in self.data['members']:
                raise controller.NetError('Unknown member')
            await self._migrate_member_journals()
            record = self.data['members'][mac]
            if not record['revoked']:
                journal = dict(record['host_journal'])
                possible = set(record['retire']) | set(record.get('hosts', ()))
                if record['entry']:
                    possible.add(record['entry'])
                possible |= {int(node) for node, intent in journal.items() if not intent.get('retired')}
                nodes = {r['node']: r['public_key'] for r in self.data['nodes'].values()}
                for node in possible:
                    journal.setdefault(str(node), {'public_key': nodes.get(node), 'generation': record['generation']})
                await self._save_members({mac: dict(record, revoked=True, retire=sorted(possible),
                                                    host_journal=journal)})
            return await self._drain_member_retirements(online, [(mac, record)])

    # ------------------------------------------------------------- rules --
    def deployed(self):
        """{automation_id: {'digest': hex, 'candidates': [...]}} of the current epoch."""
        return self.data['rules']

    def mode(self, automation_id):
        """STATE unless the owner chose ACTION: the mesh then keeps what the rule
        commanded as desired state and converges actuators that missed it."""
        return net.MODE_ACTION if self.data['modes'].get(automation_id) == 'action' else net.MODE_STATE

    async def set_mode(self, automation_id, mode):
        if type(self) is _PrivateModeRegistry:
            async with self.lock:
                try:
                    self._mode_job = self._mode_owner.submit_mode(automation_id, mode)
                except self._commit_error:
                    raise controller.NetError('Private mode operation refused') from None
                try:
                    return await self.save()
                finally:
                    self._mode_job = None
        if mode not in ('action', 'state'):
            raise controller.NetError('Unknown rule mode')
        from .net_storage_commit import _assign_mode
        _assign_mode(self.data['modes'], automation_id, mode)
        await self.save()

    def changed(self, rules):
        wanted = {rule.automation_id: rule.digest.hex() for rule in rules}
        return wanted != {i: r['digest'] for i, r in self.deployed().items()}

    async def deploy(self, rules, statuses):
        """Sign `rules` as the next epoch and record it; returns the bundle.

        The epoch continues above anything a node reports, so a restored HA
        backup cannot sign an epoch the mesh would refuse as stale.
        """
        async with self.lock:
            epoch = max([self.data['epoch'], *(s.get('epoch') or 0 for s in statuses)]) + 1
            if epoch > net.MAX_EPOCH:
                raise controller.NetError('Rule epoch exhausted; re-create the mesh anchor')
            bundle = net.encode_bundle(self.anchor, epoch, rules)
            wanted = {rule.automation_id: rule.digest.hex() for rule in rules}
            for automation_id, record in self.deployed().items():
                if wanted.get(automation_id) != record['digest']:
                    # Every node that could run the old version must drop it first.
                    leaving = self.data['leaving'].setdefault(automation_id, {'candidates': record['candidates']})
                    candidates = set(leaving['candidates']) | set(record['candidates'])
                    if not leaving['candidates'] or not record['candidates']:
                        # Preserve holders even if they later stop volunteering.
                        holders = candidates | set(leaving.get('holders', ())) | set(self.executors()) | self.barrier()
                        leaving.update(candidates=[], holders=sorted(holders))
                    else:
                        leaving['candidates'] = sorted(candidates)
                    leaving['epoch'] = epoch
            self.data.update(epoch=epoch, bundle=bundle.hex(), rules={
                rule.automation_id: {'digest': rule.digest.hex(), 'candidates': list(rule.candidates)}
                for rule in rules})
            await self.save()
            return bundle

    def bundle(self):
        return bytes.fromhex(self.data['bundle']) if self.data['bundle'] else None

    async def release(self, statuses):
        """Forget leaving rules once every possible holder durably retired them.

        Section 4d requires each historic holder's durable ``retired_epoch``
        floor, at or above the removal epoch. A node's RAM ``epoch`` is not a
        substitute. The clear is copy-on-write: RAM keeps the obligation until
        the durable write succeeds, so a failed save cannot release a rule (in
        memory or after a restart) either.
        """
        floors = self.retired(statuses)
        remaining = {automation_id: record for automation_id, record in self.data['leaving'].items()
                     if not self.relinquished(record, floors)}
        if len(remaining) == len(self.data['leaving']):
            return
        await self.save({**self.data, 'leaving': remaining})
        self.data['leaving'] = remaining

    def relinquished(self, leaving, floors):
        """True when every node that could still hold the rule proved a durable
        floor at or above its removal epoch (Section 4d)."""
        return all(floors.get(node, -1) >= leaving['epoch']
                   for node in self.leaving_holders(leaving))

    def leaving_holders(self, leaving):
        possible = self.barrier()
        # For a legacy open record with no snapshot, use the whole barrier.
        return sorted(possible.intersection(leaving.get('holders', leaving['candidates'] or possible)))

    def live(self, nodes):
        """The given nodes that are still enrolled (revoked ones cannot run anything)."""
        enrolled = set(self.by_id())
        return [n for n in nodes if n in enrolled]

    def retired(self, statuses):
        """Durable retirement floor per node; the RAM epoch is never a substitute.

        The floor is only accepted from the enrolled identity itself: a status
        that omits (or forges) ``public_key``/``anchor`` is never proof, even
        for a direct caller of ``release()``/``guards()``.
        """
        records = {record['node']: record for record in self.data['nodes'].values()}
        floors = {}
        for status in statuses:
            node, epoch = status.get('node'), status.get('retired_epoch')
            if type(node) is not int or type(epoch) is not int or not 0 <= epoch <= net.MAX_EPOCH:
                continue
            record = records.get(node)
            if record is None or not self.status_matches(record, status):
                continue
            floors[node] = epoch
        return floors

    @staticmethod
    def reported(statuses):
        return {s['node']: s.get('epoch') or 0 for s in statuses if s.get('node')}

    def guards(self, automation_ids, statuses):
        """The guard of every automation, from the committed registry state.

        An unresolved ``leaving`` record always yields pending, even when every
        reported RAM epoch is newer and no node looks willing: only a durable
        clear in ``release()`` may return an automation to HA (Section 4d).
        """
        floors = self.retired(statuses)
        held, running = {}, {}
        for status in statuses:
            for rule in status.get('rules', ()):
                held.setdefault(rule['digest'], set()).add(status['node'])
                if rule.get('running'):
                    running[rule['digest']] = status['node']
        result = {}
        for automation_id in automation_ids:
            record = self.deployed().get(automation_id)
            leaving = self.data['leaving'].get(automation_id)
            if leaving is not None:
                waiting = [n for n in self.leaving_holders(leaving)
                           if floors.get(n, -1) < leaving['epoch']]
                nodes = ', '.join(map(str, waiting)) or 'unconfirmed relinquishment'
                result[automation_id] = Guard(
                    PENDING, f'waiting for node(s) {nodes} to durably retire the previous version')
                continue
            if record is None:
                result[automation_id] = Guard(IN_HA)
            elif record['digest'] in held:
                result[automation_id] = Guard(ON_DEVICE, executor=running.get(record['digest']))
            else:
                result[automation_id] = Guard(PENDING, 'waiting for the mesh to accept it')
        return result

    # -------------------------------------------------------------- view --
    def view(self):
        nodes = [{'node': r['node'], 'mac': mac, 'name': r['name'], 'willing': r.get('willing', False),
                  'gateway': bool(r['roles'] & net.ROLE_GATEWAY),
                  'revoked': r['revoked'], 'generation': r['generation']}
                 for mac, r in sorted(self.data['nodes'].items(), key=lambda item: item[1]['node'])]
        members = [{'member': r['member'], 'mac': mac, 'name': r['name'], 'entry': r['entry'],
                    'generation': r['generation'], 'revoked': r['revoked'],
                    'topics': [t['key'] for t in r['topics']]}
                   for mac, r in sorted(self.data['members'].items(), key=lambda item: item[1]['member'])]
        return {'anchor': self.anchor.public_key.hex(), 'epoch': self.data['epoch'], 'nodes': nodes,
                'members': members, 'rules': self.deployed(), 'leaving': self.data['leaving']}


class _PrivateModeRegistry(MeshRegistry):
    """Mode/display-only adaptor. No public Root, proxy Root or Anchor.

    Explicit refusal aliases close EVERY inherited unconverted surface; this is
    not an unrestricted getattr/selector/callback framework. Display facts do
    not grant GUARD, credentials, execution, placement or failover authority.
    """

    def __init__(self, owner):
        from .net_storage_commit import ModeCommitError, PrivateModeProcess
        if type(owner) is not PrivateModeProcess:
            raise controller.NetError('Private mode owner required')
        self._mode_owner = owner
        self._commit_error = ModeCommitError
        self._mode_job = None
        self.lock = asyncio.Lock()

    def refuse_operational(self, *args, **kwargs):
        raise controller.NetError('Private mode backend: unconverted operational work refused')

    # Same actual MeshRegistry.set_mode -> MeshRegistry.save; all others refuse.
    nodes = by_id = free_id = roles_of = holders = gateways = check = refuse_operational
    enroll = remember_topics = topic_sources = sync_roles = stale_roles = revoke = refuse_operational
    status_matches = revoked_location = confirm_revocation_status = deliver_revocation = refuse_operational
    revocations = members = entries = roaming = roaming_slots = free_member_id = refuse_operational
    pick_entry = member_topics = enroll_member = host_member = revoke_member = refuse_operational
    member_host_matches = drain_member_retirements = refuse_operational
    changed = deploy = bundle = release = live = reported = guards = refuse_operational
    leaving_holders = retired = refuse_operational

    def known_locations(self):
        facts = self._mode_owner.facts()
        return tuple(r[0] for r in facts.nodes) + tuple(r[0] for r in facts.members)

    def connected_locations(self):
        return tuple(r[0] for r in self._mode_owner.facts().nodes if not r[5])

    def mode(self, automation_id):
        return (net.MODE_ACTION if any(a == automation_id and m == 'action'
                                      for a, m in self._mode_owner.facts().modes) else net.MODE_STATE)

    def deployed(self):
        # Fixed independently owned DISPLAY-only facts, never raw Root rows.
        return {a: {'digest': digest, 'candidates': list(ids)}
                for a, digest, ids in self._mode_owner.facts().rules}

    def executors(self):
        # Used only by the existing display explanation; reconcile is refused.
        return sorted(r[1] for r in self._mode_owner.facts().nodes if r[3] and not r[5])

    def view(self):
        facts = self._mode_owner.facts()
        return {'anchor': facts.anchor_public, 'epoch': facts.epoch,
                'nodes': [{'mac': mac, 'node': node, 'name': name, 'willing': willing,
                           'gateway': gateway, 'revoked': revoked, 'generation': generation}
                          for mac, node, name, willing, gateway, revoked, generation
                          in sorted(facts.nodes, key=lambda row: row[1])],
                'members': [{'mac': mac, 'member': member, 'name': name, 'entry': entry,
                             'generation': generation, 'revoked': revoked, 'topics': list(topics)}
                            for mac, member, name, entry, generation, revoked, topics
                            in sorted(facts.members, key=lambda row: row[1])],
                'rules': self.deployed(),
                'leaving': {a: {'epoch': epoch, 'candidates': list(ids)}
                            for a, epoch, ids in facts.leaving}}
