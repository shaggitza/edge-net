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

    async def save(self):
        if type(self) is _PrivateModeRegistry:
            try:
                return await self._mode_owner.wait_job(self._mode_job)
            except self._commit_error:
                raise controller.NetError('Private mode commit unconfirmed') from None
        await self._save(self.data)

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

    def holders(self, candidates):
        """Enrolled nodes that may hold a rule: its candidates, or for an open
        rule (no candidates: the mesh picks) every always-powered node."""
        return self.live(candidates) if candidates else self.executors()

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
                          'roles': 0, 'generation': 0, 'revoked': False, 'revocation': None}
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

    async def revoke(self, mac, clients):
        """Exclude a node network-wide; idempotent (the same revocation is re-sent)."""
        async with self.lock:
            record = self.data['nodes'].get(mac)
            if record is None:
                raise controller.NetError('Unknown node')
            if not record['revoked']:
                record['generation'] += 1
                record['revoked'] = True
                record['revocation'] = net.encode_cert(self.anchor, record['node'],
                                                       bytes.fromhex(record['public_key']),
                                                       net.ROLE_REVOKED, record['generation']).hex()
                await self.save()
            cert = bytes.fromhex(record['revocation'])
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

    def pick_entry(self, current, online, tried=()):
        """A member keeps its entry while that stays an enrolled, always-powered
        node (online or not); otherwise the online one serving the fewest
        members, among those not tried yet."""
        nodes = {r['node']: r for r in self.nodes().values()}
        if current in nodes and nodes[current]['willing'] and current not in tried:
            return current
        load = Counter(r['entry'] for r in self.members().values())
        candidates = [n for n in online if n in nodes and nodes[n]['willing'] and n not in tried and
                      load[n] - (n == current) < ENTRY_MEMBERS]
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
            status = client.status
            record = self.data['members'].get(mac)
            if record is not None and record['revoked']:
                raise controller.NetError(f'{name}: revoked')
            before = dict(record) if record else None
            if record is None:
                record = {'member': self.free_member_id(), 'name': name, 'generation': 0, 'key': '', 'entry': None,
                          'topics': [], 'synced': False, 'retire': [], 'tried': [], 'since': 0, 'proven': 0, 'revoked': False}
                self.data['members'][mac] = record
            now = time.time() if now is None else now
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
            entry = self.pick_entry(record['entry'], online, record['tried'])
            if entry is None and record['tried']:
                # Every candidate tried: start the round again with the others.
                record['tried'] = [record['entry']] if record['entry'] else []
                entry = self.pick_entry(record['entry'], online, record['tried']) or self.pick_entry(
                    record['entry'], online)
            if entry is None:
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
            if record != before:
                await self.save()  # Before either side can use the key.
            entry_client = online.get(entry)
            if entry_client is None:
                raise controller.NetError(f'{name}: its entry node {entry} is offline')
            served = {m['member']: m for m in entry_client.status.get('members', ())}
            held = served.get(record['member'])
            if (not record['synced'] or not held or held['generation'] != record['generation'] or
                    held.get('address', 0) != address):
                await entry_client.install_member(record['member'], record['generation'],
                                                  bytes.fromhex(record['key']), topics, address)
                record['synced'] = True
                await self.save()
            if address:
                await self.host_member(record, topics, online)
            if (status.get('member'), status.get('entry'), status.get('generation'), bool(status.get('roam'))) != (
                    record['member'], entry, record['generation'], bool(address)):
                await client.enrol_member(record['member'], entry, record['generation'], bytes.fromhex(record['key']),
                                          roam=bool(address))
                record['since'] = now
                await self.save()
            for old in list(record['retire']):
                if old in online:
                    with contextlib.suppress(controller.NetError):
                        await online[old].install_member(record['member'], 0, None, [])
                        record['retire'].remove(old)
                        await self.save()
            return record['member']

    async def host_member(self, record, topics, online):
        """A roaming member on every always-powered node, with its entry's
        key and generation; a node that is no longer one drops it. Offline
        nodes are caught up on a later pass."""
        hosts = {r['node'] for r in self.nodes().values() if r['willing']}
        record['retire'] = sorted(set(record['retire']) | (set(record.get('hosts', ())) - hosts))
        for node in sorted(hosts):
            host = online.get(node)
            if host is None:
                continue
            held = {m['member']: m for m in host.status.get('members', ())}.get(record['member'])
            if held and held['generation'] == record['generation'] and held.get('address', 0) == record['address'] \
                    and node in record.get('hosts', ()):
                continue
            with contextlib.suppress(controller.NetError):
                await host.install_member(record['member'], record['generation'], bytes.fromhex(record['key']),
                                          topics, record['address'])
                record['hosts'] = sorted(set(record.get('hosts', ())) | {node})
                await self.save()
        record['hosts'] = sorted(set(record.get('hosts', ())) & hosts)

    async def revoke_member(self, mac, online):
        """Drop a member from its entry; its key is never valid again."""
        async with self.lock:
            record = self.data['members'].get(mac)
            if record is None:
                raise controller.NetError('Unknown member')
            if not record['revoked']:
                record['revoked'] = True
                record['retire'] = sorted(set(record['retire']) | ({record['entry']} if record['entry'] else set()) |
                                          set(record.get('hosts', ())))
                await self.save()
            delivered = []
            for old in list(record['retire']):
                if old in online:
                    with contextlib.suppress(controller.NetError):
                        await online[old].install_member(record['member'], 0, None, [])
                        record['retire'].remove(old)
                        delivered.append(old)
            await self.save()
            return delivered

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
                    # An open rule (no candidates) may sit on any always-powered node.
                    leaving = self.data['leaving'].setdefault(automation_id, {'candidates': record['candidates']})
                    open_ = not leaving['candidates'] or not record['candidates']
                    leaving['candidates'] = [] if open_ else sorted(set(leaving['candidates']) | set(record['candidates']))
                    leaving['epoch'] = epoch
            self.data.update(epoch=epoch, bundle=bundle.hex(), rules={
                rule.automation_id: {'digest': rule.digest.hex(), 'candidates': list(rule.candidates)}
                for rule in rules})
            await self.save()
            return bundle

    def bundle(self):
        return bytes.fromhex(self.data['bundle']) if self.data['bundle'] else None

    async def release(self, statuses):
        """Forget leaving rules once every candidate that could hold them moved on."""
        reported = self.reported(statuses)
        done = [i for i, r in self.data['leaving'].items()
                if all(reported.get(node, 0) >= r['epoch'] for node in self.holders(r['candidates']))]
        if done:
            for automation_id in done:
                del self.data['leaving'][automation_id]
            await self.save()

    def live(self, nodes):
        """The given nodes that are still enrolled (revoked ones cannot run anything)."""
        enrolled = set(self.by_id())
        return [n for n in nodes if n in enrolled]

    @staticmethod
    def reported(statuses):
        return {s['node']: s.get('epoch') or 0 for s in statuses if s.get('node')}

    def guards(self, automation_ids, statuses):
        """The guard of every automation, from the latest node statuses."""
        reported = self.reported(statuses)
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
            # Back to HA: every node that could hold the old version must have
            # moved on, silent ones included (they may run it in a partition).
            # A new mesh version only waits for nodes seen lagging: a silent
            # node takes the newer epoch from its neighbours when it rejoins.
            waiting = [n for n in self.holders(leaving['candidates'])
                       if reported.get(n, 0) < leaving['epoch'] and (record is None or n in reported)
                       ] if leaving else []
            if waiting:
                nodes = ', '.join(map(str, waiting))
                result[automation_id] = Guard(PENDING, f'waiting for node(s) {nodes} to drop the previous version')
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
    revocations = members = entries = roaming = roaming_slots = free_member_id = refuse_operational
    pick_entry = member_topics = enroll_member = host_member = revoke_member = refuse_operational
    changed = deploy = bundle = release = live = reported = guards = refuse_operational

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
