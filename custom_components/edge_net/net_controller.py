"""HA side of the link-state mesh: node control channel, entity mapping, planning.

Nodes are ordinary ESPHome devices added through HA's ESPHome integration. HA
reaches each one over its own encrypted API connection (the address and key
of the ESPHome config entry) and uses the `edge_net_request` action the
`edge_net:` component registers. No HA import here: the integration passes
lookups in, so the planner is testable without HA.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import secrets
import time
from dataclasses import dataclass, field

from . import net_model as net
from .const import PROTOCOL_VERSION

CHUNK = 1024  # Bundle bytes per request (MAX_REQUEST_CHUNK on the device).
ACTION = 'edge_net_request'
REPLY = 'Edge net reply'
STATUS = 'Edge net status'
MAX_MESSAGE = 256 * 1024  # Bounded diagnostic JSON, not an unbounded reply queue.
MAX_REQUEST_ID = 2147483647
# A context-changing mutation may ACK success under a fresh management session
# (or the pre-rebuild session it was sent with); §4g requires reconciling under
# that fresh authority instead of calling the valid ACK indeterminate.
SESSION_ROTATING = frozenset({'credentials', 'member', 'downgrade'})
ROTATING_SUCCESS = frozenset({'ok', 'duplicate'})
_LOGGER = logging.getLogger(__name__)


def _json_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError  # Python's decoder otherwise accepts NaN/Infinity and overflow.
    return value


class NetError(RuntimeError):
    pass


class NetRefused(NetError):
    """An exact reply explicitly refused this operation (not a lost ACK).

    This says nothing about earlier operations in a multi-request transaction.
    """


# Firmware version fields are additive: nodes running older builds omit them
# and must still plan, guard and ACK exactly as before.
MAX_COMPONENT_VERSION = 64


@dataclass(frozen=True, slots=True)
class NodeStatus:
    """Normalized view of a full status sample with safe version defaults.

    `protocol_version` is None and `component_version` is empty for older
    firmware, so callers never have to special-case a missing field. The raw
    message is kept untouched; compact ACKs never become a NodeStatus.
    """

    raw: dict
    protocol_version: int | None = None
    component_version: str = ''
    retired_epoch: int | None = None  # Durable relinquishment floor (None on legacy firmware).

    @classmethod
    def from_message(cls, message):
        """Build a view from a validated full status message (may be absent)."""
        if not isinstance(message, dict):
            return cls(raw={}, protocol_version=None, component_version='', retired_epoch=None)
        protocol = message.get('protocol_version')
        component = message.get('component_version')
        retired = message.get('retired_epoch')
        return cls(
            raw=message,
            protocol_version=protocol if type(protocol) is int else None,
            component_version=component if isinstance(component, str) else '',
            retired_epoch=(retired if type(retired) is int and 0 <= retired <= 0xFFFFFFFF else None),
        )

    @property
    def protocol_compatible(self):
        """Older firmware omits the field; a newer build must match this component."""
        return self.protocol_version is None or self.protocol_version == PROTOCOL_VERSION


class NetNodeClient:
    """Encrypted ESPHome API control channel of one mesh node.

    Valid full samples are kept in `status` and passed to `on_status`;
    compact ACKs never become status. Closing/fencing the connection clears
    status and notifies `on_status(None)`. A client instance is one native
    connection lifecycle; Link constructs a new instance for each retry.
    """

    def __init__(self, host, key, expected_name, port=6053, timeout=10, on_status=None, password=None,
                 on_stop=None):
        import aioesphomeapi as api  # Imported lazily: HA provides it at runtime.

        self.api = api
        self.client = api.APIClient(host, port, password, noise_psk=key, expected_name=expected_name)
        self.name = expected_name
        self.timeout = timeout
        self.on_status = on_status
        self.on_stop = on_stop  # async (expected: bool) -> None, when the connection ends.
        self.sequence = secrets.randbelow(1 << 30)
        self._client_id = secrets.token_hex(16)
        self._client_ack = False
        self._active_session = None  # Mutation context can advance before the next full sample.
        self.status = None
        self.status_received_at = None  # Monotonic time of the last accepted FULL sample.
        self.action = None
        self.mac = None
        self._transaction = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._stop_task = None  # Owned once-only external notification, outside transaction ownership.
        self._close_task = None  # Owned forced native teardown; never waits on consumer hooks.
        self._pending = None  # At most one (request ID, Future, session, revision, op, client ACK).
        self._revision = 0
        self._sessions = set()  # Bounded retired-session fence for this native connection.
        self.invalid_messages = 0
        self.unsolicited_replies = 0

    async def _live(self, awaitable):
        """Every setup/send/wait is interrupted by the native stop callback."""
        work = asyncio.ensure_future(awaitable)
        if self._stopped.is_set():
            work.cancel()  # Do not start a queued send/setup after the stop callback.
        stopped = asyncio.create_task(self._stopped.wait())
        try:
            await asyncio.wait((work, stopped), return_when=asyncio.FIRST_COMPLETED)
            if self._stopped.is_set():
                raise NetError(f'{self.name}: control connection ended; outcome may be unknown')
            return await work
        finally:
            for task in (work, stopped):
                if not task.done():
                    task.cancel()
            await asyncio.gather(work, stopped, return_exceptions=True)

    def _notify_status(self):
        if self.on_status:
            try:
                self.on_status(self.status)
            except Exception:  # noqa: BLE001 - never break the native subscription dispatcher
                _LOGGER.warning('Mesh status callback failed (%s)', self.name)

    def _invalidate(self):
        if self._stopped.is_set():
            return
        self._stopped.set()
        self._active_session = None
        self.status = None
        self.status_received_at = None
        self._notify_status()

    async def _notify_stop(self, expected):
        # A local fence may originate inside a whole-bundle transaction. Let
        # its pending cleanup/lock release (and native teardown) finish first.
        # The consumer can then drain queued callers or reenter disconnect.
        async with self._transaction:
            pass
        if self._close_task:
            await asyncio.shield(self._close_task)
        if self.on_stop:
            try:
                await self.on_stop(expected)
            except Exception:  # noqa: BLE001 - never expose consumer exception contents
                _LOGGER.warning('Mesh stop callback failed (%s)', self.name)

    async def _api_stopped(self, expected):
        self._invalidate()  # SDK callbacks must not await external hooks/transaction owners.
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._notify_stop(expected))

    async def wait_stopped(self):
        """The lifecycle ends on native stop OR a locally fenced channel."""
        await self._stopped.wait()

    async def connect(self, attempts=60):
        phase = 'connect'
        try:
            for attempt in range(attempts):
                try:
                    await self._live(self.client.connect(on_stop=self._api_stopped, login=True))
                    break
                except self.api.APIConnectionError:
                    if attempt == attempts - 1 or self._stopped.is_set():
                        raise
                    await self._live(asyncio.sleep(.5))
            phase = 'device info'
            info = await self._live(self.client.device_info())
            self.mac = info.mac_address
            phase = 'entities'
            entities, actions = await self._live(self.client.list_entities_services())
            self.action = next((item for item in actions if item.name == ACTION), None)
            if self.action is None:
                raise NetError(f'{self.name} has no edge_net component')
            keys = {item.name: item.key for item in entities}
            if REPLY not in keys or STATUS not in keys:
                raise NetError(f'{self.name} does not report its mesh status')
            self.client.subscribe_states(lambda state: self._update(state, keys[REPLY], keys[STATUS]))
            phase = 'initial status'
            await self.request('status')
            if self.status is None:
                raise NetError(f'{self.name}: no full mesh status')
            return self
        except asyncio.CancelledError:
            await self.disconnect()
            raise
        except Exception as error:
            await self.disconnect()
            if isinstance(error, NetError):
                raise
            raise NetError(f'{self.name}: {phase} failed ({type(error).__name__})') from None

    async def _close_native(self):
        # No external notification is awaited from native teardown. SDK stop
        # dispatch may be inline (tests) or a delayed/duplicate background call.
        with contextlib.suppress(Exception):
            await self.client.disconnect(force=True)

    async def _disconnect(self):
        """Internal fence: safe under _transaction, never await a user hook."""
        self._invalidate()
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._close_native())
        await asyncio.shield(self._close_task)
        await self._api_stopped(True)  # Also notify if the SDK supplies no callback.

    async def disconnect(self):
        await self._disconnect()
        # Public lifecycle drain, called outside transaction ownership. A hook
        # reentering disconnect must not try to await its own notification task.
        if self._stop_task is not asyncio.current_task():
            await asyncio.shield(self._stop_task)

    @staticmethod
    def _valid(message):
        """Validate fields we consume, allow unknown compatible diagnostic fields."""
        def integer(value):
            return type(value) is int and 0 <= value <= 0xFFFFFFFF

        if not isinstance(message, dict) or type(message.get('schema')) is not int or message['schema'] != 2:
            return False
        if not integer(message.get('request')) or message['request'] > MAX_REQUEST_ID:
            return False
        if not isinstance(message.get('result'), str) or not 0 < len(message['result']) <= 64:
            return False
        if not isinstance(message.get('session'), str) or not 0 < len(message['session']) <= 64:
            return False
        if not integer(message.get('node')) or message['node'] > 255:
            return False
        for key in ('epoch', 'boot', 'persisted', 'roles', 'member', 'entry', 'via', 'generation',
                    'retired_epoch'):
            if key in message and not integer(message[key]):
                return False
        for key in ('mode', 'fault', 'public_key', 'anchor'):
            if key in message and not isinstance(message[key], str):
                return False
        # Additive firmware identity: tolerated when absent (older builds) but
        # type-checked when the node advertises it.
        if 'protocol_version' in message and not integer(message['protocol_version']):
            return False
        if 'component_version' in message:
            component = message['component_version']
            if not isinstance(component, str) or len(component) > MAX_COMPONENT_VERSION:
                return False
        for key in ('topics', 'rules', 'routes', 'scopes', 'members', 'subscriptions', 'inputs'):
            if key in message and (not isinstance(message[key], list) or
                                   any(not isinstance(row, dict) for row in message[key])):
                return False
        for key in ('counters', 'zigbee', 'panic'):
            if key in message and not isinstance(message[key], dict):
                return False
        for key in ('configured', 'relay', 'willing', 'revoked', 'keeper', 'holding', 'store_failed',
                    'complete', 'executing', 'roam', 'linked'):
            if key in message and type(message[key]) is not bool:
                return False
        if 'keepers' in message and (not isinstance(message['keepers'], list) or
                                     any(not integer(node) for node in message['keepers'])):
            return False
        if 'topics' in message and message.get('mode') != 'member':
            public_key = message.get('public_key')
            if not integer(message.get('epoch')) or not isinstance(public_key, str) or len(public_key) != 64:
                return False
            if any(char not in '0123456789abcdefABCDEF' for char in public_key):
                return False
        # Known nested fields must be safe for planners/guards, not merely JSON
        # objects. Extra fields (including new diagnostics) remain compatible.
        nested = {
            'rules': (('digest', str), ('automation_id', str), ('running', bool), ('armed', bool)),
            'routes': (('to', int), ('via', int), ('scope', int), ('hops', int), ('cost', int)),
            'scopes': (('scope', int), ('type', str)),
            'members': (('member', int), ('generation', int), ('address', int)),
            'subscriptions': (('peer', int), ('acked', bool), ('result', str)),
            'inputs': (('publisher', int), ('topic', int), ('keyed', bool)),
        }
        for key, fields in nested.items():
            for row in message.get(key, ()):
                if key == 'rules' and not isinstance(row.get('digest'), str):
                    return False
                if key == 'members' and any(not integer(row.get(name)) for name in ('member', 'generation')):
                    return False  # Both fields are indexed unconditionally by MeshRegistry.
                for name, kind in fields:
                    if name in row and type(row[name]) is not kind:
                        return False
        for topic in message.get('topics', ()):
            if not integer(topic.get('topic')) or not 1 <= topic['topic'] <= 255:
                return False
            if any(not isinstance(topic.get(key), str) for key in ('key', 'name', 'domain', 'kind')):
                return False
            if '.' not in topic['key'] or topic['kind'] not in ('state', 'event'):
                return False
            for key in ('commandable', 'foreign'):
                if key in topic and type(topic[key]) is not bool:
                    return False
        return True

    def _observe_session(self, session):
        if session == self._active_session:
            return True
        if session in self._sessions:
            return False
        if len(self._sessions) >= 16:
            self._invalidate()  # Require a fresh connection instead of unbounded history.
            return False
        self._sessions.add(session)
        self._active_session = session
        return True

    def _full_status(self, message):
        """Whole samples only: ACK epochs are never mixed with older topics.

        Full samples are ordered by receipt on this native connection, with a
        same-session epoch fence. A new session may legitimately reset epoch;
        previously observed sessions cannot return. Reply copies are separately
        fenced by the full-status revision at request dispatch.
        """
        if 'topics' not in message:
            return
        session = message['session']
        previous = self.status
        previous_session = self._active_session
        if previous and session == previous['session'] and message.get('epoch', 0) < previous.get('epoch', 0):
            return
        if not self._observe_session(session):
            return
        self.status = message
        self.status_received_at = time.monotonic()
        self._revision += 1
        if previous_session and session != previous_session and self._pending:
            _, future, expected, _, op, _ = self._pending
            if expected and op not in SESSION_ROTATING and not future.done():
                future.set_exception(NetError(f'{self.name}: mesh session changed; outcome may be unknown'))
        self._notify_status()

    def _update(self, state, reply_key, status_key):
        if self._stopped.is_set() or not isinstance(state, self.api.TextSensorState):
            return
        if state.key not in (reply_key, status_key) or not state.state:
            return
        try:
            if not isinstance(state.state, str) or len(state.state) > MAX_MESSAGE:
                raise ValueError
            message = json.loads(state.state, parse_float=_json_float, parse_constant=_json_float)
            if not self._valid(message):
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            self.invalid_messages = min(self.invalid_messages + 1, MAX_REQUEST_ID)
            return  # Do not log credentials, full payloads, or decoder exceptions.
        if state.key == status_key:
            self._full_status(message)
            return
        pending = self._pending
        if pending is None or message['request'] != pending[0] or pending[1].done():
            self.unsolicited_replies = min(self.unsolicited_replies + 1, MAX_REQUEST_ID)
            return  # Unsolicited full replies are not status samples either.
        _, future, expected, revision, op, scoped = pending
        if op == 'status' and 'client_ack' in message:
            if message['client_ack'] != self._client_id:
                self.unsolicited_replies = min(self.unsolicited_replies + 1, MAX_REQUEST_ID)
                return
            self._client_ack = True
        if op != 'status':
            session = message['session']
            client = message.get('client')
            if scoped:
                # The firmware keeps the compact ACK at six fields. Strip the
                # recipient suffix before exposing the session to callers.
                session, _, client = session.rpartition(':')
            bound = client == self._client_id
            wrong_client = (scoped or 'client' in message) and not bound
            rotated_success = (bound and op in SESSION_ROTATING
                               and message['result'] in ROTATING_SUCCESS)
            if wrong_client or not session or (session != expected and not rotated_success):
                self.unsolicited_replies = min(self.unsolicited_replies + 1, MAX_REQUEST_ID)
                return
            if scoped:
                message['session'] = session
        future.set_result(message)
        if revision == self._revision:
            self._full_status(message)

    @property
    def node(self):
        return self.status['node']

    @property
    def status_report(self):
        """Version-aware view of the current full sample (empty when unset)."""
        return NodeStatus.from_message(self.status)

    @property
    def protocol_version(self):
        """Firmware protocol version, or None on a build that omits it."""
        return self.status_report.protocol_version

    @property
    def protocol_compatible(self) -> bool:
        """True when no status is held yet, for legacy firmware, or on an exact match."""
        return self.status_report.protocol_compatible

    @property
    def component_version(self):
        """Firmware component version, or '' on a build that omits it."""
        return self.status_report.component_version

    @property
    def retired_epoch(self):
        """Durable catalog relinquishment floor, or None on legacy firmware."""
        return self.status_report.retired_epoch

    async def request(self, op, accept=('ok',), **fields):
        async with self._transaction:
            return await self._request(op, accept, **fields)

    async def _request(self, op, accept=('ok',), **fields):
        """Caller holds _transaction for the entire operation/bundle.

        Lost/cancelled requests are indeterminate, not refusals. Fence this
        connection and let Link reconnect with a fresh full status, rather than
        blindly retrying an operation that might already have been applied.
        """
        if self._stopped.is_set() or self.action is None:
            raise NetError(f'{self.name}: control connection is not ready')
        if op != 'status' and self.status is None:
            raise NetError(f'{self.name}: no full mesh status')
        if op != 'status' and not self.protocol_compatible:
            raise NetRefused(f'{self.name}: unsupported protocol version {self.protocol_version}')
        if self.sequence >= MAX_REQUEST_ID:
            await self._disconnect()
            raise NetError(f'{self.name}: request IDs exhausted; reconnect required')
        self.sequence += 1
        request_id = self.sequence
        session = self._active_session
        scoped = op != 'status' and self._client_ack
        payload = {**fields, 'schema': 2, 'request': request_id, 'op': op, 'client': self._client_id}
        if op != 'status':
            payload['session'] = session
        if op == 'status' or scoped:
            payload['client_ack'] = True
        future = asyncio.get_running_loop().create_future()
        self._pending = (request_id, future, session, self._revision, op, scoped)
        try:
            async with asyncio.timeout(self.timeout):
                await self._live(self.client.execute_service(self.action, {'payload': json.dumps(payload)}))
                received = await self._live(future)
            # A correlated rotating success can straddle a fresh full sample.
            # Other results are definitive only while the dispatched session holds.
            rotates = op in SESSION_ROTATING and received['result'] in ROTATING_SUCCESS
            if session and not rotates and (received['session'] != session or self._active_session != session):
                raise NetError(f'{self.name}: mesh session changed; outcome may be unknown')
            # A newer full sample may already have advanced the session.
            if rotates and self._active_session == session:
                new_session = received['session'].split(':', 1)[0]
                if new_session:
                    self._observe_session(new_session)
            if received['result'] not in accept:
                # Unknown result strings are not safe to echo (even from an
                # authenticated peer). Preserve the useful known refusal names.
                result = received['result']
                known = {'invalid', 'conflict', 'failed', 'incomplete', 'stale', 'refused', 'full',
                         'untrusted', 'busy'}
                raise NetRefused(f'{self.name}: {op} -> {result if result in known else "refused"}')
            return received
        except NetRefused:
            raise
        except asyncio.CancelledError:
            await self._disconnect()
            raise
        except Exception as error:
            await self._disconnect()
            if isinstance(error, NetError):
                raise
            reason = 'no reply' if isinstance(error, TimeoutError) else f'transport failure ({type(error).__name__})'
            raise NetError(f'{self.name}: {op}: {reason}; outcome may be unknown') from None
        finally:
            self._pending = None
            if not future.done():
                future.cancel()
            elif not future.cancelled():
                future.exception()  # Observe a session-change error even if send failed first.

    async def install_credentials(self, anchor, node, roles, generation):
        async with self._transaction:
            if self._stopped.is_set() or not self.status:
                raise NetError(f'{self.name}: no full mesh status')
            cert = net.encode_cert(anchor, node, bytes.fromhex(self.status['public_key']), roles, generation)
            return await self._request('credentials', accept=('ok', 'duplicate'), anchor=anchor.public_key.hex(),
                                       cert=cert.hex())

    async def install_cert(self, cert):
        """Hand an anchor-signed certificate of another node (a revocation) to this node."""
        return await self.request('cert', accept=('ok', 'duplicate'), cert=cert.hex())

    async def install_member(self, member, generation, key, topics, address=0):
        """Entry side: serve a member (generation 0 removes it); `address`: its
        mesh address when it roams."""
        fields = {'member': member, 'generation': generation}
        if generation and address:
            fields['address'] = address
        if generation:
            # Flat for the node's minimal parser: "<commandable 0/1><key>,...".
            assert all(',' not in t['key'] for t in topics)
            fields.update(key=key.hex(), topics=','.join(f"{int(bool(t['commandable']))}{t['key']}" for t in topics))
        return await self.request('member', accept=('ok', 'duplicate'), **fields)

    async def enrol_member(self, member, entry, generation, key, roam=False):
        """Member side: its ID, preferred entry node, generation and key; `roam`:
        it may link through any node that serves it."""
        fields = {'roam': True} if roam else {}
        return await self.request('enrol', member=member, entry=entry, generation=generation, key=key.hex(), **fields)

    async def install_bundle(self, bundle):
        """Install a signed rule bundle. A newer epoch already held counts as success."""
        async with self._transaction:
            await self._request('begin', size=len(bundle), sha256=hashlib.sha256(bundle).hexdigest())
            for offset in range(0, len(bundle), CHUNK):
                await self._request('chunk', offset=offset, data=bundle[offset:offset + CHUNK].hex())
            return await self._request('commit', accept=('ok', 'duplicate', 'stale'))


# ---------------------------------------------------------------- mapping --
def unique_ids(mac, topic):
    """Entity-registry unique IDs HA's ESPHome integration may use for a topic
    (version 3 first, then the legacy object-ID form)."""
    domain, name, key = topic['domain'], topic.get('name', ''), topic['key']
    object_id = key.split('.', 1)[1]
    return [f'{mac}/0/{domain}/{name}', f'{mac}-{domain}-{object_id}', f'{mac}-{domain}-{name}']


def topics(nodes, lookup, gateways=None):
    """HA entity ID -> mesh Topic for every exported topic HA can identify.

    `nodes` is [(node_id, mac, status)]; `lookup(domain, unique_ids)` returns
    the HA entity ID registered by the ESPHome integration, or None. Gateway
    (Zigbee, member) topics carry the HA entity ID as their key. A foreign topic counts
    only on a node in `gateways` (holding ROLE_GATEWAY), since the publisher
    would refuse it otherwise. An entity exported twice is left out.
    """
    result, twice = {}, set()
    for node, mac, status in nodes:
        for topic in status.get('topics', ()):
            if topic.get('foreign') and gateways is not None and node not in gateways:
                continue
            if topic['domain'] == 'member':
                # HA assigned this key itself at enrolment; it need not be
                # loaded yet (placement must not change while HA starts).
                entity = None if topic['key'].startswith('edge_member.') else topic['key']
            elif topic['domain'] == 'zigbee':
                entity = topic['key'] if lookup(None, [topic['key']]) else None
            else:
                entity = lookup(topic['domain'], unique_ids(mac, topic))
            if entity is None or not net.valid_key(entity):
                continue
            if entity in result:
                twice.add(entity)
            kind = net.EVENT if topic['kind'] == 'event' else net.STATE
            result[entity] = net.Topic(node, topic['topic'], entity, topic['key'], kind,
                                       commandable=bool(topic.get('commandable')))
    for entity in twice:
        del result[entity]
    return result


@dataclass
class Plan:
    rules: list
    refused: dict = field(default_factory=dict)  # automation_id -> reason; these stay in HA.

    @property
    def automation_ids(self):
        return {rule.automation_id for rule in self.rules}


def plan(compiled, topic_map, executors, mode=lambda _automation_id: net.MODE_ACTION):
    """Map compiled HA automations {id: (program, image)} onto the mesh.

    Rules that do not fit stay in HA with a reason; the bundle bounds are
    applied in automation-ID order so the outcome is deterministic.
    """
    result, size = Plan([]), 0
    for automation_id in sorted(compiled):
        program, image = compiled[automation_id]
        try:
            rule = net.plan_rule(program, image, topic_map, executors, mode=mode(automation_id))
        except net.NetModelError as error:
            result.refused[automation_id] = str(error)
            continue
        encoded = len(rule.encode())
        if len(result.rules) >= net.MAX_MESH_RULES or size + encoded > net.MAX_RULE_MEMORY:
            result.refused[automation_id] = 'The mesh rule memory is full'
            continue
        try:
            # Per-node binding bounds, with the rules accepted so far.
            for node in {symbol.node for symbol in rule.symbols}:
                net.node_entries([*result.rules, rule], node)
        except net.NetModelError as error:
            result.refused[automation_id] = str(error)
            continue
        size += encoded
        result.rules.append(rule)
    return result
