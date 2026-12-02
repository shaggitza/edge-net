"""HA glue for the link-state mesh: automatic placement, guards, labels.

Nothing is configured by hand. Mesh nodes are the ESPHome devices (added
through HA's ESPHome integration) whose firmware has an `edge_net:` block; HA
enrols them and keeps every enabled automation that the mesh can run on the
mesh. Which nodes keep the rules in flash and which one runs each rule, the
mesh decides itself.

Each automation carries a guard condition, added through the same file HA's
automation editor writes:

    condition: state
    entity_id: sensor.edge_guard_<id>
    state: in_ha
    alias: Edge mesh guard

The guard sensor is ``in_ha`` only while no node can hold the rule, so HA and
the mesh never both run it; while it is ``unavailable`` (HA starting, the
integration removed) the automation does not run in HA. The automation's own
switch keeps its meaning: off, the rule is removed from the mesh as well and
runs nowhere. Labels on the automations show where each one runs.
"""

import asyncio
import contextlib
import copy
import logging
import time
from datetime import timedelta
from pathlib import Path

from homeassistant import core as ha_core
from homeassistant.components import automation, persistent_notification, websocket_api
from homeassistant.config import AUTOMATION_CONFIG_PATH
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED, EVENT_STATE_CHANGED
from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import label_registry as lr
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util.file import write_utf8_file_atomic
from homeassistant.util.yaml import dump, load_yaml

from . import net_controller as controller
from . import net_model as net
from .const import (
    DOMAIN,
    NOTIFICATION_ID,
    PROTOCOL_VERSION,
    STORAGE_KEY,
    STORAGE_VERSION,
    WS_PREFIX,
)
from .native_bytecode import lower
from .native_compiler import analyse
from .net_controller import NetError
from .net_explain import explain
from .net_guard import GUARD_PREFIX, guard_entity, guarded, with_guard, without_guard
from .net_mesh import (
    IN_HA,
    ON_DEVICE,
    PENDING,
    SCHEMA,
    Guard,
    MeshRegistry,
    _PrivateModeRegistry,
    topic_table,
    wait_owned,
)

# HA switched websocket validation libraries in Core 2026.10.
if type(websocket_api.BASE_COMMAND_MESSAGE_SCHEMA).__module__.startswith("probatio"):
    import probatio as validation
else:
    import voluptuous as validation

_LOGGER = logging.getLogger(__name__)
LABELS = {IN_HA: ('Edge: in HA', 'mdi:home-assistant', 'blue'),
          ON_DEVICE: ('Edge: on device', 'mdi:chip', 'green'),
          PENDING: ('Edge: pending', 'mdi:timer-sand', 'amber')}
KEEP = ('Edge: keep in HA', 'mdi:pin', 'grey')  # Assigned by the owner: never offload.
SCAN = timedelta(seconds=30)
HA_DOMAINS = {'text_sensor': 'sensor'}  # ESPHome entity domain -> HA entity domain.


def reason(analysis):
    return analysis.diagnostics[0].message if analysis.diagnostics else 'Requires HA'


class _StrictStore(Store if isinstance(Store, type) else object):
    """Keep HA's atomic writes while propagating failure to the registry."""

    async def async_save(self, data):
        core_state = getattr(ha_core, 'CoreState', None)
        if core_state is not None and self.hass.state is core_state.stopping:
            raise HomeAssistantError('Cannot save the Edge mesh registry during HA shutdown')
        await super().async_save(data)

    async def _async_handle_write_data(self, *_args):
        # HA 2026.10 logs and absorbs WriteError in this handler.
        async with self._write_lock:
            self._manager.async_invalidate(self.key)
            self._async_cleanup_delay_listener()
            self._async_cleanup_final_write_listener()
            data, self._data = self._data, None
            if self._read_only:
                raise HomeAssistantError('The Edge mesh registry is read-only')
            if data is not None:
                await self._async_write_data(data)


def _protocol_error(client):
    if not getattr(client, 'protocol_compatible', True):
        return (f'Mesh protocol {getattr(client, "protocol_version", None)} is incompatible '
                f'with Edge Net protocol {PROTOCOL_VERSION}')
    return None


def _check_protocol(link):
    error = _protocol_error(link.client)
    if error and getattr(link, 'protocol_error', None) != error:
        _LOGGER.warning('Mesh device %s blocked: %s', link.name, error)
    link.protocol_error = error
    return error is None


def _protocol_view(client):
    return {
        'protocol_version': getattr(client, 'protocol_version', None),
        'component_version': getattr(client, 'component_version', ''),
        'protocol_compatible': getattr(client, 'protocol_compatible', True),
    }


class NetNodeClient(controller.NetNodeClient):
    async def _request(self, op, accept=('ok',), *, member_host=None, **fields):
        # A newer full status can arrive while a transaction is waiting to send.
        if op != 'status' and (error := _protocol_error(self)):
            raise NetError(error)
        if member_host is not None:
            status = self.status
            configured = status and status.get('configured') is True
            retiring = status and fields['generation'] == 0 and status.get('credential_present') is True
            if (not (configured or retiring) or status.get('mode') == 'member'
                    or tuple(status.get(k) for k in ('anchor', 'node', 'public_key')) != member_host):
                raise NetError(f'{self.name}: member host enrollment changed')
        return await super()._request(op, accept, **fields)

    async def install_member_checked(self, anchor, node, public_key, member, generation, key, topics, address):
        fields = {'member': member, 'generation': generation}
        if generation:
            assert all(',' not in topic['key'] for topic in topics)
            fields.update(key=key.hex(), topics=','.join(
                f"{int(bool(topic['commandable']))}{topic['key']}" for topic in topics))
            if address:
                fields['address'] = address
        return await self.request('member', accept=('ok', 'duplicate'), member_host=(anchor, node, public_key),
                                  **fields)


class Link:
    """One mesh node: a persistent API connection via its ESPHome config entry."""

    def __init__(self, integration, entry):
        self.integration, self.entry = integration, entry
        self.client = None
        self.mac = None
        self.error = None
        self.protocol_error = None
        self.retired = False
        self.active = None  # Includes initial connect, before self.client is published.
        self.task = integration.hass.async_create_background_task(self.run(), f'edge_net {entry.title}')

    @property
    def name(self):
        return self.entry.data.get('device_name') or self.entry.title

    @property
    def status(self):
        return self.client.status if self.client else None

    @property
    def status_age(self):
        """Age of the latest full management sample."""
        received = self.client.status_received_at if self.client else None
        return max(0, time.monotonic() - received) if received is not None else None

    async def run(self):
        backoff = 2
        while not self.retired:
            data = self.entry.data
            client = NetNodeClient(data['host'], data.get('noise_psk'), data.get('device_name'), port=data['port'],
                                   password=data.get('password') or None)
            self.active = client

            def status_changed(_status, source=client):
                if not self.retired and self.active is source:
                    if self.client is source:
                        _check_protocol(self)
                    self.integration.status_changed()

            client.on_status = status_changed
            try:
                await client.connect(attempts=1)
                self.client, self.mac, backoff = client, client.mac, 2
                _check_protocol(self)
                # A disconnect can occur while enrollment is blocked on registry
                # persistence/locks, not only while a native request is pending.
                joining = asyncio.create_task(self.integration.joined(self))
                stopping = asyncio.create_task(client.wait_stopped())
                try:
                    await asyncio.wait((joining, stopping), return_when=asyncio.FIRST_COMPLETED)
                    if not stopping.done():
                        await joining
                        await stopping
                finally:
                    for task in (joining, stopping):
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(joining, stopping, return_exceptions=True)
                self.error = 'disconnected'
            except asyncio.CancelledError:
                self.active = self.client = None
                client.on_status = None
                with contextlib.suppress(Exception):
                    await client.disconnect()
                raise
            except Exception as error:  # noqa: BLE001 - aioesphomeapi raises many connection types
                self.error = str(error) if isinstance(error, NetError) else f'unreachable ({type(error).__name__})'
            self.active = self.client = None
            client.on_status = None
            with contextlib.suppress(Exception):
                await client.disconnect()
            if not self.retired:
                self.integration.status_changed()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)

    def retire(self):
        """Fence captured/queued old-client callbacks before any shutdown await."""
        if not self.retired:
            self.retired = True
            if self.active:
                self.active.on_status = None
            self.task.cancel()  # Also retire promptly when scan queues stop().

    async def stop(self):
        self.retire()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await asyncio.shield(self.task)


class NetIntegration:
    def __init__(self, hass, catalog, *, removing=False):
        self.hass, self.catalog = hass, catalog
        self.removing = removing  # Uninstalling: never place or guard anything.
        self.started = False
        self.stopping = False  # Unload fence; distinct from removal/guard policy.
        self.guard_tasks = set()
        self.retiring_tasks = set()
        self.stop_run_tasks = set()  # Critical temporary-disable/restore pairs, never cancelled by unload.
        self._restore_failed = False  # Bounded failure latch, including pairs already drained before unload.
        self._stop_task = None
        self.guarding = asyncio.Lock()
        self.registry = None
        self.links = {}  # ESPHome config entry ID -> Link
        self.unsubscribe = []
        self.sensors = {}  # automation_id -> GuardSensor
        self.add_sensors = None
        self.guards = {}  # automation_id -> Guard
        self.reasons = {}  # automation_id -> why it stays in HA
        self.planned = {}  # automation_id -> net_model.Rule of the last placement
        self.toggling = set()
        self.writing = asyncio.Lock()
        self.editor_lock = None
        self.task = None
        self.again = False
        self.fingerprint = None
        self._mode_requests = {}  # Rootless exact websocket tasks; nested/refcounted.
        self._private_shutdown_work = None  # Independent rootless teardown, not its observer.

    def _private_modes(self):
        return type(self.registry) is _PrivateModeRegistry

    def _refuse_private_work(self):
        if self._private_modes():
            self.registry.refuse_operational()

    @contextlib.contextmanager
    def _mode_request(self):
        if self.stopping:
            raise NetError('Integration stopping')
        task = asyncio.current_task()
        self._mode_requests[task] = self._mode_requests.get(task, 0) + 1
        try:
            yield
        finally:
            count = self._mode_requests[task] - 1
            if count:
                self._mode_requests[task] = count
            else:
                del self._mode_requests[task]

    async def setup(self, *, require_existing=False, activate=True):
        self._refuse_private_work()  # An attached private fixture cannot activate setup.
        if self.stopping:
            raise NetError('Integration stopping')
        # Lightweight HA test doubles may only expose the public Store API.
        store_type = _StrictStore if Store is _StrictStore.__base__ and hasattr(Store, '_async_write_data') else Store
        store = store_type(self.hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True)

        async def write(snapshot):
            nonlocal committed
            try:
                await store.async_save(snapshot)
            except (Exception, asyncio.CancelledError):
                # Registry mutators hold its lock, so the rollback cannot undo a
                # different mutation or leave an unpublished epoch for push().
                self.registry.data = copy.deepcopy(committed)
                raise
            committed = snapshot

        async def save(data):
            # Keep ownership until the write has finished, including during unload.
            await wait_owned(asyncio.create_task(write(copy.deepcopy(data))))

        loaded = await store.async_load()
        if self.stopping:
            raise NetError('Integration stopping')
        if loaded is None and (require_existing or self.removing):
            raise NetError('Existing Edge mesh registry is missing; restore it before proceeding')
        if loaded is not None and (not isinstance(loaded, dict) or loaded.get('schema') != SCHEMA):
            raise NetError('Unsupported Edge mesh registry; its trust anchor and rules were left in place')
        self.registry = MeshRegistry(loaded, save)
        committed = copy.deepcopy(self.registry.data)
        if self.registry.created:
            await self.registry.save()  # The anchor exists before any certificate is signed.
        if activate and not self.removing:
            self.start()

    @callback
    def start(self):
        """Begin reconciliation after the entry and guard platform are ready."""
        if self.stopping:
            raise NetError('Integration stopping')
        bus = self.hass.bus
        # Retain each acquired subscription immediately: a later registration
        # can fail, and the setup owner must still be able to retire the earlier ones.
        self.unsubscribe.append(bus.async_listen(automation.EVENT_AUTOMATION_RELOADED, self.changed))
        self.unsubscribe.append(bus.async_listen(EVENT_STATE_CHANGED, self.state_changed))
        self.unsubscribe.append(async_track_time_interval(self.hass, self.changed, SCAN))
        self.started = True
        if self.hass.is_running:
            self.hass.loop.call_soon(self.changed)
        else:
            self.unsubscribe.append(bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, self.changed))

    async def stop(self):
        self.stopping = True  # Before the FIRST await, including queued status callbacks.
        self.again = False
        private = self._private_modes()
        if private:
            self.registry._mode_owner.stop()  # Drive/fence BEFORE dependent gathers.
            if self._private_shutdown_work is None:
                # Strong actual teardown registered synchronously BEFORE the
                # independently cancellable finalizer observer can be exposed.
                self._private_shutdown_work = asyncio.create_task(self._shutdown_body())
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._shutdown())
        if not private:
            await asyncio.shield(self._stop_task)
            return
        target = (self._private_shutdown_work if self._stop_task.cancelled()
                  and self._private_shutdown_work is not None else self._stop_task)
        cancelled = False
        while True:
            try:
                await asyncio.shield(target)
                break
            except asyncio.CancelledError:
                cancelled = True
                if target.done():
                    if target is self._stop_task and self._private_shutdown_work is not None:
                        target = self._private_shutdown_work
                    else:
                        break  # A cancelled terminal observer is NOT a wake source.
            except BaseException:
                if cancelled:
                    raise asyncio.CancelledError from None
                raise
        if cancelled:
            raise asyncio.CancelledError

    async def _shutdown(self):
        if not self._private_modes():
            return await self._shutdown_body()
        # stop's no-await transition already owns the actual work. This task
        # observes only; cancellation before its first turn loses no obligation.
        cancelled = False
        while True:
            try:
                await asyncio.shield(self._private_shutdown_work)
                break
            except asyncio.CancelledError:
                cancelled = True
                if self._private_shutdown_work.done() and self._private_shutdown_work.cancelled():
                    break
            except BaseException:
                if cancelled:
                    raise asyncio.CancelledError from None
                raise
        if cancelled:
            raise asyncio.CancelledError

    async def _shutdown_body(self):
        # Own one drain even if unload is called twice or its caller is cancelled.
        if self._private_modes():
            await self.registry._mode_owner.wait_stopped()
            requests = set(self._mode_requests) - {asyncio.current_task()}
            for task in requests:
                task.cancel()
            await asyncio.gather(*requests, return_exceptions=True)
        for unsubscribe in self.unsubscribe:
            unsubscribe()
        self.unsubscribe.clear()
        links = list(self.links.values())
        for link in links:
            link.retire()
        tasks = set(self.guard_tasks)
        if self.task:
            tasks = tasks | {self.task}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Parent cancellation must not abandon an accepted temporary disable.
        # No new pair can start once the fenced guard/reconcile parents drain.
        await asyncio.gather(*self.stop_run_tasks, return_exceptions=True)
        for link in links:
            await link.stop()
        # A scan may have removed a Link but not yet started its queued stop.
        # Drain, do not cancel that ownership handoff before it can stop the Link.
        await asyncio.gather(*self.retiring_tasks, return_exceptions=True)
        if not self._private_modes():
            await asyncio.gather(*self._mode_requests, return_exceptions=True)
        self.add_sensors = None
        self.guard_tasks.clear()
        self.retiring_tasks.clear()
        self.stop_run_tasks.clear()
        if self._restore_failed:
            raise HomeAssistantError('Automation enabled-state restoration failed; shutdown did not succeed')
        if self._private_modes():
            dirty, fatal, uncertainty, ack, reaped, joined, _sequence, _disposal = self.registry._mode_owner.status()
            if dirty or fatal or uncertainty or not (ack and reaped and joined):
                raise NetError('Private persistence shutdown unclean')

    def _own_task(self, coroutine, tasks):
        task = self.hass.async_create_task(coroutine)
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return task

    # ------------------------------------------------------------- nodes --
    def scan(self):
        """Follow the ESPHome config entries whose device has the edge_net component."""
        self._refuse_private_work()
        if self.stopping:
            return
        entries = {}
        for entry in self.hass.config_entries.async_entries('esphome'):
            runtime = getattr(entry, 'runtime_data', None)
            services = getattr(runtime, 'services', None) or {}
            if any(service.name == controller.ACTION for service in services.values()):
                entries[entry.entry_id] = entry
        for entry_id in set(self.links) - set(entries):
            link = self.links.pop(entry_id)
            link.retire()
            self._own_task(link.stop(), self.retiring_tasks)
        for entry_id, entry in entries.items():
            if entry_id not in self.links:
                self.links[entry_id] = Link(self, entry)

    def connected(self):
        """{mac: client} of connected, enrolled nodes."""
        nodes = (self.registry.connected_locations() if self._private_modes() else self.registry.nodes())
        return {link.mac: link.client for link in self.links.values()
                if link.status and link.mac in nodes and not _protocol_error(link.client)
                and (not self.removing or self._retirement_peer(link, nodes[link.mac]))}

    def _retirement_peer(self, link, record):
        status = link.status
        return status.get('configured') and self.registry.status_matches(record, status)

    def revoked_clients(self):
        """Connected targets, indexed by the location of their revocation."""
        clients = {}
        for link in self.links.values():
            status = link.status
            if (not status or not link.mac or getattr(link, 'retired', False)
                    or status.get('mode') == 'member' or _protocol_error(link.client)):
                continue
            if (location := self.registry.revoked_location(link.mac, status)) is not None:
                clients[location] = link.client
        return clients

    def _retirement_hosts(self, links):
        online = {}
        records = self.registry.data['nodes']
        for link in links:
            if getattr(link, 'retired', False) or not (status := link.status) or not link.mac:
                continue
            node = status.get('node')
            record = records.get(f'{link.mac}#{node}') or records.get(link.mac)
            if (record and record['node'] == node
                    and self.registry.member_host_matches(link.client, node, record['public_key'])):
                online[node] = link.client
        return online

    def statuses(self):
        clients = self.connected()
        if self._private_modes():  # These statuses are used only by the detached display.
            return [client.status for client in clients.values()]
        nodes = self.registry.nodes()
        return [client.status for mac, client in clients.items()
                if self.registry.status_matches(nodes[mac], client.status)]

    async def joined(self, link):
        self._refuse_private_work()
        if self.stopping or self.removing or not _check_protocol(link):
            return
        client = link.client
        if client.status.get('mode') == 'member':
            self.changed(None)  # Members are enrolled by reconcile(), once nodes are.
            return
        try:
            if online := self._retirement_hosts((link,)):
                await self.registry.drain_member_retirements(online)
            if not (status := client.status):
                return
            if (location := self.registry.revoked_location(link.mac, status)) is not None:
                await self.registry.deliver_revocation(location, client)
                raise NetError(f'{link.name}: revoked')
            await self.registry.enroll(link.mac, link.name, client)
            for cert in self.registry.revocations():
                await client.install_cert(cert)
            link.error = None
        except NetError as error:
            link.error = str(error)
            _LOGGER.warning('Mesh node %s not enrolled: %s', link.name, error)
        self.changed(None)

    @callback
    def status_changed(self):
        self._refuse_private_work()
        # Statuses arrive every few seconds; a full pass only when something
        # that affects placement changed, otherwise just the guards.
        if self.removing or self.stopping:
            return
        if self.fingerprint != self.topology():
            self.changed(None)
        else:
            self._own_task(self.update_guards(), self.guard_tasks)

    def topology(self):
        self._refuse_private_work()
        return tuple((node, tuple(tuple(t.values()) for t in topic_table(s.get('topics', ()))))
                     for node, _, s in self.registry.topic_sources(self.statuses()))

    def lookup(self, domain, unique_ids):
        registry = er.async_get(self.hass)
        if domain is None:  # A gateway key is the HA entity ID itself.
            entity = unique_ids[0]
            return entity if registry.async_get(entity) or self.hass.states.get(entity) else None
        # ESPHome registers its text sensors as HA sensors; the unique ID keeps "text_sensor".
        domain = HA_DOMAINS.get(domain, domain)
        for unique_id in unique_ids:
            if entity := registry.async_get_entity_id(domain, 'esphome', unique_id):
                return entity
        return None

    def topic_map(self):
        self._refuse_private_work()
        return controller.topics(self.registry.topic_sources(self.statuses()), self.lookup, self.registry.gateways())

    # ------------------------------------------------------- automations --
    def automations(self):
        component = self.hass.data.get(automation.DATA_COMPONENT)
        return {entity.unique_id: entity for entity in (component.entities if component else ())
                if entity.unique_id}

    def keep_label(self):
        label = lr.async_get(self.hass).async_get_label_by_name(KEEP[0])
        return label.label_id if label else None

    def compile(self, automations):
        """{id: (program, image)} of every automation that may go to the mesh,
        and the reason for every other one."""
        self._refuse_private_work()
        compiled, refused = {}, {}
        registry, keep = er.async_get(self.hass), self.keep_label()
        for automation_id, entity in automations.items():
            entry = registry.async_get(entity.entity_id)
            if keep and entry and keep in entry.labels:
                refused[automation_id] = 'Kept in HA by its label'
                continue
            if not entity.is_on:
                refused[automation_id] = 'Turned off: runs nowhere'
                continue
            if not isinstance(entity.raw_config, dict) or not guarded(entity.raw_config, self.guard_id(automation_id)):
                refused[automation_id] = 'No Edge mesh guard (only automations.yaml automations get one)'
                continue
            analysis = analyse(without_guard(entity.raw_config), automation_id=automation_id,
                               entity_id=entity.entity_id, enabled=True, resolve=self.catalog.resolve,
                               normalise_device=self.catalog.normalise_device)
            if not analysis.program:
                refused[automation_id] = reason(analysis)
                continue
            try:
                compiled[automation_id] = (analysis.program, lower(analysis.program))
            except Exception as error:  # noqa: BLE001 - every lowering failure keeps the rule in HA
                refused[automation_id] = str(error)
        return compiled, refused

    def guard_id(self, automation_id):
        """The guard sensor's current entity ID (the owner may have renamed it)."""
        registry = er.async_get(self.hass)
        return (registry.async_get_entity_id('sensor', DOMAIN, GUARD_PREFIX + automation_id)
                or guard_entity(automation_id))

    async def ensure_guards(self, automations):
        """Add (or repair) the guard of every automation stored in automations.yaml.
        Write the guard once its own sensor is in the state machine and its
        execution state has been evaluated."""
        self._refuse_private_work()
        if self.add_sensors is None:
            return  # The sensor platform starts the next pass once it is loaded.
        await self.ensure_sensors(automations)
        missing = {i for i, e in automations.items()
                   if isinstance(e.raw_config, dict) and not guarded(e.raw_config, self.guard_id(i))}
        if not missing:
            return
        if not await self.sensors_ready(missing):
            _LOGGER.warning('Guard sensors of %s not ready; their guards wait for the next pass', sorted(missing))
            return
        await self.update_guards()
        if self.stopping:
            return
        guard_ids = {automation_id: self.guard_id(automation_id) for automation_id in missing}
        changed = await self.rewrite(missing, lambda item: with_guard(item, guard_ids[item['id']]))
        for automation_id in changed:
            await self.hass.services.async_call('automation', 'reload', {'id': automation_id}, blocking=True)

    async def remove_guards(self, automation_ids):
        self._refuse_private_work()
        changed = await self.rewrite(automation_ids, without_guard)
        for automation_id in changed:
            await self.hass.services.async_call('automation', 'reload', {'id': automation_id}, blocking=True)
        return changed

    async def rewrite(self, automation_ids, change):
        """Apply `change` to those automations in automations.yaml; their IDs if
        anything changed. Holds the automation editor's own lock, so an edit
        saved at the same moment is never overwritten."""
        self._refuse_private_work()
        if self.editor_lock is None:
            self.editor_lock = _editor_lock(self.hass) or asyncio.Lock()
        path = self.hass.config.path(AUTOMATION_CONFIG_PATH)
        async with self.writing, self.editor_lock:
            if self.stopping:
                return []
            job = self.hass.async_add_executor_job(_rewrite, path, set(automation_ids), change)
            return await wait_owned(asyncio.ensure_future(job))

    async def ensure_sensors(self, automations):
        """Every guard sensor exists before any condition refers to it."""
        self._refuse_private_work()
        if self.add_sensors is None:
            return
        from .sensor import GuardSensor  # The platform module imports this one.

        new = [GuardSensor(self, automation_id) for automation_id in automations if automation_id not in self.sensors]
        for sensor in new:
            self.sensors[sensor.automation_id] = sensor
        if new:
            self.add_sensors(new)
            await asyncio.sleep(0)

    async def sensors_ready(self, automation_ids, timeout=10):
        """Whether every listed guard sensor has a state; adding entities is asynchronous."""
        self._refuse_private_work()
        for _ in range(int(timeout / 0.1)):
            if all((sensor := self.sensors.get(i)) and sensor.added
                   and sensor.entity_id == self.guard_id(i)
                   and self.hass.states.get(sensor.entity_id) is not None for i in automation_ids):
                return True
            await asyncio.sleep(0.1)
        return False

    # --------------------------------------------------------- reconcile --
    @callback
    def changed(self, _event=None):
        if self.removing or self.stopping:
            return
        if self.task and not self.task.done():
            self.again = True  # Coalesce; one more pass after the current one.
            return
        self.task = self.hass.async_create_task(self.reconcile_loop())

    async def reconcile_loop(self):
        if self._private_modes():
            # A registered real pass with explicit refusal, NOT a healthy pass.
            await self.reconcile()
            return
        self.again = True
        failure = None
        while self.again and not self.stopping:
            self.again = False
            try:
                await self.reconcile()
                failure = None
            except Exception as error:
                failure = error
                _LOGGER.exception('Mesh reconciliation failed')
                persistent_notification.async_create(self.hass, f'Mesh placement failed: {error}', 'Edge mesh',
                                                     NOTIFICATION_ID)
        return failure

    async def sync_members(self):
        """Enrol every connected member device and keep its entry serving it."""
        self._refuse_private_work()
        await self.registry.drain_member_retirements(self._retirement_hosts(self.links.values()))
        online = {client.status['node']: client for client in self.connected().values() if client.status.get('node')}
        for link in list(self.links.values()):
            status = link.status
            if not status or status.get('mode') != 'member' or not link.mac or not _check_protocol(link):
                continue
            try:
                await self.registry.enroll_member(link.mac, link.name, link.client, online, self.lookup)
                link.error = None
            except NetError as error:
                link.error = str(error)
                _LOGGER.warning('Mesh member %s not served: %s', link.name, error)

    async def reconcile(self):
        self._refuse_private_work()
        self.scan()
        for location, client in self.revoked_clients().items():
            if self.stopping:
                return
            await self.registry.deliver_revocation(location, client)
        await self.sync_members()
        async with self.registry.lock:
            if self.stopping:
                return
            await self.registry.remember_topics(self.statuses())
            for mac in self.registry.stale_roles():
                if client := self.connected().get(mac):
                    with contextlib.suppress(NetError):
                        await self.registry.sync_roles(client, mac)
        automations = self.automations()
        await self.ensure_guards(automations)
        if self.stopping:
            return
        automations = self.automations()  # Reloaded with their guards.
        self.fingerprint = self.topology()
        compiled, refused = self.compile(automations)
        planned = controller.plan(compiled, self.topic_map(), self.registry.executors(), self.registry.mode)
        self.reasons = {**refused, **planned.refused}
        self.planned = {rule.automation_id: rule for rule in planned.rules}
        statuses = self.statuses()
        if self.registry.changed(planned.rules):
            await self.registry.deploy(planned.rules, statuses)
            # Block HA before any node can see the new epoch.
            await self.update_guards()
        if self.stopping:
            return
        await self.push()
        await self.update_guards()

    async def push(self):
        """Hand the current bundle to every connected node behind it; the mesh
        spreads it further on its own."""
        self._refuse_private_work()
        bundle, epoch = self.registry.bundle(), self.registry.data['epoch']
        if bundle is None:
            return
        # Keepers (elected by the mesh) first: they persist it before acknowledging.
        clients = sorted(self.connected().values(), key=lambda c: not c.status.get('keeper'))
        for client in clients:
            if self.stopping:
                return
            if client.status and not _protocol_error(client) and (client.status.get('epoch') or 0) < epoch:
                try:
                    await client.install_bundle(bundle)
                except NetError as error:
                    _LOGGER.warning('Bundle %s not installed on %s: %s', epoch, client.name, error)

    async def update_guards(self):
        self._refuse_private_work()
        if self.stopping:
            return
        async with self.guarding:
            if not self.stopping:
                await self._update_guards()

    async def _update_guards(self):
        self._refuse_private_work()
        async with self.registry.lock:
            if self.stopping:
                return
            statuses = self.statuses()
            await self.registry.release(statuses)
            if self.stopping:
                return
            automations = self.automations()
            guards = self.registry.guards(automations, statuses)
        stop = [i for i, g in guards.items() if g.state != IN_HA and self.guards.get(i, Guard(IN_HA)).state == IN_HA]
        self.guards = guards
        for sensor in self.sensors.values():
            sensor.async_refresh()
        await self.stop_runs([automations[i] for i in stop if i in automations])
        if not self.stopping:
            self.label(automations)

    async def stop_runs(self, entities):
        """A run HA started before the guard closed must not overlap the mesh."""
        self._refuse_private_work()
        if self.stopping:
            return
        running = [e for e in entities
                   if (state := self.hass.states.get(e.entity_id)) and state.attributes.get('current')]
        if not running:
            return
        # Capture enabled intent before our own disable. A disabled automation
        # can still have actions to stop, but must never be blanket-enabled.
        restore = [e.entity_id for e in running if e.is_on]
        task = asyncio.create_task(self._stop_and_restore([e.entity_id for e in running], restore))
        self.stop_run_tasks.add(task)

        def finished(task):
            self.stop_run_tasks.discard(task)
            if not task.cancelled():
                task.exception()  # Retrieve even if its parent was cancelled.

        task.add_done_callback(finished)
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # Retain the guard lock and toggling exclusion through restoration.
            # Unload owns/drains the pair too; callers cannot cancel it via shield.
            with contextlib.suppress(Exception):
                await asyncio.shield(task)
            raise

    async def _stop_and_restore(self, running, restore):
        self._refuse_private_work()
        if self.stopping:
            return  # Queued pair never began disabling anything; no restoration is owed.
        self.toggling.update(running)
        try:
            try:
                await self.hass.services.async_call('automation', 'turn_off',
                                                    {'entity_id': running, 'stop_actions': True}, blocking=True)
            finally:
                # Even an error from turn_off may follow an accepted mutation.
                # There is no API witness distinguishing that from pre-disable
                # failure, so restore the captured enabled subset in both cases.
                if restore:
                    try:
                        await self.hass.services.async_call('automation', 'turn_on',
                                                            {'entity_id': restore}, blocking=True)
                    except (Exception, asyncio.CancelledError):
                        self._restore_failed = True
                        raise
        finally:
            self.toggling.difference_update(running)

    def label(self, automations):
        self._refuse_private_work()
        labels, registry = lr.async_get(self.hass), er.async_get(self.hass)
        ids = {}
        for state, (name, icon, color) in (*LABELS.items(), ('keep', KEEP)):
            label = labels.async_get_label_by_name(name) or labels.async_create(name, icon=icon, color=color)
            ids[state] = label.label_id
        ours = {ids[state] for state in LABELS}
        for automation_id, entity in automations.items():
            entry = registry.async_get(entity.entity_id)
            guard = self.guards.get(automation_id)
            if entry is None or guard is None:
                continue
            wanted = (entry.labels - ours) | {ids[guard.state]}
            if wanted != entry.labels:
                registry.async_update_entity(entity.entity_id, labels=wanted)

    @callback
    def state_changed(self, event):
        entity_id = event.data['entity_id']
        old, new = event.data.get('old_state'), event.data.get('new_state')
        if (entity_id.startswith('automation.') and entity_id not in self.toggling and
                (old is None or new is None or old.state != new.state)):
            self.changed(None)  # Turned on or off: runs anywhere, or nowhere.

    # ---------------------------------------------------------- removal --
    async def uninstall(self):
        """Take every rule off the mesh, then remove the guards that are safe
        to remove. A rule an unreachable node may still hold keeps its guard
        (and so does not run in HA) until that node is revoked or returns."""
        self._refuse_private_work()
        if self.registry.deployed():
            await self.registry.deploy([], self.statuses())
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(30):
                while self.registry.data['leaving']:
                    await self.push()
                    async with self.registry.lock:
                        await self.registry.release(self.statuses())
                    if self.registry.data['leaving']:
                        await asyncio.sleep(1)
        held = set(self.registry.data['leaving'])
        removed = await self.remove_guards(set(self.automations()) - held)
        if held:
            persistent_notification.async_create(
                self.hass, f'Automations {sorted(held)} keep their Edge mesh guard: an unreachable node may still '
                'run them. Keep these conditions until all possible executors are confirmed retired.',
                'Edge mesh', NOTIFICATION_ID)
        return removed

    # -------------------------------------------------------------- view --
    def view(self):
        statuses = {s['node']: s for s in self.statuses()}
        links = {link.mac: link for link in self.links.values() if link.mac}
        registry = self.registry.view()
        for node in registry['nodes']:
            status, link = statuses.get(node['node']), links.get(node['mac'])
            client = link.client if link else None
            node.update(_protocol_view(client))
            node['online'] = status is not None
            node['status_age'] = link.status_age if link else None
            node['error'] = (_protocol_error(client) or link.error) if link else 'not found in the ESPHome integration'
            if status:
                node.update({k: status.get(k) for k in ('epoch', 'complete', 'executing', 'scopes', 'routes',
                                                       'subscriptions', 'zigbee', 'fault',
                                                       'keeper', 'holding', 'keepers')})
                node['topics'] = [{k: t.get(k) for k in ('key', 'name', 'value', 'commandable', 'foreign')}
                                  for t in status.get('topics', ())]
        for member in registry['members']:
            link = links.get(member['mac'])
            client = link.client if link else None
            status = link.status if link and not _protocol_error(client) else None
            member.update(_protocol_view(client))
            member['online'] = status is not None
            member['status_age'] = link.status_age if link else None
            member['linked'] = bool(status and status.get('linked'))
            member['error'] = (_protocol_error(client) or link.error) if link else 'not found in the ESPHome integration'
        known = (self.registry.known_locations() if self._private_modes()
                 else self.registry.data['nodes'].keys() | self.registry.data['members'].keys())
        pending = []
        for link in self.links.values():
            if not link.mac or link.mac not in known:
                client = getattr(link, 'client', None)
                row = {'name': link.name, 'error': _protocol_error(client) or link.error}
                if client is not None:
                    row.update(_protocol_view(client))
                pending.append(row)
        rows = []
        names = {n['node']: n['name'] for n in registry['nodes']}
        deployed = self.registry.deployed()
        for automation_id, entity in sorted(self.automations().items(), key=lambda item: item[1].entity_id):
            guard = self.guards.get(automation_id, Guard(PENDING, 'not evaluated yet'))
            rule, record = self.planned.get(automation_id), deployed.get(automation_id)
            mesh = (explain(rule, record['digest'], statuses, names, self.registry.executors())
                    if rule and record else None)
            rows.append({'mesh': mesh, 'automation_id': automation_id, 'entity_id': entity.entity_id, 'name': entity.name,
                         'enabled': entity.is_on, 'state': guard.state, 'executor': guard.executor,
                         'mode': 'action' if self.registry.mode(automation_id) == net.MODE_ACTION else 'state',
                         'reason': guard.reason or (self.reasons.get(automation_id, '') if guard.state == IN_HA
                                                    else '')})
        return {**registry, 'joining': pending, 'automations': rows}


def _editor_lock(hass):
    """The lock HA's automation editor holds while it rewrites automations.yaml,
    found through its registered view; None if HA's internals changed."""
    with contextlib.suppress(Exception):
        for route in hass.http.app.router.routes():
            if route.resource is None or route.resource.canonical != '/api/config/automation/config/{config_key}':
                continue
            for cell in route.handler.__closure__ or ():
                view = getattr(cell.cell_contents, '__self__', cell.cell_contents)
                if isinstance(getattr(view, 'mutation_lock', None), asyncio.Lock):
                    return view.mutation_lock
    _LOGGER.warning("Automation editor lock not found; guard writes may race with edits")
    return None


def _rewrite(path, automation_ids, change):
    """Read, change and write back in one go; if the file changed meanwhile
    (an editor without the shared lock), start again from the new content."""
    for _ in range(5):
        try:
            before = Path(path).read_bytes()
        except FileNotFoundError:
            return []
        data = load_yaml(path) or []
        changed = []
        for index, item in enumerate(data if isinstance(data, list) else ()):
            if isinstance(item, dict) and item.get('id') in automation_ids:
                new = change(item)
                if new != item:
                    data[index] = new
                    changed.append(item['id'])
        if not changed:
            return []
        contents = dump(data)  # As HA's automation editor writes it.
        if Path(path).read_bytes() == before:
            write_utf8_file_atomic(path, contents)
            return changed
    raise HomeAssistantError(f'{path} keeps changing; guards not written')


# ---------------------------------------------------------- admin websocket --
def _entry_ready(hass, integration):
    owner = hass.data.get(DOMAIN) or {}
    state = getattr(owner.get('entry'), 'state', None)
    return (owner.get('net') is integration and not integration.stopping and not integration.removing
            and getattr(state, 'value', state) not in {'not_loaded', 'unload_in_progress', 'failed_unload'})


def _net(hass, connection, msg):
    if not connection.user or not connection.user.is_admin:
        raise Unauthorized
    integration = (hass.data.get(DOMAIN) or {}).get('net')
    if integration is None or not _entry_ready(hass, integration) or (
        not integration.started and not integration._private_modes()
    ):
        connection.send_error(msg['id'], 'not_ready', 'Set up Edge Net first')
        return None
    return integration


class _ReconcileCancelled(NetError):
    pass


class _ReconcileNotReady(NetError):
    pass


def _command(schema):
    def wrap(handler):
        @websocket_api.websocket_command(schema)
        @websocket_api.async_response
        async def run(hass, connection, msg):
            if (integration := _net(hass, connection, msg)) is None:
                return
            try:
                with integration._mode_request():
                    result = await handler(integration, msg)
            except _ReconcileNotReady as error:
                connection.send_error(msg['id'], 'not_ready', str(error))
            except _ReconcileCancelled as error:
                connection.send_error(msg['id'], 'cancelled', str(error))
            except NetError as error:
                connection.send_error(msg['id'], 'net_error', str(error))
            else:
                connection.send_result(msg['id'], result)
        return run
    return wrap


@_command({validation.Required('type'): f'{WS_PREFIX}/get'})
async def ws_get(integration, _msg):
    return integration.view()


@_command({validation.Required('type'): f'{WS_PREFIX}/revoke', validation.Required('mac'): str})
async def ws_revoke(integration, msg):
    integration._refuse_private_work()
    if msg['mac'] in integration.registry.data['members']:
        online = integration._retirement_hosts(integration.links.values())
        delivered = await integration.registry.revoke_member(msg['mac'], online)
    else:
        clients = integration.connected() | integration.revoked_clients()
        delivered = await integration.registry.revoke(msg['mac'], clients)
    integration.changed(None)
    return {'delivered': delivered, **integration.view()}


async def _reconciled_view(integration):
    if not _entry_ready(integration.hass, integration):
        raise _ReconcileNotReady('Edge Net is unloading')
    private = integration._private_modes()
    integration.changed(None)
    captured = integration.task
    if captured:
        try:
            # Cancelling the websocket request does not own or cancel this pass.
            failure = await asyncio.shield(captured)
        except asyncio.CancelledError:
            if captured.cancelled() and not asyncio.current_task().cancelling():
                raise _ReconcileCancelled('Mesh reconciliation cancelled') from None
            raise
        except Exception as error:
            if not _entry_ready(integration.hass, integration):
                raise _ReconcileNotReady('Edge Net is unloading') from error
            if not private or not isinstance(error, NetError):
                raise
        else:
            if private:
                raise NetError('Private reconciliation boundary failed')
            if failure is not None and _entry_ready(integration.hass, integration):
                raise NetError('Mesh reconciliation failed') from failure
    if not _entry_ready(integration.hass, integration):
        raise _ReconcileNotReady('Edge Net is unloading')
    if private:
        return {**integration.view(), 'reconciliation': 'refused_unconverted'}
    return integration.view()


@_command({validation.Required('type'): f'{WS_PREFIX}/refresh'})
async def ws_refresh(integration, _msg):
    return await _reconciled_view(integration)


@_command({validation.Required('type'): f'{WS_PREFIX}/mode', validation.Required('automation_id'): str,
           validation.Required('mode'): validation.In(('action', 'state'))})
async def ws_mode(integration, msg):
    """Action: commands are retried for a short while, never applied late.
    State: what the rule commanded is kept by the mesh until the device has it."""
    if integration._private_modes():
        await integration.registry.set_mode(msg['automation_id'], msg['mode'])
        if integration.stopping:
            raise NetError('Integration stopping')
    else:
        async with integration.registry.lock:
            if not _entry_ready(integration.hass, integration):
                raise _ReconcileNotReady('Edge Net is unloading')
            await integration.registry.set_mode(msg['automation_id'], msg['mode'])
    return await _reconciled_view(integration)


COMMANDS = (ws_get, ws_revoke, ws_refresh, ws_mode)
