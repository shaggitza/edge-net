"""Wave 2 / R2-Sol1 race-safety regressions for Edge Net.

Focused, deterministic host tests of the safety fixes that are easy to regress:

* a failed *registry* write must raise, roll the in-RAM snapshot back, and never
  let ``push()`` deliver the uncommitted epoch;
* ``enroll()`` re-checks the node's protocol *under the registry lock*, so a
  status arriving while it waits cannot admit an incompatible node;
* a queued native mutation re-checks the protocol after it acquires the
  transaction, so a stale status cannot reach ``execute_service``;
* websocket ``refresh``/``mode`` report an error (never a stale success view)
  when reconciliation is cancelled or the integration stops;
* rolling back migrated guards tolerates one deleted legacy entry and still
  restores the rest, and the ``edge_net`` writer slot is released for a retry.

No HA server, sockets, wall-clock waits or physical devices are involved.
"""

import asyncio
import copy
import importlib
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest
from test_edge_net_migration import ConfigEntryState
from test_edge_net_migration import migration as migration
from test_net_controller import controller
from test_net_lifecycle import glue as glue
from test_net_transport import connected, sample, tick
from test_net_transport import make_client as make_client

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = types.ModuleType('edge_net_test')
PACKAGE.__path__ = [str(ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', PACKAGE)
net = importlib.import_module('edge_net_test.net_model')
mesh = importlib.import_module('edge_net_test.net_mesh')

MAC = '02:00:00:00:00:01'


class _HomeAssistantError(Exception):
    pass


class _FakeStore:
    """Only the public Store API the integration uses, with a fault injection."""

    loaded: ClassVar = None
    failure: ClassVar = None
    writes: ClassVar[list] = []
    attempts: ClassVar[int] = 0

    def __init__(self, hass, version, key, *, private=False, atomic_writes=False):
        self.hass = hass
        self.key = key
        self._write_lock = asyncio.Lock()
        self._data = None
        self._read_only = False
        self._manager = SimpleNamespace(async_invalidate=lambda key: None)

    def _async_cleanup_delay_listener(self):
        pass

    def _async_cleanup_final_write_listener(self):
        pass

    async def async_load(self):
        return copy.deepcopy(_FakeStore.loaded)

    async def async_save(self, data):
        self._data = copy.deepcopy(data)
        await self._async_handle_write_data()

    async def _async_write_data(self, data):
        _FakeStore.attempts += 1
        if _FakeStore.failure is not None:
            raise _FakeStore.failure('synthetic storage write failure')
        _FakeStore.writes.append(copy.deepcopy(data))


@pytest.fixture
def strict_glue(monkeypatch):
    """The actual HA glue with inert HA boundaries and a faulting Store."""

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
    # No CoreState: the shutdown guard is not part of this test.
    module('homeassistant.core', callback=identity)
    module('homeassistant.exceptions', HomeAssistantError=_HomeAssistantError,
           Unauthorized=PermissionError)
    module('homeassistant.helpers', entity_registry=SimpleNamespace(),
           label_registry=SimpleNamespace())
    module('homeassistant.helpers.event', async_track_time_interval=identity)
    module('homeassistant.helpers.storage', Store=_FakeStore)
    module('homeassistant.util.file', write_utf8_file_atomic=identity)
    module('homeassistant.util.yaml', dump=identity, load_yaml=identity)

    monkeypatch.delitem(sys.modules, 'edge_net_test.net_integration', raising=False)
    imported = importlib.import_module('edge_net_test.net_integration')
    _FakeStore.loaded = None
    _FakeStore.failure = None
    _FakeStore.writes = []
    _FakeStore.attempts = 0
    try:
        yield SimpleNamespace(module=imported, error=_HomeAssistantError, store=_FakeStore)
    finally:
        sys.modules.pop('edge_net_test.net_integration', None)


def snapshot(epoch=7, bundle='aa'):
    """A loaded registry snapshot with the committed bundle at ``epoch``."""
    data = mesh.default_data()
    data['epoch'] = epoch
    data['bundle'] = bundle
    data['nodes'][MAC] = {
        'node': 1, 'name': 'lab', 'public_key': '00' * 32, 'roles': 0,
        'generation': 1, 'revoked': False, 'revocation': None,
        'willing': True, 'gateway': False, 'topics': [], 'roam': False,
    }
    return data


def delivered_link():
    """A connected link whose node lags the committed epoch."""
    received = []

    async def install_bundle(bundle):
        received.append(bundle)

    status = {'epoch': 0, 'keeper': False}
    client = SimpleNamespace(protocol_compatible=True, status=status,
                             install_bundle=install_bundle)
    link = SimpleNamespace(mac=MAC, name='lab', status=status, client=client,
                           retired=False, status_age=0)
    return link, received


# ------------------------------------------------ 1. strict store no swallow --
@pytest.mark.asyncio
@pytest.mark.parametrize('failure_name', ['HomeAssistantError', 'OSError'])
async def test_failed_save_raises_rolls_back_and_never_pushes_uncommitted(
        strict_glue, failure_name):
    failure = {'HomeAssistantError': strict_glue.error, 'OSError': OSError}[failure_name]
    integration = strict_glue.module.NetIntegration(SimpleNamespace(), None)
    strict_glue.store.loaded = snapshot(epoch=7, bundle='aa')
    await integration.setup(activate=False)
    assert integration.registry.data['epoch'] == 7

    link, received = delivered_link()
    integration.links['lab'] = link

    # An uncommitted next epoch would reach the mesh if push() trusted RAM.
    integration.registry.data['epoch'] = 8
    integration.registry.data['bundle'] = 'bb'
    strict_glue.store.failure = failure
    with pytest.raises(failure, match='synthetic storage write failure'):
        await integration.registry.save()

    assert strict_glue.store.attempts == 1
    assert strict_glue.store.writes == [], 'the failed snapshot must not be persisted'
    assert integration.registry.data['epoch'] == 7
    assert integration.registry.data['bundle'] == 'aa'

    await integration.push()
    assert received == [bytes.fromhex('aa')]
    assert bytes.fromhex('bb') not in received


# ------------------------------------------- 2. enrol under the registry lock --
@pytest.mark.asyncio
async def test_enroll_rechecks_protocol_after_waiting_for_the_registry_lock(make_client):
    client, api = await connected(make_client)
    try:
        saved = []

        async def save(data):
            saved.append(copy.deepcopy(data))

        registry = mesh.MeshRegistry(None, save)
        assert client.protocol_compatible
        await registry.lock.acquire()
        try:
            enrolling = asyncio.create_task(registry.enroll(client.mac, 'lab', client))
            await tick()
            assert not enrolling.done(), 'enrolment must be waiting for the registry lock'
            # The node reports a newer, incompatible protocol while it waits.
            api.emit(2, sample(protocol_version=4))
            assert not client.protocol_compatible and client.protocol_version == 4
        finally:
            registry.lock.release()

        with pytest.raises(controller.NetError, match='unsupported protocol version 4'):
            await enrolling
        assert registry.nodes() == {}, 'the incompatible node must not be saved'
        assert saved == []
        assert api.sent.empty(), 'no certificate may be sent to the blocked node'
    finally:
        await client.disconnect()


# ------------------------------------- 3. queued mutation rechecks protocol --
@pytest.mark.asyncio
async def test_queued_mutation_rechecks_protocol_before_execute_service(make_client):
    client, api = await connected(make_client)
    try:
        await client._transaction.acquire()
        try:
            mutation = asyncio.create_task(client.request('commit'))
            await tick()
            assert not mutation.done() and api.sent.empty()
            # A full status lands after the call queued, before it may send.
            api.emit(2, sample(protocol_version=4))
        finally:
            client._transaction.release()

        with pytest.raises(controller.NetRefused,
                           match='unsupported protocol version 4'):
            await mutation
        assert api.sent.empty(), 'execute_service must never run for an incompatible node'
    finally:
        await client.disconnect()


# ----------------------------------- 4. websocket cancellation / stop safety --
def _connection():
    results, errors = [], []
    connection = SimpleNamespace(
        user=SimpleNamespace(is_admin=True),
        send_result=lambda request, result: results.append(result),
        send_error=lambda request, code, reason: errors.append((code, reason)),
    )
    return connection, results, errors


def _ws_integration(glue_module, *, registry=False):
    hass = SimpleNamespace(data={}, is_running=False)
    integration = glue_module.NetIntegration(hass, None)
    integration.started = True
    if registry:
        async def save(_data):
            pass

        integration.registry = glue_module.MeshRegistry(None, save)
    integration.changed = lambda _event=None: None
    hass.data[glue_module.DOMAIN] = {
        'entry': SimpleNamespace(state='loaded'), 'net': integration,
    }
    gate = asyncio.Event()  # Never released: the pass stays awaited.

    async def reconciliation():
        await gate.wait()

    integration.task = asyncio.create_task(reconciliation())
    return hass, integration


def _request(action):
    if action == 'mode':
        return 'mode', {'id': 9, 'automation_id': 'chosen', 'mode': 'action'}
    return 'refresh', {'id': 9}


@pytest.mark.asyncio
@pytest.mark.parametrize('action', ['refresh', 'mode'])
@pytest.mark.parametrize('ending', ['cancel', 'stop'])
async def test_ws_reports_error_not_stale_view_when_reconcile_ends(glue, action, ending):
    hass, integration = _ws_integration(glue, registry=action == 'mode')
    handler, msg = _request(action)
    connection, results, errors = _connection()
    caller = asyncio.create_task(getattr(glue, f'ws_{handler}')(hass, connection, msg))
    await tick()
    assert not caller.done() and integration.task is not None

    if ending == 'cancel':
        integration.task.cancel()
        await tick()
    else:
        await integration.stop()
    await caller

    assert results == [], 'a stale success view must never be sent'
    assert errors and errors[0][0] == 'cancelled', errors


# ------------------------------------- 5. guard rollback fault tolerance ----


@pytest.mark.asyncio
async def test_guard_rollback_survives_deleted_entry_and_releases_writer(migration, monkeypatch):
    f = migration
    f.legacy.state = ConfigEntryState.NOT_LOADED
    f.legacy.disabled_by = 'user'
    monkeypatch.setattr(f.runtime.NetIntegration, 'setup', _async_noop())
    monkeypatch.setattr(f.runtime.NetIntegration, 'stop', _async_noop())
    monkeypatch.setattr(f.runtime.NetIntegration, 'changed', lambda self, *_args: None)

    registry = f.registry

    def update_platform(entity_id, new_platform, *, new_config_entry_id, new_unique_id=None):
        if new_platform == 'edge_rules' and entity_id == 'sensor.my_custom_guard':
            raise ValueError(f'{entity_id}: legacy config entry was deleted')
        # Mirrors HA: the update publishes a new entry, the captured one keeps
        # its old config entry ID (so the restore target survives).
        row = SimpleNamespace(**vars(registry.entities[entity_id]))
        row.platform = new_platform
        row.config_entry_id = new_config_entry_id
        if new_unique_id is not None:
            row.unique_id = new_unique_id
        registry.entities[entity_id] = row
        return row

    monkeypatch.setattr(registry, 'async_update_entity_platform', update_platform)

    async def fail_platforms(entry, platforms):
        raise RuntimeError('synthetic platform setup failure')

    f.hass.config_entries.async_forward_entry_setups.side_effect = fail_platforms
    with pytest.raises(RuntimeError, match='synthetic platform setup failure'):
        await f.module.async_setup_entry(f.hass, f.entry)

    # The deleted legacy entry cannot roll back, but the other guard still does.
    assert registry.entities['sensor.my_custom_guard'].platform == 'edge_net'
    remaining = registry.entities['sensor.edge_guard_hall']
    assert remaining.platform == 'edge_rules'
    assert remaining.config_entry_id == 'legacy'
    # The writer slot is released even though the rollback partially failed.
    assert 'edge_net' not in f.hass.data
    assert not f.hass.data.get('panels')

    async def forward(entry, platforms):
        assert entry is f.entry
        net = f.hass.data['edge_net']['net']
        net.add_sensors = lambda sensors: None

    f.hass.config_entries.async_forward_entry_setups.side_effect = forward
    assert await f.module.async_setup_entry(f.hass, f.entry) is True
    assert f.entry.data.get('owns_mesh_registry') is True
    assert f.hass.data['edge_net']['migrated'] == []


def _async_noop():
    async def noop(*_args, **_kwargs):
        return None

    return noop
