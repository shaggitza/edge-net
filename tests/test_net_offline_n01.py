"""N01: management and guards work with no WAN, DNS, mDNS or NTP.

Deterministic host tests only: a fake native API and inert HA interfaces, no
sockets, devices or HA server. The fake SDK resolver models a fixture LAN with
mDNS blocked, so numeric management can be distinguished from ``.local``
resolution while proving edge_net itself never pre-resolves or rewrites a host.
"""

import asyncio
import importlib
import ipaddress
import socket
import sys
import time
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_net_controller import controller
from test_net_mesh import MEMBER_TOPICS, FakeMember, entry_registry, member_lookup
from test_net_transport import FakeAPI, TextState, sample, tick

ROOT = Path(__file__).resolve().parents[1]
package = types.ModuleType('edge_net_test')
package.__path__ = [str(ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', package)
net = importlib.import_module('edge_net_test.net_model')
mesh = importlib.import_module('edge_net_test.net_mesh')
compiler = importlib.import_module('edge_net_test.native_compiler')
bytecode = importlib.import_module('edge_net_test.native_bytecode')

MAC = '02:00:00:00:00:01'


def forbidden(what):
    def fail(*_args, **_kwargs):
        raise AssertionError(f'{what} must not be used')
    return fail


@pytest.fixture
def native_api(monkeypatch):
    """Fake SDK factory that also proves no two native sessions ever overlap."""
    made = []

    def factory(*args, **kwargs):
        assert all(item.disconnected for item in made), 'overlapping native API sessions'
        api = FakeAPI(*args, **kwargs)
        made.append(api)
        return api

    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=factory, TextSensorState=TextState, APIConnectionError=ConnectionError))
    return made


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
    module('homeassistant.components', automation=SimpleNamespace(), persistent_notification=SimpleNamespace(),
           websocket_api=SimpleNamespace(BASE_COMMAND_MESSAGE_SCHEMA={},
                                         websocket_command=lambda schema: identity,
                                         async_response=identity))
    module('homeassistant.config', AUTOMATION_CONFIG_PATH='automations.yaml')
    module('homeassistant.const', EVENT_HOMEASSISTANT_STARTED='started', EVENT_STATE_CHANGED='state_changed')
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


# ------------------------------------------------- numeric vs .local hosts --
@pytest.mark.asyncio
@pytest.mark.parametrize('host', ['192.0.2.10', 'lab-node.local'])
async def test_a_host_reaches_the_native_api_verbatim_without_a_lookup(native_api, monkeypatch, host):
    """edge_net neither resolves nor rewrites either address class."""
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden('DNS getaddrinfo'))
    monkeypatch.setattr(socket, 'gethostbyname', forbidden('DNS gethostbyname'))
    monkeypatch.setattr(socket, 'gethostbyname_ex', forbidden('DNS gethostbyname_ex'))
    client = controller.NetNodeClient(host, 'enrolled-noise', 'lab-node', timeout=.15)
    await client.connect(attempts=1)
    api = client.client
    assert api.args == (host, 6053, None)
    assert api.kwargs == {'noise_psk': 'enrolled-noise', 'expected_name': 'lab-node'}
    assert native_api == [api]
    assert client.mac == MAC
    await client.disconnect()
    assert api.disconnected


@pytest.mark.asyncio
async def test_blocked_mdns_only_breaks_the_local_name(monkeypatch):
    """A fixture LAN with mDNS blocked: numeric works, .local reports no route."""
    made = []

    def resolve(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ConnectionError('mDNS blocked in the fixture LAN') from None

    class ResolvingAPI(FakeAPI):
        async def connect(self, on_stop, login):
            resolve(self.args[0])
            return await super().connect(on_stop, login)

    def factory(*args, **kwargs):
        api = ResolvingAPI(*args, **kwargs)
        made.append(api)
        return api

    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=factory, TextSensorState=TextState, APIConnectionError=ConnectionError))
    numeric = controller.NetNodeClient('192.0.2.10', 'enrolled-noise', 'lab-node', timeout=.15)
    await numeric.connect(attempts=1)
    assert numeric.mac == MAC and numeric.status is not None
    await numeric.disconnect()
    local = controller.NetNodeClient('lab-node.local', 'enrolled-noise', 'lab-node', timeout=.15)
    with pytest.raises(controller.NetError, match='connect failed'):
        await local.connect(attempts=1)
    assert local.status is None and local.client.disconnected
    assert made == [numeric.client, local.client]


@pytest.mark.asyncio
async def test_a_dhcp_lease_change_reconnects_to_the_new_host_with_the_same_key(
        glue, native_api, monkeypatch):
    """A stale numeric host must be replaced cleanly, not leaked or reused."""
    paused, permit = asyncio.Queue(), asyncio.Event()

    async def pause(delay):
        paused.put_nowait(delay)
        await permit.wait()
        permit.clear()

    proxy = SimpleNamespace(**vars(asyncio))
    proxy.sleep = pause
    monkeypatch.setattr(glue, 'asyncio', proxy)
    joined = asyncio.Queue()

    async def on_joined(link):
        joined.put_nowait(link.client)

    integration = SimpleNamespace(
        hass=SimpleNamespace(async_create_background_task=lambda coro, name: asyncio.create_task(coro)),
        joined=on_joined, status_changed=lambda: None)
    entry = SimpleNamespace(title='Lab', data={
        'host': '192.0.2.10', 'port': 6053, 'device_name': 'lab-node',
        'noise_psk': 'enrolled-noise'})
    link = glue.Link(integration, entry)
    try:
        first = await joined.get()
        assert native_api[0].args == ('192.0.2.10', 6053, None)
        await first.client.stop()
        assert await paused.get() == 2
        assert first.client.disconnected and link.client is None
        entry.data = {**entry.data, 'host': '192.0.2.55'}  # DHCP moved the endpoint.
        permit.set()
        second = await joined.get()
        assert second is not first and second.client is native_api[1]
        assert native_api[1].args == ('192.0.2.55', 6053, None)
        # Same enrolment: only the address changed.
        assert native_api[1].kwargs == {'noise_psk': 'enrolled-noise', 'expected_name': 'lab-node'}
        assert first.client.force_requested
        assert [api.disconnected for api in native_api] == [True, False]
    finally:
        await link.stop()
    assert all(api.disconnected for api in native_api)
    assert link.client is None


# -------------------------------------------- offline compile/sign/verify --
def _compiled_rule():
    config = {
        'id': 'n01-rule',
        'triggers': [{'trigger': 'state', 'entity_id': 'binary_sensor.wall_switch',
                      'to': 'on', 'id': 'press'}],
        'actions': [{'action': 'light.turn_on',
                     'target': {'entity_id': ['light.bulb_a']}}],
    }
    analysis = compiler.analyse(config, entity_id='automation.n01_rule', enabled=True)
    assert analysis.program, analysis.diagnostics
    image = bytecode.lower(analysis.program)
    topics = {
        'binary_sensor.wall_switch': net.Topic(
            1, 1, 'binary_sensor.wall_switch', 'binary_sensor.wall_switch'),
        'light.bulb_a': net.Topic(2, 1, 'light.bulb_a', 'light.bulb_a', commandable=True),
    }
    return net.plan_rule(analysis.program, image, topics, [1])


def test_compile_sign_and_verify_need_no_clock_or_network(monkeypatch):
    """Rule compilation, Ed25519 signing and verification are pure local work."""
    monkeypatch.setattr(time, 'time', forbidden('wall clock'))
    monkeypatch.setattr(socket, 'socket', forbidden('socket'))
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden('DNS getaddrinfo'))
    monkeypatch.setattr(socket, 'create_connection', forbidden('TCP connection'))
    rule = _compiled_rule()
    anchor = net.Anchor.from_seed(bytes(range(32)))
    bundle = net.encode_bundle(anchor, 1, [rule])
    assert bundle.startswith(b'ENU1')
    size = int.from_bytes(bundle[4:6], 'big')
    catalog = bundle[6:6 + size]
    assert catalog.startswith(b'ENM1')
    assert net.verify(anchor.public_key, catalog[:-64], catalog[-64:])
    assert not net.verify(net.Anchor().public_key, catalog[:-64], catalog[-64:])
    cert = net.encode_cert(anchor, 1, bytes(32), net.ROLE_RELAY, 1)
    assert net.verify(anchor.public_key, cert[:-64], cert[-64:])


# -------------------------------------------------- monotonic freshness --
class Clock:
    """A monotonic clock while wall time jumps by a day on every read."""

    def __init__(self):
        self.mono = 100.0
        self.wall = 0.0

    def monotonic(self):
        return self.mono

    def time(self):
        self.wall += 86_400
        return self.wall


@pytest.mark.asyncio
async def test_status_freshness_follows_monotonic_not_wall_clock(glue, native_api, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(controller, 'time', clock)
    monkeypatch.setattr(glue, 'time', clock)
    client = controller.NetNodeClient('192.0.2.10', 'enrolled-noise', 'lab-node', timeout=.15)
    await client.connect(attempts=1)
    assert client.status_received_at == 100.0
    api = client.client
    await api.sent.get()
    api.auto = False
    clock.mono = 105.0
    api.emit(2, sample(epoch=2))  # A full status while wall time is unavailable.
    assert client.status_received_at == 105.0
    link = object.__new__(glue.Link)
    link.client = client
    assert link.status_age == 0.0
    clock.mono = 160.0
    clock.wall = -10**9  # An NTP correction backwards must not age the sample.
    assert link.status_age == 55.0
    await client.disconnect()
    assert client.status_received_at is None


# ------------------------------------------------------- guard updates --
@pytest.mark.asyncio
async def test_guard_handback_runs_without_clock_network_or_api_session(
        glue, native_api, monkeypatch):
    """ON_DEVICE -> PENDING -> IN_HA must not need NTP, DNS or a native client."""
    forbidden_clock = SimpleNamespace(time=forbidden('wall clock'))
    monkeypatch.setattr(mesh, 'time', forbidden_clock)
    monkeypatch.setattr(glue, 'time', forbidden_clock)

    async def save(_data):
        pass

    rule = _compiled_rule()
    registry = mesh.MeshRegistry(None, save)
    registry.data['nodes'][MAC] = {
        'node': 1, 'name': 'lab', 'public_key': '00' * 32, 'roles': 0, 'generation': 1,
        'revoked': False, 'revocation': None, 'willing': True, 'gateway': False,
        'topics': [], 'roam': False,
    }
    # Real full-status reports carry the enrolled identity; retired() demands it.
    identity = {'node': 1, 'public_key': '00' * 32, 'anchor': registry.anchor.public_key.hex()}
    await registry.deploy([rule], [])
    held = [{**identity, 'epoch': 1, 'rules': [{'digest': rule.digest.hex(), 'running': 1}]}]
    assert registry.guards(['n01-rule'], held)['n01-rule'].state == mesh.ON_DEVICE

    await registry.deploy([], [{'node': 1, 'epoch': 2}])
    assert registry.guards(['n01-rule'], [{**identity, 'epoch': 2}])['n01-rule'].state == mesh.PENDING
    await registry.release([{**identity, 'epoch': 3, 'retired_epoch': 3}])
    released = registry.guards(['n01-rule'], [{**identity, 'epoch': 3, 'retired_epoch': 3}])
    assert released['n01-rule'].state == mesh.IN_HA

    integration = glue.NetIntegration(SimpleNamespace(
        async_create_task=lambda coro, *args: asyncio.create_task(coro),
        async_create_background_task=lambda coro, *args: asyncio.create_task(coro)), None)
    integration.registry = registry
    integration.fingerprint = ()
    integration.automations = lambda: {'n01-rule': SimpleNamespace(entity_id='automation.n01_rule')}
    integration.sensors = {}
    integration.label = lambda automations: None
    integration.statuses = lambda: [{**identity, 'epoch': 3, 'retired_epoch': 3}]
    await integration.update_guards()
    assert integration.guards['n01-rule'].state == mesh.IN_HA
    assert native_api == [], 'guard updates must not open a native API session'


# --------------------------------------- one session per config entry --
@pytest.mark.asyncio
@pytest.mark.parametrize('removing', [False, True])
async def test_scan_changed_and_unload_keep_one_session_per_entry(
        glue, native_api, monkeypatch, removing):
    created, paused, permit = [], asyncio.Queue(), asyncio.Event()

    async def pause(delay):
        paused.put_nowait(delay)
        await permit.wait()
        permit.clear()

    proxy = SimpleNamespace(**vars(asyncio))
    proxy.sleep = pause
    monkeypatch.setattr(glue, 'asyncio', proxy)
    entries = [SimpleNamespace(
        entry_id='lab', title='Lab',
        data={'host': '192.0.2.10', 'port': 6053, 'device_name': 'lab-node',
              'noise_psk': 'enrolled-noise'},
        runtime_data=SimpleNamespace(services={'edge': SimpleNamespace(name=controller.ACTION)}))]
    joined = asyncio.Queue()

    async def on_joined(link):
        joined.put_nowait(link.client)

    def create(coro, *args):
        task = asyncio.create_task(coro)
        created.append(task)
        return task

    integration = glue.NetIntegration(
        SimpleNamespace(async_create_task=create, async_create_background_task=create),
        None, removing=removing)
    integration.hass.config_entries = SimpleNamespace(async_entries=lambda domain: entries)
    monkeypatch.setattr(integration, 'joined', on_joined)
    integration.status_changed = lambda: None
    reconcile_calls = []

    async def reconcile_loop():
        reconcile_calls.append('pass')
        integration.scan()

    monkeypatch.setattr(integration, 'reconcile_loop', reconcile_loop)
    integration.scan()
    first = await joined.get()
    assert len(integration.links) == 1 and len(native_api) == 1
    integration.scan()
    integration.scan()
    await tick()
    assert len(native_api) == 1, 'repeated scan() opened a duplicate session'
    integration.changed()
    await tick()
    # changed() is inert by design while the integration is being removed.
    assert reconcile_calls == ([] if removing else ['pass'])
    integration.scan()
    await tick()
    assert len(native_api) == 1, 'changed()/scan() opened a duplicate session'

    await first.client.stop()
    assert await paused.get() == 2
    permit.set()
    second = await joined.get()
    assert second is not first and len(native_api) == 2
    assert first.client.disconnected and first.client.force_requested
    assert [api.disconnected for api in native_api] == [True, False]

    await integration.stop()
    assert all(api.disconnected for api in native_api)
    assert all(link.client is None for link in integration.links.values())


# --------------------------------------------------- member entry timeouts --
def test_member_entry_timeouts_are_wall_clock_free(monkeypatch):
    registry, _saved, _entries, online = entry_registry()
    member = FakeMember(MEMBER_TOPICS)
    monkeypatch.setattr(mesh, 'time', SimpleNamespace(time=forbidden('wall clock')))
    asyncio.run(registry.enroll_member('m1', 'Hallway switch', member, online, member_lookup))
