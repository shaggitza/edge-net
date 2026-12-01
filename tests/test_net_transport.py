"""Actual host control class, deterministic native API (no sockets or devices)."""

import asyncio
import importlib
import json
import sys
from types import SimpleNamespace

import pytest
from test_net_controller import controller


def sample(session='boot-a', epoch=1, **extra):
    return {'schema': 2, 'request': 0, 'result': 'ok', 'session': session,
            'node': 1, 'epoch': epoch, 'public_key': '00' * 32, 'topics': [], **extra}


class TextState:
    def __init__(self, key, state):
        self.key, self.state = key, state


class FakeAPI:
    """Events allow exact ordering, including callbacks inside awaited setup/send."""

    def __init__(self, *args, **kwargs):
        self.args, self.kwargs = args, kwargs
        self.sent = asyncio.Queue()
        self.update = None
        self.on_stop = None
        self.initial = sample()
        self.auto = True
        self.disconnected = False
        self.setup_stop = None
        self.send_gate = None
        self.disconnect_gate = None
        self.force_requested = False

    async def connect(self, on_stop, login):
        self.on_stop = on_stop
        if self.setup_stop == 'connect':
            await self.stop()

    async def device_info(self):
        if self.setup_stop == 'info':
            await self.stop()
            await asyncio.Future()
        return SimpleNamespace(mac_address='02:00:00:00:00:01')

    async def list_entities_services(self):
        if self.setup_stop == 'entities':
            await self.stop()
            await asyncio.Future()
        return ([SimpleNamespace(name=name, key=key) for key, name in
                 [(1, controller.REPLY), (2, controller.STATUS)]],
                [SimpleNamespace(name=controller.ACTION)])

    def subscribe_states(self, update):
        self.update = update

    async def execute_service(self, action, fields):
        payload = json.loads(fields['payload'])
        self.sent.put_nowait(payload)
        if self.auto:
            self.emit(2, self.initial)
            self.emit(1, {**self.initial, 'request': payload['request']})
        if self.send_gate:
            await self.send_gate.wait()

    def emit(self, key, payload):
        self.update(TextState(key, json.dumps(payload)))

    def ack(self, request, **extra):
        self.emit(1, {k: v for k, v in sample(request=request, **extra).items()
                      if k not in ('topics', 'public_key')})

    async def stop(self, expected=False):
        self.disconnected = True
        if self.on_stop:
            await self.on_stop(expected)

    async def disconnect(self, force=False):
        self.force_requested = force
        if self.disconnect_gate and not force:
            await self.disconnect_gate.wait()
        await self.stop(True)


@pytest.fixture
def make_client(monkeypatch):
    instances = []

    def factory(*args, **kwargs):
        api = FakeAPI(*args, **kwargs)
        instances.append(api)
        return api

    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=factory, TextSensorState=TextState, APIConnectionError=ConnectionError))

    def make(**kwargs):
        return controller.NetNodeClient('127.0.0.1', 'secret-noise-key', 'lab-node',
                                        timeout=.15, **kwargs)
    return make


async def connected(make_client, **kwargs):
    client = make_client(**kwargs)
    await client.connect(attempts=1)
    await client.client.sent.get()
    client.client.auto = False
    return client, client.client


async def tick():
    # Drain callback/task continuations, not wall-clock timing or network work.
    for _ in range(12):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_concurrent_calls_and_reversed_unsolicited_replies(make_client):
    client, api = await connected(make_client)
    first = asyncio.create_task(client.request('cert', cert='secret-cert'))
    a = await api.sent.get()
    second = asyncio.create_task(client.request('member', key='secret-member-key'))
    await tick()
    assert api.sent.empty(), 'single-node calls must be serialized'
    api.ack(a['request'] + 1)  # Future/other-client reply cannot satisfy either call.
    await tick()
    assert not first.done()
    api.ack(a['request'])
    assert (await first)['request'] == a['request']
    b = await api.sent.get()
    api.ack(a['request'])  # Duplicate/late first reply cannot satisfy the second.
    await tick()
    assert not second.done()
    api.ack(b['request'])
    assert (await second)['request'] == b['request']


@pytest.mark.asyncio
async def test_bundle_excludes_enrollment_revocation_and_other_bundles(make_client):
    client, api = await connected(make_client)
    bundle = asyncio.create_task(client.install_bundle(b'x' * (controller.CHUNK + 1)))
    first = await api.sent.get()
    assert first['op'] == 'begin'
    others = [asyncio.create_task(client.install_cert(b'cert')),
              asyncio.create_task(client.install_credentials(controller.net.Anchor(), 1, 3, 1)),
              asyncio.create_task(client.enrol_member(7, 1, 2, bytes(32))),
              asyncio.create_task(client.install_bundle(b'y'))]
    await tick()
    assert api.sent.empty(), 'begin/chunks/commit hold one whole-transaction lock'
    api.ack(first['request'])
    ops = []
    while len(ops) < 9:
        request = await api.sent.get()
        ops.append(request['op'])
        api.ack(request['request'])
    await asyncio.gather(bundle, *others)
    assert ops == ['chunk', 'chunk', 'commit', 'cert', 'credentials', 'enrol', 'begin', 'chunk', 'commit']


@pytest.mark.asyncio
async def test_partial_ack_never_mixes_epoch_and_full_status(make_client):
    seen = []
    client, api = await connected(make_client, on_status=seen.append)
    task = asyncio.create_task(client.request('commit'))
    req = await api.sent.get()
    api.ack(req['request'], epoch=1)
    newer = sample(epoch=2, topics=[{'topic': 1, 'key': 'light.new', 'name': 'new',
                                   'domain': 'light', 'kind': 'state'}])
    api.emit(2, newer)
    assert await task
    assert client.status == newer
    assert seen[-1] == newer
    # Even an epoch-3 ACK is not a full epoch-3 catalog witness.
    task = asyncio.create_task(client.request('commit'))
    req = await api.sent.get()
    api.ack(req['request'], epoch=3)
    await task
    assert client.status == newer


@pytest.mark.asyncio
async def test_full_reply_cannot_overwrite_newer_status_or_old_session(make_client):
    client, api = await connected(make_client)
    task = asyncio.create_task(client.request('status'))
    req = await api.sent.get()
    api.emit(2, sample(epoch=8))
    api.emit(1, sample(request=req['request'], epoch=2))
    await task
    assert client.status['epoch'] == 8
    api.emit(2, sample(session='boot-b', epoch=0, future_compatible={'anything': [1, 2]}))
    assert client.status['epoch'] == 0 and client.status['session'] == 'boot-b'
    api.emit(2, sample(epoch=99))
    assert client.status['session'] == 'boot-b'


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['connect', 'info', 'entities'])
async def test_disconnect_during_setup_is_prompt(make_client, phase):
    client = make_client()
    client.client.setup_stop = phase
    async with asyncio.timeout(.1):
        with pytest.raises(controller.NetError):
            await client.connect(attempts=1)
    assert client.status is None


@pytest.mark.asyncio
@pytest.mark.parametrize('sending', [False, True])
async def test_disconnect_wakes_outstanding_and_queued_calls(make_client, sending):
    client, api = await connected(make_client)
    if sending:
        api.send_gate = asyncio.Event()
    first = asyncio.create_task(client.request('member', key='private-key'))
    await api.sent.get()
    second = asyncio.create_task(client.request('cert', cert='private-cert'))
    await api.stop()
    async with asyncio.timeout(.1):
        results = await asyncio.gather(first, second, return_exceptions=True)
    assert all(isinstance(result, controller.NetError) for result in results)
    assert all(not isinstance(result, controller.NetRefused) for result in results)
    assert all('private' not in str(result) for result in results)
    assert client.status is None
    assert api.sent.empty()


@pytest.mark.asyncio
async def test_disconnect_mid_bundle_stops_remaining_chunks(make_client):
    client, api = await connected(make_client)
    task = asyncio.create_task(client.install_bundle(b'x' * 3000))
    req = await api.sent.get()
    api.ack(req['request'])
    req = await api.sent.get()
    assert req['op'] == 'chunk'
    await api.stop()
    async with asyncio.timeout(.1):
        with pytest.raises(controller.NetError):
            await task
    assert api.sent.empty()


@pytest.mark.asyncio
async def test_cancel_waiting_for_lock_does_not_cancel_owner(make_client):
    client, api = await connected(make_client)
    first = asyncio.create_task(client.request('begin', size=1))
    req = await api.sent.get()
    queued = asyncio.create_task(client.request('cert', cert='private-cert'))
    await tick()
    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    assert api.sent.empty()
    api.ack(req['request'])
    await first
    task = asyncio.create_task(client.request('status'))
    req = await api.sent.get()
    api.emit(1, sample(request=req['request']))
    await task


@pytest.mark.asyncio
async def test_cancel_sent_request_releases_lock_but_fences_ambiguous_channel(make_client):
    client, api = await connected(make_client)
    api.disconnect_gate = asyncio.Event()  # No remote DisconnectResponse will arrive.
    task = asyncio.create_task(client.install_bundle(b'x' * 3000))
    await api.sent.get()
    task.cancel()
    async with asyncio.timeout(.1):
        with pytest.raises(asyncio.CancelledError):
            await task
    assert api.force_requested
    async with asyncio.timeout(.1):
        with pytest.raises(controller.NetError):
            await client.request('status')
    assert api.sent.empty() and client.status is None
    assert not client._transaction.locked()


@pytest.mark.asyncio
async def test_malformed_unsolicited_late_messages_are_bounded_and_safe(make_client):
    client, api = await connected(make_client)
    before = client.status.copy()
    bad = ['{private-key', '[]', 'null', '1', '"secret"', '{"request":false}',
           '[' * 1100, 'x' * 300000,
           json.dumps(sample(topics=[None])), json.dumps(sample(topics='wrong')),
           json.dumps(sample(epoch='private-payload')), json.dumps(sample(session=[])),
           json.dumps(sample(topics=[{'key': 'light.x'}])),
           json.dumps(sample(extra=float('nan'))), json.dumps(sample(extra=float('inf'))),
           json.dumps(sample()).replace('"epoch": 1', '"epoch": 1e999')]
    for payload in bad:
        api.update(TextState(1, payload))
        api.update(TextState(2, payload))
    for request in range(1, 3000):
        api.ack(request)
    assert client.status == before
    assert not hasattr(client, 'queue') or client.queue.qsize() <= 1
    task = asyncio.create_task(client.request('cert', cert='secret'))
    req = await api.sent.get()
    api.emit(1, sample(request=req['request'], topics=[None]))
    api.emit(1, sample(request=True))
    await tick()
    assert not task.done(), 'malformed matching replies cannot complete the request'
    api.emit(1, sample(request=req['request'], result='secret-private-refusal'))
    with pytest.raises(controller.NetRefused) as error:
        await task
    assert 'secret' not in str(error.value)


@pytest.mark.asyncio
async def test_timeout_is_indeterminate_and_reconnect_requires_fresh_status(make_client):
    client, api = await connected(make_client)
    client.timeout = .01
    with pytest.raises(controller.NetError) as error:
        await client.request('cert', cert='private-cert')
    assert not isinstance(error.value, controller.NetRefused)
    assert 'private' not in str(error.value)
    with pytest.raises(controller.NetError):
        await client.request('cert', cert='private-cert')
    assert api.sent.qsize() == 1
    fresh, fresh_api = await connected(make_client)
    assert fresh.status['session'] == 'boot-a'
    assert fresh_api.kwargs == {'noise_psk': 'secret-noise-key', 'expected_name': 'lab-node'}


@pytest.mark.asyncio
async def test_session_change_during_bundle_does_not_send_next_chunk(make_client):
    client, api = await connected(make_client)
    task = asyncio.create_task(client.install_bundle(b'x' * 3000))
    req = await api.sent.get()
    api.emit(2, sample(session='boot-b', epoch=0))
    api.ack(req['request'])
    with pytest.raises(controller.NetError):
        await task
    assert api.sent.empty()


@pytest.mark.asyncio
async def test_first_connect_can_use_exact_full_reply_without_status_publication(make_client):
    client = make_client()
    api = client.client
    api.auto = False
    connecting = asyncio.create_task(client.connect(attempts=1))
    request = await api.sent.get()
    assert request['op'] == 'status' and 'session' not in request
    api.emit(1, sample(request=request['request'] - 1, epoch=999))
    assert client.status is None
    api.emit(1, sample(request=request['request'], session='fresh-boot', epoch=0))
    assert await connecting is client
    assert client.status['session'] == 'fresh-boot' and client.status['epoch'] == 0


@pytest.mark.asyncio
async def test_refusal_keeps_connection_usable_and_commit_stale_is_accepted(make_client):
    client, api = await connected(make_client)
    task = asyncio.create_task(client.request('cert', cert='private'))
    request = await api.sent.get()
    api.ack(request['request'], result='invalid')
    with pytest.raises(controller.NetRefused, match='invalid'):
        await task
    assert client.status is not None
    bundle = asyncio.create_task(client.install_bundle(b''))
    request = await api.sent.get()
    api.ack(request['request'])
    request = await api.sent.get()
    assert request['op'] == 'commit'
    api.ack(request['request'], result='stale')
    assert (await bundle)['result'] == 'stale'
    assert not api.disconnected


@pytest.mark.asyncio
async def test_callback_errors_do_not_escape_or_log_private_payload(make_client, caplog):
    def broken(status):
        raise ValueError('private-key-and-full-payload')

    client, api = await connected(make_client, on_status=broken)
    api.emit(2, sample(epoch=2))
    await api.stop()
    assert client.status is None
    assert 'private-key' not in caplog.text and 'full-payload' not in caplog.text


@pytest.mark.asyncio
async def test_transport_error_is_sanitized_and_channel_is_fenced(make_client):
    client, api = await connected(make_client)

    async def broken(action, fields):
        raise ValueError(fields['payload'] + ' private-noise-key')

    api.execute_service = broken
    with pytest.raises(controller.NetError) as error:
        await client.request('member', key='private-member-key')
    assert not isinstance(error.value, controller.NetRefused)
    assert 'private' not in str(error.value) and 'schema' not in str(error.value)
    assert client.status is None and api.disconnected


@pytest.mark.asyncio
@pytest.mark.parametrize('ending', ['cancel', 'timeout'])
async def test_local_fence_stop_hook_drains_queued_call_without_lock_cycle(make_client, ending):
    client, api = await connected(make_client)
    if ending == 'timeout':
        client.timeout = .01
    active = asyncio.create_task(client.install_bundle(b'pending-bundle'))
    await api.sent.get()
    queued = asyncio.create_task(client.request('cert', cert='private-cert'))
    await tick()
    entered, finished = asyncio.Event(), asyncio.Event()
    notifications = []

    async def on_stop(expected):
        notifications.append(expected)
        entered.set()
        await asyncio.gather(queued, return_exceptions=True)
        # A consumer can reenter disconnect, without awaiting its own notification.
        await client.disconnect()
        finished.set()

    client.on_stop = on_stop
    if ending == 'cancel':
        active.cancel()
    async with asyncio.timeout(.2):
        await entered.wait()
    await tick()
    observed = (active.done(), queued.done(), api.force_requested,
                client._transaction.locked(), client._pending is not None, finished.is_set())
    # Also clean up a failing baseline without leaving deliberately deadlocked tasks.
    if not queued.done():
        queued.cancel()
    results = await asyncio.gather(active, queued, return_exceptions=True)
    await client.disconnect()
    await api.stop(False)
    await tick()
    assert observed == (True, True, True, False, False, True), observed
    assert isinstance(results[0], asyncio.CancelledError if ending == 'cancel' else controller.NetError)
    assert isinstance(results[1], controller.NetError)
    assert notifications == [True] and api.sent.empty()
    assert client.status is None and client._pending is None
    assert client._close_task.done() and client._stop_task.done()


@pytest.mark.asyncio
@pytest.mark.parametrize('row', [{}, {'member': 1}, {'generation': 1},
                                 {'member': True, 'generation': 1},
                                 {'member': 1, 'generation': -1}])
@pytest.mark.parametrize('channel', [1, 2])
async def test_incomplete_members_never_poison_status_or_complete_rpc(make_client, row, channel):
    client, api = await connected(make_client)
    valid = sample(members=[{'member': 1, 'generation': 2, 'address': 3,
                            'future_field': {'compatible': True}}])
    api.emit(2, valid)
    before = client.status
    pending = asyncio.create_task(client.request('status'))
    request = await api.sent.get()
    api.emit(channel, sample(epoch=2, request=request['request'], members=[row]))
    await tick()
    observed = (client.status is before, pending.done())
    # Exercise the actual consumer, with a previously accepted complete record.
    mesh = importlib.import_module('edge_net_test.net_mesh')

    async def save(data):
        pass

    registry = mesh.MeshRegistry(None, save)
    registry.data['nodes']['entry'] = {'node': 1, 'willing': True, 'revoked': False}
    record = {'member': 1, 'address': 3, 'key': '00' * 32,
              'generation': 2, 'retire': [], 'hosts': [1]}
    failure = None
    try:
        await registry.host_member(record, [], {1: client})
    except KeyError as error:  # Retain the baseline consumer crash in the assertion.
        failure = type(error).__name__
    finally:
        api.ack(request['request'])
        await asyncio.gather(pending, return_exceptions=True)
        await client.disconnect()
    assert observed == (True, False) and failure is None, (observed, failure)


@pytest.mark.asyncio
async def test_optional_member_address_and_unknown_fields_remain_compatible(make_client):
    client, api = await connected(make_client)
    full = sample(members=[{'member': 1, 'generation': 2, 'unknown': ['allowed']}])
    api.emit(2, full)
    assert client.status == full
    await client.disconnect()
