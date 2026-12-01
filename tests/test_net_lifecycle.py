"""Import the actual HA glue with inert HA interfaces; no HA server or network."""

import asyncio
import importlib
import sys
from types import ModuleType, SimpleNamespace

import pytest
from test_net_transport import connected, sample, tick
from test_net_transport import make_client as make_client


@pytest.fixture
def glue(monkeypatch):
    def module(name, **exports):
        result = ModuleType(name)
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
    # Remove the stub-dependent module after each test too.
    monkeypatch.setitem(sys.modules, 'edge_net_test.net_integration', imported)
    return imported


@pytest.mark.asyncio
async def test_link_disconnect_cancels_join_and_retries_updated_entry(glue, make_client, monkeypatch):
    joining, cancelled = asyncio.Queue(), asyncio.Event()
    retry, permit_retry = asyncio.Queue(), asyncio.Event()

    async def joined(link):
        await joining.put(link.client)
        try:
            await asyncio.Future()  # A registry lock/save, not a request wait.
        finally:
            cancelled.set()

    async def pause(delay):
        await retry.put(delay)
        await permit_retry.wait()
        permit_retry.clear()

    proxy = SimpleNamespace(**vars(asyncio))
    proxy.sleep = pause
    monkeypatch.setattr(glue, 'asyncio', proxy)
    integration = SimpleNamespace(
        hass=SimpleNamespace(async_create_background_task=lambda coro, name: asyncio.create_task(coro)),
        joined=joined, status_changed=lambda: None)
    entry = SimpleNamespace(title='Lab', data={'host': '127.0.0.1', 'port': 6053,
                                             'device_name': 'lab-node', 'noise_psk': 'original-key'})
    link = glue.Link(integration, entry)
    try:
        first = await joining.get()
        assert link.status_age is not None and link.status_age >= 0
        await first.client.stop()
        async with asyncio.timeout(.1):
            assert await retry.get() == 2
        assert cancelled.is_set() and link.status is None and link.status_age is None
        assert link.error == 'disconnected'
        entry.data = {**entry.data, 'host': '127.0.0.2', 'device_name': 'new-name', 'noise_psk': 'new-key'}
        permit_retry.set()
        second = await joining.get()
        assert second is not first
        assert second.client.args[0] == '127.0.0.2'
        assert second.client.kwargs == {'noise_psk': 'new-key', 'expected_name': 'new-name'}
        assert second.status['session'] == 'boot-a'
    finally:
        await link.stop()
    assert second.client.disconnected


async def running_integration(glue, monkeypatch, *, initial=None):
    """Actual integration + Link; only HA interfaces and enrollment are inert."""
    created, clients, joining = [], asyncio.Queue(), asyncio.Queue()
    effects, cancelled = [], asyncio.Event()

    def create_task(coro, *args):
        task = asyncio.create_task(coro)
        created.append(task)
        return task

    original = glue.NetNodeClient

    def client(*args, **kwargs):
        result = original(*args, **kwargs)
        if initial == 'status':
            result.client.auto = False
        elif initial == 'info':
            async def device_info():
                await asyncio.Future()
            result.client.device_info = device_info
        clients.put_nowait(result)
        return result

    monkeypatch.setattr(glue, 'NetNodeClient', client)
    net = glue.NetIntegration(SimpleNamespace(async_create_task=create_task,
                                              async_create_background_task=create_task), None)

    async def save(data):
        effects.append('save')

    net.registry = glue.MeshRegistry(None, save)
    net.fingerprint = ()
    net.automations = lambda: {}
    net.label = lambda automations: effects.append('label')
    net.sensors['probe'] = SimpleNamespace(async_refresh=lambda: effects.append('sensor'))

    async def joined(link):
        joining.put_nowait(link.client)
        try:
            await asyncio.Future()  # Enrollment blocked on a registry lock/save.
        finally:
            cancelled.set()

    net.joined = joined
    entry = SimpleNamespace(title='Inert lab', data={'host': '127.0.0.1', 'port': 6054,
                                                   'device_name': 'strict-name', 'noise_psk': 'noise',
                                                   'password': 'api-password'})
    link = glue.Link(net, entry)
    net.links['inert'] = link
    native = await clients.get()
    if initial == 'status':
        await native.client.sent.get()
    elif initial == 'info':
        await tick()
    else:
        await joining.get()
        await tick()
    assert native.client.args == ('127.0.0.1', 6054, 'api-password')
    assert native.client.kwargs == {'noise_psk': 'noise', 'expected_name': 'strict-name'}
    return net, link, native, created, effects, cancelled


@pytest.mark.asyncio
@pytest.mark.parametrize('fingerprint', [None, ()])
@pytest.mark.parametrize('blocked', ['persistence', 'guard_lock'])
async def test_integration_stop_fences_callbacks_and_drains_prequeued_work(
        glue, make_client, monkeypatch, fingerprint, blocked):
    net, link, native, created, effects, cancelled = await running_integration(glue, monkeypatch)
    gate, releasing = asyncio.Event(), asyncio.Event()

    async def release(statuses):
        releasing.set()
        await gate.wait()
        effects.append('registry-release')

    async def reconcile():
        await gate.wait()
        effects.append('reconcile')

    net.registry.release = release
    net.reconcile = reconcile
    if blocked == 'guard_lock':
        await net.guarding.acquire()
    net.status_changed()  # Own this already-scheduled guard update, not only future callbacks.
    await tick()
    if blocked == 'persistence':
        assert releasing.is_set()
    # Include a coroutine queued but not yet started, and a call_soon native-style callback.
    net.status_changed()
    asyncio.get_running_loop().call_soon(net.status_changed)
    net.fingerprint = fingerprint
    net.changed()  # A pre-existing reconciliation must also be cancelled/drained.
    old_status_callback = native.on_status
    sdk_gate = asyncio.Event()

    async def sdk_stop():
        await sdk_gate.wait()
        await native.client.on_stop(False)
        await native.client.on_stop(True)

    delayed = asyncio.create_task(sdk_stop())  # SDK owns this dispatcher, not the integration.
    before_effects = list(effects)
    before_sent = native.client.sent.qsize()
    before_tasks = set(asyncio.all_tasks())
    try:
        async with asyncio.timeout(.2):
            await net.stop()
        await tick()
        surviving = [task for task in created if not task.done()]
        gate.set()
        if net.guarding.locked() and blocked == 'guard_lock':
            net.guarding.release()
        sdk_gate.set()
        await delayed
        old_status_callback(None)  # A captured callback cannot revive a retired Link.
        native.client.emit(2, sample(epoch=99))
        net.status_changed()
        net.changed()
        await tick()
        observed_effects = effects[len(before_effects):]
        remaining = [task for task in created if not task.done()]
    finally:
        gate.set()
        sdk_gate.set()
        for task in created:
            if not task.done():
                task.cancel()
        await asyncio.gather(*created, delayed, return_exceptions=True)
    assert not surviving and not remaining, 'integration work survived or was resurrected at stop'
    assert not (set(asyncio.all_tasks()) - before_tasks), 'untracked client/Link child task leaked'
    assert not observed_effects, observed_effects
    assert native.client.sent.qsize() == before_sent
    assert cancelled.is_set() and native.client.disconnected and native.client.force_requested
    assert link.client is None and native.status is None


@pytest.mark.asyncio
@pytest.mark.parametrize('initial', ['info', 'status'])
async def test_actual_integration_stop_during_initial_connect(glue, make_client, monkeypatch, initial):
    net, link, native, created, effects, _ = await running_integration(glue, monkeypatch, initial=initial)
    old_callback = native.on_status
    async with asyncio.timeout(.2):
        await net.stop()
    before = list(effects)
    await native.client.on_stop(False)
    await native.client.on_stop(True)
    old_callback(None)
    await tick()
    leaked = [task for task in created if not task.done()]
    for task in leaked:
        task.cancel()
    await asyncio.gather(*created, return_exceptions=True)
    assert not leaked and effects == before
    assert native.client.disconnected and native.status is None and link.client is None


@pytest.mark.asyncio
async def test_retired_link_callbacks_do_not_schedule_work_in_live_integration(glue, make_client, monkeypatch):
    net, link, native, created, _effects, _ = await running_integration(glue, monkeypatch)
    old_callback = native.on_status
    before = len(created)
    await link.stop()
    await native.client.on_stop(False)
    old_callback(None)
    await tick()
    unexpected = created[before:]
    await net.stop()
    for task in created:
        if not task.done():
            task.cancel()
    await asyncio.gather(*created, return_exceptions=True)
    assert not unexpected, 'retired link notified a still-live integration'


@pytest.mark.asyncio
async def test_scan_retirement_queued_before_integration_stop_is_drained(glue, make_client, monkeypatch):
    net, link, native, created, _effects, cancelled = await running_integration(glue, monkeypatch)
    net.hass.config_entries = SimpleNamespace(async_entries=lambda domain: [])
    old_callback = native.on_status
    net.scan()  # Link removed, with stop scheduled but not yet started.
    assert not net.links
    old_callback(None)
    async with asyncio.timeout(.2):
        await net.stop()
    await tick()
    assert all(task.done() for task in created)
    assert cancelled.is_set() and native.client.disconnected and link.client is None
    assert not net.retiring_tasks and not net.guard_tasks


@pytest.mark.asyncio
async def test_duplicate_integration_stop_does_not_cancel_enrollment_cleanup_twice(
        glue, make_client, monkeypatch):
    joined, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    completed = []

    async def joining(self, link):
        joined.set()
        try:
            await asyncio.Future()
        finally:
            cleanup.set()
            await release.wait()
            completed.append('cleanup')

    monkeypatch.setattr(glue.NetIntegration, 'joined', joining)
    net = glue.NetIntegration(SimpleNamespace(
        async_create_background_task=lambda coro, name: asyncio.create_task(coro)), None)
    entry = SimpleNamespace(title='Lab', data={'host': '127.0.0.1', 'port': 6053, 'device_name': 'lab-node'})
    # Initial callback needs no registry for this cancellation-ordering probe.
    net.status_changed = lambda: None
    link = glue.Link(net, entry)
    net.links['lab'] = link
    await joined.wait()
    client = link.client
    first = asyncio.create_task(net.stop())
    await cleanup.wait()
    second = asyncio.create_task(net.stop())
    await tick()
    observed = (first.done(), second.done(), list(completed))
    release.set()
    await asyncio.gather(first, second)
    assert observed == (False, False, [])
    assert completed == ['cleanup'] and client.client.disconnected
    assert link.task.done()


@pytest.mark.asyncio
async def test_link_stop_cancels_pending_initial_status(glue, make_client, monkeypatch):
    from test_net_controller import controller

    started = asyncio.Queue()
    original = controller.NetNodeClient

    def client(*args, **kwargs):
        result = original(*args, **kwargs)
        result.client.auto = False
        started.put_nowait(result)
        return result

    monkeypatch.setattr(glue, 'NetNodeClient', client)
    integration = SimpleNamespace(
        hass=SimpleNamespace(async_create_background_task=lambda coro, name: asyncio.create_task(coro)),
        joined=lambda link: None, status_changed=lambda: None)
    entry = SimpleNamespace(title='Lab', data={'host': '127.0.0.1', 'port': 6053, 'device_name': 'lab-node'})
    link = glue.Link(integration, entry)
    native = await started.get()
    await native.client.sent.get()
    async with asyncio.timeout(.1):
        await link.stop()
    assert native.client.disconnected and native.status is None
    assert link.client is None


@pytest.mark.asyncio
async def test_freshness_only_full_samples_never_acks_and_cleared_on_stop(make_client):
    client, api = await connected(make_client)
    received = client.status_received_at
    task = asyncio.create_task(client.request('commit'))
    request = await api.sent.get()
    api.ack(request['request'], epoch=2)
    await task
    assert client.status_received_at == received
    api.emit(2, sample(epoch=2, new_field={'compatible': True}))
    assert client.status_received_at >= received
    await api.stop()
    api.emit(2, sample(epoch=3))
    await tick()
    assert client.status is None and client.status_received_at is None


@pytest.mark.asyncio
async def test_retry_backoff_is_controlled_sanitized_and_resets_after_connect(glue, make_client, monkeypatch):
    retries, clients, joined_queue = asyncio.Queue(), [], asyncio.Queue()
    permit = asyncio.Event()
    original = glue.NetNodeClient

    async def failure():
        raise ValueError('private-noise-key-or-payload')

    def create(*args, **kwargs):
        client = original(*args, **kwargs)
        clients.append(client)
        if len(clients) <= 2:
            client.client.device_info = failure
        return client

    async def pause(delay):
        retries.put_nowait(delay)
        await permit.wait()
        permit.clear()

    async def joined(link):
        joined_queue.put_nowait(link.client)

    proxy = SimpleNamespace(**vars(asyncio))
    proxy.sleep = pause
    monkeypatch.setattr(glue, 'asyncio', proxy)
    monkeypatch.setattr(glue, 'NetNodeClient', create)
    integration = SimpleNamespace(
        hass=SimpleNamespace(async_create_background_task=lambda coro, name: asyncio.create_task(coro)),
        joined=joined, status_changed=lambda: None)
    entry = SimpleNamespace(title='Lab', data={'host': '127.0.0.1', 'port': 6053, 'device_name': 'strict-name'})
    link = glue.Link(integration, entry)
    try:
        assert await retries.get() == 2
        assert 'device info failed (ValueError)' in link.error and 'private' not in link.error
        assert clients[0].client.disconnected
        entry.data = {**entry.data, 'host': '127.0.0.2'}
        permit.set()
        assert await retries.get() == 4
        assert clients[1].client.args[0] == '127.0.0.2'
        permit.set()
        active = await joined_queue.get()
        await active.client.stop()
        assert await retries.get() == 2
        assert len(clients) == 3 and link.client is None
        assert all(client.client.kwargs['expected_name'] == 'strict-name' for client in clients)
    finally:
        await link.stop()


async def temporary_disable_integration(glue, make_client, monkeypatch, *, enabled=True,
                                        current=1, failure=None):
    """Real Link, registry and guard transition; HA alone is an inert service model."""
    net, link, native, created, effects, _ = await running_integration(glue, monkeypatch)
    effects.clear()  # Initial Link status already completed an empty, pre-test guard pass.
    off_entered, off_release = asyncio.Event(), asyncio.Event()
    on_entered, on_release = asyncio.Event(), asyncio.Event()
    entity = SimpleNamespace(entity_id='automation.owner_enabled', unique_id='a', is_on=enabled)

    async def call(domain, service, fields, *, blocking):
        assert domain == 'automation' and blocking
        assert fields['entity_id'] == [entity.entity_id]
        effects.append(service)
        if service == 'turn_off':
            assert fields['stop_actions'] is True
            off_entered.set()
            if failure == 'off_before':
                raise RuntimeError('inert off failure before mutation')
            entity.is_on = False  # Accepted, but blocking HA call has not returned.
            await off_release.wait()
            if failure == 'off_after':
                raise RuntimeError('inert off failure after mutation')
        else:
            assert service == 'turn_on'
            on_entered.set()
            await on_release.wait()
            if failure == 'restore':
                raise RuntimeError('inert restore failure')
            if failure == 'restore_cancel':
                raise asyncio.CancelledError
            entity.is_on = True

    net.hass.services = SimpleNamespace(async_call=call)
    net.hass.states = SimpleNamespace(get=lambda entity_id: SimpleNamespace(
        state='on' if entity.is_on else 'off', attributes={'current': current}))
    net.registry.data['rules'] = {'a': {'digest': 'ab' * 32, 'candidates': []}}
    net.guards = {'a': glue.Guard(glue.IN_HA)}
    net.automations = lambda: {'a': entity}
    return (net, link, native, created, effects, entity,
            off_entered, off_release, on_entered, on_release)


async def assert_stopped_without_late_effects(net, native, created, effects):
    await tick()
    before, sent = list(effects), native.client.sent.qsize()
    await native.client.on_stop(False)
    await native.client.on_stop(True)
    net.status_changed()
    net.changed()
    native.client.emit(2, sample(epoch=99))
    await tick()
    assert effects == before and native.client.sent.qsize() == sent
    assert all(task.done() for task in created)
    assert not net.guard_tasks and not net.retiring_tasks
    assert not getattr(net, 'stop_run_tasks', set()) and not net.toggling
    assert native.client.disconnected


@pytest.mark.asyncio
@pytest.mark.parametrize('pause', ['off', 'restore'])
@pytest.mark.parametrize('cancel_callers', [False, True])
@pytest.mark.parametrize('path', ['status', 'reconcile'])
async def test_temporary_disable_restored_before_successful_shutdown(
        glue, make_client, monkeypatch, pause, cancel_callers, path):
    (net, link, native, created, effects, entity,
     off_entered, off_release, on_entered, on_release) = await temporary_disable_integration(
         glue, make_client, monkeypatch)
    before_tasks = set(asyncio.all_tasks())
    callers = []
    try:
        if path == 'status':
            net.status_changed()
        else:
            net.reconcile = net.update_guards
            net.changed()
        await asyncio.wait_for(off_entered.wait(), 5)
        assert not entity.is_on and net.toggling == {entity.entity_id}
        if pause == 'restore':
            off_release.set()
            await asyncio.wait_for(on_entered.wait(), 5)
        callers = [asyncio.create_task(net.stop()), asyncio.create_task(net.stop())]
        await tick()
        assert not any(task.done() for task in callers), 'stop must drain accepted temporary disable'
        assert net.stop_run_tasks, 'temporary disable must have lifecycle ownership'
        assert net.toggling == {entity.entity_id}
        if cancel_callers:
            for task in callers:
                task.cancel()
            await asyncio.gather(*callers, return_exceptions=True)
            assert not net._stop_task.done(), 'unload callers must not cancel restoration'
            callers.append(asyncio.create_task(net.stop()))
            await tick()
            assert not callers[-1].done()
        off_release.set()
        await asyncio.wait_for(on_entered.wait(), 5)
        assert not net._stop_task.done() and net.toggling == {entity.entity_id}
        assert net.guarding.locked(), 'guard exclusion must span the service pair'
        on_release.set()
        await asyncio.gather(*callers, return_exceptions=True)
        await net.stop()  # Must report success, not a swallowed service failure.
        assert entity.is_on
        assert effects.count('turn_off') == effects.count('turn_on') == 1
        assert 'label' not in effects and 'save' not in effects
        await assert_stopped_without_late_effects(net, native, created, effects)
        assert not (set(asyncio.all_tasks()) - before_tasks), 'critical work leaked after stop'
    finally:
        off_release.set()
        on_release.set()
        await asyncio.gather(*callers, return_exceptions=True)
        await net.stop()
        await asyncio.gather(*created, return_exceptions=True)
    assert link.task.done()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['off_before', 'off_after', 'restore', 'restore_cancel'])
@pytest.mark.parametrize('finished_before_shutdown', [False, True])
async def test_temporary_disable_service_failure_is_owned_and_truthful(
        glue, make_client, monkeypatch, failure, finished_before_shutdown):
    (net, _link, native, created, effects, entity,
     off_entered, off_release, on_entered, on_release) = await temporary_disable_integration(
         glue, make_client, monkeypatch, failure=failure)
    net.status_changed()
    await asyncio.wait_for(off_entered.wait(), 5)
    guard_task = next(iter(net.guard_tasks))
    caller = None
    try:
        if finished_before_shutdown:
            off_release.set()
            on_release.set()
            result = await asyncio.gather(guard_task, return_exceptions=True)
            assert isinstance(result[0], asyncio.CancelledError if failure == 'restore_cancel' else RuntimeError)
            await tick()  # done callbacks have discarded completed owned tasks.
            assert not net.guard_tasks
        else:
            caller = asyncio.create_task(net.stop())
            await tick()
            off_release.set()
            async with asyncio.timeout(.2):
                await asyncio.wait_for(on_entered.wait(), 5)
            assert not caller.done()
            on_release.set()
        if failure in ('restore', 'restore_cancel'):
            with pytest.raises(glue.HomeAssistantError, match='restor'):
                await (caller if caller else net.stop())
            # Failure remains owned even when the failed task left all live sets.
            with pytest.raises(glue.HomeAssistantError, match='restor'):
                await net.stop()
            assert not entity.is_on  # Never claim failed turn_on restored anything.
        else:
            await (caller if caller else net.stop())
            assert entity.is_on  # off errors are ambiguous; restore initial enabled intent.
        assert effects.count('turn_off') == effects.count('turn_on') == 1
        assert 'label' not in effects
        await assert_stopped_without_late_effects(net, native, created, effects)
    finally:
        off_release.set()
        on_release.set()
        if caller:
            await asyncio.gather(caller, return_exceptions=True)
        await asyncio.gather(net.stop(), return_exceptions=True)
        await asyncio.gather(*created, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize('current', [0, 1])
@pytest.mark.parametrize('failure', [None, 'off_after'])
async def test_temporary_disable_does_not_enable_originally_disabled_automation(
        glue, make_client, monkeypatch, current, failure):
    (net, _link, native, created, effects, entity,
     off_entered, off_release, _on_entered, on_release) = await temporary_disable_integration(
         glue, make_client, monkeypatch, enabled=False, current=current, failure=failure)
    off_release.set()
    on_release.set()
    net.status_changed()
    await tick()
    await asyncio.gather(*list(net.guard_tasks), return_exceptions=True)
    await net.stop()
    await asyncio.gather(*created, return_exceptions=True)
    assert not entity.is_on and 'turn_on' not in effects
    assert off_entered.is_set() == bool(current)
    await assert_stopped_without_late_effects(net, native, created, effects)


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['ensure_guards', 'deploy'])
async def test_temporary_disable_completion_after_fence_cannot_resume_reconciliation(
        glue, make_client, monkeypatch, phase):
    (net, _link, native, created, effects, entity,
     off_entered, off_release, _on_entered, on_release) = await temporary_disable_integration(
         glue, make_client, monkeypatch)
    shutdown_release = asyncio.Event()
    shutdown = net._shutdown

    async def delayed_shutdown():
        await shutdown_release.wait()  # Fence is set; cancellation has not yet been delivered.
        await shutdown()

    async def noop(*args):
        return True

    async def deploy(*args):
        effects.append('deploy')

    async def push():
        effects.append('native-request')

    async def rewrite(*args):
        effects.append('rewrite')
        return []

    net._shutdown = delayed_shutdown
    net.scan = lambda: None
    net.sync_members = noop
    net.registry.remember_topics = noop
    net.registry.stale_roles = lambda: []
    net.compile = lambda automations: ({}, {})
    net.topic_map = lambda: {}
    monkeypatch.setattr(glue.controller, 'plan', lambda *args: SimpleNamespace(rules=[], refused={}))
    net.registry.changed = lambda rules: True
    net.registry.deploy = deploy
    net.push = push
    net.rewrite = rewrite
    if phase == 'ensure_guards':
        entity.raw_config = {}
        net.guard_id = lambda automation_id: 'sensor.edge_guard_a'
        net.add_sensors = lambda sensors: None
        net.ensure_sensors = noop
        net.sensors_ready = noop
    else:
        net.ensure_guards = noop
    net.changed()
    await asyncio.wait_for(off_entered.wait(), 5)
    caller = asyncio.create_task(net.stop())
    try:
        await tick()
        assert net.stopping and not caller.done()
        before = len(effects)
        off_release.set()
        on_release.set()
        await net.task  # Pair completes naturally, without parent cancellation.
        assert effects[before:] == ['turn_on'], 'fenced reconcile continued beyond essential restoration'
        shutdown_release.set()
        await caller
        assert entity.is_on
        await assert_stopped_without_late_effects(net, native, created, effects)
    finally:
        off_release.set()
        on_release.set()
        shutdown_release.set()
        await asyncio.gather(caller, *created, return_exceptions=True)
        await net.stop()


from test_net_storage_commit import c15_journal as c15_journal  # noqa: E402
from test_net_storage_commit import mode_fixture as mode_fixture  # noqa: E402


def c15_integration(glue, fixture):
    """Actual I/M, inert HA/WS/Link resources only, no SDK/server/network.

    The functional fixture's exclusive fresh path is NOT an HA/path/cohort
    profile. Diagnostics stay loop-owned, including nested topic values.
    """
    hass = SimpleNamespace(data={}, async_create_task=asyncio.create_task)
    net = glue.NetIntegration(hass, None)
    net.registry = glue.MeshRegistry.private_modes(fixture.owner)
    entity = SimpleNamespace(entity_id='automation.synthetic', unique_id='chosen',
                             name='Synthetic automation', is_on=True)
    net.automations = lambda: {'chosen': entity}
    diagnostic = {'nested': ['loop', {'value': True}]}
    status = {'node': 1, 'epoch': 0, 'zigbee': {'diagnostic': diagnostic},
              'topics': [{'key': 'sensor.synthetic', 'name': 'Synthetic', 'value': diagnostic}]}

    class RootlessLink:
        mac = 'fixture-node'
        name = 'Synthetic node'
        client = SimpleNamespace(status=status)
        status_age = 0
        error = None
        retired = False
        stopped = False

        def retire(self):
            self.retired = True

        async def stop(self):
            self.stopped = True

    link = RootlessLink()
    link.status = status
    net.links['synthetic'] = link
    member_status = {'mode': 'member', 'node': 0, 'linked': True}
    net.links['member-display'] = SimpleNamespace(
        mac='fixture-member', name='Synthetic member', client=SimpleNamespace(status=member_status),
        status=member_status, status_age=0, error=None, retire=lambda: None, stop=link.stop)
    net.links['pending'] = SimpleNamespace(mac='not-enrolled', name='Pending', client=None, status=None,
                                          error='not enrolled', retire=lambda: None, stop=link.stop)
    hass.data[glue.DOMAIN] = {'net': net}
    return net, link, diagnostic


def c15_connection():
    results, errors = [], []
    connection = SimpleNamespace(user=SimpleNamespace(is_admin=True),
                                 send_result=lambda request, result: results.append(result),
                                 send_error=lambda request, code, reason: errors.append((code, reason)))
    return connection, results, errors


@pytest.mark.asyncio
async def test_c15_real_ws_mode_registered_pass_refusal_and_actual_detached_view(glue, mode_fixture):
    fixture = await mode_fixture(phase='visible')
    net, link, diagnostic = c15_integration(glue, fixture)
    connection, results, errors = c15_connection()
    caller = asyncio.create_task(glue.ws_mode(net.hass, connection, {
        'id': 1, 'automation_id': 'chosen', 'mode': 'action'}))
    await fixture.held()
    assert caller in net._mode_requests and not results
    old_view = net.view()
    assert old_view['automations'][0]['mode'] == 'state'
    assert old_view['nodes'][0]['topics'][0]['value'] is diagnostic
    assert old_view['nodes'][0]['zigbee']['diagnostic'] is diagnostic
    assert old_view['joining'] == [{'name': 'Pending', 'error': 'not enrolled'}]
    assert old_view['members'][0]['name'] == 'Synthetic member'
    assert old_view['members'][0]['online'] and old_view['members'][0]['linked']
    assert 'key' not in old_view['members'][0]
    assert net.connected() == {'fixture-node': link.client}
    fixture.release()
    await caller
    assert not errors and len(results) == 1
    assert results[0]['automations'][0]['mode'] == 'action'
    assert results[0]['reconciliation'] == 'refused_unconverted'
    assert isinstance(net.task.exception(), glue.NetError)  # NOT healthy reconcile.
    assert not net._mode_requests
    assert old_view['automations'][0]['mode'] == 'state'
    # Keep the old real view across two MORE commits; it never follows Root.
    for mode in ('state', 'action'):
        await glue.ws_mode(net.hass, connection, {'id': 2, 'automation_id': 'chosen', 'mode': mode})
    assert old_view['automations'][0]['mode'] == 'state'
    assert old_view['nodes'][0]['topics'][0]['value'] is diagnostic
    await net.stop()
    assert link.retired and link.stopped
    assert fixture.owner.status()[3:6] == (True, True, True)


@pytest.mark.asyncio
async def test_c15_real_ws_cancel_and_stop_drive_before_registered_request_gather(glue, mode_fixture):
    fixture = await mode_fixture(phase='visible')
    net, link, diagnostic = c15_integration(glue, fixture)
    connection, results, errors = c15_connection()
    caller = asyncio.create_task(glue.ws_mode(net.hass, connection, {
        'id': 1, 'automation_id': 'chosen', 'mode': 'action'}))
    await fixture.held()
    job = fixture.owner._slot
    independent = asyncio.create_task(fixture.owner.wait_finalized(job))
    for _ in range(3):
        caller.cancel()
        barrier = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(barrier.set_result, None)
        await barrier
        assert caller in net._mode_requests and not caller.done()
    independent.cancel()
    stopping = asyncio.create_task(net.stop())
    barrier = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(barrier.set_result, None)
    await barrier
    assert net.stopping and fixture.owner._fenced and not stopping.done()
    assert not link.retired  # Dependent gather has not begun; driver is live.
    stopping.cancel()
    fixture.release()
    outcome = await asyncio.gather(caller, independent, stopping, return_exceptions=True)
    assert all(isinstance(item, asyncio.CancelledError) for item in outcome)
    assert job.finalized and job.published and not net._mode_requests
    assert not results and not errors and net.task is None  # No follow-on RPC/pass/UI success.
    await net.stop()
    assert fixture.owner.status()[3:6] == (True, True, True)
    assert diagnostic['nested'][0] == 'loop' and link.stopped


@pytest.mark.asyncio
async def test_c15_unconverted_integration_work_refused_before_ha_or_root_access(glue, mode_fixture):
    fixture = await mode_fixture()
    net, link, diagnostic = c15_integration(glue, fixture)
    for coroutine in (net.setup(), net.joined(link), net.sync_members(), net.reconcile(),
                      net.push(), net.update_guards(), net._update_guards(),
                      net.ensure_guards({}), net.remove_guards(set()), net.uninstall(),
                      net.rewrite(set(), None), net.ensure_sensors({}), net.sensors_ready(set()),
                      net.stop_runs([]), net._stop_and_restore([], [])):
        with pytest.raises(glue.NetError, match='unconverted'):
            await coroutine
    for method in (net.scan, net.status_changed, net.topology, net.topic_map,
                   lambda: net.compile({}), lambda: net.label({})):
        with pytest.raises(glue.NetError, match='unconverted'):
            method()
    assert not fixture.owner._slot and not link.retired
    await net.stop()
    assert diagnostic['nested'][0] == 'loop'


@pytest.mark.asyncio
async def test_c15_independent_stop_finalizer_cancel_drains_same_actual_work(glue, mode_fixture):
    fixture = await mode_fixture(phase='visible')
    net, link, diagnostic = c15_integration(glue, fixture)
    connection, results, errors = c15_connection()
    caller = asyncio.create_task(glue.ws_mode(net.hass, connection, {
        'id': 1, 'automation_id': 'chosen', 'mode': 'action'}))
    await fixture.held()
    job = fixture.owner._slot
    entered = asyncio.Event()
    original = net._shutdown_body

    async def observed_actual_body():
        entered.set()
        await original()  # The real body, not a replacement checkpoint/drain.

    net._shutdown_body = observed_actual_body
    stopping = asyncio.create_task(net.stop())
    await asyncio.wait_for(entered.wait(), 5)
    actual = net._private_shutdown_work
    net._stop_task.cancel()  # DISTINCT independent finalizer, not the caller.
    barrier = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(barrier.set_result, None)
    await barrier
    assert not actual.done() and not actual.cancelled() and not stopping.done()
    fixture.release()
    outcome = await asyncio.gather(stopping, caller, return_exceptions=True)
    assert isinstance(outcome[0], asyncio.CancelledError)
    assert job.finalized and job.published and actual.done() and not actual.cancelled()
    await net.stop()  # SAME completed actual teardown, no duplicate work/spin.
    assert net._private_shutdown_work is actual
    assert link.stopped and link.retired and not results and not net._mode_requests
    assert all(error == ('net_error', 'Integration stopping') for error in errors)
    assert fixture.owner.status()[3:6] == (True, True, True)
    assert diagnostic['nested'][0] == 'loop'


@pytest.mark.asyncio
async def test_c15_ws_captured_pass_cancellation_is_nonowning_not_healthy_reconcile(glue, mode_fixture):
    fixture = await mode_fixture()
    net, link, diagnostic = c15_integration(glue, fixture)
    entered, release = asyncio.Event(), asyncio.Event()
    actual = net.reconcile

    async def captured_real_pass():
        entered.set()
        await release.wait()
        await actual()  # Explicit real refusal after observation, NEVER fake success.

    net.reconcile = captured_real_pass
    connection, results, errors = c15_connection()
    caller = asyncio.create_task(glue.ws_mode(net.hass, connection, {
        'id': 1, 'automation_id': 'chosen', 'mode': 'action'}))
    await asyncio.wait_for(entered.wait(), 5)
    captured = net.task
    assert fixture.owner._slot is None and fixture.owner._latest.finalized
    caller.cancel()
    outcome = await asyncio.gather(caller, return_exceptions=True)
    assert isinstance(outcome[0], asyncio.CancelledError)
    assert not captured.done() and not captured.cancelled()
    assert not results and not errors and not net._mode_requests
    release.set()
    with pytest.raises(glue.NetError, match='unconverted'):
        await captured
    assert net.view()['automations'][0]['mode'] == 'action'
    await net.stop()
    assert link.stopped and diagnostic['nested'][0] == 'loop'
    assert fixture.owner.status()[3:6] == (True, True, True)
    assert diagnostic['nested'][0] == 'loop'


@pytest.mark.asyncio
async def test_c15_r2_pre_first_turn_finalizer_cancel_retains_actual_teardown(glue, mode_fixture, monkeypatch):
    fixture = await mode_fixture(phase='visible')
    net, link, _diagnostic = c15_integration(glue, fixture)
    connection, results, _errors = c15_connection()
    caller = asyncio.create_task(glue.ws_mode(net.hass, connection, {
        'id': 1, 'automation_id': 'chosen', 'mode': 'action'}))
    await fixture.held()
    job = fixture.owner._slot
    original_create = asyncio.create_task
    original_body = net._shutdown_body
    calls = []

    async def body():
        calls.append('body')
        await original_body()

    def create(coro, **kwargs):
        task = original_create(coro, **kwargs)
        if coro.cr_code.co_name == '_shutdown':
            task.cancel()  # No first coroutine turn; NOT actual work cancellation.
        return task

    net._shutdown_body = body
    proxy = SimpleNamespace(**vars(asyncio))
    proxy.create_task = create
    monkeypatch.setattr(glue, 'asyncio', proxy)
    stopping = original_create(net.stop())
    await tick()
    actual = net._private_shutdown_work
    second = original_create(net.stop())
    await tick()
    try:
        for _ in range(3):
            stopping.cancel()
            second.cancel()
            await tick()
        assert actual is not None and not actual.done() and not stopping.done() and not second.done()
    finally:
        fixture.release()
        outcomes = await asyncio.gather(stopping, second, caller, return_exceptions=True)
        if actual is not None:
            assert all(isinstance(item, asyncio.CancelledError) for item in outcomes[:2])
        if actual is None:
            # BASELINE CLEANUP ONLY: old code never registered actual teardown.
            monkeypatch.setattr(glue, 'asyncio', asyncio)
            net._stop_task = None
        await net.stop()
    assert calls == ['body'] and link.stopped and link.retired
    assert job.published and job.finalized and not results and not net._mode_requests
    assert fixture.owner.status()[3:6] == (True, True, True)
