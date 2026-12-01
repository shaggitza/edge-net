"""R3 actual gateway and unchanged-M1 response-order regressions (no network)."""
import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest
from test_net_crypto import actual_adapter as actual_adapter


def run_adapter(binary, mode, *args):
    result = subprocess.run([str(binary), mode, *args], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return {event: json.loads(payload) for line in result.stdout.splitlines() if line.startswith('TRACE ')
            for _, event, payload in [line.split(' ', 2)]}


def test_actual_gateway_loss_cancels_unsent_stream(actual_adapter):
    run_adapter(actual_adapter, 'gateway_r3')


@pytest.mark.asyncio
async def test_actual_member_ble_rebuild_and_reentrant_completion_controls(actual_adapter, tmp_path, monkeypatch):
    from test_net_controller import controller

    directory = tmp_path / 'rebuild-store'
    directory.mkdir()
    samples = run_adapter(actual_adapter, 'controls_r3', str(directory))
    before, current = samples['pre_rebuild'], samples['rebuilt']
    assert before['session'] != current['session'] and current['boot'] == before['boot'] + 1
    client, api = await connect_sample(monkeypatch, before)
    client.sequence = samples['rebuild_request']['request'] - 1
    pending = asyncio.create_task(client.request('member'))
    await api.sent.get()
    api.emit(2, current)
    with pytest.raises(controller.NetError, match='unknown') as error:
        await pending
    assert not isinstance(error.value, controller.NetRefused) and api.disconnected and api.sent.empty()
    await client.disconnect()
    fresh, _ = await connect_sample(monkeypatch, current)
    assert fresh.status == current
    await fresh.disconnect()


@pytest.fixture(scope='module')
def completion_samples(actual_adapter):
    cases = [f'reset_{state}_{phase}_{step}' for state in ('active', 'inactive')
             for phase in ('before', 'after') for step in range(1, 5)]
    cases += ['cert', 'cert_fault_before', 'cert_fault_after', 'recovery', 'recovery_before', 'recovery_after',
              'renew', 'invalid', 'renew_fault_before', 'renew_fault_after', 'bundle_fault']
    return {case: run_adapter(actual_adapter, 'completion_r3', case) for case in cases}


async def connect_sample(monkeypatch, sample):
    from test_net_controller import controller
    from test_net_transport import FakeAPI, TextState

    def factory(*args, **kwargs):
        api = FakeAPI(*args, **kwargs)
        api.initial = sample
        return api

    monkeypatch.setitem(sys.modules, 'aioesphomeapi', SimpleNamespace(
        APIClient=factory, TextSensorState=TextState, APIConnectionError=ConnectionError))
    client = controller.NetNodeClient('127.0.0.1', 'test-noise', 'r3', timeout=.03)
    await client.connect(attempts=1)
    api = client.client
    await api.sent.get()
    api.auto = False
    return client, api


@pytest.mark.asyncio
async def test_changed_reset_completion_never_definite_refusal(actual_adapter, monkeypatch):
    from test_net_controller import controller

    samples = run_adapter(actual_adapter, 'completion_r3')
    active, status, reply = (samples[k] for k in ('active', 'completion_status', 'completion_reply'))
    assert status['session'] != active['session'] and status['fault']
    client, api = await connect_sample(monkeypatch, active)
    client.sequence = samples['mutation']['request'] - 1
    pending = asyncio.create_task(client.request('credentials', anchor=status['anchor'], cert='actual-adapter-signed'))
    request = await api.sent.get()
    if reply is not None:
        assert reply['request'] == request['request']
        api.emit(1, reply)
    try:
        await pending
        pytest.fail('changed context reported definite success')
    except controller.NetRefused:
        pytest.fail(f'changed context reported definite refusal; disconnected={api.disconnected}')
    except controller.NetError as error:
        assert 'unknown' in str(error) and api.disconnected
    finally:
        await client.disconnect()
    assert reply is None and status['request'] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize('order', ['status_first', 'no_status', 'late_status', 'delayed_old'])
async def test_actual_completion_matrix_unchanged_m1(completion_samples, monkeypatch, order):
    from test_net_controller import controller

    for case, samples in completion_samples.items():
        before, current, reply = (samples[k] for k in ('before', 'current', 'completion_reply'))
        changed = current['session'] != before['session']
        assert (reply is None) == changed, case
        if changed:
            assert samples['completion_status']['request'] == 0
        client, api = await connect_sample(monkeypatch, before)
        client.sequence = samples['mutation']['request'] - 1
        op = 'cert' if case.startswith('cert') else 'commit' if case == 'bundle_fault' else 'credentials'
        pending = asyncio.create_task(client.request(op))
        request = await api.sent.get()
        assert request['request'] == samples['mutation']['request']
        if order in ('status_first', 'delayed_old'):
            api.emit(2, current)  # Exact actual uncorrelated status, no fabricated ok.
        if order == 'delayed_old':
            api.emit(1, samples['old_reply'])  # Original ID: never forge a matching stale receipt.
            api.emit(2, before)
            assert samples['old_reply']['request'] != request['request']
            if changed:
                assert client.status == current  # Retired incarnation cannot restore itself.
            else:
                assert client.status['session'] == current['session']
        if reply is not None:
            assert reply['request'] == request['request']
            api.emit(1, reply)
        try:
            if changed:
                try:
                    await pending
                    pytest.fail(f'{case}: changed context definite success')
                except controller.NetRefused:
                    pytest.fail(f'{case}: changed context definite refusal')
                except controller.NetError as error:
                    assert 'unknown' in str(error) and api.disconnected, (case, str(error))
            elif reply['result'] == 'ok':
                assert await pending == reply and not api.disconnected
            else:
                with pytest.raises(controller.NetRefused):
                    await pending
                assert not api.disconnected
            if order == 'late_status':
                api.emit(2, current)
                if changed:
                    assert client.status is None  # Timed-out connection cannot revive.
            assert api.sent.empty()  # No blind mutation retry / extra API connection.
        finally:
            await client.disconnect()
        fresh, fresh_api = await connect_sample(monkeypatch, current)
        assert fresh.status == current and fresh_api.sent.empty()
        await fresh.disconnect()


@pytest.mark.asyncio
async def test_actual_status_samples_preserve_cap16(completion_samples, monkeypatch):
    # Every sample is generated by a distinct actual adapter incarnation. No
    # fabricated session IDs, thresholds or unbounded context metadata.
    samples = [value['current'] for value in completion_samples.values()]
    client, api = await connect_sample(monkeypatch, samples[0])
    for sample in samples[1:16]:
        api.emit(2, sample)
        assert client.status == sample
    assert len(client._sessions) == 16
    api.emit(2, samples[0])
    assert client.status == samples[15]
    api.emit(2, samples[16])
    assert client._stopped.is_set() and client.status is None and len(client._sessions) == 16
    await client.disconnect()
    assert api.disconnected
    fresh, _ = await connect_sample(monkeypatch, samples[16])
    assert fresh.status == samples[16] and len(fresh._sessions) == 1
    await fresh.disconnect()
