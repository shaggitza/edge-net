"""Member-store truth through actual setup/dispatch/FileStore, no network."""
import ast
import asyncio
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def member_store_adapter(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('a03a-adapter')
    # Reuse only the existing literal SDK endpoint stubs, not fake Node/Store
    # results or the existing fixture's manually installed member state.
    tree = ast.parse((ROOT / 'tests/test_net_crypto.py').read_text())
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'build_actual_adapter')
    assignment = next(n for n in function.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'stubs' for t in n.targets))
    for name, content in ast.literal_eval(assignment.value).items():
        path = directory / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    binary = directory / 'member-store'
    command = ['g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
               '-Wno-unused-variable', '-Wno-unused-parameter', '-Wno-misleading-indentation',
               '-fsanitize=address,undefined', '-fno-pie', '-no-pie', '-D_GLIBCXX_ASSERTIONS', '-DEDGE_NATIVE_HOST_TEST',
               '-DEDGE_NET_SODIUM_SIGN', '-DEDGE_NET_ADAPTER_TEST', '-I', str(directory / 'sdk'),
               '-I', str(ROOT), '-I', str(component_include_dir), str(ROOT / 'tests/net_member_store_a03a.cpp'),
               str(ROOT / 'components/edge_net/zigbee_gateway.cpp'),
               '-Wl,--wrap=fsync', '-o', str(binary), '-lsodium']
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    return binary


@pytest.mark.parametrize('mode', ['unreadable', 'layouts', 'writes', 'context', 'capacity'])
def test_actual_member_store_truth(member_store_adapter, tmp_path, mode):
    result = subprocess.run([str(member_store_adapter), mode, str(tmp_path / mode)],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'PASS A03a' in result.stdout


@pytest.mark.asyncio
async def test_member_storage_actual_outputs_preserve_m1_debt(member_store_adapter, tmp_path, monkeypatch):
    from test_net_adapter_r3 import connect_sample
    from test_net_controller import controller

    def samples(mode):
        run = subprocess.run([str(member_store_adapter), mode, str(tmp_path / mode)],
                             capture_output=True, text=True, timeout=120)
        assert run.returncode == 0, run.stdout + run.stderr
        return {event: json.loads(payload) for line in run.stdout.splitlines() if line.startswith('TRACE ')
                for _, event, payload in [line.split(' ', 2)]}

    actual = samples('context')
    for deliver_status in (True, False):
        client, api = await connect_sample(monkeypatch, actual['before'])
        client.sequence = actual['mutation']['request'] - 1
        pending = asyncio.create_task(client.install_member(17, 0, None, []))
        await api.sent.get()
        if deliver_status:
            api.emit(2, actual['changed'])
        with pytest.raises(controller.NetError, match='unknown') as error:
            await pending
        assert not isinstance(error.value, controller.NetRefused) and api.disconnected
        await client.disconnect()
    client, api = await connect_sample(monkeypatch, actual['changed'])
    client.sequence = actual['duplicate']['request'] - 1
    pending = asyncio.create_task(client.install_member(17, 0, None, []))
    await api.sent.get()
    api.emit(1, actual['duplicate'])
    await pending
    assert not api.disconnected and api.sent.empty()
    await client.disconnect()

    failed = samples('writes')
    client, api = await connect_sample(monkeypatch, failed['failure_before'])
    client.sequence = failed['failure_reply']['request'] - 1
    pending = asyncio.create_task(client.install_member(17, 0, None, []))
    await api.sent.get()
    api.emit(1, failed['failure_reply'])
    with pytest.raises(controller.NetRefused):
        await pending
    assert not api.disconnected and api.sent.empty()
    await client.disconnect()
