"""Failing-first regressions for A01/A02: durable relinquishment and revocation.

Host-only: the HA side drives the real ``net_mesh.MeshRegistry`` with fake node
clients, and the firmware side compiles ``tests/net_authority_a01.cpp`` against
the real ``Node`` with system libsodium. No device or production HA is used.
"""

import asyncio
import copy
import importlib
import subprocess
import sys
import types

import pytest
from test_net_sim import EXECUTORS, PROGRAMS, ROOT, TOPICS, compiled, state_trigger, turn

package = types.ModuleType('edge_net_authority_test')
package.__path__ = [str(ROOT / 'custom_components' / 'edge_net')]
sys.modules.setdefault('edge_net_authority_test', package)
net = importlib.import_module('edge_net_authority_test.net_model')
controller = importlib.import_module('edge_net_authority_test.net_controller')
mesh = importlib.import_module('edge_net_authority_test.net_mesh')

BY_ID = {program.automation_id: (program, image) for program, image in PROGRAMS.values()}
_, IMAGE = compiled('switch-on', [state_trigger('binary_sensor.wall_switch', 'on', 'press')],
                    [turn(True, 'light.bulb_a')])


class FakeClient:
    def __init__(self, key, willing=True):
        self.status = {'public_key': key, 'configured': False, 'willing': willing, 'topics': []}
        self.certs = []
        self.attempts = 0
        self.refuse = False

    async def install_credentials(self, anchor, node, roles, generation):
        self.status.update(configured=True, anchor=anchor.public_key.hex(), node=node, roles=roles,
                           generation=generation)

    async def install_cert(self, cert):
        self.attempts += 1
        if self.refuse:
            raise controller.NetError('offline')
        self.certs.append(cert)


class Saved:
    """Durable store double; ``fail`` makes only the next commit fail."""

    def __init__(self):
        self.copies = []
        self.fail = False

    async def __call__(self, data):
        if self.fail:
            self.fail = False
            raise controller.NetError('synthetic save failure')
        self.copies.append(copy.deepcopy(data))


def run(coroutine):
    return asyncio.run(coroutine)


KEYS = {}


def key(number):
    return KEYS.setdefault(number, net.Anchor().public_key.hex())


def enrolled(*macs):
    saved = Saved()
    reg = mesh.MeshRegistry(None, saved)
    clients = {}
    for number, mac in enumerate(macs, 1):
        clients[mac] = FakeClient(key(number))
        run(reg.enroll(mac, mac, clients[mac]))
    return reg, saved, clients


def rules(*ids):
    return controller.plan({i: BY_ID[i] for i in ids}, TOPICS, EXECUTORS).rules


def status(reg, node, epoch, held=(), running=(), retired=None):
    """One node's full-status sample, shaped like the firmware's own report.

    ``retired`` is Section 4d's durable retirement witness (``retired_epoch``):
    the epoch below which this enrollment may never execute again. It is
    deliberately independent of the RAM ``epoch``.

    ``public_key`` and ``anchor`` are part of every real full-status report and
    are the identity proof ``retired()`` requires before any floor counts.
    """
    record = next((r for r in reg.data['nodes'].values() if r['node'] == node), None)
    sample = {'node': node, 'epoch': epoch,
              'public_key': record['public_key'] if record else key(node),
              'anchor': reg.anchor.public_key.hex(),
              'rules': [{'digest': r.digest.hex(), 'running': r.automation_id in running} for r in held]}
    if retired is not None:
        sample['retired_epoch'] = retired
    return sample


# ------------------------------------------------------------------- A01 ---
def test_a01_ram_epoch_without_durable_floor_retains_leaving_and_stays_pending():
    reg, _, _ = enrolled('a', 'b', 'c', 'd')
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    leaving = reg.data['leaving']['switch-on']
    epoch = leaving['epoch']
    holders = reg.holders(leaving['candidates'])
    assert holders == reg.executors()

    # RAM advanced to epoch 2, but the executor has no durable proof (missing or
    # below the removal epoch): neither release() nor guards() may return to HA.
    for floor in (None, epoch - 1):
        samples = [status(reg, node, epoch, retired=floor) for node in holders]
        run(reg.release(samples))
        assert 'switch-on' in reg.data['leaving'], 'RAM epoch alone must not clear a leaving rule'
        guard = reg.guards(['switch-on'], samples)['switch-on']
        assert guard.state == mesh.PENDING
        assert guard.state != mesh.IN_HA

    # A later durable floor on every historic holder permits the one transaction.
    proof = [status(reg, node, epoch, retired=epoch) for node in holders]
    run(reg.release(proof))
    assert 'switch-on' not in reg.data['leaving']
    assert reg.guards(['switch-on'], proof)['switch-on'] == mesh.Guard(mesh.IN_HA)


def test_a01_retired_floor_without_identity_proof_is_never_accepted():
    """A floor is only proof when the report also proves the enrolled identity."""
    reg, _, _ = enrolled('a', 'b', 'c', 'd')
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    leaving = reg.data['leaving']['switch-on']
    epoch = leaving['epoch']
    holders = reg.holders(leaving['candidates'])

    anonymous = [{k: v for k, v in status(reg, node, epoch, retired=epoch).items()
                  if k not in ('public_key', 'anchor')} for node in holders]
    assert all('public_key' not in sample and 'anchor' not in sample for sample in anonymous)
    assert reg.retired(anonymous) == {}
    run(reg.release(anonymous))
    assert 'switch-on' in reg.data['leaving']
    assert reg.guards(['switch-on'], anonymous)['switch-on'].state == mesh.PENDING

    # Dropping only the anchor (or only the key) is equally unproven.
    for omitted in ('anchor', 'public_key'):
        partial = [status(reg, node, epoch, retired=epoch) for node in holders]
        partial[0].pop(omitted)
        assert holders[0] not in reg.retired(partial), f'{omitted} was not required'
        run(reg.release(partial))
        assert 'switch-on' in reg.data['leaving'], f'missing {omitted} released the rule'

    # The real firmware report, identity included, is the only accepted proof.
    proof = [status(reg, node, epoch, retired=epoch) for node in holders]
    assert set(reg.retired(proof)) == set(holders)
    run(reg.release(proof))
    assert 'switch-on' not in reg.data['leaving']


def test_a01_failed_save_keeps_guard_pending_until_durable_clear():
    reg, saved, _ = enrolled('a', 'b', 'c', 'd')
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    leaving = reg.data['leaving']['switch-on']
    epoch = leaving['epoch']
    holders = reg.holders(leaving['candidates'])
    proof = [status(reg, node, epoch, retired=epoch) for node in holders]
    committed = copy.deepcopy(saved.copies[-1])

    saved.fail = True
    with pytest.raises(controller.NetError):
        run(reg.release(proof))
    # The unclear transaction must not be published, in RAM or after restart.
    assert 'switch-on' in reg.data['leaving']
    assert reg.guards(['switch-on'], proof)['switch-on'].state == mesh.PENDING

    restarted = mesh.MeshRegistry(copy.deepcopy(committed), saved)
    assert restarted.guards(['switch-on'], proof)['switch-on'].state == mesh.PENDING

    run(restarted.release(proof))
    assert 'switch-on' not in restarted.data['leaving']
    assert restarted.guards(['switch-on'], proof)['switch-on'] == mesh.Guard(mesh.IN_HA)


# ------------------------------------------------------------------- A02 ---
def test_a02_revocation_without_any_delivery_never_returns_rule_to_ha():
    reg, _, _ = enrolled('a', 'b', 'c', 'n')
    run(reg.deploy(rules('switch-on'), []))
    assert 4 in reg.holders([])  # N is an eligible always-powered executor.
    run(reg.deploy([], []))
    epoch = reg.data['leaving']['switch-on']['epoch']

    assert run(reg.revoke('n', {})) == []  # Zero deliveries: N and peers unreachable.
    samples = [status(reg, node, epoch) for node in (1, 2, 3)]
    guard = reg.guards(['switch-on'], samples)['switch-on']
    assert guard.state == mesh.PENDING
    assert guard.state != mesh.IN_HA


def test_a02_peer_only_delivery_is_not_target_proof():
    reg, _, clients = enrolled('a', 'b', 'c', 'n')
    run(reg.deploy(rules('switch-on'), []))
    run(reg.deploy([], []))
    epoch = reg.data['leaving']['switch-on']['epoch']

    online = {mac: clients[mac] for mac in 'abc'}
    assert run(reg.revoke('n', online)) == [1, 2, 3]
    samples = [status(reg, node, epoch) for node in (1, 2, 3)]
    # A peer ACK cannot prove the target itself durable-retired the rule.
    guard = reg.guards(['switch-on'], samples)['switch-on']
    assert guard.state == mesh.PENDING


def test_a02_revocation_delivery_attempts_the_revoked_node_and_peers():
    reg, _, clients = enrolled('a', 'b', 'c', 'n')
    target = clients['n']
    target.refuse = True  # Offline target: the delivery is attempted and fails.

    delivered = run(reg.revoke('n', clients))
    assert target.attempts >= 1, 'revocation must not skip the revoked node itself'
    assert target.certs == [] and target.attempts >= 1
    assert delivered == [1, 2, 3]
    assert all(clients[mac].certs for mac in 'abc')
    assert {clients[mac].certs[0] for mac in 'abc'} == {reg.revocations()[0]}


# ------------------------------------------------------- firmware (A01) ---
@pytest.fixture(scope='module')
def authority_binary(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('a01-firmware')
    image = directory / 'switch-on.bin'
    image.write_bytes(IMAGE.payload)
    binary = directory / 'net-authority-a01'
    command = [
        'g++', '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-variable', '-Wno-unused-parameter',
        '-fsanitize=address,undefined', '-fno-pie', '-no-pie',
        '-D_GLIBCXX_ASSERTIONS', '-DEDGE_NATIVE_HOST_TEST', '-DEDGE_NET_SODIUM_SIGN',
        '-I', str(ROOT), '-I', str(component_include_dir),
        str(ROOT / 'tests' / 'net_authority_a01.cpp'), '-o', str(binary), '-lsodium',
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr[-6000:]
    return binary, image


def test_a01_firmware_reboot_does_not_restore_relinquished_epoch(authority_binary):
    binary, image = authority_binary
    result = subprocess.run([str(binary), str(image)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr[-6000:]
    assert 'PASS A01 durable relinquishment floor' in result.stdout
