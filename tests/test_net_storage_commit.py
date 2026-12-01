"""Finite C15 synthetic functional construction, never an HA admission profile.

All private fixture graphs/crypto creation/inspection are confined to joined
fixture threads or the real product child. Only booleans/fixed counters return.
The fixed exec shim patches actual public file calls and invokes product main;
it does not replace a Root/mutation/checkpoint algorithm. Native budget journal
contains counts ONLY, no fixture bytes, paths, hashes, keys or PID values.
"""

import asyncio
import contextvars
import importlib
import json
import os
import signal
import sys
import threading
import types
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_PACKAGE = types.ModuleType('edge_net_test')
_PACKAGE.__path__ = [str(_ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', _PACKAGE)
commit = importlib.import_module('edge_net_test.net_storage_commit')
process = importlib.import_module('edge_net_test.net_storage_process')
_JOURNAL = None
_HELPERS = set()
_GUARDIANS = set()


@pytest.fixture
def c15_journal(tmp_path, monkeypatch):
    path = tmp_path / 'native-counts.jsonl'
    monkeypatch.setattr(sys.modules[__name__], '_JOURNAL', path)
    return path


def _event(event):
    with open(_JOURNAL, 'a') as stream:
        stream.write(json.dumps({'event': event}) + '\n')


class _Helper:
    """Exact helper obligation, independent of observer Task status.

    Join/notify/start errors retain this SAME record; explicit external drive
    recovers usable operations, never a hot retry loop or Task.done heuristic.
    """

    def __init__(self, function, args=(), role='fixture'):
        self.loop = asyncio.get_running_loop()
        self.settled = self.loop.create_future()
        self.role = role
        self.attempted = self.returned = self.entered = self.completed = False
        self.joined = self.rejected = False
        self.uncertainty = False
        self.recovery_required = False
        self.outcome = False
        self.thread = None
        self.registry = _HELPERS if role == 'fixture' else _GUARDIANS
        self.registry.add(self)  # Before any fallible construction/start.

        def invoke():
            self.entered = True
            _event(role + '_helper_entered')
            try:
                result = function(*args)
                self.outcome = result if type(result) is bool else False
            except BaseException:  # noqa: BLE001 - private graphs retire OFF-loop
                self.outcome = False
            finally:
                self.completed = True
                _event(role + '_helper_completed')
                try:
                    self.loop.call_soon_threadsafe(self._produced, context=contextvars.Context())
                except BaseException:  # noqa: BLE001 - completed level retained
                    self.uncertainty = True
                    _event(role + '_helper_notify_loss')

        try:
            self.thread = threading.Thread(target=invoke, name='c15-' + role, context=contextvars.Context())
        except BaseException:  # noqa: BLE001 - positively BEFORE start invocation
            self.rejected = True
            self.uncertainty = True
            self.drive()

    def start(self):
        if self.thread is None:
            return
        self.attempted = True
        _event(self.role + '_helper_attempt')
        try:
            self.thread.start()
            self.returned = True
            _event(self.role + '_helper_start_returned')
        except BaseException as error:  # noqa: BLE001 - no rich graph retained
            self.uncertainty = True
            if type(error) is RuntimeError and not self.entered:
                self.rejected = True  # Audited FIRST rejection, not ambiguity.
                _event(self.role + '_helper_rejected')
                self.drive()
            else:
                _event(self.role + '_helper_ambiguous')
                # Positive entry/completion may still arrive; keep exact custody.
                # Its one notification (or NEW external recovery) owns drive;
                # never duplicate it here and retry a failed join implicitly.

    def _produced(self):
        self._drive(explicit=False)

    def drive(self):
        self._drive(explicit=True)  # Each call is one FRESH external request.

    def _drive(self, *, explicit):
        if self.settled.done() or (self.recovery_required and not explicit):
            return
        if self.rejected:
            assert not self.entered and not self.joined
        elif self.completed:
            try:
                self.thread.join()
            except BaseException:  # noqa: BLE001 - retain exact join obligation
                self.uncertainty = True
                self.recovery_required = True
                _event(self.role + '_helper_join_failure')
                return  # Only NEW external drive may retry the same join.
            self.joined = True
            self.recovery_required = False
            _event(self.role + '_helper_join')
        else:
            return
        assert self.rejected or self.joined
        self.registry.discard(self)
        self.settled.set_result(None)

    async def wait(self):
        cancelled = False
        while True:
            try:
                await asyncio.shield(self.settled)
                break
            except asyncio.CancelledError:
                cancelled = True
                self.drive()  # External cancellation is a new explicit request.
        if cancelled:
            raise asyncio.CancelledError
        assert self.rejected or self.joined
        return self.outcome


def _drive_helpers():
    for helper in tuple(_HELPERS):
        helper.drive()


async def _owned_helper(function, *args):
    helper = _Helper(function, args)
    helper.start()
    return await helper.wait()


def _create(directory, stored, phase, fault):
    # No Root/private crypto returns, including via exception traceback.
    model = importlib.import_module('edge_net_test.net_model')
    anchor = model.Anchor()
    data = {'schema': 3, 'anchor': anchor.pem().decode(), 'epoch': 0, 'bundle': '',
            'rules': {}, 'leaving': {}, 'nodes': {}, 'members': {},
            'modes': {'other': 'state'}, 'unknown': {'nested': [None, True, 'unchanged']}}
    if stored != 'absent':
        data['modes']['chosen'] = stored
    # Nonempty real identity/UI facts, including node0 only in LOOP diagnostics.
    data['nodes']['fixture-node'] = {
        'node': 1, 'name': 'Synthetic node', 'public_key': anchor.public_key.hex().upper(),
        'roles': 3, 'generation': 1, 'revoked': False, 'revocation': None,
        'willing': True, 'gateway': True, 'topics': [], 'unknown': ['retained']}
    data['members']['fixture-member'] = {
        'member': 1, 'name': 'Synthetic member', 'generation': 1, 'key': (b'm' * 32).hex(),
        'entry': 1, 'topics': [{'key': 'switch.synthetic', 'commandable': True}],
        'synced': True, 'retire': [], 'tried': [], 'since': 0, 'proven': 1,
        'revoked': False, 'unknown_member': {'preserve': True}}
    envelope = {'version': 2, 'minor_version': 1, 'key': 'edge_rules_net', 'data': data,
                'unknown_outer': ['preserved', {'finite': 1.25}]}
    fd = os.open(directory / 'edge_rules_net', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(envelope, stream)
    original_fd = os.open(directory / 'original', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(original_fd, 'w') as stream:
        json.dump(envelope, stream)
    for name in ('arrived', 'permit'):
        os.mkfifo(directory / name, 0o600)
    # Fixed own exec shim. No alternate worker, private hook, env or argv switch
    # exists in product; production still always launches its own fixed entry.
    source = f'''import os
os.chdir('/')
import sys, types, importlib, io, stat, json
p=types.ModuleType('_edge_mode_fixture')
p.__path__=[{str(_ROOT / 'custom_components/edge_net')!r}]
sys.modules[p.__name__]=p
c=importlib.import_module(p.__name__+'.net_storage_commit')
r=c._process._accepted()[0]
root={str(directory)!r}
phase={phase!r}
fault={fault!r}
original_read=r._read_existing_legacy
original_open=os.open
original_write=os.write
original_read_call=os.read
original_close=os.close
original_replace=os.replace
original_sync=os.fsync
original_file=io.FileIO
original_unlink=os.unlink
original_dumps=json.dumps
original_copy=c.copy.copy
copies=0
held=False
replaced=False
write_failed=False

def mark(word):
    fd=original_open(root+'/markers',os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
    original_write(fd,(word+'\\n').encode('ascii'))
    original_close(fd)

def barrier(which):
    global held
    if phase==which and not held:
        held=True
        fd=original_open(root+'/arrived',os.O_WRONLY)
        original_write(fd,b'1')
        original_close(fd)
        fd=original_open(root+'/permit',os.O_RDONLY)
        if original_read_call(fd,1)!=b'1':
            raise RuntimeError('fixture_barrier')
        original_close(fd)

def consume(owned):
    mark('c06')
    return original_read(owned)
r._read_existing_legacy=consume

def copying(value):
    global copies
    copies+=1
    if copies==2:
        barrier('partial_preparation')
        if fault=='partial_preparation':
            raise OSError('synthetic non-IO preparation')
    return original_copy(value)
c.copy.copy=copying

def dumping(value,*a,**kw):
    if type(value) is dict and 'data' in value:
        barrier('encoding')
        if fault=='encoding':
            raise MemoryError('synthetic preparation')
    return original_dumps(value,*a,**kw)
json.dumps=dumping

def unlink(path,*a,**kw):
    if type(path) is str and path.startswith('.edge_rules_net-') and fault=='unlink':
        raise OSError('synthetic unlink')
    return original_unlink(path,*a,**kw)
os.unlink=unlink

def closing(fd):
    is_dir=stat.S_ISDIR(os.fstat(fd).st_mode)
    original_close(fd)
    if is_dir and fault in ('dirclose','dirclose_resource'):
        if fault=='dirclose_resource':
            raise MemoryError('synthetic directory close')
        raise OSError('synthetic directory close')
os.close=closing

def opening(path,flags,*a,**kw):
    if type(path) is str and path.startswith('.edge_rules_net-'):
        barrier('temp')
        mark('temp')
        if fault=='open':
            raise OSError('synthetic')
    return original_open(path,flags,*a,**kw)
os.open=opening

def sync(fd):
    global replaced
    is_dir=stat.S_ISDIR(os.fstat(fd).st_mode)
    mark('dirsync' if is_dir else 'filesync')
    barrier('dirsync' if is_dir else 'filesync')
    if fault==('dirsync' if is_dir else 'filesync'):
        raise OSError('synthetic')
    return original_sync(fd)
os.fsync=sync

def replace(*a,**kw):
    global replaced
    barrier('replace')
    mark('replace')
    if fault=='replace':
        raise OSError('synthetic')
    original_replace(*a,**kw)
    replaced=True
    if fault=='after_replace':
        raise OSError('synthetic')
    barrier('visible')
os.replace=replace

class OwnedFile(original_file):
    def __init__(self,*a,**kw):
        if fault=='adoption':
            raise OSError('synthetic')
        super().__init__(*a,**kw)
    def write(self,body):
        global write_failed
        if (fault in ('write','primary_close','expected_primary_close','unlink')
                or fault.startswith('unexpected_primary_')) and not write_failed:
            write_failed=True
            if fault=='primary_close' or fault.startswith('unexpected_primary_'):
                raise RuntimeError('synthetic')
            raise OSError('synthetic')
        return super().write(body)
    def flush(self):
        if fault=='flush':
            raise OSError('synthetic')
        return super().flush()
    def close(self):
        if not self.closed:
            mark('fileclose')
            if fault in ('primary_close','expected_primary_close') or fault.startswith('unexpected_primary_'):
                super().close()
                if fault=='unexpected_primary_interrupt':
                    raise KeyboardInterrupt('synthetic')
                if fault=='unexpected_primary_exit':
                    raise SystemExit('synthetic')
                if fault=='unexpected_primary_io':
                    raise OSError('synthetic')
                raise MemoryError('synthetic')
            if fault=='close':
                super().close()
                raise OSError('synthetic')
        return super().close()
io.FileIO=OwnedFile

def output(fd,body):
    if fd==1:
        if body.startswith(b'["PREPARATION_COMPLETE"'):
            barrier('preparation')
            if fault=='json_preparation':
                original_write(fd,b'!\\n')
                return len(body)
            if fault=='lost_preparation':
                os._exit(1)
            if fault=='stale_preparation':
                packet=json.loads(body)
                packet[3]='0'*32
                original_write(fd,json.dumps(packet,separators=(',',':')).encode('ascii')+b'\\n')
                return len(body)
            if fault=='duplicate_preparation':
                original_write(fd,body)
        if body.startswith(b'["IO"'):
            barrier('confirmed')
            if fault in ('json_io','flood_io'):
                original_write(fd,b'!\\n')
                if fault=='flood_io':
                    data=b'x'*262144
                    offset=0
                    while offset<len(data):
                        offset+=original_write(fd,data[offset:])
                return len(body)
            if fault=='lost_io':
                os._exit(1)
            if fault=='stale_io':
                packet=json.loads(body)
                packet[4]='0'*32
                altered=json.dumps(packet,separators=(',',':')).encode('ascii')+b'\\n'
                original_write(fd,altered)
                return len(body)
            if fault=='malformed_io':
                original_write(fd,b'["IO",42]\\n')
                return len(body)
        if body.startswith(b'["FINAL"'):
            barrier('final')
            if fault=='lost_final':
                os._exit(1)
        if body.startswith(b'["DISPOSED"'):
            mark('disposal')
        if body.startswith(b'["ACK"'):
            barrier('ack')
            if fault=='lost_ack':
                os._exit(1)
    count=original_write(fd,body)
    if fd==1 and fault=='duplicate_final' and body.startswith(b'["FINAL"'):
        original_write(fd,body)
    return count
os.write=output
os._exit(c._child_main(sys.argv[1],sys.argv[2],sys.argv[3]))
'''
    fd = os.open(directory / 'shim.py', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(source)
    return True


def _cleanup_created(directory):
    # Fixed creator-owned names only, never discover/traverse a directory.
    for name in ('edge_rules_net', 'original', 'arrived', 'permit', 'shim.py'):
        try:
            os.unlink(directory / name)
        except FileNotFoundError:
            pass
    return True


def _inspect(directory, selected):
    with open(directory / 'edge_rules_net') as stream:
        envelope = json.load(stream)
    with open(directory / 'original') as stream:
        expected = json.load(stream)
    # Compare the ENTIRE actual original envelope privately, including original
    # PEM/hex spellings and unknowns. Only the selected named mutation changes.
    if selected == 'absent':
        expected['data']['modes'].pop('chosen', None)
    else:
        expected['data']['modes']['chosen'] = selected
    return envelope == expected


def _no_file_work(directory):
    markers = (directory / 'markers').read_text().splitlines()
    return not any(item in markers for item in ('temp', 'filesync', 'replace', 'dirsync'))


def _io_order(directory, changed):
    markers = (directory / 'markers').read_text().splitlines()
    sequence = [item for item in markers if item in ('temp', 'filesync', 'fileclose', 'replace', 'dirsync')]
    return (sequence == (['temp', 'filesync', 'fileclose', 'replace', 'dirsync'] if changed else [])
            and os.stat(directory / 'edge_rules_net').st_mode & 0o777 == 0o600)


class Fixture:
    def __init__(self, directory, monkeypatch, phase='', fault=''):
        self.directory = directory
        self.closed = False
        self.owner = commit.PrivateModeProcess(str(directory))
        self.phase, self.fault = phase, fault
        self.arrived = asyncio.Event()
        self.arrive_fd = self.permit_fd = None
        self.reader_owned = False
        self.guardian = None
        self.loop = asyncio.get_running_loop()
        self.counts = {'attempt': 0, 'spawn': 0, 'reap': 0, 'helper_join': 0,
                       'c06': 0, 'containment': 0, 'fixture_join': 0, 'guardian_join': 0}
        self.finished = threading.Event()
        self.pidfd = None
        self.fd_lock = threading.Lock()

    def setup(self, monkeypatch):
        directory = self.directory
        self.arrive_fd = os.open(directory / 'arrived', os.O_RDWR | os.O_NONBLOCK)
        self.permit_fd = os.open(directory / 'permit', os.O_RDWR | os.O_NONBLOCK)
        self.reader_owned = True  # Preclaim even a post-register raising wrapper.
        self.loop.add_reader(self.arrive_fd, self._arrived)
        original_spawn, original_wait = process._spawn, process._waitpid

        def spawn(executable, argv, env, *, file_actions):
            assert env == {} and argv[1:3] == ('-I', '-B')
            assert file_actions[-1] == (os.POSIX_SPAWN_CLOSEFROM, 3)
            actual = (*argv[:3], str(directory / 'shim.py'), *argv[4:])
            _event('spawn_call')
            if original_spawn is os.posix_spawn:
                _event('native_call')
            pid = original_spawn(executable, actual, env, file_actions=file_actions)
            _event('returned_pid')
            # Stable child/zombie BEFORE the sole helper can enter waitpid.
            with self.fd_lock:
                self.pidfd = os.pidfd_open(pid)
            self.counts['spawn'] += 1
            return pid

        def wait(pid, options):
            assert options == 0
            result = original_wait(pid, options)
            if result[0] == pid:
                self.counts['reap'] += 1
                _event('real_reap')
            return result

        monkeypatch.setattr(process, '_spawn', spawn)
        monkeypatch.setattr(process, '_waitpid', wait)

        def guardian():
            if not self.finished.wait(25):  # FAILED-TEST containment, never product.
                with self.fd_lock:
                    if self.pidfd is not None:
                        self.counts['containment'] += 1
                        signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
            return True

        original_thread = process._Thread

        def product_thread(*args, **kwargs):
            target = kwargs['target']

            def entered(*args):
                _event('product_helper_entered')
                try:
                    return target(*args)
                finally:
                    _event('product_helper_completed')

            kwargs['target'] = entered
            thread = original_thread(*args, **kwargs)
            actual_start, actual_join = thread.start, thread.join

            def start():
                _event('product_helper_attempt')
                try:
                    result = actual_start()
                except BaseException as error:  # Fixed rootless start truth; rethrow SAME error.
                    _event('product_helper_rejected' if type(error) is RuntimeError
                           and not self.owner._capsule.entered else 'product_helper_ambiguous')
                    raise
                _event('product_helper_start_returned')
                return result

            def join(*args, **kwargs):
                result = actual_join(*args, **kwargs)
                _event('product_helper_join')
                return result

            thread.start, thread.join = start, join
            return thread

        monkeypatch.setattr(process, '_Thread', product_thread)
        self.guardian = _Helper(guardian, role='guardian')
        self.guardian.start()
        if self.guardian.rejected:
            raise RuntimeError('fixture guardian rejected')

    def _arrived(self):
        if os.read(self.arrive_fd, 1):
            self.loop.remove_reader(self.arrive_fd)
            self.reader_owned = False
            self.arrived.set()

    def release(self):
        if self.permit_fd is not None:
            os.write(self.permit_fd, b'1')

    async def start(self):
        self.counts['attempt'] += 1
        with open(_JOURNAL, 'a') as stream:
            stream.write('{"event":"start_attempt"}\n')
        self.owner.start()
        await self.owner.wait()
        assert self.owner.facts().epoch == 0
        return self.owner

    async def held(self):
        await asyncio.wait_for(self.arrived.wait(), 10)  # Fixture-only deadline.

    async def close(self):
        if self.closed:
            return
        self.release()  # Finite release even if an assertion failed at a barrier.
        await self.owner.wait_stopped()
        if self.counts['spawn']:
            # Real sole consuming witness, NOT altered product reported reap.
            assert self.counts['reap'] == 1 and self.owner._joined
        elif self.counts['attempt']:
            assert self.owner._joined or not self.owner._known_started
        self.counts['helper_join'] += int(self.owner._joined)
        self.finished.set()
        if self.guardian is not None:
            self.guardian.drive()  # Explicit teardown drive, same obligation.
            await self.guardian.wait()
            assert self.guardian.joined or self.guardian.rejected
            self.counts['guardian_join'] += int(self.guardian.joined)
        if self.reader_owned:
            self.loop.remove_reader(self.arrive_fd)
            self.reader_owned = False
        for slot in ('pidfd', 'arrive_fd', 'permit_fd'):
            fd = getattr(self, slot)
            setattr(self, slot, None)  # Detach known ownership before close.
            if fd is not None:
                os.close(fd)

        def finish():
            try:
                markers = (self.directory / 'markers').read_text().splitlines()
            except FileNotFoundError:
                markers = []
            self.counts['c06'] = markers.count('c06')
            self.counts['product_reap'] = int(self.owner._capsule.reaped)
            self.counts['fixture_join'] += 2  # Creator+cleanup only; all helpers now journaled separately.
            job = self.owner._latest
            if job is not None:
                try:
                    os.unlink(self.directory / ('.edge_rules_net-' + job.attempt))
                except FileNotFoundError:
                    pass
            with open(_JOURNAL, 'a') as stream:
                stream.write(json.dumps(self.counts, sort_keys=True) + '\n')
            return self.counts['c06'] == int(self.owner._capsule.go) and self.counts['containment'] == 0
        assert await _owned_helper(finish)
        self.closed = True


@pytest.fixture
async def mode_fixture(tmp_path, monkeypatch, c15_journal):
    fixtures = []

    async def create(stored='absent', phase='', fault=''):
        registered = False
        try:
            assert await _owned_helper(_create, tmp_path, stored, phase, fault)
            fixture = Fixture(tmp_path, monkeypatch, phase, fault)
            fixtures.append(fixture)
            registered = True
            fixture.setup(monkeypatch)
            await fixture.start()
            return fixture
        finally:
            if not registered:
                # Creator helper has actually joined, even on repeated cancel.
                assert await _owned_helper(_cleanup_created, tmp_path)

    yield create
    # Product reap + actual helper and guardian joins precede creator cleanup.
    for fixture in fixtures:
        await fixture.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('case', range(6))
async def test_private_stored_mode_presence_actual_process(mode_fixture, case):
    stored, requested, expected, changed = [
        ('absent', 'state', 'absent', False), ('state', 'state', 'absent', True),
        ('action', 'state', 'absent', True), ('action', 'action', 'action', False),
        ('absent', 'action', 'action', True), ('state', 'action', 'action', True)][case]
    fixture = await mode_fixture(stored)
    owner = fixture.owner
    old = owner.facts()
    job = owner.submit_mode('chosen', requested)
    assert await owner.wait_job(job) == ('committed' if changed else 'unchanged')
    assert job.finalized and job.published == changed
    assert (owner.facts().base != old.base) == changed
    assert await _owned_helper(_inspect, fixture.directory, expected)
    assert await _owned_helper(_io_order, fixture.directory, changed)


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['temp', 'filesync', 'replace', 'visible', 'confirmed', 'final'])
async def test_actual_file_visibility_publication_finalization(mode_fixture, phase):
    fixture = await mode_fixture(phase=phase)
    owner = fixture.owner
    old = owner.facts()
    job = owner.submit_mode('chosen', 'action')
    waiter = asyncio.create_task(owner.wait_job(job))
    await fixture.held()
    if phase == 'final':
        # IO confirmed + published, but actual job finalization still missing.
        assert owner.facts() != old and not job.finalized
        assert job.published and not waiter.done()
    else:
        assert owner.facts() is old and not job.published and not waiter.done()
    assert await _owned_helper(_inspect, fixture.directory,
                               'action' if phase in ('visible', 'confirmed', 'final') else 'absent')
    fixture.release()
    assert await waiter == 'committed'
    assert job.finalized


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['open', 'write', 'flush', 'filesync', 'replace', 'dirsync',
                                   'close', 'adoption', 'primary_close', 'lost_final',
                                   'after_replace', 'lost_io', 'stale_io', 'malformed_io', 'duplicate_final',
                                   'expected_primary_close'])
async def test_actual_file_failures_dirty_noop_and_first_fatal(mode_fixture, fault):
    fixture = await mode_fixture(fault=fault)
    owner = fixture.owner
    old = owner.facts()
    job = owner.submit_mode('chosen', 'action')
    if fault == 'duplicate_final':
        # A later protocol fault cannot erase the already finalized publication.
        assert await owner.wait_job(job) == 'committed'
        await owner.wait_stopped()
    else:
        with pytest.raises(commit.ModeCommitError):
            await owner.wait_job(job)
    if fault in ('lost_final', 'duplicate_final'):
        assert job.published and (job.finalized == (fault == 'duplicate_final'))
        assert owner.facts() is not old
    else:
        assert not job.published and owner.facts() is old
    if fault == 'primary_close':
        assert owner.status()[1] == 'unexpected'  # Primary beats MemoryError close.
    if fault == 'expected_primary_close':
        assert owner.status()[1] == 'resource'  # Unexpected close beats EXPECTED primary.
    for mode in ('state', 'action'):
        with pytest.raises(commit.ModeCommitError):
            owner.submit_mode('chosen', mode)
    assert await _owned_helper(_inspect, fixture.directory,
                               'action' if fault in ('dirsync', 'lost_final', 'after_replace', 'lost_io',
                                                     'stale_io', 'malformed_io', 'duplicate_final') else 'absent')
    owner.stop()
    await owner.wait_stopped()
    if fault == 'primary_close':
        assert owner.status()[1] == 'unexpected' and owner.status()[2]
    if fault == 'expected_primary_close':
        assert owner.status()[1] == 'resource' and owner.status()[2]
    if fault == 'adoption':
        assert not owner.status()[3]  # FD-adoption close unproved, NEVER clean ACK.
    elif fault not in ('lost_final', 'after_replace', 'lost_io', 'stale_io', 'malformed_io', 'duplicate_final'):
        assert owner.status()[7]  # Retained-done -> fresh actual disposal ACK.


@pytest.mark.asyncio
async def test_three_caller_cancels_and_independent_wait_finalizer_drain_same_job(mode_fixture):
    fixture = await mode_fixture(phase='visible')
    owner = fixture.owner
    job = owner.submit_mode('chosen', 'action')
    caller = asyncio.create_task(owner.wait_job(job))
    independent = asyncio.create_task(owner.wait_finalized(job))
    await fixture.held()
    for _ in range(3):
        caller.cancel()
        # Exact ready-queue barrier; no sleep/poll/watch/status loop.
        barrier = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(barrier.set_result, None)
        await barrier
        assert not caller.done()
    independent.cancel()
    assert owner._fenced and not job.finalized and not owner._done.done()
    fixture.release()
    results = await asyncio.gather(caller, independent, return_exceptions=True)
    assert all(isinstance(item, asyncio.CancelledError) for item in results)
    assert job.published and job.finalized
    assert owner.status()[3:6] == (True, True, True)


@pytest.mark.asyncio
async def test_old_owned_facts_two_commits_and_final_ack_not_reap(mode_fixture):
    fixture = await mode_fixture(phase='ack')
    owner = fixture.owner
    oldest = owner.facts()
    first_job = None
    for mode in ('action', 'state', 'action'):
        job = owner.submit_mode('chosen', mode)
        assert await owner.wait_job(job) == 'committed'
        if first_job is None:
            first_job = job
    with pytest.raises(commit.ModeCommitError, match='unavailable'):
        await owner.wait_job(first_job)  # Never substitute the latest receipt.
    assert oldest.modes == (('other', 'state'),)
    assert oldest.base != owner.facts().base
    owner.stop()
    await fixture.held()
    assert not owner._ack and not owner._capsule.reaped and not owner._joined
    fixture.release()
    await owner.wait_stopped()
    assert owner.status()[3:6] == (True, True, True)
    assert oldest.modes == (('other', 'state'),)


@pytest.mark.asyncio
async def test_lost_final_reference_ack_never_clean(mode_fixture):
    fixture = await mode_fixture(fault='lost_ack')
    owner = fixture.owner
    job = owner.submit_mode('chosen', 'action')
    assert await owner.wait_job(job) == 'committed'
    owner.stop()
    await owner.wait_stopped()
    assert owner._capsule.reaped and owner._joined
    assert not owner._ack and owner.status()[2]


def test_import_and_closed_shape_checks_have_no_native_effect(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('native import effect')
    monkeypatch.setattr(process, '_spawn', forbidden)
    importlib.reload(commit)  # Execute the actual source import under the native prohibition.
    assert not commit._record(['READY', 'extra'], 'READY', 1)
    assert not commit._record({'READY': 1}, 'READY', 1)
    assert not commit._facts_valid([None] * 7)
    class Hostile:
        def __eq__(self, other):
            raise AssertionError('untrusted comparison')
    assert not commit._record([Hostile()], 'READY', 1)
    assert not commit._token_shape(Hostile())


@pytest.mark.asyncio
async def test_first_fatal_is_immutable_and_uncertainty_is_orthogonal_without_start():
    owner = commit.PrivateModeProcess('/tmp/c15-never-opened-static-control')
    owner._fail('primary', process._Uncertainty.DELIVERY)
    owner._fail('secondary', process._Uncertainty.PROTOCOL)
    assert owner.status()[1] == 'primary'
    assert owner.status()[2] == int(process._Uncertainty.DELIVERY | process._Uncertainty.PROTOCOL)
    assert owner._capsule.pid is None and not owner._known_started
    assert not owner._ack and not owner._joined
    with pytest.raises(commit.ModeCommitError, match='fenced'):
        owner.submit_mode('chosen', 'state')  # Fence checked before even not-loaded.


@pytest.mark.asyncio
async def test_actual_join_failure_has_no_self_wake_and_needs_new_external_drive(mode_fixture, monkeypatch):
    fixture = await mode_fixture()
    owner = fixture.owner
    failed = asyncio.Event()
    permit = False
    calls = 0
    actual_join = owner._thread.join

    def join():
        nonlocal calls
        calls += 1
        if not permit:
            failed.set()
            raise RuntimeError('synthetic join interruption')
        actual_join()  # This public exact Thread.join MUST actually happen.

    monkeypatch.setattr(owner._thread, 'join', join)
    owner.stop()
    await failed.wait()
    # Finite ready-queue barriers consume already-queued producer notices;
    # no sleep/poll/watch/timer and no product self-generated wake.
    for _ in range(3):
        barrier = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(barrier.set_result, None)
        await barrier
    before = calls
    barrier = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(barrier.set_result, None)
    await barrier
    assert calls == before and not owner._done.done() and not owner._joined
    assert owner._ack and owner._capsule.reaped  # Neither is actual helper join.
    permit = True
    owner.stop()  # NEW external producer, same exact ownership, no second start.
    await owner.wait_stopped()
    assert owner._joined and owner.status()[1] == 'join' and owner.status()[2]


@pytest.mark.asyncio
@pytest.mark.parametrize('primary', [False, True])
async def test_r2_actual_final_wake_close_after_sample_before_join(mode_fixture, monkeypatch, primary):
    fixture = await mode_fixture()
    owner = fixture.owner
    release = threading.Event()
    actual_close = process._close
    actual_join = owner._thread.join

    def close(fd):
        if threading.current_thread() is owner._thread and owner._capsule.finished:
            assert release.wait(10)
            actual_close(fd)
            raise OSError('synthetic final wake close')
        return actual_close(fd)

    def join():
        # Driver has sampled capsule and entered actual exact helper join.
        assert owner._capsule.uncertainty == 0
        release.set()
        actual_join()

    monkeypatch.setattr(process, '_close', close)
    monkeypatch.setattr(owner._thread, 'join', join)
    if primary:
        owner._fail('primary', process._Uncertainty.PROTOCOL)
    owner.stop()
    await owner.wait_stopped()
    if primary:
        assert owner.status()[1] == 'primary'
    assert owner._capsule.uncertainty & process._Uncertainty.CONTROL_CLOSE
    assert owner._ack and owner._capsule.reaped and owner._joined
    assert owner.status()[2] & process._Uncertainty.CONTROL_CLOSE
    assert owner.status()[1] is not None and owner.status()[0]


@pytest.mark.asyncio
async def test_r2_authoritative_preparation_before_actual_temp(mode_fixture):
    fixture = await mode_fixture(phase='temp')
    owner = fixture.owner
    job = owner.submit_mode('chosen', 'action')
    await fixture.held()
    try:
        assert job.phase == 'preparation_complete'
        assert job.preparation_complete and job.preparation_sequence == 1
        assert not job.published and not job.finalized
    finally:
        fixture.release()
    assert await owner.wait_job(job) == 'committed'


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['partial_preparation', 'encoding', 'lost_preparation',
                                   'stale_preparation', 'duplicate_preparation', 'unlink',
                                   'dirclose', 'dirclose_resource', 'unexpected_primary_interrupt',
                                   'unexpected_primary_exit', 'unexpected_primary_io'])
async def test_r2_actual_preparation_and_cleanup_adverse_branches(mode_fixture, fault):
    fixture = await mode_fixture(fault=fault)
    owner = fixture.owner
    old = owner.facts()
    job = owner.submit_mode('chosen', 'action')
    with pytest.raises(commit.ModeCommitError):
        await owner.wait_job(job)
    owner.stop()
    await owner.wait_stopped()
    assert owner.facts() is old and not job.published
    if fault in ('partial_preparation', 'encoding'):
        assert job.phase == 'preparation_failed' and not job.preparation_complete
        assert owner.status()[1] == ('unexpected' if fault == 'partial_preparation' else 'resource')
        assert await _owned_helper(_no_file_work, fixture.directory)
    if fault in ('lost_preparation', 'stale_preparation'):
        assert not job.preparation_complete
        assert await _owned_helper(_no_file_work, fixture.directory)
    if fault == 'duplicate_preparation':
        assert job.preparation_complete and job.preparation_sequence == 1
    if fault.startswith('unexpected_primary_'):
        assert owner.status()[1] == 'unexpected'  # Every named secondary loses.
    if fault.startswith('dirclose'):
        assert job.phase == 'confirmed'  # Actual dirfsync succeeded; cleanup did NOT.
        assert not owner._ack and owner.status()[2]
    if fault == 'unlink':
        assert job.phase == 'pre' and not owner._ack and owner.status()[2]
    if fault == 'duplicate_preparation':
        # First exact preparation may already have released WRITE before the
        # later duplicate fences it. EOF is not rollback or a disk-state oracle.
        assert await _owned_helper(lambda: _inspect(fixture.directory, 'absent')
                                   or _inspect(fixture.directory, 'action'))
    else:
        assert await _owned_helper(_inspect, fixture.directory,
                                   'action' if fault.startswith('dirclose') else 'absent')
    assert owner._capsule.reaped and owner._joined
    with pytest.raises(commit.ModeCommitError, match='fenced'):
        owner.submit_mode('chosen', 'state')


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['packet', 'partial_registration', 'write'])
async def test_r2_accepted_submission_failure_drives_same_job_eof(mode_fixture, monkeypatch, fault):
    fixture = await mode_fixture()
    owner = fixture.owner
    original_packet, original_write = commit._packet, os.write
    original_add = owner._loop.add_writer
    calls = []

    def packet(value):
        if value[0] == 'MODE':
            calls.append('MODE')
            if fault == 'packet':
                raise MemoryError('synthetic framing')
        return original_packet(value)

    def write(fd, body):
        if fd == owner._command_fd and body.startswith(b'["MODE"'):
            if fault == 'write':
                raise OSError('synthetic command delivery')
            if fault == 'partial_registration':
                return original_write(fd, body[:5])  # Actual incomplete JSON.
        return original_write(fd, body)

    def add(fd, callback):
        original_add(fd, callback)  # Post-register failure must also deregister.
        raise RuntimeError('synthetic selector registration')

    monkeypatch.setattr(commit, '_packet', packet)
    monkeypatch.setattr(os, 'write', write)
    if fault == 'partial_registration':
        monkeypatch.setattr(owner._loop, 'add_writer', add)
    job = owner.submit_mode('chosen', 'action')
    assert job is owner._latest and job is owner._slot
    assert owner._command_fd is None and not owner._outgoing and not owner._writer_registered
    with pytest.raises(commit.ModeCommitError):
        await owner.wait_job(job)
    await owner.wait_stopped()
    assert calls == ['MODE'] and owner._latest is job and owner._slot is None
    assert job.receipt == 'unknown' and not job.finalized and not job.published
    assert not owner._ack and owner.status()[2] and owner._capsule.reaped and owner._joined
    assert await _owned_helper(_inspect, fixture.directory, 'absent')


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['publication', 'disposition'])
async def test_r2_confirmed_io_publication_or_disposition_delivery_failure(mode_fixture, monkeypatch, fault):
    fixture = await mode_fixture()
    owner = fixture.owner
    old = owner.facts()
    original_facts, original_packet = commit._own_facts, commit._packet

    def facts(*args):
        raise RuntimeError('synthetic publication')

    def packet(value):
        if value[0] == 'PUBLISH':
            raise MemoryError('synthetic disposition framing')
        return original_packet(value)

    if fault == 'publication':
        monkeypatch.setattr(commit, '_own_facts', facts)
    else:
        monkeypatch.setattr(commit, '_packet', packet)
    job = owner.submit_mode('chosen', 'action')
    with pytest.raises(commit.ModeCommitError):
        await owner.wait_job(job)
    await owner.wait_stopped()
    assert job.phase == 'confirmed' and not job.finalized
    assert job.published == (fault == 'disposition')
    assert (owner.facts() is old) == (fault == 'publication')
    assert not owner._ack and owner._capsule.reaped and owner._joined
    assert await _owned_helper(_inspect, fixture.directory, 'action')
    monkeypatch.setattr(commit, '_own_facts', original_facts)


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['partial_preparation', 'preparation', 'temp', 'confirmed', 'final'])
async def test_r2_cancellation_at_each_accepted_boundary(mode_fixture, phase):
    fixture = await mode_fixture(phase=phase)
    owner = fixture.owner
    job = owner.submit_mode('chosen', 'action')
    await fixture.held()
    caller = asyncio.create_task(owner.wait_job(job))
    independent = asyncio.create_task(owner.wait_finalized(job))
    barrier = owner._loop.create_future()
    owner._loop.call_soon(barrier.set_result, None)
    await barrier
    for _ in range(3):
        caller.cancel()
        independent.cancel()
        barrier = owner._loop.create_future()
        owner._loop.call_soon(barrier.set_result, None)
        await barrier
        assert not caller.done() and not independent.done()
    fixture.release()
    results = await asyncio.gather(caller, independent, return_exceptions=True)
    assert all(isinstance(result, asyncio.CancelledError) for result in results)
    assert job.published and job.finalized and job.preparation_complete
    assert owner.status()[3:6] == (True, True, True)


@pytest.mark.asyncio
async def test_r2_signal_before_wait_registration_rechecks_persistent_receipt(mode_fixture):
    fixture = await mode_fixture(phase='final')
    owner = fixture.owner
    job = owner.submit_mode('chosen', 'action')
    await fixture.held()
    fixture.release()
    await asyncio.shield(job.done)  # Actual producer signalled BEFORE observer registration.
    assert job.done.done() and job.finalized and job.preparation_sequence == 1
    assert await owner.wait_finalized(job) == 'committed'
    assert await owner.wait_job(job) == 'committed'


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['creator', 'inspection', 'failed_creator'])
async def test_r2_fixture_helpers_repeated_cancel_actual_join_before_cleanup(
        mode_fixture, monkeypatch, tmp_path, kind):
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    release = threading.Event()
    actual_create = _create

    def held_create(*args):
        result = actual_create(*args)
        loop.call_soon_threadsafe(entered.set, context=contextvars.Context())
        assert release.wait(10)
        if kind == 'failed_creator':
            raise RuntimeError('private creator failure')
        return result

    def held_inspect(*args):
        result = _inspect(*args)
        loop.call_soon_threadsafe(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return result

    if kind == 'inspection':
        fixture = await mode_fixture()
        observer = asyncio.create_task(_owned_helper(held_inspect, fixture.directory, 'absent'))
    else:
        monkeypatch.setattr(sys.modules[__name__], '_create', held_create)
        observer = asyncio.create_task(mode_fixture())
    await entered.wait()
    for _ in range(3):
        observer.cancel()
        barrier = loop.create_future()
        loop.call_soon(barrier.set_result, None)
        await barrier
        assert not observer.done() and _HELPERS
    release.set()
    result = await asyncio.gather(observer, return_exceptions=True)
    assert isinstance(result[0], asyncio.CancelledError) and not _HELPERS
    if kind != 'inspection':
        assert await _owned_helper(lambda: not (tmp_path / 'edge_rules_net').exists())


@pytest.mark.asyncio
async def test_r2_failed_creator_before_fixture_registration_keeps_cleanup(mode_fixture, monkeypatch, tmp_path):
    actual_create = _create

    def failing(*args):
        actual_create(*args)
        raise RuntimeError('private creator failure')

    monkeypatch.setattr(sys.modules[__name__], '_create', failing)
    with pytest.raises(AssertionError):
        await mode_fixture()
    assert not _HELPERS
    assert await _owned_helper(lambda: not (tmp_path / 'edge_rules_net').exists())


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['json_preparation', 'json_io', 'read_preparation',
                                   'read_io', 'read_final', 'flood_io'])
async def test_r3_receive_fatal_same_job_abort_and_actual_drain(mode_fixture, monkeypatch, fault):
    phase = ('preparation' if fault.endswith('preparation') else
             'final' if fault == 'read_final' else 'confirmed')
    fixture = await mode_fixture(phase=phase, fault=fault)
    owner = fixture.owner
    old = owner.facts()
    observed = asyncio.Event()
    actual_loss, actual_read = owner._loss, os.read
    failed = False

    def loss(*args, **kwargs):
        actual_loss(*args, **kwargs)
        observed.set()

    def read(fd, size):
        nonlocal failed
        if fault.startswith('read_') and fd == owner._output_fd and not failed:
            failed = True
            raise OSError('synthetic parent read loss')
        return actual_read(fd, size)

    monkeypatch.setattr(owner, '_loss', loss)
    job = owner.submit_mode('chosen', 'action')
    identity = job.identity()
    await fixture.held()
    monkeypatch.setattr(os, 'read', read)
    fixture.release()
    await observed.wait()
    try:
        assert owner._command_fd is None  # R2 RED: nonempty slot kept it open.
        assert not owner._eof  # Read/parser failure is NOT observed EOF.
        assert owner._slot is job and job.identity() == identity
        assert job.published == (fault == 'read_final')
    finally:
        if owner._command_fd is not None:
            # BASELINE CLEANUP: explicit known endpoint EOF AFTER observation;
            # not evidence that old R2 independently drove this obligation.
            owner._close_control()
    with pytest.raises(commit.ModeCommitError):
        await owner.wait_job(job)
    await owner.wait_stopped()
    assert owner._capsule.reaped and owner._joined and not owner._ack
    assert not job.finalized and job.receipt == 'unknown'
    assert (owner.facts() is old) == (fault != 'read_final')


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['creator', 'inspection'])
async def test_r3_same_fixture_helper_join_obligation_survives_interruption(
        mode_fixture, monkeypatch, tmp_path, kind):
    entered, failed = asyncio.Event(), asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()
    original_create, original_join = _create, threading.Thread.join
    allow = False
    calls = 0
    selected = None

    def held_create(*args):
        result = original_create(*args)
        loop.call_soon_threadsafe(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return result

    def held_inspect(directory):
        result = _inspect(directory, 'absent')
        loop.call_soon_threadsafe(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return result

    def join(thread, *args, **kwargs):
        nonlocal calls
        if selected is not None and thread is selected.thread:
            calls += 1
            if not allow:
                failed.set()
                raise RuntimeError('synthetic fixture join interruption')
        return original_join(thread, *args, **kwargs)

    if kind == 'creator':
        monkeypatch.setattr(sys.modules[__name__], '_create', held_create)
        observer = asyncio.create_task(mode_fixture())
    else:
        fixture = await mode_fixture()
        observer = asyncio.create_task(_owned_helper(held_inspect, fixture.directory))
    await entered.wait()
    selected = next(iter(_HELPERS))
    monkeypatch.setattr(threading.Thread, 'join', join)
    release.set()
    await failed.wait()
    assert selected.completed and not selected.joined and selected in _HELPERS
    before = calls
    barrier = loop.create_future()
    loop.call_soon(barrier.set_result, None)
    await barrier
    assert calls == before and not observer.done()  # No automatic join retry.
    assert await _owned_helper(lambda: (tmp_path / 'edge_rules_net').exists())
    observer.cancel()  # New external request still cannot claim failed join.
    barrier = loop.create_future()
    loop.call_soon(barrier.set_result, None)
    await barrier
    assert not observer.done() and not selected.joined
    allow = True
    selected.drive()  # Explicit SAME exact thread recovery, not a new helper.
    result = await asyncio.gather(observer, return_exceptions=True)
    assert isinstance(result[0], asyncio.CancelledError)
    assert selected.joined and selected not in _HELPERS
    if kind == 'creator':
        assert await _owned_helper(lambda: not (tmp_path / 'edge_rules_net').exists())


@pytest.mark.asyncio
async def test_r3_fixture_first_start_rejection_settles_without_fake_join(c15_journal, monkeypatch):
    actual_start = threading.Thread.start

    def start(thread):
        if thread.name == 'c15-fixture':
            raise RuntimeError('synthetic audited first rejection')
        return actual_start(thread)

    monkeypatch.setattr(threading.Thread, 'start', start)
    helper = _Helper(lambda: True)
    helper.start()
    assert await helper.wait() is False
    assert helper.attempted and helper.rejected and not helper.returned
    assert not helper.entered and not helper.completed and not helper.joined
    assert helper.settled.done() and helper not in _HELPERS


@pytest.mark.asyncio
async def test_r3_fixture_start_publication_ambiguity_retains_exact_entered_helper(c15_journal, monkeypatch):
    actual_start = threading.Thread.start
    entered = threading.Event()

    def function():
        entered.set()
        return True

    def start(thread):
        result = actual_start(thread)
        if thread.name == 'c15-fixture':
            assert entered.wait(10)
            raise MemoryError('synthetic post-entry publication loss')
        return result

    monkeypatch.setattr(threading.Thread, 'start', start)
    helper = _Helper(function)
    helper.start()
    await helper.wait()
    assert helper.entered and helper.completed and helper.joined
    assert helper.uncertainty and not helper.returned and not helper.rejected
    assert helper not in _HELPERS


@pytest.mark.asyncio
async def test_r3_fixture_notification_loss_retains_completed_join_until_external_drive(c15_journal, monkeypatch):
    loop = asyncio.get_running_loop()
    actual = loop.call_soon_threadsafe
    failed = asyncio.Event()
    release = threading.Event()
    entered = asyncio.Event()

    def function():
        actual(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return True

    helper = _Helper(function)

    def notify(callback, *args, **kwargs):
        if getattr(callback, '__self__', None) is helper:
            actual(failed.set, context=contextvars.Context())
            raise OSError('synthetic one-shot helper notification')
        return actual(callback, *args, **kwargs)

    monkeypatch.setattr(loop, 'call_soon_threadsafe', notify)
    helper.start()
    await entered.wait()
    observer = asyncio.create_task(helper.wait())
    release.set()
    await failed.wait()
    assert helper.completed and not helper.joined and helper in _HELPERS
    assert not observer.done()
    helper.drive()
    assert await observer and helper.joined and helper.uncertainty
    assert helper not in _HELPERS


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['second_fd', 'reader_registration', 'guardian_rejection'])
async def test_r3_partial_fixture_construction_preowned_resources(mode_fixture, monkeypatch, tmp_path, fault):
    actual_open, actual_add = os.open, asyncio.get_running_loop().add_reader
    actual_start, actual_setup = threading.Thread.start, Fixture.setup
    owned = []
    raised = False

    def setup(fixture, patch):
        owned.append(fixture)  # Test observation of preowned object, not resource proof.
        return actual_setup(fixture, patch)

    def opening(path, flags, *args, **kwargs):
        if fault == 'second_fd' and flags == os.O_RDWR | os.O_NONBLOCK and path == tmp_path / 'permit':
            raise OSError('synthetic second fixture FD')
        return actual_open(path, flags, *args, **kwargs)

    def add(fd, callback):
        nonlocal raised
        actual_add(fd, callback)
        if fault == 'reader_registration' and not raised:
            raised = True
            raise RuntimeError('synthetic post-register reader')

    def start(thread):
        if fault == 'guardian_rejection' and thread.name == 'c15-guardian':
            raise RuntimeError('synthetic guardian first rejection')
        return actual_start(thread)

    monkeypatch.setattr(Fixture, 'setup', setup)
    monkeypatch.setattr(os, 'open', opening)
    monkeypatch.setattr(asyncio.get_running_loop(), 'add_reader', add)
    monkeypatch.setattr(threading.Thread, 'start', start)
    with pytest.raises((OSError, RuntimeError)):
        await mode_fixture()
    fixture = owned[0]
    assert fixture.counts['attempt'] == 0 and fixture.owner._capsule.pid is None
    await fixture.close()  # Exact registered partial owner, before any unlink.
    assert fixture.arrive_fd is None and fixture.permit_fd is None and not fixture.reader_owned
    if fixture.guardian is not None:
        assert fixture.guardian.rejected and not fixture.guardian.entered and not fixture.guardian.joined
    assert await _owned_helper(_cleanup_created, tmp_path)
    assert not _HELPERS and not _GUARDIANS


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['start_rejected', 'start_entered_loss', 'spawn_oserror',
                                   'wait_lost', 'wait_nonterminal'])
async def test_r3_c15_driver_first_start_and_consuming_reap_edges(c15_journal, tmp_path, monkeypatch, fault):
    assert await _owned_helper(_create, tmp_path, 'absent', '', '')
    actual_thread, actual_wait = process._Thread, process._waitpid
    actual_notify = process._notify
    entered = threading.Event()
    waits = 0
    fixture = Fixture(tmp_path, monkeypatch)

    def notify(capsule, code):
        result = actual_notify(capsule, code)
        if code == 1:
            entered.set()
        return result

    def thread(*args, **kwargs):
        result = actual_thread(*args, **kwargs)
        start = result.start

        def starting():
            if fault == 'start_rejected':
                raise RuntimeError('synthetic audited product first rejection')
            start()
            assert entered.wait(10)
            raise MemoryError('synthetic product post-entry publication loss')

        result.start = starting
        return result

    def spawn(*args, **kwargs):
        _event('spawn_oserror_reaction')
        raise OSError('synthetic no returned PID')

    def wait(pid, options):
        nonlocal waits
        waits += 1
        result = actual_wait(pid, options)  # SOLE real consumption, never retried.
        assert result[0] == pid and os.WIFEXITED(result[1])
        fixture.counts['reap'] += 1
        _event('real_reap')
        if fault == 'wait_lost':
            raise OSError('synthetic lost consuming wait report')
        return (0, 0)  # Nonterminal REPORT, not a second syscall.

    if fault.startswith('start_'):
        monkeypatch.setattr(process, '_notify', notify)
        monkeypatch.setattr(process, '_Thread', thread)
    elif fault == 'spawn_oserror':
        monkeypatch.setattr(process, '_spawn', spawn)
    else:
        monkeypatch.setattr(process, '_waitpid', wait)
    fixture.setup(monkeypatch)
    owner = fixture.owner
    try:
        if fault.startswith('wait_'):
            await fixture.start()
        else:
            with pytest.raises(commit.ModeCommitError):
                await fixture.start()
        await owner.wait_stopped()
        assert owner._fenced and owner.status()[0] and owner.status()[1] is not None
        if fault == 'start_rejected':
            assert not owner._known_started and not owner._joined and not owner._capsule.entered
            assert not owner._capsule.go and not owner._capsule.spawn_entered
            await asyncio.shield(owner._driver)
            assert owner._driver.done() and owner._done.done()
            assert owner._command_fd is None and owner._output_fd is None and owner._wake_fd is None
        elif fault == 'start_entered_loss':
            assert owner._capsule.entered and owner._joined and not owner._capsule.go
            assert owner._ambiguous and owner.status()[2] and not owner._capsule.spawn_entered
        elif fault == 'spawn_oserror':
            assert owner._capsule.no_pid and owner._joined and not owner._capsule.reaped
            assert owner._exit is process._Exit.UNPROVED and not owner._ack
        else:
            assert waits == 1 and fixture.counts['reap'] == 1
            assert not owner._capsule.reaped and owner._joined
            assert owner._exit is process._Exit.UNPROVED and owner.status()[2] & process._Uncertainty.REAP
    finally:
        await fixture.close()


@pytest.mark.asyncio
async def test_r3_before_entry_memoryerror_native_prohibited_outer_model(tmp_path, c15_journal):
    # Fixed rootless outer harness: inner possible-helper model is deliberately
    # UNPROVED. Outer normal exit is NOT inner ACK/recovery/clean shutdown.
    source = f'''import os
os.chdir('/')
import asyncio, importlib, types, sys, json
p=types.ModuleType('_c15_r3_model')
p.__path__=[{str(_ROOT / 'custom_components/edge_net')!r}]
sys.modules[p.__name__]=p
w=importlib.import_module(p.__name__+'.net_storage_commit')
pmod=w._process
journal={str(c15_journal)!r}
def event(name):
    with open(journal,'a') as f:
        f.write(json.dumps({{"event":name}})+'\\n')
class NoNativeThread:
    def __init__(self,*a,**kw): pass
    def start(self):
        event('model_helper_attempt')
        raise MemoryError('synthetic before positive entry')
    def join(self): raise AssertionError('forbidden fabricated join')
def forbidden(*a,**kw): raise AssertionError('forbidden native spawn')
pmod._Thread=NoNativeThread
pmod._spawn=forbidden
async def check():
    owner=w.PrivateModeProcess('/tmp/C15R3-never-opened-model')
    calls=0
    actual=owner._event.wait
    async def wait():
        nonlocal calls
        calls+=1
        return await actual()
    owner._event.wait=wait
    event('model_start_attempt')
    owner.start()
    for _ in range(3):
        barrier=asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(barrier.set_result,None)
        await barrier
    assert owner._ambiguous and owner._fenced and not owner._capsule.go
    assert not owner._capsule.entered and not owner._joined
    assert not owner._done.done() and owner.status()[2]
    assert owner._exit is pmod._Exit.UNPROVED
    assert owner._command_fd is not None  # Retained possible-helper resources.
    before=calls
    barrier=asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(barrier.set_result,None)
    await barrier
    assert calls==before and not owner._driver.done()
    event('model_unproved_retained')
loop=asyncio.new_event_loop()
try:
    loop.run_until_complete(check())
except BaseException:
    os._exit(1)
os._exit(0)  # No cancellation/guessed cleanup of inner possible-helper model.
'''
    script = tmp_path / 'model.py'

    def create():
        fd = os.open(script, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(source)
        return True

    def outer():
        _event('outer_start_attempt')
        _event('outer_native_call')
        pid = os.posix_spawn(sys.executable, (sys.executable, '-I', '-B', str(script)), {},
                             file_actions=((os.POSIX_SPAWN_OPEN, 0, '/dev/null', os.O_RDONLY, 0),
                                           (os.POSIX_SPAWN_OPEN, 1, '/dev/null', os.O_WRONLY, 0),
                                           (os.POSIX_SPAWN_OPEN, 2, '/dev/null', os.O_WRONLY, 0),
                                           (os.POSIX_SPAWN_CLOSEFROM, 3)))
        _event('outer_returned_pid')
        pidfd = os.pidfd_open(pid)  # Stable owned PID before sole consuming wait.
        _event('outer_pidfd_acquired')
        result = os.waitpid(pid, 0)
        _event('outer_real_reap')
        os.close(pidfd)
        _event('outer_pidfd_closed')
        return result[0] == pid and os.WIFEXITED(result[1]) and os.WEXITSTATUS(result[1]) == 0

    assert await _owned_helper(create)
    helper = _Helper(outer, role='outer')
    helper.start()
    assert await helper.wait() and helper.joined
    events = [json.loads(row)['event'] for row in c15_journal.read_text().splitlines()]
    assert events.count('model_unproved_retained') == 1
    assert events.count('outer_real_reap') == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('endpoint', ['reader', 'writer'])
async def test_r3_control_deregistration_failure_retains_known_fd_until_new_drive(
        mode_fixture, monkeypatch, endpoint):
    fixture = await mode_fixture(phase='preparation' if endpoint == 'reader' else '')
    owner = fixture.owner
    loop = asyncio.get_running_loop()
    actual_read, actual_write = os.read, os.write
    actual_remove_reader, actual_remove_writer = loop.remove_reader, loop.remove_writer
    actual_add = loop.add_writer
    read_failed = remove_failed = False
    custody = []

    def read(fd, size):
        nonlocal read_failed
        if endpoint == 'reader' and fd == owner._output_fd and not read_failed:
            read_failed = True
            raise OSError('synthetic reader loss')
        return actual_read(fd, size)

    def write(fd, data):
        if endpoint == 'writer' and fd == owner._command_fd and data.startswith(b'["MODE"'):
            return actual_write(fd, data[:5])
        return actual_write(fd, data)

    def add(fd, callback):
        actual_add(fd, callback)
        raise RuntimeError('synthetic post-writer registration')

    def remove_reader(fd):
        nonlocal remove_failed
        if endpoint == 'reader' and fd == owner._output_fd and not remove_failed:
            remove_failed = True
            custody.append(owner._output_registered and owner._output_fd is not None)
            raise RuntimeError('synthetic reader deregistration')
        return actual_remove_reader(fd)

    def remove_writer(fd):
        nonlocal remove_failed
        if endpoint == 'writer' and fd == owner._command_fd and not remove_failed:
            remove_failed = True
            custody.append(owner._writer_registered and owner._command_fd is not None)
            raise RuntimeError('synthetic writer deregistration')
        return actual_remove_writer(fd)

    monkeypatch.setattr(loop, 'remove_reader', remove_reader)
    monkeypatch.setattr(loop, 'remove_writer', remove_writer)
    if endpoint == 'writer':
        monkeypatch.setattr(os, 'write', write)
        monkeypatch.setattr(loop, 'add_writer', add)
    job = owner.submit_mode('chosen', 'action')
    if endpoint == 'reader':
        await fixture.held()
        monkeypatch.setattr(os, 'read', read)
        fixture.release()
    with pytest.raises(commit.ModeCommitError):
        await owner.wait_job(job)
    await owner.wait_stopped()
    assert custody == [True] and remove_failed
    assert not owner._output_registered and not owner._writer_registered
    assert owner._command_fd is None and owner._output_fd is None
    assert owner._capsule.reaped and owner._joined and not owner._ack
    assert owner.status()[2] & process._Uncertainty.CONTROL_CLOSE


async def _r4_barriers():
    for _ in range(3):
        barrier = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(barrier.set_result, None)
        await barrier


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['creator', 'inspection', 'guardian'])
async def test_r4_queued_producer_cannot_retry_external_failed_join(
        mode_fixture, monkeypatch, tmp_path, kind):
    loop = asyncio.get_running_loop()
    actual_notify, actual_join = loop.call_soon_threadsafe, threading.Thread.join
    actual_create, actual_owned = _create, _owned_helper
    entered, queued, failed = asyncio.Event(), asyncio.Event(), asyncio.Event()
    release = threading.Event()
    held = []
    selected = None
    calls = 0
    allow = False
    cleanup_entered = False

    def notify(callback, *args, **kwargs):
        if getattr(callback, '__self__', None) is selected and selected is not None:
            # Actual producer queues this wrapper BEFORE external failure;
            # controlled dispatch holds ONLY its bound rootless callback.
            def dispatch():
                held.append((callback, args, kwargs))
                queued.set()
            return actual_notify(dispatch, context=contextvars.Context())
        return actual_notify(callback, *args, **kwargs)

    def join(thread, *args, **kwargs):
        nonlocal calls
        if selected is not None and thread is selected.thread:
            calls += 1
            if not allow:
                failed.set()
                raise RuntimeError('synthetic exact helper join')
        return actual_join(thread, *args, **kwargs)

    async def owned(function, *args):
        nonlocal cleanup_entered
        if function is _cleanup_created or function.__name__ == 'finish':
            cleanup_entered = True
        return await actual_owned(function, *args)

    def creator(*args):
        result = actual_create(*args)
        actual_notify(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return result

    def inspection(directory):
        result = _inspect(directory, 'absent')
        actual_notify(entered.set, context=contextvars.Context())
        assert release.wait(10)
        return result

    monkeypatch.setattr(loop, 'call_soon_threadsafe', notify)
    monkeypatch.setattr(threading.Thread, 'join', join)
    monkeypatch.setattr(sys.modules[__name__], '_owned_helper', owned)
    if kind == 'creator':
        monkeypatch.setattr(sys.modules[__name__], '_create', creator)
        observer = asyncio.create_task(mode_fixture())
        await entered.wait()
        selected = next(iter(_HELPERS))
        release.set()
    else:
        fixture = await mode_fixture()
        if kind == 'inspection':
            observer = asyncio.create_task(owned(inspection, fixture.directory))
            await entered.wait()
            selected = next(iter(_HELPERS))
            release.set()
        else:
            await fixture.owner.wait_stopped()  # Actual product reap/join FIRST.
            selected = fixture.guardian
            fixture.finished.set()
    await queued.wait()
    assert selected.completed and held and not selected.joined
    exact = selected.thread
    if kind == 'guardian':
        observer = asyncio.create_task(fixture.close())  # Real teardown drive.
    else:
        observer.cancel()  # Actual cancellation drives first failed join.
    await failed.wait()
    try:
        assert calls == 1 and not selected.settled.done()
        callback, args, kwargs = held.pop()
        loop.call_soon(callback, *args, **kwargs)  # OLD queued normal producer.
        await _r4_barriers()
        assert calls == 1  # Meaningful R3 class-body RED, not missing feature.
        assert selected.thread is exact and selected in selected.registry
        assert not selected.joined and not selected.settled.done() and not observer.done()
        assert not cleanup_entered
        assert await actual_owned(lambda: (tmp_path / 'edge_rules_net').exists())
        selected.drive()  # NEW explicit request, ONE more failed attempt.
        assert calls == 2 and not selected.joined and selected in selected.registry
        await _r4_barriers()
        assert calls == 2 and not observer.done() and not cleanup_entered
    finally:
        # Narrow baseline RED cleanup AFTER observation, never old recovery proof.
        allow = True
        selected.drive()
        results = await asyncio.gather(observer, return_exceptions=True)
    assert calls == 3 and selected.thread is exact and selected.joined
    assert selected not in selected.registry and selected.settled.done()
    if kind == 'guardian':
        assert results == [None] and fixture.closed and cleanup_entered
    else:
        assert isinstance(results[0], asyncio.CancelledError)
        if kind == 'creator':
            assert cleanup_entered
            assert await actual_owned(lambda: not (tmp_path / 'edge_rules_net').exists())


@pytest.mark.asyncio
@pytest.mark.parametrize('when', ['before', 'after'])
async def test_r4_normal_writer_drain_retains_exact_registration(mode_fixture, monkeypatch, when):
    fixture = await mode_fixture()
    owner = fixture.owner
    loop = asyncio.get_running_loop()
    actual_write, actual_remove, actual_close = os.write, loop.remove_writer, process._close
    fd = owner._command_fd
    failed, removed = asyncio.Event(), asyncio.Event()
    custody, close_order = [], []
    calls = 0

    def write(target, body):
        if target == fd and body.startswith(b'["MODE"'):
            return actual_write(target, body[:5])
        return actual_write(target, body)

    def remove(target):
        nonlocal calls
        if target == fd:
            calls += 1
            if calls == 1:
                custody.append(owner._writer_registered and owner._command_fd == fd
                               and not owner._outgoing)
                if when == 'after':
                    actual_remove(target)  # Safe RED: no stale selector on close.
                failed.set()
                raise RuntimeError('synthetic normal drain removal')
            result = actual_remove(target)
            removed.set()
            return result
        return actual_remove(target)

    def close(target):
        if target == fd:
            close_order.append(removed.is_set() and not owner._writer_registered)
        return actual_close(target)

    monkeypatch.setattr(os, 'write', write)
    monkeypatch.setattr(loop, 'remove_writer', remove)
    monkeypatch.setattr(process, '_close', close)
    job = owner.submit_mode('chosen', 'action')
    assert owner._writer_registered and owner._outgoing
    await failed.wait()
    try:
        assert custody == [True]  # R3 cleared bit BEFORE public remove.
        assert owner._writer_registered and owner._command_fd == fd
        assert calls == 1 and not close_order and not owner._done.done()
    finally:
        owner.stop()  # Fresh same-lifetime recovery, also AFTER removal.
    with pytest.raises(RuntimeError):
        await owner.wait_job(job)
    await owner.wait_stopped()
    assert calls == 2 and close_order == [True] and removed.is_set()
    assert owner._command_fd is None and not owner._writer_registered
    assert owner._capsule.reaped and owner._joined and owner.status()[2]
    assert not job.finalized and not owner._ack


@pytest.mark.asyncio
@pytest.mark.parametrize('when', ['before', 'after'])
@pytest.mark.parametrize('route', ['eof', 'final'])
async def test_r4_wake_eof_release_retains_exact_registration(mode_fixture, monkeypatch, when, route):
    fixture = await mode_fixture()
    owner, loop = fixture.owner, asyncio.get_running_loop()
    fd = owner._wake_fd
    actual_remove, actual_close, actual_read = loop.remove_reader, process._close, process._read
    failed = asyncio.Event()
    custody, close_order = [], []
    calls = 0
    eof = in_wake = False

    def read(target, size):
        nonlocal eof
        result = actual_read(target, size)
        if target == fd and result == b'':
            eof = True
        return result

    def remove(target):
        nonlocal calls
        if target == fd:
            calls += 1
            if calls == 1:
                custody.append(owner._wake_registered and owner._wake_fd == fd
                               and (eof if route == 'eof' else not in_wake))
                if when == 'after':
                    actual_remove(target)
                failed.set()
                raise RuntimeError('synthetic wake EOF removal')
        return actual_remove(target)

    def close(target):
        if target == fd:
            close_order.append(calls >= 2 and not owner._wake_registered)
        return actual_close(target)

    monkeypatch.setattr(loop, 'remove_reader', remove)
    monkeypatch.setattr(process, '_close', close)
    monkeypatch.setattr(process, '_read', read)
    actual_parent, actual_wake = owner._close_parent, owner._wake
    def parent(slot, registration=None):
        # Hold only the complementary release path: real EOF versus final drive.
        if slot == '_wake_fd' and ((route == 'eof' and not eof)
                                  or (route == 'final' and in_wake)):
            return
        return actual_parent(slot, registration)
    def wake():
        nonlocal in_wake
        in_wake = True
        try:
            actual_wake()
        finally:
            in_wake = False
    monkeypatch.setattr(owner, '_close_parent', parent)
    loop.add_reader(fd, wake)  # Same known FD, actual public read/EOF path.
    owner.stop()
    await failed.wait()
    try:
        assert custody == [True]
        assert owner._wake_registered and owner._wake_fd == fd
        assert not owner._done.done() and calls == 1 and not close_order
    finally:
        owner.stop()
    await owner.wait_stopped()
    assert calls == 2 and close_order == [True]
    assert owner._capsule.reaped and owner._joined and owner._ack
    assert owner._wake_fd is None and not owner._wake_registered and owner.status()[2]


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['prestart_output', 'prestart_wake', 'absent_output',
                                  'absent_wake', 'reject_output', 'reject_wake',
                                  'absent_before_output', 'absent_before_wake'])
async def test_r4_unstarted_refusal_retains_controls_without_impossible_helper(c15_journal, monkeypatch, case):
    loop = asyncio.get_running_loop()
    owner = commit.PrivateModeProcess('/tmp/C15R4-native-prohibited-unstarted')
    target_slot = '_output_fd' if case.endswith('output') else '_wake_fd'
    bit = '_output_registered' if case.endswith('output') else '_wake_registered'
    actual_remove, actual_create = loop.remove_reader, loop.create_task
    actual_thread, actual_close = process._Thread, process._close
    calls = 0
    snapshot, closed = [], []
    fd = None

    def forbidden(*args, **kwargs):
        raise AssertionError('native prohibited in positive no-helper control')

    def create(coroutine, *args, **kwargs):
        if coroutine.cr_code is commit.PrivateModeProcess._drive.__code__:
            raise RuntimeError('synthetic driver construction refusal')
        return actual_create(coroutine, *args, **kwargs)

    def thread(*args, **kwargs):
        result = actual_thread(*args, **kwargs)
        def start():
            _event('product_helper_attempt')
            _event('product_helper_rejected')
            raise RuntimeError('synthetic audited first rejection')
        result.start = start
        return result

    def remove(target):
        nonlocal calls, fd
        if target == getattr(owner, target_slot):
            calls += 1
            if calls == 1:
                fd = target
                snapshot.append(getattr(owner, bit) and target is not None)
                # Baseline uses ONLY the safe post-removal variants. GREEN
                # additionally retains live registration BEFORE removal fails.
                if 'before' not in case:
                    actual_remove(target)
                raise RuntimeError('synthetic unstarted deregistration')
        return actual_remove(target)

    def close(target):
        if fd is not None and target == fd:
            closed.append(calls >= 2 and not getattr(owner, bit))
        return actual_close(target)

    monkeypatch.setattr(process, '_spawn', forbidden)
    monkeypatch.setattr(loop, 'remove_reader', remove)
    monkeypatch.setattr(process, '_close', close)
    if case.startswith('prestart'):
        _event('model_start_attempt')
        # Positive no-helper pre-start registration model: actual owned pipes
        # and public selectors; no Root/alternate protocol/fake join or reap.
        for slot, spare, registration, callback in [
                ('_output_fd', '_command_spare', '_output_registered', owner._receive),
                ('_wake_fd', '_wake_spare', '_wake_registered', owner._wake)]:
            owner._new_pipe(slot, spare, owner)
            os.set_blocking(getattr(owner, slot), False)
            setattr(owner, registration, True)
            loop.add_reader(getattr(owner, slot), callback)
        owner.stop()
    else:
        _event('start_attempt')
        if case.startswith('absent'):
            monkeypatch.setattr(loop, 'create_task', create)
        else:
            monkeypatch.setattr(process, '_Thread', thread)
        owner.start()
    try:
        assert snapshot == [True]  # Old inherited close clears bit BEFORE call.
        assert calls == 1 and getattr(owner, bit) and getattr(owner, target_slot) == fd
        assert not closed and not owner._done.done() and not owner._prepared.done()
        assert not owner._known_started and not owner._joined and not owner._capsule.entered
        assert not owner._capsule.spawn_entered and not owner._ack and not owner._capsule.reaped
        if case.startswith('absent'):
            assert owner._driver is None
    finally:
        owner.stop()  # NEW same-lifetime recovery even with absent driver.
    await owner.wait_stopped()
    if owner._driver is not None:
        await asyncio.shield(owner._driver)
    assert calls == 2 and closed == [True]
    assert owner._done.done() and owner._prepared.done() and not owner._controls_pending()
    assert owner._exit is process._Exit.NO_START and not owner._joined and not owner._ack
    assert owner._capsule.pid is None and not owner._known_started and owner.status()[2]


@pytest.mark.asyncio
async def test_r4_final_output_release_retains_without_internal_self_wake(mode_fixture, monkeypatch):
    fixture = await mode_fixture()
    owner, loop = fixture.owner, asyncio.get_running_loop()
    fd = owner._output_fd
    actual_read, actual_receive = os.read, owner._receive
    actual_remove, actual_wait = loop.remove_reader, owner._event.wait
    failed = asyncio.Event()
    final = False
    calls = waits = 0
    custody = []

    def read(target, size):
        result = actual_read(target, size)
        if target == fd and result == b'' and not final:
            raise BlockingIOError('held public EOF until actual final drain')
        return result

    def receive(*, readiness=True):
        nonlocal final
        final = not readiness
        try:
            return actual_receive(readiness=readiness)
        finally:
            final = False

    def reader():
        if not failed.is_set():
            actual_receive()  # Finite readiness hold after the observed failure.

    def remove(target):
        nonlocal calls
        if target == fd:
            calls += 1
            if calls == 1:
                custody.append(owner._output_registered and owner._output_fd == fd and final)
                failed.set()
                raise RuntimeError('synthetic final output removal before effect')
        return actual_remove(target)

    async def wait():
        nonlocal waits
        waits += 1
        return await actual_wait()

    monkeypatch.setattr(os, 'read', read)
    monkeypatch.setattr(owner, '_receive', receive)
    monkeypatch.setattr(loop, 'remove_reader', remove)
    monkeypatch.setattr(owner._event, 'wait', wait)
    loop.add_reader(fd, reader)
    owner.stop()
    await failed.wait()
    try:
        assert custody == [True] and calls == 1
        assert owner._output_registered and owner._output_fd == fd and not owner._done.done()
        assert owner._capsule.reaped and owner._joined
        before = waits
        await _r4_barriers()
        assert waits == before and calls == 1 and not owner._done.done()
    finally:
        owner.stop()  # New external recovery, no internal receive-generated wake.
    await owner.wait_stopped()
    assert calls == 2 and not owner._output_registered and owner._output_fd is None
    assert owner._ack and owner._capsule.reaped and owner._joined and owner.status()[2]
