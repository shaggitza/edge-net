"""C12 actual-callable private synthetic tests, no production paths or wiring.

Containment plan (established BEFORE exec): module-owned spawn reference wrapper
opens a stable pidfd immediately after the real spawn returns, before handing PID
to the sole product helper/reaper. Each exact pidfd is preowned by this guardian.
Finite watchdog is FAILED-TEST containment only, never normal completion proof.
It may signal only that stable own fixture identity, never raw/reusable PIDs.
Normal helpers remain sole waiters. Fixtures unlink only after actual reap/join;
unproved cleanup preserves the exact fixture for its custodian. No raw child
stderr, root/crypto/fixture bytes/hashes or traceback locals in diagnostics.

Method instrumentation on real admitted FileIO is NOT a native failure. Injected
raises, actual OS refusals and post-consuming lost results are separately named.
No historical .runtime imports, testhooks or disconnected admission models.
"""

import ast
import asyncio
import contextvars
import importlib.util
import io
import json
import os
import signal
import stat
import sys
import threading
import types
from pathlib import Path

import pytest

INTEGRATION = Path(__file__).resolve().parents[1] / "custom_components/edge_net"
SOURCE = INTEGRATION / "net_storage_process.py"
# Coordinator inherits the project test cwd; use the same exact source path.
spec = importlib.util.spec_from_file_location("_c12_actual_process", SOURCE)
process = importlib.util.module_from_spec(spec)
spec.loader.exec_module(process)
S, R, U = process._State, process._Reason, process._Uncertainty
REF, EXIT = process._References, process._Exit


class _Guardian:
    """Exact stable identity containment; never a product competing waiter."""

    def __init__(self, force=True):
        self.force = force
        self.lock = threading.Lock()
        self.handles = []
        self.endpoints = []
        self.contained = False
        self.registration_failed = False
        self.timer = threading.Timer(30, self.contain)
        self.timer.daemon = True
        self.timer.start()

    def contain(self):
        with self.lock:
            self.contained = True
            if self.force:
                for fd in self.handles:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            # Outer coordinator guardian is alarm-only: killing a coordinator
            # could destroy its sole child waiter. Its inner stable-pidfd guardian
            # contains the worker; the coordinator must reap/join before exiting.

    def spawn(self, *args, **kwargs):
        pid = os.posix_spawn(*args, **kwargs)
        # No product reaper can run before we return this PID to the helper.
        try:
            fd = os.pidfd_open(pid)
        except BaseException:  # noqa: BLE001 - preserve exact PID for helper drain
            self.registration_failed = True
            # Preserve the returned exact PID publication to its sole helper.
            # Fail at teardown; no fault/kill using an unregistered identity.
            return pid
        with self.lock:
            self.handles.append(fd)
        return pid

    def close(self):
        self.timer.cancel()
        self.timer.join(5)
        assert not self.timer.is_alive(), "test_guardian_join_unproved"
        proved = all((p._joined or not p._known_started) and p._done.done()
                     and (not p._capsule.spawn_entered or p._capsule.reaped
                          or p._capsule.no_pid)
                     for p in self.endpoints)
        with self.lock:
            for fd in self.handles:
                os.close(fd)
            self.handles.clear()
        assert proved, "fixture_custody_preserved_unproved_drain"
        assert not self.registration_failed, "guardian_registration_failed"
        assert not self.contained, "failed_test_containment_used"


@pytest.fixture
def custody(monkeypatch):
    guardian = _Guardian()
    monkeypatch.setattr(process, "_spawn", guardian.spawn)
    yield guardian
    guardian.close()


@pytest.fixture
def storage(tmp_path):
    # Synthetic crypto belongs only to setup, never to the product fallback.
    reader, _, legacy = process._accepted()
    data = {"schema": 3, "anchor": legacy.model.Anchor().pem().decode(), "epoch": 0,
            "bundle": "", "nodes": {}, "rules": {}, "leaving": {}, "members": {}, "modes": {}}
    value = {"version": 2, "minor_version": 1, "key": "edge_rules_net", "data": data,
             "synthetic_unknown": {"preserved": [None, 3, "fixed"]}}
    path = tmp_path / "edge_rules_net"
    created = []

    def put(kind="representable"):
        if kind == "blocked":
            data.pop("members", None)
            data.pop("modes", None)
        raw = b"{" if kind == "refusal" else json.dumps(value).encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created.append(path)
        with io.FileIO(fd, "wb", closefd=True) as output:
            output.write(raw)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        return value

    yield str(tmp_path), path, put, reader
    # Exec tests register their drain on this fixture's tracked endpoint list.
    endpoints = getattr(put, "endpoints", [])
    if getattr(put, "coordinator_custody_unproved", False):
        pytest.fail("fixture_preserved_coordinator_custody_unproved", pytrace=False)
    if not all(p._done.done() and (p._joined or not p._known_started)
               and (not p._capsule.spawn_entered or p._capsule.reaped or p._capsule.no_pid)
               for p in endpoints):
        pytest.fail("fixture_preserved_unproved_drain", pytrace=False)
    for entry in created:
        entry.unlink()


def endpoint(storage, custody):
    p = process._ReadOnlyLoadProcess(storage[0])
    custody.endpoints.append(p)
    storage[2].endpoints = custody.endpoints
    return p


@pytest.mark.parametrize("value", [None, 1, True, b"/fixed", "", "relative", "/bad\0path",
                                    Path("/fixed")], ids=[f"domain-{n}" for n in range(8)])
async def test_c11_01_invalid_lexical_domain(value):
    with pytest.raises(ValueError):
        process._ReadOnlyLoadProcess(value)


async def test_c11_01_subclass_untouched_and_new_stop():
    class Hostile(str):
        def __eq__(self, other):
            raise AssertionError("hostile_equality")

    with pytest.raises(ValueError):
        process._ReadOnlyLoadProcess(Hostile("/fixed"))
    p = process._ReadOnlyLoadProcess("/invented-unused")
    assert (await p.wait()).state is S.NEW
    assert len(p.observe()) == 7
    p.stop()
    p.start()
    result = await p.wait_stopped()
    assert result.state is S.STOPPED and result.exit is EXIT.NO_START
    assert result.references is REF.NOT_ACQUIRED
    assert p._thread is None and p._driver is None
    with pytest.raises(AttributeError):
        result.flags = 7


@pytest.mark.parametrize("kind", ["representable", "blocked", "refusal"], ids=["original", "missing", "refusal"])
async def test_c11_05_19_true_fixed_exec_original_c06(storage, custody, kind):
    storage[2](kind)
    p = endpoint(storage, custody)
    oldcwd = os.getcwd()
    p.start()
    thread, driver = p._thread, p._driver
    p.start()
    observed = await p.wait()
    assert p._thread is thread and p._driver is driver and not thread.daemon
    assert os.getcwd() == oldcwd
    if kind == "representable":
        assert observed.state is S.LOADED_REPRESENTABLE and observed.flags == 1
    elif kind == "blocked":
        assert observed.state is S.LOADED_BLOCKED
        assert observed.flags == 3 and observed.missing_defaults == 3
    else:
        assert observed.state is S.REFUSED and observed.reason is R.E_JSON
    assert observed.references is REF.PENDING and observed.exit is EXIT.PENDING
    p.stop()  # before gathering any dependents
    assert p.observe().flags == 0
    final = await p.wait_stopped()
    await driver
    assert final.state is S.STOPPED and final.references is REF.ACK
    assert final.exit is EXIT.REAPED and final.uncertainty == 0
    assert p._ack and p._eof and p._capsule.reaped and p._capsule.finished and p._joined
    assert p._command_fd is p._output_fd is p._wake_fd is None
    p.start()
    assert p._thread is thread


async def test_c11_02_empty_context_actual_helper(storage, custody, monkeypatch):
    storage[2]()
    marker = contextvars.ContextVar("c12_synthetic_marker", default=False)
    marker.set(True)
    seen = []
    original = process._spawn

    def spawn(*args, **kwargs):
        seen.append(marker.get())
        assert args[0].startswith("/") and args[1][1:3] == ("-I", "-B")
        assert args[2] == {} and args[1][3] == str(SOURCE)
        return original(*args, **kwargs)

    monkeypatch.setattr(process, "_spawn", spawn)
    p = endpoint(storage, custody)
    p.start()
    await p.wait()
    await p.wait_stopped()
    assert seen == [False]


@pytest.mark.parametrize("pipe_number", [1, 2, 3], ids=["pipe-first", "pipe-second", "pipe-third"])
async def test_c11_03_preparation_partial_real_fds(storage, monkeypatch, pipe_number):
    real = process._pipe2
    returned, closed = [], []
    calls = 0

    def pipe(flags):
        nonlocal calls
        calls += 1
        if calls == pipe_number:
            raise OSError("synthetic_precall")
        result = real(flags)
        returned.extend(result)
        return result

    def close(fd):
        closed.append(fd)
        os.close(fd)

    monkeypatch.setattr(process, "_pipe2", pipe)
    monkeypatch.setattr(process, "_close", close)
    p = process._ReadOnlyLoadProcess(storage[0])
    p.start()
    observed = await p.wait_stopped()
    assert observed.exit is EXIT.NO_START and observed.references is REF.NOT_ACQUIRED
    assert p._thread is None
    assert all(closed.count(fd) == 1 for fd in returned)


async def test_c11_03_independent_close_after_consuming_raise(storage, monkeypatch):
    returned, closed = [], []
    real_pipe = process._pipe2

    # Refuse the third call BEFORE return: all returned FDs stay product-owned.
    count = 0

    def known_pipe(flags):
        nonlocal count
        count += 1
        if count == 3:
            raise OSError("precall")
        result = real_pipe(flags)
        returned.extend(result)
        return result

    def close(fd):
        closed.append(fd)
        os.close(fd)
        if len(closed) == 1:
            raise OSError("post_consuming_close_model")

    monkeypatch.setattr(process, "_pipe2", known_pipe)
    monkeypatch.setattr(process, "_close", close)
    p = process._ReadOnlyLoadProcess(storage[0])
    p.start()
    final = await p.wait_stopped()
    assert all(closed.count(fd) == 1 for fd in returned)
    assert final.uncertainty & U.CONTROL_CLOSE


@pytest.mark.parametrize("kind", ["missing", "symlink", "wrongtype", "offset", "blocking"],
                         ids=["missing", "final-link", "regular-gate", "offset-gate", "blocking-gate"])
def test_t03_actual_acquisition_gates(storage, monkeypatch, kind):
    directory, path, put, _ = storage
    target = path.with_name("invented-target")
    if kind == "symlink":
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with io.FileIO(fd, "wb", closefd=True) as output:
            output.write(b"{}")
        path.symlink_to(target)
    elif kind != "missing":
        put()
    if kind == "wrongtype":
        monkeypatch.setattr(process, "_fstat", lambda fd: types.SimpleNamespace(st_mode=stat.S_IFIFO))
    elif kind == "offset":
        monkeypatch.setattr(process, "_lseek", lambda *args: 1)
    elif kind == "blocking":
        monkeypatch.setattr(process, "_get_blocking", lambda fd: False)
    try:
        value, reason, clean = process._acquire_existing_file(directory)
        assert value is None and clean
        expected = {"missing": R.ACQ_OPEN, "symlink": R.ACQ_OPEN,
                    "wrongtype": R.ACQ_NOT_REGULAR, "offset": R.ACQ_OFFSET,
                    "blocking": R.ACQ_BLOCKING}[kind]
        assert reason is expected
    finally:
        if kind == "symlink":
            path.unlink()
            target.unlink()


@pytest.mark.parametrize("site", ["directory", "data", "inspect", "blocking", "offset", "wrap", "dirclose"],
                         ids=[f"acquire-{n}" for n in range(7)])
def test_t04_partial_acquisition_once_ledger(storage, monkeypatch, site):
    directory, _, put, _ = storage
    put()
    opened, closed, adopted = [], [], []
    real_open, real_close = process._open, process._close
    calls = 0

    def opening(*args, **kwargs):
        nonlocal calls
        calls += 1
        if (site == "directory" and calls == 1) or (site == "data" and calls == 2):
            raise OSError("precall_open")
        fd = real_open(*args, **kwargs)
        opened.append(fd)
        return fd

    def closing(fd):
        closed.append(fd)
        real_close(fd)
        if site == "dirclose" and fd == opened[0]:
            raise OSError("post_consuming_close")

    def fail(*args, **kwargs):
        raise OSError("precall_gate")

    monkeypatch.setattr(process, "_open", opening)
    monkeypatch.setattr(process, "_close", closing)
    if site in ("inspect", "blocking", "offset"):
        monkeypatch.setattr(process, {"inspect": "_fstat", "blocking": "_set_blocking",
                                     "offset": "_lseek"}[site], fail)
    if site == "wrap":
        # Pre-call constructor raise cannot prove native constructor adoption.
        # The test guardian knows this particular injected call never adopted it.
        def wrap(fd, *args, **kwargs):
            adopted.append(fd)
            raise OSError("synthetic_unproved_adoption")
        monkeypatch.setattr(process, "_FileIO", wrap)
    try:
        value, reason, clean = process._acquire_existing_file(directory)
        assert value is None
        assert len(closed) == len(set(closed))
        if site == "wrap":
            assert reason is R.ACQ_WRAP_UNPROVED and not clean
            assert adopted[0] not in closed
        elif site == "dirclose":
            assert reason is R.ACQ_CLEANUP_UNPROVED and not clean
        else:
            assert clean
            assert all(fd in closed for fd in opened)
    finally:
        for fd in adopted:
            os.close(fd)  # test-known pre-call refusal ONLY, not product retry


@pytest.mark.parametrize("kind", ["representable", "blocked"], ids=["original-full", "original-blocked"])
def test_t05_original_full_envelope_and_once_c06(storage, monkeypatch, kind):
    directory, _, put, reader = storage
    original = put(kind)
    read = reader._read_existing_legacy
    seen = []

    def consume(handle):
        assert type(handle) is io.FileIO and handle.closefd and handle.mode == "rb"
        assert handle.tell() == 0 and os.get_blocking(handle.fileno())
        result = read(handle)
        assert handle.closed
        seen.append(result)
        return result

    monkeypatch.setattr(reader, "_read_existing_legacy", consume)
    result, reason, clean = process._acquire_existing_file(directory)
    assert result is seen[0] and len(seen) == 1 and reason is R.NONE and clean
    assert result.envelope == original
    assert result.validation.flags == (1 if kind == "representable" else 3)
    if kind == "blocked":
        assert "members" not in result.envelope["data"] and "modes" not in result.envelope["data"]


def expected_pairs():
    reader, codec, legacy = process._accepted()
    return [(reader._ExistingFileReadError, pair, 3 + n) for n, pair in enumerate([
        ("input", "bad_file_type"), ("input", "unsupported_ownership"),
        ("input", "closed_file"), ("input", "unsupported_mode"),
        ("input", "unsupported_file"), ("input", "noninitial_file"),
        ("io", "inspect_failed"), ("io", "read_failed"), ("io", "close_failed")])] + [
        (codec.EnvelopeDecodeError, (pair,), 12 + n) for n, pair in enumerate([
            "bad_input", "invalid_json", "invalid_envelope", "invalid_payload"])] + [
        (legacy.LegacyValidationError, pair, 16 + n) for n, pair in enumerate([
            ("shape", "bad_input"), ("shape", "invalid_shape"),
            ("crypto", "invalid_crypto"), ("binding", "inconsistent_bundle")])]


@pytest.mark.parametrize("index", range(17), ids=[f"expected-{n:02}" for n in range(17)])
def test_t06_actual_17_identity_pairs(index):
    kind, args, code = expected_pairs()[index]
    assert process._recognize_selected(kind(*args)) == code


@pytest.mark.parametrize("index", range(17), ids=[f"hostile-{n:02}" for n in range(17)])
def test_t06_actual_17_hostile_and_subclass_guards(index):
    kind, args, _ = expected_pairs()[index]

    class Hostile:
        def __eq__(self, other):
            raise AssertionError("equality_touched")

        def __hash__(self):
            raise AssertionError("hash_touched")

    class Text(str):
        def __eq__(self, other):
            raise AssertionError("subclass_equality_touched")

    class Meta(type):
        def __eq__(cls, other):
            raise AssertionError("metaclass_equality_touched")

        def __hash__(cls):
            raise AssertionError("metaclass_hash_touched")

    class Sub(kind, metaclass=Meta):
        pass

    for error in (kind(Hostile()), kind(Text(args[0])), kind(*args, "extra"),
                  kind(True), Sub(*args), RuntimeError(Hostile())):
        assert process._recognize_selected(error) is R.UNEXPECTED


@pytest.mark.parametrize("kind,reason", [(MemoryError, R.RESOURCE), (RecursionError, R.RESOURCE),
    (OverflowError, R.RESOURCE), (KeyboardInterrupt, R.INTERRUPT), (SystemExit, R.EXIT_REQUEST),
    (BaseException, R.DIRECT_BASE), (RuntimeError, R.UNEXPECTED)], ids=[f"fatal-{n}" for n in range(7)])
def test_t06_fatal_exact(kind, reason):
    assert process._recognize_selected(kind()) is reason


@pytest.mark.parametrize("secondary", [MemoryError, KeyboardInterrupt, SystemExit], ids=["resource", "interrupt", "exit"])
def test_t07_original_c06_actual_admitted_method_primary_identity(storage, monkeypatch, secondary):
    _, path, put, reader = storage
    put()
    handle = io.FileIO(path, "rb")
    primary, losing = RuntimeError("synthetic_primary"), secondary("synthetic_secondary")
    closes = []
    real_close = handle.close

    def readall():
        raise primary

    def close():
        closes.append(1)
        real_close()
        raise losing

    monkeypatch.setattr(handle, "readall", readall)
    monkeypatch.setattr(handle, "close", close)
    try:
        with pytest.raises(BaseException) as caught:
            reader._read_existing_legacy(handle)
        assert caught.value is primary and closes == [1] and handle.closed
        assert primary.__context__ is None
        assert process._recognize_selected(caught.value) is R.UNEXPECTED
    finally:
        process._clear_error(primary)
        process._clear_error(losing)


async def test_c11_08_10_11_14_returned_pid_wait_outside_lock(storage, custody, monkeypatch):
    storage[2]()
    p = endpoint(storage, custody)
    staged = threading.Event()
    allow_notify = threading.Event()
    wait_called = threading.Event()
    real_notify, real_wait = process._notify, process._waitpid
    loop = asyncio.get_running_loop()
    bound = loop.create_future()
    ready = loop.create_future()
    entered_wait = loop.create_future()
    calls = []
    actual_receive = p._receive

    def receive():
        actual_receive()
        if p._ready and not ready.done():
            ready.set_result(None)

    p._receive = receive

    def notify(c, code):
        if code == 2:
            assert type(c.pid) is int and c.pid > 0 and not c.go
            staged.set()
            loop.call_soon_threadsafe(bound.set_result, None)
            assert allow_notify.wait(20), "finite_barrier_failed"
        return real_notify(c, code)

    def wait(pid, options):
        assert staged.is_set() and options == 0 and pid == p._capsule.pid
        assert p._capsule.lock.acquire(blocking=False)
        p._capsule.lock.release()
        calls.append(pid)
        wait_called.set()
        loop.call_soon_threadsafe(entered_wait.set_result, None)
        return real_wait(pid, options)

    monkeypatch.setattr(process, "_notify", notify)
    monkeypatch.setattr(process, "_waitpid", wait)
    p.start()
    try:
        await bound
        await ready  # actual READY BEFORE withheld BOUND; no scheduling guess
        assert not p._capsule.go and not p._bound
        allow_notify.set()
        await entered_wait
        loaded = await p.wait()
        assert loaded.state is S.LOADED_REPRESENTABLE
        assert wait_called.is_set() and not p._capsule.reaped and not p._joined
        await p.wait_stopped()
        assert calls == [p._capsule.pid] and p._joined and p._capsule.reaped
    finally:
        allow_notify.set()
        await p.wait_stopped()


@pytest.mark.parametrize("mode", ["exact-rejection-model", "after-real-start-runtime", "after-real-start-memory"],
                         ids=["audited-rejection-model", "unsupported-runtime-wrapper", "unsupported-memory-wrapper"])
async def test_c11_09_start_profile_distinct_cases(storage, custody, monkeypatch, mode):
    real_thread = process._Thread
    starts, joins = [], []

    def thread(*args, **kwargs):
        actual = real_thread(*args, **kwargs)
        actual_start, actual_join = actual.start, actual.join

        def start():
            starts.append(1)
            if mode == "exact-rejection-model":
                # Simulates the source/API admitted native rejection; NOT an
                # actual OS capacity exhaustion or actual native partial start.
                raise RuntimeError("injected_before_native_call")
            actual_start()
            if mode == "after-real-start-runtime":
                # Type-identical post-start RuntimeError is OUTSIDE adopted
                # profile. Use unexpected subtype to avoid fake native rejection.
                class Unsupported(RuntimeError):
                    pass
                raise Unsupported("unsupported_publication_loss")
            raise MemoryError("unsupported_publication_loss")

        def join(*args, **kwargs):
            joins.append(1)
            return actual_join(*args, **kwargs)

        actual.start, actual.join = start, join
        return actual

    monkeypatch.setattr(process, "_Thread", thread)
    p = endpoint(storage, custody)
    p.start()
    final = await p.wait_stopped()
    assert starts == [1] and p._capsule.abort and not p._capsule.permit
    assert not p._capsule.spawn_entered
    if mode == "exact-rejection-model":
        assert joins == [] and final.exit is EXIT.NO_START
        assert final.reason is R.UNEXPECTED
    else:
        assert joins == [1] and p._joined
        assert final.uncertainty & U.HELPER and final.uncertainty & U.START


@pytest.mark.parametrize("wake", [1, 2, 3], ids=["entered-loss", "bound-loss", "finished-loss"])
async def test_c11_12_13_notification_loss_emergency_eof(storage, custody, monkeypatch, wake):
    storage[2]()
    p = endpoint(storage, custody)
    real_write = process._write
    command_bytes = []

    def write(fd, data):
        if fd in (p._command_fd, p._capsule.emergency):
            command_bytes.append(bytes(data))
        if fd == p._capsule.wake and data == bytes((wake,)):
            raise OSError("injected_notify_prewrite")
        return real_write(fd, data)

    monkeypatch.setattr(process, "_write", write)
    p.start()
    if wake in (2, 3):
        await p.wait()  # bound failure must actually reach the injected boundary
    final = await p.wait_stopped()
    assert p._joined
    assert p._capsule.emergency is None
    assert len(command_bytes) <= 2 and command_bytes.count(b"\x02") <= 1
    if p._capsule.spawn_entered:
        assert final.exit is EXIT.REAPED
    assert final.uncertainty & U.DELIVERY


async def test_c11_13_lost_claimed_stop_no_retry_eof(storage, custody, monkeypatch):
    storage[2]()
    p = endpoint(storage, custody)
    original = process._write
    stops = []

    def write(fd, data):
        if data == b"\x02" and fd == p._command_fd:
            stops.append(1)
            raise OSError("lost_claimed_stop")
        return original(fd, data)

    monkeypatch.setattr(process, "_write", write)
    p.start()
    await p.wait()
    final = await p.wait_stopped()
    assert stops == [1] and p._capsule.stop
    assert final.exit is EXIT.REAPED and p._joined and final.references is REF.ACK
    assert final.uncertainty & U.DELIVERY


@pytest.mark.parametrize("kind", ["executable", "action"], ids=["actual-os-exec-refusal", "actual-os-action-refusal"])
async def test_c11_15_actual_os_no_pid_refusal(storage, custody, monkeypatch, kind):
    real_spawn = process._spawn

    def spawn(executable, argv, env, **kwargs):
        if kind == "executable":
            executable = storage[0] + "/nonexistent-synthetic-executable"
        else:
            kwargs["file_actions"] = ((os.POSIX_SPAWN_OPEN, 0,
                                       storage[0] + "/nonexistent-synthetic-file", os.O_RDONLY, 0),)
        return real_spawn(executable, argv, env, **kwargs)

    monkeypatch.setattr(process, "_spawn", spawn)
    p = endpoint(storage, custody)
    p.start()
    final = await p.wait()
    assert p._capsule.no_pid and p._joined and p._capsule.pid is None
    assert final.exit is EXIT.UNPROVED and final.references is REF.UNPROVED
    assert final.reason is R.UNKNOWN  # no invented fatal/ACK/product reap


async def test_c11_16_actual_returned_pid_exit127(storage, custody, monkeypatch):
    real_spawn = process._spawn

    def spawn(executable, argv, env, **kwargs):
        # Test-only module reference replacement, NOT product entry selection.
        argv = (executable, "-I", "-B", "-c", "import os; os._exit(127)")
        return real_spawn(executable, argv, env, **kwargs)

    monkeypatch.setattr(process, "_spawn", spawn)
    p = endpoint(storage, custody)
    p.start()
    final = await p.wait()
    assert final.exit is EXIT.REAPED and final.references is REF.UNPROVED
    assert final.reason is R.UNKNOWN and p._joined and not p._ack


@pytest.mark.parametrize("mode", ["lost-result", "wrong-pid", "nonterminal"],
                         ids=["post-consuming-lost-tuple", "post-consuming-wrong-pid", "post-consuming-nonterminal"])
async def test_c11_17_consumed_wait_uncertainty_never_retry(storage, custody, monkeypatch, mode):
    storage[2]()
    real_wait = process._waitpid
    consumed = []

    def wait(pid, options):
        result = real_wait(pid, options)
        consumed.append(pid)
        if mode == "lost-result":
            raise ChildProcessError("post_consuming_lost_result_model")
        if mode == "wrong-pid":
            return result[0] + 1, result[1]
        return result[0], 0x7F

    monkeypatch.setattr(process, "_waitpid", wait)
    p = endpoint(storage, custody)
    p.start()
    await p.wait()
    final = await p.wait_stopped()
    assert len(consumed) == 1 and p._joined
    assert final.exit is EXIT.UNPROVED and final.uncertainty & U.REAP
    # Guardian separately KNOWS its wrapper actually consumed this exact child.
    # No product REAPED/ACK fabrication; custody-only flag for fixture teardown.
    custody.endpoints.remove(p)
    storage[2].endpoints = []


async def test_c11_18_repeated_cancel_same_driver(storage, custody):
    storage[2]()
    p = endpoint(storage, custody)
    p.start()
    await p.wait()
    driver = p._driver
    caller = asyncio.create_task(p.wait_stopped())
    loop = asyncio.get_running_loop()
    loop.call_soon(caller.cancel)
    loop.call_soon(caller.cancel)
    loop.call_soon(caller.cancel)
    with pytest.raises(asyncio.CancelledError):
        await caller
    assert p._done.done() and p._joined and p._capsule.reaped
    assert p._driver is driver and not driver.cancelled()
    await driver


@pytest.mark.parametrize("bad", [bytes((1, 1, 0, 0)), bytes((4, 0, 0, 0)),
    bytes((2, 1, 1, 0)), bytes((3, 0, 1, 0))], ids=["ready-code", "tag", "early-result", "ack-metadata"])
async def test_t11_actual_parser_bad_records(bad):
    p = process._ReadOnlyLoadProcess("/invented-unused")
    assert not p._record(bad)
    p.stop()


async def test_t11_parser_phases_fatal_immutable():
    p = process._ReadOnlyLoadProcess("/invented-unused")
    assert p._record(bytes((1, 0, 0, 0)))
    p._capsule.go = True
    assert p._record(bytes((2, 28, 0, 0)))
    p._capsule.stop = True
    assert not p._record(bytes((3, 29, 0, 0)))
    assert p._reason is R.RESOURCE
    assert p._record(bytes((3, 28, 0, 0)))
    assert not p._record(bytes((3, 28, 0, 0)))
    p.stop()


async def test_c11_20_retired_readers_stale_fd_no_effect(storage, custody):
    storage[2]()
    first = endpoint(storage, custody)
    first.start()
    old = await first.wait()
    await first.wait_stopped()
    second = endpoint(storage, custody)
    second.start()
    current = await second.wait()
    first._receive()
    first._wake()
    assert second.observe() == current
    assert old.state is S.LOADED_REPRESENTABLE and first.observe().state is S.STOPPED
    await second.wait_stopped()


def test_c11_21_stdlib_parent_no_wiring_and_bootstrap_order():
    text = SOURCE.read_text()
    tree = ast.parse(text)
    imports = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    for node in imports:
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
        assert all(name.split(".")[0] in sys.stdlib_module_names for name in names)
    assert text.index('os.chdir("/")') < text.index("import asyncio") < text.index("def _child_main")
    assert text.count("_waitpid(pid, 0)") == 1
    for forbidden in ("Popen", "WNOHANG", "waitid(", "preexec", "kill(", "sleep(",
                      "copy_context(", "MeshRegistry", "Anchor(", "os.environ", "os.dup2"):
        assert forbidden not in text
    # Only the isolated commit adapter owns this dependency. Audit direct HA
    # entry points and the live controller without importing Home Assistant.
    for name in ("__init__.py", "config_flow.py", "sensor.py", "net_integration.py",
                 "net_mesh.py", "net_controller.py"):
        assert "net_storage_process" not in (INTEGRATION / name).read_text()



async def _coordinator(directory, mask):
    guardian = _Guardian()
    process._spawn = guardian.spawn
    sentinel_r, sentinel_w = os.pipe2(os.O_CLOEXEC)
    os.set_inheritable(sentinel_w, True)
    p = process._ReadOnlyLoadProcess(directory)
    guardian.endpoints.append(p)
    for fd in range(3):
        if mask & (1 << fd):
            os.close(fd)  # ONLY this newly exec'd owned coordinator's stdio
    try:
        p.start()
        observed = await p.wait()
        assert observed.state is S.LOADED_REPRESENTABLE
        assert all(action[1] >= 3 for action in p._capsule.actions[:2])
        assert p._capsule.actions[2] == (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0)
        assert p._capsule.actions[3] == (os.POSIX_SPAWN_CLOSEFROM, 3)
        # Parent closes its own sentinel writer. EOF while retained proves child
        # did not inherit it; no FD-directory enumeration or child test hook.
        os.close(sentinel_w)
        sentinel_w = None
        assert os.read(sentinel_r, 1) == b""
        assert os.getcwd() != "/"  # coordinator cwd unchanged by product child
        await p.wait_stopped()
    finally:
        await p.wait_stopped()
        guardian.close()
        os.close(sentinel_r)
        if sentinel_w is not None:
            os.close(sentinel_w)


@pytest.mark.parametrize("mask", range(8), ids=[f"stdio-holes-{n}" for n in range(8)])
def test_c11_04_06_07_real_coordinator_lowfds_closefrom(storage, mask):
    directory, _, put, _ = storage
    put()
    argv = (sys.executable, "-I", "-B", str(Path(__file__).absolute()),
            "--coordinator", directory, str(mask))
    actions = tuple((os.POSIX_SPAWN_OPEN, fd, "/dev/null",
                     os.O_RDONLY if fd == 0 else os.O_WRONLY, 0) for fd in range(3))
    guardian = _Guardian(force=False)  # do not kill another child's sole waiter
    put.coordinator_custody_unproved = True
    pid = guardian.spawn(sys.executable, argv, {}, file_actions=actions)
    try:
        result = os.waitpid(pid, 0)  # sole harness waiter for coordinator ONLY
        assert result == (pid, 0), "coordinator_failed_no_child_stderr_observed"
        assert not guardian.contained and not guardian.registration_failed
        # Status zero is emitted only after inner actual reap/join/custody checks.
        put.coordinator_custody_unproved = False
    finally:
        guardian.close()


@pytest.mark.parametrize("fragment", [1, 2, 3], ids=["fragment-one", "fragment-two", "fragment-three"])
async def test_t11_real_pipe_fragment_and_partial_eof(fragment):
    p = process._ReadOnlyLoadProcess("/invented-unused")
    rd, wr = os.pipe2(os.O_CLOEXEC)
    os.set_blocking(rd, False)
    p._output_fd = rd
    p._output_registered = True
    p._loop.add_reader(rd, p._receive)
    try:
        ready = bytes((1, 0, 0, 0))
        os.write(wr, ready[:fragment])
        p._receive()
        assert p._phase == 0 and len(p._buffer) == fragment
        os.write(wr, ready[fragment:])
        p._receive()
        assert p._phase == 1 and p._ready
        os.write(wr, b"\x02")
        os.close(wr)
        wr = None
        p._receive()
        assert p._uncertainty & U.DELIVERY and p._fenced
        assert p._reason is R.UNKNOWN
    finally:
        if wr is not None:
            os.close(wr)
        p._finish_unstarted()  # positively no helper/native call in this test


async def test_c11_08_actual_join_not_finished_marker(storage, custody, monkeypatch):
    storage[2]()
    marker, release = threading.Event(), threading.Event()
    original_notify, original_thread = process._notify, process._Thread
    joins = []

    def notify(c, code):
        if code == 3:
            marker.set()
            assert release.wait(20), "finite_marker_barrier_failed"
        return original_notify(c, code)

    def thread(*args, **kwargs):
        actual = original_thread(*args, **kwargs)
        original_join = actual.join

        def join(timeout=None):
            assert timeout is None
            assert marker.wait(20), "finite_finished_barrier_failed"
            assert p._capsule.finished and not p._joined
            joins.append(1)
            release.set()
            return original_join(timeout)

        actual.join = join
        return actual

    monkeypatch.setattr(process, "_notify", notify)
    monkeypatch.setattr(process, "_Thread", thread)
    p = endpoint(storage, custody)
    p.start()
    try:
        await p.wait()
        final = await p.wait_stopped()
        assert joins == [1] and p._joined and final.exit is EXIT.REAPED
    finally:
        release.set()
        await p.wait_stopped()


async def test_c11_18_three_distinct_cancel_deliveries_fresh_shields(storage, custody, monkeypatch):
    storage[2]()
    p = endpoint(storage, custody)
    gate = asyncio.Event()
    actual_drive, actual_shield = p._drive, process._shield
    shields = []
    caller = None

    async def drive():
        await gate.wait()
        await actual_drive()

    def shield(target):
        shields.append(target)
        if len(shields) <= 3:
            asyncio.get_running_loop().call_soon(caller.cancel)
        else:
            gate.set()
        return actual_shield(target)

    p._drive = drive  # finite barrier around actual mandatory driver, not a model
    monkeypatch.setattr(process, "_shield", shield)
    p.start()
    caller = asyncio.create_task(p.wait())
    try:
        with pytest.raises(asyncio.CancelledError):
            await caller
        assert len(shields) == 4
        assert shields[1] is shields[2] is shields[3] is p._done
        assert p._done.done() and p._joined and not p._driver.cancelled()
        if p._capsule.spawn_entered:
            assert p._capsule.reaped
    finally:
        gate.set()
        await p.wait_stopped()


async def test_t12_true_retained_output_loss_no_ack(storage, custody, monkeypatch):
    storage[2]()
    trigger_r, trigger_w = os.pipe2(os.O_CLOEXEC)
    real_spawn = process._spawn
    script = ("import os; os.chdir('/'); os.write(1,bytes((1,0,0,0))); "
              "assert os.read(0,1)==bytes((1,)); os.write(1,bytes((2,1,1,0))); "
              "held={'synthetic':1}; os.read(3,1); os.close(1); os.read(0,1); os._exit(0)")

    def spawn(executable, argv, env, **kwargs):
        # Test-only fixed fixture child/control fd, never a product argument.
        actions = (*kwargs["file_actions"][:3], (os.POSIX_SPAWN_DUP2, trigger_r, 3),
                   (os.POSIX_SPAWN_CLOSEFROM, 4))
        return real_spawn(executable, (executable, "-I", "-B", "-c", script), env,
                          file_actions=actions)

    monkeypatch.setattr(process, "_spawn", spawn)
    p = endpoint(storage, custody)
    p.start()
    try:
        old = await p.wait()
        assert old.state is S.LOADED_REPRESENTABLE and not p._capsule.reaped
        os.write(trigger_w, b"x")
        await asyncio.shield(p._done)
        final = p.observe()
        assert final.state is S.STOPPED and final.references is REF.UNPROVED
        assert final.exit is EXIT.REAPED and final.reason is R.UNKNOWN and p._joined
        assert old.flags == 1 and old.state is S.LOADED_REPRESENTABLE
        assert not p._ack
    finally:
        os.close(trigger_r)
        os.close(trigger_w)
        await p.wait_stopped()


async def test_c11_12_explicit_stop_lost_wake_and_close_uncertainty(storage, custody, monkeypatch):
    storage[2]()
    p = endpoint(storage, custody)
    original_write, original_close = process._write, process._close
    wake_fd = None

    def write(fd, data):
        if fd == wake_fd and data == b"\x03":
            raise OSError("lost_finished_wake")
        return original_write(fd, data)

    def close(fd):
        original_close(fd)
        if fd == wake_fd:
            raise OSError("post_consuming_wake_close")

    p.start()
    await p.wait()
    wake_fd = p._capsule.wake
    monkeypatch.setattr(process, "_write", write)
    monkeypatch.setattr(process, "_close", close)
    final = await p.wait_stopped()
    assert p._joined and final.exit is EXIT.REAPED
    assert final.uncertainty & U.DELIVERY and final.uncertainty & U.CONTROL_CLOSE


async def test_c11_03_duplicate_pre_call_refusal(storage, monkeypatch):
    def refuse(*args):
        raise OSError("synthetic_dup_refusal")

    monkeypatch.setattr(process, "_fcntl", refuse)
    p = process._ReadOnlyLoadProcess(storage[0])
    p.start()
    final = await p.wait_stopped()
    assert final.exit is EXIT.NO_START and final.references is REF.NOT_ACQUIRED
    assert p._capsule.emergency is None and p._command_fd is None


@pytest.mark.parametrize("primary", [RuntimeError, MemoryError, KeyboardInterrupt, SystemExit],
                         ids=["unexpected-primary", "resource-primary", "interrupt-primary", "exit-primary"])
def test_t13_acquisition_fatal_primary_over_cleanup(storage, monkeypatch, primary):
    directory, _, put, _ = storage
    put()
    original_close = process._close
    selected = primary("synthetic_primary")
    secondary = MemoryError("synthetic_secondary")

    def inspect(fd):
        raise selected

    def close(fd):
        original_close(fd)
        raise secondary  # consuming wrapper, not a real native close failure

    monkeypatch.setattr(process, "_fstat", inspect)
    monkeypatch.setattr(process, "_close", close)
    value, reason, clean = process._acquire_existing_file(directory)
    assert value is None and not clean
    expected = {RuntimeError: R.UNEXPECTED, MemoryError: R.RESOURCE,
                KeyboardInterrupt: R.INTERRUPT, SystemExit: R.EXIT_REQUEST}[primary]
    assert reason is expected
    process._clear_error(secondary)


@pytest.mark.parametrize("kind", [MemoryError, KeyboardInterrupt, SystemExit],
                         ids=["secondary-resource", "secondary-interrupt", "secondary-exit"])
def test_t13_acquisition_secondary_fatal_not_malformed(storage, monkeypatch, kind):
    directory, _, put, _ = storage
    put()
    original_close = process._close

    def inspect(fd):
        raise OSError("synthetic_inspect_refusal")

    def close(fd):
        original_close(fd)
        raise kind("synthetic_cleanup_fatal")

    monkeypatch.setattr(process, "_fstat", inspect)
    monkeypatch.setattr(process, "_close", close)
    value, reason, clean = process._acquire_existing_file(directory)
    assert value is None and not clean
    assert reason is {MemoryError: R.RESOURCE, KeyboardInterrupt: R.INTERRUPT,
                      SystemExit: R.EXIT_REQUEST}[kind]


async def test_c11_03_thread_constructor_positive_precall_refusal(storage, monkeypatch):
    def construct(*args, **kwargs):
        raise MemoryError("synthetic_constructor_precall")

    monkeypatch.setattr(process, "_Thread", construct)
    p = process._ReadOnlyLoadProcess(storage[0])
    p.start()
    final = await p.wait_stopped()
    assert p._thread is None and p._driver is None
    assert final.exit is EXIT.NO_START and final.references is REF.NOT_ACQUIRED
    assert final.reason is R.UNEXPECTED  # fixed startup failure, not malformed


@pytest.mark.parametrize("boundary", ["reader-before", "reader-after", "wake-before", "wake-after", "task-before"],
                         ids=["reader-precall", "reader-post-register", "wake-precall", "wake-post-register", "driver-precall"])
async def test_c11_03_registration_and_driver_failure(storage, monkeypatch, boundary):
    loop = asyncio.get_running_loop()
    registered, removed = [], []

    class LoopReference:
        def create_future(self):
            return loop.create_future()

        def add_reader(self, fd, callback):
            role = "reader" if not registered else "wake"
            if boundary == role + "-before":
                raise OSError("precall_registration_refusal")
            loop.add_reader(fd, callback)
            registered.append(fd)
            if boundary == role + "-after":
                raise OSError("post_register_result_loss_model")

        def remove_reader(self, fd):
            removed.append(fd)
            return loop.remove_reader(fd)

        def create_task(self, coroutine, **kwargs):
            if boundary == "task-before":
                raise OSError("precall_task_refusal")
            return loop.create_task(coroutine, **kwargs)

    reference = LoopReference()
    monkeypatch.setattr(process, "_running_loop", lambda: reference)
    p = process._ReadOnlyLoadProcess(storage[0])
    p.start()
    final = await p.wait_stopped()
    assert final.exit is EXIT.NO_START and not p._known_started
    assert all(fd in removed for fd in registered)
    assert p._command_fd is p._output_fd is p._wake_fd is None
    assert not p._output_registered and not p._wake_registered


async def test_c11_01_absolute_launch_metadata_refuses_before_io(storage, monkeypatch):
    p = process._ReadOnlyLoadProcess(storage[0])
    original = p._capsule.argv
    p._capsule.argv = ("relative-interpreter", *original[1:])

    def forbidden(*args):
        raise AssertionError("metadata_refusal_must_precede_io")

    monkeypatch.setattr(process, "_pipe2", forbidden)
    p.start()
    result = await p.wait_stopped()
    assert result.exit is EXIT.NO_START and p._thread is None
    assert result.reason is R.UNEXPECTED


@pytest.mark.parametrize("losing", [MemoryError, KeyboardInterrupt, SystemExit],
                         ids=["c06-losing-resource", "c06-losing-interrupt", "c06-losing-exit"])
def test_t07_c06_primary_identity_through_actual_acquisition(storage, monkeypatch, losing):
    directory, _, put, reader = storage
    put()
    original = reader._read_existing_legacy
    primary, secondary = RuntimeError("synthetic_primary"), losing("synthetic_secondary")
    identities, closes = [], []

    def consume(handle):
        assert type(handle) is io.FileIO
        actual_close = handle.close

        def readall():
            raise primary

        def close():
            closes.append(1)
            actual_close()
            raise secondary

        # Actual builtin-admitted instance method instrumentation, no fake type.
        monkeypatch.setattr(handle, "readall", readall)
        monkeypatch.setattr(handle, "close", close)
        try:
            return original(handle)
        except BaseException as selected:  # identity assertion before private clearing
            identities.append(selected is primary)
            raise

    monkeypatch.setattr(reader, "_read_existing_legacy", consume)
    value, reason, clean = process._acquire_existing_file(directory)
    assert value is None and reason is R.UNEXPECTED and clean
    assert identities == [True] and closes == [1]
    process._clear_error(secondary)


# R2 regressions: finite guards invoke the ACTUAL driver, not a replacement model.
# Sampling happens inside the second wait BEFORE callbacks/test awaiters resume.
class _R2GuardEnd(BaseException):
    pass


class _R2CountedEvent:
    def __init__(self):
        self.inner = asyncio.Event()
        self.release = asyncio.Event()
        self.sampled = asyncio.get_running_loop().create_future()
        self.sets = self.waits = 0
        self.guard_at = 2
        self.abort = False

    def set(self):
        self.sets += 1
        self.inner.set()

    def clear(self):
        self.inner.clear()

    async def wait(self):
        self.waits += 1
        if self.waits == self.guard_at:
            self.sampled.set_result({"ready": self.inner.is_set(), "sets": self.sets})
            await self.release.wait()
            if self.abort:
                raise _R2GuardEnd
        return await self.inner.wait()


async def _r2_end_guard(p, event):
    event.abort = True
    event.release.set()
    try:
        await p._driver
    except _R2GuardEnd:
        pass


def _r2_close_known_rootless_controls(p):
    # Test guardian ONLY: either our wrapper never called native start, or the
    # exact rootless actual Thread has ACTUALLY joined. No product flags assigned.
    assert not p._capsule.spawn_entered and p._capsule.pid is None
    for slot, registration in (("_command_fd", None), ("_output_fd", "_output_registered"),
                               ("_wake_fd", "_wake_registered")):
        p._close_parent(slot, registration)
    for slot in ("child_in", "child_out", "emergency", "wake"):
        assert process._detach_close(p._capsule, slot)


@pytest.mark.parametrize("sticky", [False, True], ids=["initial-only", "sticky-helper-loss"])
async def test_r2_01_ambiguous_driver_suspends_without_self_wake(monkeypatch, sticky):
    p = process._ReadOnlyLoadProcess("/invented-r2-unopened")
    event = p._event = _R2CountedEvent()
    actual_thread = process._Thread
    calls = {"wrapper_start": 0, "native_start": 0, "join": 0}

    def thread(*args, **kwargs):
        owned = actual_thread(*args, **kwargs)

        def start():
            calls["wrapper_start"] += 1
            raise MemoryError("known_precall_instrumentation")

        def join(*args, **kwargs):
            calls["join"] += 1
            raise AssertionError("unstarted_join_forbidden")

        owned.start, owned.join = start, join
        return owned

    monkeypatch.setattr(process, "_Thread", thread)
    p.start()
    if sticky:
        p._capsule.uncertainty |= U.DELIVERY
    try:
        sample = await event.sampled
        assert not sample["ready"], "driver_reconsumed_own_wake"
        assert sample["sets"] == 1, "internal_loss_or_stop_generated_wake"
        assert calls == {"wrapper_start": 1, "native_start": 0, "join": 0}
        assert p._ambiguous and p._fenced and not p._known_started
        assert p._capsule.abort and not p._capsule.go and not p._capsule.permit
        assert not p._done.done() and not p._joined and p.observe().state is not S.STOPPED
        assert p.observe().references is not REF.ACK
    finally:
        await _r2_end_guard(p, event)
        assert calls["native_start"] == calls["join"] == 0
        _r2_close_known_rootless_controls(p)
        assert not p._done.done() and not p._joined  # guardian is NOT product proof


@pytest.mark.parametrize("sticky", [False, True], ids=["join-error", "join-error-sticky-loss"])
async def test_r2_01_join_error_waits_for_external_request(monkeypatch, sticky):
    p = process._ReadOnlyLoadProcess("/invented-r2-unopened")
    event = p._event = _R2CountedEvent()
    actual_thread = process._Thread
    calls = {"native_start": 0, "guardian_join": 0, "product_join": 0}
    actual_joins = []

    def thread(*args, **kwargs):
        owned = actual_thread(*args, **kwargs)
        native_start, actual_join = owned.start, owned.join
        actual_joins.append(actual_join)

        def start():
            # GENUINE fixed rootless helper; abort before native start/permit.
            p._capsule.abort = True
            p._capsule.gate.set()
            calls["native_start"] += 1
            native_start()
            actual_join(5)
            assert not owned.is_alive(), "rootless_guardian_join_unproved"
            calls["guardian_join"] += 1

        def join(timeout=None):
            assert timeout is None
            calls["product_join"] += 1
            if calls["product_join"] == 1:
                raise OSError("injected_public_join_refusal")
            return actual_join(timeout)

        owned.start, owned.join = start, join
        return owned

    monkeypatch.setattr(process, "_Thread", thread)
    p.start()
    if sticky:
        p._capsule.uncertainty |= U.DELIVERY
    try:
        sample = await event.sampled
        assert not sample["ready"], "join_error_reconsumed_own_wake"
        assert sample["sets"] == 1, "join_error_or_internal_loss_generated_wake"
        assert calls == {"native_start": 1, "guardian_join": 1, "product_join": 1}
        assert not p._joined and not p._done.done()
        assert not p._capsule.spawn_entered and not p._ack
        # A genuinely NEW external request may now retry the exact public join.
        p.stop()
        event.release.set()
        await p._driver
        assert calls["product_join"] == 2 and p._joined and p._done.done()
        assert p.observe().uncertainty & U.HELPER
        assert p.observe().exit is EXIT.NO_START and p.observe().references is REF.NOT_ACQUIRED
    finally:
        await _r2_end_guard(p, event)
        if actual_joins:
            actual_joins[0](5)
            assert not p._thread.is_alive(), "rootless_guardian_final_join_unproved"
        _r2_close_known_rootless_controls(p)


@pytest.mark.parametrize("wake", ["entered", "explicit"], ids=["real-entered-notice", "lost-readers-explicit-stop"])
async def test_r2_01_new_entered_or_explicit_stop_preserves_progress(monkeypatch, wake):
    p = process._ReadOnlyLoadProcess("/invented-r2-unopened")
    event = p._event = _R2CountedEvent()
    actual_thread = process._Thread
    actual_calls = []
    calls = {"native_start": 0, "product_join": 0}

    def thread(*args, **kwargs):
        owned = actual_thread(*args, **kwargs)
        native_start, actual_join = owned.start, owned.join
        actual_calls.append((native_start, actual_join))

        def start():
            raise MemoryError("known_precall_delayed_entered_model")

        def join(timeout=None):
            calls["product_join"] += 1
            return actual_join(timeout)

        owned.start, owned.join = start, join
        return owned

    monkeypatch.setattr(process, "_Thread", thread)
    p.start()
    try:
        sample = await event.sampled
        assert not sample["ready"] and sample["sets"] == 1
        assert not p._done.done() and not p._joined
        if wake == "explicit":
            p._close_parent("_output_fd", "_output_registered")
            p._close_parent("_wake_fd", "_wake_registered")
        # Test-only delayed native publication MODEL. The real fixed helper has
        # abort/no permit, so it is rootless and cannot spawn a child/C06.
        calls["native_start"] += 1
        actual_calls[0][0]()
        if wake == "explicit":
            actual_calls[0][1](5)
            assert not p._thread.is_alive(), "late_guardian_join_unproved"
            assert not p._joined  # test actual join did NOT set product witness
            p.stop()  # no readers remain: explicit stop MUST independently wake
        event.release.set()
        await p._driver
        assert p._capsule.entered and p._joined and p._done.done()
        assert calls == {"native_start": 1, "product_join": 1}
        assert not p._capsule.spawn_entered and not p._ack
    finally:
        await _r2_end_guard(p, event)
        if calls["native_start"]:
            actual_calls[0][1](5)
            assert not p._thread.is_alive(), "late_guardian_final_join_unproved"
        _r2_close_known_rootless_controls(p)


@pytest.fixture
def r2_empty_file(tmp_path):
    path = tmp_path / "edge_rules_net"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)  # empty invented fixture, no crypto/root bytes needed
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    ledger = {"opened": [], "directory_closed": [], "disposal_proved": False}
    yield str(tmp_path), ledger
    if not ledger["disposal_proved"]:
        pytest.fail("r2_fixture_preserved_unproved_disposal", pytrace=False)
    path.unlink()


def _r2_track_acquisition(monkeypatch, ledger):
    actual_open, actual_close = process._open, process._close

    def opening(*args, **kwargs):
        fd = actual_open(*args, **kwargs)
        ledger["opened"].append(fd)
        return fd

    def closing(fd):
        actual_close(fd)
        ledger["directory_closed"].append(fd)

    monkeypatch.setattr(process, "_open", opening)
    monkeypatch.setattr(process, "_close", closing)


def _r2_prove_acquisition_disposed(ledger):
    assert len(ledger["opened"]) == 2
    for fd in ledger["opened"]:
        with pytest.raises(OSError) as caught:
            os.fstat(fd)
        assert caught.value.errno == 9  # EBADF, no number-close retry or FD reuse
    ledger["disposal_proved"] = True


@pytest.mark.parametrize("kind,expected", [(OSError, R.UNEXPECTED), (FileNotFoundError, R.UNEXPECTED),
    (MemoryError, R.RESOURCE), (RecursionError, R.RESOURCE), (OverflowError, R.RESOURCE),
    (KeyboardInterrupt, R.INTERRUPT), (SystemExit, R.EXIT_REQUEST),
    (BaseException, R.DIRECT_BASE), (RuntimeError, R.UNEXPECTED)],
    ids=["import-os", "import-os-subclass", "import-memory", "import-recursion", "import-overflow",
         "import-interrupt", "import-exit", "import-base", "import-unexpected"])
def test_r2_02_lazy_import_failure_once_after_actual_close(r2_empty_file, monkeypatch, kind, expected):
    directory, ledger = r2_empty_file
    _r2_track_acquisition(monkeypatch, ledger)
    attempts = []
    escaped = None
    result = None

    def accepted():
        attempts.append(1)
        assert ledger["directory_closed"] == ledger["opened"][:1]
        raise kind("synthetic_import_failure")

    monkeypatch.setattr(process, "_accepted", accepted)
    try:
        try:
            result = process._acquire_existing_file(directory)
        except BaseException as error:  # noqa: BLE001 - retain only fixed escaped type
            escaped = type(error)
            process._clear_error(error)
    finally:
        _r2_prove_acquisition_disposed(ledger)
    assert escaped is None, "import_failure_retried_or_escaped_classifier"
    assert attempts == [1], "classification_reimported_failed_boundary"
    assert result[0] is None and result[1] is expected and result[2] is True
    # Accepted boundary never returned: zero C06 calls, not inferred from pytest count.


@pytest.mark.parametrize("secondary", [MemoryError, KeyboardInterrupt, SystemExit],
                         ids=["clear-memory", "clear-interrupt", "clear-exit"])
def test_r2_02_import_primary_fatal_beats_clear_secondary(r2_empty_file, monkeypatch, secondary):
    directory, ledger = r2_empty_file
    _r2_track_acquisition(monkeypatch, ledger)
    attempts = []
    escaped = None
    result = None
    actual_clear = process._clear_error

    def accepted():
        attempts.append(1)
        raise RuntimeError("synthetic_import_primary")

    def clear(error):
        actual_clear(error)
        raise secondary("synthetic_clear_secondary")

    monkeypatch.setattr(process, "_accepted", accepted)
    monkeypatch.setattr(process, "_clear_error", clear)
    try:
        try:
            result = process._acquire_existing_file(directory)
        except BaseException as error:  # noqa: BLE001 - no rich graph escapes diagnostics
            escaped = type(error)
            actual_clear(error)
    finally:
        _r2_prove_acquisition_disposed(ledger)
    assert escaped is None and attempts == [1]
    assert result[0] is None and result[1] is R.UNEXPECTED and result[2] is False


def test_r2_02_named_close_refusal_distinct_from_import(r2_empty_file, monkeypatch):
    directory, ledger = r2_empty_file
    _r2_track_acquisition(monkeypatch, ledger)
    actual_close = process._close
    attempts = []

    def close(fd):
        actual_close(fd)
        raise OSError("post_consuming_directory_close_model")

    def accepted():
        attempts.append(1)
        raise AssertionError("import_after_close_refusal")

    monkeypatch.setattr(process, "_close", close)
    monkeypatch.setattr(process, "_accepted", accepted)
    try:
        result = process._acquire_existing_file(directory)
    finally:
        _r2_prove_acquisition_disposed(ledger)
    assert attempts == []
    assert result[0] is None and result[1] is R.ACQ_CLEANUP_UNPROVED and result[2] is False


def test_r2_02_unknown_original_c06_escape_not_acquisition(r2_empty_file, monkeypatch):
    directory, ledger = r2_empty_file
    modules = process._accepted()
    reader = modules[0]
    original_consume = reader._read_existing_legacy
    _r2_track_acquisition(monkeypatch, ledger)
    attempts, consumed, closes = [], [], []

    def accepted():
        attempts.append(1)
        return modules

    def decode(raw):
        raise OSError("unknown_original_c06_decode_escape")

    def consume(owned):
        assert type(owned) is io.FileIO
        consumed.append(1)
        actual_close = owned.close

        def close():
            closes.append(1)
            actual_close()

        monkeypatch.setattr(owned, "close", close)
        return original_consume(owned)  # ORIGINAL C06, real builtin admission

    monkeypatch.setattr(process, "_accepted", accepted)
    monkeypatch.setattr(reader, "_decode_existing_envelope", decode)
    monkeypatch.setattr(reader, "_read_existing_legacy", consume)
    try:
        result = process._acquire_existing_file(directory)
    finally:
        _r2_prove_acquisition_disposed(ledger)
    assert attempts == [1] and consumed == [1] and closes == [1]
    assert result[0] is None and result[1] is R.UNEXPECTED and result[2] is True


@pytest.mark.parametrize("index", range(17), ids=[f"arity-first-{n:02}" for n in range(17)])
def test_r2_03_exact_group_arity_precedes_element_type_walk(monkeypatch, index):
    kind, args, _ = expected_pairs()[index]
    marker = "synthetic_extra_arg"
    error = kind(*args, marker)
    inspected = []
    actual_type = type

    def type_reference(value):
        if value is marker:
            inspected.append(1)
        return actual_type(value)

    # Only this module's builtin lookup is instrumented, never builtins/stdlib.
    monkeypatch.setattr(process, "type", type_reference, raising=False)
    assert process._recognize_selected(error) is R.UNEXPECTED
    assert inspected == [], "wrong_arity_walked_elements_before_rejection"


async def test_r2_01_producer_wake_during_fence_is_not_discarded(monkeypatch):
    p = process._ReadOnlyLoadProcess("/invented-r2-unopened")
    event = p._event = _R2CountedEvent()
    actual_thread, actual_close = process._Thread, p._close_parent
    producer = []

    def thread(*args, **kwargs):
        owned = actual_thread(*args, **kwargs)

        def start():
            raise MemoryError("known_precall_producer_control")

        owned.start = start
        return owned

    def close(slot, registration=None):
        actual_close(slot, registration)
        if slot == "_command_fd" and not producer:
            producer.append(1)
            p.stop()  # NEW reentrant external request during internal fence

    monkeypatch.setattr(process, "_Thread", thread)
    p._close_parent = close
    p.start()
    try:
        sample = await event.sampled
        assert producer == [1] and sample == {"ready": True, "sets": 2}
        # Consume that genuine producer work, then suspend on an UNSET event.
        # Again sample INSIDE the guard, never aggregate post-callback counts.
        previous_release = event.release
        event.release = asyncio.Event()
        event.sampled = asyncio.get_running_loop().create_future()
        event.guard_at = 3
        previous_release.set()
        second_sample = await event.sampled
        assert second_sample == {"ready": False, "sets": 2}
        assert not p._done.done() and not p._joined and not p._capsule.entered
    finally:
        await _r2_end_guard(p, event)
        _r2_close_known_rootless_controls(p)  # wrapper NEVER called native start
        assert not p._done.done() and not p._joined


if __name__ == "__main__":
    try:
        asyncio.run(_coordinator(sys.argv[2], int(sys.argv[3])))
    except BaseException:  # noqa: BLE001 - fixed coordinator status only
        os._exit(1)  # fixed status, no root/exception graph diagnostics
    os._exit(0)
