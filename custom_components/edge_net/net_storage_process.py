"""Private UNWIRED, input-only, load-once Linux process leaf; no authority.

Supported profile: trusted stable local directory/ancestors, exclusive file use,
trusted CPython/Linux spawn/wait semantics, no competing reaper/auto-reap,
no foreign hooks or asynchronously raising parent handlers during first start.
The profile is a precondition, NOT detected or enforced here. Native spawn may
hold the GIL; start/join and local IO are unbounded. No HA/resource acceptance.
ACK inventories explicit references only, not GC/native free/erasure/FD proof.
Previously returned observations are historical, never leases or reuse grants.
"""

# Script bootstrap deliberately precedes every other import and READY.
import os

if __name__ == "__main__":
    os.chdir("/")

import asyncio
import contextvars
import fcntl
import importlib
import stat
import sys
import threading
import traceback
import types
from asyncio import get_running_loop as _running_loop
from asyncio import shield as _shield
from enum import IntEnum, IntFlag
from fcntl import fcntl as _fcntl
from io import FileIO as _FileIO
from os import close as _close
from os import fstat as _fstat
from os import get_blocking as _get_blocking
from os import lseek as _lseek
from os import open as _open
from os import pipe2 as _pipe2
from os import posix_spawn as _spawn
from os import read as _read
from os import set_blocking as _set_blocking
from os import waitpid as _waitpid
from os import write as _write
from threading import Thread as _Thread
from typing import NamedTuple


class _State(IntEnum):
    NEW = 0
    STARTING = 1
    LOADED_REPRESENTABLE = 2
    LOADED_BLOCKED = 3
    REFUSED = 4
    FAILED = 5
    STOPPING = 6
    STOPPED = 7


class _Reason(IntEnum):
    NONE = 0
    R_TYPE = 3
    R_OWNERSHIP = 4
    R_CLOSED = 5
    R_MODE = 6
    R_TARGET = 7
    R_OFFSET = 8
    R_INSPECT = 9
    R_READ = 10
    R_CLOSE = 11
    E_INPUT = 12
    E_JSON = 13
    E_WRAPPER = 14
    E_PAYLOAD = 15
    L_INPUT = 16
    L_SHAPE = 17
    L_CRYPTO = 18
    L_BINDING = 19
    ACQ_DIRECTORY = 20
    ACQ_OPEN = 21
    ACQ_INSPECT = 22
    ACQ_NOT_REGULAR = 23
    ACQ_BLOCKING = 24
    ACQ_OFFSET = 25
    ACQ_WRAP_UNPROVED = 26
    ACQ_CLEANUP_UNPROVED = 27
    RESOURCE = 28
    INTERRUPT = 29
    EXIT_REQUEST = 30
    DIRECT_BASE = 31
    UNEXPECTED = 32
    INVARIANT = 33
    UNKNOWN = 34


class _Uncertainty(IntFlag):
    NONE = 0
    START = 1
    DELIVERY = 2
    PROTOCOL = 4
    DISPOSAL = 8
    REAP = 16
    CONTROL_CLOSE = 32
    HELPER = 64


class _References(IntEnum):
    NOT_ACQUIRED = 0
    PENDING = 1
    ACK = 2
    UNPROVED = 3


class _Exit(IntEnum):
    NO_START = 0
    PENDING = 1
    REAPED = 2
    UNPROVED = 3


class _LoadObservation(NamedTuple):
    state: _State
    reason: _Reason
    uncertainty: _Uncertainty
    references: _References
    exit: _Exit
    flags: int
    missing_defaults: int


class _Capsule:
    """Rootless preowned handoff. Never store exceptions, callbacks or payloads."""

    __slots__ = ("abort", "actions", "argv", "child_in", "child_out", "emergency", "entered",
                 "env", "finished", "gate", "go", "lock", "no_pid", "permit", "pid", "reaped",
                 "spawn_entered", "stop", "uncertainty", "wake")

    def __init__(self, directory):
        self.lock = threading.Lock()
        self.gate = threading.Event()
        self.permit = self.abort = self.entered = self.finished = False
        self.pid = None
        self.reaped = self.no_pid = self.spawn_entered = False
        self.uncertainty = _Uncertainty.NONE
        self.go = self.stop = False
        self.child_in = self.child_out = self.emergency = self.wake = None
        self.actions = ()
        self.env = {}
        self.argv = (sys.executable, "-I", "-B", os.path.abspath(__file__), directory)


def _detach_close(holder, slot):
    fd = getattr(holder, slot)
    setattr(holder, slot, None)
    if fd is not None:
        try:
            _close(fd)
        except BaseException:  # noqa: BLE001 - fixed control uncertainty only
            return False
    return True


def _claim(capsule, command):
    with capsule.lock:
        if command == 1:
            if capsule.go or capsule.stop or capsule.abort:
                return False
            capsule.go = True
        else:
            if capsule.stop:
                return False
            capsule.stop = True
        return True


def _command(capsule, fd, command):
    if fd is None or not _claim(capsule, command):
        return True
    try:
        return _write(fd, bytes((command,))) == 1
    except BaseException:  # noqa: BLE001 - no rich graph crosses helper/loop
        return False


def _notify(capsule, code):
    try:
        good = _write(capsule.wake, bytes((code,))) == 1
    except BaseException:  # noqa: BLE001
        good = False
    if not good:
        capsule.uncertainty |= _Uncertainty.DELIVERY
    return good


def _launch_reap(capsule):
    """Only consuming reaper. Local PID precedes every fallible post-spawn call."""
    pid = None
    try:
        capsule.entered = True
        _notify(capsule, 1)
        capsule.gate.wait()
        if capsule.permit and not capsule.abort and not capsule.uncertainty:
            try:
                capsule.spawn_entered = True
                pid = _spawn(capsule.argv[0], capsule.argv, capsule.env,
                             file_actions=capsule.actions)
                capsule.pid = pid
            except OSError:
                # Under the supported native profile: no outstanding app child;
                # possibly created AND internally reaped, not positive NO_START.
                capsule.no_pid = True
            except BaseException:  # noqa: BLE001 - publication may be ambiguous
                capsule.uncertainty |= _Uncertainty.START | _Uncertainty.REAP
            if pid is not None and not _notify(capsule, 2):
                _command(capsule, capsule.emergency, 2)
    except BaseException:  # noqa: BLE001
        capsule.uncertainty |= _Uncertainty.HELPER
    finally:
        for slot in ("child_in", "child_out", "emergency"):
            if not _detach_close(capsule, slot):
                capsule.uncertainty |= _Uncertainty.CONTROL_CLOSE
        if pid is not None:
            # Never hold the capsule lock here. No consuming retry on any failure.
            try:
                result = _waitpid(pid, 0)
                if (type(result) is tuple and len(result) == 2
                        and type(result[0]) is int and result[0] == pid
                        and type(result[1]) is int
                        and (os.WIFEXITED(result[1]) or os.WIFSIGNALED(result[1]))):
                    capsule.reaped = True
                else:
                    capsule.uncertainty |= _Uncertainty.REAP
            except BaseException:  # noqa: BLE001
                capsule.uncertainty |= _Uncertainty.REAP
        capsule.finished = True
        _notify(capsule, 3)
        if not _detach_close(capsule, "wake"):
            capsule.uncertainty |= _Uncertainty.CONTROL_CLOSE


class _ReadOnlyLoadProcess:
    """Loop-affine seven-scalar observation endpoint, one lifetime, no root API."""

    def __init__(self, directory: str):
        if (type(directory) is not str or not directory or "\0" in directory
                or not directory.startswith("/")):
            raise ValueError("invalid_directory")
        self._loop = _running_loop()
        self._capsule = _Capsule(directory)
        self._thread = None
        self._driver = None
        self._known_started = self._joined = self._ambiguous = False
        self._fenced = self._bound = self._ready = self._ack = self._eof = False
        self._bound_notice = False
        self._phase = 0
        self._buffer = b""
        self._command_fd = self._output_fd = self._wake_fd = None
        self._output_registered = self._wake_registered = False
        self._state = _State.NEW
        self._reason = _Reason.NONE
        self._uncertainty = _Uncertainty.NONE
        self._references = _References.NOT_ACQUIRED
        self._exit = _Exit.NO_START
        self._flags = self._missing = 0
        self._event = asyncio.Event()
        self._prepared = self._loop.create_future()
        self._done = self._loop.create_future()

    def _affine(self):
        if _running_loop() is not self._loop:
            raise RuntimeError("wrong_loop")

    def observe(self) -> _LoadObservation:
        self._affine()
        return _LoadObservation(self._state, self._reason, self._uncertainty,
                                self._references, self._exit, self._flags, self._missing)

    def _settle_prepared(self):
        if not self._prepared.done():
            self._prepared.set_result(None)

    def _loss(self, uncertainty, *, wake=True):
        self._uncertainty |= uncertainty
        if self._reason < _Reason.RESOURCE:
            self._reason = _Reason.UNKNOWN
        self._apply_stop()
        if wake:
            self._event.set()

    def _close_parent(self, slot, registration=None):
        if registration and getattr(self, registration):
            # Closed registration bit before deregister/close prevents stale use.
            setattr(self, registration, False)
            try:
                self._loop.remove_reader(getattr(self, slot))
            except BaseException:  # noqa: BLE001
                self._uncertainty |= _Uncertainty.CONTROL_CLOSE
        if not _detach_close(self, slot):
            self._uncertainty |= _Uncertainty.CONTROL_CLOSE

    def _new_pipe(self, first, second, holder):
        left, right = _pipe2(os.O_CLOEXEC)
        setattr(holder, first, left)
        setattr(holder, second, right)
        for slot in (first, second):
            old = getattr(holder, slot)
            if old < 3:
                new = _fcntl(old, fcntl.F_DUPFD_CLOEXEC, 3)
                setattr(holder, slot, new)
                try:
                    _close(old)  # newly owned endpoint, never unrelated stdio
                except BaseException:  # no retry of uncertain close
                    self._uncertainty |= _Uncertainty.CONTROL_CLOSE
                    raise

    def start(self) -> None:
        self._affine()
        if self._state is not _State.NEW:
            return
        self._state = _State.STARTING
        c = self._capsule
        try:
            # Mandatory public Linux action; no fallback or FD enumeration.
            closefrom = os.POSIX_SPAWN_CLOSEFROM
            for metadata in (c.argv[0], c.argv[3]):
                if type(metadata) is not str or not metadata.startswith("/") or "\0" in metadata:
                    raise RuntimeError("launch_metadata")
            self._new_pipe("child_in", "emergency", c)
            # Transfer the original write end; duplicate emergency above stdio.
            self._command_fd, c.emergency = c.emergency, None
            c.emergency = _fcntl(self._command_fd, fcntl.F_DUPFD_CLOEXEC, 3)
            self._new_pipe("_output_fd", "_command_spare", self)
            c.child_out = self._command_spare
            self._command_spare = None
            self._new_pipe("_wake_fd", "_wake_spare", self)
            c.wake = self._wake_spare
            self._wake_spare = None
            _set_blocking(self._command_fd, False)
            _set_blocking(self._output_fd, False)
            _set_blocking(c.wake, False)
            _set_blocking(self._wake_fd, False)
            c.actions = ((os.POSIX_SPAWN_DUP2, c.child_in, 0),
                         (os.POSIX_SPAWN_DUP2, c.child_out, 1),
                         (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0),
                         (closefrom, 3))
            # Preclaim each registration: even a post-register raising wrapper
            # cannot leave a live selector entry behind a closed/reused FD.
            self._output_registered = True
            self._loop.add_reader(self._output_fd, self._receive)
            self._wake_registered = True
            self._loop.add_reader(self._wake_fd, self._wake)
            self._thread = _Thread(target=_launch_reap, args=(c,),
                                   name="edge-read-once", daemon=False,
                                   context=contextvars.Context())
            coroutine = self._drive()
            try:
                self._driver = self._loop.create_task(coroutine, context=contextvars.Context())
            finally:
                if self._driver is None:
                    coroutine.close()
        except BaseException:  # noqa: BLE001 - positive pre-call refusal
            self._reason = _Reason.UNEXPECTED
            self._fenced = True
            self._finish_unstarted()
            return
        try:
            self._thread.start()
        except BaseException as error:  # noqa: BLE001 - adopted narrow start profile
            c.abort = True
            c.gate.set()
            self._fenced = True
            self._reason = _Reason.UNEXPECTED
            if type(error) is RuntimeError:
                self._finish_unstarted()
            else:
                # No unsafe close of resources a possible helper may still use.
                self._ambiguous = True
                self._uncertainty |= _Uncertainty.START | _Uncertainty.HELPER
                self._state = _State.FAILED
                self._event.set()
            return
        self._known_started = True
        self._exit = _Exit.PENDING
        self._references = _References.PENDING
        with c.lock:
            c.permit = not self._fenced
        c.gate.set()
        self._event.set()

    def _finish_unstarted(self):
        c = self._capsule
        c.abort = True
        c.gate.set()
        for slot in ("child_in", "child_out", "emergency", "wake"):
            if not _detach_close(c, slot):
                self._uncertainty |= _Uncertainty.CONTROL_CLOSE
        for slot in ("_command_spare", "_wake_spare"):
            if hasattr(self, slot) and not _detach_close(self, slot):
                self._uncertainty |= _Uncertainty.CONTROL_CLOSE
        self._close_parent("_command_fd")
        self._close_parent("_output_fd", "_output_registered")
        self._close_parent("_wake_fd", "_wake_registered")
        self._state = _State.STOPPED
        self._settle_prepared()
        if not self._done.done():
            self._done.set_result(None)
        self._event.set()

    def stop(self) -> None:
        self._affine()
        if self._done.done():
            return
        self._apply_stop()
        self._event.set()  # external request must progress even with lost wakes

    def _apply_stop(self):
        """Apply fence/STOP/EOF without generating work for the current driver."""
        if self._done.done():
            return
        self._fenced = True
        self._flags = self._missing = 0
        if self._state is _State.NEW:
            self._finish_unstarted()
            return
        self._state = _State.STOPPING
        c = self._capsule
        with c.lock:
            c.abort = True
        c.gate.set()
        if not _command(c, self._command_fd, 2):
            self._uncertainty |= _Uncertainty.DELIVERY
        self._close_parent("_command_fd")  # EOF also releases a lost claimed STOP

    def _wake(self):
        if not self._wake_registered:
            return
        try:
            data = _read(self._wake_fd, 3)
            if not data:
                self._close_parent("_wake_fd", "_wake_registered")
            elif 2 in data:
                self._bound_notice = True
        except BlockingIOError:
            return
        except BaseException:  # noqa: BLE001
            self._loss(_Uncertainty.DELIVERY)
        self._event.set()

    def _receive(self):
        if not self._output_registered:
            return
        # At most three complete records plus one rejected extra; never readall.
        try:
            for _ in range(5):
                data = _read(self._output_fd, 4 - len(self._buffer))
                if not data:
                    self._eof = True
                    self._close_parent("_output_fd", "_output_registered")
                    if self._buffer or not self._ack:
                        self._loss(_Uncertainty.DELIVERY)
                    break
                self._buffer += data
                if len(self._buffer) == 4:
                    record, self._buffer = self._buffer, b""
                    if not self._record(record):
                        self._loss(_Uncertainty.PROTOCOL)
                        self._close_parent("_output_fd", "_output_registered")
                        break
        except BlockingIOError:
            pass
        except BaseException:  # noqa: BLE001
            self._loss(_Uncertainty.DELIVERY)
        self._event.set()

    def _record(self, record):
        tag, code, flags, missing = record
        if tag == 1 and self._phase == 0 and code == flags == missing == 0:
            self._phase = 1
            self._ready = True
            return True
        if tag == 2 and self._phase == 1 and self._capsule.go and 1 <= code <= 33:
            if code in (1, 2):
                if (not flags & 1 or flags > 127 or missing > 3
                        or bool(flags & 2) != bool(missing)
                        or (code == 1) != (flags == 1 and missing == 0)):
                    return False
                if not self._fenced:
                    self._state = (_State.LOADED_REPRESENTABLE if code == 1
                                   else _State.LOADED_BLOCKED)
                    self._flags, self._missing = flags, missing
            elif flags or missing:
                return False
            else:
                self._reason = _Reason(code)
                if not self._fenced:
                    self._state = _State.REFUSED if code < 28 else _State.FAILED
            self._phase = 2
            self._settle_prepared()
            return True
        if (tag == 3 and self._phase in (1, 2) and flags == missing == 0
                and (self._fenced or self._capsule.stop)
                and (code == 0 or 28 <= code <= 33)):
            if self._reason >= _Reason.RESOURCE and self._reason != _Reason.UNKNOWN:
                if code != self._reason:
                    return False
            elif code:
                self._reason = _Reason(code)
            self._ack = True
            self._references = _References.ACK
            self._phase = 3
            return True
        return False

    async def _drive(self):
        while not self._done.done():
            await self._event.wait()
            self._event.clear()
            c = self._capsule
            self._uncertainty |= c.uncertainty
            if self._ambiguous and c.entered:
                self._known_started = True
            if self._bound_notice and c.pid is not None:
                self._bound = True  # published PID + already registered controls
            if c.uncertainty or c.no_pid:
                self._loss(c.uncertainty, wake=False)
            if self._ready and self._bound and not self._fenced and not c.go:
                if not _command(c, self._command_fd, 1):
                    self._loss(_Uncertainty.DELIVERY, wake=False)
            if c.finished or self._fenced:
                # STOP/EOF precedes join, but an unresolved continue must await
                # a new producer/request, never a wake generated by this pass.
                self._apply_stop()
                if self._known_started and not self._joined:
                    try:
                        self._thread.join()
                        self._joined = True
                    except BaseException:  # noqa: BLE001 - retain exact obligation
                        self._uncertainty |= _Uncertainty.HELPER
                        self._state = _State.FAILED
                        continue
                if self._ambiguous and not self._joined:
                    continue
                self._uncertainty |= c.uncertainty
                if c.spawn_entered:
                    self._receive()  # joined child cannot produce more records
                    self._exit = (_Exit.REAPED if c.reaped else _Exit.UNPROVED)
                else:
                    self._exit = _Exit.NO_START
                    self._references = _References.NOT_ACQUIRED
                if c.spawn_entered and not c.reaped and not c.no_pid:
                    self._uncertainty |= _Uncertainty.REAP
                if c.spawn_entered and not self._ack:
                    self._references = _References.UNPROVED
                    self._uncertainty |= _Uncertainty.DISPOSAL
                    if self._reason < _Reason.RESOURCE:
                        self._reason = _Reason.UNKNOWN
                self._close_parent("_output_fd", "_output_registered")
                self._close_parent("_wake_fd", "_wake_registered")
                self._state = _State.STOPPED
                self._flags = self._missing = 0
                self._settle_prepared()
                self._done.set_result(None)

    async def _wait_owned(self, stopping):
        self._affine()
        if stopping:
            self.stop()
        if self._state is _State.NEW:
            return self.observe()
        cancelled = False
        target = self._done if self._fenced or stopping else self._prepared
        while True:
            try:
                await _shield(target)
                break
            except asyncio.CancelledError:
                self.stop()  # fence BEFORE any subsequent suspension
                cancelled = True
                target = self._done  # same uncancelled drain, each shield fresh
        if cancelled:
            raise asyncio.CancelledError
        return self.observe()

    async def wait(self) -> _LoadObservation:
        return await self._wait_owned(False)

    async def wait_stopped(self) -> _LoadObservation:
        return await self._wait_owned(True)


# All accepted imports below are lazy, child-private, inert-package scoped.
def _accepted():
    name = "_edge_readonly_child"
    if name not in sys.modules:
        package = types.ModuleType(name)
        package.__path__ = [os.path.dirname(os.path.abspath(__file__))]
        sys.modules[name] = package
    return tuple(importlib.import_module(f"{name}.{leaf}") for leaf in
                 ("net_storage_reader", "net_storage_envelope", "net_storage_legacy"))


def _fatal_reason(error):
    """Builtin-only fatal diagnostic; never bootstrap just to classify failure."""
    kind = type(error)
    if kind is MemoryError or kind is RecursionError or kind is OverflowError:
        return _Reason.RESOURCE
    if kind is KeyboardInterrupt:
        return _Reason.INTERRUPT
    if kind is SystemExit:
        return _Reason.EXIT_REQUEST
    if kind is BaseException:
        return _Reason.DIRECT_BASE
    return _Reason.UNEXPECTED


def _recognize_selected(error, accepted=None):
    # Private context is the already loaded trusted modules, never caller classes.
    reader, envelope, legacy = _accepted() if accepted is None else accepted
    kind = type(error)
    groups = ((reader._ExistingFileReadError,
               (("input", "bad_file_type"), ("input", "unsupported_ownership"),
                ("input", "closed_file"), ("input", "unsupported_mode"),
                ("input", "unsupported_file"), ("input", "noninitial_file"),
                ("io", "inspect_failed"), ("io", "read_failed"), ("io", "close_failed")), 3, 2),
              (envelope.EnvelopeDecodeError,
               (("bad_input",), ("invalid_json",), ("invalid_envelope",), ("invalid_payload",)), 12, 1),
              (legacy.LegacyValidationError,
               (("shape", "bad_input"), ("shape", "invalid_shape"),
                ("crypto", "invalid_crypto"), ("binding", "inconsistent_bundle")), 16, 2))
    for exact, pairs, base, arity in groups:
        if kind is exact:
            args = error.args
            if (type(args) is tuple and len(args) == arity
                    and all(type(arg) is str for arg in args)):
                for index, pair in enumerate(pairs):
                    if args == pair:
                        return _Reason(base + index)
            break
    return _fatal_reason(error)


def _clear_error(error):
    """Clear explicit exception/frame inventory, not arbitrary native/custom cycles."""
    pending, seen = [error], set()
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        for other in (item.__cause__, item.__context__):
            if other is not None:
                pending.append(other)
        traceback.clear_frames(item.__traceback__)
        item.__traceback__ = item.__cause__ = item.__context__ = None
        item.args = ()
        item.__dict__.clear()
    pending.clear()


def _acquire_existing_file(directory):
    """Return (original C06 result, reason, clear-proved); no data escapes child."""
    directory_fd = raw_fd = owned = None
    accepted = None
    transferred = False
    clean = True
    reason = _Reason.NONE
    result = None
    stage = _Reason.ACQ_DIRECTORY
    try:
        directory_fd = _open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        stage = _Reason.ACQ_OPEN
        raw_fd = _open("edge_rules_net", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                       | os.O_CLOEXEC, dir_fd=directory_fd)
        stage = _Reason.ACQ_INSPECT
        if not stat.S_ISREG(_fstat(raw_fd).st_mode):
            reason = _Reason.ACQ_NOT_REGULAR
        else:
            stage = _Reason.ACQ_BLOCKING
            _set_blocking(raw_fd, True)
            if _get_blocking(raw_fd) is not True:
                reason = stage
            else:
                stage = _Reason.ACQ_OFFSET
                if _lseek(raw_fd, 0, os.SEEK_CUR) != 0:
                    reason = stage
                else:
                    stage = _Reason.ACQ_WRAP_UNPROVED
                    # Constructor adoption unknown on raise: no raw-close guess.
                    wrap_fd, raw_fd = raw_fd, None
                    owned = _FileIO(wrap_fd, "rb", closefd=True)
                    wrap_fd = None
                    if (type(owned) is not _FileIO or owned.closefd is not True
                            or owned.mode != "rb" or owned.closed or owned.tell() != 0):
                        raise RuntimeError("file_invariant")
                    old, directory_fd = directory_fd, None
                    stage = _Reason.ACQ_CLEANUP_UNPROVED
                    clean = False  # ANY raising close leaves completion unproved
                    _close(old)
                    clean = True
                    stage = None  # the named directory-close operation SUCCEEDED
                    accepted = _accepted()
                    reader, _, _ = accepted
                    transferred = True
                    # Acquisition owner relinquishes BEFORE original C06 call.
                    result = reader._read_existing_legacy(owned)
    except BaseException as error:  # noqa: BLE001 - rich error remains child-private
        if (isinstance(error, OSError) and stage is not None
                and stage != _Reason.ACQ_WRAP_UNPROVED and not transferred):
            reason = stage
            if stage is _Reason.ACQ_CLEANUP_UNPROVED:
                clean = False
        elif stage is _Reason.ACQ_WRAP_UNPROVED and owned is None:
            reason = (_Reason.ACQ_WRAP_UNPROVED if isinstance(error, OSError)
                      else _fatal_reason(error))
            clean = False
        else:
            reason = (_fatal_reason(error) if accepted is None
                      else _recognize_selected(error, accepted))
        try:
            _clear_error(error)
        except BaseException as cleanup:  # noqa: BLE001
            if reason < _Reason.RESOURCE:
                reason = _fatal_reason(cleanup)
            clean = False
    finally:
        for fd in (directory_fd, raw_fd):
            if fd is not None:
                try:
                    _close(fd)
                except BaseException as cleanup:  # noqa: BLE001
                    if reason < _Reason.RESOURCE and not isinstance(cleanup, OSError):
                        reason = _fatal_reason(cleanup)
                    clean = False
        if owned is not None and not transferred:
            try:
                owned.close()
            except BaseException as cleanup:  # noqa: BLE001
                if reason < _Reason.RESOURCE and not isinstance(cleanup, OSError):
                    reason = _fatal_reason(cleanup)
                clean = False
        owned = raw_fd = directory_fd = None
    if not clean and reason < _Reason.RESOURCE and reason != _Reason.ACQ_WRAP_UNPROVED:
        reason = _Reason.ACQ_CLEANUP_UNPROVED
    return result, reason, clean


def _emit(tag, code=0, flags=0, missing=0):
    record = bytes((tag, code, flags, missing))
    offset = 0
    while offset < 4:
        count = _write(1, record[offset:])
        if count <= 0:
            raise RuntimeError("control_delivery")
        offset += count


def _child_main(directory):
    retained = None
    clean = True
    fatal = _Reason.NONE
    try:
        _emit(1)
        command = _read(0, 1)
        if command == b"\x01":
            retained, reason, clean = _acquire_existing_file(directory)
            if reason >= _Reason.RESOURCE:
                fatal = reason  # immutable selected scalar before any publication
            if retained is not None:
                metadata = retained.validation
                flags, missing = metadata.flags, metadata.missing_defaults
                metadata = None
                _emit(2, 1 if flags == 1 and missing == 0 else 2, flags, missing)
            else:
                _emit(2, reason)
            command = _read(0, 1)
        # No payload alias remains in this control-only frame after clearing.
        retained = None
        if command not in (b"", b"\x02"):
            clean = False
        if clean:
            _emit(3, fatal)
    except BaseException:  # noqa: BLE001 - no default stderr/hook/graph transport
        retained = None
        return 1
    return 0


if __name__ == "__main__":
    # _exit avoids interpreter-shutdown exception formatting; no disposal claim.
    os._exit(_child_main(sys.argv[1]))
