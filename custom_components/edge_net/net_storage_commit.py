"""UNWIRED existing-file SET_MODE construction. No operational HA authority.

The caller must own a trusted, exclusive, stable local directory and the existing
edge_rules_net file, with no other writer. This API DOES NOT establish that
profile, cold Store handoff, history, cohort, bootstrap or HA admission. Flags
are representability evidence only. No production setup selects this owner.

Only owned mode/identity/UI facts cross the boundary. Unknown envelope values,
Root, Anchor, proposals and exception frames stay in the one private process.
Reference ACK is explicit-reference accounting, not erasure, GC, native final
free or universal FD quiescence. Start/join/IO/scalars/IPC are unbounded; there
is no resource, progress-deadline or installed native/HA profile guarantee.
"""

import os

if __name__ == "__main__":
    os.chdir("/")  # Before imports/bootstrap/READY, including site-relative IO.

import asyncio
import copy
import importlib
import io
import json
import math
import secrets
import sys
import types
from dataclasses import dataclass


# Script import does not execute the HA package. Only this fixed source family.
def _leaf(name):
    package_name = __package__
    if not package_name:
        package_name = "_edge_mode_child"
        if package_name not in sys.modules:
            package = types.ModuleType(package_name)
            package.__path__ = [os.path.dirname(os.path.abspath(__file__))]
            sys.modules[package_name] = package
    return importlib.import_module(f"{package_name}.{name}")


# This leaf imports stdlib only. Accepted reader/crypto bootstrap is CHILD-only.
_process = _leaf("net_storage_process")


class ModeCommitError(RuntimeError):
    """Fixed diagnostics only. No private exception is transported."""


def _token():
    return secrets.token_hex(16)


def _string(value):
    return type(value) is str


def _strings(value):
    return type(value) is list and all(_string(item) for item in value)


def _record(value, tag, arity):
    # Exact shape and arity precede ANY member walk/string/comparison.
    return (type(value) is list and len(value) == arity
            and type(value[0]) is str and value[0] == tag)


def _token_shape(value):
    return type(value) is str and len(value) == 32 and all(c in "0123456789abcdef" for c in value)


def _packet(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii") + b"\n"


def _assign_mode(modes, automation_id, mode):
    """Exact original M.set_mode assignment/deletion kernel, no IO/imports."""
    if mode == "state":
        modes.pop(automation_id, None)
    else:
        modes[automation_id] = mode


def _mode_delta(modes, automation_id, mode):
    """The named legacy assignment/deletion, with exact stored-target result.

    PRIVATE primitive dict only. Legacy still saves even when this returns
    False; the new owner may shortcut ONLY after its dirty/fatal/base checks.
    """
    changed = (automation_id in modes if mode == "state" else
               automation_id not in modes or modes[automation_id] != "action")
    if changed:
        _assign_mode(modes, automation_id, mode)
    return changed


@dataclass(frozen=True)
class ModeFacts:
    """Purpose-fixed detached facts; no backing row/container or private key."""

    base: str
    anchor_public: str
    epoch: int
    modes: tuple
    nodes: tuple
    members: tuple
    rules: tuple
    leaving: tuple


def _facts_valid(value):
    if type(value) is not list or len(value) != 7:
        return False
    public, epoch, modes, nodes, members, rules, leaving = value
    if not (_string(public) and len(public) == 64 and type(epoch) is int
            and type(modes) is list and type(nodes) is list and type(members) is list
            and type(rules) is list and type(leaving) is list):
        return False
    if not all(type(r) is list and len(r) == 2 and all(_string(s) for s in r) for r in modes):
        return False
    if not all(type(r) is list and len(r) == 7 and type(r[0]) is str and type(r[1]) is int
               and type(r[2]) is str and all(type(r[i]) is bool for i in (3, 4, 5))
               and type(r[6]) is int for r in nodes):
        return False
    if not all(type(r) is list and len(r) == 7 and type(r[0]) is str and type(r[1]) is int
               and type(r[2]) is str and (r[3] is None or type(r[3]) is int)
               and type(r[4]) is int and type(r[5]) is bool and _strings(r[6]) for r in members):
        return False
    return (all(type(r) is list and len(r) == 3 and type(r[0]) is str and type(r[1]) is str
                and type(r[2]) is list and all(type(i) is int for i in r[2]) for r in rules)
            and all(type(r) is list and len(r) == 3 and type(r[0]) is str and type(r[1]) is int
                    and type(r[2]) is list and all(type(i) is int for i in r[2]) for r in leaving))


def _own_facts(base, value):
    if not _facts_valid(value):
        raise ModeCommitError("protocol")
    public, epoch, modes, nodes, members, rules, leaving = value
    return ModeFacts(base, public, epoch, tuple(map(tuple, modes)), tuple(map(tuple, nodes)),
                     tuple((*r[:6], tuple(r[6])) for r in members),
                     tuple((a, digest, tuple(ids)) for a, digest, ids in rules),
                     tuple((a, epoch, tuple(ids)) for a, epoch, ids in leaving))


@dataclass
class _Job:
    lifetime: str
    proposal: str
    attempt: str
    request: str
    base: str
    done: object
    phase: str = "accepted"
    receipt: str = "pending"
    new_base: str = ""
    published: bool = False
    finalized: bool = False
    preparation_complete: bool = False
    preparation_sequence: int = 0

    def identity(self):
        return [self.lifetime, self.proposal, self.attempt, self.request, self.base]


class PrivateModeProcess(_process._ReadOnlyLoadProcess):
    """Loop-affine rootless owner, one actual job, independent mandatory drive.

    Reuses C12's PUBLIC spawn/sole-exact-reaper/empty-context helper mechanics,
    not its readonly protocol or its acceptance. Every write protocol state,
    packet, disposition and terminal predicate here is separate and UNWIRED.
    """

    def __init__(self, directory: str):
        super().__init__(directory)
        self.lifetime = _token()
        self.base = _token()
        self._capsule.argv = (sys.executable, "-I", "-B", os.path.abspath(__file__),
                              directory, self.lifetime, self.base)
        self._facts = None
        self._slot = self._latest = None
        self._packets = []
        self._outgoing = b""
        self._writer_registered = False
        self._loaded = False
        self._dirty = False
        self._first_fatal = None
        self._stop_sent = self._retained = self._dispose_sent = False
        self._disposal_ack = False
        self._sequence = 0
        self._preparation_sequence = 0
        self._buffer = b""
        self._transport_failed = False
        self._release_blocked = set()
        self._unstarted_cleanup = False

    def start(self):
        was_new = self._state is _process._State.NEW
        super().start()
        if was_new and (self._ambiguous or self._reason is _process._Reason.UNEXPECTED):
            # Inherited pre-call/rejected cleanup is not operational success.
            # Unexpected possible-helper start retains the preowned obligation.
            self._fail("start", self._uncertainty)
            if self._ambiguous:
                self._exit = _process._Exit.UNPROVED

    def facts(self):
        self._affine()
        if self._facts is None:
            raise ModeCommitError("not_loaded")
        return self._facts  # All containers recursively owned immutable tuples.

    def status(self):
        """Fixed evidence, NEVER operational eligibility/lease/admission."""
        self._affine()
        return (self._dirty, self._first_fatal, int(self._uncertainty), self._ack,
                self._capsule.reaped, self._joined, self._sequence, self._disposal_ack)

    def submit_mode(self, automation_id, mode):
        self._affine()
        # Fences FIRST, including otherwise exact stored no-op requests.
        if self._fenced or self._dirty or self._first_fatal or self._uncertainty:
            raise ModeCommitError("fenced")
        if not self._loaded or self._facts is None:
            raise ModeCommitError("not_loaded")
        if self._slot is not None:
            raise ModeCommitError("busy")
        if type(automation_id) is not str or type(mode) is not str or mode not in ("action", "state"):
            raise ModeCommitError("invalid_mode")
        job = _Job(self.lifetime, _token(), _token(), _token(), self.base, self._loop.create_future())
        self._slot = self._latest = job  # Strong registration BEFORE permission.
        try:
            self._send(["MODE", *job.identity(), automation_id, mode])
        except BaseException:  # noqa: BLE001 - accepted work retains this SAME handle
            self._abort_control("submission")
        # Even failed submission is accepted work: M.save/wait_job drains it.
        return job

    async def wait_job(self, job):
        self._affine()
        if type(job) is not _Job or (job is not self._slot and job is not self._latest):
            raise ModeCommitError("unavailable")
        cancelled = False
        target = job.done
        while True:
            try:
                await asyncio.shield(target)
                break
            except asyncio.CancelledError:
                cancelled = True
                self.stop()  # Independent driver, not this waiter, owns completion.
                target = self._done
        if cancelled:
            raise asyncio.CancelledError
        if not job.finalized or job.receipt not in ("committed", "unchanged"):
            raise ModeCommitError("unconfirmed")
        return job.receipt

    async def wait_finalized(self, job):
        # An independent observer/finalizer has the SAME cancellation semantics.
        return await self.wait_job(job)

    def _fail(self, code, uncertainty):
        if self._first_fatal is None:
            self._first_fatal = code
        self._uncertainty |= uncertainty
        self._dirty = True
        self._apply_stop()

    def _loss(self, uncertainty, *, wake=True):
        self._abort_control("control", uncertainty, wake=wake)

    def _abort_control(self, code, uncertainty=_process._Uncertainty.DELIVERY, *, wake=True):
        # Admission/delivery may be partial. NEVER append STOP to partial JSON.
        # EOF drives the same actual job even with a nonempty slot; stdout,
        # sole reap and actual helper join remain independently owned.
        first = not self._transport_failed
        self._transport_failed = True
        self._fail(code, uncertainty)
        self._close_control()
        # Release a child blocked writing stdout as well as awaiting command.
        # A failed read is NOT an observed EOF. No further channel publication.
        self._packets = []
        self._buffer = b""
        self._close_output()
        if wake and first:
            self._event.set()  # Finite NEW loss only, never sticky self-wake.

    def _deregister(self, slot, registration, *, writer=False):
        # A failed removal retains BOTH the registration and exact FD. Internal
        # abort/final/unstarted cleanup cannot retry it in the same dispatch.
        if slot in self._release_blocked:
            return False
        if getattr(self, registration):
            try:
                remove = self._loop.remove_writer if writer else self._loop.remove_reader
                remove(getattr(self, slot))
            except BaseException:  # noqa: BLE001 - before OR uncertain after removal
                self._release_blocked.add(slot)
                self._fail("control_close", _process._Uncertainty.CONTROL_CLOSE)
                return False
            setattr(self, registration, False)  # Only positive removal discharges.
        return True

    def _close_parent(self, slot, registration=None):
        # Local W rule also covers inherited wake EOF and pre-call cleanup.
        registration = registration or {
            "_command_fd": "_writer_registered", "_output_fd": "_output_registered",
            "_wake_fd": "_wake_registered"}.get(slot)
        if registration and not self._deregister(slot, registration, writer=slot == "_command_fd"):
            return
        if not _process._detach_close(self, slot):
            self._fail("control_close", _process._Uncertainty.CONTROL_CLOSE)

    def _controls_pending(self):
        return (self._writer_registered or self._output_registered or self._wake_registered
                or any(getattr(self, slot) is not None
                       for slot in ("_command_fd", "_output_fd", "_wake_fd")))

    def _close_output(self):
        self._close_parent("_output_fd")

    def _finish_unstarted(self, *, notify=True):
        # Called only for positive pre-call refusal/audited first rejection, not
        # possible-helper ambiguity. No finished/reaped/joined/ACK fabrication.
        self._unstarted_cleanup = True
        self._state = _process._State.STOPPING
        c = self._capsule
        c.abort = True
        c.gate.set()
        for slot in ("child_in", "child_out", "emergency", "wake"):
            if not _process._detach_close(c, slot):
                self._fail("control_close", _process._Uncertainty.CONTROL_CLOSE)
        for slot in ("_command_spare", "_wake_spare"):
            if hasattr(self, slot) and not _process._detach_close(self, slot):
                self._fail("control_close", _process._Uncertainty.CONTROL_CLOSE)
        self._close_control()
        self._close_output()
        self._close_parent("_wake_fd")
        if not self._controls_pending():
            self._state = _process._State.STOPPED
            self._settle_prepared()
            if not self._done.done():
                self._done.set_result(None)
        if notify:
            self._event.set()  # Finite refusal notice; no pending-helper wait.

    def stop(self):
        self._affine()
        if self._done.done():
            return
        self._release_blocked.clear()  # FRESH external request, same lifetime.
        if self._unstarted_cleanup:
            # Driver construction may have failed. Recover the SAME controls
            # synchronously; no task/thread creation retry or impossible join.
            self._finish_unstarted()
        super().stop()

    def _wake(self):
        if not self._wake_registered:
            return  # Stale queued callback is not a fresh owned readiness.
        self._release_blocked.clear()  # NEW public readiness/producer callback.
        super()._wake()  # Its close_parent dispatches to W's positive rule.

    def _send(self, value):
        if self._command_fd is None:
            raise ModeCommitError("closed_control")
        self._outgoing += _packet(value)
        self._flush(readiness=False)

    def _flush(self, *, readiness=True):
        if readiness:
            if not self._writer_registered:
                return  # No fresh owned readiness from a stale queued callback.
            self._release_blocked.clear()  # Not an internal send/abort retry.
        if self._transport_failed:
            self._close_control()
            return
        try:
            if self._command_fd is None:
                raise ModeCommitError("closed_control")
            try:
                if self._outgoing:
                    count = os.write(self._command_fd, self._outgoing[:65536])
                    if type(count) is not int or count <= 0:
                        raise ModeCommitError("control_progress")
                    self._outgoing = self._outgoing[count:]
            except BlockingIOError:
                pass
            if self._outgoing and not self._writer_registered:
                self._writer_registered = True  # Before potentially post-register failure.
                self._loop.add_writer(self._command_fd, self._flush)
            elif not self._outgoing and self._writer_registered:
                if not self._deregister("_command_fd", "_writer_registered", writer=True):
                    self._abort_control("delivery", _process._Uncertainty.CONTROL_CLOSE)
        except BaseException:  # noqa: BLE001 - includes writer registration/delivery
            self._abort_control("delivery")

    def _close_control(self):
        self._outgoing = b""
        self._close_parent("_command_fd")

    def _apply_stop(self):
        if self._done.done():
            return
        self._fenced = True
        if self._unstarted_cleanup:
            return  # No recursive refusal cleanup from a release failure.
        if self._state is _process._State.NEW:
            self._finish_unstarted()
        else:
            # DO NOT close/send STOP across an accepted job's disposition.
            # The driver handles IO -> PUBLISH/RETAIN -> FINAL -> disposal/STOP.
            self._state = _process._State.STOPPING
            if not self._known_started:
                self._capsule.abort = True
                self._capsule.gate.set()

    def _receive(self, *, readiness=True):
        if not self._output_registered:
            return
        if readiness:
            self._release_blocked.clear()  # Genuine new output readiness only.
        try:
            data = os.read(self._output_fd, 65536)
            if self._transport_failed:
                # If deregistration previously failed, retain/drain this known
                # endpoint on NEW readiness, then release it. Never parse it.
                self._close_output()
            elif not data:
                self._eof = True
                self._close_output()
                # ACK may already be queued but not yet consumed by the driver.
                # Classify EOF only AFTER that independent ordered consumption.
                if self._buffer:
                    self._loss(_process._Uncertainty.PROTOCOL, wake=readiness)
            else:
                self._buffer += data
                while b"\n" in self._buffer:
                    line, self._buffer = self._buffer.split(b"\n", 1)
                    self._packets.append(json.loads(line))
        except BlockingIOError:
            return
        except BaseException:  # noqa: BLE001 - untrusted framing cannot publish
            self._loss(_process._Uncertainty.PROTOCOL, wake=readiness)
        if readiness:
            self._event.set()  # Internal final drain must not manufacture wakes.

    def _matches(self, packet, tag, arity):
        if not _record(packet, tag, arity):
            return False
        # Every identity member is typed BEFORE trusted token comparisons.
        if not all(_token_shape(item) for item in packet[1:6]):
            return False
        job = self._slot
        return job is not None and packet[1:6] == job.identity()

    def _consume(self, p):
        if _record(p, "READY", 1) and not self._ready:
            self._ready = True
            return
        if (_record(p, "LOAD", 5) and _token_shape(p[1]) and _token_shape(p[2])
                and type(p[3]) is int and 1 <= p[3] <= 127 and p[3] & 1
                and not self._loaded and self._capsule.go
                and p[1] == self.lifetime and p[2] == self.base):
            self._loaded = True
            self._flags = p[3]
            if p[3] == 1:
                self._facts = _own_facts(self.base, p[4])
                if not self._fenced:
                    self._state = _process._State.LOADED_REPRESENTABLE
            elif p[4] is not None:
                raise ModeCommitError("protocol")
            else:
                self._dirty = True
                self._apply_stop()
            self._settle_prepared()
            return
        if (_record(p, "REFUSED", 4) and type(p[1]) is str and p[1] == self.lifetime
                and type(p[2]) is int and 3 <= p[2] <= 33 and type(p[3]) is bool
                and not self._loaded):
            self._loaded = True
            self._dirty = True
            if p[2] >= 28 and self._first_fatal is None:
                self._first_fatal = "load_" + str(p[2])
            if not p[3]:
                self._uncertainty |= _process._Uncertainty.DISPOSAL
            self._settle_prepared()
            self._apply_stop()
            return
        if self._matches(p, "UNCHANGED", 6):
            job = self._slot
            if job.phase != "accepted" or self._dirty:
                raise ModeCommitError("protocol")
            job.receipt = "unchanged"
            self._finish_job(job)
            return
        if self._matches(p, "PREPARATION_COMPLETE", 6):
            job = self._slot
            if job.phase != "accepted" or job.preparation_complete:
                raise ModeCommitError("protocol")
            self._preparation_sequence += 1
            job.preparation_complete = True
            job.preparation_sequence = self._preparation_sequence
            job.phase = "preparation_complete"  # Persistent BEFORE file permission.
            self._send(["WRITE", *job.identity()])
            return
        if self._matches(p, "PREPARATION_FAILED", 7):
            job = self._slot
            if (job.phase != "accepted" or type(p[6]) is not str
                    or p[6] not in ("resource", "interrupt", "exit", "unexpected")):
                raise ModeCommitError("protocol")
            job.phase = "preparation_failed"
            self._abort_control(p[6])  # No prepared/IO/finalization receipt invented.
            return
        if self._matches(p, "IO", 10):
            job = self._slot
            if (job.phase != "preparation_complete" or not _token_shape(p[6]) or type(p[7]) is not str
                    or type(p[8]) is not str or type(p[9]) is not list):
                raise ModeCommitError("protocol")
            new_base, phase, result, body = p[6:]
            if phase not in ("pre", "unknown", "visible", "confirmed") or result not in (
                    "ok", "io", "resource", "interrupt", "exit", "unexpected"):
                raise ModeCommitError("protocol")
            job.phase = phase
            job.new_base = new_base
            if result == "ok":
                if phase != "confirmed" or self._dirty or self.base != job.base or new_base == job.base:
                    raise ModeCommitError("protocol")
                facts = _own_facts(new_base, body)
                # EXACT publication once, no await/callback inside this transition.
                self._facts, self.base, job.published = facts, new_base, True
                self._send(["PUBLISH", *job.identity(), new_base])
            else:
                if body:
                    raise ModeCommitError("protocol")
                self._dirty = True
                if result != "io" and self._first_fatal is None:
                    self._first_fatal = result
                self._send(["RETAIN", *job.identity(), new_base])
            return
        if self._matches(p, "FINAL", 7) and _token_shape(p[6]):
            job = self._slot
            if p[6] != job.new_base or job.phase not in ("pre", "unknown", "visible", "confirmed"):
                raise ModeCommitError("protocol")
            job.receipt = "committed" if job.published else "unconfirmed"
            self._retained = not job.published
            self._finish_job(job)
            return
        if (_record(p, "DISPOSED", 2) and type(p[1]) is str and p[1] == self.lifetime
                and self._dispose_sent and self._retained and not self._disposal_ack):
            self._disposal_ack = True
            self._retained = False
            return
        if (_record(p, "ACK", 2) and type(p[1]) is str and p[1] == self.lifetime
                and self._stop_sent and self._slot is None and not self._retained and not self._ack):
            self._ack = True
            self._references = _process._References.ACK
            return
        raise ModeCommitError("protocol")

    def _finish_job(self, job):
        job.finalized = True
        self._slot = None  # No next slot until actual private FINAL/UNCHANGED.
        job.done.set_result(None)
        self._sequence += 1

    async def _drive(self):
        while not self._done.done():
            await self._event.wait()
            self._event.clear()
            c = self._capsule
            if self._unstarted_cleanup:
                # No helper exists in this positively pre-call branch. A retained
                # failed release stays blocked until new readiness/external stop.
                self._finish_unstarted(notify=False)
                continue
            if self._transport_failed:
                self._close_control()
            if self._ambiguous and c.entered:
                self._known_started = True
            if self._bound_notice and c.pid is not None:
                self._bound = True
            self._uncertainty |= c.uncertainty
            if (c.uncertainty or c.no_pid) and not self._transport_failed:
                self._abort_control("launch", c.uncertainty, wake=False)
            try:
                packets, self._packets = self._packets, []
                for packet in packets:
                    self._consume(packet)
                if self._eof and not self._ack:
                    self._abort_control("eof", wake=False)
                if self._ready and self._bound and not self._fenced and not c.go:
                    if not _process._command(c, self._command_fd, 1):
                        self._abort_control("go", wake=False)
                if self._fenced and not self._transport_failed and self._slot is None and self._ready:
                    if self._retained and not self._dispose_sent:
                        self._dispose_sent = True
                        self._send(["DISPOSE", self.lifetime])
                    elif not self._retained and not self._stop_sent:
                        self._stop_sent = True
                        if c.go:
                            self._send(["STOP", self.lifetime])
                        else:
                            _process._command(c, self._command_fd, 2)
                if self._ack and not self._outgoing:
                    self._close_control()
            except BaseException:  # noqa: BLE001 - immutable first fatal, orthogonal uncertainty
                self._abort_control("protocol", _process._Uncertainty.PROTOCOL, wake=False)
            if c.finished:
                # Positive helper completion, then ACTUAL join, not just marker.
                if self._known_started and not self._joined:
                    try:
                        self._thread.join()
                        self._joined = True
                    except BaseException:  # noqa: BLE001 - never invent successful join
                        self._fail("join", _process._Uncertainty.HELPER)
                        continue  # Wait for a NEW producer/request, no self-wake.
                if self._ambiguous and not self._joined:
                    continue
                # finished precedes the helper's final notify/close. Only actual
                # join orders that last producer before this terminal resample.
                if c.uncertainty:
                    self._fail("helper", c.uncertainty)
                if c.spawn_entered and not c.reaped and not c.no_pid:
                    self._fail("reap", _process._Uncertainty.REAP)
                # Child cannot produce more: drain remaining framing BEFORE verdict.
                if self._output_registered:
                    self._receive(readiness=False)
                packets, self._packets = self._packets, []
                try:
                    for packet in packets:
                        self._consume(packet)
                except BaseException:  # noqa: BLE001 - joined does not prove valid ACK
                    self._abort_control("protocol", _process._Uncertainty.PROTOCOL, wake=False)
                self._exit = (_process._Exit.REAPED if c.reaped else
                              _process._Exit.UNPROVED if c.spawn_entered else _process._Exit.NO_START)
                if not self._ack and c.spawn_entered:
                    self._references = _process._References.UNPROVED
                    self._fail("missing_ack", _process._Uncertainty.DISPOSAL)
                if self._slot is not None:
                    self._slot.receipt = "unknown"
                    self._slot.done.set_result(None)
                    self._slot = None
                self._close_control()
                self._close_output()
                self._close_parent("_wake_fd", "_wake_registered")
                if self._controls_pending():
                    continue  # Includes retained WAKE; no unconditional completion.
                self._state = _process._State.STOPPED
                self._settle_prepared()
                self._done.set_result(None)


# --------------------------- CHILD-PRIVATE implementation -------------------
def _primitive(value):
    kind = type(value)
    if value is None or kind in (str, bool, int):
        return
    if kind is float and math.isfinite(value):
        return
    if kind is list:
        for item in value:
            _primitive(item)
        return
    if kind is dict and all(type(key) is str for key in value):
        for item in value.values():
            _primitive(item)
        return
    raise RuntimeError("nonprimitive")


def _project(data, anchor):
    # Fixed UI/identity/mode fields only. Unknown tables/row fields never exported.
    return [anchor.public_key.hex(), data["epoch"], [[k, v] for k, v in data["modes"].items()],
            [[mac, r["node"], r["name"], r.get("willing", False), bool(r["roles"] & 2),
              r["revoked"], r["generation"]] for mac, r in data["nodes"].items()],
            [[mac, r["member"], r["name"], r["entry"], r["generation"], r["revoked"],
              [t["key"] for t in r["topics"]]] for mac, r in data["members"].items()],
            [[a, r["digest"], list(r["candidates"])] for a, r in data["rules"].items()],
            [[a, r["epoch"], list(r["candidates"])] for a, r in data["leaving"].items()]]


def _error_code(error):
    kind = type(error)
    if kind in (MemoryError, RecursionError, OverflowError):
        return "resource"
    if kind is KeyboardInterrupt:
        return "interrupt"
    if kind is SystemExit:
        return "exit"
    return "io" if isinstance(error, OSError) else "unexpected"


def _clear(error):
    _process._clear_error(error)


def _retire_error(error):
    try:
        _clear(error)
        return True
    except BaseException:  # noqa: BLE001 - disposal proof lost, not a new primary
        # Clear failure itself remains private; disposal cannot be acknowledged.
        return False


def _prepare(envelope):
    # Non-IO preparation has NO expected OSError classification. In particular
    # serializer/import/projection failures are not named file-acquisition errors.
    _primitive(envelope)
    return json.dumps(envelope, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def _file_commit(directory, encoded, attempt):
    """Owned public stdlib primitive. Returns fixed phase/code/cleanup evidence.

    Unexpected primary wins EVERY close secondary. Unexpected cleanup wins only
    over success/expected primary. No raw-FD retry after adoption/close ambiguity.
    Never logs/returns serialized content or a private error/traceback graph.
    """
    directory_fd = raw_fd = stream = None
    temp = ".edge_rules_net-" + attempt  # Known custody name BEFORE creation.
    created = False
    phase, code, clean = "pre", "ok", True
    try:
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        clean = False  # A raising creation wrapper gives no returned-FD custody.
        raw_fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                         0o600, dir_fd=directory_fd)
        clean = True
        created = True
        # Mark ambiguous ownership BEFORE invoking an adopting constructor.
        adopting, raw_fd = raw_fd, None
        try:
            stream = io.FileIO(adopting, "wb", closefd=True)
        except BaseException:
            clean = False
            raise
        finally:
            adopting = None
        if type(stream) is not io.FileIO or stream.closefd is not True:
            raise RuntimeError("adoption")
        offset = 0
        while offset < len(encoded):
            count = stream.write(encoded[offset:offset + 65536])
            if type(count) is not int or count <= 0:
                raise RuntimeError("write_progress")
            offset += count
        stream.flush()
        os.fsync(stream.fileno())
        closing, stream = stream, None
        try:
            closing.close()
        except BaseException:
            clean = False
            raise
        finally:
            closing = None
        phase = "unknown"  # A raising replace wrapper cannot establish visibility.
        os.replace(temp, "edge_rules_net", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        created = False
        phase = "visible"
        os.fsync(directory_fd)
        phase = "confirmed"
    except BaseException as error:  # noqa: BLE001 - private primary/cleanup precedence
        code = _error_code(error)
        if not _retire_error(error):
            clean = False
            if code in ("ok", "io"):
                code = "unexpected"
    finally:
        encoded = None
        if stream is not None:
            closing, stream = stream, None
            try:
                closing.close()
            except BaseException as error:  # noqa: BLE001 - unexpected primary wins ANY close
                clean = False
                if code in ("ok", "io"):
                    code = _error_code(error)
                if not _retire_error(error):
                    clean = False
            finally:
                closing = None
        if raw_fd is not None:
            closing, raw_fd = raw_fd, None
            try:
                os.close(closing)
            except BaseException as error:  # noqa: BLE001 - detached known FD, no retry
                clean = False
                if code in ("ok", "io"):
                    code = _error_code(error)
                if not _retire_error(error):
                    clean = False
        if created and directory_fd is not None:
            try:
                os.unlink(temp, dir_fd=directory_fd)
            except BaseException as error:  # noqa: BLE001 - only known owned temp
                clean = False
                if code in ("ok", "io"):
                    code = _error_code(error)
                if not _retire_error(error):
                    clean = False
        if directory_fd is not None:
            closing, directory_fd = directory_fd, None
            try:
                os.close(closing)
            except BaseException as error:  # noqa: BLE001 - no close-completion guess
                clean = False
                if code in ("ok", "io"):
                    code = _error_code(error)
                if not _retire_error(error):
                    clean = False
    return phase, code, clean


def _emit(value):
    raw = _packet(value)
    offset = 0
    while offset < len(raw):
        count = os.write(1, raw[offset:offset + 65536])
        if type(count) is not int or count <= 0:
            raise RuntimeError("control_progress")
        offset += count


def _take():
    # Constant syscall chunks are NOT a total input/line/frame acceptance limit.
    # Read one byte here to avoid overreading the next closed protocol command.
    data = bytearray()
    while True:
        piece = os.read(0, 1)
        if not piece or piece == b"\x02":
            return None
        if piece == b"\n":
            return json.loads(data)
        data.extend(piece)


def _child_main(directory, lifetime, base):
    retained = anchor = candidate = facts = command = identity = encoded = None
    clean = True
    dirty = False
    fatal = None
    try:
        _emit(["READY"])
        permission = os.read(0, 1)
        if permission != b"\x01":
            if permission in (b"", b"\x02"):
                _emit(["ACK", lifetime])
                return 0
            return 1
        retained, reason, clean = _process._acquire_existing_file(directory)
        if retained is None or reason:
            _emit(["REFUSED", lifetime, int(reason), clean])
            command = _take()
            clean &= (_record(command, "STOP", 2) and type(command[1]) is str and command[1] == lifetime)
            retained = command = None
            if clean:
                _emit(["ACK", lifetime])
            return 0
        metadata = retained.validation
        flags = metadata.flags
        metadata = None
        if flags == 1:
            model = _leaf("net_model")
            anchor = model.Anchor.from_pem(retained.envelope["data"]["anchor"].encode())
            facts = _project(retained.envelope["data"], anchor)
        _emit(["LOAD", lifetime, base, flags, facts])
        facts = None
        while True:
            command = _take()
            if command is None or (_record(command, "STOP", 2) and type(command[1]) is str
                                   and command[1] == lifetime):
                break
            if not (_record(command, "MODE", 8) and all(_token_shape(x) for x in command[1:6])
                    and all(type(x) is str for x in command[6:])):
                clean = False
                break
            if dirty or flags != 1 or command[1] != lifetime or command[5] != base:
                clean = False
                break
            if command[7] not in ("action", "state"):
                clean = False
                break
            identity = command[1:6]
            automation_id, mode = command[6:]
            try:
                candidate = copy.copy(retained.envelope)
                candidate["data"] = copy.copy(retained.envelope["data"])
                candidate["data"]["modes"] = copy.copy(retained.envelope["data"]["modes"])
                changed = _mode_delta(candidate["data"]["modes"], automation_id, mode)
                command = automation_id = mode = None
                if not changed:
                    candidate = None
                    _emit(["UNCHANGED", *identity])
                    identity = None
                    continue
                new_base = _token()
                facts = _project(candidate["data"], anchor)
                encoded = _prepare(candidate)
            except BaseException as error:  # noqa: BLE001 - incomplete private preparation
                code = _error_code(error)
                if code == "io":
                    code = "unexpected"  # Outside every named actual file-IO stage.
                clean &= _retire_error(error)
                _emit(["PREPARATION_FAILED", *identity, code])
                candidate = facts = encoded = None
                _take()  # Same accepted job's command EOF/abort, no IO inference.
                return 1
            _emit(["PREPARATION_COMPLETE", *identity])
            command = _take()
            if not (_record(command, "WRITE", 6) and all(_token_shape(x) for x in command[1:])
                    and command[1:] == identity):
                clean = False
                break
            command = None
            phase, code, io_clean = _file_commit(directory, encoded, identity[2])
            encoded = None
            clean &= io_clean
            if code != "ok":
                dirty = True
                if code != "io" and fatal is None:
                    fatal = code
            if code != "ok":
                facts = []
            _emit(["IO", *identity, new_base, phase, code, facts])
            facts = None
            disposition = _take()
            if not (type(disposition) is list and len(disposition) == 7
                    and all(type(x) is str for x in disposition)
                    and disposition[0] in ("PUBLISH", "RETAIN")
                    and disposition[1:6] == identity and disposition[6] == new_base):
                clean = False
                break
            if disposition[0] == "PUBLISH" and code == "ok":
                retained = type(retained)(candidate, retained.validation)
                candidate = None
                base = new_base
            elif disposition[0] == "RETAIN" and code != "ok":
                dirty = True
            else:
                clean = False
                break
            disposition = None
            _emit(["FINAL", *identity, new_base])
            identity = None
            if dirty:
                command = _take()
                if not (_record(command, "DISPOSE", 2) and type(command[1]) is str
                        and command[1] == lifetime):
                    clean = False
                    break
                # Fresh disposal, not reusing the retained-done FINAL receipt.
                candidate = None
                command = None
                _emit(["DISPOSED", lifetime])
                command = _take()
                if not (_record(command, "STOP", 2) and type(command[1]) is str
                        and command[1] == lifetime):
                    clean = False
                break
        retained = anchor = candidate = facts = command = identity = encoded = None
        if clean:
            _emit(["ACK", lifetime])
        return 0
    except BaseException as error:  # noqa: BLE001 - all rich frames stay child-private
        if fatal is None:
            fatal = _error_code(error)
        try:
            _clear(error)
        except BaseException:  # noqa: BLE001 - no ACK if disposal is unproved
            pass
        retained = anchor = candidate = facts = command = identity = encoded = None
        return 1


if __name__ == "__main__":
    os._exit(_child_main(sys.argv[1], sys.argv[2], sys.argv[3]))
