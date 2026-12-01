"""UNWIRED consumed-file leaf for a future trusted worker, not a loader API.

The worker must itself acquire a fresh, blocking local stable regular file with
exclusive ownership. Type/closefd/fstat/tell do not prove those preconditions,
path provenance, a cold Store handoff, cohort, freshness or commit. No opener or
worker exists here. The mutable complete envelope is a WORKER-PRIVATE intermediate,
never a public selector, Future, receipt, UI value or operational permission.

Whole-root/scalar/history/PEM/hex resources remain UNBOUNDED and UNACCEPTED.
One explicit close attempt is not GC/finalizer/kernel-quiescence or actual-worker-
exit proof, especially after failed close or inability to run cleanup. Fixed
errors are not sanitization/erasure: ambient context and traceback locals may
retain files, bytes, roots, keys and both outcomes. Future disposal is separate.
"""

from io import FileIO as _FileIO
from os import fstat as _fstat
from stat import S_ISREG as _S_ISREG
from typing import NamedTuple

from .net_storage_envelope import _decode_existing_envelope
from .net_storage_legacy import _LegacyValidation, _validate_existing_schema3


class _ExistingFileReadError(ValueError):
    """Fixed (phase, code) only; no rich diagnostics or logging."""


class _ExistingLegacy(NamedTuple):
    envelope: dict
    validation: _LegacyValidation


def _read_existing_legacy(owned_file: _FileIO) -> _ExistingLegacy:
    """Consume an admitted exact FileIO, close once, then compose C01 and C04.

    Wrong type or closefd=False retains caller ownership without other access.
    Admitted closefd=True transfers ownership before every subsequent gate.
    Unexpected primary wins ANY close outcome; unexpected close wins only over
    success or expected primary. This is precedence, not severity ranking.
    """
    if type(owned_file) is not _FileIO:
        raise _ExistingFileReadError("input", "bad_file_type")
    if owned_file.closefd is not True:
        raise _ExistingFileReadError("input", "unsupported_ownership")

    refusal = None
    primary = None
    raw = None
    try:
        if owned_file.closed:
            refusal = ("input", "closed_file")
        elif owned_file.mode != "rb":
            refusal = ("input", "unsupported_mode")
        else:
            try:
                target = _fstat(owned_file.fileno())
            except OSError:
                refusal = ("io", "inspect_failed")
            if refusal is None:
                if not _S_ISREG(target.st_mode):
                    refusal = ("input", "unsupported_file")
                else:
                    try:
                        offset = owned_file.tell()
                    except OSError:
                        refusal = ("io", "inspect_failed")
                    if refusal is None and offset != 0:
                        refusal = ("input", "noninitial_file")
            if refusal is None:
                try:
                    raw = owned_file.readall()
                except OSError:
                    refusal = ("io", "read_failed")
                if refusal is None and type(raw) is not bytes:
                    raise RuntimeError("unexpected_read_result")
    except BaseException as error:  # noqa: BLE001 - cleanup capture, never normalization
        primary = error

    close_error = None
    close_refused = False
    try:
        owned_file.close()
    except OSError:
        close_refused = True
    except BaseException as error:  # noqa: BLE001 - cleanup capture, never normalization
        close_error = error

    # Both handlers have unwound. Do not attach the losing secondary or strip a
    # winner's pre-existing cause/context. Locals can still retain both outcomes.
    if primary is not None:
        raise primary
    if close_error is not None:
        raise close_error
    if refusal is not None:
        raise _ExistingFileReadError(*refusal)
    if close_refused:
        raise _ExistingFileReadError("io", "close_failed")

    envelope = _decode_existing_envelope(raw)
    validation = _validate_existing_schema3(envelope["data"])
    return _ExistingLegacy(envelope, validation)
