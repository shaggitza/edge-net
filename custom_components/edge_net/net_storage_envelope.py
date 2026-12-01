"""Pure, unwired JSON/envelope leaf for a future trusted storage worker only.

This checks framing, not registry semantics, authenticity, migration or history.
Even an incomplete/semantically invalid schema-3 payload can pass. A future closed
full validator must run before publication or traffic; do not lend the returned
mutable containers to HA callers across await. No worker or loader exists here.

There are no application byte/string/record limits. Stdlib/interpreter limits
still apply, including nesting, integer conversion, memory and execution time.
Resource failures (including the interpreter's integer-digit ValueError) escape
for future worker fatal handling; no process-wide limits are changed here. Large
input acceptance is not a resource-bound or full-valid-root acceptance claim.

Malformed-data errors have fixed, unchained codes, not parser diagnostics. Their
tracebacks can still retain input in frame locals: they are internal worker
concerns, NOT UI/notification values. A future worker must discard exceptions
before signaling as required by its lifetime contract. Nothing is logged here.
"""

import json
import math


class EnvelopeDecodeError(ValueError):
    """Fixed-code malformed input refusal, never a rich parser diagnostic."""


class _InvalidJSON(Exception):
    """Internal parser-hook refusal; never crosses the decoding boundary."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJSON
        result[key] = value
    return result


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise _InvalidJSON
    return value


def _reject_constant(_token: str) -> None:
    raise _InvalidJSON


def _decode_existing_envelope(raw: bytes) -> dict:
    """Return the complete decoded envelope, without accepting payload semantics.

    Only exact bytes and exact outer version=2/minor=1/key=edge_rules_net with
    exact dict data/schema=3 are accepted. Unknown fields remain untouched.
    """
    if type(raw) is not bytes:
        raise EnvelopeDecodeError("bad_input")

    invalid = False
    try:
        envelope = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_float=_finite_float,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, _InvalidJSON):
        invalid = True
    # Raise AFTER the parser exception unwinds: even a suppressed cause would
    # otherwise leave its JSONDecodeError.doc reachable through __context__.
    if invalid:
        raise EnvelopeDecodeError("invalid_json")

    if (
        type(envelope) is not dict
        or type(envelope.get("version")) is not int
        or envelope["version"] != 2
        or type(envelope.get("minor_version")) is not int
        or envelope["minor_version"] != 1
        or type(envelope.get("key")) is not str
        or envelope["key"] != "edge_rules_net"
    ):
        raise EnvelopeDecodeError("invalid_envelope")
    data = envelope.get("data")
    if (
        type(data) is not dict
        or type(data.get("schema")) is not int
        or data["schema"] != 3
    ):
        raise EnvelopeDecodeError("invalid_payload")
    return envelope
