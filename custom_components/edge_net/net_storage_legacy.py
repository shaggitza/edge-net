"""Pure UNWIRED existing-schema3 semantics for a future trusted worker.

Input must be the exact primitive JSON data dict from C01 (not arbitrary Python
objects or future candidates). Inspect only: unknowns and original crypto text
are untouched. Results are detached fixed metadata, never operational permission,
latest-history proof, native executable validation or receiver installability.
Blocked evidence must not fall through to the old Registry. No repair is done.

Whole-root/scalar/history/PEM/hex resources remain unbounded and unaccepted.
Expected failures have fixed diagnostics after internal exceptions unwind, but
ambient context and traceback locals can retain the root and temporary private
key. This is NOT a sanitizer/erasure/lifetime boundary; worker disposal is future
scope. Fatal/resource/unexpected failures escape unchanged.
"""

import math
from typing import NamedTuple

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import net_model as model
from . import net_storage_wire as wire

HISTORY_LOWER_BOUND = 1
NORMALIZATION_PENDING = 2
RESERVATION_AMBIGUOUS = 4
REFERENCE_UNRESOLVED = 8
CREDENTIAL_INCOMPLETE = 16
WIRE_UNREPRESENTABLE = 32
READER_CONTEXT_INCOMPLETE = 64


class LegacyValidationError(ValueError):
    """Fixed (phase, code) only; no input diagnostics or logging."""


class _LegacyValidation(NamedTuple):
    classification: str
    flags: int
    missing_defaults: int


def _shape(condition):
    if not condition:
        raise LegacyValidationError("shape", "invalid_shape")


def _field(row, name, kind):
    _shape(name in row and type(row[name]) is kind)
    return row[name]


def _integer(row, name, minimum, maximum=None):
    value = _field(row, name, int)
    _shape(value >= minimum and (maximum is None or value <= maximum))
    return value


def _mapping(row, name):
    value = _field(row, name, dict)
    _shape(all(type(key) is str for key in value))
    return value


def _hex(value, size=None):
    _shape(type(value) is str)
    invalid = False
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        invalid = True
    if invalid or (size is not None and len(decoded) != size):
        raise LegacyValidationError("crypto", "invalid_crypto")
    return decoded


def _anchor_public(value):
    _shape(type(value) is str)
    invalid = False
    try:
        encoded = value.encode()
    except UnicodeEncodeError:
        invalid = True
    if invalid:
        raise LegacyValidationError("crypto", "invalid_crypto")
    try:
        anchor = model.Anchor.from_pem(encoded)
    except (model.NetModelError, ValueError, TypeError, UnsupportedAlgorithm):
        invalid = True
    if invalid:
        raise LegacyValidationError("crypto", "invalid_crypto")
    return anchor.public_key


def _node_public(value):
    decoded = _hex(value, 32)
    invalid = False
    try:
        Ed25519PublicKey.from_public_bytes(decoded)
    except ValueError:
        invalid = True
    if invalid:
        raise LegacyValidationError("crypto", "invalid_crypto")
    return decoded


def _wire_error(code):
    # Called only after an expected wire exception has unwound.
    if code == "invalid_crypto":
        raise LegacyValidationError("crypto", "invalid_crypto")
    if code == "invalid_shape":
        raise LegacyValidationError("shape", "invalid_shape")
    raise LegacyValidationError("binding", "inconsistent_bundle")


def _revocation(raw, public):
    code = None
    try:
        result = wire._check_legacy_revocation(raw, public)
    except wire.LegacyWireError as error:
        if error.args[1] not in ("invalid_crypto", "invalid_shape", "inconsistent_bundle"):
            raise
        code = error.args[1]
    if code is not None:
        _wire_error(code)
    return result


def _bundle(raw, public):
    code = None
    try:
        result = wire._check_legacy_bundle(raw, public)
    except wire.LegacyWireError as error:
        if error.args[1] not in ("invalid_crypto", "invalid_shape", "inconsistent_bundle"):
            raise
        code = error.args[1]
    if code is not None:
        _wire_error(code)
    return result


def _references(row, name, maximum=None, unique=False):
    values = _field(row, name, list)
    _shape(maximum is None or len(values) <= maximum)
    _shape(all(type(value) is int and 1 <= value <= model.MAX_NODE_ID for value in values))
    duplicate = len(set(values)) != len(values)
    _shape(not unique or not duplicate)
    return values, duplicate


def _reserve(counts, value):
    counts[value] = counts.get(value, 0) + 1
    return RESERVATION_AMBIGUOUS if counts[value] > 1 else 0


def _cached_topics(topics):
    _shape(type(topics) is list)
    flags, numbers, keys = 0, set(), {}
    fields = {"topic": int, "key": str, "name": str, "domain": str,
              "kind": str, "commandable": bool, "foreign": bool}
    for row in topics:
        _shape(type(row) is dict)
        for name, kind in fields.items():
            if name not in row or row[name] is None:
                flags |= READER_CONTEXT_INCOMPLETE
            else:
                _shape(type(row[name]) is kind)
        number, key, kind = row.get("topic"), row.get("key"), row.get("kind")
        if number is not None:
            _shape(1 <= number <= 255)
            if number in numbers:
                flags |= READER_CONTEXT_INCOMPLETE
            numbers.add(number)
        if kind is not None:
            _shape(kind in ("state", "event"))
        if key is not None:
            # No valid_key/UTF8/length check on this placement cache.
            if model.ENTITY.fullmatch(key) is None:
                flags |= READER_CONTEXT_INCOMPLETE
            declaration = (number, kind, row.get("commandable"), row.get("foreign"))
            if key in keys and keys[key] != declaration:
                flags |= READER_CONTEXT_INCOMPLETE
            keys[key] = declaration
    return flags


def _member_topics(row):
    topics = _field(row, "topics", list)
    _shape(len(topics) <= 8)
    flags, keys = 0, set()
    for topic in topics:
        _shape(type(topic) is dict)
        key = _field(topic, "key", str)
        _field(topic, "commandable", bool)
        invalid = False
        try:
            valid = model.valid_key(key)
        except UnicodeEncodeError:
            invalid = True
        _shape(not invalid and valid)
        if key in keys:
            flags |= READER_CONTEXT_INCOMPLETE
        keys.add(key)
    return topics, flags


def _deployed_id(value):
    invalid = False
    try:
        encoded = value.encode()
    except UnicodeEncodeError:
        invalid = True
    _shape(not invalid and value != "" and "\0" not in value and len(encoded) <= 255)


def _validate_existing_schema3(data: dict) -> _LegacyValidation:
    """Inspect C01-existing-file primitive JSON, without modifying or publishing it."""
    if type(data) is not dict or type(data.get("schema")) is not int or data["schema"] != 3:
        raise LegacyValidationError("shape", "bad_input")
    public = _anchor_public(_field(data, "anchor", str))
    epoch = _integer(data, "epoch", 0, model.MAX_EPOCH)
    bundle_text = _field(data, "bundle", str)
    rules, leaving, nodes = (_mapping(data, name) for name in ("rules", "leaving", "nodes"))
    if epoch == 0 and (bundle_text != "" or rules or leaving):
        raise LegacyValidationError("binding", "inconsistent_bundle")
    flags, missing = HISTORY_LOWER_BOUND, 0
    for name, bit in (("members", 1), ("modes", 2)):
        if name not in data:
            missing |= bit
    if missing:
        flags |= NORMALIZATION_PENDING
    members = _mapping(data, "members") if "members" in data else {}
    modes = _mapping(data, "modes") if "modes" in data else {}
    for value in modes.values():
        _shape(type(value) is str)
        if value not in ("action", "state"):
            flags |= READER_CONTEXT_INCOMPLETE
    if nodes.keys() & members.keys():
        flags |= READER_CONTEXT_INCOMPLETE

    node_ids, node_keys, addresses, member_ids, member_keys = {}, {}, {}, {}, {}
    references = []
    for location, row in nodes.items():
        _shape(type(row) is dict)
        node = _integer(row, "node", 1, model.MAX_NODE_ID)
        _field(row, "name", str)
        key = _node_public(_field(row, "public_key", str))
        roles = _integer(row, "roles", 0, model.ROLE_MASK)
        generation = _integer(row, "generation", 0)
        revoked = _field(row, "revoked", bool)
        _shape("revocation" in row)
        if generation > 0xFFFFFFFF:
            flags |= WIRE_UNREPRESENTABLE
        if (generation == 0 and roles != 0) or (revoked and row["revocation"] is None):
            flags |= CREDENTIAL_INCOMPLETE
        if roles not in (0, 2, 3):
            flags |= READER_CONTEXT_INCOMPLETE
        for name in ("willing", "gateway"):
            if name not in row:
                flags |= READER_CONTEXT_INCOMPLETE
            else:
                _field(row, name, bool)
        if "roam" in row:
            _field(row, "roam", bool)
        if "topics" in row:
            flags |= _cached_topics(row["topics"])
        if row["revocation"] is not None:
            checked = _revocation(_hex(row["revocation"], 106), public)
            if not revoked or (checked.node, checked.generation, checked.public_key) != (node, generation, key):
                raise LegacyValidationError("binding", "inconsistent_bundle")
        flags |= _reserve(node_ids, node) | _reserve(addresses, node) | _reserve(node_keys, key)
        _, separator, suffix = location.rpartition("#")
        if separator and suffix and all("0" <= char <= "9" for char in suffix):
            if not revoked or suffix.lstrip("0") != str(node):
                flags |= RESERVATION_AMBIGUOUS

    for row in members.values():
        _shape(type(row) is dict)
        member = _integer(row, "member", 1, 255)
        _field(row, "name", str)
        generation = _integer(row, "generation", 0)
        key_text = _field(row, "key", str)
        key = _hex(key_text, 32) if key_text != "" else None
        _shape("entry" in row)
        entry = row["entry"]
        if entry is not None:
            _shape(type(entry) is int and 1 <= entry <= model.MAX_NODE_ID)
            references.append(entry)
        topics, topic_flags = _member_topics(row)
        flags |= topic_flags
        _field(row, "synced", bool)
        _field(row, "revoked", bool)
        _shape("since" in row and type(row["since"]) in (int, float))
        if type(row["since"]) is float:
            _shape(math.isfinite(row["since"]))
        if "proven" in row and _integer(row, "proven", 0) > generation:
            flags |= CREDENTIAL_INCOMPLETE
        if generation == 0 or key is None or entry is None:
            flags |= CREDENTIAL_INCOMPLETE
        if generation > 65535 or (generation > 0 and not topics):
            flags |= WIRE_UNREPRESENTABLE
        flags |= _reserve(member_ids, member)
        if key is not None:
            flags |= _reserve(member_keys, key)
        if "address" in row:
            address = _integer(row, "address", 0, model.MAX_NODE_ID)
            if address:
                flags |= _reserve(addresses, address)
        for name in ("retire", "tried", "hosts"):
            if name == "hosts" and name not in row:
                continue
            values, duplicate = _references(row, name)
            references.extend(values)
            if duplicate:
                flags |= READER_CONTEXT_INCOMPLETE

    _shape(len(rules) <= model.MAX_MESH_RULES)
    metadata = {}
    for automation_id, row in rules.items():
        _deployed_id(automation_id)
        _shape(type(row) is dict)
        digest = _hex(_field(row, "digest", str), 16)
        candidates, _ = _references(row, "candidates", model.MAX_CANDIDATES, unique=True)
        metadata[automation_id] = (digest, tuple(candidates))
    for row in leaving.values():
        _shape(type(row) is dict)
        _integer(row, "epoch", 1, epoch)
        candidates, duplicate = _references(row, "candidates")
        references.extend(candidates)
        if duplicate:
            flags |= READER_CONTEXT_INCOMPLETE

    if epoch != 0:
        checked = _bundle(_hex(bundle_text), public)
        if checked.epoch != epoch or metadata != {
            rule.automation_id: (rule.digest, rule.candidates) for rule in checked.rules
        }:
            raise LegacyValidationError("binding", "inconsistent_bundle")
        for rule in checked.rules:
            references.extend(rule.candidates)
            if any(addresses.get(owner, 0) != 1 for owner in rule.symbol_owners):
                flags |= REFERENCE_UNRESOLVED
    if any(node_ids.get(node, 0) != 1 for node in references):
        flags |= REFERENCE_UNRESOLVED
    classification = "representable_legacy" if flags == HISTORY_LOWER_BOUND else "blocked_legacy"
    return _LegacyValidation(classification, flags, missing)
