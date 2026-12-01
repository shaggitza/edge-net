"""Pure UNWIRED checker of the legacy model-emitter wire language.

Success is framing, model consistency and supplied-anchor signature verification,
NOT native executable validation, freshness, root validation or install permission.
In particular parse_image extracts a prefix: opaque suffixes and missing instruction
tails accepted by that model remain accepted here. No signing or recovery occurs.

Returned records contain only detached immutable summaries, never temporary Rules
or images. This is object reachability, not cryptographic erasure or worker lifetime
containment. Fixed errors are raised after expected parser exceptions unwind, but
ambient caller context and traceback locals can still retain input/temporaries.
These trusted-worker errors are NOT a UI sanitization/security boundary; a future
worker must dispose of exceptions. Fatal/resource/unexpected errors escape.
"""

import hashlib
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import net_model as model


class LegacyWireError(ValueError):
    """Finite (phase, code) diagnostics only; nothing is logged."""


class _CheckedRevocation(NamedTuple):
    node: int
    generation: int
    public_key: bytes


class _CheckedRule(NamedTuple):
    automation_id: str
    digest: bytes
    candidates: tuple[int, ...]
    symbol_owners: tuple[int, ...]


class _CheckedBundle(NamedTuple):
    epoch: int
    rules: tuple[_CheckedRule, ...]


class _Cursor:
    __slots__ = ("offset", "phase", "raw")

    def __init__(self, raw: bytes, phase: str):
        self.raw = raw
        self.offset = 0
        self.phase = phase

    def require(self, condition):
        if not condition:
            raise LegacyWireError(self.phase, "invalid_shape")

    def remaining(self):
        return len(self.raw) - self.offset

    def take(self, size):
        self.require(0 <= size <= self.remaining())
        value = self.raw[self.offset:self.offset + size]
        self.offset += size
        return value

    def number(self, size):
        return int.from_bytes(self.take(size), "big")

    def text(self, maximum=255):
        size = self.number(1)
        self.require(size <= maximum)
        raw = self.take(size)
        invalid = False
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            invalid = True
        if invalid:
            raise LegacyWireError("rule", "invalid_shape")
        self.require("\0" not in value)
        return value

    def end(self):
        self.require(self.remaining() == 0)


def _inputs(raw, anchor_public_key):
    if type(raw) is not bytes or type(anchor_public_key) is not bytes or len(anchor_public_key) != 32:
        raise LegacyWireError("input", "bad_input")


def _check_legacy_revocation(raw: bytes, anchor_public_key: bytes) -> _CheckedRevocation:
    """Check only ROLE_REVOKED ENC1, not a generic certificate or root binding."""
    _inputs(raw, anchor_public_key)
    cursor = _Cursor(raw, "cert")
    cursor.require(len(raw) == 106 and cursor.take(4) == b"ENC1")
    node, roles, generation = cursor.number(1), cursor.number(1), cursor.number(4)
    cursor.require(model.valid_node(node) and roles == model.ROLE_REVOKED and generation >= 1)
    public_key, signature = cursor.take(32), cursor.take(64)
    cursor.end()
    invalid = False
    try:
        Ed25519PublicKey.from_public_bytes(public_key)
    except ValueError:
        invalid = True
    if invalid or not model.verify(anchor_public_key, raw[:42], signature):
        raise LegacyWireError("cert", "invalid_crypto")
    return _CheckedRevocation(node, generation, public_key)


def _catalog(raw: bytes, anchor_public_key: bytes):
    cursor = _Cursor(raw, "catalog")
    cursor.require(len(raw) <= model.MAX_PACKET and cursor.take(4) == b"ENM1")
    epoch, count = cursor.number(4), cursor.number(1)
    cursor.require(1 <= epoch <= model.MAX_EPOCH and count <= model.MAX_MESH_RULES)
    cursor.require(cursor.remaining() == count * 16 + 64)
    digests = tuple(cursor.take(16) for _ in range(count))
    cursor.require(tuple(sorted(set(digests))) == digests)
    signature = cursor.take(64)
    cursor.end()
    if not model.verify(anchor_public_key, raw[:-64], signature):
        raise LegacyWireError("catalog", "invalid_crypto")
    return epoch, digests


def _rule(raw: bytes):
    cursor = _Cursor(raw, "rule")
    cursor.require(len(raw) <= model.MAX_RULE_BYTES)
    magic = cursor.take(4)
    cursor.require(magic in (b"ENR2", b"ENR3"))
    automation_id, version = cursor.text(), cursor.number(4)
    cursor.require(automation_id != "" and version >= 1)
    mode = cursor.number(1) if magic == b"ENR3" else model.MODE_ACTION
    cursor.require(mode == (model.MODE_STATE if magic == b"ENR3" else model.MODE_ACTION))
    count = cursor.number(1)
    cursor.require(count <= model.MAX_CANDIDATES and count <= cursor.remaining())
    candidates = list(cursor.take(count))
    cursor.require(len(set(candidates)) == count and all(model.valid_node(n) for n in candidates))
    size = cursor.number(2)
    cursor.require(size <= model.MAX_RULE_BYTES)
    image = cursor.take(size)
    count = cursor.number(1)
    cursor.require(1 <= count <= model.MAX_TRIGGERS and count * 7 <= cursor.remaining())
    triggers = []
    for _ in range(count):
        trigger_id, entity, flags = cursor.text(model.MAX_TRIGGER_ID), cursor.text(), cursor.number(1)
        cursor.require(flags & ~15 == 0 and (not flags & 4 or flags & 1) and (not flags & 8 or flags & 2))
        has_from, has_to = bool(flags & 1), bool(flags & 2)
        from_state = cursor.text() if has_from and not flags & 4 else None
        to_state = cursor.text() if has_to and not flags & 8 else None
        hold_ms = cursor.number(4)
        cursor.require(hold_ms <= model.MAX_HOLD_MS)
        triggers.append(model.Trigger(trigger_id, entity, has_from, from_state, has_to, to_state, hold_ms))
    count = cursor.number(1)
    cursor.require(count <= model.MAX_SYMBOLS and count * 6 <= cursor.remaining())
    symbols = []
    for _ in range(count):
        entity, key = cursor.text(), cursor.text(model.MAX_KEY)
        node, topic, kind, access = (cursor.number(1) for _ in range(4))
        symbols.append(model.Symbol(entity, key, node, topic, kind, access))
    cursor.end()
    invalid = False
    try:
        rule = model.Rule(automation_id, image, triggers, symbols, candidates, version, mode)
    except (model.NetModelError, UnicodeDecodeError, IndexError):
        # Rule construction calls the existing prefix extractor, including its
        # unchecked symbol indexes. Do not extend this catch over other code.
        invalid = True
    if invalid:
        raise LegacyWireError("rule", "invalid_shape")
    try:
        model.validate_rule(rule)
        identical = rule.encode() == raw
    except model.NetModelError:
        invalid = True
    if invalid or not identical:
        raise LegacyWireError("rule", "invalid_shape")
    return rule


def _check_legacy_bundle(raw: bytes, anchor_public_key: bytes) -> _CheckedBundle:
    """Verify ENU1 with temporary model Rules, then return detached summaries.

    Payload order is preserved; catalog digests alone are sorted. Cross-owner
    grants are checked for EVERY symbol owner, not merely executor candidates.
    No retained-owner/live32/history or root epoch0 policy belongs here.
    """
    _inputs(raw, anchor_public_key)
    cursor = _Cursor(raw, "bundle")
    cursor.require(len(raw) <= model.MAX_BUNDLE and cursor.take(4) == b"ENU1")
    catalog_size = cursor.number(2)
    cursor.require(catalog_size <= cursor.remaining())
    if catalog_size > model.MAX_PACKET:
        raise LegacyWireError("catalog", "invalid_shape")
    epoch, digests = _catalog(cursor.take(catalog_size), anchor_public_key)
    count = cursor.number(1)
    cursor.require(count <= model.MAX_MESH_RULES and count * 2 <= cursor.remaining())
    rules, summaries = [], []
    ids, actual_digests, owners = set(), set(), set()
    total = 0
    for _ in range(count):
        size = cursor.number(2)
        total += size
        cursor.require(size <= model.MAX_RULE_BYTES and total <= model.MAX_RULE_MEMORY)
        encoded = cursor.take(size)
        rule = _rule(encoded)
        digest = hashlib.sha256(encoded).digest()[:16]
        if rule.automation_id in ids or digest in actual_digests:
            raise LegacyWireError("bundle", "inconsistent_bundle")
        ids.add(rule.automation_id)
        actual_digests.add(digest)
        rules.append(rule)
        symbol_owners = tuple(symbol.node for symbol in rule.symbols)
        owners.update(symbol_owners)
        summaries.append(_CheckedRule(rule.automation_id, digest, tuple(rule.candidates), symbol_owners))
    cursor.end()
    if len(digests) != count or actual_digests != set(digests):
        raise LegacyWireError("bundle", "inconsistent_bundle")
    invalid = False
    try:
        for owner in owners:
            model.node_entries(rules, owner)
    except model.NetModelError:
        invalid = True
    if invalid:
        raise LegacyWireError("bundle", "inconsistent_bundle")
    return _CheckedBundle(epoch, tuple(summaries))
