"""Synthetic, memory-only legacy MODEL-emitter checks; no native validity claim.

Keys/signatures are freshly generated only in tests and never persisted/logged.
The existing pure compiler helper is an oracle, not its native simulator fixture.
Some capacity fixtures use model-accepted ENP1 prefixes, NOT executable programs.
"""

import ast
import builtins
import dataclasses
import importlib
import io
import os
import struct
import sys
import threading
import types
from pathlib import Path

import pytest
from test_net_sim import PROGRAMS, ROOT, TOPICS

PACKAGE = "_wire_leaf_tests"
package = types.ModuleType(PACKAGE)
package.__path__ = [str(ROOT / "custom_components/edge_net")]
sys.modules.setdefault(PACKAGE, package)
wire = importlib.import_module(PACKAGE + ".net_storage_wire")
net = wire.model
SOURCE = ROOT / "custom_components/edge_net/net_storage_wire.py"


@pytest.fixture
def anchor():
    return net.Anchor()


def base_rule(mode=0):
    return net.plan_rule(*PROGRAMS["switch_on"], TOPICS, [1], mode=mode)


def prefix_image(automation_id, entities=(), *, bad_index=False, commands=()):
    """Known extraction layout; deliberately no executable instruction tail."""
    def text(value):
        raw = value.encode()
        return struct.pack("<H", len(raw)) + raw

    out = b"ENP1" + text(automation_id) + bytes(32) + bytes([0, 1])
    out += struct.pack("<H", len(entities)) + b"".join(text(e) for e in entities)
    out += struct.pack("<H", len(entities) if not bad_index else 1)
    if bad_index:
        out += struct.pack("<BHHI", 1, len(entities), 0, 0)
    else:
        out += b"".join(struct.pack("<BHHI", 1, i, 0, 0) for i in range(len(entities)))
    out += struct.pack("<HH", 0, bool(commands))
    if commands:
        out += bytes([0, 1, 0]) + struct.pack("<H", len(commands))
        out += b"".join(struct.pack("<H", i) for i in commands)
    assert len(out) >= 48
    return out


def capacity_rule(name="capacity", owners=(1,), *, topics=None, both=False):
    entities = tuple(f"sensor.s{i:02}" for i in range(len(owners)))
    topics = topics or tuple(range(1, len(owners) + 1))
    image = prefix_image(name, entities, commands=tuple(range(len(owners))) if both else ())
    rule = net.Rule(name, image, [net.Trigger("", entities[0])], [
        net.Symbol(entity, entity, owner, topic, access=3 if both else 1)
        for entity, owner, topic in zip(entities, owners, topics, strict=True)
    ], [])
    net.validate_rule(rule)
    return rule


def raw_rule(rule=None, **overrides):
    """Independent field encoder for signed malformed cases, with named offsets."""
    rule = rule or base_rule()
    values = {
        "magic": b"ENR3" if rule.mode else b"ENR2", "automation_id": rule.automation_id,
        "version": rule.version, "mode": rule.mode, "candidates": rule.candidates,
        "image": rule.image, "triggers": rule.triggers, "symbols": rule.symbols,
    } | overrides
    out, offsets = bytearray(), {}

    def put(name, value):
        offsets[name] = len(out)
        out.extend(value)

    def text(name, value):
        raw = value if type(value) is bytes else value.encode()
        put(name + ".length", bytes([len(raw)]))
        put(name, raw)

    put("magic", values["magic"])
    text("automation_id", values["automation_id"])
    put("version", struct.pack(">I", values["version"]))
    if values["magic"] == b"ENR3":
        put("mode", bytes([values["mode"]]))
    put("candidates.count", bytes([len(values["candidates"])]))
    put("candidates", bytes(values["candidates"]))
    put("image.length", struct.pack(">H", len(values["image"])))
    put("image", values["image"])
    put("triggers.count", bytes([len(values["triggers"])]))
    for i, trigger in enumerate(values["triggers"]):
        t = dataclasses.asdict(trigger) if dataclasses.is_dataclass(trigger) else trigger
        prefix = f"trigger.{i}."
        text(prefix + "id", t["id"])
        text(prefix + "entity", t["entity"])
        flags = t.get("flags", int(t["has_from"]) | int(t["has_to"]) << 1 |
                      int(t["has_from"] and t["from_state"] is None) << 2 |
                      int(t["has_to"] and t["to_state"] is None) << 3)
        put(prefix + "flags", bytes([flags]))
        if flags & 1 and not flags & 4:
            text(prefix + "from", t["from_state"])
        if flags & 2 and not flags & 8:
            text(prefix + "to", t["to_state"])
        put(prefix + "hold", struct.pack(">I", t["hold_ms"]))
    put("symbols.count", bytes([len(values["symbols"])]))
    for i, symbol in enumerate(values["symbols"]):
        s = dataclasses.asdict(symbol) if dataclasses.is_dataclass(symbol) else symbol
        prefix = f"symbol.{i}."
        text(prefix + "entity", s["entity"])
        text(prefix + "key", s["key"])
        for field in ("node", "topic", "kind", "access"):
            put(prefix + field, bytes([s[field]]))
    return bytes(out), offsets


def catalog(anchor, digests=(), epoch=1, count=None):
    body = b"ENM1" + struct.pack(">IB", epoch, len(digests) if count is None else count) + b"".join(digests)
    return body + anchor.sign(body)


def bundle(anchor, rules=(), *, cat=None, epoch=1, count=None):
    cat = catalog(anchor, sorted(net.hashlib.sha256(r).digest()[:16] for r in rules), epoch) if cat is None else cat
    return (b"ENU1" + struct.pack(">H", len(cat)) + cat + bytes([len(rules) if count is None else count]) +
            b"".join(struct.pack(">H", len(r)) + r for r in rules))


def changed(raw, offset, replacement):
    return raw[:offset] + replacement + raw[offset + len(replacement):]


def refusal(call, raw, key, phase, code="invalid_shape"):
    with pytest.raises(wire.LegacyWireError) as caught:
        call(raw, key)
    error = caught.value
    assert type(error) is wire.LegacyWireError
    assert error.args == (phase, code)
    assert str(error) == str((phase, code))
    assert repr(error) == f"LegacyWireError({phase!r}, {code!r})"
    assert error.__cause__ is None and error.__context__ is None
    assert vars(error) == {}
    return error


def bad_rule(anchor, raw, phase="rule", code="invalid_shape"):
    return refusal(wire._check_legacy_bundle, bundle(anchor, [raw]), anchor.public_key, phase, code)


class BytesSubclass(bytes):
    pass


class Uncoercible:
    def __bytes__(self):
        pytest.fail("coercion forbidden")

    def __repr__(self):
        pytest.fail("formatting input forbidden")


@pytest.mark.parametrize("function", [wire._check_legacy_revocation, wire._check_legacy_bundle])
@pytest.mark.parametrize("value", [None, 1, "", bytearray(), memoryview(b""), BytesSubclass(), Uncoercible()])
def test_exact_types_no_coercion(function, value):
    refusal(function, value, bytes(32), "input", "bad_input")
    refusal(function, b"", value, "input", "bad_input")


@pytest.mark.parametrize("size", [0, 1, 31, 33, 64])
def test_exact_anchor_length(size):
    for function in (wire._check_legacy_revocation, wire._check_legacy_bundle):
        refusal(function, b"", bytes(size), "input", "bad_input")


def test_revocation_detached_fields_boundaries_and_all_truncations(anchor):
    node_key = net.Anchor().public_key
    for node, generation in ((1, 1), (253, 0xFFFFFFFF)):
        raw = net.encode_cert(anchor, node, node_key, 4, generation)
        before = bytes(raw)
        result = wire._check_legacy_revocation(raw, anchor.public_key)
        assert result._fields == ("node", "generation", "public_key")
        assert result == (node, generation, node_key)
        assert type(result.public_key) is bytes and result.public_key is not raw
        with pytest.raises(AttributeError):
            result.node = 2
        assert raw == before
    for end in range(106):
        refusal(wire._check_legacy_revocation, raw[:end], anchor.public_key, "cert")
    refusal(wire._check_legacy_revocation, raw + b"x", anchor.public_key, "cert")


@pytest.mark.parametrize("roles", [i for i in range(256) if i != 4])
def test_revocation_only_not_generic_certificate(anchor, roles):
    body = b"ENC1" + struct.pack(">BBI", 1, roles, 1) + net.Anchor().public_key
    refusal(wire._check_legacy_revocation, body + anchor.sign(body), anchor.public_key, "cert")


@pytest.mark.parametrize("field,value", [("magic", b"BAD1"), ("node", 0), ("node", 254), ("node", 255),
                                        ("generation", 0)])
def test_signed_cert_single_shape_fault(anchor, field, value):
    raw = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    offsets = {"magic": (0, value), "node": (4, bytes([value]) if type(value) is int else b""),
               "generation": (6, struct.pack(">I", value) if type(value) is int else b"")}
    offset, replacement = offsets[field]
    body = changed(raw[:42], offset, replacement)
    refusal(wire._check_legacy_revocation, body + anchor.sign(body), anchor.public_key, "cert")


def test_cert_crypto_body_signature_and_foreign_anchor(anchor):
    raw = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    for offset in (4, 9, 10, 41, 42, 105):
        mutated = changed(raw, offset, bytes([raw[offset] ^ 2]))
        refusal(wire._check_legacy_revocation, mutated, anchor.public_key, "cert", "invalid_crypto")
    refusal(wire._check_legacy_revocation, raw, net.Anchor().public_key, "cert", "invalid_crypto")


@pytest.mark.parametrize("epoch", [1, net.MAX_EPOCH])
def test_signed_positive_empty_bundle_not_epoch0(anchor, epoch):
    raw = net.encode_bundle(anchor, epoch, [])
    assert wire._check_legacy_bundle(raw, anchor.public_key) == (epoch, ())
    refusal(wire._check_legacy_bundle, b"", anchor.public_key, "bundle")


@pytest.mark.parametrize("epoch", [0, net.MAX_EPOCH + 1, 0xFFFFFFFF])
def test_signed_catalog_bad_epoch(anchor, epoch):
    refusal(wire._check_legacy_bundle, bundle(anchor, cat=catalog(anchor, epoch=epoch)), anchor.public_key, "catalog")


def test_model_oracle_both_modes_reordering_detachment_and_original_inputs(anchor):
    first = base_rule()
    second = capacity_rule("second", (1, 1, 40), topics=(10, 11, 1))
    second.candidates = [253, 1, 40, 2]
    second.mode, second.version = 1, 0xFFFFFFFF
    rules = [second, first]
    raw = net.encode_bundle(anchor, 12, rules)
    before = bytes(raw)
    result = wire._check_legacy_bundle(raw, anchor.public_key)
    assert result._fields == ("epoch", "rules")
    assert result.epoch == 12
    assert [r.automation_id for r in result.rules] == [r.automation_id for r in rules]
    for checked, rule in zip(result.rules, rules, strict=True):
        assert checked._fields == ("automation_id", "digest", "candidates", "symbol_owners")
        assert checked.digest == rule.digest
        assert checked.candidates == tuple(rule.candidates)
        assert checked.symbol_owners == tuple(s.node for s in rule.symbols)
        with pytest.raises(AttributeError):
            checked.digest = b""
    rules[0].candidates.clear()
    rules[0].symbols.clear()
    assert result.rules[0].candidates == (253, 1, 40, 2)
    assert result.rules[0].symbol_owners == (1, 1, 40)
    assert raw == before
    # Explicitly traverse only the output graph, not the interpreter's globals.
    def immutable(value):
        assert type(value) in (int, str, bytes, tuple, wire._CheckedBundle, wire._CheckedRule)
        assert not hasattr(value, "__dict__")
        if isinstance(value, tuple):
            for item in value:
                immutable(item)
    immutable(result)
    assert all(value is not raw for value in result.rules)
    with pytest.raises(AttributeError):
        result.rules = ()


def test_all_outer_truncations_trailing_and_single_byte_mutations(anchor):
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    for end in range(len(raw)):
        with pytest.raises(wire.LegacyWireError) as caught:
            wire._check_legacy_bundle(raw[:end], anchor.public_key)
        assert caught.value.args in (("bundle", "invalid_shape"), ("catalog", "invalid_shape"))
    refusal(wire._check_legacy_bundle, raw + b"x", anchor.public_key, "bundle")
    # Every position is mutated finitely. Some remain valid model-emitted Rules;
    # only successes matching a newly verified catalog could be accepted.
    for offset in range(len(raw)):
        with pytest.raises(wire.LegacyWireError):
            wire._check_legacy_bundle(changed(raw, offset, bytes([raw[offset] ^ 128])), anchor.public_key)


def test_every_rule_and_catalog_truncation_inside_complete_wrappers(anchor):
    raw = base_rule().encode()
    for end in range(len(raw)):
        bad_rule(anchor, raw[:end])
    cat = catalog(anchor)
    for end in range(len(cat)):
        refusal(wire._check_legacy_bundle, bundle(anchor, cat=cat[:end]), anchor.public_key, "catalog")
    refusal(wire._check_legacy_bundle, bundle(anchor, cat=cat + b"x"), anchor.public_key, "catalog")


@pytest.mark.parametrize("fault", ["magic", "catalog_length", "count", "rule_length", "size", "raw_memory"])
def test_bundle_outer_bounds(anchor, fault):
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    catalog_size = int.from_bytes(raw[4:6], "big")
    if fault == "magic":
        raw = changed(raw, 0, b"BAD1")
    elif fault == "catalog_length":
        raw = changed(raw, 4, b"\xff\xff")
    elif fault == "count":
        raw = changed(raw, 6 + catalog_size, bytes([49]))
    elif fault == "rule_length":
        raw = changed(raw, 7 + catalog_size, struct.pack(">H", 4097))
    elif fault == "size":
        raw += bytes(net.MAX_BUNDLE + 1 - len(raw))
    else:
        rules = []
        for i in range(9):
            rule = capacity_rule(f"padded{i}", (i + 1,))
            original_size = len(rule.encode())
            rule.image += bytes(4096 - original_size)
            assert len(rule.encode()) == 4096
            rules.append(rule.encode())
        raw = bundle(anchor, rules)
        # Remove irrelevant total-size fault: 8x4096 + ninth short Rule fits
        # MAX_BUNDLE but violates raw memory. All individual Rules are valid.
        rules[-1] = capacity_rule("padded8", (9,)).encode()
        raw = bundle(anchor, rules)
        assert net.MAX_RULE_MEMORY < sum(map(len, rules)) and len(raw) <= net.MAX_BUNDLE
    refusal(wire._check_legacy_bundle, raw, anchor.public_key, "bundle")


@pytest.mark.parametrize("fault", ["magic", "count49", "duplicate", "unsorted", "length", "size"])
def test_catalog_shape_limits_signed_malformed(anchor, fault):
    if fault == "magic":
        body = changed(catalog(anchor)[:-64], 0, b"BAD1")
        cat = body + anchor.sign(body)
    elif fault == "count49":
        cat = catalog(anchor, [bytes([i]) * 16 for i in range(49)])
    elif fault == "duplicate":
        cat = catalog(anchor, [bytes(16)] * 2)
    elif fault == "unsorted":
        cat = catalog(anchor, [bytes([1]) * 16, bytes(16)])
    elif fault == "length":
        cat = catalog(anchor, count=1)
    else:
        cat = catalog(anchor) + bytes(net.MAX_PACKET + 1)
    refusal(wire._check_legacy_bundle, bundle(anchor, cat=cat), anchor.public_key, "catalog")


@pytest.mark.parametrize("size,remaining,phase", [
    (1025, 1025, "catalog"),
    (34809, 34810, "catalog"),
    (34810, 34810, "catalog"),
    (1025, 1024, "bundle"),
])
def test_catalog_size_checked_before_copy_preserves_error_phase(monkeypatch, size, remaining, phase):
    raw = b"ENU1" + struct.pack(">H", size) + bytes(remaining)
    assert len(raw) <= net.MAX_BUNDLE
    copied_sizes = []
    original = wire._Cursor.take

    def observe(cursor, count):
        catalog_take = cursor.phase == "bundle" and cursor.offset == 6
        value = original(cursor, count)
        if catalog_take:
            copied_sizes.append(count)
        return value

    monkeypatch.setattr(wire._Cursor, "take", observe)
    refusal(wire._check_legacy_bundle, raw, bytes(32), phase)
    assert copied_sizes == []


def test_catalog_original_signature_not_resigning_and_foreign_anchor(anchor):
    cat = catalog(anchor)
    for offset in (8 + 1, len(cat) - 1):
        bad = changed(cat, offset, bytes([cat[offset] ^ 1]))
        refusal(wire._check_legacy_bundle, bundle(anchor, cat=bad), anchor.public_key, "catalog", "invalid_crypto")
    refusal(wire._check_legacy_bundle, net.encode_bundle(anchor, 1, []), net.Anchor().public_key,
            "catalog", "invalid_crypto")


@pytest.mark.parametrize("fault", ["missing", "extra", "duplicate_payload", "duplicate_id", "digest_mismatch"])
def test_cross_rule_and_catalog_inconsistency(anchor, fault):
    raw = base_rule().encode()
    digest = net.hashlib.sha256(raw).digest()[:16]
    if fault == "missing":
        value = bundle(anchor, cat=catalog(anchor, [digest]))
    elif fault == "extra":
        value = bundle(anchor, [raw], cat=catalog(anchor))
    elif fault == "duplicate_payload":
        value = bundle(anchor, [raw, raw], cat=catalog(anchor, [digest]))
    elif fault == "duplicate_id":
        other = dataclasses.replace(base_rule(), version=2).encode()
        value = bundle(anchor, [raw, other])
    else:
        value = bundle(anchor, [raw], cat=catalog(anchor, [bytes(16)]))
    refusal(wire._check_legacy_bundle, value, anchor.public_key, "bundle", "inconsistent_bundle")


@pytest.mark.parametrize("field,replacement", [
    ("magic", b"ENR1"), ("version", bytes(4)), ("candidates.count", bytes([5])),
    ("image.length", b"\xff\xff"), ("triggers.count", b"\x00"), ("triggers.count", bytes([17])),
    ("symbols.count", bytes([65])), ("symbol.0.node", b"\x00"), ("symbol.0.node", bytes([254])),
    ("symbol.0.node", bytes([255])), ("symbol.0.topic", b"\x00"), ("symbol.0.topic", bytes([65])),
    ("symbol.0.kind", b"\x00"), ("symbol.0.kind", b"\x03"),
    ("symbol.0.access", b"\x00"), ("symbol.0.access", b"\x04"),
    ("trigger.0.hold", struct.pack(">I", 60001)), ("trigger.0.hold", b"\xff" * 4),
])
def test_rule_single_field_bounds(anchor, field, replacement):
    raw, offsets = raw_rule()
    bad_rule(anchor, changed(raw, offsets[field], replacement))


@pytest.mark.parametrize("mode", [0, 2, 255])
def test_enr3_requires_explicit_state1(anchor, mode):
    raw, _ = raw_rule(base_rule(1), mode=mode)
    bad_rule(anchor, raw)


@pytest.mark.parametrize("candidates", [[0], [254], [255], [1, 1], [1, 2, 3, 4, 5]])
def test_invalid_candidate_domains_duplicates_and_count(anchor, candidates):
    raw, _ = raw_rule(candidates=candidates)
    bad_rule(anchor, raw)


@pytest.mark.parametrize("flags", range(16))
def test_all_trigger_flag_patterns_and_null_presence_rules(anchor, flags):
    trigger = dataclasses.asdict(base_rule().triggers[0])
    trigger.update(flags=flags, has_from=bool(flags & 1), has_to=bool(flags & 2),
                   from_state="" if not flags & 4 else None, to_state="雪" if not flags & 8 else None)
    raw, _ = raw_rule(triggers=[trigger])
    if (flags & 4 and not flags & 1) or (flags & 8 and not flags & 2):
        bad_rule(anchor, raw)
    else:
        expected = net.Trigger(trigger["id"], trigger["entity"], bool(flags & 1),
                               trigger["from_state"] if flags & 1 else None, bool(flags & 2),
                               trigger["to_state"] if flags & 2 else None, trigger["hold_ms"])
        oracle = dataclasses.replace(base_rule(), triggers=[expected])
        net.validate_rule(oracle)
        assert raw == oracle.encode()
        assert wire._check_legacy_bundle(bundle(anchor, [raw]), anchor.public_key).rules[0].digest == oracle.digest


@pytest.mark.parametrize("flags", [16, 32, 64, 128, 255])
def test_reserved_trigger_flags(anchor, flags):
    raw, offsets = raw_rule()
    bad_rule(anchor, changed(raw, offsets["trigger.0.flags"], bytes([flags])))


@pytest.mark.parametrize("field", ["automation_id", "trigger.0.id", "trigger.0.entity", "trigger.0.from",
                                   "trigger.0.to", "symbol.0.entity", "symbol.0.key"])
@pytest.mark.parametrize("fault", ["nul", "utf8", "truncated_text"])
def test_every_text_site_utf8_nul_and_length_framing(anchor, field, fault):
    trigger = dataclasses.replace(base_rule().triggers[0], has_from=True, from_state="from",
                                  has_to=True, to_state="to")
    raw, offsets = raw_rule(triggers=[trigger])
    if fault == "truncated_text":
        # Stop inside the declared text but wrap/sign as a complete Rule object.
        raw = raw[:offsets[field]]
    else:
        raw = changed(raw, offsets[field], b"\x00" if fault == "nul" else b"\xff")
    bad_rule(anchor, raw)


@pytest.mark.parametrize("field", ["id", "from_state", "to_state"])
def test_trigger_text_actual_byte_limits_no_normalization(anchor, field):
    first = base_rule().triggers[0]
    limit = 63 if field == "id" else 255
    value = "雪" * (limit // 3) + "a" * (limit % 3)
    trigger = dataclasses.replace(first, has_from=True, from_state="", has_to=True, to_state=None,
                                  **{field: value}) if field == "id" else dataclasses.replace(
                                      first, has_from=True, has_to=True, **{field: value})
    rule = dataclasses.replace(base_rule(), triggers=[trigger])
    raw = net.encode_bundle(anchor, 1, [rule])
    assert wire._check_legacy_bundle(raw, anchor.public_key).rules[0].digest == rule.digest
    if field == "id":
        too_long = dataclasses.replace(trigger, id=value + "a")
        bad_rule(anchor, raw_rule(triggers=[too_long])[0])
    else:
        # u8 cannot encode256: oversized length with insufficient remaining bytes
        # is covered at every text site, not a fictitious uint9 field.
        assert len(value.encode()) == 255


@pytest.mark.parametrize("length", [0, 1, 255])
def test_automation_id_byte_bounds_and_unicode(anchor, length):
    name = "雪" * (length // 3) + "x" * (length % 3)
    rule = capacity_rule("capacity")
    image = prefix_image(name, ("sensor.s00",))
    raw, _ = raw_rule(rule, automation_id=name, image=image)
    if length == 0:
        bad_rule(anchor, raw)
    else:
        assert wire._check_legacy_bundle(bundle(anchor, [raw]), anchor.public_key).rules[0].automation_id == name


@pytest.mark.parametrize("fault", ["id64", "key65", "keyempty", "keyregex", "entityregex", "missing_symbol",
                                   "duplicate_entity", "duplicate_topic", "access_mismatch", "image_id"])
def test_rule_model_validation_faults(anchor, fault):
    rule = base_rule()
    overrides = {}
    if fault == "id64":
        overrides["triggers"] = [dataclasses.replace(rule.triggers[0], id="t" * 64)]
    elif fault.startswith("key"):
        key = {"key65": "s." + "a" * 63, "keyempty": "", "keyregex": "not.a-key"}[fault]
        overrides["symbols"] = [dataclasses.replace(rule.symbols[0], key=key), *rule.symbols[1:]]
    elif fault == "entityregex":
        overrides["triggers"] = [dataclasses.replace(rule.triggers[0], entity="bad-entity")]
    elif fault == "missing_symbol":
        overrides["symbols"] = rule.symbols[1:]
    elif fault == "duplicate_entity":
        overrides["symbols"] = [*rule.symbols, rule.symbols[-1]]
    elif fault == "duplicate_topic":
        overrides["symbols"] = [rule.symbols[0], dataclasses.replace(rule.symbols[1], node=rule.symbols[0].node,
                                                                   topic=rule.symbols[0].topic), rule.symbols[2]]
    elif fault == "access_mismatch":
        overrides["symbols"] = [dataclasses.replace(rule.symbols[0], access=3), *rule.symbols[1:]]
    else:
        overrides["automation_id"] = "another-id"
    bad_rule(anchor, raw_rule(rule, **overrides)[0])


def test_symbol_noncanonical_order_must_not_be_silently_sorted(anchor):
    rule = base_rule()
    raw, _ = raw_rule(rule, symbols=list(reversed(rule.symbols)))
    bad_rule(anchor, raw)
    # Constructing Rule alone would sort and accept the same logical declaration.
    restored = dataclasses.replace(rule, symbols=list(reversed(rule.symbols)))
    net.validate_rule(restored)
    assert restored.encode() == rule.encode()
    assert raw != rule.encode()


def test_malformed_extraction_index_utf8_and_model_shape_are_fixed_errors(anchor):
    raw, _ = raw_rule(image=prefix_image("switch-on", (), bad_index=True))
    bad_rule(anchor, raw)
    image = changed(base_rule().image, 6, b"\xff")
    bad_rule(anchor, raw_rule(image=image)[0])
    for image in (b"", bytes(47), b"BAD1" + bytes(60), b"ENP1\xff\xff" + bytes(60)):
        bad_rule(anchor, raw_rule(image=image)[0])


def test_model_permitted_suffix_and_missing_instruction_tail_not_native_validation(anchor):
    rule = base_rule()
    suffix = dataclasses.replace(rule, image=rule.image + b"opaque-suffix")
    prefix = dataclasses.replace(rule, image=prefix_image(rule.automation_id,
                                                        ("binary_sensor.wall_switch", "light.bulb_a", "light.bulb_b"),
                                                        commands=(1, 2)))
    # Prefix image reads all3; reflect exactly what parse_image extracts.
    prefix.symbols = [dataclasses.replace(s, access=3 if s.access == 2 else s.access) for s in prefix.symbols]
    for value in (suffix, prefix):
        net.validate_rule(value)
        assert wire._check_legacy_bundle(net.encode_bundle(anchor, 1, [value]), anchor.public_key).rules[0].digest == value.digest
    assert suffix.image.endswith(b"opaque-suffix")
    # No call to Program.load / native receiver is made or claimed.


@pytest.mark.parametrize("count", [1, 16])
def test_trigger_count_boundaries_hold_and_empty_id(anchor, count):
    rule = base_rule()
    rule.triggers = [dataclasses.replace(rule.triggers[0], id="", hold_ms=60000 if i else 0) for i in range(count)]
    assert wire._check_legacy_bundle(net.encode_bundle(anchor, 1, [rule]), anchor.public_key).rules[0].digest == rule.digest


def test_full_symbol_capacity_no_32_owner_cap_and_key64(anchor):
    owners = tuple(range(1, 65))
    rule = capacity_rule(owners=owners, topics=(64,) * 64)
    rule.symbols[0] = dataclasses.replace(rule.symbols[0], key="s." + "x" * 62, kind=net.EVENT)
    assert len(rule.symbols) == 64
    assert wire._check_legacy_bundle(net.encode_bundle(anchor, 1, [rule]), anchor.public_key).rules[0].symbol_owners == owners


@pytest.mark.parametrize("both", [False, True])
@pytest.mark.parametrize("count", [32, 33])
def test_every_owner_grant_limit_including_non_candidates(anchor, both, count):
    # A late owner, never a candidate. Both access directions consume grants.
    owner = 253
    topics_count = (count + 1) // 2 if both else count
    first = capacity_rule("grant-first", (owner,) * 16, both=both)
    second_count = topics_count - 16
    if second_count:
        second = capacity_rule("grant-second", (owner,) * second_count,
                               topics=tuple(range(17, 17 + second_count)), both=both)
        if both and count == 33:
            # One read-only extra topic gives exactly33, not34.
            second = capacity_rule("grant-second", (owner,), topics=(17,))
        rules = [first, second]
    else:
        rules = [first]
    if not both and count == 32:
        # first16 + second16
        assert sum(len(r.symbols) for r in rules) == 32
    value = bundle(anchor, [r.encode() for r in rules])
    if count == 33:
        refusal(wire._check_legacy_bundle, value, anchor.public_key, "bundle", "inconsistent_bundle")
    else:
        assert len(wire._check_legacy_bundle(value, anchor.public_key).rules) == len(rules)


@pytest.mark.parametrize("field,value", [("key", "sensor.other"), ("kind", net.EVENT)])
def test_cross_rule_topic_declaration_conflict_every_symbol_owner(anchor, field, value):
    first, second = capacity_rule("first", (253,)), capacity_rule("second", (253,))
    second.symbols[0] = dataclasses.replace(second.symbols[0], **{field: value})
    raw = bundle(anchor, [first.encode(), second.encode()])
    refusal(wire._check_legacy_bundle, raw, anchor.public_key, "bundle", "inconsistent_bundle")


def test_supported_rule_count_raw_memory_and_rule_size_exact_boundaries(anchor):
    rules = [capacity_rule(f"r{i:02}", (1,)) for i in range(48)]
    value = net.encode_bundle(anchor, 1, rules)
    assert len(wire._check_legacy_bundle(value, anchor.public_key).rules) == 48
    # Exact raw Rule size4096 and total32768, while respecting every owner grant.
    rules = [capacity_rule(f"memory{i}", (i + 1,)) for i in range(8)]
    for rule in rules:
        rule.image += bytes(4096 - len(rule.encode()))
        net.validate_rule(rule)
        assert len(rule.encode()) == 4096
    value = net.encode_bundle(anchor, 1, rules)
    assert sum(len(r.encode()) for r in rules) == net.MAX_RULE_MEMORY
    assert len(wire._check_legacy_bundle(value, anchor.public_key).rules) == 8


@pytest.mark.parametrize("boundary", ["construct", "validate", "encode", "entries", "verify", "key"])
@pytest.mark.parametrize("failure", [MemoryError, RecursionError, RuntimeError, TypeError, SystemExit, KeyboardInterrupt])
def test_unexpected_fatal_and_resource_errors_escape_identity(monkeypatch, anchor, boundary, failure):
    rule, key = base_rule(), anchor.public_key
    raw = net.encode_bundle(anchor, 1, [rule])
    cert = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    sentinel = failure("SYNTHETIC-FATAL")

    def fail(*args, **kwargs):
        raise sentinel

    call, value = wire._check_legacy_bundle, raw
    if boundary == "construct":
        monkeypatch.setattr(net, "Rule", fail)
    elif boundary == "validate":
        monkeypatch.setattr(net, "validate_rule", fail)
    elif boundary == "encode":
        monkeypatch.setattr(net.Rule, "encode", fail)
    elif boundary == "entries":
        monkeypatch.setattr(net, "node_entries", fail)
    elif boundary == "verify":
        monkeypatch.setattr(net, "verify", fail)
    else:
        monkeypatch.setattr(wire, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
        call, value = wire._check_legacy_revocation, cert
    with pytest.raises(failure) as caught:
        call(value, key)
    assert caught.value is sentinel


@pytest.mark.parametrize("boundary", ["validate", "encode", "entries", "verify", "construct"])
def test_unexpected_valueerror_not_broadly_masked(monkeypatch, anchor, boundary):
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    sentinel = ValueError("SYNTHETIC-UNEXPECTED")

    def fail(*args, **kwargs):
        raise sentinel

    if boundary == "encode":
        monkeypatch.setattr(net.Rule, "encode", fail)
    else:
        monkeypatch.setattr(net, {"validate": "validate_rule", "entries": "node_entries",
                                 "verify": "verify", "construct": "Rule"}[boundary], fail)
    with pytest.raises(ValueError) as caught:
        wire._check_legacy_bundle(raw, anchor.public_key)
    assert caught.value is sentinel


@pytest.mark.parametrize("boundary", ["construct_model", "construct_utf8", "construct_index", "validate", "encode", "entries", "key"])
def test_narrow_expected_errors_unwind_before_fixed_error(monkeypatch, anchor, boundary, caplog, capsys):
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    cert = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    sentinel = "SYNTHETIC-PRIVATE-DIAGNOSTIC"
    exception = (UnicodeDecodeError("utf-8", sentinel.encode(), 0, 1, sentinel) if boundary == "construct_utf8"
                 else IndexError(sentinel) if boundary == "construct_index"
                 else ValueError(sentinel) if boundary == "key" else net.NetModelError(sentinel))

    def fail(*args, **kwargs):
        raise exception

    call, value, phase, code = wire._check_legacy_bundle, raw, "rule", "invalid_shape"
    if boundary.startswith("construct"):
        monkeypatch.setattr(net, "Rule", fail)
    elif boundary == "encode":
        monkeypatch.setattr(net.Rule, "encode", fail)
    elif boundary == "validate":
        monkeypatch.setattr(net, "validate_rule", fail)
    elif boundary == "entries":
        monkeypatch.setattr(net, "node_entries", fail)
        phase, code = "bundle", "inconsistent_bundle"
    else:
        monkeypatch.setattr(wire, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
        call, value, phase, code = wire._check_legacy_revocation, cert, "cert", "invalid_crypto"
    error = refusal(call, value, anchor.public_key, phase, code)
    assert sentinel not in str(error) + repr(error) + repr(error.args)
    assert caplog.records == []
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_ambient_context_and_traceback_retention_are_explicit_not_a_sanitizer(anchor):
    ambient = RuntimeError("SYNTHETIC-AMBIENT")
    try:
        raise ambient
    except RuntimeError:
        try:
            wire._check_legacy_bundle(b"bad", anchor.public_key)
        except wire.LegacyWireError as error:
            assert error.__context__ is ambient
            assert error.__cause__ is None
            frames = []
            traceback = error.__traceback__
            while traceback is not None:
                frames.append(traceback.tb_frame)
                traceback = traceback.tb_next
            assert any(frame.f_code.co_name == "_check_legacy_bundle" and frame.f_locals["raw"] == b"bad"
                       for frame in frames)
        else:
            pytest.fail("expected fixed error")
    # This does NOT dispose a worker, sanitize ambient context or erase secrets.


def test_all_encoded_symbol_owners_checked_not_live_or_candidate_filtered(monkeypatch, anchor):
    rule = capacity_rule(owners=tuple(range(1, 65)), topics=(1,) * 64)
    rule.candidates = [1]
    raw = net.encode_bundle(anchor, 1, [rule])
    original, seen = net.node_entries, []

    def record(rules, owner):
        seen.append(owner)
        return original(rules, owner)

    monkeypatch.setattr(net, "node_entries", record)
    result = wire._check_legacy_bundle(raw, anchor.public_key)
    assert sorted(seen) == list(range(1, 65))
    assert len(seen) == len(set(seen))
    assert result.rules[0].candidates == (1,)


def test_entity255_text_maximum_empty_symbol_table_and_rule_trailing(anchor):
    entity = "sensor." + "a" * 248
    rule = net.Rule("long-entity", prefix_image("long-entity", (entity,)),
                    [net.Trigger("", entity)], [net.Symbol(entity, "s.k", 253, 64)], [])
    raw = net.encode_bundle(anchor, 1, [rule])
    assert len(entity.encode()) == 255
    assert wire._check_legacy_bundle(raw, anchor.public_key).rules[0].digest == rule.digest
    bad_rule(anchor, raw_rule(rule, symbols=[])[0])
    bad_rule(anchor, rule.encode() + b"x")


@pytest.mark.parametrize("boundary,failure", [
    (boundary, failure) for boundary in ("validate", "encode", "entries", "verify", "key")
    for failure in (IndexError, UnicodeDecodeError) if not (boundary == "key" and failure is UnicodeDecodeError)
])
def test_parser_exceptions_outside_extraction_are_not_hidden(monkeypatch, anchor, boundary, failure):
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    cert = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    sentinel = failure("utf-8", b"x", 0, 1, "synthetic") if failure is UnicodeDecodeError else failure("synthetic")

    def fail(*args, **kwargs):
        raise sentinel

    call, value = wire._check_legacy_bundle, raw
    if boundary == "encode":
        monkeypatch.setattr(net.Rule, "encode", fail)
    elif boundary == "key":
        monkeypatch.setattr(wire, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
        call, value = wire._check_legacy_revocation, cert
    else:
        monkeypatch.setattr(net, {"validate": "validate_rule", "entries": "node_entries", "verify": "verify"}[boundary], fail)
    with pytest.raises(failure) as caught:
        call(value, anchor.public_key)
    assert caught.value is sentinel


def test_static_and_inert_import_has_no_signing_io_cache_or_runtime_effects(monkeypatch, anchor):
    source = SOURCE.read_text()
    tree = ast.parse(source)
    assert {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names} == {"hashlib"}
    assert {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)} == {
        "typing", "cryptography.hazmat.primitives.asymmetric.ed25519", None,
    }
    assert all(isinstance(node, (ast.Import, ast.ImportFrom, ast.ClassDef, ast.FunctionDef)) or
               (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)) for node in tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {"sign", "generate", "from_seed", "from_pem", "write", "open"}
        if isinstance(node, ast.ExceptHandler):
            caught_types = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
            assert {ast.unparse(t) for t in caught_types} <= {
                "ValueError", "UnicodeDecodeError", "IndexError", "model.NetModelError",
            }
            assert not any(isinstance(n, ast.Name) and n.id in {"Exception", "BaseException"} for n in ast.walk(node))
    code = compile(source, str(SOURCE), "exec")
    raw = net.encode_bundle(anchor, 1, [base_rule()])
    cert = net.encode_cert(anchor, 1, net.Anchor().public_key, 4, 1)
    real_import = builtins.__import__
    imports = []

    def allowed(name, *args, **kwargs):
        assert name in {"hashlib", "typing", "cryptography.hazmat.primitives.asymmetric.ed25519", ""}
        imports.append(name)
        return real_import(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("forbidden import/check side effect")

    namespace = {"__name__": PACKAGE + ".isolated", "__package__": PACKAGE,
                 "__builtins__": {**vars(builtins), "__import__": allowed, "open": forbidden}}
    before_modules = set(sys.modules)
    with monkeypatch.context() as effects:
        for module, name in ((builtins, "open"), (io, "open"), (os, "open"), (threading.Thread, "start"),
                             (sys, "setrecursionlimit"), (sys, "set_int_max_str_digits"),
                             (net.Anchor, "sign"), (net.Anchor, "__init__")):
            effects.setattr(module, name, forbidden)
        exec(code, namespace)
        before_globals = dict(namespace)
        assert namespace["_check_legacy_bundle"](raw, anchor.public_key).epoch == 1
        assert namespace["_check_legacy_revocation"](cert, anchor.public_key).node == 1
        assert namespace == before_globals
    assert set(sys.modules) == before_modules
    assert imports == ["hashlib", "typing", "cryptography.hazmat.primitives.asymmetric.ed25519", ""]
    assert isinstance(SOURCE, Path)
