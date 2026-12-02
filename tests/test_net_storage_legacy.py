"""Memory-only synthetic schema3 semantics; no load/HA/native/installation claim.

Use --assert=plain --tb=no: fixtures never write or log roots, PEMs, keys, signed
objects or secret-derived hashes. Actual Registry saves use inert existing fakes;
no /tmp audit import, native fixture, client connection or persistence oracle.
"""

import ast
import builtins
import copy
import importlib
import io
import json
import os
import sys
import threading
import types

import pytest
import test_net_mesh as existing
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_net_sim import PROGRAMS, ROOT, TOPICS

legacy = importlib.import_module("edge_net_test.net_storage_legacy")
envelope = importlib.import_module("edge_net_test.net_storage_envelope")
net, wire = legacy.model, legacy.wire
SOURCE = ROOT / "custom_components/edge_net/net_storage_legacy.py"
H, N, A, R, C, W, I = 1, 2, 4, 8, 16, 32, 64  # noqa: E741 - compact contract flag mirror


def node(number):
    return {"node": number, "name": "opaque", "public_key": net.Anchor().public_key.hex(),
            "roles": 3, "generation": 1, "revoked": False, "revocation": None,
            "willing": True, "gateway": True, "topics": [], "roam": False}


def member(number=1):
    return {"member": number, "name": "opaque", "generation": 1, "key": os.urandom(32).hex(),
            "entry": 1, "topics": [{"key": "switch.member", "commandable": True}],
            "synced": False, "retire": [], "tried": [], "since": 0, "proven": 0,
            "revoked": False, "address": 9, "hosts": []}


def cache(**changes):
    return {"topic": 255, "key": "sensor.cache", "name": "opaque", "domain": "opaque",
            "kind": "state", "commandable": False, "foreign": False} | changes


def rule(mode=0, candidates=(2, 1)):
    value = net.plan_rule(*PROGRAMS["switch_on"], TOPICS, [1], mode=mode)
    value.candidates = list(candidates)
    return value


def deploy(data, rules, epoch=1):
    anchor = net.Anchor.from_pem(data["anchor"].encode())
    data.update(epoch=epoch, bundle=net.encode_bundle(anchor, epoch, rules).hex(), rules={
        value.automation_id: {"digest": value.digest.hex(), "candidates": list(value.candidates)} for value in rules})


@pytest.fixture
def data():
    value = {"schema": 3, "anchor": net.Anchor().pem().decode(), "epoch": 0, "bundle": "",
             "rules": {}, "leaving": {}, "nodes": {f"n{n}": node(n) for n in range(1, 9)},
             "members": {"m": member()}, "modes": {}}
    deploy(value, [rule()])
    value["leaving"] = {"debt": {"epoch": 1, "candidates": []}}
    value["nodes"]["n1"]["topics"] = [cache()]
    return value


def check(data, flags=H, missing=0):
    before = copy.deepcopy(data)
    result = legacy._validate_existing_schema3(data)
    assert result == ("representable_legacy" if flags == H else "blocked_legacy", flags, missing)
    assert data == before
    return result


def refused(data, phase="shape", code="invalid_shape"):
    before = copy.deepcopy(data)
    with pytest.raises(legacy.LegacyValidationError) as caught:
        legacy._validate_existing_schema3(data)
    error = caught.value
    assert type(error) is legacy.LegacyValidationError and error.args == (phase, code)
    assert str(error) == str((phase, code))
    assert repr(error) == f"LegacyValidationError({phase!r}, {code!r})"
    assert vars(error) == {} and error.__cause__ is None and error.__context__ is None
    assert data == before
    return error


def at(data, path):
    for name in path:
        data = data[name]
    return data


# Whole required-field table: every field independently missing/null/wrong exact
# type. Optional absence and cache null/missing have separate positive tests.
REQUIRED = [
    ((), "anchor", str), ((), "epoch", int), ((), "bundle", str),
    ((), "nodes", dict), ((), "rules", dict), ((), "leaving", dict),
    *((('nodes', 'n1'), field, kind) for field, kind in (
        ("node", int), ("name", str), ("public_key", str), ("roles", int), ("generation", int), ("revoked", bool))),
    *((('members', 'm'), field, kind) for field, kind in (
        ("member", int), ("name", str), ("generation", int), ("key", str), ("topics", list),
        ("synced", bool), ("retire", list), ("tried", list), ("since", int), ("revoked", bool))),
    (("members", "m", "topics", 0), "key", str), (("members", "m", "topics", 0), "commandable", bool),
    (("rules", "switch-on"), "digest", str), (("rules", "switch-on"), "candidates", list),
    (("leaving", "debt"), "epoch", int), (("leaving", "debt"), "candidates", list),
]
WRONG = (None, True, 1, 1.5, "text", [], {})


REQUIRED_FAULTS = [(index, fault) for index, (_, field, kind) in enumerate(REQUIRED)
                   for fault in ["missing", *range(len(WRONG))]
                   if fault == "missing" or (type(WRONG[fault]) is not kind and
                                             not (field == "since" and type(WRONG[fault]) is float))]


@pytest.mark.parametrize("index,fault", REQUIRED_FAULTS)
def test_required_known_field_matrix(data, index, fault):
    path, field, _kind = REQUIRED[index]
    row = at(data, path)
    if fault == "missing":
        del row[field]
    else:
        value = copy.deepcopy(WRONG[fault])
        row[field] = value
    refused(data)


@pytest.mark.parametrize("value", [None, [], 3, True, {}, {"schema": True}, {"schema": 3.0}, {"schema": 2}])
def test_exact_entry(value):
    refused(value, "shape", "bad_input")


def test_schema_missing_and_dict_subclass(data):
    del data["schema"]
    refused(data, "shape", "bad_input")
    class DictSubclass(dict):
        pass
    refused(DictSubclass(schema=3), "shape", "bad_input")


OPTIONAL = [
    ((), "members"), ((), "modes"),
    *((('nodes', 'n1'), field) for field in ("willing", "gateway", "topics", "roam")),
    *((('members', 'm'), field) for field in ("address", "hosts", "proven")),
]


@pytest.mark.parametrize("index", range(len(OPTIONAL)))
@pytest.mark.parametrize("fault", ["missing", "null"])
def test_optional_absent_not_null(data, index, fault):
    path, field = OPTIONAL[index]
    if field == "modes":
        data["modes"] = {}
    row = at(data, path)
    if fault == "null":
        row[field] = None
        refused(data)
    else:
        del row[field]
        flag = N if not path else I if field in ("willing", "gateway") else 0
        check(data, H | flag, 1 if field == "members" else 2 if field == "modes" else 0)


def test_both_missing_defaults_detached_no_insertion(data):
    del data["members"], data["modes"]
    check(data, H | N, 3)


@pytest.mark.parametrize("path,field,values", [
    ((), "epoch", (-1, net.MAX_EPOCH + 1, True, 1.0)),
    (("nodes", "n1"), "node", (0, 254, 255, -1, True, 1.0)),
    (("nodes", "n1"), "roles", (-1, 16, True, 3.0)),
    (("nodes", "n1"), "generation", (-1, True, 1.0)),
    (("members", "m"), "member", (0, 256, True, 1.0)),
    (("members", "m"), "generation", (-1, True, 1.0)),
    (("members", "m"), "entry", (0, 254, True, 1.0, "1")),
    (("members", "m"), "address", (-1, 254, True, 1.0, "1")),
    (("members", "m"), "proven", (-1, True, 1.0)),
    (("members", "m"), "since", (True, "1", float("inf"), -float("inf"), float("nan"))),
    (("leaving", "debt"), "epoch", (0, 2, True, 1.0)),
])
def test_scalar_ranges(data, path, field, values):
    for value in values:
        changed = copy.deepcopy(data)
        at(changed, path)[field] = value
        # NaN is deliberately outside C01 precondition; avoid equality of NaN copies.
        refused(changed)


@pytest.mark.parametrize("field", ["entry", "revocation"])
def test_required_nullable_missing(data, field):
    row = data["members"]["m"] if field == "entry" else data["nodes"]["n1"]
    del row[field]
    refused(data)


@pytest.mark.parametrize("group", ["nodes", "members", "rules", "leaving"])
@pytest.mark.parametrize("value", [None, [], 0, "opaque"])
def test_row_shapes(data, group, value):
    key = next(iter(data[group]))
    data[group][key] = value
    refused(data)


@pytest.mark.parametrize("field", ["willing", "gateway", "roam", "synced", "revoked", "commandable"])
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_exact_booleans(data, field, value):
    row = (data["members"]["m"]["topics"][0] if field == "commandable" else
           data["members"]["m"] if field == "synced" else data["nodes"]["n1"])
    row[field] = value
    refused(data)


@pytest.mark.parametrize("field", ["topic", "key", "name", "domain", "kind", "commandable", "foreign"])
@pytest.mark.parametrize("fault", ["missing", "null", "wrong"])
def test_cache_known_fields(data, field, fault):
    row = data["nodes"]["n1"]["topics"][0]
    if fault == "missing":
        del row[field]
    else:
        row[field] = None if fault == "null" else []
    if fault == "wrong":
        refused(data)
    else:
        check(data, H | I)


@pytest.mark.parametrize("field,values", [
    ("topic", (0, 256, True, 1.0)), ("kind", ("unknown", "STATE", "")),
])
def test_cache_domains(data, field, values):
    for value in values:
        changed = copy.deepcopy(data)
        changed["nodes"]["n1"]["topics"][0][field] = value
        refused(changed)


@pytest.mark.parametrize("fault", ["row", "duplicate_topic", "key_conflict", "undotted", "nonentity"])
def test_cache_blocked_not_repaired(data, fault):
    topics = data["nodes"]["n1"]["topics"]
    if fault == "row":
        topics.append(None)
        refused(data)
        return
    if fault == "duplicate_topic":
        topics.append(cache(key="sensor.other"))
    elif fault == "key_conflict":
        topics.append(cache(topic=254))
    else:
        topics[0]["key"] = "undotted" if fault == "undotted" else "sensor.bad-key"
    check(data, H | I)


def test_no_cached_count_key_length_or_topic64_limit_cross_node_exports(data):
    data["nodes"]["n1"]["topics"] = [cache(topic=n, key="s." + "a" * 1000 + str(n)) for n in range(1, 256)]
    data["nodes"]["n2"]["topics"] = copy.deepcopy(data["nodes"]["n1"]["topics"])
    check(data)


@pytest.mark.parametrize("field", ["retire", "tried", "hosts", "leaving", "candidates"])
def test_reference_list_types_ranges_duplicates(data, field):
    row = data["members"]["m"] if field in ("retire", "tried", "hosts") else data["leaving"]["debt"] if field == "leaving" else data["rules"]["switch-on"]
    name = "candidates" if field in ("leaving", "candidates") else field
    for value in (None, {}, "1", [0], [254], [True], [1.0], ["1"]):
        changed = copy.deepcopy(data)
        target = changed["members"]["m"] if field in ("retire", "tried", "hosts") else changed["leaving"]["debt"] if field == "leaving" else changed["rules"]["switch-on"]
        target[name] = value
        refused(changed)
    row[name] = [1, 1]
    if field == "candidates":
        refused(data)
    else:
        check(data, H | I)


@pytest.mark.parametrize("count", [5, 9])
def test_bounded_deployed_and_member_topics_only(data, count):
    data["rules"]["switch-on"]["candidates"] = list(range(1, count + 1))
    refused(data)
    data["rules"]["switch-on"]["candidates"] = [2, 1]
    if count == 9:
        data["members"]["m"]["topics"] *= count
        refused(data)


@pytest.mark.parametrize("value", [None, {}, "topic", [None], [{"key": "switch.member"}],
                                    [{"key": "bad-key", "commandable": True}],
                                    [{"key": "s." + "a" * 63, "commandable": True}],
                                    [{"key": "s.\ud800", "commandable": True}]])
def test_member_topic_shapes_regex_utf8(data, value):
    data["members"]["m"]["topics"] = value
    refused(data)


def test_member_duplicates_s02_overlap_and_separate_key_namespace(data):
    data["members"]["m"]["key"] = data["nodes"]["n1"]["public_key"]
    other = member(255)
    other.update(address=0, topics=copy.deepcopy(data["members"]["m"]["topics"]))
    data["members"]["other"] = other
    check(data)  # Same entry + topic across members is NOT install permission.
    other["topics"] *= 2
    check(data, H | I)


@pytest.mark.parametrize("generation,roles,flags", [(0, 0, H), (0, 3, H | C), (1, 0, H),
                                                   (0xFFFFFFFF, 3, H), (0x100000000, 3, H | W),
                                                   (1 << 20000, 3, H | W)], ids=[f"case{i}" for i in range(6)])
def test_node_generation_and_role_lag(data, generation, roles, flags):
    data["nodes"]["n1"].update(generation=generation, roles=roles, willing=False, gateway=False)
    check(data, flags)


@pytest.mark.parametrize("roles", range(16))
def test_all_role_masks(data, roles):
    data["nodes"]["n1"]["roles"] = roles
    check(data, H if roles in (0, 2, 3) else H | I)


@pytest.mark.parametrize("changes,flags", [
    ({"generation": 0}, H | C), ({"generation": 0, "key": "", "entry": None, "topics": []}, H | C),
    ({"key": ""}, H | C), ({"entry": None}, H | C), ({"proven": 2}, H | C),
    ({"generation": 65535}, H), ({"generation": 65536}, H | W),
    ({"generation": 1 << 20000}, H | W), ({"topics": []}, H | W),
    ({"entry": None, "topics": []}, H | C | W), ({"address": 0}, H),
    ({"since": -(1 << 20000)}, H), ({"since": -1.25}, H), ({"since": 1 << 20000}, H),
    ({"proven": 0, "synced": True, "retire": [1, 2], "hosts": [1], "tried": [1]}, H),
])
def test_member_intermediate_and_exhaustion(data, changes, flags):
    data["members"]["m"].update(changes)
    check(data, flags)
    data["members"]["m"]["revoked"] = True
    check(data, flags)


def revoked(data, name="n1"):
    row = data["nodes"][name]
    row["revoked"] = True
    row["revocation"] = net.encode_cert(net.Anchor.from_pem(data["anchor"].encode()), row["node"],
                                        bytes.fromhex(row["public_key"]), 4, row["generation"]).hex()
    return row


@pytest.mark.parametrize("generation", [0, 1, 0x100000000, 1 << 20000], ids=[f"case{i}" for i in range(4)])
def test_revoked_null_evidence(data, generation):
    data["nodes"]["n1"].update(revoked=True, revocation=None, generation=generation, roles=0)
    check(data, H | C | (W if generation > 0xFFFFFFFF else 0))


@pytest.mark.parametrize("field", ["public_key", "key", "digest", "revocation", "bundle"])
@pytest.mark.parametrize("fault", ["wrong_type", "invalid_hex", "wrong_length", "whitespace_only"])
def test_crypto_hex_domains(data, field, fault):
    if field == "revocation":
        row = revoked(data)
    else:
        row = data["nodes"]["n1"] if field == "public_key" else data["members"]["m"] if field == "key" else data["rules"]["switch-on"] if field == "digest" else data
    row[field] = [] if fault == "wrong_type" else "not hex" if fault == "invalid_hex" else "00" if fault == "wrong_length" else " \n\t"
    if field == "bundle" and fault in ("wrong_length", "whitespace_only"):
        refused(data)  # Decoded bytes reach accepted C03 framing check.
    else:
        refused(data, "shape" if fault == "wrong_type" else "crypto",
                "invalid_shape" if fault == "wrong_type" else "invalid_crypto")


def hex_spelling(value):
    return " \n" + " \t".join(value[i:i + 2].upper() for i in range(0, len(value), 2)) + "\r"


def test_original_hex_pem_unknowns_and_c01_composition(data):
    row = revoked(data)
    for record, field in ((row, "public_key"), (row, "revocation"), (data["members"]["m"], "key"),
                          (data["rules"]["switch-on"], "digest"), (data, "bundle")):
        record[field] = hex_spelling(record[field])
    data["anchor"] = "\n" + data["anchor"].replace("\n", "\r\n") + "\n"
    opaque = {"schema": 999, "anchor": "\ud800\0", "generation": -1, "nested": [None, {"key": "\udfff"}]}
    for container in (data, row, data["members"]["m"], data["members"]["m"]["topics"][0],
                      data["rules"]["switch-on"], data["leaving"]["debt"], data["nodes"]["n1"]["topics"][0]):
        container["unknown"] = copy.deepcopy(opaque)
    data["modes"]["opaque\ud800\0" + "a" * 10000] = "state"
    data["nodes"]["n1"]["name"] = "\ud800\0"
    data["nodes"]["n1"]["topics"][0].update(name="\udfff", domain="\ud800\0")
    root = {"version": 2, "minor_version": 1, "key": "edge_rules_net", "data": data, "unknown": opaque}
    raw = json.dumps(root, ensure_ascii=True, allow_nan=False).encode()
    decoded = envelope._decode_existing_envelope(raw)
    check(decoded["data"])
    assert decoded == root


@pytest.mark.parametrize("fault", ["malformed", "surrogate", "public", "other_algorithm", "encrypted"])
def test_anchor_actual_pem_failures(data, fault):
    if fault == "malformed":
        data["anchor"] = "SYNTHETIC-PRIVATE-DIAGNOSTIC"
    elif fault == "surrogate":
        data["anchor"] = "\ud800"
    elif fault == "public":
        data["anchor"] = net.Anchor()._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    else:
        key = ec.generate_private_key(ec.SECP256R1()) if fault == "other_algorithm" else net.Anchor()._key
        encryption = serialization.NoEncryption() if fault == "other_algorithm" else serialization.BestAvailableEncryption(b"synthetic")
        data["anchor"] = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption).decode()
    refused(data, "crypto", "invalid_crypto")


@pytest.mark.parametrize("fault", ["active", "node", "generation", "key"])
def test_supplied_revocation_binding_not_ignored(data, fault):
    row = revoked(data)
    row[{"active": "revoked", "node": "node", "generation": "generation", "key": "public_key"}[fault]] = {
        "active": False, "node": 8, "generation": 2, "key": net.Anchor().public_key.hex()}[fault]
    refused(data, "binding", "inconsistent_bundle")


@pytest.mark.parametrize("fault", ["signature", "foreign_anchor", "magic", "role", "truncated", "trailing"])
def test_revocation_c03_error_composition(data, fault):
    row = revoked(data)
    raw = bytes.fromhex(row["revocation"])
    phase, code = "shape", "invalid_shape"
    if fault == "signature":
        raw = raw[:-1] + bytes([raw[-1] ^ 1])
        phase, code = "crypto", "invalid_crypto"
    elif fault == "foreign_anchor":
        raw = net.encode_cert(net.Anchor(), row["node"], bytes.fromhex(row["public_key"]), 4, 1)
        phase, code = "crypto", "invalid_crypto"
    elif fault == "magic":
        raw = b"BAD1" + raw[4:]
    elif fault == "role":
        raw = raw[:5] + b"\x03" + raw[6:]
    else:
        raw = raw[:-1] if fault == "truncated" else raw + b"x"
        phase, code = "crypto", "invalid_crypto"
    row["revocation"] = raw.hex()
    refused(data, phase, code)


@pytest.mark.parametrize("field,value", [("epoch", 2), ("digest", "00" * 16), ("candidates", [1, 2]),
                                         ("rules", {}), ("id", "different"), ("extra", True)])
def test_exact_bundle_declared_metadata(data, field, value):
    if field == "epoch":
        data["epoch"] = value
    elif field == "id":
        data["rules"][value] = data["rules"].pop("switch-on")
    elif field == "extra":
        data["rules"]["extra"] = copy.deepcopy(data["rules"]["switch-on"])
    elif field == "rules":
        data["rules"] = value
    else:
        data["rules"]["switch-on"][field] = value
    refused(data, "binding", "inconsistent_bundle")


@pytest.mark.parametrize("fault", ["empty", "truncated", "trailing", "signature", "anchor", "surrogate"])
def test_bundle_c03_error_composition(data, fault):
    raw = bytes.fromhex(data["bundle"])
    if fault == "empty":
        raw = b""
    elif fault == "truncated":
        raw = raw[:-1]
    elif fault == "trailing":
        raw += b"x"
    elif fault == "signature":
        size = int.from_bytes(raw[4:6], "big")
        offset = 5 + size
        raw = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]
    elif fault == "anchor":
        data["anchor"] = net.Anchor().pem().decode()
    else:
        data["bundle"] = "\ud800"
        refused(data, "crypto", "invalid_crypto")
        return
    data["bundle"] = raw.hex()
    refused(data, "crypto" if fault in ("signature", "anchor") else "shape",
            "invalid_crypto" if fault in ("signature", "anchor") else "invalid_shape")


@pytest.mark.parametrize("value", ["", "a\0b", "\ud800", "a" * 256])
def test_only_deployed_ids_have_wire_text_constraints(data, value):
    data["rules"][value] = data["rules"].pop("switch-on")
    refused(data)
    del data["rules"][value]
    deploy(data, [])
    data["modes"][value] = "state"
    data["leaving"][value] = {"epoch": 1, "candidates": []}
    data["nodes"][value] = data["nodes"].pop("n1")
    check(data)


@pytest.mark.parametrize("fault", ["bundle", "rules", "leaving"])
def test_epoch0_exact_empty_metadata(data, fault):
    data.update(epoch=0, bundle="", rules={}, leaving={})
    data[fault] = "nothex" if fault == "bundle" else {"debt": {"epoch": 1, "candidates": []}}
    refused(data, "binding", "inconsistent_bundle")


def test_epoch0_history_and_positive_signed_empty_mode_lag(data):
    data.update(epoch=0, bundle="", rules={}, leaving={})
    data["modes"] = {"absent": "action"}
    check(data)
    deploy(data, [], net.MAX_EPOCH)
    check(data)
    deploy(data, [rule(mode=1)])
    data["modes"] = {"switch-on": "action"}
    data["nodes"]["n1"]["topics"] = [cache(key="sensor.changed")]
    check(data)
    data["modes"]["old"] = "unknown"
    check(data, H | I)
    data["modes"]["old"] = None
    refused(data)


@pytest.mark.parametrize("fault", ["node_id", "node_key", "member_id", "member_key", "address", "node_address"])
@pytest.mark.parametrize("tombstones", [False, True])
def test_all_retained_reservation_collisions(data, fault, tombstones):
    if fault == "node_id":
        data["nodes"]["n8"]["node"] = 1
    elif fault == "node_key":
        data["nodes"]["n8"]["public_key"] = hex_spelling(data["nodes"]["n1"]["public_key"])
    else:
        other = member(2)
        other["address"] = 0
        if fault == "member_id":
            other["member"] = 1
        elif fault == "member_key":
            other["key"] = hex_spelling(data["members"]["m"]["key"])
        elif fault == "address":
            other["address"] = 9
        else:
            other["address"] = 1
        data["members"]["other"] = other
    if tombstones:
        revoked(data)
        revoked(data, "n8")
        for row in data["members"].values():
            row["revoked"] = True
    check(data, H | A | (R if fault in ("node_id", "node_address") else 0))


@pytest.mark.parametrize("node_revoked", [False, True])
@pytest.mark.parametrize("member_revoked", [False, True])
@pytest.mark.parametrize("name", ["n1", "literal#9#1"])
def test_s01_exact_location_retains_both(data, node_revoked, member_revoked, name):
    if node_revoked:
        revoked(data)
    data["nodes"][name] = data["nodes"].pop("n1")
    data["members"][name] = data["members"].pop("m")
    data["members"][name]["revoked"] = member_revoked
    check(data, H | I | (A if "#" in name and not node_revoked else 0))


@pytest.mark.parametrize("name,revocation,ambiguous", [
    ("base#1", True, False), ("base#0001", True, False), ("base#1", False, True),
    ("base#2", True, True), ("base#0", True, True), ("base#", False, False),
    ("base#\u0661", False, False), ("base#\uff11", False, False), ("base#+1", False, False),
    ("base#9#1", True, False), ("base#1#9", True, True),
    ("base#" + "0" * 10000 + "1", True, False), ("base#" + "9" * 10000, True, True),
])
def test_terminal_ascii_alias_without_int_conversion(data, name, revocation, ambiguous):
    if revocation:
        revoked(data)
    data["nodes"][name] = data["nodes"].pop("n1")
    check(data, H | (A if ambiguous else 0))


@pytest.mark.parametrize("field", ["entry", "hosts", "retire", "tried", "leaving", "candidate", "owner"])
def test_correct_namespace_unknown_references(data, field):
    if field in ("entry", "hosts", "retire", "tried"):
        data["members"]["m"][field] = 9 if field == "entry" else [9]
    elif field == "leaving":
        data["leaving"]["debt"]["candidates"] = [9]
    else:
        value = rule(candidates=(9,) if field == "candidate" else ())
        if field == "owner":
            value.symbols[0] = net.Symbol(value.symbols[0].entity, value.symbols[0].key, 10, 1)
        deploy(data, [value])
    check(data, H | R)  # Member address9/ID1 is not node host/executor9.


def test_symbol_owner_member_address_valid_but_ambiguous_address_blocks(data):
    value = rule()
    value.symbols[0] = net.Symbol(value.symbols[0].entity, value.symbols[0].key, 9, 1)
    deploy(data, [value])
    check(data)
    data["nodes"]["n8"]["node"] = 9
    check(data, H | A | R)


def test_references_retained_revoked_leaf_alias_no_basename_resolution(data):
    row = revoked(data)
    row.update(willing=False, gateway=False)
    data["nodes"]["n1#1"] = data["nodes"].pop("n1")
    data["members"]["m"].update(entry=1, hosts=[1], tried=[1], retire=[1])
    data["leaving"]["debt"]["candidates"] = [1]
    check(data)
    del data["nodes"]["n1#1"]
    data["nodes"]["n1"] = node(10)
    check(data, H | R)


def test_unbounded_history_leaving_union8_open_overlap_and_full_address_space(data):
    data["leaving"] = {f"old{i}": {"epoch": 1, "candidates": list(range(1, 9))} for i in range(100)}
    data["leaving"]["switch-on"] = {"epoch": 1, "candidates": []}
    data["modes"] = {f"old{i}": "state" for i in range(100)}
    data["members"]["m"].update(retire=list(range(1, 9)), hosts=[1, 3], tried=[1, 2])
    check(data)
    # All253 addresses are reserved, not a live32 topology or allocation license.
    data["members"]["m"]["address"] = 0
    data["nodes"].update({f"n{n}": node(n) for n in range(9, 254)})
    check(data)


def test_all_flags_exact_and_fixed_detached_result(data):
    assert [legacy.HISTORY_LOWER_BOUND, legacy.NORMALIZATION_PENDING, legacy.RESERVATION_AMBIGUOUS,
            legacy.REFERENCE_UNRESOLVED, legacy.CREDENTIAL_INCOMPLETE, legacy.WIRE_UNREPRESENTABLE,
            legacy.READER_CONTEXT_INCOMPLETE] == [H, N, A, R, C, W, I]
    del data["modes"]
    data["nodes"]["n8"]["node"] = 1
    data["nodes"]["n1"].update(generation=0x100000000, revoked=True)
    del data["nodes"]["n1"]["willing"]
    result = check(data, H | N | A | R | C | W | I, 2)
    assert result._fields == ("classification", "flags", "missing_defaults")
    assert not hasattr(result, "__dict__")
    assert tuple(map(type, result)) == (str, int, int)
    with pytest.raises(AttributeError):
        result.flags = 0
    data.clear()
    assert result.flags == 127


@pytest.mark.parametrize("boundary", ["pem", "key", "bundle", "revocation", "valid_key"])
@pytest.mark.parametrize("failure", [MemoryError, RecursionError, RuntimeError, OverflowError, SystemExit, KeyboardInterrupt])
def test_fatal_resource_unexpected_escape(monkeypatch, data, boundary, failure):
    revoked(data)
    sentinel = failure("SYNTHETIC-UNEXPECTED")
    def fail(*args, **kwargs):
        raise sentinel
    if boundary == "pem":
        monkeypatch.setattr(net.Anchor, "from_pem", fail)
    elif boundary == "key":
        monkeypatch.setattr(legacy, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
    elif boundary == "valid_key":
        monkeypatch.setattr(net, "valid_key", fail)
    else:
        monkeypatch.setattr(wire, "_check_legacy_" + boundary, fail)
    with pytest.raises(failure) as caught:
        legacy._validate_existing_schema3(data)
    assert caught.value is sentinel


@pytest.mark.parametrize("boundary,failure", [("pem", ValueError), ("pem", TypeError), ("pem", UnsupportedAlgorithm),
                                               ("pem", net.NetModelError), ("key", ValueError),
                                               ("valid_key", UnicodeEncodeError)])
def test_narrow_expected_errors_after_unwind(monkeypatch, data, boundary, failure, caplog, capsys):
    sentinel = "SYNTHETIC-PRIVATE-DIAGNOSTIC"
    error = failure("utf-8", "\ud800", 0, 1, sentinel) if failure is UnicodeEncodeError else failure(sentinel)
    def fail(*args, **kwargs):
        raise error
    if boundary == "pem":
        monkeypatch.setattr(net.Anchor, "from_pem", fail)
    elif boundary == "key":
        monkeypatch.setattr(legacy, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
    else:
        monkeypatch.setattr(net, "valid_key", fail)
    result = refused(data, "shape" if boundary == "valid_key" else "crypto",
                     "invalid_shape" if boundary == "valid_key" else "invalid_crypto")
    assert sentinel not in str(result) + repr(result) + repr(result.args)
    assert caplog.records == []
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


@pytest.mark.parametrize("boundary", ["bundle", "revocation"])
@pytest.mark.parametrize("code", ["invalid_crypto", "invalid_shape", "inconsistent_bundle", "bad_input", "unexpected"])
def test_c03_finite_translation_and_contract_failure_escape(monkeypatch, data, boundary, code):
    revoked(data)
    sentinel = wire.LegacyWireError("input" if code == "bad_input" else "bundle", code)
    def fail(*args):
        raise sentinel
    monkeypatch.setattr(wire, "_check_legacy_" + boundary, fail)
    if code in ("bad_input", "unexpected"):
        with pytest.raises(wire.LegacyWireError) as caught:
            legacy._validate_existing_schema3(data)
        assert caught.value is sentinel
    else:
        refused(data, {"invalid_crypto": "crypto", "invalid_shape": "shape", "inconsistent_bundle": "binding"}[code], code)


@pytest.mark.parametrize("boundary,failure", [("valid_key", ValueError), ("valid_key", net.NetModelError),
                                               ("bundle", ValueError), ("bundle", TypeError),
                                               ("revocation", ValueError), ("key", TypeError),
                                               ("public", ValueError)])
def test_no_whole_function_exception_net(monkeypatch, data, boundary, failure):
    revoked(data)
    sentinel = failure("SYNTHETIC-UNEXPECTED")
    def fail(*args, **kwargs):
        raise sentinel
    if boundary == "public":
        monkeypatch.setattr(net.Anchor, "public_key", property(fail))
    elif boundary == "key":
        monkeypatch.setattr(legacy, "Ed25519PublicKey", types.SimpleNamespace(from_public_bytes=fail))
    elif boundary == "valid_key":
        monkeypatch.setattr(net, "valid_key", fail)
    else:
        monkeypatch.setattr(wire, "_check_legacy_" + boundary, fail)
    with pytest.raises(failure) as caught:
        legacy._validate_existing_schema3(data)
    assert caught.value is sentinel


def test_ambient_context_traceback_retains_input_not_a_sanitizer(data):
    ambient = RuntimeError("SYNTHETIC-AMBIENT")
    data["epoch"] = -1
    try:
        raise ambient
    except RuntimeError:
        try:
            legacy._validate_existing_schema3(data)
        except legacy.LegacyValidationError as error:
            assert error.__context__ is ambient and error.__cause__ is None
            trace, retained = error.__traceback__, False
            while trace is not None:
                retained |= trace.tb_frame.f_locals.get("data") is data
                trace = trace.tb_next
            assert retained
        else:
            pytest.fail("expected fixed error")


# Explicit actual maintained save-producing tests; no directory/module discovery.
EXISTING_TESTS = (
    "test_enrolment_assigns_ids_and_pins_identity", "test_a_node_of_another_home_assistant_is_left_alone",
    "test_every_always_powered_node_gets_the_same_roles", "test_revocation_is_signed_persisted_and_redelivered",
    "test_rules_move_to_the_mesh_only_once_a_node_holds_them",
    "test_a_rule_returns_to_ha_only_after_every_candidate_dropped_it", "test_a_revoked_candidate_does_not_hold_a_rule_back",
    "test_a_changed_rule_waits_for_the_old_version_to_leave", "test_registry_schema_and_persistence",
    "test_placement_sees_offline_nodes_through_their_last_topic_table",
    "test_a_member_is_served_by_an_always_powered_entry", "test_a_member_moves_entry_only_with_a_new_generation_and_key",
    "test_no_entry_without_an_always_powered_node", "test_a_member_that_does_not_link_tries_the_next_entry",
    "test_rules_keep_state_unless_set_to_action", "test_a_roaming_member_is_hosted_by_every_always_powered_node",
)


class SaveAudit:
    def __init__(self):
        self.count = self.gen0 = self.member0 = self.epoch0 = self.signed = 0
        self.phase = "initial"

    def inspect(self, data):
        snapshot = copy.deepcopy(data)
        before = copy.deepcopy(snapshot)
        try:
            result = legacy._validate_existing_schema3(snapshot)
        except legacy.LegacyValidationError as error:
            # Fixed source-phase/counter only, never a failing root or diagnostic.
            pytest.fail(f"source_snapshot_contract_contradiction:{self.phase}:{self.count}:{error.args[0]}:{error.args[1]}")
        assert result.classification in ("representable_legacy", "blocked_legacy")
        assert snapshot == before
        self.count += 1
        self.gen0 += any(row["generation"] == 0 for row in data["nodes"].values())
        self.member0 += any(row["generation"] == 0 for row in data["members"].values())
        self.epoch0 += data["epoch"] == 0
        self.signed += bool(data["bundle"])


@pytest.fixture
def audit(monkeypatch):
    audit = SaveAudit()
    original = existing.Saved.__call__
    async def captured(saved, data):
        audit.inspect(data)
        await original(saved, data)
    monkeypatch.setattr(existing.Saved, "__call__", captured)
    return audit


def test_actual_1533_save_callbacks_reexecuted_not_inherited_audit(audit, caplog):
    for name in sorted(EXISTING_TESTS):
        audit.phase = name
        getattr(existing, name)()
    run = existing.run
    audit.phase = "explicit-default"
    reg, saved = existing.registry()
    run(reg.save())
    audit.phase = "unassigned-member-later-save"
    reg, saved = existing.registry()
    with pytest.raises(existing.controller.NetError):
        run(reg.enroll_member("pending", "synthetic", existing.FakeMember(existing.MEMBER_TOPICS), {}, existing.member_lookup, now=0))
    run(reg.set_mode("unrelated", "action"))
    assert reg.data["members"]["pending"]["generation"] == 0
    audit.phase = "credentials-refusal"
    reg, saved = existing.registry()
    with pytest.raises(existing.controller.NetError):
        run(reg.enroll("refusing", "synthetic", existing.FakeClient(existing.key(99), refuse=True)))
    assert [d["nodes"]["refusing"]["generation"] for d in saved.copies] == [0, 1]
    audit.phase = "role-lag"
    reg, saved, clients = existing.enrolled(("lag", True, False))
    clients["lag"].status.update(willing=False, topics=[{"topic": 255, "key": "odd.key", "domain": "custom", "name": "synthetic", "kind": "event"}])
    run(reg.enroll("lag", "synthetic", clients["lag"]))
    assert any(not d["nodes"]["lag"]["willing"] and d["nodes"]["lag"]["roles"] == 3 for d in saved.copies)
    audit.phase = "node-exhaustion"
    reg, saved, clients = existing.enrolled(("overflow", True, False))
    reg.data["nodes"]["overflow"].update(generation=0xFFFFFFFF, roles=0)
    class EncodingClient(existing.FakeClient):
        async def install_credentials(self, anchor, node, roles, generation):
            net.encode_cert(anchor, node, bytes.fromhex(self.status["public_key"]), roles, generation)
    with pytest.raises(net.NetModelError):
        run(reg.sync_roles(EncodingClient(existing.key(100)), "overflow"))
    assert saved.copies[-1]["nodes"]["overflow"]["generation"] == 0x100000000
    audit.phase = "35-retained-real-alias-identities"
    reg, saved = existing.registry()
    for _ in range(35):
        run(reg.enroll("location", "synthetic", existing.FakeClient(net.Anchor().public_key.hex())))
        run(reg.revoke("location", {}))
    assert len(reg.data["nodes"]) == 35 and reg.free_id() == 36
    audit.phase = "255-real-member-allocations"
    reg, saved, _entries, online = existing.entry_registry()
    for number in range(255):
        name = "synthetic-member-" + str(number)
        run(reg.enroll_member(name, "synthetic", existing.FakeMember(existing.MEMBER_TOPICS), online, existing.member_lookup, now=0))
        run(reg.revoke_member(name, online))
    assert max(row["member"] for row in reg.data["members"].values()) == 255
    with pytest.raises(existing.controller.NetError):
        reg.free_member_id()
    audit.phase = "save-failure-later-mode-checkpoint"
    reg, saved = existing.registry()
    async def fail_save(data):
        raise OSError("synthetic")
    reg._save = fail_save
    client = existing.FakeClient(existing.key(101))
    with pytest.raises(OSError):
        run(reg.enroll("interrupted", "synthetic", client))
    assert not client.status["configured"]
    reg._save = saved
    run(reg.set_mode("unrelated", "action"))
    # A03b also saves durable member intent before each host mutation: the
    # host_journal grant intent and the unordered-delete fence. That adds five
    # epoch-0 callbacks to the historical 1533 (all inside the replayed
    # test_net_mesh enrolment/retirement cases), so 1538 and 1528.
    # W6-DS1 added five more epoch-0 callbacks: two A02 `fenced=True` saves
    # (epoch-0 callbacks, hence 1528 -> 1530) and three A01 durable `release()`
    # saves (signed-member callbacks, hence 10 -> 13), so 1538 -> 1543.
    assert (audit.count, audit.gen0, audit.member0, audit.epoch0, audit.signed) == (1543, 79, 1, 1530, 13)
    assert len(caplog.records) == 1
    assert caplog.records[0].getMessage() == "Mesh registry schema 2 replaced; every mesh node will re-enrol"


def test_actual_exhaustion_revoked_null_and_empty_topics(audit):
    run = existing.run
    audit.phase = "member-exhaustion"
    reg, saved, entries, online = existing.entry_registry()
    client = existing.FakeMember(existing.MEMBER_TOPICS)
    run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=0))
    row = reg.data["members"]["m"]
    row["generation"] = 65535
    client.status.update(generation=65535, member=row["member"], entry=row["entry"])
    class BoundedEntry(existing.FakeEntry):
        async def install_member(self, member, generation, key, topics, address=0):
            if generation > 65535:
                raise existing.controller.NetRefused("synthetic")
            await super().install_member(member, generation, key, topics, address)
    # A03b resolves an active host only through its enrolled identity, so this
    # stand-in must carry node 2's pinned key, anchor and configured flag;
    # otherwise the refusal under test would be replaced by an identity error.
    online[2] = BoundedEntry(2)
    online[2].status.update(node=2, configured=True, anchor=reg.anchor.public_key.hex())
    with pytest.raises(existing.controller.NetRefused):
        run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=100))
    assert saved.copies[-1]["members"]["m"]["generation"] == 65536
    check(saved.copies[-1], H | W)
    audit.phase = "failed-revoke-later-save"
    reg, saved, _clients = existing.enrolled(("a", True, False))
    reg.data["nodes"]["a"]["generation"] = 0xFFFFFFFF
    with pytest.raises(net.NetModelError):
        run(reg.revoke("a", {}))
    run(reg.set_mode("unrelated", "action"))
    # A02 revoke builds the signed certificate before it replaces the record
    # (atomic copy-on-write), so a generation overflow refuses while the node is
    # still enrolled: no half-mutated revoked/None-revocation record is left
    # behind, and no save observes one.
    assert not reg.data["nodes"]["a"]["revoked"] and reg.data["nodes"]["a"]["revocation"] is None
    assert reg.data["nodes"]["a"]["generation"] == 0xFFFFFFFF
    # The later checkpoint therefore persists a healthy H-only record, not the
    # legacy corrupt one (unrepresentable generation + C/W credential gaps).
    check(saved.copies[-1])
    audit.phase = "empty-topics-before-refusal"
    reg, saved, entries, online = existing.entry_registry()
    entries["e1"].refuse = True
    with pytest.raises(existing.controller.NetError):
        run(reg.enroll_member("m", "synthetic", existing.FakeMember([]), online, existing.member_lookup, now=-1.5))
    # Persist-before-publish saves that intent record before the host can refuse,
    # so it already carries the requested `now` (clamped by the clock-restart
    # guard) instead of the historical 0, which only later code wrote after a
    # successful enrolment. `synced`/topics still show nothing was published.
    assert saved.copies[-1]["members"]["m"]["since"] == -1.5
    assert not saved.copies[-1]["members"]["m"]["synced"] and saved.copies[-1]["members"]["m"]["topics"] == []
    check(saved.copies[-1], H | W)
    assert audit.count == 20


def test_actual_partial_hosts_retire_failures_s01_s02_and_leaving_union(audit):
    run = existing.run
    audit.phase = "roaming-partial-hosts-and-retire"
    reg, saved, entries, online = existing.entry_registry()
    for name, client in entries.items():
        client.status["roam"] = True
        run(reg.enroll(name, name, client))
    entries["e2"].refuse = True
    client = existing.FakeMember(existing.MEMBER_TOPICS)
    client.status["via"] = 0
    run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=0))
    assert reg.data["members"]["m"]["hosts"] == [1]
    entries["e2"].refuse = False
    run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=0))
    assert reg.data["members"]["m"]["hosts"] == [1, 2]
    # Revoke host1 and make its removal fail. No-save hosts-intersection tail
    # is subsequently persisted by an unrelated mode change.
    run(reg.revoke("e1", {}))
    entries["e1"].refuse = True
    run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=100))
    assert 1 in reg.data["members"]["m"]["retire"]
    run(reg.set_mode("unrelated", "action"))
    run(reg.revoke_member("m", {}))
    assert reg.data["members"]["m"]["revoked"] and reg.data["members"]["m"]["retire"]
    # Actual method permits cross-table key and cross-member overlapping topics.
    audit.phase = "actual-s01-s02"
    reg, saved, entries, online = existing.entry_registry()
    def lookup(*args):
        return "switch.shared"
    for name in ("e1", "other"):
        run(reg.enroll_member(name, "synthetic", existing.FakeMember(existing.MEMBER_TOPICS[:1]), online, lookup, now=0))
    check(saved.copies[-1], H | I)
    audit.phase = "actual-leaving-union8"
    reg, saved = existing.registry()
    for number in range(1, 9):
        run(reg.enroll(f"n{number}", "synthetic", existing.FakeClient(net.Anchor().public_key.hex())))
    first = rule(candidates=(1, 2, 3, 4))
    second = rule(candidates=(5, 6, 7, 8))
    run(reg.deploy([first], []))
    run(reg.deploy([second], []))
    run(reg.deploy([], []))
    assert reg.data["leaving"]["switch-on"]["candidates"] == list(range(1, 9))
    # 53, not the historical 52: A03b also persists the unordered-delete fence
    # (host_journal[node].deleting) before retrying a failed host removal.
    assert audit.count == 53


def test_actual_member_enrol_refusal_after_host_ack_then_retry(audit):
    audit.phase = "member-enrol-refusal-and-retry"
    run = existing.run
    reg, saved, _entries, online = existing.entry_registry()
    class RefusingMember(existing.FakeMember):
        refuse = True
        async def enrol_member(self, *args, **kwargs):
            if self.refuse:
                raise existing.controller.NetRefused("synthetic")
            await super().enrol_member(*args, **kwargs)
    client = RefusingMember(existing.MEMBER_TOPICS)
    with pytest.raises(existing.controller.NetRefused):
        run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=0))
    assert reg.data["members"]["m"]["synced"] and not client.enrolments
    run(reg.set_mode("unrelated", "action"))
    client.refuse = False
    run(reg.enroll_member("m", "synthetic", client, online, existing.member_lookup, now=-1.5))
    assert reg.data["members"]["m"]["since"] == -1.5
    check(saved.copies[-1])
    # 11 callbacks, not the historical 10: persist-before-publish `_save_members`
    # writes the durable intent (host journal, clamped `since`) before any host or
    # member mutation. The retry pass clamps `since` 0 -> -1.5 through the
    # clock-restart guard, so it persists that clamped record before enrolling and
    # again after it, where the old in-place mutation saved only once.
    # 6 node enrol callbacks + 2 member callbacks on the refused pass (pre-grant
    # intent, post-ACK `synced`) + 1 unrelated mode checkpoint + 2 on retry.
    assert audit.count == 11


def test_temporal_stale_root_is_consistent_not_freshness(data):
    old = copy.deepcopy(data)
    deploy(data, [], epoch=2)
    check(data)
    check(old)  # Neither result authenticates latest history/physical absence.


def test_known_shape_edges_and_only_leaving_history_unbounded(data):
    for group in ("modes", "members"):
        changed = copy.deepcopy(data)
        changed[group] = []
        refused(changed)
    for field in ("entry", "revocation"):
        changed = copy.deepcopy(data)
        target = changed["members"]["m"] if field == "entry" else changed["nodes"]["n1"]
        target[field] = []
        refused(changed)
    changed = copy.deepcopy(data)
    changed["rules"] = {f"rule{i}": {"digest": "00" * 16, "candidates": []} for i in range(49)}
    refused(changed)
    # A source gen0 initializer can be revoked without ever acquiring a key.
    data["members"]["m"].update(generation=0, entry=None, key="", topics=[], revoked=True)
    check(data, H | C)
    data["members"]["m"]["key"] = "   "
    refused(data, "crypto", "invalid_crypto")


def test_invalid_cache_surrogate_key_is_not_globally_encoded(data):
    data["nodes"]["n1"]["topics"][0]["key"] = "sensor.\ud800"
    check(data, H | I)


@pytest.mark.parametrize("generation", [0, 1, 65535, 65536])
@pytest.mark.parametrize("empty_key", [False, True])
@pytest.mark.parametrize("is_revoked", [False, True])
def test_empty_topics_wire_flag_independent_of_missing_entry(data, generation, empty_key, is_revoked):
    row = data["members"]["m"]
    row.update(generation=generation, entry=None, topics=[], revoked=is_revoked)
    if empty_key:
        row["key"] = ""
    check(data, H | C | (W if generation > 0 else 0))


@pytest.mark.parametrize("extra", [R, N, I])
def test_empty_topics_wire_flag_accumulates_with_other_blockers(data, extra):
    data["members"]["m"].update(entry=None, topics=[])
    missing = 0
    if extra == R:
        data["members"]["m"]["retire"] = [250]
    elif extra == N:
        del data["modes"]
        missing = 2
    else:
        data["nodes"]["n1"]["topics"][0]["commandable"] = None
    check(data, H | C | W | extra, missing)


def test_inert_import_inspection_only_no_io_signing_generation_or_wiring(monkeypatch, data, caplog, capsys):
    source = SOURCE.read_text()
    tree = ast.parse(source)
    assert {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} == {"math"}
    assert {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} == {
        "typing", "cryptography.exceptions", "cryptography.hazmat.primitives.asymmetric.ed25519", None}
    for item in ast.walk(tree):
        assert not isinstance(item, (ast.AsyncFunctionDef, ast.Await, ast.Global, ast.Nonlocal))
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute):
            assert item.func.attr not in {"sign", "generate", "from_seed", "pem", "write", "open", "sort"}
        if isinstance(item, ast.ExceptHandler):
            types_ = item.type.elts if isinstance(item.type, ast.Tuple) else [item.type]
            assert {ast.unparse(t) for t in types_} <= {
                "ValueError", "TypeError", "UnicodeEncodeError", "UnsupportedAlgorithm", "model.NetModelError", "wire.LegacyWireError"}
    code = compile(source, str(SOURCE), "exec")
    real_import, original_init = builtins.__import__, net.Anchor.__init__
    def allowed(name, *args, **kwargs):
        assert name in {"math", "typing", "cryptography.exceptions", "cryptography.hazmat.primitives.asymmetric.ed25519", ""}
        return real_import(name, *args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail("forbidden side effect")
    def existing_key_only(anchor, private_key=None):
        assert private_key is not None
        original_init(anchor, private_key)
    namespace = {"__name__": "edge_net_test.isolated_legacy", "__package__": "edge_net_test",
                 "__builtins__": {**vars(builtins), "__import__": allowed, "open": forbidden}}
    before_modules = set(sys.modules)
    with monkeypatch.context() as effects:
        for obj, name in ((builtins, "open"), (io, "open"), (os, "open"), (threading.Thread, "start"),
                          (sys, "setrecursionlimit"), (sys, "set_int_max_str_digits"),
                          (net.Anchor, "sign"), (net.Anchor, "from_seed"), (net.Anchor, "pem"),
                          (existing.mesh.MeshRegistry, "__init__"), (existing.controller.NetNodeClient, "__init__")):
            effects.setattr(obj, name, forbidden)
        effects.setattr(net.Anchor, "__init__", existing_key_only)
        exec(code, namespace)
        before_globals = dict(namespace)
        assert namespace["_validate_existing_schema3"](data).flags == H
        assert namespace == before_globals
    assert set(sys.modules) == before_modules
    assert caplog.records == []
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
