"""Synthetic JSON/envelope controls, not registry/worker/runtime acceptance."""

import ast
import builtins
import importlib.util
import io
import json
import math
import os
import random
import sys
import threading
from pathlib import Path

import pytest

SOURCE = (
    Path(__file__).resolve().parents[1]
    / "custom_components/edge_net/net_storage_envelope.py"
)
SPEC = importlib.util.spec_from_file_location("_unwired_envelope_test", SOURCE)
codec = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(codec)


def envelope(**extra):
    return {
        "version": 2,
        "minor_version": 1,
        "key": "edge_rules_net",
        "data": {"schema": 3},
        **extra,
    }


def encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False).encode("utf-8")


def assert_refusal(raw, code):
    with pytest.raises(codec.EnvelopeDecodeError) as caught:
        codec._decode_existing_envelope(raw)
    error = caught.value
    assert type(error) is codec.EnvelopeDecodeError
    assert str(error) == code
    assert repr(error) == f"EnvelopeDecodeError({code!r})"
    assert error.args == (code,)
    assert error.__cause__ is None
    assert error.__context__ is None
    assert not hasattr(error, "doc")
    return error


def test_complete_envelope_preserves_opaque_values_without_mutation_or_defaults():
    opaque = {
        "pem": "-----BEGIN SYNTHETIC KEY-----\nNOT-A-REAL-KEY\n-----END SYNTHETIC KEY-----",
        "key": "synthetic-key\\with\"quotes\"\u0000",
        "signed_bundle": "synthetic:opaque:signature:NOT-VALID",
        "unicode": "é e\u0301 雪 😀",
        "escapes": '\\ / " \b \f \n \r \t \u0000',
    }
    original = envelope(
        unknown_outer={"schema": "opaque", "data": [None, False, [opaque]]},
        data={"schema": 3, "unknown_data": opaque, "history": [{"opaque": opaque}]},
    )
    raw = encode(original)
    before = bytes(raw)
    result = codec._decode_existing_envelope(raw)
    assert result == original == json.loads(raw)
    assert raw == before
    assert "members" not in result["data"]
    assert "modes" not in result["data"]
    result["data"]["unknown_data"]["pem"] = "changed result"
    assert codec._decode_existing_envelope(raw) == original
    assert raw == before


@pytest.mark.parametrize(
    "payload",
    [
        {"schema": 3},
        {"schema": 3, "members": None, "modes": "NOT-A-MODE"},
        {"schema": 3, "members": [{"id": -1}, {"id": -1}], "epoch": -42},
        {"schema": 3, "anchor": "INVALID", "certificate": False, "signature": "BAD"},
        {"schema": 3, "journal": False, "references": ["missing"], "address": []},
        {"schema": 3, "members": "NOT-A-REGISTRY", "history": None, "bundle": 7},
    ],
)
def test_semantically_invalid_or_incomplete_schema3_is_deliberately_opaque(payload):
    # Acceptance proves ONLY JSON/envelope framing, never a full-valid registry,
    # an authenticated empty history, identity, journal, signature or migration.
    original = envelope(data=payload)
    assert codec._decode_existing_envelope(encode(original)) == original


@pytest.mark.parametrize(
    "fragment",
    [
        '"version":2,"version":2',
        '"data":{"schema":3,"schema":3}',
        '"data":{"schema":3,"future":{"x":0,"x":1}}',
        '"data":{"schema":3,"future":[0,[{"x":0,"x":0}]]}',
        '"future":[{"nested":{"x":1,"x":2}}]',
        '"data":{"schema":3,"future":{"a":1,"\\u0061":2}}',
        '"\\u0076ersion":2',
        '"data":{"schema":3,"schema":2}',
        '"future":{"":0,"":1}',
    ],
)
def test_duplicates_rejected_at_every_level_including_decoded_aliases(fragment):
    # An additional root data/version is itself a duplicate when present; the
    # standalone nested controls below exercise recursion without that shortcut.
    base = '"version":2,"minor_version":1,"key":"edge_rules_net"'
    if not fragment.startswith('"data"'):
        base += ',"data":{"schema":3}'
    assert_refusal(("{" + base + "," + fragment + "}").encode(), "invalid_json")


@pytest.mark.parametrize("prefix", ["", " \t\r\n"])
@pytest.mark.parametrize("suffix", ["", " \t\r\n"])
def test_exactly_one_document_allows_only_json_whitespace(prefix, suffix):
    raw = prefix.encode() + encode(envelope()) + suffix.encode()
    assert codec._decode_existing_envelope(raw) == envelope()


@pytest.mark.parametrize(
    "raw",
    [
        b"", b" ", b"{", b'{"secret":"SYNTHETIC-SECRET",}',
        b'{"x":01}', b'{"x":.1}', b'{"x":+1}', b'{"x":1.}',
        b'{"x":undefined}', b'{"x":/*comment*/0}', b'{"x":"\\q"}',
        b'{"x":"literal\x00nul"}', b"\x00{}", b"\xff", b"\xc0\xaf",
        b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82",
        b"\xff\xfe{\x00}\x00", b"\xef\xbb\xbf{}",
        b"{} {}", b"{}\x00", b"{}\v", b"{}\xc2\xa0", b"{} trailing",
    ],
)
def test_malformed_json_utf8_and_non_json_whitespace(raw):
    assert_refusal(raw, "invalid_json")


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e309", "-1e999999"])
@pytest.mark.parametrize("position", ["outer", "data", "array"])
def test_nonfinite_constants_and_overflow_rejected_even_in_unknown_fields(token, position):
    value = {"outer": token, "data": '{"x":' + token + '}', "array": '[0,{' + '"x":' + token + '}]'}[position]
    raw = encode(envelope())[:-1] + b',"opaque":' + value.encode() + b"}"
    assert_refusal(raw, "invalid_json")


@pytest.mark.parametrize("value", [None, True, False, 2, 2.0, "text", [], [envelope()]])
def test_outer_requires_exact_json_object(value):
    assert_refusal(encode(value), "invalid_envelope")


MISSING = object()


@pytest.mark.parametrize(
    ("field", "values"),
    [
        ("version", [MISSING, None, True, False, 2.0, "2", 0, 1, 3, [], {}]),
        ("minor_version", [MISSING, None, True, False, 1.0, "1", 0, 2, [], {}]),
        ("key", [MISSING, None, True, 1, [], {}, "", "EDGE_RULES_NET", "edge_rules_net\x00"]),
    ],
)
def test_required_outer_fields_are_exact_without_normalization(field, values):
    for value in values:
        original = envelope()
        if value is MISSING:
            del original[field]
        else:
            original[field] = value
        assert_refusal(encode(original), "invalid_envelope")


@pytest.mark.parametrize("value", [MISSING, None, True, False, 3, 3.0, "3", [], [{"schema": 3}]])
def test_required_data_is_exact_object(value):
    original = envelope()
    if value is MISSING:
        del original["data"]
    else:
        original["data"] = value
    assert_refusal(encode(original), "invalid_payload")


@pytest.mark.parametrize("value", [MISSING, None, True, False, 3.0, "3", 0, 2, 4, [], {}])
def test_schema_is_required_exact_int3_without_migration_or_reset(value):
    original = envelope()
    if value is MISSING:
        del original["data"]["schema"]
    else:
        original["data"]["schema"] = value
    assert_refusal(encode(original), "invalid_payload")


class BytesSubclass(bytes):
    pass


class MustNotCoerce:
    def __bytes__(self):
        pytest.fail("must not coerce input")

    def __str__(self):
        pytest.fail("must not stringify input")

    def __repr__(self):
        pytest.fail("must not format input")


@pytest.mark.parametrize("kind", [str, bytearray, memoryview, BytesSubclass, type(None), MustNotCoerce])
def test_only_exact_bytes_not_coercion_or_subclasses(kind):
    raw = encode(envelope())
    value = raw.decode() if kind is str else (
        None if kind is type(None) else MustNotCoerce() if kind is MustNotCoerce else kind(raw)
    )
    assert_refusal(value, "bad_input")


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b'{"SYNTHETIC-SECRET":"PEM-SENTINEL",}', "invalid_json"),
        (b'{"SYNTHETIC-SECRET":0,"SYNTHETIC-SECRET":1}', "invalid_json"),
        (b'{"SYNTHETIC-SECRET":NaN}', "invalid_json"),
        (b'{"SYNTHETIC-SECRET":1e9999}', "invalid_json"),
        (encode(envelope(key="SYNTHETIC-SECRET")), "invalid_envelope"),
        (encode(envelope(data={"schema": "SYNTHETIC-SECRET"})), "invalid_payload"),
        (b"SYNTHETIC-SECRET\xff", "invalid_json"),
        ("SYNTHETIC-SECRET", "bad_input"),
    ],
)
def test_sanitized_errors_have_no_parser_context_or_logs(raw, code, caplog, capsys):
    error = assert_refusal(raw, code)
    assert "SYNTHETIC-SECRET" not in str(error) + repr(error) + repr(error.args)
    assert caplog.records == []
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    # Tracebacks retain frame locals; they must never become caller-visible
    # notifications. Future worker exception disposal is deliberately NOT tested
    # or implemented by this pure leaf.


@pytest.mark.parametrize("failure", [MemoryError, SystemExit, KeyboardInterrupt, RecursionError])
@pytest.mark.parametrize("boundary", ["loads", "object", "float"])
def test_fatal_resource_and_baseexceptions_escape_unchanged(monkeypatch, failure, boundary):
    sentinel = failure("SYNTHETIC-FATAL")

    def fail(*args, **kwargs):
        raise sentinel

    if boundary == "loads":
        monkeypatch.setattr(codec.json, "loads", fail)
        raw = encode(envelope())
    elif boundary == "object":
        monkeypatch.setattr(codec, "_unique_object", fail)
        raw = encode(envelope())
    else:
        monkeypatch.setattr(codec, "_finite_float", fail)
        raw = encode(envelope(opaque=1.5))
    with pytest.raises(failure) as caught:
        codec._decode_existing_envelope(raw)
    assert caught.value is sentinel


def test_real_nesting_matches_inherited_stdlib_behavior_without_a_new_cap():
    depth = sys.getrecursionlimit() + 100
    raw = (b'{"version":2,"minor_version":1,"key":"edge_rules_net",'
           b'"data":{"schema":3,"opaque":' + b"[" * depth + b"0" + b"]" * depth + b"}}")
    # C decoder nesting limits need not equal Python's recursion limit (notably
    # on Python 3.14). Match the actual interpreter instead of imposing a cap.
    try:
        json.loads(raw)
    except RecursionError:
        with pytest.raises(RecursionError):
            codec._decode_existing_envelope(raw)
    else:
        value = codec._decode_existing_envelope(raw)["data"]["opaque"]
        for _ in range(depth):
            assert type(value) is list and len(value) == 1
            value = value[0]
        assert value == 0


def test_inherited_integer_digit_limit_is_not_changed_or_swallowed():
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("interpreter integer-digit limit is disabled; leaf must not enable it")
    raw = encode(envelope())[:-1] + b',"opaque":' + b"7" * (limit + 1) + b"}"
    with pytest.raises(ValueError) as caught:
        codec._decode_existing_envelope(raw)
    assert type(caught.value) is ValueError  # Interpreter resource failure, not malformed JSON.
    assert sys.get_int_max_str_digits() == limit


def test_no_new_string_byte_history_or_record_cap():
    # These are retained-record SHAPES, not valid records or a full-valid root.
    original = envelope(data={
        "schema": 3,
        "opaque": "SYNTHETIC\\\x00雪" * 100_000,
        "history": [{"id": i, "opaque": ["not-a-real-record", None]} for i in range(4096)],
    })
    raw = encode(original)
    assert len(raw) > 1_000_000
    assert codec._decode_existing_envelope(raw) == original


@pytest.mark.parametrize("seed", range(24))
def test_deterministic_finite_values_differential_against_stdlib(seed):
    rng = random.Random(seed)
    atoms = [None, True, False, 0, -42, 2**200, 1.25, -0.0, 1e-300, 1e300,
             "", "\\\"\x00", "e\u0301", "é", "雪😀", "\ud800", "\udfff"]
    values = [rng.choice(atoms) for _ in range(24)]
    original = envelope(data={"schema": 3, "opaque": [values, {str(i): v for i, v in enumerate(values)}]})
    raw = encode(original)
    result = codec._decode_existing_envelope(raw)
    assert result == original == json.loads(raw)
    for before, after in zip(values, result["data"]["opaque"][0], strict=True):
        assert type(before) is type(after)
        if type(before) is float:
            assert math.isfinite(after)
            assert math.copysign(1, before) == math.copysign(1, after)


def test_literal_unicode_and_escaped_equivalents_are_not_normalized():
    original = envelope(data={"schema": 3, "é": "é", "e\u0301": "e\u0301", "\x00": "\x00"})
    assert codec._decode_existing_envelope(encode(original)) == original
    assert codec._decode_existing_envelope(json.dumps(original, ensure_ascii=False).encode()) == original
    # JSON escape decoding is preserved, including the stdlib's handling of
    # escaped unpaired surrogates; this leaf adds no Unicode normalization.
    assert codec._decode_existing_envelope(encode(envelope(opaque="\ud800")))["opaque"] == "\ud800"


def test_static_and_inert_import_no_runtime_io_threads_bootstrap_or_top_level_work(monkeypatch):
    source = SOURCE.read_text()
    tree = ast.parse(source)
    assert {alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names} == {
        "json", "math",
    }
    assert not any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree))
    assert all(
        isinstance(node, (ast.Import, ast.FunctionDef, ast.ClassDef))
        or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))
        for node in tree.body
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            names = {n.id for n in ast.walk(node.type) if isinstance(n, ast.Name)}
            assert names.isdisjoint({"BaseException", "Exception", "MemoryError", "RecursionError"})
    code = compile(source, str(SOURCE), "exec")
    real_import = builtins.__import__
    imports = []

    def only_stdlib(name, *args, **kwargs):
        assert name in {"json", "math"}
        imports.append(name)
        return real_import(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("forbidden import/decode I/O/thread/process-limit effect")

    raw = encode(envelope())
    before_modules = set(sys.modules)
    namespace = {
        "__name__": "_isolated_unwired_envelope",
        "__builtins__": {**vars(builtins), "__import__": only_stdlib, "open": forbidden},
    }
    # Restrict this module's imports, not pytest's own diagnostic imports; also
    # restore global effect sentinels before pytest formats any failed assertion.
    with monkeypatch.context() as effects:
        effects.setattr(builtins, "open", forbidden)
        effects.setattr(io, "open", forbidden)
        effects.setattr(os, "open", forbidden)
        effects.setattr(threading.Thread, "start", forbidden)
        effects.setattr(sys, "setrecursionlimit", forbidden)
        effects.setattr(sys, "set_int_max_str_digits", forbidden)
        exec(code, namespace)
        result = namespace["_decode_existing_envelope"](raw)
    assert result == envelope()
    assert set(sys.modules) == before_modules
    assert imports == ["json", "math"]
