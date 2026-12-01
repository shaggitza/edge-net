"""Actual UNWIRED helper tests; run --assert=plain --tb=no (no fixture dumps).

All disk data is fresh synthetic, 0600, pytest-private, unlinked by its creator.
No erasure claim. Real FileIO gates/descriptor/composition are separate from the
labelled operation-instrumentation matrix: replacing the private _FileIO symbol
with a finite fake is NOT evidence of actual builtin type admission. No product
callbacks/hooks, real special-file blocking, worker or resource containment test.
Family 8 (future integration/lifetime/path/cohort) remains explicitly OPEN.
"""

import ast
import importlib
import io
import json
import os
import stat
import sys
import types
from pathlib import Path

import pytest

PACKAGE = "_c06_private_leaf_tests"
DIRECTORY = Path(__file__).resolve().parents[1] / "custom_components/edge_net"
package = types.ModuleType(PACKAGE)
package.__path__ = [str(DIRECTORY)]
sys.modules.setdefault(PACKAGE, package)
reader = importlib.import_module(f"{PACKAGE}.net_storage_reader")
codec = importlib.import_module(f"{PACKAGE}.net_storage_envelope")
legacy = importlib.import_module(f"{PACKAGE}.net_storage_legacy")
model = legacy.model
SOURCE = DIRECTORY / "net_storage_reader.py"


@pytest.fixture
def files(tmp_path):
    """Only this fixture creates/unlinks its explicitly tracked synthetic entries."""
    paths = []

    def create(raw=b"{}", mode="rb", closefd=True):
        path = tmp_path / f"synthetic-{len(paths)}"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        paths.append(path)
        with io.FileIO(fd, "wb", closefd=True) as output:
            output.write(raw)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        if closefd:
            return io.FileIO(path, mode)
        fd = os.open(path, os.O_RDONLY)
        return io.FileIO(fd, mode, closefd=False)

    yield create
    for path in paths:
        path.unlink()
        assert not path.exists()


def root():
    return {"schema": 3, "anchor": model.Anchor().pem().decode(), "epoch": 0,
            "bundle": "", "nodes": {}, "rules": {}, "leaving": {}, "members": {}, "modes": {}}


def envelope(data):
    return {"version": 2, "minor_version": 1, "key": "edge_rules_net", "data": data}


def encoded(value):
    return json.dumps(value, ensure_ascii=True).encode()


def fixed(call, phase, code):
    with pytest.raises(reader._ExistingFileReadError) as caught:
        call()
    error = caught.value
    assert type(error) is reader._ExistingFileReadError
    assert error.args == (phase, code) and vars(error) == {}
    assert error.__cause__ is None and error.__context__ is None
    return error


def forbidden(*_args, **_kwargs):
    raise AssertionError("forbidden_operation")


def no_validators(monkeypatch):
    monkeypatch.setattr(reader, "_decode_existing_envelope", forbidden)
    monkeypatch.setattr(reader, "_validate_existing_schema3", forbidden)


# Family 1: actual builtin admission and caller-retained ownership.
@pytest.mark.parametrize("kind", ["int", "bytesio", "buffered", "duck", "subclass", "object"])
def test_actual_wrong_type_untouched(files, monkeypatch, kind):
    raw = files()
    fd = raw.fileno()

    class Trap:
        def __getattribute__(self, _name):
            raise AssertionError("caller_object_touched")

    class Subclass(io.FileIO):
        def close(self):
            raise AssertionError("subclass_close")

    if kind == "int":
        value = fd
    elif kind == "bytesio":
        value = io.BytesIO(b"{}")
    elif kind == "buffered":
        value = io.BufferedReader(raw)
    elif kind == "duck":
        value = Trap()
    elif kind == "subclass":
        value = Subclass(fd, "rb", closefd=False)
    else:
        value = object()
    no_validators(monkeypatch)
    try:
        fixed(lambda: reader._read_existing_legacy(value), "input", "bad_file_type")
        assert not raw.closed and os.fstat(fd)
    finally:
        if kind == "subclass":
            io.FileIO.close(value)
        elif kind in ("bytesio", "buffered"):
            value.close()
        raw.close()


@pytest.mark.parametrize("closed", [False, True])
@pytest.mark.parametrize("mode,offset", [("rb", 0), ("rb+", 1)])
def test_actual_closefd_false_retains_fd_first(files, monkeypatch, closed, mode, offset):
    # This is a real exact builtin, including conflicting update-mode/offset gates.
    raw = files(b"{}", mode=mode, closefd=False)
    fd = raw.fileno()
    os.lseek(fd, offset, os.SEEK_SET)
    if closed:
        raw.close()
    no_validators(monkeypatch)
    monkeypatch.setattr(reader, "_fstat", forbidden)
    for name in ("fileno", "tell", "readall", "seek", "close"):
        monkeypatch.setattr(raw, name, forbidden)
    try:
        fixed(lambda: reader._read_existing_legacy(raw), "input", "unsupported_ownership")
        assert os.fstat(fd) and os.lseek(fd, 0, os.SEEK_CUR) == offset
        assert raw.closed is closed
    finally:
        io.FileIO.close(raw)  # caller cleanup, NOT helper retry
        os.close(fd)  # caller still owns this borrowed descriptor


# Family 2: real admitted gates and descriptor release, not fake-type proof.
@pytest.mark.parametrize("gate", ["closed", "mode", "offset", "target"])
def test_actual_posttransfer_gates(files, monkeypatch, gate):
    raw = files(b"{}", mode="rb+" if gate == "mode" else "rb")
    fd = raw.fileno()
    if gate == "closed":
        raw.close()
    elif gate == "offset":
        raw.read(1)
    elif gate == "target":
        monkeypatch.setattr(reader, "_fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO))
    no_validators(monkeypatch)
    closes = []
    actual_close = raw.close

    def close():
        closes.append(1)
        actual_close()

    monkeypatch.setattr(raw, "close", close)
    code = {"closed": "closed_file", "mode": "unsupported_mode", "offset": "noninitial_file",
            "target": "unsupported_file"}[gate]
    fixed(lambda: reader._read_existing_legacy(raw), "input", code)
    assert raw.closed and closes == [1]
    with pytest.raises(OSError):
        os.fstat(fd)


@pytest.mark.parametrize("site", ["fileno", "fstat", "tell", "readall", "close"])
@pytest.mark.parametrize("kind", [OSError, RuntimeError, MemoryError, KeyboardInterrupt, SystemExit])
def test_real_file_operation_symbol_faults(files, monkeypatch, site, kind):
    # Real admitted FileIO; only a method/operation is instrumented. No fake type.
    handle = files(b"{}")
    fd = handle.fileno()
    error = kind("synthetic_operation_failure")
    closes = []
    original_close = handle.close
    no_validators(monkeypatch)

    def fail(*_args):
        raise error

    def close():
        closes.append(1)
        original_close()
        if site == "close":
            raise error  # observed descriptor closed, not a real failed-close proof

    monkeypatch.setattr(handle, "close", close)
    if site == "fstat":
        monkeypatch.setattr(reader, "_fstat", fail)
    elif site != "close":
        monkeypatch.setattr(handle, site, fail)
    if kind is OSError:
        fixed(lambda: reader._read_existing_legacy(handle), "io", {
            "fileno": "inspect_failed", "fstat": "inspect_failed", "tell": "inspect_failed",
            "readall": "read_failed", "close": "close_failed"}[site])
    else:
        with pytest.raises(BaseException) as caught:
            reader._read_existing_legacy(handle)
        assert caught.value is error
    assert closes == [1] and handle.closed
    with pytest.raises(OSError):
        os.fstat(fd)


# Families 2-5: explicitly FAKE operation instrumentation of the actual function.
# The private class symbol is replaced only inside monkeypatch's test context.
# Real exact-type checks above are independently exercised without that patch.
class Operations:
    def __init__(self, faults=None, *, closed=False, mode="rb", regular=True, offset=0,
                 result=b"{}", closefd=True):
        self.events = []
        self.faults = faults or {}
        self.values = {"closefd": closefd, "closed": closed, "mode": mode,
                       "fileno": 99, "tell": offset, "readall": result, "close": None}
        self.regular = regular

    def operation(self, name):
        self.events.append(name)
        if name in self.faults:
            raise self.faults[name]
        return self.values.get(name)

    @property
    def closefd(self):
        return self.operation("closefd")

    @property
    def closed(self):
        return self.operation("closed")

    @property
    def mode(self):
        return self.operation("mode")

    def fileno(self):
        return self.operation("fileno")

    def tell(self):
        return self.operation("tell")

    def readall(self):
        return self.operation("readall")

    def close(self):
        return self.operation("close")


def instrument(monkeypatch, value):
    monkeypatch.setattr(reader, "_FileIO", Operations)

    def fstat(_fd):
        value.operation("fstat")
        return types.SimpleNamespace(st_mode=stat.S_IFREG if value.regular else stat.S_IFIFO)

    monkeypatch.setattr(reader, "_fstat", fstat)
    no_validators(monkeypatch)


EXCEPTIONS = (OSError, MemoryError, RecursionError, OverflowError, RuntimeError,
              ValueError, KeyboardInterrupt, SystemExit)


@pytest.mark.parametrize("site", ["closed", "mode", "fileno", "fstat", "tell", "readall"])
@pytest.mark.parametrize("kind", EXCEPTIONS)
def test_operation_local_fault_order(monkeypatch, site, kind):
    error = kind("synthetic_operation_failure")
    value = Operations({site: error})
    instrument(monkeypatch, value)
    if kind is OSError and site in ("fileno", "fstat", "tell", "readall"):
        fixed(lambda: reader._read_existing_legacy(value), "io",
              "read_failed" if site == "readall" else "inspect_failed")
    else:
        with pytest.raises(BaseException) as caught:
            reader._read_existing_legacy(value)
        assert caught.value is error
    order = ["closefd", "closed", "mode", "fileno", "fstat", "tell", "readall"]
    assert value.events == [*order[:order.index(site) + 1], "close"]


@pytest.mark.parametrize("gate,last", [("closed", "closed"), ("mode", "mode"),
                                      ("target", "fstat"), ("offset", "tell")])
def test_instrumented_gate_stops_after_refusal(monkeypatch, gate, last):
    value = Operations(closed=gate == "closed", mode="rb+" if gate == "mode" else "rb",
                       regular=gate != "target", offset=int(gate == "offset"))
    instrument(monkeypatch, value)
    code = {"closed": "closed_file", "mode": "unsupported_mode", "target": "unsupported_file",
            "offset": "noninitial_file"}[gate]
    fixed(lambda: reader._read_existing_legacy(value), "input", code)
    order = ["closefd", "closed", "mode", "fileno", "fstat", "tell"]
    assert value.events == [*order[:order.index(last) + 1], "close"]


@pytest.mark.parametrize("kind", EXCEPTIONS)
def test_target_predicate_os_is_not_inspection_normalization(monkeypatch, kind):
    error = kind("synthetic_predicate_failure")
    value = Operations()
    instrument(monkeypatch, value)

    def fail(_mode):
        raise error

    monkeypatch.setattr(reader, "_S_ISREG", fail)
    with pytest.raises(BaseException) as caught:
        reader._read_existing_legacy(value)
    assert caught.value is error
    assert value.events == ["closefd", "closed", "mode", "fileno", "fstat", "close"]


def test_instrumented_false_accesses_only_closefd(monkeypatch):
    value = Operations(closefd=False, closed=True, mode="rb+", regular=False, offset=1)
    instrument(monkeypatch, value)
    fixed(lambda: reader._read_existing_legacy(value), "input", "unsupported_ownership")
    assert value.events == ["closefd"]


class BytesSubclass(bytes):
    pass


PRIMARY = ["success", "closed", "mode", "target", "offset", "fileno_os", "fstat_os",
           "tell_os", "read_os", "none", "bytearray", "str", "bytes_subclass",
           *[kind.__name__ for kind in EXCEPTIONS[1:]]]
CLOSE = ["success", *[kind.__name__ for kind in EXCEPTIONS]]
KINDS = {kind.__name__: kind for kind in EXCEPTIONS}


@pytest.mark.parametrize("primary_name", PRIMARY)
@pytest.mark.parametrize("close_name", CLOSE)
def test_actual_helper_instrumented_precedence_matrix(monkeypatch, primary_name, close_name):
    faults = {}
    primary_error = None
    expected = None
    if primary_name.endswith("_os"):
        site = {"fileno_os": "fileno", "fstat_os": "fstat", "tell_os": "tell",
                "read_os": "readall"}[primary_name]
        faults[site] = OSError("synthetic_primary")
        expected = ("io", "read_failed" if site == "readall" else "inspect_failed")
    elif primary_name in KINDS:
        primary_error = KINDS[primary_name]("synthetic_primary")
        primary_error.__cause__ = RuntimeError("preexisting_cause")
        primary_error.__context__ = ValueError("preexisting_context")
        faults["readall"] = primary_error
    elif primary_name in ("closed", "mode", "target", "offset"):
        expected = ("input", {"closed": "closed_file", "mode": "unsupported_mode",
                              "target": "unsupported_file", "offset": "noninitial_file"}[primary_name])
    result = {"none": None, "bytearray": bytearray(), "str": "", "bytes_subclass": BytesSubclass()}.get(
        primary_name, b"{}")
    close_error = None if close_name == "success" else KINDS[close_name]("synthetic_close")
    if close_error is not None:
        close_error.__cause__ = RuntimeError("close_preexisting_cause")
        faults["close"] = close_error
    value = Operations(faults, closed=primary_name == "closed",
                       mode="rb+" if primary_name == "mode" else "rb",
                       regular=primary_name != "target", offset=int(primary_name == "offset"),
                       result=result)
    instrument(monkeypatch, value)
    passed = []
    tree, validation = {"data": {}}, legacy._LegacyValidation("representable_legacy", 1, 0)
    if primary_name == "success" and close_name == "success":
        monkeypatch.setattr(reader, "_decode_existing_envelope", lambda raw: passed.append("C01") or tree)
        monkeypatch.setattr(reader, "_validate_existing_schema3", lambda data: passed.append("C04") or validation)
        output = reader._read_existing_legacy(value)
        assert output.envelope is tree and output.validation is validation
        assert passed == ["C01", "C04"]
    else:
        with pytest.raises(BaseException) as caught:
            reader._read_existing_legacy(value)
        winner = caught.value
        nonbytes = primary_name in ("none", "bytearray", "str", "bytes_subclass")
        if primary_error is not None:
            assert winner is primary_error
            assert winner.__cause__.args == ("preexisting_cause",)
            assert winner.__context__.args == ("preexisting_context",)
        elif nonbytes:
            assert type(winner) is RuntimeError and winner.args == ("unexpected_read_result",)
            assert winner is not close_error and winner.__context__ is None
        elif close_error is not None and type(close_error) is not OSError:
            assert winner is close_error
            assert winner.__cause__.args == ("close_preexisting_cause",)
        else:
            assert type(winner) is reader._ExistingFileReadError
            assert winner.args == (expected or ("io", "close_failed"))
            assert vars(winner) == {} and winner.__cause__ is None and winner.__context__ is None
        assert passed == []
    assert value.events.count("close") == 1
    assert value.events[-1] == "close"
    assert value.events.count("readall") == (0 if expected and primary_name != "read_os" else 1)


def test_nonbytes_primary_exists_before_close(monkeypatch):
    value = Operations(result=None)
    instrument(monkeypatch, value)
    seen = []
    original = Operations.close

    def close(self):
        # Test instrumentation inspects only the fixed primary, never raw/root/key.
        frame = sys._getframe(1)
        seen.append(frame.f_locals["primary"].args == ("unexpected_read_result",))
        return original(self)

    monkeypatch.setattr(Operations, "close", close)
    with pytest.raises(RuntimeError) as caught:
        reader._read_existing_legacy(value)
    assert caught.value.args == ("unexpected_read_result",) and seen == [True]


def test_fixed_diagnostic_ambient_context_limit(monkeypatch):
    value = Operations({"readall": OSError("internal_rich_error")})
    instrument(monkeypatch, value)
    ambient = RuntimeError("ambient_caller")
    try:
        raise ambient
    except RuntimeError:
        with pytest.raises(reader._ExistingFileReadError) as caught:
            reader._read_existing_legacy(value)
    assert caught.value.args == ("io", "read_failed")
    assert caught.value.__context__ is ambient and caught.value.__cause__ is None


# Families 3/6: real whole-file EOF and exact accepted-leaf composition.
@pytest.mark.parametrize("raw,code", [(b"", "invalid_json"), (b'{"version":', "invalid_json"),
                                      (b"\xff", "invalid_json"), (b"{} {}", "invalid_json"),
                                      (b'{"x":1,"x":2}', "invalid_json"),
                                      (b'{"x":NaN}', "invalid_json"),
                                      (b"{}", "invalid_envelope")])
def test_actual_malformed_whole_files(files, raw, code):
    handle = files(raw)
    with pytest.raises(codec.EnvelopeDecodeError) as caught:
        reader._read_existing_legacy(handle)
    assert caught.value.args == (code,) and handle.closed


def test_real_complete_tree_exact_metadata_close_before_leaves(files, monkeypatch):
    data = root()
    del data["members"], data["modes"]
    data["opaque"] = {"nested": ["nul\0surrogate\ud800", {"future_journal": [None, 7]}]}
    tree = envelope(data) | {"unknown_outer": ["retain", {"opaque": "\udfff"}]}
    handle = files(encoded(tree))
    fd = handle.fileno()
    order, produced, reads = [], [], []
    real_close, real_readall = handle.close, handle.readall

    def readall():
        reads.append(1)
        return real_readall()

    def close():
        order.append("close")
        real_close()

    def decode(raw):
        assert handle.closed
        with pytest.raises(OSError):
            os.fstat(fd)
        order.append("C01")
        value = codec._decode_existing_envelope(raw)
        produced.append(value)
        return value

    def validate(value):
        assert handle.closed and value is produced[0]["data"]
        order.append("C04")
        result = legacy._validate_existing_schema3(value)
        produced.append(result)
        return result

    monkeypatch.setattr(handle, "close", close)
    monkeypatch.setattr(handle, "readall", readall)
    monkeypatch.setattr(reader, "_decode_existing_envelope", decode)
    monkeypatch.setattr(reader, "_validate_existing_schema3", validate)
    # A deliberately tiny stat size must never truncate the whole readall.
    monkeypatch.setattr(reader, "_fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFREG, st_size=1))
    output = reader._read_existing_legacy(handle)
    assert type(output) is reader._ExistingLegacy and output._fields == ("envelope", "validation")
    assert output.envelope is produced[0] and output.validation is produced[1]
    assert type(output.validation) is legacy._LegacyValidation
    assert output.envelope == tree and output.validation == ("blocked_legacy", 3, 3)
    assert "members" not in output.envelope["data"] and "modes" not in output.envelope["data"]
    assert order == ["close", "C01", "C04"] and reads == [1]
    assert Path(handle.name).read_bytes() == encoded(tree)
    # NamedTuple doesn't freeze its dict; private ownership is a future-worker gate.
    output.envelope["private_mutability_demonstration"] = True


@pytest.mark.parametrize("case", ["epoch0", "signed_empty", "revoked", "bad_signature",
                                  "epoch_mismatch", "metadata", "bad_pem", "journal"])
def test_actual_accepted_leaf_composition(files, case):
    data = root()
    anchor = model.Anchor.from_pem(data["anchor"].encode())
    expected = None
    if case in ("signed_empty", "bad_signature", "epoch_mismatch", "metadata", "journal"):
        bundle = model.encode_bundle(anchor, 1, [])
        if case == "bad_signature":
            bundle = bundle[:-2] + bytes([bundle[-2] ^ 1]) + bundle[-1:]
            expected = ("crypto", "invalid_crypto")
        data.update(epoch=2 if case == "epoch_mismatch" else 1)
        # Exact original whitespace-hex spelling, not a normalized candidate.
        data["bundle"] = " \n".join(f"{byte:02x}" for byte in bundle)
        if case == "epoch_mismatch":
            expected = ("binding", "inconsistent_bundle")
        if case == "metadata":
            data["rules"] = {"retained": {"digest": "00" * 16, "candidates": []}}
            expected = ("binding", "inconsistent_bundle")
        if case == "journal":
            data["future_journal"] = {"version": 999, "opaque": ["no_credit\0\ud800"]}
    if case == "revoked":
        public = model.Anchor().public_key
        cert = model.encode_cert(anchor, 1, public, model.ROLE_REVOKED, 1)
        data["nodes"] = {"old#001": {"node": 1, "name": "retained", "public_key": public.hex(),
                                      "roles": 0, "generation": 1, "revoked": True,
                                      "revocation": " \n".join(f"{byte:02x}" for byte in cert),
                                      "willing": False, "gateway": False}}
    if case == "bad_pem":
        data["anchor"] = "synthetic_invalid_pem"
        expected = ("crypto", "invalid_crypto")
    tree = envelope(data)
    handle = files(encoded(tree))
    if expected:
        with pytest.raises(legacy.LegacyValidationError) as caught:
            reader._read_existing_legacy(handle)
        assert caught.value.args == expected
    else:
        result = reader._read_existing_legacy(handle)
        assert result.envelope == tree
        assert result.validation == ("representable_legacy", 1, 0)
    assert handle.closed


@pytest.mark.parametrize("leaf", ["C01", "C04"])
@pytest.mark.parametrize("kind", [OSError, MemoryError, RecursionError, OverflowError, RuntimeError,
                                  ValueError, KeyboardInterrupt, SystemExit, "known", "unknown"])
def test_original_leaf_error_identity_after_real_close(files, monkeypatch, leaf, kind):
    handle = files(encoded(envelope(root())))
    error_type = codec.EnvelopeDecodeError if leaf == "C01" else legacy.LegacyValidationError
    error = (error_type("invalid_json") if leaf == "C01" else error_type("shape", "invalid_shape")) if kind == "known" else (
        error_type("future_unknown_code") if kind == "unknown" else kind("synthetic_leaf_failure"))
    cause = RuntimeError("preexisting_cause")
    error.__cause__ = cause
    calls = []

    def fail(_value):
        assert handle.closed
        calls.append(leaf)
        raise error

    monkeypatch.setattr(reader, "_decode_existing_envelope" if leaf == "C01" else
                        "_validate_existing_schema3", fail)
    if leaf == "C01":
        monkeypatch.setattr(reader, "_validate_existing_schema3", forbidden)
    with pytest.raises(BaseException) as caught:
        reader._read_existing_legacy(handle)
    assert caught.value is error and error.__cause__ is cause and calls == [leaf]


@pytest.mark.parametrize("leaf", ["C01", "C04"])
@pytest.mark.parametrize("kind", [MemoryError, RuntimeError, ValueError, KeyboardInterrupt, SystemExit])
def test_actual_leaf_operation_fault_after_close(files, monkeypatch, leaf, kind):
    # Fault the accepted leaf's imported operation, not a product parser callback.
    handle = files(encoded(envelope(root())))
    error = kind("synthetic_backend_failure")
    error.__cause__ = RuntimeError("preexisting")

    def fail(*_args, **_kwargs):
        assert handle.closed
        raise error

    if leaf == "C01":
        monkeypatch.setattr(codec, "json", types.SimpleNamespace(
            loads=fail, JSONDecodeError=codec.json.JSONDecodeError))
    else:
        # C04 intentionally maps ValueError at Anchor parsing as invalid_crypto.
        # Inject at its pure validation operation instead for untranslatable ValueError.
        monkeypatch.setattr(legacy, "_field", fail)
    with pytest.raises(BaseException) as caught:
        reader._read_existing_legacy(handle)
    assert caught.value is error and error.__cause__.args == ("preexisting",)


# Family 7: static/inert/no-I/O proof limited to this leaf; no actual caller/worker.
def test_inert_import_and_static_unwired_surface(monkeypatch):
    source = SOURCE.read_text()
    tree = ast.parse(source)
    assert {node.name for node in tree.body if isinstance(node, ast.FunctionDef)} == {"_read_existing_legacy"}
    assert not any(isinstance(node, (ast.AsyncFunctionDef, ast.Await)) for node in ast.walk(tree))
    imports = [node for node in tree.body if isinstance(node, ast.ImportFrom)]
    assert {(node.level, node.module) for node in imports} == {
        (0, "io"), (0, "os"), (0, "stat"), (0, "typing"),
        (1, "net_storage_envelope"), (1, "net_storage_legacy")}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"open", "Store", "Registry", "Anchor", "json", "asyncio", "threading",
                        "subprocess", "cache", "journal", "defaults"}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not attributes & {"write", "read", "seek", "dup", "unlink", "rename", "replace", "st_size"}
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef))
    assert [arg.arg for arg in function.args.args] == ["owned_file"]
    assert not function.args.defaults and function.args.vararg is None and function.args.kwarg is None
    assert not function.args.kwonlyargs
    assert source.count("owned_file.close()") == 1 and source.count("owned_file.readall()") == 1
    # Accepted dependencies are already loaded. Reload executes definitions only;
    # deny relevant leaf operation symbols, not global filesystem/import machinery.
    with monkeypatch.context() as patch:
        patch.setattr(reader, "_fstat", forbidden)
        patch.setattr(codec, "_decode_existing_envelope", forbidden)
        patch.setattr(legacy, "_validate_existing_schema3", forbidden)
        importlib.reload(reader)


def test_no_active_importers_in_frozen_source_map():
    # Fixed allowlist for the clean integration. The isolated subprocess loader
    # intentionally names the reader inside its child bootstrap.
    frozen_python_sources = (
        "__init__.py", "config_flow.py", "const.py", "sensor.py",
        "native_bytecode.py", "native_catalog.py", "native_compiler.py",
        "net_controller.py", "net_explain.py", "net_guard.py", "net_integration.py",
        "net_mesh.py", "net_model.py", "net_storage_commit.py",
        "net_storage_envelope.py", "net_storage_legacy.py", "net_storage_wire.py",
    )
    for name in frozen_python_sources:
        body = (DIRECTORY / name).read_text()
        assert "net_storage_reader" not in body
