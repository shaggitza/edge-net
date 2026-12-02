"""Wire, protocol-identity and packaging contracts the integration must keep.

These are review regressions (R1-DS1 M3/M4, R1-DS5): a compact ACK must stay
small and version-free, a future node must be recognisably incompatible, the
config flow must never let two native owners coexist, and the HACS metadata
must stay installable. Static assertions read the real sources; the behaviour
tests use the same inert HA/native boundaries as the existing suites.
"""

import asyncio
import importlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from test_edge_net_migration import ConfigEntryState
from test_edge_net_migration import migration as migration
from test_net_controller import controller
from test_net_lifecycle import glue as glue
from test_net_transport import connected, sample
from test_net_transport import make_client as make_client

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "custom_components/edge_net"
DOMAIN = "edge_net"
LEGACY_DOMAIN = "edge_rules"
MANIFEST = PACKAGE / "manifest.json"
ICON = PACKAGE / "brand/icon.png"
EDGE_NET_CPP = ROOT / "components/edge_net/edge_net.cpp"
NET_NODE_H = ROOT / "components/edge_net_core/net_node.h"
NET_TYPES_H = ROOT / "components/edge_net_core/net_types.h"


def component_constants():
    # The integration package's __init__ needs Home Assistant, so read its
    # constants module straight from the file: these contracts must track the
    # released identity instead of a pinned literal.
    spec = importlib.util.spec_from_file_location("contracts_edge_net_const", PACKAGE / "const.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


COMPONENT_VERSION = component_constants().COMPONENT_VERSION

# The compact ACK is the bundle-transfer reply: one per 1 KB chunk, so it stays
# a fixed six-field envelope and carries no firmware identity fields.
COMPACT_ACK_KEYS = ["schema", "request", "result", "session", "node", "epoch"]


def function_body(source, signature):
    match = re.search(rf"{re.escape(signature)}\s*\{{(.*?)\n\}}", source, re.S)
    assert match, f"function not found: {signature}"
    return match.group(1)


def test_compact_ack_carries_only_the_six_field_envelope():
    signature = "void NetComponent::acknowledge(uint32_t request, const char *result)"
    body = function_body(EDGE_NET_CPP.read_text(), signature)
    keys = re.findall(r'\.(?:num|str|boolean)\("([^"]+)"', body)
    assert keys == COMPACT_ACK_KEYS
    assert re.search(r'\.num\("schema", 2\)', body)
    # Firmware identity belongs to the full status only: a compact ACK that
    # repeated it would bloat every 1 KB chunk reply and let a stale ACK claim
    # a protocol version its own status never advertised.
    assert "protocol_version" not in body
    assert "component_version" not in body


def test_wire_and_ha_protocol_versions_are_the_same_single_version():
    node = NET_NODE_H.read_text()
    types = NET_TYPES_H.read_text()
    ha = (PACKAGE / "const.py").read_text()
    version = int(re.search(r"constexpr uint8_t VERSION = (\d+);", node).group(1))
    protocol = int(re.search(r"static constexpr uint8_t PROTOCOL_VERSION = (\d+);", types).group(1))
    ha_protocol = int(re.search(r"^PROTOCOL_VERSION = (\d+)$", ha, re.M).group(1))
    assert version == 3
    assert protocol == 3
    assert "static_assert(PROTOCOL_VERSION == VERSION" in node
    # HA reads the same number: a wire bump that skipped the host would make
    # one node's status unreadable.
    assert ha_protocol == protocol


@pytest.mark.asyncio
async def test_compact_ack_without_versions_keeps_the_full_status_identity(make_client):
    client, api = await connected(make_client)
    try:
        full = sample(epoch=2, protocol_version=3, component_version=COMPONENT_VERSION)
        api.emit(2, full)
        assert client.status == full
        request = asyncio.ensure_future(client.request("status"))
        sent = await api.sent.get()
        api.ack(sent["request"])  # Compact ACK: no topics, no version fields.
        ack = await request
        assert "topics" not in ack
        assert "protocol_version" not in ack and "component_version" not in ack
        # The ACK resolves the request but is not a status sample.
        assert client.status is not ack
        assert client.status == full
        assert client.status_report.raw == full
        assert client.status_report.protocol_version == 3
        assert client.status_report.component_version == COMPONENT_VERSION
        assert client.invalid_messages == 0
    finally:
        await client.disconnect()


@pytest.mark.parametrize(("message", "version", "compatible"), [
    pytest.param({"topics": []}, None, True, id="legacy-firmware"),
    pytest.param({"topics": [], "protocol_version": 3}, 3, True, id="current-firmware"),
    pytest.param({"topics": [], "protocol_version": 4}, 4, False, id="future-firmware"),
])
def test_node_status_protocol_compatibility(message, version, compatible):
    status = controller.NodeStatus.from_message(message)
    # A legacy node omits the field; that must not look like an incompatible one.
    if version is None:
        assert status.protocol_version is None
    else:
        assert status.protocol_version == version
    assert status.protocol_compatible is compatible
    assert status.raw is message


@pytest.mark.asyncio
async def test_client_exposes_compatibility_for_a_future_node(make_client):
    client, api = await connected(make_client)
    try:
        api.emit(2, sample(epoch=2, protocol_version=4))
        assert client.protocol_version == 4
        assert client.protocol_compatible is False
        api.emit(2, sample(epoch=3))  # Legacy frame: the field is absent.
        assert client.protocol_version is None
        assert client.protocol_compatible is True
    finally:
        await client.disconnect()


class AbortFlow(Exception):
    """HA's `_abort_if_unique_id_configured` raises; the flow step does not return."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class ConfigFlow:
    """Inert stand-in for HA's ConfigFlow base: real result shapes and abort semantics."""

    handler = DOMAIN

    def __init_subclass__(cls, *, domain=None, **kwargs):
        super().__init_subclass__(**kwargs)
        if domain is not None:
            cls.handler = domain

    def __init__(self):
        self.hass = None
        self.context = {}
        self.unique_id = None

    def _async_current_entries(self, include_ignore=False):
        entries = list(self.hass.config_entries.async_entries(self.handler))
        if not include_ignore:
            entries = [entry for entry in entries if getattr(entry, "source", "user") != "ignore"]
        return entries

    async def async_set_unique_id(self, unique_id, *, raise_on_progress=True):
        self.unique_id = unique_id

    def _abort_if_unique_id_configured(self, updates=None, reload_on_update=True):
        if self.unique_id is None:
            return
        for entry in self._async_current_entries(include_ignore=True):
            if getattr(entry, "unique_id", None) == self.unique_id:
                raise AbortFlow("already_configured")

    def async_show_form(self, *, step_id, data_schema=None, data=None, errors=None,
                        description_placeholders=None, last_step=None, preview=None):
        return {"type": "form", "step_id": step_id, "errors": errors, "last_step": last_step}

    def async_create_entry(self, *, title, data, options=None, description=None,
                           description_placeholders=None):
        return {"type": "create_entry", "title": title, "data": data}

    def async_abort(self, reason=None, *, description_placeholders=None):
        return {"type": "abort", "reason": reason}


def make_entry(domain, data, *, state, disabled_by=None, unique_id=None):
    return SimpleNamespace(
        entry_id=f"{domain}-entry", domain=domain, data=dict(data), state=state,
        disabled_by=disabled_by, unique_id=unique_id, source="user", version=1,
        minor_version=1, options={}, pref_disable_new_entities=False,
        pref_disable_polling=False,
    )


def make_hass(*entries):
    entries = list(entries)

    def async_entries(domain=None):
        return [entry for entry in entries if domain is None or entry.domain == domain]

    config_entries = SimpleNamespace(
        async_entries=async_entries,
        async_get_entry=lambda entry_id: next(
            (entry for entry in entries if entry.entry_id == entry_id), None),
        async_entry_for_domain_unique_id=lambda domain, unique_id: next(
            (entry for entry in entries
             if entry.domain == domain and entry.unique_id == unique_id), None),
        async_update_entry=lambda entry, **updates: vars(entry).update(updates),
        async_forward_entry_setups=AsyncMock(),
        async_unload_platforms=AsyncMock(return_value=True),
        flow=SimpleNamespace(async_progress_by_handler=lambda handler, **kwargs: []),
    )
    return SimpleNamespace(
        data={}, config_entries=config_entries, is_running=True,
        http=SimpleNamespace(async_register_static_paths=AsyncMock()),
        config=SimpleNamespace(path=lambda *parts: str(ROOT.joinpath(*parts))),
    )


@pytest.fixture
def config_flow(migration, monkeypatch):
    """Import the real config flow on top of the migration fixture's HA boundaries."""
    monkeypatch.setattr(sys.modules["homeassistant.config_entries"], "ConfigFlow",
                        ConfigFlow, raising=False)
    return importlib.import_module(f"custom_components.{DOMAIN}.config_flow")


def flow_for(module, *entries):
    flow = module.EdgeNetConfigFlow()
    flow.hass = make_hass(*entries)
    flow.context = {}
    return flow


async def step(flow, user_input):
    try:
        return await flow.async_step_user(user_input)
    except AbortFlow as abort:
        return {"type": "abort", "reason": abort.reason}


async def expect_abort(flow, reason):
    result = await step(flow, None)
    assert (result["type"], result["reason"]) == ("abort", reason)
    return result


async def expect_proceeds(module, *entries):
    flow = flow_for(module, *entries)
    form = await step(flow, None)
    assert (form["type"], form["step_id"]) == ("form", "user")
    created = await step(flow, {})
    assert created["type"] == "create_entry", created
    assert created["title"] == "Edge Net"
    assert created["data"] == {}
    return flow, created


@pytest.mark.asyncio
async def test_config_flow_fresh_setup_forms_then_creates_one_entry(config_flow):
    await expect_proceeds(config_flow)


@pytest.mark.asyncio
async def test_config_flow_duplicate_entry_aborts_already_configured(config_flow):
    await expect_abort(flow_for(config_flow, make_entry(
        DOMAIN, {}, state=None, unique_id="edge-net")), "already_configured")


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [ConfigEntryState.LOADED, ConfigEntryState.SETUP_RETRY,
                                   ConfigEntryState.NOT_LOADED])
async def test_config_flow_enabled_legacy_native_entry_aborts(config_flow, state):
    # Even an entry that is merely enabled (never started in this boot) will be
    # set up again and would then own the shared store alongside Edge Net.
    legacy = make_entry(LEGACY_DOMAIN, {"backend": "native"}, state=state)
    assert legacy.disabled_by is None
    await expect_abort(flow_for(config_flow, legacy), "legacy_native_active")


@pytest.mark.asyncio
async def test_config_flow_disabled_legacy_native_entry_proceeds(config_flow):
    legacy = make_entry(LEGACY_DOMAIN, {"backend": "native"},
                        state=ConfigEntryState.NOT_LOADED, disabled_by="user")
    await expect_proceeds(config_flow, legacy)


@pytest.mark.asyncio
async def test_config_flow_legacy_transport_entry_proceeds(config_flow):
    # The old api_key transport never opened the native store, so it is not a
    # competing writer even though it has no explicit `backend` key.
    legacy = make_entry(LEGACY_DOMAIN, {"api_key": "legacy-secret"},
                        state=ConfigEntryState.NOT_LOADED)
    await expect_proceeds(config_flow, legacy)


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["mesh", "legacy"])
async def test_config_flow_non_native_backend_proceeds(config_flow, backend):
    # A loaded non-native legacy entry still does not own the native store.
    legacy = make_entry(LEGACY_DOMAIN, {"backend": backend, "api_key": "legacy-secret"},
                        state=ConfigEntryState.LOADED)
    await expect_proceeds(config_flow, legacy)


def test_manifest_follows_hassfest_key_order_and_dependencies():
    manifest = json.loads(MANIFEST.read_text())
    keys = list(manifest)
    assert keys[:2] == ["domain", "name"]
    assert keys[2:] == sorted(keys[2:])
    assert manifest["domain"] == DOMAIN
    assert manifest["config_flow"] is True
    dependencies = manifest["dependencies"]
    assert "http" in dependencies
    # The integration only calls persistent_notification; declaring it as a
    # dependency would make hassfest/HACS reject the manifest.
    assert "persistent_notification" not in dependencies


def test_brand_icon_is_a_256_square_png():
    data = ICON.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (256, 256)


def test_translations_match_strings_and_cover_the_flow_aborts():
    strings = json.loads((PACKAGE / "strings.json").read_text())
    assert strings == json.loads((PACKAGE / "translations/en.json").read_text())
    assert strings["title"] == json.loads(MANIFEST.read_text())["name"]
    assert "user" in strings["config"]["step"]
    assert {"already_configured", "legacy_native_active"} <= set(strings["config"]["abort"])
