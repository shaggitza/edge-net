"""Portable integration tests for the Edge Rules to Edge Net handoff."""

import importlib
import importlib.util
import re
import shutil
import subprocess
import sys
from enum import StrEnum
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from test_net_lifecycle import glue as glue
from test_net_transport import connected, sample
from test_net_transport import make_client as make_client

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / "custom_components/edge_net/frontend/edge-net-panel.js"
PACKAGE = "custom_components.edge_net"


def component_constants():
    # The integration package's __init__ needs Home Assistant, so read its
    # constants module straight from the file: status samples must carry the
    # released identity instead of a pinned literal.
    spec = importlib.util.spec_from_file_location(
        "migration_edge_net_const", ROOT / "custom_components/edge_net/const.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


COMPONENT_VERSION = component_constants().COMPONENT_VERSION


class ConfigEntryState(StrEnum):
    LOADED = "loaded"
    NOT_LOADED = "not_loaded"
    SETUP_IN_PROGRESS = "setup_in_progress"
    SETUP_RETRY = "setup_retry"
    UNLOAD_IN_PROGRESS = "unload_in_progress"
    FAILED_UNLOAD = "failed_unload"


class ConfigEntryNotReady(Exception):
    pass


class GuardRegistry:
    def __init__(self):
        self.entities = {
            entity_id: SimpleNamespace(
                entity_id=entity_id,
                unique_id=unique_id,
                platform="edge_rules",
                config_entry_id="legacy",
                domain="sensor",
            )
            for entity_id, unique_id in {
                "sensor.edge_guard_hall": "edge_guard_hall",
                "sensor.my_custom_guard": "edge_guard_custom",
            }.items()
        }

    def async_get(self, entity_id):
        return self.entities.get(entity_id)

    def async_get_entity_id(self, domain, platform, unique_id):
        return next(
            (
                row.entity_id
                for row in self.entities.values()
                if (row.domain, row.platform, row.unique_id) == (domain, platform, unique_id)
            ),
            None,
        )

    def async_update_entity_platform(
        self, entity_id, new_platform, *, new_config_entry_id, new_unique_id=None
    ):
        row = self.entities[entity_id]
        row.platform = new_platform
        row.config_entry_id = new_config_entry_id
        if new_unique_id is not None:
            row.unique_id = new_unique_id
        return row

    def entries_for_config_entry(self, entry_id):
        return [row for row in self.entities.values() if row.config_entry_id == entry_id]


@pytest.fixture
def migration(glue, monkeypatch, tmp_path):
    """Run real entry setup with synthetic HA boundaries and no ESPHome connections."""
    def module(name, **exports):
        value = ModuleType(name)
        vars(value).update(exports)
        monkeypatch.setitem(sys.modules, name, value)
        return value

    registry = GuardRegistry()
    legacy = SimpleNamespace(
        entry_id="legacy", domain="edge_rules", data={"backend": "native"},
        disabled_by=None, state=ConfigEntryState.LOADED,
    )
    entry = SimpleNamespace(
        entry_id="new", domain="edge_net", data={}, disabled_by=None,
        state=ConfigEntryState.SETUP_IN_PROGRESS,
    )
    entries = {item.entry_id: item for item in (legacy, entry)}
    configs = SimpleNamespace(
        async_entries=lambda domain=None: [
            item for item in entries.values() if domain is None or item.domain == domain
        ],
        async_get_entry=entries.get,
        async_update_entry=lambda entry, **updates: vars(entry).update(updates),
        async_forward_entry_setups=AsyncMock(),
        async_unload_platforms=AsyncMock(return_value=True),
    )
    hass = SimpleNamespace(
        data={"panels": {}}, config_entries=configs, is_running=False,
        http=SimpleNamespace(async_register_static_paths=AsyncMock()),
        config=SimpleNamespace(path=lambda *parts: str(tmp_path.joinpath(*parts))),
        bus=SimpleNamespace(async_listen=Mock(return_value=lambda: None),
                            async_listen_once=Mock(return_value=lambda: None)),
    )
    notifications = sys.modules["homeassistant.components"].persistent_notification
    monkeypatch.setattr(notifications, "async_create", Mock(), raising=False)
    monkeypatch.setattr(notifications, "async_dismiss", Mock(), raising=False)

    def register_panel(hass, *, frontend_url_path, **kwargs):
        hass.data["panels"][frontend_url_path] = SimpleNamespace(**kwargs)

    module("homeassistant.components.frontend", DATA_PANELS="panels",
           async_register_built_in_panel=register_panel,
           async_remove_panel=lambda hass, path: hass.data["panels"].pop(path, None))
    monkeypatch.setattr(sys.modules["homeassistant.components"], "frontend",
                        sys.modules["homeassistant.components.frontend"], raising=False)
    module("homeassistant.components.http", StaticPathConfig=lambda *args: args)
    module("homeassistant.components.sensor", SensorEntity=object,
           SensorDeviceClass=SimpleNamespace(ENUM="enum"))
    module("homeassistant.helpers.entity", EntityCategory=SimpleNamespace(DIAGNOSTIC="diagnostic"))
    monkeypatch.setattr(sys.modules["homeassistant.components"].websocket_api,
                        "async_register_command", Mock(), raising=False)
    module("homeassistant.config_entries", ConfigEntry=object, ConfigEntryState=ConfigEntryState)
    module("homeassistant.helpers.config_validation", config_entry_only_config_schema=lambda domain: domain)
    module("homeassistant.helpers.dispatcher", async_dispatcher_send=Mock())
    monkeypatch.setattr(sys.modules["homeassistant.helpers"], "entity_registry",
                        SimpleNamespace(async_get=lambda hass: registry,
                                        async_entries_for_config_entry=lambda er, key: er.entries_for_config_entry(key)))
    monkeypatch.setattr(glue.er, "async_get", lambda hass: registry, raising=False)
    monkeypatch.setattr(sys.modules["homeassistant.const"], "Platform",
                        SimpleNamespace(SENSOR="sensor"), raising=False)
    monkeypatch.setattr(sys.modules["homeassistant.core"], "HomeAssistant", object, raising=False)
    monkeypatch.setattr(sys.modules["homeassistant.exceptions"], "ConfigEntryNotReady",
                        ConfigEntryNotReady, raising=False)

    def forbid_storage(*args, **kwargs):
        pytest.fail("the legacy native owner is active, but Edge Net opened its storage")

    monkeypatch.setattr(sys.modules["homeassistant.helpers.storage"], "Store", forbid_storage)
    monkeypatch.setattr(glue, "Store", forbid_storage)
    monkeypatch.setattr(sys.modules["homeassistant.components"].automation,
                        "EVENT_AUTOMATION_RELOADED", "reload", raising=False)
    monkeypatch.setattr(sys.modules["homeassistant.helpers.event"], "async_track_time_interval",
                        lambda *args: lambda: None)
    monkeypatch.syspath_prepend(str(ROOT))
    module(f"{PACKAGE}.native_catalog", NativeCatalog=lambda hass: object())
    integration = importlib.import_module(PACKAGE)
    runtime = importlib.import_module(f"{PACKAGE}.net_integration")
    try:
        yield SimpleNamespace(module=integration, runtime=runtime, hass=hass, entry=entry,
                              legacy=legacy, registry=registry, notifications=notifications)
    finally:
        # Modules loaded with these per-test HA boundaries must not survive them.
        for name in tuple(sys.modules):
            if name == PACKAGE or name.startswith(PACKAGE + "."):
                sys.modules.pop(name)


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy_state", [ConfigEntryState.LOADED, ConfigEntryState.SETUP_IN_PROGRESS,
                                            ConfigEntryState.SETUP_RETRY, ConfigEntryState.NOT_LOADED])
async def test_active_legacy_writer_refuses_setup_before_storage_access(
        migration, tmp_path, legacy_state):
    f = migration
    f.legacy.state = legacy_state
    if legacy_state == ConfigEntryState.NOT_LOADED:
        f.hass.data["edge_rules"] = {"entry": f.legacy, "net": object()}
    storage = tmp_path / ".storage/edge_rules_net"
    storage.parent.mkdir()
    original = b'{"version":2,"key":"edge_rules_net","data":{"epoch":17}}'
    storage.write_bytes(original)

    try:
        result = await f.module.async_setup_entry(f.hass, f.entry)
    except ConfigEntryNotReady:
        pass
    else:
        assert result is False
        f.notifications.async_create.assert_called_once()

    assert storage.read_bytes() == original
    assert list(storage.parent.iterdir()) == [storage]
    assert "edge_net" not in f.hass.data
    assert not f.hass.data["panels"]
    f.hass.http.async_register_static_paths.assert_not_awaited()
    f.hass.config_entries.async_forward_entry_setups.assert_not_awaited()


@pytest.mark.asyncio
async def test_guard_registry_handoff_preserves_default_and_user_renamed_ids(migration, monkeypatch):
    f = migration
    f.legacy.state = ConfigEntryState.NOT_LOADED
    f.legacy.disabled_by = "user"
    monkeypatch.setattr(f.runtime.NetIntegration, "setup", AsyncMock())
    monkeypatch.setattr(f.runtime.NetIntegration, "stop", AsyncMock())
    monkeypatch.setattr(f.runtime.NetIntegration, "changed", Mock())

    expected = {"hall": "sensor.edge_guard_hall", "custom": "sensor.my_custom_guard"}

    sensor_platform = importlib.import_module(f"{PACKAGE}.sensor")
    add_entities = Mock()

    async def forward(entry, platforms):
        assert entry is f.entry and tuple(platforms) == ("sensor",)
        net = f.hass.data["edge_net"]["net"]
        for automation_id, entity_id in expected.items():
            row = f.registry.entities[entity_id]
            assert row.platform == "edge_net" and row.config_entry_id == f.entry.entry_id
            assert row.unique_id == f"edge_guard_{automation_id}"
            assert net.guard_id(automation_id) == entity_id
        await sensor_platform.async_setup_entry(f.hass, f.entry, add_entities)

    f.hass.config_entries.async_forward_entry_setups.side_effect = forward
    assert await f.module.async_setup_entry(f.hass, f.entry) is True
    f.hass.config_entries.async_forward_entry_setups.assert_awaited_once()
    net = f.hass.data["edge_net"]["net"]
    monkeypatch.setattr(net, "automations", lambda: {})
    await net.ensure_sensors(expected)
    add_entities.assert_called_once()
    (sensors,), _ = add_entities.call_args
    assert all(sensor.native_value == "pending" for sensor in sensors)
    resolved = {
        f.registry.async_get_entity_id("sensor", "edge_net", sensor._attr_unique_id)
        for sensor in sensors
    }
    assert resolved == set(expected.values())
    assert set(f.registry.entities) == resolved
    assert await f.module.async_unload_entry(f.hass, f.entry) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("versions", [pytest.param({}, id="legacy"), pytest.param(
    {"protocol_version": 3, "component_version": COMPONENT_VERSION}, id="versioned"
)])
async def test_full_status_accepts_additive_versions_and_legacy_frames(make_client, versions):
    client, api = await connected(make_client)
    try:
        full = sample(epoch=2, **versions)
        api.emit(2, full)
        assert client.status == full
        assert client.invalid_messages == 0
    finally:
        await client.disconnect()


def test_frontend_has_only_edge_net_commands_and_valid_syntax():
    panel = PANEL.read_text()
    assert all(module not in panel for module in ("qr.js", "map3d.js", "layout.js", "presence.js"))
    assert "edge_rules/" not in panel
    assert set(re.findall(r"""\btype:\s*["'](edge_net/[^"']+)""", panel)) == {
        "edge_net/get", "edge_net/mode", "edge_net/refresh", "edge_net/revoke",
    }
    assert set(re.findall(r'data-page="([^"]+)"', panel)) == {"automations", "network"}
    assert 'if (!customElements.get("edge-net-panel"))' in panel
    node = shutil.which("node")
    assert node, "Node.js is required to verify the Edge Net panel"
    result = subprocess.run([node, "--check", str(PANEL)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
