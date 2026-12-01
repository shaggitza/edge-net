"""Home Assistant integration for Edge Net."""

import asyncio
import logging
from pathlib import Path

from homeassistant.components import frontend, persistent_notification, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import Platform
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import entity_registry as er

from .const import (
    DOMAIN,
    LEGACY_DOMAIN,
    NOTIFICATION_ID,
    PANEL_URL_PATH,
    STATIC_URL_PATH,
)
from .native_catalog import NativeCatalog
from .net_guard import GUARD_PREFIX
from .net_integration import COMMANDS, NetIntegration, wait_owned

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
PLATFORMS = [Platform.SENSOR]
_LOGGER = logging.getLogger(__name__)

_ASSETS_REGISTERED = f"{DOMAIN}_assets_registered"
_LEGACY_NOTICE = f"{NOTIFICATION_ID}_legacy_active"
_CONFIGURED_OWNER = "owns_mesh_registry"
_RUNNING_STATES = {
    ConfigEntryState.LOADED,
    ConfigEntryState.SETUP_IN_PROGRESS,
    ConfigEntryState.SETUP_RETRY,
    ConfigEntryState.UNLOAD_IN_PROGRESS,
    ConfigEntryState.FAILED_UNLOAD,
}


def _is_legacy_native_entry(entry):
    data = entry.data
    return data.get("backend") == "native" or ("backend" not in data and "api_key" not in data)


def _legacy_native_blocking(hass):
    """Fence both enabled legacy entries and any native writer still running."""
    runtime = hass.data.get(LEGACY_DOMAIN) or {}
    # The legacy implementation keeps this owner when setup cleanup is uncertain.
    return runtime.get("net") is not None or f"{LEGACY_DOMAIN}_native_setup" in hass.data or any(
        _is_legacy_native_entry(entry) and (entry.disabled_by is None or entry.state in _RUNNING_STATES)
        for entry in hass.config_entries.async_entries(LEGACY_DOMAIN)
    )


def _has_disabled_legacy_native_entry(hass):
    return any(
        _is_legacy_native_entry(entry) and entry.disabled_by is not None
        for entry in hass.config_entries.async_entries(LEGACY_DOMAIN)
    )


def _require_legacy_unloaded(hass):
    if not _legacy_native_blocking(hass):
        return
    message = (
        "Disable the legacy Edge Rules native integration and wait for it to unload "
        "before starting Edge Net. Keep the legacy config entry so its uninstall hook does not "
        "retire the mesh rules."
    )
    persistent_notification.async_create(hass, message, "Edge Net migration", _LEGACY_NOTICE)
    raise ConfigEntryNotReady(message)


def _has_other_owner(hass, entry):
    return any(
        existing.entry_id != entry.entry_id and existing.data.get(_CONFIGURED_OWNER)
        for existing in hass.config_entries.async_entries(DOMAIN)
    )


async def _register_assets(hass):
    if not hass.data.get(_ASSETS_REGISTERED):
        await hass.http.async_register_static_paths(
            [StaticPathConfig(STATIC_URL_PATH, str(Path(__file__).parent / "frontend"), False)]
        )
        hass.data[_ASSETS_REGISTERED] = True
        for command in COMMANDS:
            websocket_api.async_register_command(hass, command)


def _require_panel_path(hass):
    if PANEL_URL_PATH in hass.data.get(frontend.DATA_PANELS, {}):
        raise ConfigEntryNotReady(f"The {PANEL_URL_PATH} sidebar path already has an owner")


def _register_panel(hass, owner):
    _require_panel_path(hass)
    config = {
        "_panel_custom": {
            "name": "edge-net-panel",
            "module_url": f"{STATIC_URL_PATH}/edge-net-panel.js?v=1",
            "embed_iframe": False,
            "trust_external": False,
        }
    }
    try:
        frontend.async_register_built_in_panel(
            hass,
            component_name="custom",
            sidebar_title="Edge mesh",
            sidebar_icon="mdi:hub",
            frontend_url_path=PANEL_URL_PATH,
            require_admin=True,
            config=config,
        )
    finally:
        # The synchronous registration can publish the panel before firing its event.
        panel = hass.data.get(frontend.DATA_PANELS, {}).get(PANEL_URL_PATH)
        if panel is not None and panel.config is config:
            owner["panel"] = panel


def _legacy_guards(hass):
    registry = er.async_get(hass)
    return [
        guard
        for guard in registry.entities.values()
        if guard.domain == Platform.SENSOR
        and guard.platform == LEGACY_DOMAIN
        and guard.unique_id.startswith(GUARD_PREFIX)
    ]


def _migrate_guards(hass, owner, guards):
    registry = er.async_get(hass)
    loaded = {
        entry.entry_id
        for entry in hass.config_entries.async_entries(LEGACY_DOMAIN)
        if entry.state in _RUNNING_STATES
    }
    # Preflight the entire batch. Two different entity IDs cannot share a unique
    # ID in the new platform. Preserve both records for manual resolution.
    for guard in guards:
        if guard.config_entry_id in loaded:
            raise ConfigEntryNotReady(f"The legacy guard {guard.entity_id} is still loaded")
        if existing := registry.async_get_entity_id(Platform.SENSOR, DOMAIN, guard.unique_id):
            raise ConfigEntryNotReady(
                f"Edge Net guard registry conflict between {guard.entity_id} and {existing}. "
                "Resolve the duplicate while preserving the entity ID used by the automation."
            )
    for guard in guards:
        owner["migrated"].append(guard)
        registry.async_update_entity_platform(
            guard.entity_id, DOMAIN, new_config_entry_id=owner["entry"].entry_id
        )


def _restore_migrated_guards(hass, owner):
    registry = er.async_get(hass)
    for guard in reversed(owner["migrated"]):
        try:
            entity_id = registry.async_get_entity_id(Platform.SENSOR, DOMAIN, guard.unique_id)
            current = registry.async_get(entity_id) if entity_id else None
            if current and current.config_entry_id == owner["entry"].entry_id:
                registry.async_update_entity_platform(
                    current.entity_id, LEGACY_DOMAIN, new_config_entry_id=guard.config_entry_id
                )
        except Exception as error:  # noqa: BLE001 - attempt every independent guard restore
            _LOGGER.warning("Could not restore legacy guard %s: %s", guard.entity_id, error)


async def _shutdown_entry(hass, owner):
    """Drain this owner before releasing its platform, panel, and writer slot."""
    try:
        await owner["net"].stop()
        if owner.get("forwarding") and not await hass.config_entries.async_unload_platforms(
            owner["entry"], PLATFORMS
        ):
            return False
    finally:
        try:
            _restore_migrated_guards(hass, owner)
        finally:
            panel = owner.get("panel")
            if panel is not None and hass.data.get(frontend.DATA_PANELS, {}).get(PANEL_URL_PATH) is panel:
                frontend.async_remove_panel(hass, PANEL_URL_PATH)

    if hass.data.get(DOMAIN) is owner:
        del hass.data[DOMAIN]
    return True


async def async_setup_entry(hass, entry):
    """Claim the sole writer slot, then adopt the existing mesh and guards."""
    _require_legacy_unloaded(hass)
    if DOMAIN in hass.data or _has_other_owner(hass, entry):
        raise ConfigEntryNotReady("Edge Net already has a registry owner or is still shutting down")
    _require_panel_path(hass)
    net = NetIntegration(hass, NativeCatalog(hass))
    owner = {"entry": entry, "net": net, "migrated": []}
    hass.data[DOMAIN] = owner  # No await between checking and taking ownership.
    try:
        await _register_assets(hass)
        _require_legacy_unloaded(hass)
        migrated_guards = _legacy_guards(hass)
        require_existing = bool(migrated_guards or _has_disabled_legacy_native_entry(hass))
        await net.setup(require_existing=require_existing or bool(entry.data.get(_CONFIGURED_OWNER)), activate=False)
        _require_legacy_unloaded(hass)
        _require_panel_path(hass)
        _migrate_guards(hass, owner, _legacy_guards(hass))
        owner["forwarding"] = True  # The platform API may fail after partial setup.
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
        if net.add_sensors is None:
            raise ConfigEntryNotReady("Edge Net guard sensor platform did not load")
        _require_legacy_unloaded(hass)
        _register_panel(hass, owner)
        persistent_notification.async_dismiss(hass, _LEGACY_NOTICE)
        net.start()
        if not entry.data.get(_CONFIGURED_OWNER):
            hass.config_entries.async_update_entry(entry, data={**entry.data, _CONFIGURED_OWNER: True})
        owner["migrated"].clear()
    except BaseException as original:
        try:
            net.stopping = True
            net.again = False
            cleanup = asyncio.create_task(_shutdown_entry(hass, owner))
            try:
                clean = await wait_owned(cleanup)
            except asyncio.CancelledError:
                clean = cleanup.result()  # A further caller cancellation must preserve the initial failure.
            if not clean:
                raise RuntimeError("Sensor platform unload was not confirmed")
        except (Exception, asyncio.CancelledError) as error:  # noqa: BLE001 - preserve the initial setup failure
            note = f"Edge Net setup cleanup did not complete cleanly ({type(error).__name__})"
            original.add_note(note)
            _LOGGER.error(note)
        finally:
            if hass.data.get(DOMAIN) is owner:
                del hass.data[DOMAIN]
        raise
    return True


async def async_unload_entry(hass, entry):
    """Unload the current writer and leave the mesh's last bundle in place."""
    owner = hass.data.get(DOMAIN)
    if not owner or owner["entry"] is not entry:
        return True
    if "shutdown" not in owner:
        owner["net"].stopping = True
        owner["net"].again = False
        owner["shutdown"] = asyncio.create_task(_shutdown_entry(hass, owner))
    return await wait_owned(owner["shutdown"])


async def _uninstall(hass, owner):
    net = owner["net"]
    try:
        await net.setup(require_existing=True)
        _require_legacy_unloaded(hass)
        net.scan()
        for _ in range(20):
            if all(link.client or link.error for link in net.links.values()):
                break
            await asyncio.sleep(0.5)
        _require_legacy_unloaded(hass)
        await net.uninstall()
    finally:
        await net.stop()
        if hass.data.get(DOMAIN) is owner:
            del hass.data[DOMAIN]


async def async_remove_entry(hass, entry):
    """Retire mesh rules only when HA removes an entry that owned the registry."""
    if entry.domain != DOMAIN or hass.config_entries.async_get_entry(entry.entry_id) is not None:
        return
    if not entry.data.get(_CONFIGURED_OWNER):
        return
    _require_legacy_unloaded(hass)
    if DOMAIN in hass.data or _has_other_owner(hass, entry):
        raise ConfigEntryNotReady("Edge Net could not confirm the prior writer has stopped; guards remain in place")
    owner = {"entry": entry, "net": NetIntegration(hass, NativeCatalog(hass), removing=True)}
    hass.data[DOMAIN] = owner
    await wait_owned(asyncio.create_task(_uninstall(hass, owner)))
