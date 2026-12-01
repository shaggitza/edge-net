"""Fail-closed guard sensors for automations managed by Edge Net."""

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.core import callback
from homeassistant.helpers.entity import EntityCategory

from .const import DOMAIN
from .net_guard import GUARD_PREFIX, guard_entity
from .net_mesh import IN_HA, ON_DEVICE, PENDING, Guard

_PENDING_GUARD = Guard(PENDING, "not evaluated yet")


async def async_setup_entry(hass, entry, async_add_entities):
    net = hass.data[DOMAIN]["net"]
    net.add_sensors = async_add_entities


class GuardSensor(SensorEntity):
    """Allow HA to run the automation only while its guard reads in_ha."""

    _attr_should_poll = False
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:shield-sync"

    def __init__(self, integration, automation_id):
        self.integration = integration
        self.automation_id = automation_id
        self._attr_options = [IN_HA, ON_DEVICE, PENDING]
        self._attr_unique_id = GUARD_PREFIX + automation_id
        self.entity_id = guard_entity(automation_id)
        entity = integration.automations().get(automation_id)
        self._attr_name = f"Edge guard {entity.name if entity else automation_id}"
        self.added = False
        self._guard = _PENDING_GUARD

    async def async_added_to_hass(self):
        self.added = True
        self._guard = _PENDING_GUARD
        self.hass.loop.call_soon(self.async_refresh)  # HA publishes the initial pending state first.

    async def async_will_remove_from_hass(self):
        self.added = False

    @callback
    def async_refresh(self):
        if self.added and not self.integration.stopping:
            self._guard = self.integration.guards.get(self.automation_id, _PENDING_GUARD)
            self.async_write_ha_state()

    @property
    def native_value(self):
        return self._guard.state

    @property
    def extra_state_attributes(self):
        guard = self._guard
        reason = self.integration.reasons.get(self.automation_id, guard.reason) if guard.state == IN_HA else guard.reason
        return {
            "automation_id": self.automation_id,
            "reason": reason,
            "executor": guard.executor,
            "epoch": self.integration.registry.data["epoch"],
        }
