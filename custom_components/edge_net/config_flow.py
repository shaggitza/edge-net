"""Single-instance setup for Edge Net."""

from homeassistant.config_entries import ConfigFlow

from . import _legacy_native_blocking
from .const import DOMAIN


class EdgeNetConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        if self._async_current_entries(include_ignore=False):
            return self.async_abort(reason="already_configured")
        if _legacy_native_blocking(self.hass):
            return self.async_abort(reason="legacy_native_active")
        if user_input is None:
            return self.async_show_form(step_id="user", last_step=True)

        await self.async_set_unique_id("edge-net")
        self._abort_if_unique_id_configured()
        if _legacy_native_blocking(self.hass):
            return self.async_abort(reason="legacy_native_active")
        return self.async_create_entry(title="Edge Net", data={})
