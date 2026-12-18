"""docs/integrations/HOME_ASSISTANT.md has the full picture."""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit
from typing import Any

from . import ha_proxy, ha_user, repairs
from .config_flow import async_link_status, async_revoke
from .const import DOMAIN
from .health import UpstreamHealth
from .tokens import KeyStore
from .tunnel import TunnelClient

try:
    from homeassistant.auth import EVENT_USER_REMOVED, EVENT_USER_UPDATED
    from homeassistant.const import __version__ as HA_VERSION
    from homeassistant.core import callback
except ImportError:  # unit tests run without Home Assistant
    EVENT_USER_REMOVED = "user_removed"
    EVENT_USER_UPDATED = "user_updated"
    HA_VERSION = "unknown"

    def callback(func: Any) -> Any:
        return func


_LOGGER = logging.getLogger(__name__)

REVOKED_FLAG = "revoked"


async def async_setup_entry(hass: Any, entry: Any) -> bool:
    runtime = EntryRuntime(hass, entry)
    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = runtime
    entry.async_on_unload(hass.bus.async_listen(EVENT_USER_UPDATED, runtime.on_user_event))
    entry.async_on_unload(hass.bus.async_listen(EVENT_USER_REMOVED, runtime.on_user_event))
    await runtime.async_check_user()
    return True


async def async_unload_entry(hass: Any, entry: Any) -> bool:
    runtime = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
    if runtime is not None:
        runtime.close()
    return True


async def async_remove_entry(hass: Any, entry: Any) -> None:
    data = entry.data
    if data.get("credential") and data.get("api_url"):
        await async_revoke(data["api_url"], data["credential"])
    try:
        await ha_user.async_remove(hass.auth, data.get("ha_user_id", ""))
    except Exception:
        _LOGGER.exception("dotBlast: deleting the dotBlast Home Assistant user failed")


class EntryRuntime:
    """
    Every method runs on Home Assistant's event loop.
    """

    def __init__(self, hass: Any, entry: Any) -> None:
        self.hass = hass
        self.entry = entry
        self.client: TunnelClient | None = None
        self.ha_base_url = ha_proxy.DEFAULT_BASE_URL
        self.task: asyncio.Task | None = None
        self.minter: ha_user.AccessTokenMinter | None = None
        self.closed = False
        self._confirming: asyncio.Task | None = None

    @property
    def revoked(self) -> bool:
        return bool(self.entry.data.get(REVOKED_FLAG))

    def _ref(self) -> ha_user.HaUserRef | None:
        data = self.entry.data
        if not data.get("ha_user_id"):
            return None
        return ha_user.HaUserRef(
            user_id=data["ha_user_id"], refresh_token_id=data.get("ha_refresh_token_id", "")
        )

    async def async_check_user(self) -> None:
        if self.closed:
            return
        if self.revoked:
            repairs.async_raise(self.hass, self.entry.entry_id, "revoked", {"reason": "revoked"})
            self.entry.async_start_reauth(self.hass)
            await self._async_drop_user()
            return
        auth = self.hass.auth
        before = self._ref()
        try:
            ref, state = await ha_user.async_ensure(auth, before)
        except Exception:
            _LOGGER.exception("dotBlast: the dotBlast Home Assistant user is unusable")
            self._stop_tunnel()
            return
        if ref != before:
            self._update_data(
                {"ha_user_id": ref.user_id, "ha_refresh_token_id": ref.refresh_token_id}
            )
            self._stop_tunnel()
        if state == ha_user.STATE_RECREATED:
            repairs.async_raise(self.hass, self.entry.entry_id, repairs.ISSUE_HA_USER_RECREATED)
        if state in (ha_user.STATE_ADMIN, ha_user.STATE_INACTIVE):
            self._stop_tunnel()
            key = (
                repairs.ISSUE_HA_USER_ADMIN
                if state == ha_user.STATE_ADMIN
                else repairs.ISSUE_HA_USER_INACTIVE
            )
            repairs.async_raise(self.hass, self.entry.entry_id, key)
            return
        repairs.async_clear(
            self.hass,
            self.entry.entry_id,
            {repairs.ISSUE_HA_USER_ADMIN, repairs.ISSUE_HA_USER_INACTIVE},
        )
        if self.client is None:
            self._start_tunnel(ref)

    @callback
    def on_user_event(self, event: Any) -> None:
        data = getattr(event, "data", None) or {}
        if self.revoked or data.get("user_id") != self.entry.data.get("ha_user_id"):
            return
        self.hass.async_create_task(self.async_check_user())

    def _start_tunnel(self, ref: ha_user.HaUserRef) -> None:
        data = self.entry.data
        entry_id = self.entry.entry_id
        self.minter = ha_user.AccessTokenMinter(self.hass.auth, ref.refresh_token_id)
        keys_url = data.get("keys_url") or ""
        self.ha_base_url = ha_proxy.home_assistant_base_url(self.hass)
        self.client = TunnelClient(
            url=data["relay_url"],
            credential=data["credential"],
            instance_id=data["instance_id"],
            link_id=data.get("link_id", ""),
            audience=data.get("tunnel_address", ""),
            ha_version=HA_VERSION,
            ha_base_url=self.ha_base_url,
            ha_token=self.minter,
            key_store=KeyStore(keys_url) if keys_url else None,
            on_welcome=self.on_welcome,
            on_refused=self.on_refused,
            health=UpstreamHealth(
                on_change=self._on_health,
                on_auth_invalid=self.minter.invalidate,
            ),
        )
        self.task = self.hass.async_create_background_task(
            self.client.run(), f"dotblast tunnel {entry_id}"
        )

    def _stop_tunnel(self) -> None:
        if self.client is not None:
            self.client.stop()
        if self.task is not None:
            self.task.cancel()
        self.client = None
        self.task = None
        self.minter = None

    def _on_health(self, key: str, active: bool) -> None:
        if self.closed:
            return
        if active:
            address = urlsplit(self.ha_base_url).hostname or ha_proxy.HA_HOST
            repairs.async_raise(self.hass, self.entry.entry_id, key, {"address": address})
        else:
            repairs.async_clear(self.hass, self.entry.entry_id, {key})

    def on_welcome(self) -> None:
        if self.closed:
            return
        repairs.async_clear(self.hass, self.entry.entry_id, repairs.RELAY_ISSUES)

    def on_refused(self, reason: str) -> None:
        if self.closed:
            return
        if reason == "revoked":
            # The relay is outside the trust boundary (ADR-0010): on its word
            # alone it could delete the user and strand the link.
            if self._confirming is None or self._confirming.done():
                self._confirming = self.hass.async_create_task(self._async_confirm_revoked())
            return
        key = repairs.issue_for(reason)
        if key is not None:
            self._raise_relay_issue(key, reason)
        if reason == "rekey_required":
            self.entry.async_start_reauth(self.hass)

    def _raise_relay_issue(self, key: str, reason: str) -> None:
        entry_id = self.entry.entry_id
        repairs.async_clear(self.hass, entry_id, repairs.RELAY_ISSUES - {key})
        repairs.async_raise(self.hass, entry_id, key, {"reason": reason})

    async def _async_confirm_revoked(self) -> None:
        data = self.entry.data
        credential = data.get("credential", "")
        revoked = await async_link_status(data.get("api_url", ""), credential)
        if self.closed or self.revoked or self.entry.data.get("credential") != credential:
            return
        if revoked is not True:
            self._raise_relay_issue("unknown", "revoked")
            return
        self._raise_relay_issue("revoked", "revoked")
        self._update_data({REVOKED_FLAG: True})
        self.entry.async_start_reauth(self.hass)
        await self._async_drop_user()

    async def _async_drop_user(self) -> None:
        self._stop_tunnel()
        user_id = self.entry.data.get("ha_user_id", "")
        if not user_id:
            return
        try:
            await ha_user.async_remove(self.hass.auth, user_id)
        except Exception:
            _LOGGER.exception("dotBlast: deleting the dotBlast Home Assistant user failed")
            return
        self._update_data({"ha_user_id": "", "ha_refresh_token_id": ""})

    def _update_data(self, changes: dict[str, Any]) -> None:
        self.hass.config_entries.async_update_entry(
            self.entry, data={**self.entry.data, **changes}
        )

    def close(self) -> None:
        self.closed = True
        self._stop_tunnel()
