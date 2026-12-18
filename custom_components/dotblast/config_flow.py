from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from typing import Any

try:
    import voluptuous as vol
    from homeassistant import config_entries
except ImportError:  # pragma: no cover - imported only inside HA
    vol = None
    config_entries = None

from . import ha_user, install_key
from .const import DOMAIN, USER_AGENT

_LOGGER = logging.getLogger(__name__)

DEFAULT_API_URL = "https://app.dotblast.app/api/ha"
CODE_TTL_SECONDS = 300
REVOKE_TIMEOUT_S = 5.0


class LinkError(Exception):
    """The link flow could not continue.

    `key` is a translation key under config.error in strings.json.
    """

    def __init__(self, message: str, key: str = "cannot_connect") -> None:
        super().__init__(message)
        self.key = key


_HTTP_ERROR_KEYS = {404: "code_expired", 429: "rate_limited"}


def api_post(api_url: str, path: str, payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise LinkError(
            f"the API refused the request ({exc.code})", _HTTP_ERROR_KEYS.get(exc.code, "refused")
        ) from exc
    except urllib.error.URLError as exc:
        raise LinkError("could not reach the dotBlast API", "cannot_connect") from exc
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise LinkError("the API returned something unreadable", "invalid_response") from exc
    return parsed if isinstance(parsed, dict) else {}


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _api_url_is_safe(api_url: str) -> bool:
    """https, or http on localhost only; never a metadata host or an IP
    address outside the public internet, loopback aside.

    The public signing keys are fetched from this host (why TLS: ADR-0010). A
    link-local address would make the Home Assistant host fetch its own cloud
    metadata.
    """
    try:
        parts = urlsplit(api_url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("https", "http") or not host:
        return False
    if host in _LOOPBACK_HOSTS:
        return True
    if parts.scheme == "http" or host in ("metadata.google.internal", "metadata"):
        return False
    address = _ip_literal(host)
    return address is None or (address.is_global and not address.is_multicast)


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # The resolver also reads 10.5, 0xa000005 or 167772165 as an IPv4 address.
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def request_code_blocking(api_url: str, key: str, location_name: str) -> dict[str, Any]:
    body = api_post(
        api_url,
        "/link/code",
        {"instance_key": key, "location_name": location_name},
    )
    code = body.get("code")
    if not isinstance(code, str) or not code:
        raise LinkError("the API did not return a code", "invalid_response")
    return body


def poll_code_blocking(api_url: str, code: str, key: str) -> dict[str, Any]:
    return api_post(api_url, "/link/poll", {"code": code, "instance_key": key})


async def async_request_code(api_url: str, key: str, location_name: str) -> dict[str, Any]:
    return await asyncio.to_thread(request_code_blocking, api_url, key, location_name)


async def async_poll_code(api_url: str, code: str, key: str) -> dict[str, Any]:
    return await asyncio.to_thread(poll_code_blocking, api_url, code, key)


async def async_revoke(api_url: str, credential: str) -> None:
    try:
        await asyncio.to_thread(
            api_post, api_url, "/link/revoke", {"credential": credential}, REVOKE_TIMEOUT_S
        )
    except Exception:
        _LOGGER.warning("dotBlast: could not revoke the link; unlink it in dotBlast")


async def async_link_status(api_url: str, credential: str) -> bool | None:
    """Asks the API whether `credential`'s link is revoked.

    True when the API answers that no active link holds the credential, False
    when one does, None when it cannot tell: unreachable, an error status, or
    an answer without a boolean `revoked`.
    """
    try:
        body = await asyncio.to_thread(_link_status_blocking, api_url, credential)
    except Exception as err:
        _LOGGER.warning("dotBlast: could not ask dotBlast about the link: %s", err)
        return None
    revoked = body.get("revoked") if isinstance(body, dict) else None
    return revoked if isinstance(revoked, bool) else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _link_status_blocking(api_url: str, credential: str) -> Any:
    # A yes here deletes the dotBlast HA user, so only a direct 200 counts:
    # no redirect is followed and any other 2xx is no answer.
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}/link/status",
        data=json.dumps({"credential": credential}).encode("utf-8"),
        headers={"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=REVOKE_TIMEOUT_S) as response:
        if response.status != 200:
            raise LinkError(f"the API answered {response.status}", "invalid_response")
        return json.loads(response.read().decode("utf-8"))


if config_entries is not None:

    class DotblastConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):

        VERSION = 1

        def __init__(self) -> None:
            self._api_url = DEFAULT_API_URL
            self._code: str = ""
            self._code_url: str = ""
            self._instance_id: str = ""
            self._install_key: str = ""
            self._location_name: str = ""
            self._approved: dict[str, Any] = {}

        def _user_schema(self, api_url: str, location_name: str) -> Any:
            # The API address picks who signs the tokens this integration
            # obeys: only an advanced-mode user may change it.
            fields: dict[Any, Any] = {}
            if self.show_advanced_options:
                fields[vol.Required("api_url", default=api_url)] = str
            fields[vol.Optional("location_name", default=location_name)] = str
            return vol.Schema(fields)

        async def async_step_user(self, user_input: dict[str, Any] | None = None) -> Any:
            from homeassistant.helpers import instance_id

            # Home Assistant's own id only dedupes entries locally; the API's
            # Instance Id comes back with the code.
            await self.async_set_unique_id(await instance_id.async_get(self.hass))
            self._abort_if_unique_id_configured()
            default_name = str(getattr(self.hass.config, "location_name", "") or "Home Assistant")
            errors: dict[str, str] = {}
            if user_input is not None:
                self._api_url = (
                    str(user_input.get("api_url") or DEFAULT_API_URL)
                    if self.show_advanced_options
                    else DEFAULT_API_URL
                )
                self._location_name = str(user_input.get("location_name") or default_name)
                if not _api_url_is_safe(self._api_url):
                    errors["api_url"] = "api_url"
                else:
                    try:
                        await self._async_request_code()
                    except LinkError as err:
                        errors["base"] = err.key
                    else:
                        return await self.async_step_confirm()
            return self.async_show_form(
                step_id="user",
                data_schema=self._user_schema(self._api_url, self._location_name or default_name),
                errors=errors,
            )

        async def async_step_reauth(self, entry_data: Any) -> Any:
            self._api_url = str(entry_data.get("api_url") or DEFAULT_API_URL)
            self._location_name = self._get_reauth_entry().title
            return await self.async_step_reauth_confirm()

        async def async_step_reauth_confirm(
            self, user_input: dict[str, Any] | None = None
        ) -> Any:
            errors: dict[str, str] = {}
            if user_input is not None:
                try:
                    await self._async_request_code()
                except LinkError as err:
                    errors["base"] = err.key
                else:
                    return await self.async_step_confirm()
            return self.async_show_form(step_id="reauth_confirm", errors=errors)

        async def _async_request_code(self) -> None:
            self._install_key = await install_key.async_get(self.hass)
            body = await async_request_code(
                self._api_url, self._install_key, self._location_name
            )
            instance_id = body.get("instance_id")
            if not isinstance(instance_id, str) or not instance_id:
                raise LinkError("the API did not return the instance id", "invalid_response")
            self._instance_id = instance_id
            self._code = str(body["code"])
            self._code_url = str(body.get("url") or "")

        def _confirm_form(self, errors: dict[str, str] | None = None) -> Any:
            return self.async_show_form(
                step_id="confirm",
                description_placeholders={"code": self._code, "url": self._code_url},
                errors=errors or {},
            )

        async def async_step_confirm(
            self, user_input: dict[str, Any] | None = None
        ) -> Any:
            if user_input is None:
                return self._confirm_form()
            try:
                body = await async_poll_code(self._api_url, self._code, self._install_key)
            except LinkError as err:
                return self._confirm_form({"base": err.key})
            if body.get("status") == "approved":
                self._approved = body
                return await self.async_step_finish()
            return self._confirm_form({"base": "not_approved"})

        async def async_step_finish(self, user_input: dict[str, Any] | None = None) -> Any:
            credential = str(self._approved.get("credential") or "")
            tunnel_address = str(self._approved.get("tunnelAddress") or "").rstrip("/")
            link_id = str(self._approved.get("iid") or "")
            # Already masked by the API. Shown so an owner notices a link
            # somebody else approved (ADR-0019).
            account = str(self._approved.get("account") or "***")
            if not credential or not tunnel_address:
                return self.async_abort(reason="link_failed")
            reauth = self.source == config_entries.SOURCE_REAUTH
            previous = None
            if reauth:
                data = self._get_reauth_entry().data
                if data.get("ha_user_id"):
                    previous = ha_user.HaUserRef(
                        data["ha_user_id"], data.get("ha_refresh_token_id", "")
                    )
            # An admin or inactive user is kept as is: setup refuses to serve
            # it.
            try:
                ref, _state = await ha_user.async_ensure(self.hass.auth, previous)
            except Exception:
                _LOGGER.exception("dotBlast: creating the dotBlast Home Assistant user failed")
                await async_revoke(self._api_url, credential)
                return self.async_abort(reason="ha_user_failed")
            data = {
                "api_url": self._api_url,
                "relay_url": f"{tunnel_address.replace('https://', 'wss://', 1)}/tunnel",
                "credential": credential,
                "instance_id": self._instance_id,
                "link_id": link_id,
                "tunnel_address": tunnel_address,
                "keys_url": f"{self._api_url.rstrip('/')}/keys",
                "ha_user_id": ref.user_id,
                "ha_refresh_token_id": ref.refresh_token_id,
                "account": account,
            }
            placeholders = {"account": account}
            if reauth:
                # async_update_reload_and_abort takes no description_placeholders.
                entry = self._get_reauth_entry()
                self.hass.config_entries.async_update_entry(entry, data=data)
                self.hass.config_entries.async_schedule_reload(entry.entry_id)
                return self.async_abort(
                    reason="reauth_successful", description_placeholders=placeholders
                )
            return self.async_create_entry(
                title=self._location_name or "dotBlast",
                data=data,
                description="linked_account",
                description_placeholders=placeholders,
            )
