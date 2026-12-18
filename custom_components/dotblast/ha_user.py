"""Every function takes the AuthManager (`hass.auth`) so the module runs without
a Home Assistant install.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from .ha_proxy import Anonymous, Bearer

_LOGGER = logging.getLogger(__name__)

USER_NAME = "dotBlast"
CLIENT_NAME = "dotBlast"
MINT_MARGIN_S = 60.0

STATE_OK = "ok"
STATE_CREATED = "created"
STATE_RECREATED = "recreated"
STATE_ADMIN = "admin"
STATE_INACTIVE = "inactive"


@dataclass(frozen=True)
class HaUserRef:

    user_id: str
    refresh_token_id: str


async def async_create(auth: Any) -> HaUserRef:
    from homeassistant.auth.const import GROUP_ID_USER

    user = await auth.async_create_user(USER_NAME, group_ids=[GROUP_ID_USER], local_only=True)
    token = await _async_refresh_token(auth, user)
    return HaUserRef(user_id=user.id, refresh_token_id=token.id)


async def _async_refresh_token(auth: Any, user: Any) -> Any:
    """The user's dotBlast refresh token, created when it has none.

    Long-lived type: it never expires, where a normal token dies after 90
    days unused. Home Assistant allows one long-lived token per client name,
    so an existing one is reused.
    """
    from homeassistant.auth.const import ACCESS_TOKEN_EXPIRATION
    from homeassistant.auth.models import TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN

    for token in getattr(user, "refresh_tokens", {}).values():
        if token.client_name == CLIENT_NAME and token.token_type == TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN:
            return token
    return await auth.async_create_refresh_token(
        user,
        client_name=CLIENT_NAME,
        token_type=TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN,
        access_token_expiration=ACCESS_TOKEN_EXPIRATION,
    )


async def async_ensure(auth: Any, ref: HaUserRef | None) -> tuple[HaUserRef, str]:
    if ref is None or not ref.user_id:
        return await async_create(auth), STATE_CREATED
    user = await auth.async_get_user(ref.user_id)
    if user is None:
        return await async_create(auth), STATE_RECREATED
    if user.is_admin:
        return ref, STATE_ADMIN
    if not user.is_active:
        return ref, STATE_INACTIVE
    token = auth.async_get_refresh_token(ref.refresh_token_id) if ref.refresh_token_id else None
    if token is None or token.user.id != user.id:
        token = await _async_refresh_token(auth, user)
        ref = HaUserRef(user_id=user.id, refresh_token_id=token.id)
    return ref, STATE_OK


async def async_remove(auth: Any, user_id: str) -> None:
    if not user_id:
        return
    user = await auth.async_get_user(user_id)
    if user is None:
        return
    await auth.async_remove_user(user)


class AccessTokenMinter:
    """Call it on Home Assistant's event loop: `async_create_access_token` is a
    loop-only callback.
    """

    def __init__(
        self, auth: Any, refresh_token_id: str, clock: Callable[[], float] = time.time
    ) -> None:
        self._auth = auth
        self._refresh_token_id = refresh_token_id
        self._clock = clock
        self._token: Bearer | None = None
        self._renew_at = 0.0

    def __call__(self) -> Bearer | Anonymous:
        now = self._clock()
        if self._token is not None and now < self._renew_at:
            return self._token
        refresh_token = self._auth.async_get_refresh_token(self._refresh_token_id)
        if refresh_token is None:
            self.invalidate()
            return Anonymous()
        try:
            token = Bearer(self._auth.async_create_access_token(refresh_token))
        except Exception:
            _LOGGER.exception("dotBlast: minting a Home Assistant access token failed")
            self.invalidate()
            return Anonymous()
        lifetime = refresh_token.access_token_expiration.total_seconds()
        self._token = token
        self._renew_at = now + max(0.0, lifetime - MINT_MARGIN_S)
        return token

    def invalidate(self) -> None:
        self._token = None
        self._renew_at = 0.0
