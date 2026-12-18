"""The install key: the secret that makes this install's Instance Id.

The API derives the Instance Id from it (sha256), so nobody who only knows
the id can link this Home Assistant to their account. It lives in its own
storage file, not the config entry, so removing and re-adding the
integration keeps the same id. See docs/integrations/HOME_ASSISTANT.md#instance-key.
"""

from __future__ import annotations

import re
import secrets
from typing import Any

from .const import DOMAIN

STORAGE_KEY = f"{DOMAIN}.install_key"
STORAGE_VERSION = 1
_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")


async def async_get(hass: Any) -> str:
    """Return this install's key, making and storing it on first use.

    Returns 32 random bytes as base64url without padding (43 characters).
    """
    from homeassistant.helpers.storage import Store

    store = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True)
    data = await store.async_load()
    key = data.get("key") if isinstance(data, dict) else None
    if isinstance(key, str) and _KEY_PATTERN.match(key):
        return key
    key = secrets.token_urlsafe(32)
    await store.async_save({"key": key})
    return key
