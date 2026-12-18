from __future__ import annotations

import inspect
import re
from typing import Any

from .const import DOMAIN

# Not "revoked": the relay's word alone cannot end the link, so the tunnel
# retries and the runtime stops it once the API confirms (on_refused).
# rekey_required: a link approved before the Tunnel Key existed; it can never
# open again, and each try spends the relay's shared failed-open budget.
TERMINAL_REASONS = frozenset({"update_required", "superseded", "rekey_required"})

RETRY_5_MIN = frozenset({"trial_ended", "over_limit"})

NO_ISSUE_REASONS = frozenset({"kicked", "busy"})

RELAY_ISSUES = frozenset(
    {
        "revoked",
        "trial_ended",
        "over_limit",
        "update_required",
        "superseded",
        "rekey_required",
        "unknown",
    }
)

ISSUE_HA_USER_ADMIN = "ha_user_admin"
ISSUE_HA_USER_INACTIVE = "ha_user_inactive"
ISSUE_HA_USER_RECREATED = "ha_user_recreated"
ISSUE_IP_BANNED = "ip_banned"
ISSUE_HA_AUTH_INVALID = "ha_auth_invalid"
LOCAL_ISSUES = frozenset(
    {
        ISSUE_HA_USER_ADMIN,
        ISSUE_HA_USER_INACTIVE,
        ISSUE_HA_USER_RECREATED,
        ISSUE_IP_BANNED,
        ISSUE_HA_AUTH_INVALID,
    }
)

ALL_ISSUES = RELAY_ISSUES | LOCAL_ISSUES

_SELF_RESOLVING_ISSUES = frozenset({"trial_ended", "over_limit", "unknown", ISSUE_HA_USER_RECREATED})


_REASON = re.compile(r"[a-z_]{1,32}")


def relay_reason(raw: object) -> str:
    """A refuse or closing reason as the component may use it: the relay's
    word when it is one, else "unknown". It is unauthenticated input bound
    for a repair issue's markdown.
    """
    return raw if isinstance(raw, str) and _REASON.fullmatch(raw) else "unknown"


def keeps_retrying(reason: str | None) -> bool:
    return (reason or "") not in TERMINAL_REASONS


def issue_for(reason: str | None) -> str | None:
    if not reason or reason in NO_ISSUE_REASONS:
        return None
    return reason if reason in RELAY_ISSUES else "unknown"


def issue_id(key: str, entry_id: str) -> str:
    return f"{key}_{entry_id}"


def async_raise(
    hass: Any, entry_id: str, key: str, placeholders: dict[str, str] | None = None
) -> None:
    assert key in ALL_ISSUES, key
    from homeassistant.helpers import issue_registry as ir

    extra: dict[str, Any] = {}
    # config_entry_id arrived in Home Assistant 2026.11; hacs.json claims older.
    if "config_entry_id" in inspect.signature(ir.async_create_issue).parameters:
        extra["config_entry_id"] = entry_id
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id(key, entry_id),
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING if key in _SELF_RESOLVING_ISSUES else ir.IssueSeverity.ERROR,
        translation_key=key,
        translation_placeholders=placeholders,
        **extra,
    )


def async_clear(hass: Any, entry_id: str, keys: frozenset[str] | set[str]) -> None:
    from homeassistant.helpers import issue_registry as ir

    for key in keys:
        ir.async_delete_issue(hass, DOMAIN, issue_id(key, entry_id))
