"""Shipped in code, never server-pushed."""

import re
from typing import NamedTuple

# None of them is
# admin-only in Home Assistant.
VIEW_WS = {
    "auth",
    "ping",
    "pong",
    "subscribe_events",
    "subscribe_entities",
    "unsubscribe_events",
    "unsubscribe_entities",
    "get_states",
    "get_config",
    "get_services",
    "get_panels",
    "auth/current_user",
    "lovelace/config",
    "lovelace/resources",
    "frontend/get_themes",
    "frontend/get_user_data",
    "frontend/subscribe_user_data",
    "frontend/subscribe_system_data",
    "frontend/get_translations",
    "frontend/get_icons",
    "manifest/list",
    "config/entity_registry/list",
    "config/entity_registry/list_for_display",
    "config/device_registry/list",
    "config/area_registry/list",
    "config/floor_registry/list",
    # HA 2026.3+: a rotating token that only unlocks /api/brands images.
    "brands/access_token",
    # The HA 2026.12 frontend stays on its loading screen until this answers. Recorder status only.
    "recorder/info",
    # Current data for one entity, as a card shows it.
    "weather/subscribe_forecast",
    "timer_list/item/subscribe",
    # Each below is in VIEW_ENTITY_WS too: only for the entities named in the
    # config of the view of the token, which the tunnel checks. The past first.
    "history/stream",
    "history/history_during_period",
    "recorder/statistics_during_period",
    "recorder/statistic_during_period",
    "recorder/get_statistics_metadata",
    "logbook/event_stream",
    "logbook/get_events",
    # Events in any window the client picks, so the past too.
    "calendar/event/subscribe",
    # Personal content: only for the lists the view shows.
    "todo/item/subscribe",
}
# The field each command scoped per entity names its ids in: a list for a
# `*_ids` field, one string otherwise.
VIEW_ENTITY_WS = {
    "history/stream": "entity_ids",
    "history/history_during_period": "entity_ids",
    "recorder/statistics_during_period": "statistic_ids",
    "recorder/statistic_during_period": "statistic_id",
    "recorder/get_statistics_metadata": "statistic_ids",
    "logbook/event_stream": "entity_ids",
    "logbook/get_events": "entity_ids",
    "calendar/event/subscribe": "entity_id",
    "todo/item/subscribe": "entity_id",
}
# Home Assistant widens a logbook query by these, past its entity_ids.
VIEW_ENTITY_WIDENING_FIELDS = {"device_ids", "context_id"}
CONTROL_WS = {"call_service"}
# Host-level services no dashboard needs, refused even to a control token.
# Home Assistant lowercases domain and service before the lookup, so the
# check does too.
SERVICE_DOMAIN_DENYLIST = {
    "backup",
    "command_line",
    "downloader",
    "ffmpeg",
    "hassio",
    "logger",
    "pyscript",
    "python_script",
    "recorder",
    "rest_command",
    "shell_command",
    "system_log",
    "update",
}
SERVICE_DENYLIST = {"camera.snapshot", "camera.record"}
HTTP_PREFIXES = (
    "/api/states",
    "/api/lovelace",
    "/api/services",
    "/api/panels",
    "/api/frontend",
    "/api/camera_proxy",
    "/api/bootstrap",
    "/api/brands",
    "/api/websocket",
    "/local",
    "/static",
    "/frontend",
    "/frontend_",
    "/hacsfiles",
    "/manifest.json",
)
# Exact: under /api/config is admin-only, and a viewer request there counts on HA's ban counter.
HTTP_EXACT_PATHS = ("/api/config",)


PUBLIC_PREFIXES = (
    "/local",
    "/static",
    "/frontend_latest",
    "/frontend_es5",
    "/hacsfiles",
    "/manifest.json",
)

DEFAULT_DASHBOARD = "lovelace"

_SLUG = re.compile(r"[A-Za-z0-9_-]+")

HA_ROUTE_SEGMENTS = ("api", "auth")

# An allowlist: a forwarded framing header could smuggle a body to HA under this component's token.
FORWARDED_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "content-type",
        "if-modified-since",
        "if-none-match",
        "pragma",
        "range",
        "user-agent",
    }
)


def is_public_path(path: str) -> bool:
    return any(_matches_prefix(path, p) for p in PUBLIC_PREFIXES)


def is_safe_path(path: str) -> bool:
    if not path.startswith("/"):
        return False
    if "\\" in path or ".." in path or "//" in path:
        return False
    return not ("\x00" in path or "\r" in path or "\n" in path)


def camera_blocked(path: str) -> bool:
    return path.startswith("/api/camera_proxy_stream") or path.startswith("/api/hls/")


def ws_allowed(message_type: str, scope: str) -> bool:
    if message_type in VIEW_WS:
        return True
    return scope == "control" and message_type in CONTROL_WS


def ws_command_allowed(message: dict, scope: str, view: str) -> bool:
    message_type = message.get("type")
    if not isinstance(message_type, str) or not ws_allowed(message_type, scope):
        return False
    if message_type == "call_service":
        return service_allowed(message.get("domain"), message.get("service"))
    if message_type in VIEW_ENTITY_WS:
        return named_entities(message) is not None
    if message_type != "lovelace/config":
        return True
    try:
        claim = parse_view_claim(view)
    except InvalidViewClaim:
        return False
    url_path = message.get("url_path")
    if url_path is None:
        url_path = DEFAULT_DASHBOARD
    return url_path == claim.dashboard


def named_entities(message: dict) -> frozenset[str] | None:
    """The ids a VIEW_ENTITY_WS command names, which must all be on the
    token's view.

    None, so the command is refused, when its type is not in VIEW_ENTITY_WS,
    when it names no id (Home Assistant reads an absent or empty list as every
    entity), names them in any other shape than a non-empty list of strings
    for a `*_ids` field or one string for any other, or carries a field that
    widens the query (VIEW_ENTITY_WIDENING_FIELDS).
    """
    message_type = message.get("type")
    field = VIEW_ENTITY_WS.get(message_type) if isinstance(message_type, str) else None
    if field is None or any(name in message for name in VIEW_ENTITY_WIDENING_FIELDS):
        return None
    named = message.get(field)
    if not field.endswith("_ids"):
        named = [named] if isinstance(named, str) else None
    if not isinstance(named, list) or not named:
        return None
    if not all(isinstance(entity, str) for entity in named):
        return None
    return frozenset(named)


def service_allowed(domain: object, service: object) -> bool:
    """Whether a call_service may name this domain and service: both strings,
    neither on a denylist once lowercased.
    """
    if not isinstance(domain, str) or not isinstance(service, str):
        return False
    domain, service = domain.lower(), service.lower()
    return domain not in SERVICE_DOMAIN_DENYLIST and f"{domain}.{service}" not in SERVICE_DENYLIST


def _matches_prefix(path: str, prefix: str) -> bool:
    if path == prefix:
        return True
    if not path.startswith(prefix):
        return False
    if prefix.endswith("_"):
        return True
    return path[len(prefix) :][:1] in ("/", "?", "#")


class ViewClaim(NamedTuple):
    dashboard: str
    view: str


class InvalidViewClaim(ValueError):
    pass


def parse_view_claim(view: str) -> ViewClaim:
    segments = view.strip("/").split("/")
    if len(segments) != 2 or not all(_SLUG.fullmatch(s) for s in segments):
        raise InvalidViewClaim(view)
    dashboard, view_path = segments
    if dashboard in HA_ROUTE_SEGMENTS:
        raise InvalidViewClaim(view)
    if any(_matches_prefix(f"/{dashboard}", p) for p in HTTP_PREFIXES):
        raise InvalidViewClaim(view)
    return ViewClaim(dashboard, view_path)


def matches_view(path: str, view: str) -> bool:
    try:
        claim = parse_view_claim(view)
    except InvalidViewClaim:
        return False
    own = f"/{claim.dashboard}/{claim.view}"
    bare = path.split("?", 1)[0]
    return bare == own or bare.startswith(f"{own}/")


def http_allowed(method: str, path: str, scope: str, view: str = "") -> bool:
    if method != "GET":
        return False
    if not is_safe_path(path):
        return False
    bare = path.split("?", 1)[0]
    if camera_blocked(path) or bare in ("/auth/authorize", "/onboarding.html"):
        return False
    if bare in HTTP_EXACT_PATHS:
        return True
    if view and matches_view(path, view):
        return True
    return any(_matches_prefix(path, p) for p in HTTP_PREFIXES)


def strip_viewer_headers(headers: dict) -> dict:
    kept: dict[str, str] = {}
    for name, value in headers.items():
        if name.lower() not in FORWARDED_HEADERS:
            continue
        text = str(value)
        if "\r" in text or "\n" in text or "\x00" in text:
            continue
        kept[name] = text
    return kept
