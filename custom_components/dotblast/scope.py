"""Shipped in code, never server-pushed."""

import re
from typing import Any, NamedTuple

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
    # The calendar card waits on it; REDACTED_RESULT_FIELDS drops its `options`.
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
    # Only for a template that is the content of a markdown card on the view
    # of the token (MARKDOWN_TEMPLATE_WS), which the tunnel checks.
    "render_template",
    # Each below only when the view of the token holds an energy card
    # (VIEW_ENERGY_WS), which the tunnel checks.
    "energy/get_prefs",
    "energy/info",
    "energy/solar_forecast",
    # In VIEW_ENTITY_WS too: past statistics.
    "energy/fossil_energy_consumption",
}
# The fields each command scoped per entity names its ids in, every one
# required: a list for a `*_ids` field, one string otherwise.
VIEW_ENTITY_WS = {
    "history/stream": ("entity_ids",),
    "history/history_during_period": ("entity_ids",),
    "recorder/statistics_during_period": ("statistic_ids",),
    "recorder/statistic_during_period": ("statistic_id",),
    "recorder/get_statistics_metadata": ("statistic_ids",),
    "logbook/event_stream": ("entity_ids",),
    "logbook/get_events": ("entity_ids",),
    "calendar/event/subscribe": ("entity_id",),
    "todo/item/subscribe": ("entity_id",),
    "energy/fossil_energy_consumption": ("energy_statistic_ids", "co2_statistic_id"),
}
# Home Assistant widens a logbook query by these, past its entity_ids.
VIEW_ENTITY_WIDENING_FIELDS = {"device_ids", "context_id"}
# The energy configuration and its forecast: no ids to check, so only for a
# view that shows energy.
VIEW_ENERGY_WS = {"energy/get_prefs", "energy/info", "energy/solar_forecast"}
# The commands scoped per entity that read statistics only: the energy ids
# pass these and nothing else.
VIEW_STATISTICS_WS = {
    "recorder/statistics_during_period",
    "recorder/statistic_during_period",
    "recorder/get_statistics_metadata",
    "energy/fossil_energy_consumption",
}
MARKDOWN_TEMPLATE_WS = "render_template"
# The only fields a markdown card sends with its template (HA frontend
# hui-markdown-card.ts), and the only variables it passes.
MARKDOWN_TEMPLATE_FIELDS = {"id", "type", "template", "entity_ids", "variables", "strict", "report_errors"}
MARKDOWN_TEMPLATE_VARIABLES = {"config", "user"}
CONTROL_WS = {"call_service"}
# Fields dropped from each entry of these commands' results. The full entity
# registry's `options` carry lock and alarm default codes; HA 2026.12's calendar
# card waits on the command before it loads events, and without `options` it
# uses its default colors.
REDACTED_RESULT_FIELDS = {"config/entity_registry/list": ("options",)}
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
    if message_type == MARKDOWN_TEMPLATE_WS:
        return markdown_template_shape(message)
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
    when one of its fields names no id (Home Assistant reads an absent or
    empty list as every entity), names them in any other shape than a
    non-empty list of strings for a `*_ids` field or one string for any
    other, or when it carries a field that widens the query
    (VIEW_ENTITY_WIDENING_FIELDS).
    """
    message_type = message.get("type")
    fields = VIEW_ENTITY_WS.get(message_type) if isinstance(message_type, str) else None
    if fields is None or any(name in message for name in VIEW_ENTITY_WIDENING_FIELDS):
        return None
    found: set[str] = set()
    for field in fields:
        named = message.get(field)
        if not field.endswith("_ids"):
            named = [named] if isinstance(named, str) else None
        if not isinstance(named, list) or not named:
            return None
        if not all(isinstance(entity, str) for entity in named):
            return None
        found.update(named)
    return frozenset(found)


def markdown_template_shape(message: dict) -> bool:
    """Whether a `render_template` has the shape a markdown card sends: a
    string `template`, no field outside MARKDOWN_TEMPLATE_FIELDS (so no
    `timeout`), and `variables`, if any, an object with no key outside
    MARKDOWN_TEMPLATE_VARIABLES whose `user` is a string. Which template may
    run is the tunnel's check (markdown_template_allowed).
    """
    if not isinstance(message.get("template"), str):
        return False
    if any(name not in MARKDOWN_TEMPLATE_FIELDS for name in message):
        return False
    variables = message.get("variables", {})
    if not isinstance(variables, dict) or any(k not in MARKDOWN_TEMPLATE_VARIABLES for k in variables):
        return False
    return "user" not in variables or isinstance(variables["user"], str)


def markdown_template_allowed(message: dict, cards: tuple[dict[str, Any], ...]) -> bool:
    """Whether a `render_template` is what one of `cards`, the markdown cards
    of the token's view, sends: its `template` is that card's `content`, its
    `entity_ids` that card's `entity_id`, and its `variables.config`, if
    any, that card's whole config. The template is the view owner's own, so
    what it reads is disclosed by the owner; nothing the viewer sends can
    change what it reads, save the `user` name it may print.
    """
    if not markdown_template_shape(message):
        return False
    variables = message.get("variables", {})
    for card in cards:
        if card.get("content") != message["template"]:
            continue
        if message.get("entity_ids") != card.get("entity_id"):
            continue
        if "config" in variables and variables["config"] != card:
            continue
        return True
    return False


class ViewScope(NamedTuple):
    """What the config of the token's view allows past VIEW_WS."""

    # The entity and statistic ids the view names.
    entities: frozenset[str]
    # The ids the energy preferences name, when the view holds an energy
    # card: they pass VIEW_STATISTICS_WS only.
    energy_statistics: frozenset[str]
    # The config of each markdown card on the view whose content is a string.
    markdown_cards: tuple[dict[str, Any], ...]
    # Whether the view holds an energy card or badge.
    energy: bool


EMPTY_VIEW_SCOPE = ViewScope(frozenset(), frozenset(), (), False)


def needs_view(message: dict) -> bool:
    """Whether a command ws_command_allowed passes is forwarded only if
    view_allows it too.
    """
    message_type = message.get("type")
    return message_type in VIEW_ENTITY_WS or message_type in VIEW_ENERGY_WS or message_type == MARKDOWN_TEMPLATE_WS


def view_allows(message: dict, view: ViewScope) -> bool:
    """The component's own check, past ws_command_allowed, of a command
    needs_view names, against the scope of the token's view.
    """
    message_type = message.get("type")
    if message_type == MARKDOWN_TEMPLATE_WS:
        return markdown_template_allowed(message, view.markdown_cards)
    if message_type in VIEW_ENERGY_WS:
        return view.energy
    named = named_entities(message)
    if named is None:
        return False
    if message_type in VIEW_STATISTICS_WS:
        return named <= view.entities | view.energy_statistics
    return named <= view.entities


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
