from __future__ import annotations

import asyncio
import functools
import http.client
import ipaddress
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from .const import MAX_RESPONSE_BYTES
from .scope import http_allowed, is_safe_path, strip_viewer_headers

HA_HOST = "127.0.0.1"
HA_PORT = 8123
DEFAULT_BASE_URL = f"http://{HA_HOST}:{HA_PORT}"

_WILDCARD_V4 = frozenset({"", "0.0.0.0"})


def base_url_for(server_host: Sequence[str] | None, port: int, use_ssl: bool) -> str:
    """Where this machine reaches Home Assistant's listener: loopback
    whenever its bind covers loopback, else the first address it binds.

    `server_host` is `http: server_host:` (None binds every address).
    """
    hosts = list(server_host or ["0.0.0.0"])
    if any(h in _WILDCARD_V4 or h == "localhost" or _is_loopback(h, 4) for h in hosts):
        host = HA_HOST
    elif any(h == "::" or _is_loopback(h, 6) for h in hosts):
        host = "[::1]"
    else:
        host = f"[{hosts[0]}]" if ":" in hosts[0] else hosts[0]
    return f"{'https' if use_ssl else 'http'}://{host}:{port}"


def home_assistant_base_url(hass: Any) -> str:
    """Home Assistant's own listener as its `http` integration bound it.

    TLS follows the context the server actually loaded, not the configured
    certificate: recovery mode serves plain HTTP with one configured.
    """
    server = getattr(hass, "http", None)
    if server is not None:
        return base_url_for(
            server.server_host, server.server_port, getattr(server, "context", None) is not None
        )
    api = getattr(hass.config, "api", None)
    if api is not None:
        return base_url_for([api.host] if api.host else None, api.port, api.use_ssl)
    return DEFAULT_BASE_URL


def _is_loopback(host: str, version: int) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.version == version and address.is_loopback


def upstream_ssl_context(base_url: str) -> ssl.SSLContext | None:
    """None for plain HTTP. Blocking on first use for a named host: call it
    off the event loop.

    An IP address is one of this machine's own (base_url_for), and the owner's
    certificate names their public host, never it: the chain and name are not
    checked there. A host name is verified as any server would be.
    """
    parts = urlsplit(base_url)
    if parts.scheme != "https":
        return None
    try:
        ipaddress.ip_address(parts.hostname or "")
    except ValueError:
        return _verifying_context()
    return _local_context()


@functools.cache
def _local_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


@functools.cache
def _verifying_context() -> ssl.SSLContext:
    try:
        from homeassistant.util.ssl import client_context
    except ImportError:
        return ssl.create_default_context()
    return client_context()


@dataclass(frozen=True)
class Bearer:
    token: str


@dataclass(frozen=True)
class Anonymous:
    """No Home Assistant token: the request goes without Authorization."""


@dataclass(frozen=True)
class Refused:
    """Kept from Home Assistant: it would land there as a failed login on its ban counter."""


UpstreamAuth = Refused | Anonymous | Bearer

# Content-length goes: the
# body is re-framed on the way out, so the upstream length is not ours.
DROP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "set-cookie",
    }
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class _TooLarge(Exception):
    """Home Assistant's answer is over MAX_RESPONSE_BYTES."""


def forbidden(reason: str) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps({"error": "forbidden", "reason": reason}).encode()
    return 403, {"content-type": "application/json"}, body


def upstream_error(reason: str) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps({"error": reason}).encode()
    return 502, {"content-type": "application/json"}, body


def build_headers(
    headers: Mapping[str, str] | None, ha_auth: Anonymous | Bearer
) -> dict[str, str]:
    forward: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in strip_viewer_headers(dict(headers or {})).items():
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        forward[name] = str(value)
    if isinstance(ha_auth, Bearer):
        forward["Authorization"] = f"Bearer {ha_auth.token}"
    return forward


def build_request(
    base_url: str,
    path: str,
    method: str,
    headers: Mapping[str, str] | None,
    ha_auth: Anonymous | Bearer,
) -> urllib.request.Request:
    url = base_url.rstrip("/") + path
    request = urllib.request.Request(url=url, method=method.upper())
    for name, value in build_headers(headers, ha_auth).items():
        request.add_header(name, value)
    return request


def _response(
    status: int, headers: object, body: bytes
) -> tuple[int, dict[str, str], bytes]:
    out: dict[str, str] = {}
    items = getattr(headers, "items", None)
    if callable(items):
        for name, value in items():
            key = str(name).lower()
            if key in DROP_RESPONSE_HEADERS or key in out:
                continue
            out[key] = str(value)
    return status, out, body


def _read_capped(response: http.client.HTTPResponse | urllib.error.HTTPError) -> bytes:
    declared = str(response.headers.get("Content-Length") or "").strip()
    if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
        raise _TooLarge
    body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise _TooLarge
    return body


def _perform(
    request: urllib.request.Request, timeout: float
) -> tuple[int, dict[str, str], bytes]:
    # The empty ProxyHandler keeps an http_proxy in the environment from
    # receiving the HA token. An error status is an answer too, its body read
    # here, off the event loop.
    handlers: list[Any] = [urllib.request.ProxyHandler({}), _NoRedirect]
    context = upstream_ssl_context(request.full_url)
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        return _response(response.status, response.headers, _read_capped(response))


# Home Assistant's API status view: any authenticated user may read it, so
# a 401 here is about the token.
PROBE_PATH = "/api/"


async def probe_auth(
    ha_auth: Bearer, base_url: str = DEFAULT_BASE_URL, timeout: float = 10
) -> int | None:
    """Returns the status, or None unanswered.

    Bypasses the scope allowlist: it is the component's own request, and no
    viewer input reaches it.
    """
    request = build_request(base_url, PROBE_PATH, "GET", None, ha_auth)
    try:
        status, _, _ = await asyncio.to_thread(_perform, request, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, _TooLarge):
        return None
    return status


async def fetch(
    path: str,
    method: str,
    headers: Mapping[str, str] | None = None,
    scope: str = "view",
    ha_auth: Anonymous | Bearer = Anonymous(),
    view: str = "",
    timeout: float = 30,
    base_url: str = DEFAULT_BASE_URL,
    on_upstream_answer: Callable[[int, str], None] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    if not is_safe_path(path):
        return forbidden("path")
    if not http_allowed(method, path, scope, view):
        return forbidden("scope")
    request = build_request(base_url, path, method, headers, ha_auth)
    try:
        result = await asyncio.to_thread(_perform, request, timeout)
    except _TooLarge:
        return upstream_error("response_too_large")
    except urllib.error.URLError:
        return upstream_error("upstream_unreachable")
    except (TimeoutError, OSError):
        return upstream_error("upstream_unreachable")
    if on_upstream_answer is not None:
        on_upstream_answer(result[0], path)
    return result
