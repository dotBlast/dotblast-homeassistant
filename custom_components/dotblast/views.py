from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any, Awaitable, Callable, TypedDict

from .ha_ws import HaWebSocket, json_object_or_none
from .scope import DEFAULT_DASHBOARD, ViewClaim

_LOGGER = logging.getLogger(__name__)

DEFAULT_TITLE = "Overview"
MAX_DASHBOARDS = 100

# An entity id, or an external statistic id (`<source>:<id>`) a statistics card can name.
VIEW_ENTITY = re.compile(r"[a-z0-9_]+[.:][a-z0-9_]+")
VIEW_ENTITIES_TTL_S = 60.0
VIEW_ENTITIES_RETRY_S = 10.0
MAX_CACHED_VIEWS = 64


class ViewEntry(TypedDict):
    path: str
    title: str
    index: int


class Dashboard(TypedDict):
    url_path: str
    title: str
    mode: str | None
    views: list[ViewEntry] | None


class ListingError(Exception):
    pass


async def list_views(
    socket: HaWebSocket, on_auth: Callable[[bool], None] | None = None
) -> list[Dashboard]:
    """Raises ListingError when the token is refused, the socket closes, or the
    user or dashboard list cannot be read.
    """
    commands = _Commands(socket)
    await commands.authenticated(on_auth)
    user = await commands.call({"type": "auth/current_user"})
    user_id = user.get("id") if isinstance(user, dict) else None
    listed = await commands.call({"type": "lovelace/dashboards/list"})
    if not isinstance(listed, list):
        raise ListingError("lovelace/dashboards/list")
    items = [
        item
        for item in listed
        if isinstance(item, dict) and isinstance(item.get("url_path"), str) and item["url_path"]
    ]
    dashboards = [item for item in items if not item.get("require_admin")]
    default_listed = any(item["url_path"] == DEFAULT_DASHBOARD for item in items)
    if not default_listed:
        dashboards.insert(0, {"url_path": DEFAULT_DASHBOARD, "title": DEFAULT_TITLE})
    dashboards = dashboards[:MAX_DASHBOARDS]

    config_ids = []
    for item in dashboards:
        message: dict[str, Any] = {"type": "lovelace/config", "force": False}
        if default_listed or item["url_path"] != DEFAULT_DASHBOARD:
            message["url_path"] = item["url_path"]
        config_ids.append(await commands.send(message))

    out: list[Dashboard] = []
    for item, config_id in zip(dashboards, config_ids):
        success, config = await commands.result(config_id)
        title = item.get("title")
        mode = item.get("mode")
        out.append(
            {
                "url_path": item["url_path"],
                "title": title if isinstance(title, str) and title else item["url_path"],
                "mode": mode if isinstance(mode, str) else None,
                "views": visible_views(config, user_id) if success else None,
            }
        )
    return out


def visible_views(config: Any, user_id: str | None) -> list[ViewEntry] | None:
    """The views of one dashboard config that `user_id` may see.

    Same rule as the HA frontend (hui-root.ts): a view with no `visible`, or
    `visible: true`, shows to everyone; a list shows to the users it names;
    anything else hides it. `path` is the URL segment Home Assistant opens
    the view at: its own `path`, else its index. None when `config` has no
    `views` list.
    """
    if not isinstance(config, dict):
        return None
    views = config.get("views")
    if not isinstance(views, list):
        return None
    out: list[ViewEntry] = []
    for index, view in enumerate(views):
        if not isinstance(view, dict) or not _visible(view.get("visible"), user_id):
            continue
        path = view.get("path")
        path = path if isinstance(path, str) and path else str(index)
        title = view.get("title")
        out.append(
            {"path": path, "title": title if isinstance(title, str) and title else path, "index": index}
        )
    return out


async def view_entities(
    socket: HaWebSocket, claim: ViewClaim, on_auth: Callable[[bool], None] | None = None
) -> frozenset[str]:
    """The entity and statistic ids the claimed view names: every string in
    that view's lovelace config that is one (VIEW_ENTITY, whole string).

    Empty when the dashboard or the view is made by a strategy (its config
    names no entities), when Home Assistant has no such dashboard or view, or
    when it refuses the config read. Raises ListingError when the token is
    refused or the socket closes.
    """
    commands = _Commands(socket)
    await commands.authenticated(on_auth)
    message: dict[str, Any] = {"type": "lovelace/config", "force": False}
    # Home Assistant knows the default dashboard by the absence of url_path.
    if claim.dashboard != DEFAULT_DASHBOARD:
        message["url_path"] = claim.dashboard
    success, config = await commands.result(await commands.send(message))
    view = _claimed_view(config, claim.view) if success else None
    if view is None or "strategy" in view:
        return frozenset()
    return _entity_ids(view)


def _claimed_view(config: Any, path: str) -> dict[str, Any] | None:
    """The view the frontend opens at `path`: the first whose own path is
    `path` or, for a number, whose index is it (hui-root.ts). Where the
    frontend falls back to the first view, this finds none.
    """
    if not isinstance(config, dict) or "strategy" in config:
        return None
    views = config.get("views")
    if not isinstance(views, list):
        return None
    index = int(path) if path.isascii() and path.isdigit() else None
    for position, view in enumerate(views):
        if isinstance(view, dict) and (view.get("path") == path or position == index):
            return view
    return None


def _entity_ids(config: Any) -> frozenset[str]:
    found: set[str] = set()
    pending = [config]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            if VIEW_ENTITY.fullmatch(node):
                found.add(node)
        elif isinstance(node, dict):
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return frozenset(found)


class ViewEntities:
    """The entity set of each view claim, read through `fetch`.

    Concurrent asks for one view share one read. A set is kept
    VIEW_ENTITIES_TTL_S; a failed read counts as no entity and is kept
    VIEW_ENTITIES_RETRY_S. At most
    MAX_CACHED_VIEWS views are kept, the oldest read dropped first.
    """

    def __init__(
        self,
        fetch: Callable[[ViewClaim], Awaitable[frozenset[str]]],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._clock = clock
        self._sets: dict[ViewClaim, tuple[float, frozenset[str]]] = {}
        self._reads: dict[ViewClaim, asyncio.Future[frozenset[str]]] = {}

    async def get(self, claim: ViewClaim) -> frozenset[str]:
        """The entity and statistic ids `claim`'s view names; empty, never an
        error, when the read failed.
        """
        cached = self._sets.get(claim)
        if cached is not None and cached[0] > self._clock():
            return cached[1]
        read = self._reads.get(claim)
        if read is None:
            read = asyncio.ensure_future(self._read(claim))
            self._reads[claim] = read
            read.add_done_callback(lambda done: self._read_done(claim, done))
        # A waiter that goes away must not cancel the read the others wait on.
        return await asyncio.shield(read)

    def _read_done(self, claim: ViewClaim, read: asyncio.Future[frozenset[str]]) -> None:
        if self._reads.get(claim) is read:
            del self._reads[claim]

    async def _read(self, claim: ViewClaim) -> frozenset[str]:
        try:
            entities, ttl = await self._fetch(claim), VIEW_ENTITIES_TTL_S
        except Exception as err:
            _LOGGER.warning("dotBlast: reading the entities of view %s/%s failed: %r", *claim, err)
            entities, ttl = frozenset(), VIEW_ENTITIES_RETRY_S
        self._sets.pop(claim, None)
        self._sets[claim] = (self._clock() + ttl, entities)
        while len(self._sets) > MAX_CACHED_VIEWS:
            del self._sets[next(iter(self._sets))]
        return entities


def _visible(rule: Any, user_id: str | None) -> bool:
    if rule is None or rule is True:
        return True
    if isinstance(rule, list):
        return user_id is not None and any(
            isinstance(entry, dict) and entry.get("user") == user_id for entry in rule
        )
    return False


class _Commands:

    def __init__(self, socket: HaWebSocket) -> None:
        self._socket = socket
        self._next_id = 1
        self._answers: dict[int, dict[str, Any]] = {}

    async def authenticated(self, on_auth: Callable[[bool], None] | None) -> None:
        message = await self._recv()
        kind = message.get("type")
        if kind not in ("auth_ok", "auth_invalid"):
            raise ListingError(f"unexpected {kind!r} instead of an auth answer")
        if on_auth is not None:
            on_auth(kind == "auth_ok")
        if kind == "auth_invalid":
            raise ListingError("auth_invalid")

    async def send(self, message: dict[str, Any]) -> int:
        command_id = self._next_id
        self._next_id += 1
        await self._socket.send(json.dumps({**message, "id": command_id}).encode())
        return command_id

    async def result(self, command_id: int) -> tuple[bool, Any]:
        while command_id not in self._answers:
            message = await self._recv()
            answer_id = message.get("id")
            if message.get("type") == "result" and isinstance(answer_id, int):
                self._answers[answer_id] = message
        answer = self._answers.pop(command_id)
        return bool(answer.get("success")), answer.get("result")

    async def call(self, message: dict[str, Any]) -> Any:
        success, result = await self.result(await self.send(message))
        if not success:
            raise ListingError(str(message["type"]))
        return result

    async def _recv(self) -> dict[str, Any]:
        payload = await self._socket.recv()
        if payload is None:
            raise ListingError("home assistant closed the socket")
        return json_object_or_none(payload) or {}
