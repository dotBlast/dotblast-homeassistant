from __future__ import annotations

import asyncio
import logging
import time
from typing import Awaitable, Callable

from .repairs import ISSUE_HA_AUTH_INVALID, ISSUE_IP_BANNED
from .scope import is_public_path

_LOGGER = logging.getLogger(__name__)

BAN_THRESHOLD = 5
AUTH_COOLDOWN_S = 300.0
PROBE_INTERVAL_S = 30.0


class UpstreamHealth:

    def __init__(
        self,
        on_change: Callable[[str, bool], None] | None = None,
        on_auth_invalid: Callable[[], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        ban_threshold: int = BAN_THRESHOLD,
        auth_cooldown_s: float = AUTH_COOLDOWN_S,
        probe: Callable[[], Awaitable[int | None]] | None = None,
        probe_interval_s: float = PROBE_INTERVAL_S,
    ) -> None:
        self.on_change = on_change
        self.on_auth_invalid = on_auth_invalid
        self.probe = probe
        self._clock = clock
        self._ban_threshold = ban_threshold
        self._auth_cooldown_s = auth_cooldown_s
        self._probe_interval_s = probe_interval_s
        self._forbidden_run = 0
        self._public_forbidden = False
        self._open_until = 0.0
        self._probe_task: asyncio.Task | None = None
        self._next_probe_at = 0.0
        self.ip_banned = False
        self.auth_invalid = False

    def allow_upstream(self, path: str) -> bool:
        if is_public_path(path):
            return True
        return self._clock() >= self._open_until

    def record_http(self, status: int, path: str) -> None:
        if status == 401:
            self._schedule_probe()
            return
        if status == 403:
            self._forbidden_run += 1
            if is_public_path(path):
                self._public_forbidden = True
            if self._forbidden_run >= self._ban_threshold and self._public_forbidden:
                self._set("ip_banned", True)
            return
        self._forbidden_run = 0
        self._public_forbidden = False
        self._set("ip_banned", False)
        if status < 400 and not is_public_path(path):
            self._accept_auth()

    def record_ws_auth(self, ok: bool) -> None:
        if ok:
            self._forbidden_run = 0
            self._public_forbidden = False
            self._set("ip_banned", False)
            self._accept_auth()
        else:
            self._reject_auth()

    async def async_wait_probe(self) -> None:
        if self._probe_task is not None:
            await asyncio.gather(self._probe_task, return_exceptions=True)

    def _schedule_probe(self) -> None:
        if self.probe is None:
            return
        if self._probe_task is not None and not self._probe_task.done():
            return
        now = self._clock()
        if now < self._next_probe_at:
            return
        self._next_probe_at = now + self._probe_interval_s
        self._probe_task = asyncio.get_running_loop().create_task(self._run_probe())

    async def _run_probe(self) -> None:
        try:
            status = await self.probe()  # type: ignore[misc]
        except Exception:
            _LOGGER.exception("dotBlast: probing the Home Assistant token failed")
            return
        if status == 401:
            self._reject_auth()
        elif status is not None and status < 400:
            self._accept_auth()

    def _accept_auth(self) -> None:
        self._open_until = 0.0
        self._set("auth_invalid", False)

    def _reject_auth(self) -> None:
        self._open_until = self._clock() + self._auth_cooldown_s
        self._set("auth_invalid", True)
        if self.on_auth_invalid is not None:
            try:
                self.on_auth_invalid()
            except Exception:
                _LOGGER.exception("dotBlast: dropping the access token failed")

    def _set(self, name: str, active: bool) -> None:
        if getattr(self, name) == active:
            return
        setattr(self, name, active)
        key = ISSUE_IP_BANNED if name == "ip_banned" else ISSUE_HA_AUTH_INVALID
        if active:
            _LOGGER.warning("dotBlast: upstream health fault %s", key)
        if self.on_change is not None:
            try:
                self.on_change(key, active)
            except Exception:
                _LOGGER.exception("dotBlast: reporting %s failed", key)
