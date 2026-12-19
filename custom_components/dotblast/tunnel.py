"""Stdlib WebSocket so the handshake can run without HA."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import ssl
import time
from typing import Any, Callable
from urllib.parse import unquote, urlparse, urlsplit

from . import ha_proxy, ha_ws, tokens, views
from .backoff import reconnect_delay
from .const import (
    COMPONENT_VERSION,
    FRAGMENT_BYTES,
    HEARTBEAT_S,
    LIST_VIEWS_TIMEOUT_S,
    MAX_CONCURRENT_HTTP,
    MAX_CONTROL_BACKLOG_BYTES,
    MAX_PENDING_HTTP,
    MAX_PENDING_REPLIES,
    MAX_QUEUED_VIEWER_BYTES,
    MAX_QUEUED_VIEWER_MESSAGES,
    MAX_REPLY_BYTES,
    MAX_REQUEST_JSON_BYTES,
    MAX_STREAMS,
    MAX_TUNNEL_FRAME_BYTES,
    MAX_VIEWER_WS_MESSAGE_BYTES,
    MISSED_PONGS_LIMIT,
    PROTOCOL,
)
from .frames import (
    CONTROL_STREAM_ID,
    KIND_HTTP_REQUEST,
    KIND_HTTP_RESPONSE,
    KIND_WS_CLOSE,
    KIND_WS_MESSAGE,
    KIND_WS_OPEN,
    decode_frame,
    decode_json,
    encode_frame,
)
from .ha_proxy import Anonymous, Bearer, Refused, UpstreamAuth
from .health import UpstreamHealth
from .repairs import keeps_retrying, relay_reason
from .scope import (
    EMPTY_VIEW_SCOPE,
    REDACTED_RESULT_FIELDS,
    InvalidViewClaim,
    ViewClaim,
    ViewScope,
    is_public_path,
    needs_view,
    parse_view_claim,
    view_allows,
    ws_command_allowed,
)
from .ws_frames import (
    MessageReader,
    OpcodeBinary,
    OpcodeClose,
    OpcodePing,
    OpcodePong,
    OpcodeText,
    encode_frame as encode_ws_frame,
    encode_message,
)

_LOGGER = logging.getLogger(__name__)

MAX_PENDING_REDACTIONS = 16


class _WsStream:

    def __init__(self, socket: ha_ws.HaWebSocket, claims: tokens.TunnelClaims) -> None:
        self.socket = socket
        self.claims = claims
        self.to_upstream: asyncio.Queue[bytes | None] = asyncio.Queue(MAX_QUEUED_VIEWER_MESSAGES)
        self.queued_bytes = 0
        self.tasks: list[asyncio.Task] = []
        self.auth_answered = False
        self.closed = False
        self.last_id = -1
        # Forwarded command id -> the fields to drop from its result's entries.
        self.redacted: dict[int, tuple[str, ...]] = {}


class TunnelClient:

    def __init__(
        self,
        url: str,
        credential: str,
        instance_id: str,
        ha_version: str = "unknown",
        on_frame: Callable[[dict[str, Any]], None] | None = None,
        ha_base_url: str = ha_proxy.DEFAULT_BASE_URL,
        ha_token: Bearer | Anonymous | Callable[[], Bearer | Anonymous] = Anonymous(),
        key_store: "tokens.KeyStore | None" = None,
        link_id: str = "",
        audience: str = "",
        on_welcome: Callable[[], None] | None = None,
        on_refused: Callable[[str], None] | None = None,
        health: UpstreamHealth | None = None,
        heartbeat_s: float = HEARTBEAT_S,
    ) -> None:
        self.url = url
        self.credential = credential
        self.instance_id = instance_id
        self.ha_version = ha_version
        self.on_frame = on_frame
        self.ha_base_url = ha_base_url
        self.welcome: dict[str, Any] | None = None
        self._ha_token = ha_token
        self.on_welcome = on_welcome
        self.on_refused = on_refused
        self.health = health or UpstreamHealth()
        if self.health.probe is None:
            self.health.probe = self._probe_auth
        self._welcomed = False
        self.link_id = link_id
        self._audience: str = audience.strip().rstrip("/")
        if not self._audience:
            # Inverts config_flow's relay_url; never the welcome's address, which the relay controls.
            parts = urlsplit(self.url)
            if parts.scheme == "wss" and parts.netloc:
                self._audience = f"https://{parts.netloc}"
        self.key_store = key_store
        self._heartbeat_s = heartbeat_s
        self._missed_pongs = 0
        self._stop = asyncio.Event()
        self._streams: dict[int, _WsStream] = {}
        # Ids whose ws_open is still being served; a ws_close for one of them
        # lands in _cancelled_opening, and the socket closes once it opens.
        self._opening: set[int] = set()
        self._cancelled_opening: set[int] = set()
        self._http_tasks: set[asyncio.Task] = set()
        self._http_slots = asyncio.Semaphore(MAX_CONCURRENT_HTTP)
        self._listing: asyncio.Task | None = None
        self._view_scopes = views.ViewScopes(self._read_view_scope)
        self._tasks: set[asyncio.Task] = set()
        self._replies: set[asyncio.Task] = set()
        # Held for a whole data message, fragments included. Control frames
        # never take it: they are written between fragments.
        self._write_lock = asyncio.Lock()
        self._writer: asyncio.StreamWriter | None = None

    def stop(self) -> None:
        """Must be called on the event loop."""
        self._stop.set()
        writer = self._writer
        if writer is not None:
            writer.close()

    async def run(self) -> None:
        attempt = 0
        while not self._stop.is_set():
            reason: str | None = None
            self._welcomed = False
            try:
                reason = await self._session()
            except (OSError, asyncio.IncompleteReadError) as err:
                if not self._stop.is_set():
                    _LOGGER.warning("dotBlast: tunnel session ended: %r", err)
            except Exception:
                _LOGGER.exception("dotBlast: tunnel session failed")
            if self._stop.is_set():
                return
            if self._welcomed:
                attempt = 0
            delay = reconnect_delay(reason, attempt)
            attempt += 1
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=delay)
                return
            except TimeoutError:
                continue

    def ha_token(self) -> Bearer | Anonymous:
        token = self._ha_token
        return token() if callable(token) else token

    async def _probe_auth(self) -> int | None:
        auth = self.ha_token()
        if not isinstance(auth, Bearer):
            return None
        return await ha_proxy.probe_auth(auth, base_url=self.ha_base_url)

    def _report(self, callback: Callable[..., None] | None, *reason: str) -> None:
        if callback is None:
            return
        try:
            callback(*reason)
        except Exception:
            _LOGGER.exception(
                "dotBlast: reporting tunnel status %s failed", reason[0] if reason else "welcome"
            )

    async def _session(self) -> str | None:
        parsed = urlparse(self.url)
        if parsed.scheme != "wss" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ConnectionError("the relay URL must use wss:// outside localhost")
        host = parsed.hostname or "localhost"
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/tunnel"
        context: ssl.SSLContext | None = None
        if parsed.scheme == "wss":
            context = await asyncio.get_running_loop().run_in_executor(
                None, _client_ssl_context
            )
        reader, writer = await asyncio.open_connection(host, port, ssl=context)
        self._writer = writer
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        status = await reader.readline()
        if b" 101 " not in status:
            writer.close()
            raise ConnectionError(status.decode(errors="replace").strip())
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
        hello = {
            "type": "hello",
            "protocol": PROTOCOL,
            # The relay sees hello: it gets a key that opens the tunnel only,
            # never the credential that revokes the link (ADR-0010).
            "credential": tunnel_key(self.credential),
            "instance_id": self.instance_id,
            "component_v": COMPONENT_VERSION,
            "ha_v": self.ha_version,
        }
        await self._send_text(writer, hello)
        self._missed_pongs = 0
        self._spawn(self._heartbeat(writer))
        messages = MessageReader(
            reader, max_bytes=MAX_TUNNEL_FRAME_BYTES, on_frame=self._heard_from_relay
        )
        # Nothing below awaits a write: a read loop parked behind a large
        # upload would stop hearing the relay's pongs and drop the tunnel.
        try:
            while not self._stop.is_set():
                message = await messages.read()
                if message is None:
                    return None
                opcode, payload = message
                if opcode == OpcodeClose:
                    return None
                if opcode == OpcodePing:
                    self._send_control(writer, OpcodePong, payload)
                    continue
                if opcode == OpcodePong:
                    continue
                if opcode == OpcodeBinary:
                    await self._on_data_frame(writer, payload)
                    continue
                if len(payload) > MAX_REQUEST_JSON_BYTES:
                    _LOGGER.warning("dotBlast: dropping an oversized control frame from the relay")
                    continue
                text = payload.decode(errors="replace")
                if not text:
                    continue
                frame = json.loads(text)
                if self.on_frame:
                    self.on_frame(frame)
                kind = frame.get("type")
                if kind == "welcome":
                    self.welcome = frame
                    self._welcomed = True
                    self._report(self.on_welcome)
                elif kind == "ping":
                    # The relay counts any inbound byte as the answer, and
                    # only a control frame can pass a message being sent.
                    self._send_control(writer, OpcodePong, b"")
                elif kind == "keys":
                    if self.key_store is not None:
                        self.key_store.invalidate()
                elif kind == "list_views":
                    request_id = frame.get("id")
                    if not isinstance(request_id, str):
                        continue
                    # Each listing opens a WebSocket on Home Assistant: one at a time.
                    if self._listing is not None and not self._listing.done():
                        busy = {"code": "busy"}
                        self._reply_soon(
                            self._send_text(
                                writer,
                                {"type": "reply", "id": request_id, "ok": False, "error": busy},
                            )
                        )
                    else:
                        self._listing = self._spawn(self._answer_list_views(writer, request_id))
                elif kind in ("refuse", "closing"):
                    reason = relay_reason(frame.get("reason"))
                    if not keeps_retrying(reason):
                        self.stop()
                    self._report(self.on_refused, reason)
                    return reason
            return None
        finally:
            self._writer = None
            await self._teardown()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _heard_from_relay(self) -> None:
        self._missed_pongs = 0

    async def _heartbeat(self, writer: asyncio.StreamWriter) -> None:
        """A WebSocket ping, which passes a message being sent and keeps the
        relay's count reset. The relay does not answer it (autoPong off); any
        frame from the relay, its 20s JSON ping included, resets this count.
        """
        while True:
            await asyncio.sleep(self._heartbeat_s)
            if self._missed_pongs >= MISSED_PONGS_LIMIT:
                _LOGGER.info("dotBlast: the relay stopped answering pings, reconnecting")
                writer.transport.abort()
                return
            self._missed_pongs += 1
            self._send_control(writer, OpcodePing, b"")

    async def _answer_list_views(self, writer: asyncio.StreamWriter, request_id: str) -> None:
        reply: dict[str, Any] = {"type": "reply", "id": request_id}
        try:
            dashboards = await asyncio.wait_for(self._list_views(), LIST_VIEWS_TIMEOUT_S)
        except TimeoutError:
            reply.update(ok=False, error={"code": "timeout"})
        except Exception:
            _LOGGER.warning("dotBlast: list_views failed", exc_info=True)
            reply.update(ok=False, error={"code": "failed"})
        else:
            reply.update(ok=True, result={"dashboards": dashboards})
            if len(json.dumps(reply).encode()) > MAX_REPLY_BYTES:
                _LOGGER.warning("dotBlast: the dashboard list is too large to send")
                reply = {"type": "reply", "id": request_id, "ok": False, "error": {"code": "too_large"}}
        try:
            await self._send_text(writer, reply)
        except ConnectionError:
            pass

    async def _list_views(self) -> list[views.Dashboard]:
        socket = await self._open_own_socket()
        try:
            return await views.list_views(socket, on_auth=self.health.record_ws_auth)
        finally:
            await socket.close()

    async def _read_view_scope(self, claim: ViewClaim) -> ViewScope:
        return await asyncio.wait_for(self._view_scope_of(claim), LIST_VIEWS_TIMEOUT_S)

    async def _view_scope_of(self, claim: ViewClaim) -> ViewScope:
        socket = await self._open_own_socket()
        try:
            return await views.view_scope(
                socket, claim, on_auth=self.health.record_ws_auth
            )
        finally:
            await socket.close()

    async def _open_own_socket(self) -> ha_ws.HaWebSocket:
        auth = self._upstream_auth(ha_ws.DEFAULT_WS_PATH)
        if not isinstance(auth, Bearer):
            raise views.ListingError("no usable Home Assistant token")
        try:
            return await self._open_ha_ws(ha_ws.DEFAULT_WS_PATH, None, auth.token)
        except Exception as exc:
            status = _status_of(exc)
            if status is not None:
                self.health.record_http(status, ha_ws.DEFAULT_WS_PATH)
            raise

    async def _camera_on_view(self, claims: tokens.TunnelClaims | None, entity: str) -> bool:
        return entity.startswith("camera.") and entity in (await self._view_scope(claims)).entities

    async def _view_scope(self, claims: tokens.TunnelClaims | None) -> ViewScope:
        """The scope of the token's view's config; empty without a valid claim."""
        if claims is None:
            return EMPTY_VIEW_SCOPE
        try:
            claim = parse_view_claim(claims.view)
        except InvalidViewClaim:
            return EMPTY_VIEW_SCOPE
        return await self._view_scopes.get(claim)

    async def _viewer(self, token: str, path: str) -> tuple[bool, tokens.TunnelClaims | None]:
        if not token:
            return is_public_path(path), None
        try:
            return True, await self._verify_token(token)
        except tokens.TokenError:
            return False, None

    async def _verify_token(self, token: str) -> tokens.TunnelClaims:
        if self.key_store is None:
            raise tokens.TokenError("no_key_store")
        try:
            claims = await self.key_store.async_verify(token)
        except tokens.TokenError:
            raise
        except Exception as exc:
            _LOGGER.warning("dotBlast: verifying a viewer token failed", exc_info=True)
            raise tokens.TokenError("verify_failed") from exc
        if not self._audience or claims.aud != self._audience:
            raise tokens.TokenError("wrong_audience")
        if self.link_id and claims.iid != self.link_id:
            raise tokens.TokenError("wrong_link")
        return claims

    async def _teardown(self) -> None:
        # Cancelled first, so an open in flight cannot register a stream after the sweep.
        for task in list(self._tasks):
            task.cancel()
        while self._streams:
            await self._close_stream(next(iter(self._streams)))

    async def _on_data_frame(self, writer: asyncio.StreamWriter, payload: bytes) -> None:
        frame = decode_frame(payload)
        if frame is None:
            return
        kind, stream_id, body = frame
        if stream_id == CONTROL_STREAM_ID:
            return
        if kind == KIND_HTTP_REQUEST:
            if len(body) > MAX_REQUEST_JSON_BYTES:
                self._reply_soon(self._send_http(writer, stream_id, 400, b'{"error":"bad_request"}'))
                return
            if len(self._http_tasks) >= MAX_PENDING_HTTP:
                self._reply_soon(self._send_http(writer, stream_id, 503, b'{"error":"busy"}'))
                return
            task = self._spawn(self._serve_http(writer, stream_id, body))
            self._http_tasks.add(task)
            task.add_done_callback(self._http_tasks.discard)
        elif kind == KIND_WS_OPEN:
            # Checked before anything awaits: two opens for one id must not both get
            # past it. No ws_close either, it would close the stream holding the id.
            if stream_id in self._streams or stream_id in self._opening:
                _LOGGER.warning("dotBlast: ignoring a second ws_open for stream %s", stream_id)
                return
            if len(body) > MAX_REQUEST_JSON_BYTES:
                self._reply_soon(self._send_ws_close(writer, stream_id, 1009, "message too big"))
                return
            if len(self._streams) + len(self._opening) >= MAX_STREAMS:
                self._reply_soon(self._send_ws_close(writer, stream_id, 1013, "try again later"))
                return
            self._opening.add(stream_id)
            task = self._spawn(self._open_stream(writer, stream_id, body))
            task.add_done_callback(lambda _task: self._opened(stream_id))
        elif kind == KIND_WS_MESSAGE:
            stream = self._streams.get(stream_id)
            if stream is not None:
                await self._queue_upstream(writer, stream_id, stream, body[1:])
        elif kind == KIND_WS_CLOSE:
            await self._close_stream(stream_id)

    def _opened(self, stream_id: int) -> None:
        self._opening.discard(stream_id)
        self._cancelled_opening.discard(stream_id)

    async def _queue_upstream(
        self, writer: asyncio.StreamWriter, stream_id: int, stream: _WsStream, message: bytes
    ) -> None:
        size = len(message)
        if size > MAX_VIEWER_WS_MESSAGE_BYTES:
            code, reason = 1009, "message too big"
        elif stream.to_upstream.full() or stream.queued_bytes + size > MAX_QUEUED_VIEWER_BYTES:
            code, reason = 1008, "viewer too fast"
        else:
            stream.queued_bytes += size
            stream.to_upstream.put_nowait(message)
            # The tunnel read does not yield while frames are buffered: without
            # this, a burst would fill the queue before the pump takes anything.
            await asyncio.sleep(0)
            return
        if self._detach_stream(stream_id, stream) is not None:
            self._spawn(_quietly(self._finish_close(stream, stream_id, writer, True, code, reason)))

    async def _serve_http(
        self, writer: asyncio.StreamWriter, stream_id: int, body: bytes
    ) -> None:
        async with self._http_slots:
            await self._answer_http(writer, stream_id, body)

    async def _answer_http(
        self, writer: asyncio.StreamWriter, stream_id: int, body: bytes
    ) -> None:
        try:
            request = decode_json(body)
        except ValueError:
            await self._send_http(writer, stream_id, 400, b'{"error":"bad_request"}')
            return
        method = str(request.get("method") or "GET")
        path = str(request.get("path") or "/")
        headers = request.get("headers")
        if not isinstance(headers, dict):
            headers = {}
        token = request.get("token")
        allowed, claims = await self._viewer(token if isinstance(token, str) else "", path)
        if not allowed:
            await self._send_http(writer, stream_id, 403, b'{"error":"forbidden"}')
            return
        if claims is None:
            auth: UpstreamAuth = Anonymous()
            scope, view = "view", ""
        else:
            auth = self._upstream_auth(path)
            scope, view = claims.scope, claims.view
        if isinstance(auth, Refused):
            await self._send_http(writer, stream_id, 503, b'{"error":"ha_auth_unavailable"}')
            return
        # The scope lets any camera through; only the token's view's cameras pass.
        entity = _camera_entity(path)
        if entity is not None and not await self._camera_on_view(claims, entity):
            status, response_headers, response_body = ha_proxy.forbidden("camera")
            await self._send_http(writer, stream_id, status, response_body, response_headers)
            return
        status, response_headers, response_body = await ha_proxy.fetch(
            path,
            method,
            headers,
            scope,
            auth,
            view=view,
            base_url=self.ha_base_url,
            on_upstream_answer=self.health.record_http,
        )
        await self._send_http(writer, stream_id, status, response_body, response_headers)

    async def _open_stream(
        self, writer: asyncio.StreamWriter, stream_id: int, body: bytes
    ) -> None:
        try:
            request = decode_json(body)
        except ValueError:
            await self._send_ws_close(writer, stream_id, 1002, "bad request")
            return
        requested = str(request.get("path") or ha_ws.DEFAULT_WS_PATH)
        # Any other path is an unauthenticated upgrade that Home Assistant answers
        # with a 401, counted by its ban.
        if requested.split("?", 1)[0] != ha_ws.DEFAULT_WS_PATH:
            await self._send_ws_close(writer, stream_id, 1008, "forbidden")
            return
        path = ha_ws.DEFAULT_WS_PATH
        headers = request.get("headers")
        if not isinstance(headers, dict):
            headers = {}
        token = request.get("token")
        _, claims = await self._viewer(token if isinstance(token, str) else "", path)
        if claims is None:
            await self._send_ws_close(writer, stream_id, 1008, "forbidden")
            return
        auth = self._upstream_auth(path)
        if not isinstance(auth, Bearer):
            await self._send_ws_close(writer, stream_id, 1011, "upstream auth unavailable")
            return
        try:
            socket = await self._open_ha_ws(path, headers, auth.token)
        except Exception as exc:
            status = _status_of(exc)
            if status is not None:
                self.health.record_http(status, path)
            await self._send_ws_close(writer, stream_id, 1011, "upstream unavailable")
            return
        if stream_id in self._cancelled_opening:
            await socket.close()
            return
        stream = _WsStream(socket, claims)
        self._streams[stream_id] = stream
        stream.tasks.append(self._spawn(self._pump_upstream(writer, stream_id, stream)))
        stream.tasks.append(self._spawn(self._pump_downstream(writer, stream_id, stream)))
        stream.tasks.append(self._spawn(self._expire_stream(writer, stream_id, stream)))

    async def _pump_upstream(
        self, writer: asyncio.StreamWriter, stream_id: int, stream: _WsStream
    ) -> None:
        try:
            while True:
                message = await stream.socket.recv_with_opcode()
                if message is None:
                    break
                data, opcode = message
                if not stream.auth_answered:
                    self._note_ws_auth(stream, data)
                if stream.redacted:
                    data = redact_results(data, stream.redacted)
                await self._send_ws_message(writer, stream_id, data, opcode)
        except (OSError, asyncio.IncompleteReadError):
            pass
        except Exception:
            _LOGGER.warning("dotBlast: stream %s failed, closing it", stream_id, exc_info=True)
        await self._close_stream(stream_id, writer=writer, notify_relay=True, stream=stream)

    async def _pump_downstream(
        self, writer: asyncio.StreamWriter, stream_id: int, stream: _WsStream
    ) -> None:
        while True:
            data = await stream.to_upstream.get()
            if data is None:
                return
            stream.queued_bytes -= len(data)
            _, command_id, forward, judged = judge_ws_message(
                data, stream.claims.scope, stream.claims.view
            )
            if forward is not None and judged is not None:
                if not view_allows(judged, await self._view_scope(stream.claims)):
                    forward = None
            if forward is not None and not _note_forwarded(stream, command_id, forward):
                forward = None
            if forward is None:
                if command_id is None:
                    continue
                # Answered so HA's frontend does not wait on the id forever.
                try:
                    await self._send_ws_message(
                        writer, stream_id, _unauthorized(command_id), OpcodeText
                    )
                except OSError:
                    break
                except Exception:
                    _LOGGER.warning("dotBlast: stream %s failed, closing it", stream_id, exc_info=True)
                    break
                continue
            try:
                await stream.socket.send(forward)
            except OSError:
                break
            except Exception:
                _LOGGER.warning("dotBlast: stream %s failed, closing it", stream_id, exc_info=True)
                break
        await self._close_stream(stream_id, stream=stream)

    async def _expire_stream(
        self, writer: asyncio.StreamWriter, stream_id: int, stream: _WsStream
    ) -> None:
        await asyncio.sleep(max(0.0, stream.claims.exp - time.time()))
        await self._close_stream(
            stream_id, writer=writer, notify_relay=True, code=1008, reason="token expired",
            stream=stream,
        )

    async def _close_stream(
        self,
        stream_id: int,
        writer: asyncio.StreamWriter | None = None,
        notify_relay: bool = False,
        code: int = 1000,
        reason: str = "",
        stream: _WsStream | None = None,
    ) -> None:
        """Without `stream`, closes whatever holds the id: the relay's own close.
        A stream's task passes its stream, so it never closes another under the same id.
        """
        detached = self._detach_stream(stream_id, stream)
        if detached is not None:
            await self._finish_close(detached, stream_id, writer, notify_relay, code, reason)

    def _detach_stream(self, stream_id: int, stream: _WsStream | None) -> _WsStream | None:
        """The synchronous half of a close; None when there is nothing left to close."""
        if stream is None:
            if stream_id in self._opening:
                self._cancelled_opening.add(stream_id)
            stream = self._streams.pop(stream_id, None)
        elif self._streams.get(stream_id) is stream:
            del self._streams[stream_id]
        if stream is None or stream.closed:
            return None
        stream.closed = True
        current = asyncio.current_task()
        for task in stream.tasks:
            if task is not current:
                task.cancel()
        with contextlib.suppress(asyncio.QueueFull):
            stream.to_upstream.put_nowait(None)
        return stream

    async def _finish_close(
        self,
        stream: _WsStream,
        stream_id: int,
        writer: asyncio.StreamWriter | None,
        notify_relay: bool,
        code: int,
        reason: str,
    ) -> None:
        try:
            await stream.socket.close()
        except Exception:
            pass
        if notify_relay and writer is not None:
            await self._send_ws_close(writer, stream_id, code, reason)

    def _upstream_auth(self, path: str) -> UpstreamAuth:
        if not self.health.allow_upstream(path):
            return Refused()
        auth = self.ha_token()
        if isinstance(auth, Anonymous) and not is_public_path(path):
            return Refused()
        return auth

    def _note_ws_auth(self, stream: _WsStream, data: bytes) -> None:
        message = ha_ws.json_object_or_none(data)
        kind = message.get("type") if message else None
        if kind == "auth_ok":
            stream.auth_answered = True
            self.health.record_ws_auth(True)
        elif kind == "auth_invalid":
            stream.auth_answered = True
            self.health.record_ws_auth(False)

    async def _open_ha_ws(
        self, path: str, headers: dict[str, Any] | None, token: str
    ) -> ha_ws.HaWebSocket:
        parsed = urlparse(self.ha_base_url)
        context = await asyncio.to_thread(ha_proxy.upstream_ssl_context, self.ha_base_url)
        return await ha_ws.open_ws(
            path,
            headers,
            token,
            host=parsed.hostname or ha_proxy.HA_HOST,
            port=parsed.port or ha_proxy.HA_PORT,
            ssl_context=context,
        )

    def _spawn(self, coro: Any) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _reply_soon(self, send: Any) -> None:
        """Sends a refusal from its own task, so the read loop never waits on the line."""
        if len(self._replies) >= MAX_PENDING_REPLIES:
            send.close()
            return
        task = self._spawn(_quietly(send))
        self._replies.add(task)
        task.add_done_callback(self._replies.discard)

    def _send_control(self, writer: asyncio.StreamWriter, opcode: int, payload: bytes) -> None:
        """Written at once, between two fragments if a message is going out."""
        if writer.transport.get_write_buffer_size() >= MAX_CONTROL_BACKLOG_BYTES:
            return
        try:
            writer.write(encode_ws_frame(opcode, payload))
        except Exception:
            _LOGGER.debug("dotBlast: control frame not sent", exc_info=True)

    async def _send_frame(
        self, writer: asyncio.StreamWriter, opcode: int, payload: bytes
    ) -> None:
        # Shielded: a message cut off between its fragments would leave the
        # relay unable to read anything after it.
        sending = asyncio.ensure_future(self._write_message(writer, opcode, payload))
        sending.add_done_callback(_consume_error)
        await asyncio.shield(sending)

    async def _write_message(
        self, writer: asyncio.StreamWriter, opcode: int, payload: bytes
    ) -> None:
        async with self._write_lock:
            for frame in encode_message(opcode, payload, FRAGMENT_BYTES):
                writer.write(frame)
                await writer.drain()

    async def _send_text(self, writer: asyncio.StreamWriter, message: dict[str, Any]) -> None:
        await self._send_frame(writer, OpcodeText, json.dumps(message).encode())

    async def _send_data(
        self, writer: asyncio.StreamWriter, kind: int, stream_id: int, payload: bytes
    ) -> None:
        await self._send_frame(writer, OpcodeBinary, encode_frame(kind, stream_id, payload))

    async def _send_ws_message(
        self, writer: asyncio.StreamWriter, stream_id: int, data: bytes, opcode: int
    ) -> None:
        await self._send_data(writer, KIND_WS_MESSAGE, stream_id, bytes([opcode]) + data)

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        stream_id: int,
        status: int,
        body: bytes,
        headers: dict[str, str] | None = None,
    ) -> None:
        frame = {
            "status": status,
            "headers": headers or {},
            "body_b64": base64.b64encode(body).decode(),
        }
        await self._send_data(writer, KIND_HTTP_RESPONSE, stream_id, json.dumps(frame).encode())

    async def _send_ws_close(
        self, writer: asyncio.StreamWriter, stream_id: int, code: int = 1000, reason: str = ""
    ) -> None:
        frame = {"code": code, "reason": reason}
        await self._send_data(writer, KIND_WS_CLOSE, stream_id, json.dumps(frame).encode())


def tunnel_key(credential: str) -> str:
    """The Tunnel Key the hello carries: HMAC-SHA256 of a fixed label under
    the Instance Credential, unpadded base64url (43 chars).
    """
    digest = hmac.new(credential.encode(), b"dotblast-tunnel-v1", hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


async def _quietly(send: Any) -> None:
    with contextlib.suppress(ConnectionError):
        await send


def _consume_error(task: asyncio.Future) -> None:
    if not task.cancelled():
        task.exception()


def _client_ssl_context() -> ssl.SSLContext:
    try:
        from homeassistant.util.ssl import client_context
    except ImportError:
        return ssl.create_default_context()
    return client_context()


_CAMERA_PROXY = "/api/camera_proxy"


def _camera_entity(path: str) -> str | None:
    """The entity a camera snapshot path names, decoded once as Home
    Assistant's router does: "" when it names none, None for any other path.
    """
    bare = re.split(r"[?#]", path, maxsplit=1)[0]
    if bare == _CAMERA_PROXY:
        return ""
    if not bare.startswith(f"{_CAMERA_PROXY}/"):
        return None
    return unquote(bare[len(_CAMERA_PROXY) + 1 :])


def _status_of(exc: Exception) -> int | None:
    parts = str(exc).split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
        return int(parts[1])
    return None


def judge_ws_message(
    data: bytes, scope: str, view: str
) -> tuple[bool, int | None, bytes | None, dict | None]:
    """
    Returns (True, id, payload, judged) to forward `payload`, (False, id,
    None, None) to refuse it with an error result for command `id`, and
    (False, None, None, None) to drop it: it carries no integer id to answer.
    `id` is None when the message has no integer one. Fails closed: only a
    JSON object passing scope.ws_command_allowed under the token's `scope` and
    `view` is forwarded. `judged` is the command when scope.needs_view names
    it: the caller forwards it only if scope.view_allows it under the token's
    view, and refuses it with `id` otherwise.

    Home Assistant runs each element of a JSON array as its own command
    (websocket_api/http.py), so an array would carry commands past a check
    that only looks at the top level.

    `payload` is the judged object serialised again, never the viewer's
    bytes: Home Assistant parses with another JSON parser (orjson), and it
    must read exactly what was judged. An object that has no strict JSON form
    (NaN, a lone surrogate) is dropped.
    """
    try:
        message = json.loads(data.decode("utf-8"))
    except ValueError:
        return False, None, None, None
    if not isinstance(message, dict):
        return False, None, None, None
    command_id = message.get("id")
    if type(command_id) is not int:
        command_id = None
    if ws_command_allowed(message, scope, view):
        try:
            payload = json.dumps(
                message, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode()
        except ValueError:
            return False, None, None, None
        return True, command_id, payload, message if needs_view(message) else None
    return False, command_id, None, None


def _note_forwarded(stream: _WsStream, command_id: int | None, forward: bytes) -> bool:
    """
    False refuses `forward`. Each forwarded id must exceed the last, as Home
    Assistant requires, so a result carrying a pending id can only be that
    command's: the viewer picks the ids. A command whose result is redacted
    needs an integer id and is noted before it is forwarded, so its result
    cannot arrive first.
    """
    if command_id is not None:
        if command_id <= stream.last_id:
            return False
        stream.last_id = command_id
    fields = REDACTED_RESULT_FIELDS.get(json.loads(forward)["type"])
    if fields is None:
        return True
    if command_id is None or len(stream.redacted) >= MAX_PENDING_REDACTIONS:
        return False
    stream.redacted[command_id] = fields
    return True


def redact_results(data: bytes, pending: dict[int, tuple[str, ...]]) -> bytes:
    """
    `data` with the fields `pending` names for a command id dropped from each
    entry of that command's result; the id is then no longer pending. Home
    Assistant may coalesce messages into a JSON array. Fails closed: a pending
    result that is not a list of objects is replaced by an empty list.
    """
    try:
        message = json.loads(data.decode("utf-8"))
    except ValueError:
        return data
    changed = False
    for item in message if isinstance(message, list) else [message]:
        if not isinstance(item, dict) or item.get("type") != "result":
            continue
        command_id = item.get("id")
        if type(command_id) is not int or command_id not in pending:
            continue
        fields = pending.pop(command_id)
        changed = True
        if "result" not in item:
            continue
        result = item["result"]
        if not isinstance(result, list) or not all(isinstance(entry, dict) for entry in result):
            item["result"] = []
            continue
        for entry in result:
            for field in fields:
                entry.pop(field, None)
    if not changed:
        return data
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode()


def _unauthorized(command_id: int) -> bytes:
    return json.dumps(
        {
            "id": command_id,
            "type": "result",
            "success": False,
            "error": {"code": "unauthorized", "message": "Not allowed for this dotBlast widget"},
        }
    ).encode()
