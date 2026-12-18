from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
from typing import Any, Mapping

from .const import MAX_UPSTREAM_MESSAGE_BYTES
from .ha_proxy import HA_HOST, HA_PORT
from .scope import strip_viewer_headers
from .ws_frames import (
    OpcodeBinary,
    OpcodeClose,
    OpcodePing,
    OpcodePong,
    OpcodeText,
    encode_frame,
    read_message,
)

DEFAULT_WS_PATH = "/api/websocket"


def json_object_or_none(payload: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(payload.decode())
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


class HaWebSocket:

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        access_token: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._access_token = access_token
        self._closed = False
        self.close_code: int | None = None
        self.close_reason: str = ""

    async def recv(self) -> bytes | None:
        """None when the socket closed. Raises ValueError past MAX_UPSTREAM_MESSAGE_BYTES."""
        while True:
            message = await read_message(self._reader, max_bytes=MAX_UPSTREAM_MESSAGE_BYTES)
            if message is None:
                await self.close()
                return None
            opcode, payload = message
            if opcode == OpcodeClose:
                self._note_close(payload)
                await self.close()
                return None
            if opcode == OpcodePing:
                await self._write(OpcodePong, payload)
                continue
            if opcode == OpcodePong:
                continue
            return payload

    async def recv_with_opcode(self) -> tuple[bytes, int] | None:
        """None when the socket closed. Raises ValueError past MAX_UPSTREAM_MESSAGE_BYTES."""
        while True:
            message = await read_message(self._reader, max_bytes=MAX_UPSTREAM_MESSAGE_BYTES)
            if message is None:
                await self.close()
                return None
            opcode, payload = message
            if opcode == OpcodeClose:
                self._note_close(payload)
                await self.close()
                return None
            if opcode == OpcodePing:
                await self._write(OpcodePong, payload)
                continue
            if opcode == OpcodePong:
                continue
            return payload, opcode

    async def send(self, data: bytes) -> None:
        message = json_object_or_none(data)
        if message is not None and message.get("type") == "auth":
            return
        await self._write(OpcodeText if message is not None else OpcodeBinary, data)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        transport = self._writer.transport
        if transport.get_write_buffer_size():
            # Home Assistant is not reading: a close frame would wait behind the backlog.
            transport.abort()
            return
        try:
            await self._write(OpcodeClose, b"")
        except Exception:
            pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass

    async def authenticate(self) -> None:
        message = await self.recv()
        if message is None:
            raise ConnectionError("home assistant closed the socket during the handshake")
        data = json_object_or_none(message)
        if data is None or data.get("type") != "auth_required":
            return
        auth = json.dumps({"type": "auth", "access_token": self._access_token}).encode()
        await self._write(OpcodeText, auth)

    async def _write(self, opcode: int, payload: bytes) -> None:
        self._writer.write(encode_frame(opcode, payload))
        await self._writer.drain()

    def _note_close(self, payload: bytes) -> None:
        if len(payload) >= 2:
            self.close_code = int.from_bytes(payload[:2], "big")
            self.close_reason = payload[2:].decode(errors="replace")


async def open_ws(
    path: str,
    headers: Mapping[str, str] | None,
    access_token: str,
    host: str = HA_HOST,
    port: int = HA_PORT,
    ssl_context: ssl.SSLContext | None = None,
) -> HaWebSocket:
    """`ssl_context` is ha_proxy.upstream_ssl_context's for Home Assistant's address."""
    reader, writer = await asyncio.open_connection(host, port, ssl=ssl_context)
    key = base64.b64encode(os.urandom(16)).decode()
    authority = f"[{host}]" if ":" in host else host
    lines = [
        f"GET {path or DEFAULT_WS_PATH} HTTP/1.1",
        f"Host: {authority}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    for name, value in strip_viewer_headers(dict(headers or {})).items():
        lines.append(f"{name}: {value}")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
    await writer.drain()
    status = await reader.readline()
    if b" 101 " not in status:
        writer.close()
        raise ConnectionError(status.decode(errors="replace").strip())
    while True:
        line = await reader.readline()
        if line in (b"\r\n", b"\n", b""):
            break
    socket = HaWebSocket(reader, writer, access_token)
    await socket.authenticate()
    return socket
