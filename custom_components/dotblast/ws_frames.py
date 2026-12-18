"""RFC 6455 framing, stdlib only.

The component must import and run without Home Assistant, and Home Assistant
ships no WebSocket client, so the handful of frames we need are encoded by
hand: client to server frames are masked, server to client frames are not.
"""

from __future__ import annotations

import asyncio
import os
import struct
from typing import Callable, Iterator

OpcodeContinuation = 0x0
OpcodeText = 0x1
OpcodeBinary = 0x2
OpcodeClose = 0x8
OpcodePing = 0x9
OpcodePong = 0xA

# A viewer must not be able to make the component allocate without bound.
MAX_FRAME_BYTES = 32 * 1024 * 1024


def _xor_mask(payload: bytes, key: bytes) -> bytes:
    # One big-integer XOR: a per-byte loop holds Home Assistant's event loop
    # for over a second on a 30 MiB frame.
    size = len(payload)
    if not size:
        return b""
    keystream = (key * (size // 4 + 1))[:size]
    masked = int.from_bytes(payload, "big") ^ int.from_bytes(keystream, "big")
    return masked.to_bytes(size, "big")


def mask_payload(payload: bytes) -> tuple[bytes, bytes]:
    """Return (key, masked payload) with a fresh random mask."""
    key = os.urandom(4)
    return key, _xor_mask(payload, key)


def encode_frame(opcode: int, payload: bytes, *, fin: bool = True, mask: bool = True) -> bytes:
    """Encode one frame.

    Client frames are masked (RFC 6455 5.3); server frames are not, so the
    mask bit is only set when the caller asks for it.
    """
    first = (0x80 if fin else 0x00) | opcode
    size = len(payload)
    if size < 126:
        header = struct.pack("!BB", first, (0x80 if mask else 0x00) | size)
    elif size < 65536:
        header = struct.pack("!BBH", first, (0x80 if mask else 0x00) | 126, size)
    else:
        header = struct.pack("!BBQ", first, (0x80 if mask else 0x00) | 127, size)
    if not mask:
        return header + payload
    key, masked = mask_payload(payload)
    return header + key + masked


async def read_frame(
    reader: asyncio.StreamReader, *, max_bytes: int = MAX_FRAME_BYTES
) -> tuple[bool, int, bytes] | None:
    """Read one frame as (fin, opcode, payload). None when the peer closed.

    Raises ValueError for a payload over `max_bytes`, before reading it.
    """
    try:
        head = await reader.readexactly(2)
        fin = bool(head[0] & 0x80)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        size = head[1] & 0x7F
        if size == 126:
            size = struct.unpack("!H", await reader.readexactly(2))[0]
        elif size == 127:
            size = struct.unpack("!Q", await reader.readexactly(8))[0]
        if size > max_bytes:
            raise ValueError("websocket frame too large")
        key = await reader.readexactly(4) if masked else b""
        raw = await reader.readexactly(size)
    except (asyncio.IncompleteReadError, ConnectionResetError):
        return None
    if masked:
        raw = _xor_mask(raw, key)
    return fin, opcode, raw


async def read_message(
    reader: asyncio.StreamReader, *, max_bytes: int = MAX_FRAME_BYTES
) -> tuple[int, bytes] | None:
    """Read one message as (opcode, payload).

    Data messages come back whole, fragments are reassembled. Control frames
    are handed to the caller so it can answer pings. None means closed.
    Raises ValueError once the message, fragments together, passes `max_bytes`.
    """
    chunks: list[bytes] = []
    size = 0
    opcode = 0
    while True:
        frame = await read_frame(reader, max_bytes=max_bytes - size)
        if frame is None:
            return None
        fin, frame_opcode, payload = frame
        if frame_opcode in (OpcodeClose, OpcodePing, OpcodePong):
            return frame_opcode, payload
        if frame_opcode != OpcodeContinuation:
            opcode = frame_opcode
        chunks.append(payload)
        size += len(payload)
        if fin:
            return opcode, b"".join(chunks)


class MessageReader:
    """Reads whole messages from one socket, keeping a fragmented message
    across the control frames RFC 6455 5.4 lets a peer put between its
    fragments.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        *,
        max_bytes: int = MAX_FRAME_BYTES,
        on_frame: Callable[[], None] | None = None,
    ) -> None:
        """`on_frame` runs after every frame read, fragments and control frames included."""
        self._reader = reader
        self._max_bytes = max_bytes
        self._on_frame = on_frame
        self._chunks: list[bytes] = []
        self._size = 0
        self._opcode = 0

    async def read(self) -> tuple[int, bytes] | None:
        """The next control frame or whole data message as (opcode, payload).

        None when the peer closed. Raises ValueError once a message, fragments
        together, passes `max_bytes`.
        """
        while True:
            frame = await read_frame(self._reader, max_bytes=self._max_bytes - self._size)
            if frame is None:
                return None
            if self._on_frame is not None:
                self._on_frame()
            fin, opcode, payload = frame
            if opcode in (OpcodeClose, OpcodePing, OpcodePong):
                return opcode, payload
            if opcode != OpcodeContinuation:
                self._opcode = opcode
            self._chunks.append(payload)
            self._size += len(payload)
            if fin:
                message = (self._opcode, b"".join(self._chunks))
                self._chunks, self._size, self._opcode = [], 0, 0
                return message


def encode_message(opcode: int, payload: bytes, fragment_bytes: int) -> Iterator[bytes]:
    """One data message as masked frames of at most `fragment_bytes` payload
    each, encoded as they are taken.
    """
    if len(payload) <= fragment_bytes:
        yield encode_frame(opcode, payload)
        return
    for start in range(0, len(payload), fragment_bytes):
        end = start + fragment_bytes
        yield encode_frame(
            opcode if start == 0 else OpcodeContinuation,
            payload[start:end],
            fin=end >= len(payload),
        )
