"""Data plane framing for the tunnel.

    [1 byte kind][4 bytes stream id, big endian][payload]

The control channel stays on text frames; these frames travel as the payload
of binary WebSocket frames. The relay allocates the stream ids and they are
unique per tunnel. CONTROL_STREAM_ID is the control channel and never carries data.
"""

from __future__ import annotations

import json
import struct
from typing import Any

KIND_HTTP_REQUEST = 0x01
KIND_HTTP_RESPONSE = 0x02
KIND_WS_OPEN = 0x03
KIND_WS_MESSAGE = 0x04
KIND_WS_CLOSE = 0x05

HEADER_BYTES = 5
CONTROL_STREAM_ID = 0
MAX_STREAM_ID = 0xFFFFFFFF


def encode_frame(kind: int, stream_id: int, payload: bytes) -> bytes:
    """Encode a data plane frame."""
    if not 0 <= kind <= 0xFF:
        raise ValueError("kind must fit in one byte")
    if not CONTROL_STREAM_ID < stream_id <= MAX_STREAM_ID:
        raise ValueError(f"stream id {stream_id} is not a data stream")
    return struct.pack("!BI", kind, stream_id) + payload


def decode_frame(data: bytes) -> tuple[int, int, bytes] | None:
    """Decode a data plane frame as (kind, stream id, payload).

    None when the buffer is too short to hold a header.
    """
    if len(data) < HEADER_BYTES:
        return None
    kind = data[0]
    stream_id = struct.unpack("!I", data[1:HEADER_BYTES])[0]
    return kind, stream_id, data[HEADER_BYTES:]


def encode_json(kind: int, stream_id: int, value: Any) -> bytes:
    """Encode a data plane frame carrying a JSON object."""
    return encode_frame(kind, stream_id, json.dumps(value).encode())


def decode_json(payload: bytes) -> dict[str, Any]:
    """Decode a JSON object payload. Raises ValueError on anything else."""
    value = json.loads(payload.decode())
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value
