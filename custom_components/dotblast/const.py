import json
from pathlib import Path

DOMAIN = "dotblast"
PROTOCOL = 1
HEARTBEAT_S = 20
MISSED_PONGS_LIMIT = 2
# A large message goes out in fragments, so a ping or pong can pass between
# them instead of waiting behind the whole message on a slow uplink.
FRAGMENT_BYTES = 64 * 1024
# Past this much unsent on the tunnel, the relay is not reading: a ping or
# pong would only add to the backlog.
MAX_CONTROL_BACKLOG_BYTES = 1024 * 1024
# Refusals the read loop has handed off while the line is busy; past it they
# are dropped and the relay's own timeout answers the viewer.
MAX_PENDING_REPLIES = 256
# Under the API's 5 s wait (HA_COMPONENT_REQUEST_TIMEOUT_MS).
LIST_VIEWS_TIMEOUT_S = 4.0
# manifest.json is the one place the version lives: the release workflow
# bumps it there, and the API compares this against min_component_v when the
# relay asks it to open the tunnel.
COMPONENT_VERSION: str = json.loads(
    (Path(__file__).parent / "manifest.json").read_text(encoding="utf-8")
)["version"]
# Every call to the dotBlast API sends this: Cloudflare's browser integrity
# check refuses Python-urllib's default agent with 403 (error 1010).
USER_AGENT = f"dotBlast-HA/{COMPONENT_VERSION} (+https://github.com/dotBlast/dotblast-homeassistant)"

# What the relay can make the component hold is bounded here: the relay is
# outside the component's trust (ADR-0010).
#
# Home Assistant's websocket_api closes the socket on a bigger message
# (aiohttp's default max_msg_size), so a cap here refuses nothing it would take.
# It is also the relay's viewer cap (VIEWER_MAX_PAYLOAD_BYTES).
MAX_VIEWER_WS_MESSAGE_BYTES = 4 * 1024 * 1024
# The largest frame the relay sends is one viewer message plus the data header.
MAX_TUNNEL_FRAME_BYTES = MAX_VIEWER_WS_MESSAGE_BYTES + 64 * 1024
# Control frames, http_request and ws_open: parsed on Home Assistant's event loop.
MAX_REQUEST_JSON_BYTES = 64 * 1024
MAX_REPLY_BYTES = 1024 * 1024
MAX_QUEUED_VIEWER_MESSAGES = 64
MAX_QUEUED_VIEWER_BYTES = 2 * MAX_VIEWER_WS_MESSAGE_BYTES
# Both stay under the relay's frame cap once framed, base64 included for a body.
MAX_UPSTREAM_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_STREAMS = 32
MAX_CONCURRENT_HTTP = 16
# The relay's own per-tunnel stream cap (HA_RATE_LIMITS.concurrentStreams), so
# an honest relay never meets this one.
MAX_PENDING_HTTP = 128
