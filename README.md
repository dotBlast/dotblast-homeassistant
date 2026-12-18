# dotBlast for Home Assistant

Custom integration, domain `dotblast`: the link config flow, the outbound
tunnel, the dotBlast Home Assistant user and the repair issues. The full
design is in `docs/integrations/HOME_ASSISTANT.md`.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=apps/ha-component python3 -m unittest discover -s apps/ha-component/tests
```

Run that from the repo root. HA itself is not required: `tests/ha_stubs.py`
stands in for the Home Assistant APIs the component calls, with the
signatures copied from HA core. A live hold against `apps/relay` needs a
seeded link (`HA_SEEDED_LINKS`, hashed from the Tunnel Key) and a config entry.

## Versions

- `custom_components/dotblast/manifest.json` `version` is the only copy of
  the component version; the tunnel's `hello` sends it as `component_v`.
- `hacs.json` `homeassistant` is the oldest supported Home Assistant: current
  stable plus the previous 5 monthly releases. Raise it, and
  `MIN_HOMEASSISTANT` in `tests/test_manifest.py`, with each HA monthly
  release.
- `strings.json` and `translations/en.json` are the same file; a test keeps
  them equal.

## The tunnel

One WebSocket from the component to the relay. The control channel is JSON on
text frames (hello, welcome/refuse, ping/pong, keys, closing, and the relay's
`list_views` request with the component's `reply`). The data plane is binary
frames, and the relay forwards what a viewer asked for:

```
[1 byte kind][4 bytes stream id, big endian][payload]
```

| Kind | Frame | Payload |
|---|---|---|
| `0x01` | http_request | `{ method, path, headers, body_b64?, token? }` |
| `0x02` | http_response | `{ status, headers, body_b64 }` |
| `0x03` | ws_open | `{ path, headers, token }` |
| `0x04` | ws_message | 1 byte WebSocket opcode, then the raw message bytes |
| `0x05` | ws_close | `{ code?, reason? }` |

Stream ids are allocated by the relay and are unique per tunnel. Stream 0 is
the control channel and never carries data.

The component proxies both kinds to this Home Assistant's own listener:
`server_port` and TLS as its `http` integration set them up, on loopback
whenever `server_host` allows (`ha_proxy.home_assistant_base_url`). It is the last hop, so it
is the final authority on scope: the allowlist in `scope.py` is applied
before anything leaves the box, and a refused request never reaches Home
Assistant. The viewer's own credentials (authorization, cookie, forwarding
headers) are dropped and the component's Home Assistant access token is
substituted upstream, so the relay never holds an HA credential.

The scope of a request is the scope of the viewer's own Tunnel Token; the
handshake grants none. A request without a token reaches only Home
Assistant's public paths (`PUBLIC_PREFIXES`), and carries no Home Assistant
token either. The component verifies the token itself against the API's
public keys, so a compromised relay cannot widen a viewer's scope:

- HTTP is GET only, in every scope, on the allowlist plus the token's own
  `/<dashboard>/<view>` (two slug segments, never one of Home Assistant's own
  routes). A control token writes over the WebSocket only (`call_service`).
  `/api/camera_proxy/<entity>` passes only for a camera named in the token's
  view (`views.py`); a strategy view shows none.
- A relayed WebSocket message passes only as a JSON object whose `type` is on
  the allowlist: Home Assistant runs each element of a JSON array as a
  command, so arrays and untyped messages are dropped. `lovelace/config` must
  name the token's dashboard (a null `url_path` is `lovelace`).
  `call_service` needs a string `domain` and `service` on neither host-level
  denylist in `scope.py`. What passes is re-serialised before it is sent, so
  Home Assistant parses exactly what was judged. A refused
  command with an id is answered `{id, type: "result", success: false,
  error: {code: "unauthorized"}}`.
- `ws_open` opens only `/api/websocket`. The component authenticates each
  proxied socket itself; the viewer's own `auth` message is dropped. The
  socket closes (1008, `token expired`) when the token that opened it
  expires.

The component sends a WebSocket-level ping every 20 s and drops the session
when two pass with no frame at all from the relay, then reconnects on the
backoff below. Large messages go out in 64 KiB fragments so pings and pongs
pass between them.

`repairs.py` is the one table of relay reasons: `superseded`,
`update_required` and `rekey_required` stop the tunnel (`rekey_required`
also starts reauth, the relink); `revoked` stops it only once
`POST /api/ha/link/status` confirms it, else it retries as `unknown`;
`trial_ended` and `over_limit` retry every 5 minutes; anything else
(`kicked`, `busy`, `unknown`, a reason this version does not know, or one
that is not `[a-z_]{1,32}`) reconnects on the jittered backoff. `kicked` and
`busy` raise no repair issue. Every reconnect waits, and the backoff only
resets after a `welcome`. A `keys` frame only marks the cached
signing keys stale; they are refetched from the API.

`health.py` watches the real upstream answers. A WebSocket `auth_invalid`,
or an HTTP 401 that a probe of `GET /api/` confirms, pauses auth-carrying
requests for 5 minutes; a run of 403s that includes a public path reads as
the component's own address being banned. Both raise a repair issue that
names that address. The repair-issue table,
the user lifecycle and the size and concurrency limits (`const.py`) are in
`docs/integrations/HOME_ASSISTANT.md`.
