from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import Any

from .const import USER_AGENT


@dataclass(frozen=True)
class TunnelClaims:

    aud: str
    iid: str
    wid: str
    did: str
    view: str
    vk: str
    vid: str
    scope: str
    exp: int
    jti: str


class TokenError(Exception):
    pass


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def decode_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("malformed")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except ValueError as exc:
        raise TokenError("malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("malformed")
    return header, claims


def verify_token(token: str, public_pem: str) -> TunnelClaims:
    header, claims = decode_unverified(token)
    parts = token.split(".")
    if header.get("alg") != "EdDSA":
        raise TokenError("bad_alg")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - the manifest requires it
        raise TokenError("no_verifier") from exc
    try:
        loaded = serialization.load_pem_public_key(public_pem.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise TokenError("not_ed25519")
        loaded.verify(_b64url_decode(parts[2]), f"{parts[0]}.{parts[1]}".encode("ascii"))
    except InvalidSignature as exc:
        raise TokenError("bad_signature") from exc
    except TokenError:
        raise
    except Exception as exc:
        raise TokenError("bad_signature") from exc
    if not isinstance(claims.get("exp"), (int, float)):
        raise TokenError("malformed")
    if float(claims["exp"]) * 1000 <= time.time() * 1000:
        raise TokenError("expired")
    scope = claims.get("scope")
    if scope not in ("view", "control"):
        raise TokenError("bad_scope")
    return TunnelClaims(
        aud=str(claims.get("aud") or ""),
        iid=str(claims.get("iid") or ""),
        wid=str(claims.get("wid") or ""),
        did=str(claims.get("did") or ""),
        view=str(claims.get("view") or ""),
        vk=str(claims.get("vk") or ""),
        vid=str(claims.get("vid") or ""),
        scope=scope,
        exp=int(claims["exp"]),
        jti=str(claims.get("jti") or ""),
    )


class KeyStore:

    def __init__(
        self,
        keys_url: str,
        timeout: float = 10.0,
        ttl: float = 300.0,
        failure_ttl: float = 30.0,
        min_refetch: float = 30.0,
    ) -> None:
        self.keys_url = keys_url
        self.timeout = timeout
        self.ttl = ttl
        self.failure_ttl = failure_ttl
        self.min_refetch = min_refetch
        self._keys: dict[str, str] = {}
        self._fetched_at = 0.0
        self._failed_at = 0.0
        self._stale = False
        self._lock = threading.Lock()

    def _ensure_keys(self) -> None:
        with self._lock:
            age = time.time() - self._fetched_at
            fresh = bool(self._keys) and age <= self.ttl
            if fresh and not (self._stale and age >= self.min_refetch):
                return
            if self._failed_at and (time.time() - self._failed_at) <= self.failure_ttl:
                if fresh:
                    return
                raise TokenError("key_set_unavailable")
            try:
                self._fetch()
            except Exception:
                self._failed_at = time.time()
                if fresh:
                    return
                raise

    def _fetch(self) -> None:
        parts = urlsplit(self.keys_url)
        if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")
        ):
            raise TokenError("keys_url must be https")
        request = urllib.request.Request(self.keys_url, headers={"accept": "application/json", "user-agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
        keys = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list):
            raise TokenError("bad_key_set")
        fetched: dict[str, str] = {}
        for entry in keys:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            pem = entry.get("publicPem")
            if isinstance(kid, str) and isinstance(pem, str):
                fetched[kid] = pem
        self._keys = fetched
        self._fetched_at = time.time()
        self._stale = False

    def invalidate(self) -> None:
        self._stale = True

    async def async_verify(self, token: str) -> TunnelClaims:
        return await asyncio.to_thread(self.verify_blocking, token)

    def public_pem(self, kid: str) -> str:
        self._ensure_keys()
        pem = self._keys.get(kid)
        if pem is None:
            self.invalidate()
            self._ensure_keys()
            pem = self._keys.get(kid)
        if pem is None:
            raise TokenError("unknown_kid")
        return pem

    def verify_blocking(self, token: str) -> TunnelClaims:
        """Raises TokenError when the token is malformed, names an unknown kid,
        fails verify_token, or the key set is unavailable inside
        `failure_ttl`.
        """
        header, _ = decode_unverified(token)
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise TokenError("malformed")
        return verify_token(token, self.public_pem(kid))
