"""Authentication and authorisation primitives.

Passwords are scrypt-hashed, sessions are short-lived HS256 tokens with a
refresh grant, and every privileged route ranks the caller's role. Nothing here
depends on a hosted identity provider.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from collections import deque
from typing import Iterable


class ApiError(Exception):
    """An error the HTTP layer can render without leaking a traceback."""

    def __init__(self, status: int, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


ROLES: dict[str, int] = {"user": 1, "admin": 2, "superadmin": 3}
ROLE_LABELS = {1: "User", 2: "Admin", 3: "Super Admin"}


def can(actor_role: str, required: str) -> bool:
    return ROLES.get(actor_role, 0) >= ROLES.get(required, 99)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# scrypt at n=2^14, r=8, p=1 needs ~16 MB; the explicit maxmem keeps older
# OpenSSL builds from rejecting a legitimate login.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
MIN_PASSWORD_LENGTH = 10


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64e(salt)}${_b64e(derived)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, expected = stored.split("$")
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_b64d(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=32,
            maxmem=_SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(derived, _b64d(expected))
    except (ValueError, TypeError):
        return False


def sign_token(claims: dict, secret: str, ttl_seconds: int = 3600) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = dict(claims)
    payload.setdefault("iat", now)
    payload["exp"] = now + int(ttl_seconds)
    payload["jti"] = os.urandom(9).hex()
    segments = [
        _b64e(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")),
        _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")),
    ]
    signing_input = ".".join(segments).encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    segments.append(_b64e(signature))
    return ".".join(segments)


def verify_token(token: str, secret: str) -> dict:
    if not isinstance(token, str) or token.count(".") != 2:
        raise ApiError(401, "Malformed session token. Sign in again.", "token_malformed")
    header_b64, payload_b64, signature_b64 = token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        supplied = _b64d(signature_b64)
    except ValueError as exc:
        raise ApiError(401, "Malformed session token. Sign in again.", "token_malformed") from exc
    if not hmac.compare_digest(expected, supplied):
        raise ApiError(401, "Session token signature is invalid. Sign in again.", "token_invalid")
    try:
        header = json.loads(_b64d(header_b64))
        payload = json.loads(_b64d(payload_b64))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(401, "Malformed session token. Sign in again.", "token_malformed") from exc
    if header.get("alg") != "HS256":
        raise ApiError(401, f"Unsupported token algorithm '{header.get('alg')}'.", "token_invalid")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ApiError(401, "Session expired. Sign in again.", "token_expired")
    return payload


class RateLimiter:
    """Sliding-window limiter keyed by client address.

    Kept in memory on purpose: the service is a single local process and a
    persisted limiter would let a restart reset an attacker's budget.
    """

    def __init__(self, max_events: int, window_seconds: float) -> None:
        self.max_events = max_events
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.max_events:
                retry = max(1, int(self.window - (now - bucket[0])) + 1)
                raise ApiError(429, f"Too many attempts. Try again in {retry} seconds.", "rate_limited")
            bucket.append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


def expired_claims(claims: Iterable[str]) -> list[str]:
    """Helper used by the settings validator for allow-listed claim names."""
    return [claim for claim in claims if not claim.replace("_", "").isalnum()]
