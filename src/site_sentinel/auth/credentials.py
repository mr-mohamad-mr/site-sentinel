"""Credential primitives: scrypt password hashes, API keys, session tokens and CSRF tokens.

* Passwords: scrypt (memory-hard, stdlib), per-hash salt, parameters stored in the hash so
  they can be raised later; verification is constant-time.
* API keys: ``ss_<prefix>_<secret>``. The prefix is a public lookup handle; only the
  SHA-256 of the whole key is stored (fine for 256-bit random secrets, unlike passwords).
* Session tokens: 256-bit random, stored as SHA-256 only.
* CSRF tokens: HMAC-SHA256(secret_key, session token), so they need no storage.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

__all__ = [
    "API_KEY_PREFIX",
    "MAX_PASSWORD_LENGTH",
    "MIN_PASSWORD_LENGTH",
    "NewApiKey",
    "WeakPasswordError",
    "csrf_token_for",
    "hash_password",
    "hash_token",
    "new_api_key",
    "new_session_token",
    "split_api_key",
    "validate_password",
    "verify_password",
]

API_KEY_PREFIX = "ss"
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_HASH_PARTS = 6


class WeakPasswordError(ValueError):
    pass


def validate_password(password: str) -> None:
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        msg = f"password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters long"
        raise WeakPasswordError(msg)
    if len(set(password)) < 5:  # noqa: PLR2004 - rejects 'aaaaaaaaaaaa'-style passwords
        raise WeakPasswordError("password is too repetitive")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, *, n: int = _SCRYPT_N) -> str:
    """CPU/memory heavy: call from a worker thread in async code."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )
    return f"scrypt${n}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    parts = stored.split("$")
    if len(parts) != _HASH_PARTS or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, expected = _unb64(parts[4]), _unb64(parts[5])
        if not salt or not expected:
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except ValueError:  # corrupt or hostile parameters never verify
        return False
    return hmac.compare_digest(digest, expected)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_token_for(session_token: str, secret_key: str) -> str:
    mac = hmac.new(
        secret_key.encode("utf-8"), b"csrf:" + session_token.encode("utf-8"), hashlib.sha256
    )
    return mac.hexdigest()


@dataclass(frozen=True, slots=True)
class NewApiKey:
    key: str  # shown to the user exactly once
    prefix: str
    key_hash: str


def new_api_key() -> NewApiKey:
    prefix = secrets.token_hex(4)
    key = f"{API_KEY_PREFIX}_{prefix}_{secrets.token_urlsafe(32)}"
    return NewApiKey(key=key, prefix=prefix, key_hash=hash_token(key))


def split_api_key(key: str) -> str | None:
    """Return the lookup prefix of a well-formed key, else ``None``."""
    parts = key.strip().split("_", 2)
    if len(parts) != 3 or parts[0] != API_KEY_PREFIX or len(parts[1]) != 8:  # noqa: PLR2004
        return None
    return parts[1]
