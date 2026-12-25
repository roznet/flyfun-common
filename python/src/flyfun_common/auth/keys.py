"""Per-purpose secrets derived from ``JWT_SECRET`` (HKDF-SHA256, RFC 5869).

``JWT_SECRET`` signs the session JWTs every app shares. Anything else that
needs a key (Starlette's ``SessionMiddleware`` cookie, an app's HMAC on a link
or file) should take its own key from ``derive_secret(purpose)`` instead of
reusing the raw secret: a value signed for one purpose then can't be passed
off as another, and a leak of one derived key exposes neither the others nor
``JWT_SECRET``. Nothing new to configure or rotate: rotating ``JWT_SECRET``
rotates every derived key with it (``JWT_SECRET_ACCEPTED`` has no part in them).

Purposes are fixed strings; changing one changes the key (and invalidates
whatever it signed). Use the constants below for the library's own.
"""

from __future__ import annotations

import hashlib
import hmac

from flyfun_common.auth.config import get_jwt_secret

# Fixed HKDF salt: domain-separates these keys from any other use of the
# secret. Changing it rotates every derived key.
_HKDF_SALT = b"flyfun-common/derive_secret/v1"
_HASH_LEN = hashlib.sha256().digest_size

STARLETTE_SESSION_PURPOSE = "starlette-session"


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 extract-and-expand (RFC 5869)."""
    if not 0 < length <= 255 * _HASH_LEN:
        raise ValueError("HKDF length out of range")
    prk = hmac.new(salt or b"\x00" * _HASH_LEN, ikm, hashlib.sha256).digest()
    okm, block = b"", b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def derive_secret(purpose: str, *, length: int = 32) -> str:
    """A hex key for ``purpose``, derived from ``JWT_SECRET``.

    Deterministic, so every process and every app sharing ``JWT_SECRET`` gets
    the same key for the same purpose. Raises like ``get_jwt_secret`` when the
    secret is missing in production.
    """
    if not purpose or not purpose.strip():
        raise ValueError("derive_secret needs a non-empty purpose")
    key = hkdf_sha256(
        get_jwt_secret().encode("utf-8"),
        salt=_HKDF_SALT,
        info=purpose.encode("utf-8"),
        length=length,
    )
    return key.hex()


def session_middleware_secret() -> str:
    """The ``secret_key`` for Starlette's ``SessionMiddleware``.

    ``app.add_middleware(SessionMiddleware, secret_key=session_middleware_secret())``
    instead of passing ``JWT_SECRET``. Switching invalidates existing session
    cookies: OAuth sign-ins in flight at deploy time fail once and are retried.
    """
    return derive_secret(STARLETTE_SESSION_PURPOSE)
