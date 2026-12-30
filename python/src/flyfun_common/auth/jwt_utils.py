"""JWT token creation and validation."""

from __future__ import annotations

import os
import secrets
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone

import jwt

from flyfun_common.auth.single_use import process_instance

JWT_ALGORITHM = "HS256"

# Defaults — overridable via env vars for operational tuning.
_DEFAULT_EXPIRY_DAYS = 30
_DEFAULT_REFRESH_THRESHOLD_DAYS = 15

# Short-lived, signed authorization code for the native "auth code" deep-link
# flow (see designs/oauth-deeplink-hardening.md). The code is a signed JWT —
# never the session token — carrying only the user id and the client-generated
# ``state`` nonce, with a very short TTL. The app exchanges it for the real
# session JWT over an HTTPS POST (``/auth/exchange``). Because it is signed with
# JWT_SECRET a forged code can't be exchanged; because it is bound to ``state``
# an injected callback can't authenticate the victim.
#
# The code is single use: it carries a random ``jti`` and the id of the process
# that minted it (``ins``), and /auth/exchange spends the ``jti`` in that
# process's memory (``auth/single_use.py``). No table. A client that sends a
# PKCE ``code_challenge`` at /auth/login gets a code bound to it
# (``cc`` claim), and /auth/exchange then requires the matching
# ``code_verifier``: a callback URL that leaks or is intercepted (any Android
# app can register a custom scheme; ASWebAuthenticationSession on iOS delivers
# privately) cannot be redeemed without the verifier, which never leaves the
# app. Clients that send no challenge rely on ``state``, the TTL and single use.
EXCHANGE_CODE_TTL_SECONDS = 60
_EXCHANGE_CODE_PURPOSE = "oauth_exchange"


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def get_jwt_expiry_days() -> int:
    """Absolute cookie/token lifetime in days. Rolling refresh caps here."""
    return _int_env("JWT_EXPIRY_DAYS", _DEFAULT_EXPIRY_DAYS)


def get_jwt_refresh_threshold_days() -> int:
    """Refresh the cookie when remaining lifetime drops below this many days."""
    return _int_env("JWT_REFRESH_THRESHOLD_DAYS", _DEFAULT_REFRESH_THRESHOLD_DAYS)


def get_jwt_cookie_max_age() -> int:
    """Cookie max_age in seconds, matching the JWT expiry."""
    return get_jwt_expiry_days() * 24 * 3600


def create_token(user_id: str, email: str, name: str, secret: str) -> str:
    """Create a signed JWT with user claims and the configured expiry."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "name": name,
        "iat": now,
        "exp": now + timedelta(days=get_jwt_expiry_days()),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_token(token: str, secret: str | Sequence[str], **kwargs) -> dict:
    """Decode and validate a JWT signed with ``secret``, or with one of several.

    Only a wrong signature moves on to the next secret: an expired token is
    expired whatever signed it. ``kwargs`` go to ``jwt.decode``.
    """
    secrets = (secret,) if isinstance(secret, str) else tuple(secret)
    for candidate in secrets[:-1]:
        try:
            return jwt.decode(token, candidate, algorithms=[JWT_ALGORITHM], **kwargs)
        except jwt.InvalidSignatureError:
            continue
    return jwt.decode(token, secrets[-1], algorithms=[JWT_ALGORITHM], **kwargs)


def decode_session_token(token: str, secret: str | Sequence[str]) -> dict:
    """Decode a *session* JWT: signature, expiry, and that it is one.

    ``JWT_SECRET`` also signs short-lived purpose tokens (exchange codes,
    Autorouter link tickets and codes), which carry a ``purpose`` claim and
    ``uid`` instead of ``sub``. Those must never authenticate a request. They
    used to fail only by accident (``KeyError`` on ``sub``); this refuses
    them explicitly with ``jwt.InvalidTokenError``. Session JWTs carry no
    ``purpose``, so every token issued so far still decodes.
    """
    claims = decode_token(token, secret)
    if "purpose" in claims:
        raise jwt.InvalidTokenError("not a session token")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise jwt.InvalidTokenError("session token has no subject")
    return claims


def create_exchange_code(
    user_id: str,
    state: str,
    secret: str,
    ttl_seconds: int = EXCHANGE_CODE_TTL_SECONDS,
    code_challenge: str | None = None,
    instance: str | None = None,
) -> str:
    """Mint a short-TTL, signed authorization code for the deep-link exchange.

    Carries the user id, the client's ``state`` nonce and, when the client
    used PKCE, its S256 ``code_challenge`` — NOT the session token. Verified
    and traded for the session JWT at ``/auth/exchange``, once. ``jti`` is
    random; ``ins`` names the process that may exchange it (default: this one,
    ``single_use.process_instance()``).
    """
    if instance is None:
        instance = process_instance()
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": _EXCHANGE_CODE_PURPOSE,
        "uid": user_id,
        "state": state or "",
        "jti": secrets.token_hex(16),
        "ins": instance,
        "iat": now,
        "exp": now + timedelta(seconds=ttl_seconds),
    }
    if code_challenge:
        payload["cc"] = code_challenge
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_exchange_code(code: str, secret: str | Sequence[str]) -> dict:
    """Decode/validate an exchange code (signature + expiry + purpose).

    Raises ``jwt.InvalidTokenError`` (or a subclass) if the code is forged,
    expired, or is a normal session token rather than an exchange code.
    """
    claims = decode_token(code, secret)
    if claims.get("purpose") != _EXCHANGE_CODE_PURPOSE:
        raise jwt.InvalidTokenError("not an exchange code")
    return claims
