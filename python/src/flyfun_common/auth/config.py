"""Shared auth configuration: cookie, JWT secret, OAuth providers."""

from __future__ import annotations

import os
from urllib.parse import urlparse

from authlib.integrations.starlette_client import OAuth

# Unified cookie name — same across all flyfun services
COOKIE_NAME = "flyfun_auth"

# Cookie domain — set to .flyfun.aero in prod for cross-subdomain SSO
COOKIE_DOMAIN: str | None = None  # computed at runtime

_DEV_JWT_SECRET = "dev-insecure-jwt-secret-do-not-use-in-production"

# Providers that can be registered
SUPPORTED_PROVIDERS = ("google", "apple", "email")

# Exact custom URL schemes allowed as OAuth callback targets for native apps.
# Replaces the old loose ``flyfun[a-z0-9-]*`` regex: a second app registering a
# ``flyfun*`` scheme must not be able to receive the callback. Override in
# deployment via OAUTH_ALLOWED_SCHEMES (comma-separated) as new apps ship.
# Setting OAUTH_ALLOWED_SCHEMES replaces this whole set, so a new app goes here.
_DEFAULT_ALLOWED_SCHEMES = frozenset({"flyfunweather", "flyfunforms", "flyfunboarding"})


def get_allowed_callback_schemes() -> frozenset[str]:
    """Exact-match allowlist of native callback URL schemes."""
    raw = os.environ.get("OAUTH_ALLOWED_SCHEMES", "")
    if raw.strip():
        return frozenset(s.strip() for s in raw.split(",") if s.strip())
    return _DEFAULT_ALLOWED_SCHEMES


# Recognized environment names. Anything outside these sets is rejected so a
# typo ("prod", "Production", "staging", …) can never SILENTLY fall through to
# dev mode and enable the auth bypass — we fail closed and loud instead.
# NOTE: duplicated verbatim in db/engine.py to avoid an auth<->db import cycle;
# keep the two in sync.
_DEV_ENVIRONMENTS = frozenset(
    {"development", "dev", "test", "testing", "local", "ci"}
)
_PROD_ENVIRONMENTS = frozenset({"production", "prod"})


def is_dev_mode() -> bool:
    raw = os.environ.get("ENVIRONMENT", "")
    env = raw.strip().lower()
    if not env:
        # Dev mode has no login and everyone is an admin: never by omission.
        raise RuntimeError(
            "ENVIRONMENT is not set: use 'production', or 'development' for a "
            "local setup without login."
        )
    if env in _PROD_ENVIRONMENTS:
        return False
    if env in _DEV_ENVIRONMENTS:
        return True
    raise RuntimeError(
        f"Unrecognized ENVIRONMENT={raw!r}; expected 'production' or one of "
        f"{sorted(_DEV_ENVIRONMENTS)}. Refusing to start to "
        "avoid silently enabling the dev auth bypass."
    )


_TRUTHY = frozenset({"1", "true", "yes", "on"})


def native_pkce_required() -> bool:
    """Whether native (``platform=ios``) sign-in must carry a PKCE challenge.

    Off by default (``NATIVE_SIGNIN_REQUIRE_PKCE``) so installed app builds
    that predate PKCE keep signing in; such sign-ins are logged instead. Turn
    it on once every supported app version sends ``code_challenge``.
    """
    return os.environ.get("NATIVE_SIGNIN_REQUIRE_PKCE", "").strip().lower() in _TRUTHY


def apple_nonce_required() -> bool:
    """Whether ``/auth/apple/token`` must carry the raw Sign in with Apple nonce.

    Off by default (``APPLE_SIGNIN_REQUIRE_NONCE``) so app builds that predate
    the nonce keep signing in; such sign-ins are logged instead. Turn it on
    once every supported app build sends one.
    """
    return os.environ.get("APPLE_SIGNIN_REQUIRE_NONCE", "").strip().lower() in _TRUTHY


def get_public_base_url() -> str | None:
    """The app's public origin from ``PUBLIC_BASE_URL``, without a trailing slash.

    Links that leave the request (emails, OAuth ``redirect_uri``s) are built
    from it rather than from the request's ``Host`` header, which is only as
    trustworthy as the proxy in front of the app. ``None`` when unset. In
    production the value must be an ``https://`` origin with no path.
    """
    raw = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not raw:
        return None
    parsed = urlparse(raw)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.netloc
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"PUBLIC_BASE_URL must be an origin like https://host, got {raw!r}")
    # The value is compared byte for byte with the redirect URIs registered at
    # Google/Apple/Autorouter, so refuse forms that name the same origin
    # differently: credentials, or the scheme's default port spelled out.
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"PUBLIC_BASE_URL must not contain credentials, got {raw!r}")
    port = parsed.port  # ValueError on a non-numeric or out-of-range port
    if port is not None and port == {"https": 443, "http": 80}[parsed.scheme]:
        raise ValueError(
            f"PUBLIC_BASE_URL must not spell out the default port {port}: use "
            f"{parsed.scheme}://{parsed.hostname}"
        )
    if parsed.scheme != "https" and not is_dev_mode():
        raise ValueError("PUBLIC_BASE_URL must use https in production")
    return raw


def public_url_for(request, name: str, **path_params) -> str:
    """Absolute URL of route ``name``, on ``PUBLIC_BASE_URL`` when it is set.

    Without ``PUBLIC_BASE_URL`` this falls back to the request's own URL,
    upgraded to https outside dev mode (the previous behaviour). Use
    ``email_url_for`` for links that are mailed.
    """
    base = get_public_base_url()
    if base:
        return base + str(request.app.url_path_for(name, **path_params))
    url = str(request.url_for(name, **path_params))
    if not is_dev_mode():
        url = url.replace("http://", "https://", 1)
    return url


class PublicBaseUrlMissing(RuntimeError):
    """Raised when a mailed link is needed in production without PUBLIC_BASE_URL."""


def email_url_for(request, name: str, **path_params) -> str:
    """Absolute URL of route ``name`` for a link that is sent by email.

    Production requires ``PUBLIC_BASE_URL``: a mailed link must never take
    its host from the request. Dev mode falls back to the request URL.
    """
    if get_public_base_url() is None and not is_dev_mode():
        raise PublicBaseUrlMissing(
            "PUBLIC_BASE_URL must be set in production to build emailed links"
        )
    return public_url_for(request, name, **path_params)


def get_cookie_domain() -> str | None:
    """Return .flyfun.aero in production (enables SSO), None in dev."""
    if is_dev_mode():
        return None
    return os.environ.get("COOKIE_DOMAIN", ".flyfun.aero")


def get_session_cookie_attrs() -> dict:
    """Policy attributes for the `flyfun_auth` cookie (no name/value/max_age).

    Single source of truth consumed by:
      * `router._set_session_cookie` — splatted into `response.set_cookie`.
      * `middleware._build_cookie_header` — rendered into a raw Set-Cookie.
    """
    attrs: dict = {
        "path": "/",
        "httponly": True,
        "samesite": "lax",
        "secure": not is_dev_mode(),
    }
    domain = get_cookie_domain()
    if domain:
        attrs["domain"] = domain
    return attrs


def get_jwt_secret() -> str:
    secret = os.environ.get("JWT_SECRET")
    if secret:
        if not is_dev_mode() and secret == _DEV_JWT_SECRET:
            raise ValueError(
                "Production must use a unique JWT_SECRET, not the dev default"
            )
        return secret
    if is_dev_mode():
        return _DEV_JWT_SECRET
    raise ValueError("JWT_SECRET environment variable must be set in production")


def get_jwt_secrets() -> tuple[str, ...]:
    """The secrets whose tokens are valid; the first one, ``JWT_SECRET``, signs.

    ``JWT_SECRET_ACCEPTED`` (optional) is a second one, for replacing the
    secret without signing anyone out (designs/auth.md, "Replacing
    JWT_SECRET"). Pass the result to the ``decode_*`` functions; sign with
    ``get_jwt_secret()``.
    """
    signing = get_jwt_secret()
    accepted = os.environ.get("JWT_SECRET_ACCEPTED", "").strip()
    if not accepted or accepted == signing:
        return (signing,)
    if not is_dev_mode() and accepted == _DEV_JWT_SECRET:
        raise ValueError("Production must not accept the dev default JWT_SECRET")
    return (signing, accepted)


def _apple_client_secret() -> str:
    """Generate a short-lived JWT client_secret for Sign in with Apple.

    Apple requires the client_secret to be an ES256-signed JWT containing:
    - iss: Team ID
    - sub: Client ID (Service ID)
    - aud: https://appleid.apple.com
    - iat/exp: issued/expiry (max 180 days)

    Signed with the private key from Apple Developer Console.
    """
    import time

    import jwt  # PyJWT

    team_id = os.environ.get("APPLE_TEAM_ID", "")
    key_id = os.environ.get("APPLE_KEY_ID", "")
    client_id = os.environ.get("APPLE_CLIENT_ID", "")
    private_key = os.environ.get("APPLE_PRIVATE_KEY", "")

    if not all([team_id, key_id, client_id, private_key]):
        raise ValueError(
            "Apple Sign In requires APPLE_TEAM_ID, APPLE_KEY_ID, "
            "APPLE_CLIENT_ID, and APPLE_PRIVATE_KEY environment variables"
        )

    # Replace literal \n with actual newlines (env vars can't contain real newlines)
    private_key = private_key.replace("\\n", "\n")

    now = int(time.time())
    payload = {
        "iss": team_id,
        "sub": client_id,
        "aud": "https://appleid.apple.com",
        "iat": now,
        "exp": now + 86400 * 180,  # 180 days (Apple's max)
    }
    return jwt.encode(payload, private_key, algorithm="ES256", headers={"kid": key_id})


def create_oauth() -> OAuth:
    """Create OAuth registry with available providers.

    Providers are registered only if their client_id env var is set.
    """
    oauth = OAuth()

    # Google
    if os.environ.get("GOOGLE_CLIENT_ID"):
        oauth.register(
            name="google",
            client_id=os.environ.get("GOOGLE_CLIENT_ID"),
            client_secret=os.environ.get("GOOGLE_CLIENT_SECRET", ""),
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )

    # Apple — Sign in with Apple (OIDC)
    if os.environ.get("APPLE_CLIENT_ID"):
        oauth.register(
            name="apple",
            client_id=os.environ.get("APPLE_CLIENT_ID"),
            client_secret=_apple_client_secret(),
            server_metadata_url="https://appleid.apple.com/.well-known/openid-configuration",
            token_endpoint_auth_method="client_secret_post",
            client_kwargs={
                "scope": "openid email name",
                "response_mode": "form_post",
            },
        )

    return oauth


def get_registered_providers(
    oauth: OAuth, *, magic_link_enabled: bool = False
) -> list[str]:
    """Return the list of provider names that were registered.

    OAuth providers (Google, Apple) are gated by their authlib registration
    (which itself is gated by the matching client-id env var). The
    ``email`` provider is gated by ``magic_link_enabled`` -- which
    ``create_auth_router`` sets to True iff a ``send_magic_link_email``
    callback was wired.
    """
    result = [p for p in SUPPORTED_PROVIDERS if p != "email" and hasattr(oauth, p)]
    if magic_link_enabled:
        result.append("email")
    return result
