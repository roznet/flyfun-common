"""Shared OAuth auth router: login, callback, logout, /auth/me.

Each app calls create_auth_router() and mounts it on their FastAPI app.
The callback creates/updates users in the shared DB and sets the
cross-subdomain JWT cookie.

Supports multiple OAuth providers (Google, Apple, etc.) via generic
/{provider} routes.  Also supports native iOS Sign in with Apple via
POST /auth/apple/token (identity token validation).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import jwt as pyjwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from flyfun_common.auth.config import (
    COOKIE_NAME,
    SUPPORTED_PROVIDERS,
    create_oauth,
    get_allowed_callback_schemes,
    get_cookie_domain,
    get_jwt_secret,
    get_jwt_secrets,
    get_session_cookie_attrs,
    is_dev_mode,
    get_public_base_url,
    apple_nonce_required,
    native_pkce_required,
    public_url_for,
)
from flyfun_common.auth.oauth_resume import (
    clear_oauth_next,
    peek_oauth_next,
    pop_oauth_next,
)
from flyfun_common.auth.jwt_utils import (
    create_exchange_code,
    create_token,
    decode_exchange_code,
    get_jwt_cookie_max_age,
)
from flyfun_common.auth.client_ip import client_ip
from flyfun_common.auth.single_use import UsedIds, process_instance
from flyfun_common.auth.signup_guard import (
    OnSignupRefused,
    guard_new_account,
    record_new_account,
)
from flyfun_common.auth.users import normalize_email, users_with_email
from flyfun_common.db.deps import (
    bump_session_epoch,
    current_user_id,
    get_db,
    issued_before_epoch,
    require_first_party_session,
)
from flyfun_common.db.models import (
    ApiTokenRow,
    MagicLinkTokenRow,
    SignupEventRow,
    UserPreferencesRow,
    UserRow,
)
# Imported from the models module rather than the ``oauth`` package: the
# package __init__ pulls in oauth.router, which would import back into auth.
from flyfun_common.db.serial import serialized
from flyfun_common.oauth.models import (
    OAuthAuthorizationCodeRow,
    OAuthRefreshTokenRow,
)
from flyfun_common.oauth.pkce import verify_pkce_s256

logger = logging.getLogger(__name__)

# Apple's JWKS endpoint for verifying identity tokens
_APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys"
_apple_jwks_client: pyjwt.PyJWKClient | None = None
# Minimum seconds between forced JWKS refetches triggered by an unknown kid.
_APPLE_JWKS_COOLDOWN_S = 60.0

# Client-generated OAuth `state` nonce: opaque, URL-safe, bounded length.
# Exchange codes already traded for a session (see auth/single_use.py).
_used_exchange_codes = UsedIds()

_OAUTH_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
# S256 challenge: base64url (no padding) of a SHA-256 digest.
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


# Per-sign-in session keys set by /auth/login and consumed by the callback.
_LOGIN_SESSION_KEYS = (
    "oauth_platform",
    "oauth_scheme",
    "oauth_state",
    "oauth_code_challenge",
    "post_login_redirect",
)


def _is_safe_relative_path(value: str) -> bool:
    """True if `value` is a safe same-origin redirect target.

    Blocks open-redirect vectors: absolute URLs, protocol-relative `//host`,
    backslash-prefixed `/\\host` (some browsers normalize this to `//host`),
    and anything with a scheme or netloc.
    """
    if not isinstance(value, str) or not value:
        return False
    if not value.startswith("/"):
        return False
    if value.startswith("//") or value.startswith("/\\"):
        return False
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme == "" and parsed.netloc == ""


def _get_apple_jwks_client() -> pyjwt.PyJWKClient:
    """Lazily create a cached JWKS client for Apple's public keys.

    An unknown ``kid`` forces a JWKS refetch; PyJWT >= 2.14 rate-limits those
    to one per ``cooldown_duration`` seconds, so a stream of forged kids can't
    make us hammer Apple (hence the PyJWT floor in pyproject.toml).
    """
    global _apple_jwks_client
    if _apple_jwks_client is None:
        _apple_jwks_client = pyjwt.PyJWKClient(
            _APPLE_JWKS_URL, cache_keys=True, cooldown_duration=_APPLE_JWKS_COOLDOWN_S
        )
    return _apple_jwks_client


def _email_if_verified(claims: dict, email: str) -> str:
    """Return ``email`` unless the provider explicitly marks it unverified.

    Google sends a boolean ``email_verified``; Apple sends ``"true"``/``"false"``
    (string or bool). A *missing* claim is treated as verified, to avoid
    breaking providers that don't send it. An unverified email must never be
    trusted for identity, admin-email matching, or magic-link account linking,
    so we discard it — login still proceeds, just without an email.
    """
    if not email:
        return email
    verified = claims.get("email_verified", True)
    if str(verified).strip().lower() in ("false", "0"):
        return ""
    return email


def _extract_userinfo(provider: str, token: dict) -> tuple[str, str, str]:
    """Extract (sub, email, display_name) from an OAuth token response.

    Each provider returns user data differently:
    - Google: standard OIDC userinfo with sub, email, name
    - Apple: sub/email in id_token claims; name only on first login via
             a separate 'user' JSON field in the POST body
    """
    if provider == "apple":
        # Apple puts claims in the id_token (parsed by authlib into userinfo)
        userinfo = token.get("userinfo") or {}
        sub = userinfo.get("sub", "")
        email = _email_if_verified(userinfo, userinfo.get("email", ""))
        # Apple only sends the user's name on first authorization.
        # It comes as a JSON blob in the POST body 'user' parameter,
        # which authlib does NOT parse automatically — we handle it in
        # the callback and pass it via the token dict.
        user_data = token.get("_apple_user", {})
        name_parts = user_data.get("name", {})
        first = name_parts.get("firstName", "")
        last = name_parts.get("lastName", "")
        name = f"{first} {last}".strip() or email
        return sub, email, name

    # Default: Google and other standard OIDC providers
    userinfo = token.get("userinfo")
    if not userinfo:
        raise ValueError(f"No userinfo in token from {provider}")
    email = _email_if_verified(userinfo, userinfo.get("email", ""))
    return userinfo["sub"], email, userinfo.get("name", "")


# Domains whose mailboxes the provider itself hosts. Only there does the
# provider's ``email_verified`` mean "controls this mailbox now": elsewhere it
# means "verified once", and a since-reassigned address (left the company,
# lapsed domain) would hand the new owner's account to the old one.
_GOOGLE_HOSTED_DOMAINS = frozenset({"gmail.com", "googlemail.com"})
_APPLE_HOSTED_DOMAINS = frozenset({"icloud.com", "me.com", "mac.com"})


def _linkable_email(provider: str, claims: dict, email: str) -> str:
    """``email`` if this sign-in may join an existing account by it, else "".

    Stricter than ``_email_if_verified`` (which decides what we *store*):
    - ``email_verified`` must be present and true; missing is not enough.
    - The provider must be authoritative for the address: Google for
      gmail.com / googlemail.com or any Workspace account (``hd`` claim, the
      domain is managed by Google); Apple for icloud.com / me.com / mac.com.
    - ASCII only, so no Unicode case-folding (``K`` Kelvin sign → ``k``)
      can land a provider-asserted address on an ASCII row.
    Apple "Hide My Email" relay addresses fail the domain check by design.
    """
    if not email or not email.isascii() or "@" not in email:
        return ""
    if str(claims.get("email_verified", "")).strip().lower() != "true":
        return ""
    domain = email.rsplit("@", 1)[1].strip().lower()
    if provider == "google":
        hd = str(claims.get("hd") or "").strip().lower()
        if domain in _GOOGLE_HOSTED_DOMAINS or (hd and hd == domain):
            return email
    elif provider == "apple" and domain in _APPLE_HOSTED_DOMAINS:
        return email
    return ""


def _user_to_link_by_email(
    db: Session, provider: str, link_email: str
) -> UserRow | None:
    """The existing user a new ``provider`` identity should sign in as.

    ``link_email`` comes from ``_linkable_email``: the provider vouches that
    the signer controls that mailbox, the same proof a magic link gives.
    Matching is the magic-link lookup (case-insensitive, exact otherwise;
    same order, so both sign-ins land on the same row).

    A row from the *same* provider under a different subject is skipped:
    that is a deleted-and-recreated account or a reassigned address, i.e.
    possibly another person.
    """
    if not link_email:
        return None
    return next(
        (
            u
            for u in users_with_email(db, normalize_email(link_email))
            if u.provider != provider
        ),
        None,
    )


def _find_or_create_user(
    db: Session,
    provider: str,
    provider_sub: str,
    email: str,
    name: str,
    on_new_user: callable | None = None,
    request: Request | None = None,
    link_email: str = "",
    on_signup_refused: OnSignupRefused | None = None,
) -> UserRow:
    """Find an existing user by (provider, provider_sub) or create a new one.

    A first sign-in with a new provider lands on the account that already
    holds ``link_email`` (from ``_linkable_email``; see
    ``_user_to_link_by_email``), so one person signing in with Google, Apple
    and magic-link sees one set of data. The matched row keeps its own
    provider/provider_sub; this sign-in finds it again by email next time.

    Updates email/name on returning users if changed.
    """
    def find() -> UserRow | None:
        user = (
            db.query(UserRow)
            .filter_by(provider=provider, provider_sub=provider_sub)
            .first()
        )
        if user is None:
            user = _user_to_link_by_email(db, provider, link_email)
            if user is not None:
                logger.info(
                    "Linked %s sign-in to existing %s user %s by email",
                    provider, user.provider, user.id,
                )
        return user

    user = find()
    if user is None:
        created = False
        ip = client_ip(request) if request is not None else None
        with serialized(db):
            # Again, alone: a parallel sign-in may just have created it.
            user = find()
            if user is None:
                guard_new_account(
                    db, provider=provider, email=email, ip=ip,
                    on_signup_refused=on_signup_refused,
                )
                user = UserRow(
                    id=str(uuid.uuid4()),
                    provider=provider,
                    provider_sub=provider_sub,
                    email=email,
                    display_name=name,
                    approved=True,
                )
                db.add(user)
                db.flush()
                record_new_account(
                    db, provider=provider, email=email, ip=ip, user_id=user.id
                )
                created = True
                logger.info("New user created via %s: %s", provider, user.id)

        if created and on_new_user and request:
            try:
                on_new_user(user, request, db)
            except Exception:
                logger.warning(
                    "on_new_user callback failed for %s", user.id, exc_info=True
                )

    user.last_login_at = datetime.now(timezone.utc)
    if email and user.email != email:
        user.email = email
    # Only update name if we got a real name (not just the email echoed back)
    if name and name != email and user.display_name != name:
        user.display_name = name
    db.flush()
    return user


def _check_apple_nonce(claims: dict, raw_nonce: str | None) -> None:
    """Bind a native Apple identity token to the app instance that asked for it.

    The app generates a random raw nonce, sets ``sha256(raw).hexdigest()`` as
    the request's ``nonce`` (Apple copies it into the identity token) and
    sends the raw value with the token. Someone holding only a leaked
    identity token sees the hash, not the raw nonce, so can't redeem it.

    - Raw nonce sent: the token's ``nonce`` claim must equal its hash. A
      token without the claim passes only when Apple says the platform has no
      nonce support (``nonce_supported`` false), per Apple's guidance.
    - No raw nonce: accepted (app builds that predate it) and logged, unless
      ``APPLE_SIGNIN_REQUIRE_NONCE`` is set; then 400. Without that flag a
      replayed token simply omits the nonce, so turn it on once every
      supported app build sends one.
    """
    if not raw_nonce:
        if apple_nonce_required():
            raise HTTPException(status_code=400, detail="Missing nonce")
        logger.info("Native Apple sign-in without nonce")
        return
    expected = hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest()
    claim = claims.get("nonce")
    if claim is None:
        if str(claims.get("nonce_supported", "true")).strip().lower() == "false":
            return
        raise HTTPException(status_code=401, detail="Invalid identity token")
    if not hmac.compare_digest(str(claim), expected):
        raise HTTPException(status_code=401, detail="Invalid identity token")


class AppleTokenRequest(BaseModel):
    """Request body for native iOS Sign in with Apple."""

    identity_token: str
    first_name: str | None = None
    last_name: str | None = None
    # The raw nonce the app generated; the app set its SHA-256 (hex) as
    # ``ASAuthorizationAppleIDRequest.nonce``, so Apple put the hash in the
    # identity token's ``nonce`` claim. See ``_check_apple_nonce``.
    nonce: str | None = Field(default=None, min_length=16, max_length=256)


class ExchangeCodeRequest(BaseModel):
    """Request body for the native auth-code exchange (POST /auth/exchange)."""

    code: str
    state: str | None = None
    # PKCE (RFC 7636): required when /auth/login was given a code_challenge.
    code_verifier: str | None = None


def create_auth_router(
    on_new_user: callable | None = None,
    on_delete_user: callable | None = None,
    send_magic_link_email: callable | None = None,
    on_signup_refused: OnSignupRefused | None = None,
) -> APIRouter:
    """Create an auth router.

    Args:
        on_new_user: Optional callback(user: UserRow, request: Request, db: Session)
                     called after a new user is created (e.g. send welcome email).
        on_delete_user: Optional callback(user_id: str, db: Session) called before
                        deleting a user, so apps can clean up app-specific data.
        send_magic_link_email: Optional callback
                     (email, link, code, requesting_ip) -> None. Wiring it in
                     enables the magic-link sign-in path and lists ``email``
                     in ``/auth/providers``. Apps supply this from their own
                     email infra; flyfun-common stays mail-stack agnostic.
        on_signup_refused: Optional callback(refusal: SignupRefusal, db: Session)
                     called when ``signup_guard`` refuses a new account, at
                     most once per IP or email domain per 24 h (admin alert).
    """
    router = APIRouter(prefix="/auth", tags=["auth"])
    oauth = create_oauth()
    magic_link_enabled = send_magic_link_email is not None
    # Fail at startup on a malformed PUBLIC_BASE_URL rather than on every
    # sign-in; warn when production email sign-in has none (it answers 503).
    if get_public_base_url() is None and magic_link_enabled and not is_dev_mode():
        logger.error(
            "PUBLIC_BASE_URL is not set: email sign-in will answer 503 until it is"
        )

    def _get_oauth_client(provider: str):
        """Get a registered OAuth client, or raise 404."""
        client = getattr(oauth, provider, None)
        if client is None:
            raise HTTPException(
                status_code=404,
                detail=f"Auth provider '{provider}' is not configured",
            )
        return client

    @router.get("/providers")
    async def list_providers():
        """Return the list of configured auth providers."""
        from flyfun_common.auth.config import get_registered_providers

        return {
            "providers": get_registered_providers(
                oauth, magic_link_enabled=magic_link_enabled
            )
        }

    @router.get("/login/{provider}")
    async def login(
        provider: str,
        request: Request,
        platform: str | None = None,
        scheme: str | None = None,
        state: str | None = None,
        next: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
    ):
        if provider not in SUPPORTED_PROVIDERS:
            raise HTTPException(status_code=404, detail=f"Unknown provider: {provider}")
        # Validate untrusted input BEFORE touching the OAuth client / session.
        if scheme is not None:
            # Exact-match allowlist (replaces the old loose flyfun* regex): a
            # second app registering a flyfun* scheme must not receive the
            # callback.
            if scheme not in get_allowed_callback_schemes():
                raise HTTPException(status_code=400, detail="Invalid URL scheme")
        if state is not None and not _OAUTH_STATE_RE.fullmatch(state):
            raise HTTPException(status_code=400, detail="Invalid state")
        if platform == "ios" and (not scheme or not state):
            # Native sign-in is the auth-code flow only: the app names its
            # (allowlisted) scheme and sends a `state` nonce. The old branch
            # that put the session JWT itself in the callback URL is gone.
            raise HTTPException(
                status_code=400,
                detail="Native sign-in needs scheme and state; please update the app",
            )
        if code_challenge is not None and (
            code_challenge_method != "S256"
            or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge)
        ):
            raise HTTPException(status_code=400, detail="Invalid code_challenge")
        if platform == "ios" and not code_challenge:
            # Without PKCE the code in the callback URL is redeemable by
            # whichever app receives it. Older app builds send none, so this
            # is enforced only once NATIVE_SIGNIN_REQUIRE_PKCE is set.
            if native_pkce_required():
                raise HTTPException(
                    status_code=400,
                    detail="Native sign-in needs PKCE; please update the app",
                )
            logger.info("Native sign-in without PKCE (scheme=%s)", scheme)

        client = _get_oauth_client(provider)
        redirect_uri = public_url_for(request, "callback", provider=provider)
        # Every sign-in starts from a clean slate: keys left by an abandoned
        # one (e.g. a native sign-in started in an Android Custom Tab, which
        # shares the browser's cookie jar) must never steer the next one, or a
        # later web sign-in would be sent to the app's scheme.
        for key in _LOGIN_SESSION_KEYS:
            request.session.pop(key, None)
        # A pending OAuth authorize request survives only into a plain, fresh
        # web sign-in: not a native one, not one heading for an explicit
        # ``next``, and not once it has gone stale.
        if platform == "ios" or next:
            clear_oauth_next(request.session)
        else:
            peek_oauth_next(request.session)
        if platform:
            request.session["oauth_platform"] = platform
        if scheme:
            request.session["oauth_scheme"] = scheme
        # Client-generated nonce for the native auth-code flow. Bound into the
        # exchange code and re-checked at /auth/exchange so an injected callback
        # can't authenticate a victim (login-CSRF).
        if state:
            request.session["oauth_state"] = state
        # PKCE for the native flow: bound into the exchange code so only the
        # app holding the verifier can redeem it.
        if platform == "ios" and code_challenge:
            request.session["oauth_code_challenge"] = code_challenge
        # Post-login redirect — honored only on browser/web flow, not native iOS.
        # Silently dropped if it doesn't pass open-redirect validation.
        if next and platform != "ios" and _is_safe_relative_path(next):
            request.session["post_login_redirect"] = next
        return await client.authorize_redirect(request, redirect_uri)

    @router.get("/callback/{provider}")
    @router.post("/callback/{provider}")  # Apple uses form_post (POST)
    async def callback(
        provider: str, request: Request, db: Session = Depends(get_db, scope="function")
    ):
        if provider not in SUPPORTED_PROVIDERS:
            raise HTTPException(status_code=404, detail=f"Unknown provider: {provider}")
        client = _get_oauth_client(provider)

        try:
            token = await client.authorize_access_token(request)
        except Exception as exc:
            logger.warning("OAuth callback failed for %s: %s", provider, exc)
            raise HTTPException(
                status_code=400, detail="OAuth authentication failed"
            )

        # Apple: extract the 'user' JSON from form body (only sent on first auth)
        if provider == "apple":
            form = await request.form()
            user_json = form.get("user")
            if user_json:
                try:
                    token["_apple_user"] = json.loads(user_json)
                except (json.JSONDecodeError, TypeError):
                    pass

        try:
            provider_sub, email, name = _extract_userinfo(provider, token)
        except (ValueError, KeyError) as exc:
            logger.warning("Failed to extract userinfo from %s: %s", provider, exc)
            raise HTTPException(
                status_code=400, detail=f"No user info from {provider}"
            )

        if not provider_sub:
            raise HTTPException(
                status_code=400, detail=f"No subject identifier from {provider}"
            )

        # The database part runs in a thread: on the event loop, waiting for a
        # row lock would stop the whole server.
        return await run_in_threadpool(
            _finish_callback, request, db, provider, provider_sub, email, name,
            _linkable_email(provider, token.get("userinfo") or {}, email),
        )

    def _finish_callback(
        request: Request, db: Session, provider: str, provider_sub: str,
        email: str, name: str, link_email: str,
    ) -> Response:
        """Sign the user in and send them where this sign-in was heading."""
        user = _find_or_create_user(
            db, provider, provider_sub, email, name,
            on_new_user=on_new_user, request=request,
            on_signup_refused=on_signup_refused,
            link_email=link_email,
        )

        if not user.approved:
            return RedirectResponse(url="/login.html?status=pending", status_code=302)

        # iOS/native app: redirect to the app-specific custom URL scheme.
        platform = request.session.pop("oauth_platform", None)
        # iOS flow doesn't honor post-login redirect — the app owns navigation.
        post_login_redirect = request.session.pop("post_login_redirect", None)
        # Consumed by this sign-in whatever happens next.
        oauth_next = pop_oauth_next(request.session)
        if platform == "ios":
            # Auth-code flow: hand back a short-TTL signed CODE bound to `state`
            # (and to the PKCE challenge when the app sent one), never the
            # session JWT. The app POSTs it to /auth/exchange over HTTPS.
            # /auth/login refused a native sign-in without an allowlisted
            # scheme and a state; re-check in case the session lost them.
            scheme = request.session.pop("oauth_scheme", None)
            state = request.session.pop("oauth_state", None)
            code_challenge = request.session.pop("oauth_code_challenge", None)
            if not scheme or not state:
                raise HTTPException(
                    status_code=400, detail="Sign-in was not started by the app"
                )
            code = create_exchange_code(
                user.id, state, get_jwt_secret(), code_challenge=code_challenge
            )
            redirect_url = (
                f"{scheme}://auth/callback?code={quote(code)}&state={quote(state)}"
            )
            return RedirectResponse(url=redirect_url, status_code=302)

        jwt_token = create_token(
            user.id, user.email, user.display_name, get_jwt_secret()
        )

        # Resume OAuth authorize flow if we were redirected here from
        # /oauth/authorize (a same-origin path, fresh; see oauth_resume).
        if oauth_next and _is_safe_relative_path(oauth_next):
            response = RedirectResponse(url=oauth_next, status_code=302)
            _set_session_cookie(response, jwt_token)
            return response

        # Deep-link return from consumer app: validated at stash time.
        target = post_login_redirect if post_login_redirect and _is_safe_relative_path(post_login_redirect) else "/"
        response = RedirectResponse(url=target, status_code=302)
        _set_session_cookie(response, jwt_token)
        return response

    @router.post("/exchange")
    def exchange(
        body: ExchangeCodeRequest,
        request: Request,
        db: Session = Depends(get_db, scope="function"),
    ):
        """Trade a native auth-code for the session JWT (auth-code flow).

        The code is a short-TTL signed JWT minted by the OAuth callback. We
        verify its signature/expiry, require its bound ``state`` to match the
        one the client presents (login-CSRF defense) and the PKCE verifier,
        spend it (single use), then return the real session token in the JSON
        body — never in a URL.
        """
        try:
            claims = decode_exchange_code(body.code, get_jwt_secrets())
        except pyjwt.InvalidTokenError:
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        # Constant-time-ish equality is unnecessary here (state is not a secret,
        # it's an anti-injection nonce), but the match must be exact.
        if claims.get("state", "") != (body.state or ""):
            raise HTTPException(status_code=400, detail="State mismatch")

        # PKCE: a code minted for a sign-in that sent a challenge is useless
        # without the verifier, so an intercepted callback can't be redeemed.
        challenge = claims.get("cc")
        if challenge and not (
            body.code_verifier and verify_pkce_s256(body.code_verifier, challenge)
        ):
            raise HTTPException(status_code=400, detail="Invalid code verifier")

        # Single use, spent only once state and PKCE match, so a wrong attempt
        # doesn't use up the app's code. Only the process that minted the code
        # remembers it, so a code from another process is refused too.
        if claims.get("ins") != process_instance() or not _used_exchange_codes.consume(
            str(claims.get("jti") or ""), float(claims["exp"])
        ):
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        user = db.get(UserRow, claims.get("uid"))
        if user is None:
            raise HTTPException(status_code=400, detail="Invalid code")
        # "Log out everywhere" also ends a sign-in that was under way.
        if issued_before_epoch(
            user, datetime.fromtimestamp(claims["iat"], tz=timezone.utc)
        ):
            raise HTTPException(status_code=400, detail="Invalid or expired code")
        if not user.approved:
            raise HTTPException(status_code=403, detail="Account is pending approval")

        jwt_token = create_token(
            user.id, user.email, user.display_name, get_jwt_secret()
        )
        return {"token": jwt_token, "user_id": user.id}

    # --- Native iOS Sign in with Apple ---

    @router.post("/apple/token")
    def apple_token(
        body: AppleTokenRequest,
        request: Request,
        db: Session = Depends(get_db, scope="function"),
    ):
        """Validate an Apple identity token from a native iOS app.

        The iOS app uses ASAuthorizationAppleIDProvider to get an identity
        token (JWT signed by Apple), then sends it here. We verify the
        signature against Apple's public keys and extract the user info.

        Returns a flyfun JWT token for the app to use in subsequent requests.
        """
        # Build the list of accepted audiences.
        # APPLE_APP_IDS: comma-separated bundle IDs for all iOS apps
        #   e.g. "aero.flyfun.weather,aero.flyfun.customs"
        # Falls back to APPLE_APP_ID (single app) or APPLE_CLIENT_ID (web).
        app_ids_raw = os.environ.get("APPLE_APP_IDS", "")
        if app_ids_raw:
            expected_audiences = [a.strip() for a in app_ids_raw.split(",") if a.strip()]
        else:
            single = os.environ.get(
                "APPLE_APP_ID",
                os.environ.get("APPLE_CLIENT_ID", ""),
            )
            expected_audiences = [single] if single else []

        if not expected_audiences:
            raise HTTPException(
                status_code=503,
                detail="Apple Sign In is not configured on this server",
            )

        try:
            jwks_client = _get_apple_jwks_client()
            signing_key = jwks_client.get_signing_key_from_jwt(body.identity_token)

            # PyJWT accepts a list of audiences — token is valid if its
            # aud matches ANY of them.
            claims = pyjwt.decode(
                body.identity_token,
                signing_key.key,
                algorithms=["RS256"],
                audience=expected_audiences,
                issuer="https://appleid.apple.com",
            )
        except pyjwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Identity token has expired")
        except pyjwt.PyJWKClientConnectionError as exc:
            # Apple's JWKS endpoint unreachable: our problem, not the token's.
            logger.error("Apple JWKS fetch failed: %s", exc)
            raise HTTPException(status_code=503, detail="Apple Sign In is temporarily unavailable")
        except (pyjwt.InvalidTokenError, pyjwt.PyJWKClientError) as exc:
            # PyJWKClientError: no Apple key matches the token's kid (forged or
            # junk token). It is not an InvalidTokenError, so it used to 500.
            logger.warning("Apple identity token validation failed: %s", exc)
            raise HTTPException(status_code=401, detail="Invalid identity token")

        _check_apple_nonce(claims, body.nonce)

        sub = claims.get("sub", "")
        email = _email_if_verified(claims, claims.get("email", ""))
        if not sub:
            raise HTTPException(status_code=400, detail="No subject in identity token")

        # Build display name from optional first_name/last_name
        # (only available on first iOS authorization)
        name_parts = [p for p in [body.first_name, body.last_name] if p]
        name = " ".join(name_parts) or email

        user = _find_or_create_user(
            db, "apple", sub, email, name,
            on_new_user=on_new_user, request=request,
            on_signup_refused=on_signup_refused,
            link_email=_linkable_email("apple", claims, email),
        )

        if not user.approved:
            raise HTTPException(status_code=403, detail="Account is not approved")

        jwt_token = create_token(
            user.id, user.email, user.display_name, get_jwt_secret()
        )

        return {"token": jwt_token, "user_id": user.id}

    @router.post("/logout")
    async def logout():
        response = RedirectResponse(url="/login.html", status_code=302)
        response.delete_cookie(COOKIE_NAME, path="/", domain=get_cookie_domain())
        return response

    @router.post("/logout-all")
    def logout_all(
        user_id: str = Depends(require_first_party_session),
        db: Session = Depends(get_db, scope="function"),
    ):
        """Revoke every outstanding session and token for the caller.

        Bumps the user's session-epoch (``tokens_valid_after``) so all
        previously-issued JWTs are rejected on next use — including ones a
        thief may have copied and kept rolling forward via the sliding
        refresh — and revokes every OAuth grant (refresh and access tokens)
        and ``ff_`` API token. Unlike ``/logout`` (which only clears the
        caller's cookie), this affects every device and connected app. The
        user simply signs in again to get a fresh token issued after the new
        epoch. Needs a signed-in session, not an API token.
        """
        from flyfun_common.tokens import revoke_user_credentials

        user = db.get(UserRow, user_id)
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        bump_session_epoch(user)
        counts = revoke_user_credentials(db, user_id)
        logger.info(
            "logout-all for user %s: revoked %d access, %d refresh tokens",
            user_id, counts["access_tokens"], counts["refresh_tokens"],
        )
        db.flush()
        response = RedirectResponse(url="/login.html", status_code=302)
        response.delete_cookie(COOKIE_NAME, path="/", domain=get_cookie_domain())
        return response

    @router.get("/me")
    def get_me(
        user_id: str = Depends(current_user_id), db: Session = Depends(get_db, scope="function")
    ):
        user = db.get(UserRow, user_id)
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return {
            "id": user.id,
            "email": user.email,
            "name": user.display_name,
            "approved": user.approved,
        }

    @router.delete("/account", status_code=204)
    def delete_account(
        user_id: str = Depends(require_first_party_session),
        db: Session = Depends(get_db, scope="function"),
    ):
        """Delete the authenticated user's account and all associated data.

        Needs a signed-in session (cookie or app JWT), not an API token.

        The on_delete_user callback is called first so apps can clean up their
        own data.  If the callback raises, the entire transaction is rolled back
        (fail-closed: better to block deletion than leave partial state).
        """
        logger.info("Account deletion requested for user %s", user_id)

        # Let the app clean up its own data first
        if on_delete_user:
            on_delete_user(user_id, db)

        # Delete shared tables (cost_ledger rows are intentionally kept for
        # audit/reporting — CostLedgerRow has no FK cascade on users)
        db.query(UserPreferencesRow).filter(UserPreferencesRow.user_id == user_id).delete()
        db.query(ApiTokenRow).filter(ApiTokenRow.user_id == user_id).delete()
        # OAuth grants are keyed on user_id with no FK (added in weatherbrief
        # migration 041), so nothing cascades when the user row goes. Without
        # these, a deleted user's refresh token stays valid: the refresh grant
        # checks hash/revoked/expiry/client but never that the user still
        # exists, so it would keep minting access tokens for a dead account.
        # Deleting the authorization codes too — they are short-lived and
        # carry no retention value.
        db.query(OAuthRefreshTokenRow).filter(
            OAuthRefreshTokenRow.user_id == user_id
        ).delete()
        db.query(OAuthAuthorizationCodeRow).filter(
            OAuthAuthorizationCodeRow.user_id == user_id
        ).delete()
        user = db.get(UserRow, user_id)
        email_lower = normalize_email(user.email or "") if user else ""
        db.query(UserRow).filter(UserRow.id == user_id).delete()
        # Magic-link tokens are keyed on email, not user_id, and keep the address
        # and requesting IP. An unused one would also recreate the account.
        # Compare in Python too: MySQL's collation equates lookalike addresses
        # (see auth.users). After the user row: same lock order as consuming.
        if email_lower:
            for token in db.query(MagicLinkTokenRow).filter(
                MagicLinkTokenRow.email == email_lower
            ):
                if token.email == email_lower:
                    db.delete(token)

        # Signup log: keep the row (IP/domain limits must still count a
        # deleted account, or create-delete-create bypasses them) but drop
        # the address. Purged after 90 days anyway.
        db.query(SignupEventRow).filter(SignupEventRow.user_id == user_id).update(
            {SignupEventRow.email: ""}, synchronize_session=False
        )

        logger.info("Account deleted for user %s", user_id)

        response = Response(status_code=204)
        response.delete_cookie(COOKIE_NAME, path="/", domain=get_cookie_domain())
        return response

    # App tickets (designs/auth.md, "App tickets"): always mounted, but both
    # endpoints answer 404 until APP_TICKET_AUDIENCES names an app.
    from flyfun_common.auth.app_ticket import build_app_ticket_router

    router.include_router(build_app_ticket_router())

    # Mount magic-link sub-router only when an email callback is wired.
    # The /request endpoint itself returns 503 if the callback is None, but
    # gating the include keeps /auth/providers honest and avoids surprise
    # endpoints when the feature is off.
    if magic_link_enabled:
        from flyfun_common.auth.magic_link import build_magic_link_router

        router.include_router(
            build_magic_link_router(
                send_magic_link_email=send_magic_link_email,
                on_new_user=on_new_user,
                on_signup_refused=on_signup_refused,
            )
        )

    return router


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=get_jwt_cookie_max_age(),
        **get_session_cookie_attrs(),
    )
