"""Autorouter OAuth2 integration: link/unlink user accounts, token storage.

Autorouter uses a standard OAuth2 Authorization Code flow. Unlike
Google/Apple, this is NOT a login provider — it links an existing
flyfun user to their Autorouter account so we can call the Autorouter
API on their behalf (NOTAMs, flight plans, weather).

Tokens last ~1 year with no refresh mechanism.  When expired, the user
must re-link.

Also hosts the small read client for the user's recent routes
(``router/logs``), which several flyfun apps offer as an "Import from
Autorouter" picker. It lives here rather than in each app because this module
already owns the token: one copy of the payload quirks, one place that clears a
revoked token.

Linking can start from three places, and the callback returns to each:

* the web Settings page (cookie auth) → ``success_redirect``;
* any other web page (cookie auth + ``?next=/path``) → back to that page
  with ``autorouter=linked`` added;
* a native app, which has only a bearer token that an in-app browser can't
  send: it POSTs ``/autorouter/link-ticket`` for a short-lived signed URL,
  opens that in ``ASWebAuthenticationSession``, is sent back to
  ``{scheme}://autorouter/callback?status=authorized&code=…`` (or
  ``status=error&reason=…``), and redeems the code with its bearer token at
  ``POST /autorouter/link-complete``.

Why the app path doesn't store the token at the callback: the ticket URL is a
bearer-less capability. If the callback stored the token for the ticket's user,
an attacker could mint a ticket for their own account, get a victim to approve
on autorouter.aero, and end up holding the victim's Autorouter token (an
account-linking CSRF). Instead the token only lands once the *same* flyfun
user redeems the code from their app — the victim's app would fail that check,
and the attacker never sees the code, which goes to the victim's device.

Env vars:
    AUTOROUTER_CLIENT_ID      – registered app ID (e.g. "flyfun_weather")
    AUTOROUTER_CLIENT_SECRET  – app secret from Autorouter
"""

from __future__ import annotations

import json
import logging
import os
import secrets
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
import jwt
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from flyfun_common.auth.config import (
    get_allowed_callback_schemes,
    get_jwt_secret,
    get_jwt_secrets,
    public_url_for,
)
from flyfun_common.auth.jwt_utils import JWT_ALGORITHM, decode_token
from flyfun_common.auth.router import _is_safe_relative_path
from flyfun_common.credentials import load_encrypted_creds, save_encrypted_creds
from flyfun_common.encryption import decrypt, encrypt
from flyfun_common.db.deps import (
    current_user_id,
    get_db,
    optional_first_party_user_id,
    require_first_party_session,
)

logger = logging.getLogger(__name__)

AUTOROUTER_AUTHORIZE_URL = "https://www.autorouter.aero/authorize"
AUTOROUTER_TOKEN_URL = "https://api.autorouter.aero/v1.0/oauth2/token"
AUTOROUTER_LOGS_URL = "https://api.autorouter.aero/v1.0/router/logs"

_CREDS_KEY = "autorouter"

# A link ticket only has to survive the tap between the app asking for it and
# the in-app browser opening it, so it is short. It authenticates *starting*
# the flow only; see the module docstring for why storing the token waits for
# ``/autorouter/link-complete``.
LINK_TICKET_TTL_SECONDS = 120
_LINK_TICKET_PURPOSE = "autorouter_link"

# The code handed back to the app: signed, short-lived, and carrying the
# Autorouter token Fernet-encrypted so it is opaque on the device and in logs.
LINK_CODE_TTL_SECONDS = 120
_LINK_CODE_PURPOSE = "autorouter_link_complete"

# Session key recording where the callback should send the user.
_RETURN_KEY = "autorouter_return"


def create_link_ticket(user_id: str, scheme: str, secret: str) -> str:
    """Sign a short-lived ticket that authenticates ``/autorouter/link``.

    ``scheme`` is bound into the ticket so the app callback can't be swapped for
    another app's scheme after the ticket is issued.
    """
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": _LINK_TICKET_PURPOSE,
        "uid": user_id,
        "scheme": scheme,
        "iat": now,
        "exp": now + timedelta(seconds=LINK_TICKET_TTL_SECONDS),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_link_ticket(
    ticket: str, secret: str | Sequence[str], *, verify_exp: bool = True
) -> dict:
    """Validate a link ticket (signature, expiry, purpose); raise if invalid."""
    claims = decode_token(ticket, secret, options={"verify_exp": verify_exp})
    if (
        claims.get("purpose") != _LINK_TICKET_PURPOSE
        or not claims.get("uid")
        or claims.get("scheme") not in get_allowed_callback_schemes()
    ):
        raise jwt.InvalidTokenError("not an autorouter link ticket")
    return claims


def create_link_code(user_id: str, token_data: dict, secret: str) -> str:
    """Sign a one-time code that lets ``user_id`` store ``token_data``."""
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": _LINK_CODE_PURPOSE,
        "uid": user_id,
        "tok": encrypt(json.dumps(token_data)),
        "iat": now,
        "exp": now + timedelta(seconds=LINK_CODE_TTL_SECONDS),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_link_code(code: str, secret: str | Sequence[str]) -> tuple[str, dict]:
    """Validate a link code; return ``(user_id, token_data)`` or raise."""
    claims = decode_token(code, secret)
    if claims.get("purpose") != _LINK_CODE_PURPOSE or not claims.get("uid") or not claims.get("tok"):
        raise jwt.InvalidTokenError("not an autorouter link code")
    return claims["uid"], json.loads(decrypt(claims["tok"]))


def _with_query_param(path: str, key: str, value: str) -> str:
    """``path`` with ``key=value`` added to (or replacing it in) its query string."""
    parts = urlsplit(path)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != key]
    query.append((key, value))
    return urlunsplit(parts._replace(query=urlencode(query)))


def _app_callback_url(scheme: str, status: str, **params: str) -> str:
    return f"{scheme}://autorouter/callback?{urlencode({'status': status, **params})}"


class LinkTicketRequest(BaseModel):
    scheme: str


class LinkCompleteRequest(BaseModel):
    code: str


def _get_client_id() -> str:
    return os.environ.get("AUTOROUTER_CLIENT_ID", "")


def _get_client_secret() -> str:
    return os.environ.get("AUTOROUTER_CLIENT_SECRET", "")


def _store_token(db: Session, user_id: str, token_data: dict) -> None:
    """Store the Autorouter access token in encrypted credentials."""
    creds = load_encrypted_creds(db, user_id) or {}
    creds[_CREDS_KEY] = {
        "access_token": token_data["access_token"],
        "token_type": token_data.get("token_type", "bearer"),
        "expires_in": token_data.get("expires_in"),
        "linked_at": datetime.now(timezone.utc).isoformat(),
    }
    save_encrypted_creds(db, user_id, creds)


def get_autorouter_token(db: Session, user_id: str) -> str | None:
    """Retrieve the stored Autorouter access token for a user.

    Returns the token string, or None if the user hasn't linked.
    """
    creds = load_encrypted_creds(db, user_id)
    if not creds:
        return None
    ar = creds.get(_CREDS_KEY)
    if not ar:
        return None
    return ar.get("access_token")


def create_autorouter_router(*, success_redirect: str = "/settings.html?autorouter=linked") -> APIRouter:
    """Create a router for Autorouter OAuth account linking.

    Provides:
        POST /autorouter/link-ticket       – native app: short-lived URL that starts linking
        POST /autorouter/link-complete     – native app: redeem the callback code (stores token)
        GET  /autorouter/link              – start OAuth flow (redirects to Autorouter)
        GET  /auth/callback/autorouter     – handle redirect back from Autorouter
        GET  /autorouter/status            – check if user has linked account
        POST /autorouter/unlink            – remove stored token

    Linking and unlinking need a signed-in session (cookie or app JWT); an
    API token can only read the link status.
    """
    router = APIRouter(tags=["autorouter"])

    def _callback_redirect_uri(request: Request) -> str:
        return public_url_for(request, "autorouter_callback")

    @router.post("/autorouter/link-ticket")
    async def link_ticket(
        body: LinkTicketRequest,
        request: Request,
        user_id: str = Depends(require_first_party_session),
    ):
        """Return a short-lived URL a native app opens to start linking.

        The app authenticates this call with its bearer token; the returned URL
        carries a signed ticket instead, because an in-app browser session
        can't send the app's ``Authorization`` header.
        """
        if not _get_client_id():
            raise HTTPException(
                status_code=503,
                detail="Autorouter integration is not configured",
            )
        if body.scheme not in get_allowed_callback_schemes():
            raise HTTPException(status_code=400, detail="Invalid URL scheme")

        ticket = create_link_ticket(user_id, body.scheme, get_jwt_secret())
        url = public_url_for(request, "autorouter_link") + "?" + urlencode({"ticket": ticket})
        return {"url": url, "expires_in": LINK_TICKET_TTL_SECONDS}

    @router.get("/autorouter/link", name="autorouter_link")
    async def link(
        request: Request,
        ticket: str | None = None,
        next: str | None = None,
        cookie_user_id: str | None = Depends(optional_first_party_user_id),
    ):
        """Redirect the user to Autorouter's authorization page.

        Authenticated by a ``ticket`` from ``/autorouter/link-ticket`` (native
        app) or by the web session cookie. ``next`` (web only, same-origin
        path) is where to land after linking; invalid values are dropped.
        """
        client_id = _get_client_id()
        if not client_id:
            raise HTTPException(
                status_code=503,
                detail="Autorouter integration is not configured",
            )

        if ticket:
            try:
                claims = decode_link_ticket(ticket, get_jwt_secrets())
            except jwt.ExpiredSignatureError:
                # Genuine but stale (the pilot sat on the sheet): send them
                # back to the app, which offers a retry, rather than leaving a
                # JSON error in the in-app browser. The signature is still
                # checked, so the scheme is one we issued.
                try:
                    stale = decode_link_ticket(ticket, get_jwt_secrets(), verify_exp=False)
                except jwt.InvalidTokenError:
                    raise HTTPException(status_code=401, detail="Invalid link ticket")
                return RedirectResponse(
                    url=_app_callback_url(stale["scheme"], "error", reason="expired"),
                    status_code=302,
                )
            except jwt.InvalidTokenError:
                raise HTTPException(
                    status_code=401,
                    detail="Link expired, please try again from the app",
                )
            user_id = claims["uid"]
            destination: dict = {"scheme": claims["scheme"]}
        elif cookie_user_id:
            user_id = cookie_user_id
            destination = {"next": next} if next and _is_safe_relative_path(next) else {}
        else:
            raise HTTPException(status_code=401, detail="Not authenticated")

        # Generate state token and store in session for CSRF protection
        state = secrets.token_urlsafe(32)
        request.session["autorouter_state"] = state
        request.session["autorouter_user_id"] = user_id
        request.session[_RETURN_KEY] = destination

        authorize_url = f"{AUTOROUTER_AUTHORIZE_URL}?" + urlencode({
            "client_id": client_id,
            "redirect_uri": _callback_redirect_uri(request),
            "response_type": "code",
            "state": state,
        })
        return RedirectResponse(url=authorize_url, status_code=302)

    @router.get("/auth/callback/autorouter", name="autorouter_callback")
    async def callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        db: Session = Depends(get_db, scope="function"),
    ):
        """Exchange the authorization code for an access token."""
        # Validate state to prevent CSRF
        expected_state = request.session.pop("autorouter_state", None)
        user_id = request.session.pop("autorouter_user_id", None)
        destination = request.session.pop(_RETURN_KEY, None) or {}
        app_scheme = destination.get("scheme")

        def fail(status_code: int, detail: str, reason: str):
            # A native app is waiting on its custom-scheme callback; an HTTP
            # error page would strand the pilot inside the in-app browser.
            if app_scheme:
                return RedirectResponse(
                    url=_app_callback_url(app_scheme, "error", reason=reason), status_code=302
                )
            raise HTTPException(status_code=status_code, detail=detail)

        if not state or state != expected_state:
            return fail(400, "Invalid OAuth state", "invalid_state")

        if not user_id:
            return fail(401, "Session expired, please retry", "session_expired")

        if not code:
            # Autorouter sends ``error`` (e.g. access_denied) when the pilot
            # declines on its consent page.
            if error:
                return fail(400, "Autorouter authorization was declined", "denied")
            return fail(400, "No authorization code received", "no_code")

        # Exchange code for token — must happen within 30 seconds. Every
        # failure goes through fail(): a raw 500 would strand an app user in
        # the in-app browser.
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    AUTOROUTER_TOKEN_URL,
                    data={
                        "grant_type": "authorization_code",
                        "client_id": _get_client_id(),
                        "client_secret": _get_client_secret(),
                        "code": code,
                        "redirect_uri": _callback_redirect_uri(request),
                    },
                )
        except httpx.HTTPError as exc:
            logger.warning("Autorouter token exchange unreachable: %s", exc)
            return fail(
                502, "Failed to exchange authorization code with Autorouter", "exchange_failed"
            )

        if resp.status_code != 200:
            logger.warning(
                "Autorouter token exchange failed: %s %s",
                resp.status_code,
                resp.text,
            )
            return fail(
                502, "Failed to exchange authorization code with Autorouter", "exchange_failed"
            )

        try:
            token_data = resp.json()
        except ValueError:
            token_data = None
        if not isinstance(token_data, dict) or "access_token" not in token_data:
            logger.warning("Autorouter token response missing access_token: %s", token_data)
            return fail(502, "Invalid token response from Autorouter", "exchange_failed")

        if app_scheme:
            # Not stored yet: the app redeems this with its own bearer token
            # (``/autorouter/link-complete``), which is what ties the Autorouter
            # account to the user actually holding the app.
            code = create_link_code(user_id, token_data, get_jwt_secret())
            return RedirectResponse(
                url=_app_callback_url(app_scheme, "authorized", code=code), status_code=302
            )

        await run_in_threadpool(_store_token, db, user_id, token_data)
        logger.info("User %s linked Autorouter account", user_id)

        if destination.get("next"):
            redirect = _with_query_param(destination["next"], "autorouter", "linked")
        else:
            redirect = success_redirect
        return RedirectResponse(url=redirect, status_code=302)

    @router.post("/autorouter/link-complete")
    def link_complete(
        body: LinkCompleteRequest,
        user_id: str = Depends(require_first_party_session),
        db: Session = Depends(get_db, scope="function"),
    ):
        """Store the Autorouter token from an app callback's code.

        The code must have been issued for this same user — that check is the
        defence against a ticket minted by someone else being approved here.
        Redeeming twice just stores the same token again.
        """
        try:
            code_user_id, token_data = decode_link_code(body.code, get_jwt_secrets())
        except (jwt.InvalidTokenError, InvalidToken, ValueError):
            raise HTTPException(status_code=400, detail="Invalid or expired link code")
        if code_user_id != user_id:
            logger.warning(
                "Autorouter link code for user %s redeemed by user %s — rejected",
                code_user_id, user_id,
            )
            raise HTTPException(status_code=403, detail="Link code belongs to another account")

        _store_token(db, user_id, token_data)
        logger.info("User %s linked Autorouter account (app)", user_id)
        return {"linked": True}

    @router.get("/autorouter/status")
    def status(
        user_id: str = Depends(current_user_id),
        db: Session = Depends(get_db, scope="function"),
    ):
        """Check whether the user has a linked Autorouter account."""
        creds = load_encrypted_creds(db, user_id)
        ar = (creds or {}).get(_CREDS_KEY)
        return {
            "linked": ar is not None,
            "linked_at": ar.get("linked_at") if ar else None,
        }

    @router.post("/autorouter/unlink")
    def unlink(
        user_id: str = Depends(require_first_party_session),
        db: Session = Depends(get_db, scope="function"),
    ):
        """Remove stored Autorouter credentials."""
        creds = load_encrypted_creds(db, user_id) or {}
        if _CREDS_KEY in creds:
            del creds[_CREDS_KEY]
            save_encrypted_creds(db, user_id, creds)
            logger.info("User %s unlinked Autorouter account", user_id)
        return {"linked": False}

    return router


# ---------------------------------------------------------------------------
# Recent routes ("Import from Autorouter")
# ---------------------------------------------------------------------------


class AutorouterRoute(BaseModel):
    """One row in an "Import from Autorouter" picker.

    A curated subset of an Autorouter ``router/logs`` entry: enough to render a
    picker row, plus the raw ``fplan`` the consumer parses into a route. Apps
    parse the plan with their own ICAO FPL parser (``euro_aip.parse_icao_fpl``
    server-side, ``RZFlight.ICAOFlightPlanParser`` on iOS) rather than this
    module growing a parser it doesn't need.
    """

    routeid: str
    departure: str
    destination: str
    departure_name: str | None = None
    destination_name: str | None = None
    departure_time: str | None = None  # ISO 8601 UTC, derived from Unix epoch
    fplan: str
    route_distance_nm: int | None = None
    aircraft_description: str | None = None
    callsign: str | None = None


class AutorouterRoutesResponse(BaseModel):
    routes: list[AutorouterRoute] = []


class AutorouterLinkStatus(BaseModel):
    """Whether this user has a usable Autorouter token.

    Answered from stored credentials alone — no call to Autorouter — so a
    client can ask on every screen that offers an Autorouter feature and
    present it as unavailable-with-a-reason up front, rather than sending the
    pilot into a picker that can only fail with a 409.
    """

    linked: bool


class AutorouterNotLinked(Exception):
    """No usable Autorouter token for this user (never linked, or revoked)."""


class AutorouterUnavailable(Exception):
    """Autorouter could not be reached, or answered with something unusable.

    ``detail`` separates "we never got an answer" from "the answer made no
    sense", which the HTTP endpoints surface as distinct 502 details so a client
    can tell a transient network problem from an upstream change.
    """

    def __init__(self, message: str, detail: str = "autorouter_unreachable") -> None:
        super().__init__(message)
        self.detail = detail


def clear_autorouter_token(db: Session, user_id: str) -> None:
    """Remove the stored Autorouter access token after a 401.

    Only touches the ``autorouter`` key inside the encrypted-creds blob, so any
    other credentials the user has stored are preserved. After this returns,
    ``/autorouter/status`` reports the account as unlinked and the app can
    prompt for a re-link.
    """
    creds = load_encrypted_creds(db, user_id) or {}
    if _CREDS_KEY in creds:
        del creds[_CREDS_KEY]
        save_encrypted_creds(db, user_id, creds)


def _epoch_to_iso(value: object) -> str | None:
    """Convert an Autorouter Unix-epoch field to ISO 8601 UTC."""
    try:
        epoch = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if epoch <= 0:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _coerce_int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


# The /logs endpoint historically returned a bare JSON array; the current
# implementation wraps it in a dict. Known wrapper keys are checked before
# falling back to "the first list value", so an unrelated list Autorouter might
# add later (pagination links, say) can't silently be read as the routes.
_ROUTES_LIST_KEYS = ("logs", "items", "routes", "data", "results")


def _extract_entries(payload: object) -> list[dict]:
    """Pull the list of log entries out of whatever shape Autorouter returned."""
    if isinstance(payload, list):
        entries: object = payload
    elif isinstance(payload, dict):
        entries = next(
            (payload[key] for key in _ROUTES_LIST_KEYS if isinstance(payload.get(key), list)),
            None,
        )
        if entries is None:
            entries = next((v for v in payload.values() if isinstance(v, list)), None)
        if entries is None:
            logger.warning(
                "Autorouter router/logs returned a dict with no list value; keys=%r",
                list(payload.keys()),
            )
            raise AutorouterUnavailable(
                "router/logs returned a dict with no list value",
                detail="autorouter_upstream_error",
            )
    else:
        logger.warning(
            "Autorouter router/logs returned unexpected payload shape: %r",
            type(payload).__name__,
        )
        raise AutorouterUnavailable(
            f"router/logs returned {type(payload).__name__}",
            detail="autorouter_upstream_error",
        )
    return [entry for entry in entries if isinstance(entry, dict)]


def parse_recent_routes(payload: object) -> list[AutorouterRoute]:
    """Normalise a ``router/logs`` payload into picker rows.

    Pure, so the payload quirks are unit-testable without a network or a DB.
    Rows missing any field needed to render *or* to import are dropped rather
    than surfaced half-usable.
    """
    routes: list[AutorouterRoute] = []
    for entry in _extract_entries(payload):
        fplan = entry.get("fplan")
        routeid = entry.get("routeid")
        departure = entry.get("departure")
        destination = entry.get("destination")
        if not (fplan and routeid and departure and destination):
            continue
        routes.append(
            AutorouterRoute(
                routeid=str(routeid),
                departure=str(departure),
                destination=str(destination),
                departure_name=entry.get("departurename") or None,
                destination_name=entry.get("destinationname") or None,
                departure_time=_epoch_to_iso(entry.get("departuretime")),
                fplan=str(fplan),
                route_distance_nm=_coerce_int(entry.get("routedistance")),
                aircraft_description=entry.get("aircraftdescription") or None,
                callsign=entry.get("callsign") or None,
            )
        )
    return routes


def list_recent_routes(token: str, limit: int = 25, *, timeout: float = 15.0) -> list[AutorouterRoute]:
    """Fetch the recent routes for an Autorouter bearer token.

    Raises ``AutorouterNotLinked`` on a 401 (the token is expired or revoked)
    and ``AutorouterUnavailable`` for anything else that leaves us without a
    usable list.
    """
    try:
        response = httpx.get(
            AUTOROUTER_LOGS_URL,
            # `order`/`sort` keep the newest route first, which is what a
            # picker wants and what flyfun-weather's copy of this call asked
            # for before it moved here.
            params={
                "limit": max(1, min(limit, 100)),
                "order": "desc",
                "sort": "departuretime",
            },
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        logger.warning("Autorouter router/logs request failed: %s", exc)
        raise AutorouterUnavailable("autorouter unreachable") from exc

    if response.status_code == 401:
        raise AutorouterNotLinked("autorouter rejected the stored token")
    if response.status_code != 200:
        logger.warning(
            "Autorouter router/logs returned %s: %s",
            response.status_code,
            response.text[:200],
        )
        raise AutorouterUnavailable(
            f"autorouter returned {response.status_code}",
            detail="autorouter_upstream_error",
        )

    try:
        payload = response.json()
    except ValueError as exc:
        logger.warning("Autorouter router/logs returned non-JSON")
        raise AutorouterUnavailable(
            "autorouter returned non-JSON", detail="autorouter_upstream_error"
        ) from exc

    return parse_recent_routes(payload)


def fetch_recent_routes(
    db: Session,
    user_id: str,
    limit: int = 25,
    *,
    token_loader: Callable[[Session, str], str | None] | None = None,
) -> list[AutorouterRoute]:
    """Recent Autorouter routes for a flyfun user.

    ``token_loader`` exists so an app with a richer token story can pass its own
    (flyfun-weather exchanges dev username/password credentials for a token).
    ``None`` means the stored OAuth token, resolved *at call time* rather than
    bound as a default argument: a default is captured when the function is
    defined, which would make the resolution invisible to a test or a caller
    that replaces it on the module.

    A 401 means the stored token is dead, so it is cleared before re-raising:
    the user is then reported as unlinked and prompted to re-link rather than
    hitting the same 401 on every visit.
    """
    loader = token_loader or get_autorouter_token
    token = loader(db, user_id)
    if not token:
        raise AutorouterNotLinked("no autorouter token stored")
    try:
        return list_recent_routes(token, limit)
    except AutorouterNotLinked:
        clear_autorouter_token(db, user_id)
        raise


def create_autorouter_routes_router(
    *,
    prefix: str = "/api/autorouter",
    token_loader: Callable[[Session, str], str | None] | None = None,
) -> APIRouter:
    """Mountable Autorouter read endpoints for an "Import from Autorouter" picker.

    ``GET {prefix}/routes`` answers 409 ``autorouter_not_linked`` when there is
    no usable token, which is the client's cue to point the pilot at the
    account-linking page, and 502 when Autorouter itself is the problem.

    ``GET {prefix}/status`` answers the same question without fetching
    anything, so a client can grey the feature with its reason before the pilot
    taps it.
    """
    router = APIRouter(prefix=prefix, tags=["autorouter"])

    @router.get("/status", response_model=AutorouterLinkStatus)
    def link_status(
        user_id: str = Depends(current_user_id),
        db: Session = Depends(get_db, scope="function"),
    ) -> AutorouterLinkStatus:
        loader = token_loader or get_autorouter_token
        return AutorouterLinkStatus(linked=bool(loader(db, user_id)))

    @router.get("/routes", response_model=AutorouterRoutesResponse)
    def list_routes(
        limit: int = 25,
        user_id: str = Depends(current_user_id),
        db: Session = Depends(get_db, scope="function"),
    ) -> AutorouterRoutesResponse:
        try:
            routes = fetch_recent_routes(db, user_id, limit, token_loader=token_loader)
        except AutorouterNotLinked:
            raise HTTPException(status_code=409, detail="autorouter_not_linked")
        except AutorouterUnavailable as exc:
            raise HTTPException(status_code=502, detail=exc.detail)
        return AutorouterRoutesResponse(routes=routes)

    return router
