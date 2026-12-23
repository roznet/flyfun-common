"""OAuth 2.1 authorization server router for MCP connectors."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from html import escape as html_escape
from urllib.parse import quote, unquote_plus, urlencode, urlparse

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, update
from sqlalchemy.orm import Session

from flyfun_common.admin import generate_api_token, hash_token
from flyfun_common.auth.config import is_dev_mode
from flyfun_common.auth.oauth_resume import clear_oauth_next, stash_oauth_next
from flyfun_common.db.deps import (
    get_db,
    issued_before_epoch,
    optional_first_party_user_id,
)
from flyfun_common.db.models import ApiTokenRow, UserRow
from flyfun_common.db.serial import serialized
from flyfun_common.oauth.models import (
    OAuthAuthorizationCodeRow,
    OAuthClientRow,
    OAuthRefreshTokenRow,
)
from flyfun_common.oauth.pkce import verify_pkce_s256

logger = logging.getLogger(__name__)

_CODE_LIFETIME = timedelta(minutes=10)
# A refresh token presented again after it was rotated is refused. If the
# rotation is older than this, the token is treated as stolen and every token
# of that client for that user is revoked; within it, the repeat is taken for
# a client's retry or a concurrent refresh and only refused.
REFRESH_REUSE_GRACE = timedelta(seconds=60)
#: How far in the future a rotation stamp may sit and still count as a
#: rotation. MySQL ``DATETIME`` without fractional seconds *rounds* (default
#: sql_mode), so a rotation at 12:00:00.6 is stored as 12:00:01: a retry in
#: the same second then sees the stamp up to 0.5 s ahead of ``now``. Without
#: this slack that retry looked like theft and revoked the grant it had just
#: been issued. A token revoked outright keeps its real expiry, days ahead.
REFRESH_ROTATION_CLOCK_SLACK = timedelta(seconds=1)


# --- Request / response models ---


# oauth_clients.client_name is String(256); longer names used to reach MySQL
# and fail as a 500 (DataError 1406). Validate here so it's a 422.
MAX_CLIENT_NAME_LENGTH = 256


class RegisterRequest(BaseModel):
    client_name: str = Field(max_length=MAX_CLIENT_NAME_LENGTH)
    redirect_uris: list[str]
    grant_types: list[str] = ["authorization_code", "refresh_token"]
    token_endpoint_auth_method: str | None = None


# --- Helpers ---

_TOKEN_ENDPOINT_METHODS = frozenset({"client_secret_post", "client_secret_basic"})


def _basic_client_credentials(header: str | None) -> tuple[str, str] | None:
    """(client_id, client_secret) from an ``Authorization: Basic`` header.

    None when the header is absent or another scheme; ValueError when it is
    Basic but malformed. Per RFC 6749 §2.3.1 both parts are form-urlencoded
    before base64, so they are unquoted after the split.
    """
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("malformed Basic credentials") from exc
    if ":" not in decoded:
        raise ValueError("malformed Basic credentials")
    raw_id, _, raw_secret = decoded.partition(":")
    return unquote_plus(raw_id), unquote_plus(raw_secret)


def _loggable(value: str | None, limit: int = 64) -> str:
    """Unauthenticated input for a log line: repr() so a newline or control
    character cannot forge a line, truncated so a misplaced secret or a huge
    value is not written out whole."""
    if value is None:
        return "-"
    return repr(value[:limit]) + ("…" if len(value) > limit else "")


def _log_rejected_token_request(description: str, method: str, client_id: str | None) -> None:
    """How the credentials arrived (basic/form/none), never their values."""
    logger.warning(
        "OAuth token request rejected: %s (client_id=%s, credentials via %s)",
        description, _loggable(client_id), method,
    )


def _invalid_client(method: str, client_id: str | None, description: str) -> JSONResponse:
    """401 invalid_client, logged with how the credentials arrived."""
    _log_rejected_token_request(description, method, client_id)
    headers = {"WWW-Authenticate": 'Basic realm="oauth"'} if method == "basic" else None
    return JSONResponse(
        {"error": "invalid_client", "error_description": description},
        status_code=401,
        headers=headers,
    )


def _oauth_error_redirect(
    redirect_uri: str, error: str, state: str | None, description: str = ""
) -> HTMLResponse:
    """Build an OAuth error redirect per RFC 6749 §4.1.2.1.

    Uses JS + meta-refresh instead of HTTP 303 — some OAuth clients
    intercept form submissions via fetch(), which mishandles HTTP redirects.
    """
    params: dict[str, str] = {"error": error}
    if description:
        params["error_description"] = description
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return _redirect_page(f"{redirect_uri}{sep}{urlencode(params)}")


def _js_string_literal(value: str) -> str:
    """A JS string literal that is safe inside an inline ``<script>``.

    ``json.dumps`` alone escapes quotes but not ``<``, ``>`` or ``&``, so a
    value containing ``</script>`` would close the script element and inject
    markup. Those are emitted as ``\\uXXXX`` escapes, which decode back to
    the same string (non-ASCII, incl. U+2028/2029, is already escaped by
    ``json.dumps``'s default ``ensure_ascii``).
    """
    return (
        json.dumps(value)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _redirect_page(url: str) -> HTMLResponse:
    """Redirect via meta-refresh + JS instead of HTTP 303.

    Some OAuth clients (claude.ai) intercept form submissions via fetch(),
    which mishandles HTTP redirects. ``url`` embeds the client's registered
    redirect_uri, which is attacker-chosen under open registration, so it is
    escaped for each context it lands in.
    """
    return HTMLResponse(
        content=(
            f'<html><head><meta http-equiv="refresh" content="0;url={html_escape(url)}">'
            f'</head><body><script>window.location.href={_js_string_literal(url)};</script>'
            f'<p>Redirecting...</p></body></html>'
        ),
    )


# Characters RFC 3986 never allows in a URI. Rejecting them at registration
# keeps markup and whitespace out of stored redirect URIs altogether; output
# escaping in _redirect_page remains the primary defence.
_FORBIDDEN_URI_CHARS = re.compile(r'[\x00-\x20\x7f<>"`{}|\\^]')


def _validate_redirect_uri(uri: str) -> bool:
    """HTTPS, http-loopback (dev), or an RFC 8252 private-use scheme (native apps)."""
    if _FORBIDDEN_URI_CHARS.search(uri):
        return False
    parsed = urlparse(uri)
    if parsed.scheme == "https":
        return True
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"):
        return True
    # RFC 8252 §7.1 private-use URI scheme — reverse-domain, e.g. net.ro-z.app://cb
    if parsed.scheme and "." in parsed.scheme and parsed.scheme not in ("http", "https"):
        return True
    return False


def _consent_fingerprint(
    client_id: str, redirect_uri: str, scope: str, code_challenge: str
) -> str:
    """Stable hash of the request-defining authorization params.

    Stored in the session at consent-render time and re-checked on the consent
    POST so an "Authorize" can only ever grant the *exact* client / redirect /
    scope / PKCE challenge the user was shown — a CSRF'd or swapped POST that
    carries different hidden fields no longer matches the session and is
    rejected. Without this, the CSRF token alone is not bound to any particular
    request, so a single valid token could approve a different client/scope.
    """
    raw = "\x1f".join([client_id, redirect_uri, scope or "", code_challenge])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _redirect_target_label(redirect_uri: str) -> str:
    """Where approving sends the user: the host, or the app scheme."""
    parsed = urlparse(redirect_uri)
    if parsed.scheme in ("http", "https"):
        return parsed.hostname or redirect_uri
    return f"{parsed.scheme}:// (an app on your device)"


def _host_is_trusted(redirect_uri: str, trusted_hosts: frozenset[str]) -> bool:
    parsed = urlparse(redirect_uri)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return any(host == t or host.endswith("." + t) for t in trusted_hosts)


def _render_consent_page(
    *,
    app_name: str,
    client_name: str,
    user_email: str,
    permissions: list[str],
    redirect_target: str,
    verified: bool,
    # Hidden form fields for the POST
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str,
    scope: str,
    csrf_token: str,
) -> HTMLResponse:
    """Render the OAuth consent screen as server-side HTML."""
    # Escape all user-controlled values to prevent XSS
    client_name = html_escape(client_name)
    user_email = html_escape(user_email)
    app_name = html_escape(app_name)
    redirect_target = html_escape(redirect_target)
    unverified_note = (
        ""
        if verified
        else (
            '<p class="warn"><strong>Unverified app.</strong> Its name was chosen by '
            f"whoever registered it, not checked by {app_name}. Only continue if you "
            "started connecting this app yourself.</p>"
        )
    )

    permission_items = "\n".join(
        f'<li>{html_escape(p)}</li>' for p in permissions
    )

    hidden_fields = ""
    for name, value in [
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", code_challenge),
        ("code_challenge_method", code_challenge_method),
        ("state", state),
        ("scope", scope),
        ("csrf_token", csrf_token),
    ]:
        hidden_fields += (
            f'<input type="hidden" name="{name}" value="{html_escape(value)}">\n'
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize – {app_name}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #f5f5f5; display: flex; justify-content: center; padding: 40px 16px; }}
  .card {{ background: #fff; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
           max-width: 420px; width: 100%; padding: 32px; }}
  h1 {{ font-size: 20px; margin-bottom: 16px; }}
  .client {{ font-weight: 600; }}
  p {{ color: #555; line-height: 1.5; margin-bottom: 12px; }}
  ul {{ margin: 0 0 20px 20px; color: #333; line-height: 1.8; }}
  .user {{ background: #f0f0f0; border-radius: 6px; padding: 8px 12px; margin-bottom: 24px;
           font-size: 14px; color: #555; }}
  .buttons {{ display: flex; gap: 12px; }}
  button {{ flex: 1; padding: 10px; border: none; border-radius: 8px; font-size: 15px;
            cursor: pointer; font-weight: 500; }}
  .approve {{ background: #2563eb; color: #fff; }}
  .approve:hover {{ background: #1d4ed8; }}
  .deny {{ background: #e5e7eb; color: #333; }}
  .deny:hover {{ background: #d1d5db; }}
  .target {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }}
  .warn {{ background: #fef3c7; color: #78350f; border-radius: 6px; padding: 8px 12px; }}
</style>
</head>
<body>
<div class="card">
  <h1>{app_name}</h1>
  <p><span class="client">{client_name}</span> wants to access your account.</p>
  <p>Approving sends you to <span class="target">{redirect_target}</span>.</p>
  {unverified_note}
  <p>This will allow the app to:</p>
  <ul>
    {permission_items}
  </ul>
  <div class="user">Logged in as {user_email}</div>
  <form method="post" action="/oauth/authorize">
    {hidden_fields}
    <div class="buttons">
      <button type="submit" name="action" value="deny" class="deny">Cancel</button>
      <button type="submit" name="action" value="approve" class="approve">Authorize</button>
    </div>
  </form>
</div>
</body>
</html>"""
    return HTMLResponse(content=html)


# --- Router factory ---


def create_oauth_router(
    *,
    app_name: str = "FlyFun",
    scopes: dict[str, list[str]] | None = None,
    default_scope: str | None = None,
    login_path: str = "/auth/login/google",
    token_expiry_days: int = 7,
    refresh_token_days: int = 90,
    register_rate_per_hour: int = 5,
    register_global_per_hour: int = 50,
    trusted_redirect_hosts: list[str] | tuple[str, ...] | frozenset[str] = (),
) -> APIRouter:
    """Create and return a FastAPI router implementing OAuth 2.1 for MCP clients.

    ``scopes`` maps each supported scope name to the human-readable permission
    descriptions shown on the consent screen when that scope is requested. The
    consent page renders the union of descriptions for exactly the scopes the
    client asked for — so a ``flights:read`` request never shows (or grants)
    more than read access, and a broad scope like ``mcp`` shows full access.

    ``default_scope`` is used only when a client omits ``scope`` entirely. It
    defaults to ``None``, which makes ``scope`` effectively required: an omitted
    scope is rejected with ``invalid_scope`` rather than silently granting a
    broad default. Set it to a specific scope only if you deliberately want
    omitted-scope requests to receive that scope.

    ``refresh_token_days`` bounds OAuth refresh-token lifetime. Expiry is
    *sliding* — each rotation issues a token valid for another window — so an
    actively-used connector never forces a re-login, while a refresh token for a
    connection left idle past the window (or a leaked, forgotten one) expires.

    ``register_rate_per_hour`` / ``register_global_per_hour`` throttle Dynamic
    Client Registration (RFC 7591 keeps registration open, but unbounded it is a
    DB-spam / consent-phishing-client factory): a per-IP and a global sliding
    window over the last hour, both skipped in dev mode.

    ``trusted_redirect_hosts`` lists the https hosts (a subdomain matches too)
    of clients the operator vouches for, e.g. ``claude.ai``. The consent page
    always shows where approving redirects to; for any other redirect it also
    labels the client as unverified, since its name is self-chosen at
    registration.

    The consent screen and its approval need a signed-in session: an API
    token (``ff_``, including one this server issued) cannot approve a client.
    """
    trusted_hosts = frozenset(h.strip().lower() for h in trusted_redirect_hosts if h.strip())

    if scopes is None:
        scopes = {
            "mcp": [
                "View your flights and briefings",
                "Create flights and request weather briefings",
                "View airport weather forecasts",
            ],
        }
    scopes_supported = list(scopes)

    def _permissions_for(requested_scopes: list[str]) -> list[str]:
        """Union of consent descriptions for the requested scopes, in order."""
        perms: list[str] = []
        for s in requested_scopes:
            for description in scopes.get(s, []):
                if description not in perms:
                    perms.append(description)
        return perms

    router = APIRouter(tags=["oauth"])

    # ---- Dynamic Client Registration (RFC 7591) ----

    @router.post("/oauth/register")
    def register(
        body: RegisterRequest, request: Request, db: Session = Depends(get_db, scope="function")
    ):
        # Validate redirect URIs
        for uri in body.redirect_uris:
            if not _validate_redirect_uri(uri):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid redirect_uri: {uri} (must be HTTPS)",
                )

        allowed_grants = {"authorization_code", "refresh_token"}
        if not set(body.grant_types).issubset(allowed_grants):
            raise HTTPException(
                status_code=400,
                detail=f"grant_types must be subset of {sorted(allowed_grants)}",
            )

        client_id = "mcp_" + secrets.token_urlsafe(16)
        client_secret = generate_api_token(prefix="mcp_secret_")

        client_ip = request.client.host if request.client else None
        # Throttle open registration (RFC 7591) so it can't be used as an
        # unbounded DB-spam / phishing-client factory. Sliding windows over the
        # natural oauth_clients log: per source IP, plus a global backstop.
        # Checked and stored as one step, or parallel requests would all pass.
        with serialized(db):
            if not is_dev_mode():
                window_start = datetime.now(timezone.utc) - timedelta(hours=1)
                if client_ip:
                    ip_count = (
                        db.query(func.count(OAuthClientRow.id))
                        .filter(
                            OAuthClientRow.registered_ip == client_ip,
                            OAuthClientRow.created_at >= window_start,
                        )
                        .scalar()
                        or 0
                    )
                    if ip_count >= register_rate_per_hour:
                        raise HTTPException(
                            status_code=429,
                            detail="Too many client registrations from this address; "
                            "try again later.",
                        )
                global_count = (
                    db.query(func.count(OAuthClientRow.id))
                    .filter(OAuthClientRow.created_at >= window_start)
                    .scalar()
                    or 0
                )
                if global_count >= register_global_per_hour:
                    raise HTTPException(
                        status_code=429,
                        detail="Client registration is temporarily unavailable; "
                        "try again later.",
                    )

            row = OAuthClientRow(
                id=client_id,
                client_secret_hash=hash_token(client_secret),
                client_name=body.client_name,
                redirect_uris_json=json.dumps(body.redirect_uris),
                registered_ip=client_ip,
            )
            db.add(row)

        # Every client gets a secret, so a request for "none" (public client)
        # is answered with client_secret_post (RFC 7591 §3.2.1 lets the server
        # replace the value). Echoing the method matters: when it is absent a
        # client must assume client_secret_basic.
        auth_method = (
            body.token_endpoint_auth_method
            if body.token_endpoint_auth_method in _TOKEN_ENDPOINT_METHODS
            else "client_secret_post"
        )
        logger.info(
            "OAuth client %s registered (%s): requested auth method %s, granted %s",
            client_id, _loggable(body.client_name),
            _loggable(body.token_endpoint_auth_method), auth_method,
        )

        return {
            "client_id": client_id,
            "client_secret": client_secret,
            "client_name": body.client_name,
            "redirect_uris": body.redirect_uris,
            "grant_types": body.grant_types,
            "token_endpoint_auth_method": auth_method,
        }

    # ---- Authorization Endpoint ----

    @router.get("/oauth/authorize")
    def authorize_get(
        request: Request,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        state: str = "",
        scope: str | None = None,
        db: Session = Depends(get_db, scope="function"),
    ):
        # Validate response_type
        if response_type != "code":
            raise HTTPException(status_code=400, detail="response_type must be 'code'")
        # PKCE is optional: enforced-when-present, omittable-when-absent. A public
        # client (e.g. the Claude/MCP connector) sends a challenge and gets it
        # verified end-to-end; a confidential client that authenticates with its
        # client_secret at the token endpoint (e.g. a ChatGPT GPT Action) may omit
        # it. Normalize to "" so the empty case never carries None downstream.
        code_challenge = code_challenge or ""
        code_challenge_method = code_challenge_method or ""
        if code_challenge and code_challenge_method != "S256":
            raise HTTPException(
                status_code=400, detail="code_challenge_method must be 'S256'"
            )

        # Validate client
        client = db.query(OAuthClientRow).filter(OAuthClientRow.id == client_id).first()
        if not client:
            raise HTTPException(status_code=400, detail="Unknown client_id")

        allowed_uris = json.loads(client.redirect_uris_json)
        if redirect_uri not in allowed_uris:
            raise HTTPException(status_code=400, detail="redirect_uri not registered")

        # Check authentication: a signed-in session, never an API token.
        user_id = optional_first_party_user_id(request, db)
        if user_id is None:
            # Remember this request (path and query, short-lived) so sign-in
            # resumes it.
            stash_oauth_next(request.session, str(request.url))
            return RedirectResponse(url=login_path, status_code=302)
        clear_oauth_next(request.session)

        # Resolve + validate scope. An omitted scope falls back to
        # ``default_scope`` (None by default → required, never a silent grant).
        requested = scope if scope is not None else default_scope
        if not requested:
            return _oauth_error_redirect(
                redirect_uri, "invalid_scope", state,
                f"A scope is required. Supported: {' '.join(scopes_supported)}",
            )
        requested_scopes = requested.split()
        if not all(s in scopes_supported for s in requested_scopes):
            return _oauth_error_redirect(
                redirect_uri, "invalid_scope", state,
                f"Unsupported scope. Supported: {' '.join(scopes_supported)}",
            )

        # Authenticated — show consent screen
        user = db.query(UserRow).filter(UserRow.id == user_id).first()
        user_email = user.email if user else user_id

        # Generate CSRF token and store in session, together with a fingerprint
        # of *this* request's defining params so the eventual POST can only
        # approve the exact client/redirect/scope/challenge shown here.
        csrf_token = secrets.token_urlsafe(32)
        request.session["oauth_csrf"] = csrf_token
        request.session["oauth_consent_fp"] = _consent_fingerprint(
            client_id, redirect_uri, requested, code_challenge
        )

        return _render_consent_page(
            app_name=app_name,
            client_name=client.client_name or client_id,
            user_email=user_email,
            permissions=_permissions_for(requested_scopes),
            redirect_target=_redirect_target_label(redirect_uri),
            verified=_host_is_trusted(redirect_uri, trusted_hosts),
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            state=state,
            scope=requested,
            csrf_token=csrf_token,
        )

    @router.post("/oauth/authorize")
    def authorize_post(
        request: Request,
        action: str = Form(...),
        client_id: str = Form(...),
        redirect_uri: str = Form(...),
        code_challenge: str = Form(""),
        code_challenge_method: str = Form("S256"),
        state: str = Form(""),
        scope: str = Form(""),
        csrf_token: str = Form(...),
        db: Session = Depends(get_db, scope="function"),
    ):
        # Must be signed in (a session, not an API token)
        user_id = optional_first_party_user_id(request, db)
        if user_id is None:
            raise HTTPException(status_code=401, detail="Not authenticated")

        # Validate CSRF token (use get, not pop — clients may replay the POST)
        expected_csrf = request.session.get("oauth_csrf")
        if not expected_csrf or not hmac.compare_digest(csrf_token, expected_csrf):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")

        # Validate client + redirect_uri
        client = db.query(OAuthClientRow).filter(OAuthClientRow.id == client_id).first()
        if not client:
            raise HTTPException(status_code=400, detail="Unknown client_id")

        allowed_uris = json.loads(client.redirect_uris_json)
        if redirect_uri not in allowed_uris:
            raise HTTPException(status_code=400, detail="redirect_uri not registered")

        if action == "deny":
            return _oauth_error_redirect(redirect_uri, "access_denied", state)

        # Bind the grant to the request the user actually consented to: the
        # POST's params must hash to the fingerprint stored when the consent
        # page was rendered. Defeats consent/scope swap even if the CSRF token
        # is replayed (a different client/redirect/scope won't match). Enforced
        # only on the approve path — a deny grants nothing.
        expected_fp = request.session.get("oauth_consent_fp")
        submitted_fp = _consent_fingerprint(
            client_id, redirect_uri, scope, code_challenge
        )
        if not expected_fp or not hmac.compare_digest(submitted_fp, expected_fp):
            raise HTTPException(
                status_code=403, detail="Consent does not match the authorized request"
            )

        # Re-validate scope server-side. It reaches us in a hidden form field,
        # so it must not be trusted blindly: a tampered POST must not be able to
        # widen the scope persisted on the token beyond what the AS supports.
        requested_scopes = scope.split()
        if not requested_scopes or not all(
            s in scopes_supported for s in requested_scopes
        ):
            return _oauth_error_redirect(redirect_uri, "invalid_scope", state)

        # Generate authorization code
        code = secrets.token_urlsafe(32)
        db.add(
            OAuthAuthorizationCodeRow(
                code=code,
                client_id=client_id,
                user_id=user_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                scope=scope,
                expires_at=datetime.now(timezone.utc) + _CODE_LIFETIME,
            )
        )
        db.flush()

        params: dict[str, str] = {"code": code}
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return _redirect_page(f"{redirect_uri}{sep}{urlencode(params)}")

    # ---- Token Endpoint ----

    @router.post("/oauth/token")
    def token(
        request: Request,
        grant_type: str = Form(...),
        db: Session = Depends(get_db, scope="function"),
        # authorization_code params
        code: str | None = Form(None),
        redirect_uri: str | None = Form(None),
        code_verifier: str | None = Form(None),
        # shared params
        client_id: str | None = Form(None),
        client_secret: str | None = Form(None),
        # refresh_token params
        refresh_token: str | None = Form(None),
    ):
        # Validate client credentials: client_secret_basic or client_secret_post
        try:
            basic = _basic_client_credentials(request.headers.get("authorization"))
        except ValueError:
            return _invalid_client("basic", client_id, "Malformed Basic credentials")
        if basic is not None:
            # RFC 6749 §2.3: a client MUST NOT use more than one method.
            if client_secret is not None or (client_id and client_id != basic[0]):
                _log_rejected_token_request(
                    "two client authentication methods", "basic+form", basic[0]
                )
                return JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": "Use one client authentication method",
                    },
                    status_code=400,
                )
            method = "basic"
            client_id, client_secret = basic
        else:
            method = "form" if client_secret else "none"

        if not client_id or not client_secret:
            return _invalid_client(method, client_id, "Missing client credentials")

        client = db.query(OAuthClientRow).filter(OAuthClientRow.id == client_id).first()
        if not client or not hmac.compare_digest(
            hash_token(client_secret), client.client_secret_hash
        ):
            return _invalid_client(method, client_id, "Bad client credentials")

        if grant_type == "authorization_code":
            return _handle_authorization_code(
                db, client, code, redirect_uri, code_verifier,
                token_expiry_days, refresh_token_days,
            )
        elif grant_type == "refresh_token":
            return _handle_refresh_token(
                db, client, refresh_token, token_expiry_days, refresh_token_days
            )
        else:
            return JSONResponse(
                {"error": "unsupported_grant_type"}, status_code=400
            )

    return router


# --- Grant type handlers ---


def _handle_authorization_code(
    db: Session,
    client: OAuthClientRow,
    code: str | None,
    redirect_uri: str | None,
    code_verifier: str | None,
    token_expiry_days: int,
    refresh_token_days: int,
) -> JSONResponse:
    if not code or not redirect_uri:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "Missing required parameters"},
            status_code=400,
        )

    auth_code = (
        db.query(OAuthAuthorizationCodeRow)
        .filter(OAuthAuthorizationCodeRow.code == code)
        .first()
    )
    if not auth_code:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Unknown authorization code"},
            status_code=400,
        )

    # Validate code
    now = datetime.now(timezone.utc)
    expires = auth_code.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)

    if auth_code.used:
        # RFC 6749 §10.5: revoke all tokens issued from this code
        if auth_code.access_token_hash:
            issued_at = (
                db.query(ApiTokenRow)
                .filter(ApiTokenRow.token_hash == auth_code.access_token_hash)
                .first()
            )
            if issued_at:
                issued_at.revoked = True
            issued_rt = (
                db.query(OAuthRefreshTokenRow)
                .filter(
                    OAuthRefreshTokenRow.access_token_hash
                    == auth_code.access_token_hash
                )
                .first()
            )
            if issued_rt:
                issued_rt.revoked = True
            db.flush()
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Authorization code already used"},
            status_code=400,
        )
    if expires <= now:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Authorization code expired"},
            status_code=400,
        )
    if auth_code.client_id != client.id:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Client mismatch"},
            status_code=400,
        )
    if auth_code.redirect_uri != redirect_uri:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "redirect_uri mismatch"},
            status_code=400,
        )

    # PKCE verification — enforced only when the code was issued with a
    # challenge (public clients). A confidential client that omitted PKCE is
    # already authenticated by its client_secret, validated above.
    if auth_code.code_challenge:
        if not code_verifier or not verify_pkce_s256(
            code_verifier, auth_code.code_challenge
        ):
            return JSONResponse(
                {"error": "invalid_grant", "error_description": "PKCE verification failed"},
                status_code=400,
            )

    if not _account_usable(db, auth_code.user_id):
        return _invalid_grant("Account unavailable")

    # Redeem atomically: of two concurrent requests with the same code, only
    # the one whose UPDATE flips ``used`` issues tokens.
    redeemed = db.execute(
        update(OAuthAuthorizationCodeRow)
        .where(
            OAuthAuthorizationCodeRow.code == auth_code.code,
            OAuthAuthorizationCodeRow.used == False,  # noqa: E712
        )
        .values(used=True)
        .execution_options(synchronize_session=False)
    ).rowcount
    if redeemed != 1:
        return _invalid_grant("Authorization code already used")

    # Issue access token
    access_token = generate_api_token()
    access_hash = hash_token(access_token)
    expires_at = now + timedelta(days=token_expiry_days)

    db.add(
        ApiTokenRow(
            user_id=auth_code.user_id,
            token_hash=access_hash,
            name=client.client_name or client.id,
            expires_at=expires_at,
            oauth_client_id=client.id,
            scope=auth_code.scope or None,
        )
    )

    # Link tokens back to auth code for replay revocation
    auth_code.access_token_hash = access_hash
    db.flush()

    # Issue refresh token
    refresh_plain = generate_api_token(prefix="ffr_")
    refresh_hash = hash_token(refresh_plain)
    db.add(
        OAuthRefreshTokenRow(
            token_hash=refresh_hash,
            client_id=client.id,
            user_id=auth_code.user_id,
            access_token_hash=access_hash,
            scope=auth_code.scope,
            expires_at=now + timedelta(days=refresh_token_days),
        )
    )
    db.flush()

    return JSONResponse({
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": token_expiry_days * 86400,
        "refresh_token": refresh_plain,
        "scope": auth_code.scope or "",
    })


def _invalid_grant(description: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_grant", "error_description": description},
        status_code=400,
    )


def _account_usable(db: Session, user_id: str) -> bool:
    """The user exists and is approved. Dev mode tolerates a missing row, as
    ``current_user_id`` does."""
    user = db.get(UserRow, user_id)
    if user is None:
        return is_dev_mode()
    return bool(user.approved)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _revoke_refresh_token(db: Session, rt: OAuthRefreshTokenRow) -> None:
    db.execute(
        update(OAuthRefreshTokenRow)
        .where(OAuthRefreshTokenRow.id == rt.id)
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    )


def _handle_reused_refresh_token(
    db: Session, rt: OAuthRefreshTokenRow, now: datetime
) -> JSONResponse:
    """A revoked refresh token came back. Always refuse it. If it was
    *rotated* more than ``REFRESH_REUSE_GRACE`` ago, also revoke every token
    this client holds for this user: the chain it came from lives on, so one
    copy of it is in the wrong hands.

    Rotation stamps the old row's ``expires_at`` with the rotation time (the
    row is dead, so its expiry has no other use), which dates *this* token's
    rotation exactly, whatever other chains the client holds. A token revoked
    *outright* (disconnect, logout-all, its access token revoked) keeps its real
    expiry, in the future: its chain was ended on purpose and nothing continues
    it, so a replay is only refused. Escalating there would revoke the user's
    newer grants from the same client, e.g. after they reconnect it."""
    rotated_at = _aware(rt.expires_at) if rt.expires_at else None
    if rotated_at is None or rotated_at > now + REFRESH_ROTATION_CLOCK_SLACK:
        return _invalid_grant("Invalid refresh token")  # revoked outright
    if now - rotated_at <= REFRESH_REUSE_GRACE:
        return _invalid_grant("Invalid refresh token")  # retry / parallel refresh
    from flyfun_common.tokens import revoke_oauth_grant

    counts = revoke_oauth_grant(db, rt.user_id, rt.client_id)
    logger.warning(
        "Rotated refresh token reused for client %s user %s; "
        "revoked the grant (%d refresh, %d access)",
        rt.client_id, rt.user_id,
        counts["refresh_tokens"], counts["access_tokens"],
    )
    return _invalid_grant("Invalid refresh token")


def _handle_refresh_token(
    db: Session,
    client: OAuthClientRow,
    refresh_token_str: str | None,
    token_expiry_days: int,
    refresh_token_days: int,
) -> JSONResponse:
    if not refresh_token_str:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "Missing refresh_token"},
            status_code=400,
        )

    now = datetime.now(timezone.utc)
    rt_hash = hash_token(refresh_token_str)
    rt = (
        db.query(OAuthRefreshTokenRow)
        .filter(OAuthRefreshTokenRow.token_hash == rt_hash)
        .first()
    )
    if not rt:
        return _invalid_grant("Invalid refresh token")
    if rt.client_id != client.id:
        return _invalid_grant("Client mismatch")
    if rt.revoked:
        return _handle_reused_refresh_token(db, rt, now)
    if rt.expires_at and _aware(rt.expires_at) <= now:
        return _invalid_grant("Refresh token expired")

    # The account must still be usable, and the grant must postdate the
    # user's session epoch ("log out everywhere").
    if not _account_usable(db, rt.user_id):
        return _invalid_grant("Account unavailable")
    user = db.get(UserRow, rt.user_id)
    if user is not None and issued_before_epoch(user, rt.created_at):
        _revoke_refresh_token(db, rt)
        return _invalid_grant("Refresh token revoked")

    # The access token issued with this refresh token: revoking it (the user
    # disconnecting the app) ends the grant. Rotation revokes both together,
    # so a live refresh token with a revoked access token was revoked on
    # purpose.
    old_at = (
        db.query(ApiTokenRow)
        .filter(ApiTokenRow.token_hash == rt.access_token_hash)
        .first()
    )
    if old_at is None or old_at.revoked or old_at.user_id != rt.user_id:
        _revoke_refresh_token(db, rt)
        return _invalid_grant("Refresh token revoked")

    # Redeem atomically: of two concurrent refreshes with the same token, only
    # the one whose UPDATE flips ``revoked`` gets new tokens. ``expires_at``
    # records the rotation time for reuse detection.
    redeemed = db.execute(
        update(OAuthRefreshTokenRow)
        .where(
            OAuthRefreshTokenRow.id == rt.id,
            OAuthRefreshTokenRow.revoked == False,  # noqa: E712
        )
        .values(revoked=True, expires_at=now)
        .execution_options(synchronize_session=False)
    ).rowcount
    if redeemed != 1:
        return _invalid_grant("Invalid refresh token")

    # Revoke old access token
    old_at.revoked = True

    # Issue new access token
    access_token = generate_api_token()
    access_hash = hash_token(access_token)
    expires_at = now + timedelta(days=token_expiry_days)

    db.add(
        ApiTokenRow(
            user_id=rt.user_id,
            token_hash=access_hash,
            name=client.client_name or client.id,
            expires_at=expires_at,
            oauth_client_id=client.id,
            scope=rt.scope or None,
        )
    )

    # Issue new refresh token (rotation)
    new_refresh = generate_api_token(prefix="ffr_")
    new_refresh_hash = hash_token(new_refresh)
    db.add(
        OAuthRefreshTokenRow(
            token_hash=new_refresh_hash,
            client_id=client.id,
            user_id=rt.user_id,
            access_token_hash=access_hash,
            scope=rt.scope,
            created_at=now,
            expires_at=now + timedelta(days=refresh_token_days),
        )
    )
    db.flush()

    return JSONResponse({
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": token_expiry_days * 86400,
        "refresh_token": new_refresh,
        "scope": rt.scope or "",
    })
