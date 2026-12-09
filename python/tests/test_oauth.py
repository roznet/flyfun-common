"""Tests for OAuth 2.1 authorization server module."""

import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.middleware.sessions import SessionMiddleware

from flyfun_common.admin import generate_api_token, hash_token
from flyfun_common.db.deps import get_db
from flyfun_common.db.models import ApiTokenRow, Base, UserRow
from flyfun_common.oauth.models import (
    OAuthAuthorizationCodeRow,
    OAuthClientRow,
    OAuthRefreshTokenRow,
)
from flyfun_common.oauth.pkce import verify_pkce_s256
from flyfun_common.oauth.router import create_oauth_router


# --- Fixtures ---


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()

    # Create a test user
    session.add(UserRow(id="test-user-001", email="test@example.com", display_name="Test User"))
    session.commit()

    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def client(db_session):
    """FastAPI test client with OAuth router mounted, running in dev mode."""
    os.environ["ENVIRONMENT"] = "development"

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test-session-secret")
    app.include_router(create_oauth_router(app_name="Test App"))

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, follow_redirects=False)


# --- PKCE Unit Tests ---

# RFC 7636 Appendix B test vector
_RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
_RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_pkce_s256_verify():
    assert verify_pkce_s256(_RFC_VERIFIER, _RFC_CHALLENGE) is True


def test_pkce_s256_reject_bad_verifier():
    assert verify_pkce_s256("wrong-verifier-that-is-long-enough-to-pass-length-check", _RFC_CHALLENGE) is False


def test_pkce_s256_reject_short_verifier():
    assert verify_pkce_s256("tooshort", _RFC_CHALLENGE) is False


# --- Client Registration Tests ---


def test_register_client(client):
    resp = client.post("/oauth/register", json={
        "client_name": "Test Client",
        "redirect_uris": ["https://example.com/callback"],
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["client_id"].startswith("mcp_")
    assert "client_secret" in data
    assert data["client_name"] == "Test Client"
    assert data["redirect_uris"] == ["https://example.com/callback"]


def test_register_client_invalid_redirect_uri(client):
    resp = client.post("/oauth/register", json={
        "client_name": "Bad Client",
        "redirect_uris": ["http://evil.com/callback"],
    })
    assert resp.status_code == 400
    assert "HTTPS" in resp.json()["detail"]


@pytest.mark.parametrize("uri", [
    "https://example.com/</script><script>alert(1)</script>",
    'https://example.com/cb"onload="x',
    "https://example.com/c b",
    "https://example.com/cb\n",
])
def test_register_client_rejects_markup_in_redirect_uri(client, uri):
    resp = client.post("/oauth/register", json={
        "client_name": "Bad Client",
        "redirect_uris": [uri],
    })
    assert resp.status_code == 400


def test_register_client_localhost_allowed(client):
    resp = client.post("/oauth/register", json={
        "client_name": "Dev Client",
        "redirect_uris": ["http://localhost:3000/callback"],
    })
    assert resp.status_code == 200


def test_register_client_native_scheme_allowed(client):
    # RFC 8252 §7.1 private-use URI scheme (reverse-domain) — native iOS/Android apps
    resp = client.post("/oauth/register", json={
        "client_name": "Native App",
        "redirect_uris": ["net.ro-z.flyfun-example://oauth-callback"],
    })
    assert resp.status_code == 200
    assert resp.json()["redirect_uris"] == ["net.ro-z.flyfun-example://oauth-callback"]


def test_register_client_invalid_grant_type(client):
    resp = client.post("/oauth/register", json={
        "client_name": "Bad Client",
        "redirect_uris": ["https://example.com/callback"],
        "grant_types": ["implicit"],
    })
    assert resp.status_code == 400


# --- Authorization Tests ---


def _register_client(test_client, redirect_uri="https://example.com/callback"):
    """Helper to register a client and return (client_id, client_secret)."""
    resp = test_client.post("/oauth/register", json={
        "client_name": "Test Client",
        "redirect_uris": [redirect_uri],
    })
    data = resp.json()
    return data["client_id"], data["client_secret"]


def _make_challenge():
    """Generate a PKCE verifier and challenge pair."""
    import hashlib
    from base64 import urlsafe_b64encode

    verifier = secrets.token_urlsafe(32)
    challenge = urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _get_csrf_token(test_client, client_id, challenge, redirect_uri="https://example.com/callback", scope="mcp"):
    """GET the consent page and extract the CSRF token from the HTML."""
    resp = test_client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "scope": scope,
    })
    assert resp.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.text)
    assert match, "CSRF token not found in consent page"
    return match.group(1)


def test_authorize_shows_consent_in_dev_mode(client):
    """In dev mode, user is auto-authenticated → consent page shown."""
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()

    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "test-state",
        "scope": "mcp",
    })
    assert resp.status_code == 200
    assert "Test Client" in resp.text
    assert "Authorize" in resp.text


def test_authorize_requires_explicit_scope(client):
    """An omitted scope is rejected, not silently granted a broad default."""
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()

    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
    })
    params = parse_qs(urlparse(_extract_redirect_url(resp)).query)
    assert params["error"] == ["invalid_scope"]


def test_authorize_rejects_unknown_client(client):
    _, challenge = _make_challenge()

    resp = client.get("/oauth/authorize", params={
        "client_id": "mcp_nonexistent",
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    assert resp.status_code == 400


def test_authorize_rejects_bad_redirect_uri(client):
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()

    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://evil.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    assert resp.status_code == 400


def _extract_redirect_url(resp):
    """Extract redirect URL from JS redirect HTML response."""
    assert resp.status_code == 200
    match = re.search(r'window\.location\.href=("(?:[^"\\]|\\.)*")', resp.text)
    assert match, f"No redirect URL found in: {resp.text[:200]}"
    return json.loads(match.group(1))


def test_authorize_approve(client):
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()
    csrf = _get_csrf_token(client, client_id, challenge)

    resp = client.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "mystate",
        "scope": "mcp",
        "csrf_token": csrf,
    }, follow_redirects=False)
    location = _extract_redirect_url(resp)
    parsed = urlparse(location)
    params = parse_qs(parsed.query)
    assert "code" in params
    assert params["state"] == ["mystate"]
    assert parsed.netloc == "example.com"


def test_authorize_deny(client):
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()
    csrf = _get_csrf_token(client, client_id, challenge)

    resp = client.post("/oauth/authorize", data={
        "action": "deny",
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "mystate",
        "csrf_token": csrf,
    }, follow_redirects=False)
    location = _extract_redirect_url(resp)
    params = parse_qs(urlparse(location).query)
    assert params["error"] == ["access_denied"]
    assert params["state"] == ["mystate"]


def test_authorize_rejects_missing_csrf(client):
    """POST without CSRF token is rejected."""
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()

    resp = client.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "csrf_token": "forged-token",
    })
    assert resp.status_code == 403


def test_authorize_rejects_invalid_scope(client):
    """Requesting an unsupported scope returns an error redirect."""
    client_id, _ = _register_client(client)
    _, challenge = _make_challenge()

    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scope": "admin",
    })
    location = _extract_redirect_url(resp)
    params = parse_qs(urlparse(location).query)
    assert params["error"] == ["invalid_scope"]


_SCRIPT_BREAKOUT_URI = "https://example.com/cb?x=</script><script>alert(document.domain)</script>"


def _seed_client(db_session, redirect_uri):
    """Insert a client directly, bypassing registration-time URI checks
    (as a row registered before those checks existed would be)."""
    row = OAuthClientRow(
        id="mcp_seeded",
        client_secret_hash=hash_token("unused"),
        client_name="Seeded",
        redirect_uris_json=json.dumps([redirect_uri]),
    )
    db_session.add(row)
    db_session.commit()
    return row.id


def _assert_single_inert_script(html, expected_url):
    """The page holds exactly one <script>, and it redirects to expected_url."""
    from html.parser import HTMLParser

    class _Scripts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.scripts, self._in = [], False

        def handle_starttag(self, tag, attrs):
            if tag == "script":
                self._in = True
                self.scripts.append("")

        def handle_endtag(self, tag):
            if tag == "script":
                self._in = False

        def handle_data(self, data):
            if self._in:
                self.scripts[-1] += data

    parser = _Scripts()
    parser.feed(html)
    assert len(parser.scripts) == 1, parser.scripts
    literal = re.fullmatch(r"window\.location\.href=(\".*\");", parser.scripts[0])
    assert literal, parser.scripts[0]
    assert json.loads(literal.group(1)) == expected_url


def test_error_redirect_does_not_let_redirect_uri_break_out_of_script(client, db_session):
    """A stored redirect_uri carrying </script> must not inject markup into the
    error page served before consent (invalid scope)."""
    client_id = _seed_client(db_session, _SCRIPT_BREAKOUT_URI)
    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": _SCRIPT_BREAKOUT_URI,
        "response_type": "code",
        "scope": "bogus",
        "state": "s",
    })
    assert resp.status_code == 200
    assert "<script>alert" not in resp.text
    location = _extract_redirect_url(resp)
    assert location.startswith(_SCRIPT_BREAKOUT_URI + "&")
    assert parse_qs(urlparse(location).query)["error"] == ["invalid_scope"]
    _assert_single_inert_script(resp.text, location)


def test_approve_redirect_does_not_let_redirect_uri_break_out_of_script(client, db_session):
    client_id = _seed_client(db_session, _SCRIPT_BREAKOUT_URI)
    _, challenge = _make_challenge()
    csrf = _get_csrf_token(client, client_id, challenge, _SCRIPT_BREAKOUT_URI)
    resp = client.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": _SCRIPT_BREAKOUT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "scope": "mcp",
        "csrf_token": csrf,
    })
    assert "<script>alert" not in resp.text
    location = _extract_redirect_url(resp)
    assert "code" in parse_qs(urlparse(location).query)
    _assert_single_inert_script(resp.text, location)


def _multi_scope_client(db_session):
    """Test client whose AS supports a narrow read scope and a broad scope."""
    os.environ["ENVIRONMENT"] = "development"
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test-session-secret")
    app.include_router(create_oauth_router(
        app_name="Test App",
        scopes={
            "flights:read": ["View your flight list"],
            "mcp": ["Full access to create and delete flights"],
        },
    ))

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, follow_redirects=False)


def _consent_html(tc, client_id, scope):
    _, challenge = _make_challenge()
    resp = tc.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scope": scope,
    })
    assert resp.status_code == 200, resp.text
    return resp.text


def test_consent_lists_only_requested_scope(db_session):
    """The consent screen shows exactly the requested scope's permissions —
    a read request never displays (or grants) broad-scope permissions."""
    tc = _multi_scope_client(db_session)
    client_id, _ = _register_client(tc)

    read_html = _consent_html(tc, client_id, "flights:read")
    assert "View your flight list" in read_html
    assert "Full access" not in read_html

    broad_html = _consent_html(tc, client_id, "mcp")
    assert "Full access to create and delete flights" in broad_html
    assert "View your flight list" not in broad_html


# --- Token Exchange Tests ---


def _approve_and_get_code(test_client, client_id, challenge, redirect_uri="https://example.com/callback"):
    """GET consent page (sets CSRF), approve, and extract the code from the redirect."""
    csrf = _get_csrf_token(test_client, client_id, challenge, redirect_uri)
    resp = test_client.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "scope": "mcp",
        "csrf_token": csrf,
    }, follow_redirects=False)
    location = _extract_redirect_url(resp)
    params = parse_qs(urlparse(location).query)
    return params["code"][0]


def test_token_exchange_success(client, db_session):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["access_token"].startswith("ff_")
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 7 * 86400
    assert data["refresh_token"].startswith("ffr_")
    # Scope is echoed in the token response and persisted on the issued token.
    assert data["scope"] == "mcp"
    issued = (
        db_session.query(ApiTokenRow)
        .filter(ApiTokenRow.token_hash == hash_token(data["access_token"]))
        .first()
    )
    assert issued is not None
    assert issued.scope == "mcp"


def test_token_exchange_bad_pkce(client):
    client_id, client_secret = _register_client(client)
    _, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": "wrong-verifier-that-is-long-enough-to-pass-length-check",
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


def test_token_exchange_used_code(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    # First exchange succeeds
    client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })

    # Second exchange with same code fails
    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400
    assert "already used" in resp.json()["error_description"]


def test_token_exchange_wrong_redirect_uri(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://other.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400
    assert "redirect_uri" in resp.json()["error_description"]


def test_token_exchange_expired_code(client, db_session):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    # Manually expire the code
    row = db_session.query(OAuthAuthorizationCodeRow).filter_by(code=code).first()
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    row.used = False  # Reset used flag since approve already set it... actually no, approve doesn't set used
    db_session.flush()

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400
    assert "expired" in resp.json()["error_description"]


def test_token_exchange_bad_client_secret(client):
    client_id, _ = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": "wrong_secret",
    })
    assert resp.status_code == 401


# --- Refresh Token Tests ---


def test_refresh_token_flow(client, db_session):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    # Get initial tokens
    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    tokens = resp.json()

    # Refresh
    resp = client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 200
    new_tokens = resp.json()
    assert new_tokens["access_token"].startswith("ff_")
    assert new_tokens["refresh_token"].startswith("ffr_")
    assert new_tokens["access_token"] != tokens["access_token"]
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Old refresh token should now be revoked
    resp = client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400

    # Old access token should be revoked
    old_hash = hash_token(tokens["access_token"])
    old_row = db_session.query(ApiTokenRow).filter_by(token_hash=old_hash).first()
    assert old_row.revoked is True


def test_refresh_token_wrong_client(client, db_session):
    """Refresh token bound to one client can't be used by another."""
    client_id_1, client_secret_1 = _register_client(client)
    client_id_2, client_secret_2 = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id_1, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id_1,
        "client_secret": client_secret_1,
    })
    tokens = resp.json()

    # Try to use client_1's refresh token with client_2's credentials
    resp = client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": client_id_2,
        "client_secret": client_secret_2,
    })
    assert resp.status_code == 400
    assert "Client mismatch" in resp.json()["error_description"]


def test_code_replay_revokes_tokens(client, db_session):
    """Replaying a used auth code revokes all tokens issued from it (RFC 6749 §10.5)."""
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    # First exchange succeeds
    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 200
    tokens = resp.json()

    # Replay the code
    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400

    # Access token should now be revoked
    at_hash = hash_token(tokens["access_token"])
    at_row = db_session.query(ApiTokenRow).filter_by(token_hash=at_hash).first()
    assert at_row.revoked is True

    # Refresh token should now be revoked
    rt_hash = hash_token(tokens["refresh_token"])
    rt_row = db_session.query(OAuthRefreshTokenRow).filter_by(token_hash=rt_hash).first()
    assert rt_row.revoked is True


def test_refresh_token_expired(client, db_session):
    """Expired refresh tokens are rejected."""
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    tokens = resp.json()

    # Manually expire the refresh token
    rt_hash = hash_token(tokens["refresh_token"])
    rt_row = db_session.query(OAuthRefreshTokenRow).filter_by(token_hash=rt_hash).first()
    rt_row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db_session.flush()

    resp = client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": client_id,
        "client_secret": client_secret,
    })
    assert resp.status_code == 400
    assert "expired" in resp.json()["error_description"].lower()


# --- Security hardening: DCR rate limit, consent binding, refresh expiry ---


def _prod_client(db_session, monkeypatch, **router_kwargs):
    """Test client running in production mode (rate limits active)."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test-session-secret")
    app.include_router(create_oauth_router(app_name="Test App", **router_kwargs))

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, follow_redirects=False)


def test_register_is_rate_limited_per_ip(db_session, monkeypatch):
    """DCR is open (RFC 7591) but throttled — past the per-IP/hour cap → 429."""
    tc = _prod_client(db_session, monkeypatch, register_rate_per_hour=3)
    for i in range(3):
        resp = tc.post("/oauth/register", json={
            "client_name": f"client-{i}",
            "redirect_uris": ["https://example.com/callback"],
        })
        assert resp.status_code == 200, resp.text
    # 4th registration from the same IP within the window is rejected
    resp = tc.post("/oauth/register", json={
        "client_name": "over-limit",
        "redirect_uris": ["https://example.com/callback"],
    })
    assert resp.status_code == 429


def test_register_records_source_ip(db_session, monkeypatch):
    """The registration IP is persisted so the rate limit has something to count."""
    tc = _prod_client(db_session, monkeypatch, register_rate_per_hour=10)
    resp = tc.post("/oauth/register", json={
        "client_name": "ip-client",
        "redirect_uris": ["https://example.com/callback"],
    })
    assert resp.status_code == 200
    row = (
        db_session.query(OAuthClientRow)
        .filter(OAuthClientRow.id == resp.json()["client_id"])
        .first()
    )
    assert row.registered_ip  # TestClient default host is "testclient"


def test_consent_post_rejects_scope_swap(db_session):
    """A POST whose hidden fields differ from the consent the user was shown
    (here: scope widened from flights:read to mcp) is rejected — the approval
    is bound to the exact request, so a CSRF'd/swapped POST can't grant more."""
    tc = _multi_scope_client(db_session)
    client_id, _ = _register_client(tc)
    _, challenge = _make_challenge()

    # User is shown — and consents to — the narrow flights:read scope.
    csrf = _get_csrf_token(tc, client_id, challenge, scope="flights:read")

    # Attacker-tampered POST tries to widen scope to the broad mcp scope,
    # reusing the same (valid) CSRF token.
    resp = tc.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "scope": "mcp",
        "csrf_token": csrf,
    }, follow_redirects=False)
    assert resp.status_code == 403


def test_consent_post_matching_request_succeeds(db_session):
    """The same flow with the scope the user actually consented to is allowed."""
    tc = _multi_scope_client(db_session)
    client_id, _ = _register_client(tc)
    _, challenge = _make_challenge()
    csrf = _get_csrf_token(tc, client_id, challenge, scope="flights:read")
    resp = tc.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "scope": "flights:read",
        "csrf_token": csrf,
    }, follow_redirects=False)
    location = _extract_redirect_url(resp)
    params = parse_qs(urlparse(location).query)
    assert "code" in params


def test_refresh_token_gets_sliding_expiry(client, db_session):
    """Issued and rotated refresh tokens carry a bounded (sliding) expiry,
    rather than living forever."""
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    before = datetime.now(timezone.utc)
    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    tokens = resp.json()

    def _expiry_window(refresh_token):
        rt = (
            db_session.query(OAuthRefreshTokenRow)
            .filter_by(token_hash=hash_token(refresh_token))
            .first()
        )
        assert rt.expires_at is not None, "refresh token must have an expiry"
        exp = rt.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return exp - before

    # Default window is 90 days, sliding.
    assert timedelta(days=89, hours=23) < _expiry_window(tokens["refresh_token"]) < timedelta(days=90, hours=1)

    # Rotation also re-stamps the expiry (sliding), not leaving it unset.
    resp = client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": client_id,
        "client_secret": client_secret,
    })
    rotated = resp.json()
    assert timedelta(days=89, hours=23) < _expiry_window(rotated["refresh_token"]) < timedelta(days=90, hours=1)


# --- Non-PKCE confidential-client flow (e.g. ChatGPT GPT Actions) ---
#
# PKCE is optional: enforced-when-present (public clients like Claude), omittable
# for a confidential client that authenticates with its client_secret at the
# token endpoint. The invariant that keeps this safe — a code can NEVER be
# redeemed with neither PKCE nor secret — is locked by the last test below.


def _csrf_no_pkce(test_client, client_id, redirect_uri="https://example.com/callback", scope="mcp"):
    """GET the consent page WITHOUT a PKCE challenge; return the CSRF token."""
    resp = test_client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "state": "s",
        "scope": scope,
    })
    assert resp.status_code == 200, resp.text
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.text)
    assert match, "CSRF token not found in consent page"
    return match.group(1)


def _approve_no_pkce(test_client, client_id, redirect_uri="https://example.com/callback"):
    """Approve a consent that carried no PKCE challenge; return the auth code."""
    csrf = _csrf_no_pkce(test_client, client_id, redirect_uri)
    resp = test_client.post("/oauth/authorize", data={
        "action": "approve",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": "mystate",
        "scope": "mcp",
        "csrf_token": csrf,
    }, follow_redirects=False)
    location = _extract_redirect_url(resp)
    return parse_qs(urlparse(location).query)["code"][0]


def test_authorize_allows_missing_pkce(client):
    """A confidential client may omit code_challenge — authorize must not 422."""
    client_id, _ = _register_client(client)
    resp = client.get("/oauth/authorize", params={
        "client_id": client_id,
        "redirect_uri": "https://example.com/callback",
        "response_type": "code",
        "state": "s",
        "scope": "mcp",
    })
    assert resp.status_code == 200, resp.text


def test_token_exchange_without_pkce(client, db_session):
    """Full non-PKCE flow: authorize (no challenge) -> token (no verifier),
    authenticated solely by client_secret. Mirrors a ChatGPT GPT Action."""
    client_id, client_secret = _register_client(client)
    code = _approve_no_pkce(client, client_id)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "client_id": client_id,
        "client_secret": client_secret,
        # no code_verifier
    })
    assert resp.status_code == 200, resp.text
    assert resp.json()["access_token"].startswith("ff_")


def test_token_exchange_without_secret_still_rejected(client):
    """SECURITY INVARIANT: a code can never be redeemed with neither PKCE nor a
    client_secret. Dropping both must fail — this is what keeps optional-PKCE
    safe (the secret is the protection PKCE would otherwise provide)."""
    client_id, _ = _register_client(client)
    code = _approve_no_pkce(client, client_id)

    resp = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "client_id": client_id,
        # no client_secret, no code_verifier
    })
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"


# --- Client authentication methods (client_secret_basic, #ChatGPT connector) ---


def _basic_header(client_id, client_secret):
    import base64
    from urllib.parse import quote_plus

    raw = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode()
    return {"Authorization": "Basic " + base64.b64encode(raw).decode()}


def _code_exchange_form(code, verifier):
    return {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://example.com/callback",
        "code_verifier": verifier,
    }


def test_register_echoes_token_endpoint_auth_method(client):
    """A client that omits the method must assume client_secret_basic
    (RFC 7591 §2), so the response always states the one granted."""
    def _register(**extra):
        return client.post("/oauth/register", json={
            "client_name": "C", "redirect_uris": ["https://example.com/callback"], **extra,
        }).json()

    assert _register()["token_endpoint_auth_method"] == "client_secret_post"
    assert _register(token_endpoint_auth_method="client_secret_basic")[
        "token_endpoint_auth_method"] == "client_secret_basic"
    # A public client ("none") still gets a secret and is told to post it.
    data = _register(token_endpoint_auth_method="none")
    assert data["token_endpoint_auth_method"] == "client_secret_post"
    assert data["client_secret"]


def test_token_exchange_with_basic_auth(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers=_basic_header(client_id, client_secret),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["access_token"].startswith("ff_")


def test_refresh_with_basic_auth(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)
    tokens = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers=_basic_header(client_id, client_secret),
    ).json()

    resp = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        headers=_basic_header(client_id, client_secret),
    )
    assert resp.status_code == 200, resp.text


def test_basic_auth_with_matching_form_client_id_accepted(client):
    """client_id in the body alongside Basic is allowed when it matches —
    only a second secret counts as a second authentication method."""
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data={**_code_exchange_form(code, verifier), "client_id": client_id},
        headers=_basic_header(client_id, client_secret),
    )
    assert resp.status_code == 200, resp.text


def test_basic_auth_wrong_secret_rejected(client, caplog):
    client_id, _ = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    with caplog.at_level("WARNING", logger="flyfun_common.oauth.router"):
        resp = client.post(
            "/oauth/token",
            data=_code_exchange_form(code, verifier),
            headers=_basic_header(client_id, "wrong_secret"),
        )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"
    assert resp.headers["www-authenticate"].startswith("Basic")
    # The diagnostic names the method, never the secret.
    assert "credentials via basic" in caplog.text
    assert "wrong_secret" not in caplog.text


def test_basic_auth_plus_form_secret_rejected(client):
    """RFC 6749 §2.3: a client MUST NOT use more than one method."""
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data={**_code_exchange_form(code, verifier),
              "client_id": client_id, "client_secret": client_secret},
        headers=_basic_header(client_id, client_secret),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


def test_basic_auth_mismatched_form_client_id_rejected(client):
    client_id, client_secret = _register_client(client)
    other_id, _ = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data={**_code_exchange_form(code, verifier), "client_id": other_id},
        headers=_basic_header(client_id, client_secret),
    )
    assert resp.status_code == 400


@pytest.mark.parametrize("value", ["Basic !!!notbase64", "Basic " + "bm9jb2xvbg=="])
def test_malformed_basic_header_rejected(client, value):
    """Undecodable base64, or a decoded value without the id:secret colon."""
    client_id, _ = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers={"Authorization": value},
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"


def test_basic_auth_cannot_skip_pkce_and_secret(client):
    """The no-PKCE invariant holds for Basic too: Basic with an empty secret
    is treated as missing credentials."""
    client_id, _ = _register_client(client)
    code = _approve_no_pkce(client, client_id)

    resp = client.post(
        "/oauth/token",
        data={"grant_type": "authorization_code", "code": code,
              "redirect_uri": "https://example.com/callback"},
        headers=_basic_header(client_id, ""),
    )
    assert resp.status_code == 401


def test_missing_credentials_logged_as_none(client, caplog):
    client_id, _ = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    with caplog.at_level("WARNING", logger="flyfun_common.oauth.router"):
        resp = client.post("/oauth/token", data={
            **_code_exchange_form(code, verifier), "client_id": client_id,
        })
    assert resp.status_code == 401
    assert "credentials via none" in caplog.text
    assert client_id in caplog.text


def test_rejected_token_request_log_cannot_forge_lines(client, caplog):
    """client_id is unauthenticated input: a newline in it must not start a
    new log line, and a long value is truncated."""
    with caplog.at_level("WARNING", logger="flyfun_common.oauth.router"):
        client.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": "x",
            "client_id": "evil\n2026-10-11 CRITICAL forged" + "A" * 200,
        })
    [record] = [r for r in caplog.records if "rejected" in r.getMessage()]
    message = record.getMessage()
    assert "\n" not in message
    assert "A" * 100 not in message


def test_register_log_cannot_forge_lines(client, caplog):
    with caplog.at_level("INFO", logger="flyfun_common.oauth.router"):
        client.post("/oauth/register", json={
            "client_name": "C\nforged line",
            "redirect_uris": ["https://example.com/callback"],
            "token_endpoint_auth_method": "none\nforged",
        })
    [record] = [r for r in caplog.records if "registered" in r.getMessage()]
    assert "\n" not in record.getMessage()


def test_two_methods_rejection_is_logged(client, caplog):
    client_id, client_secret = _register_client(client)
    with caplog.at_level("WARNING", logger="flyfun_common.oauth.router"):
        resp = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": "x",
                  "client_id": client_id, "client_secret": client_secret},
            headers=_basic_header(client_id, client_secret),
        )
    assert resp.status_code == 400
    assert "credentials via basic+form" in caplog.text
    assert client_secret not in caplog.text


def test_basic_auth_cannot_redeem_another_clients_code(client):
    """Basic credentials of client B, valid in themselves, cannot redeem a
    code issued to client A (the handler binds the code to the client)."""
    a_id, _ = _register_client(client)
    b_id, b_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, a_id, challenge)

    resp = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers=_basic_header(b_id, b_secret),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


def test_basic_auth_cannot_use_another_clients_refresh_token(client):
    a_id, a_secret = _register_client(client)
    b_id, b_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, a_id, challenge)
    tokens = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers=_basic_header(a_id, a_secret),
    ).json()

    resp = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        headers=_basic_header(b_id, b_secret),
    )
    assert resp.status_code == 400


def test_basic_scheme_is_case_insensitive(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)
    header = _basic_header(client_id, client_secret)["Authorization"].replace("Basic", "basic")

    resp = client.post(
        "/oauth/token",
        data=_code_exchange_form(code, verifier),
        headers={"Authorization": header},
    )
    assert resp.status_code == 200, resp.text


def test_non_basic_authorization_header_falls_back_to_form(client):
    client_id, client_secret = _register_client(client)
    verifier, challenge = _make_challenge()
    code = _approve_and_get_code(client, client_id, challenge)

    resp = client.post(
        "/oauth/token",
        data={**_code_exchange_form(code, verifier),
              "client_id": client_id, "client_secret": client_secret},
        headers={"Authorization": "Bearer something"},
    )
    assert resp.status_code == 200, resp.text


def test_register_client_rejects_overlong_name(client):
    """A client_name wider than the column is a 422, not a MySQL DataError 500."""
    resp = client.post("/oauth/register", json={
        "client_name": "x" * 257,
        "redirect_uris": ["https://example.com/callback"],
    })
    assert resp.status_code == 422


def test_register_client_accepts_name_at_column_width(client):
    resp = client.post("/oauth/register", json={
        "client_name": "x" * 256,
        "redirect_uris": ["https://example.com/callback"],
    })
    assert resp.status_code == 200
