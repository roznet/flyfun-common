"""Consent page details, OAuth resume expiry, native PKCE flag, Origin check,
and links built from PUBLIC_BASE_URL."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.middleware.sessions import SessionMiddleware

from flyfun_common.admin import hash_token
from flyfun_common.auth import oauth_resume
from flyfun_common.auth import router as auth_router
from flyfun_common.auth.config import (
    COOKIE_NAME,
    PublicBaseUrlMissing,
    email_url_for,
    get_public_base_url,
)
from flyfun_common.auth.origin import OriginCheckMiddleware
from flyfun_common.auth.router import create_auth_router
from flyfun_common.db.deps import get_db
from flyfun_common.db.models import Base, UserRow
from flyfun_common.oauth.models import OAuthClientRow
from flyfun_common.oauth.router import create_oauth_router


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(UserRow(id="dev-user-001", email="dev@example.com", display_name="Dev"))
    session.commit()
    yield session
    session.close()
    engine.dispose()


def _add_client(db_session, redirect_uri, name="Totally Official"):
    db_session.add(
        OAuthClientRow(
            id="mcp_x", client_secret_hash=hash_token("s"), client_name=name,
            redirect_uris_json=f'["{redirect_uri}"]',
        )
    )
    db_session.commit()


def _oauth_app(db_session, **kwargs) -> TestClient:
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="s")
    app.include_router(create_oauth_router(app_name="FlyFun", **kwargs))

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, follow_redirects=False)


def _authorize(tc, redirect_uri):
    return tc.get(
        "/oauth/authorize",
        params={
            "client_id": "mcp_x", "redirect_uri": redirect_uri,
            "response_type": "code", "scope": "mcp",
        },
    )


# --- consent page ---------------------------------------------------------------


def test_consent_shows_redirect_host_and_unverified_label(db_session, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    _add_client(db_session, "https://evil.example.net/cb")
    r = _authorize(_oauth_app(db_session, trusted_redirect_hosts=["claude.ai"]),
                   "https://evil.example.net/cb")
    assert r.status_code == 200
    assert "evil.example.net" in r.text
    assert "Unverified app" in r.text


def test_consent_trusted_host_has_no_unverified_label(db_session, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    _add_client(db_session, "https://claude.ai/api/mcp/auth_callback")
    r = _authorize(_oauth_app(db_session, trusted_redirect_hosts=["claude.ai"]),
                   "https://claude.ai/api/mcp/auth_callback")
    assert r.status_code == 200
    assert "claude.ai" in r.text
    assert "Unverified app" not in r.text


def test_consent_lookalike_host_is_not_trusted(db_session, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    _add_client(db_session, "https://notclaude.ai/cb")
    r = _authorize(_oauth_app(db_session, trusted_redirect_hosts=["claude.ai"]),
                   "https://notclaude.ai/cb")
    assert "Unverified app" in r.text


def test_consent_shows_app_scheme(db_session, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    _add_client(db_session, "com.example.app://cb")
    r = _authorize(_oauth_app(db_session), "com.example.app://cb")
    assert "com.example.app://" in r.text


# --- oauth_next --------------------------------------------------------------------


class _Session(dict):
    pass


def test_stash_keeps_only_path_and_query():
    s = _Session()
    oauth_resume.stash_oauth_next(s, "https://evil.example/oauth/authorize?client_id=a")
    assert oauth_resume.peek_oauth_next(s) == "/oauth/authorize?client_id=a"


def test_stash_refuses_non_oauth_paths():
    s = _Session()
    oauth_resume.stash_oauth_next(s, "https://x/settings")
    assert oauth_resume.peek_oauth_next(s) is None


def test_oauth_next_expires(monkeypatch):
    s = _Session()
    oauth_resume.stash_oauth_next(s, "/oauth/authorize?x=1")
    now = time.time()
    monkeypatch.setattr(
        oauth_resume.time, "time", lambda: now + oauth_resume.OAUTH_NEXT_TTL_SECONDS + 1
    )
    assert oauth_resume.peek_oauth_next(s) is None
    assert oauth_resume.SESSION_KEY not in s


def test_legacy_string_value_is_dropped():
    s = _Session({oauth_resume.SESSION_KEY: "https://x/oauth/authorize?a=1"})
    assert oauth_resume.pop_oauth_next(s) is None


class _StubClient:
    async def authorize_redirect(self, request, redirect_uri):
        self.redirect_uri = str(redirect_uri)
        return RedirectResponse(url="/__provider__", status_code=302)

    async def authorize_access_token(self, request):
        return {"userinfo": {"sub": "g-1", "email": "g@example.com", "name": "G"}}


class _StubOAuth:
    def __init__(self, client):
        self.google = client


@pytest.fixture
def sign_in_app(tmp_path, monkeypatch, db_session):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("JWT_SECRET", "test-secret-signin")
    monkeypatch.delenv("NATIVE_SIGNIN_REQUIRE_PKCE", raising=False)
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    stub = _StubClient()
    monkeypatch.setattr(auth_router, "create_oauth", lambda: _StubOAuth(stub))
    _add_client(db_session, "https://claude.ai/cb")

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="s")
    app.include_router(create_auth_router())
    app.include_router(create_oauth_router(login_path="/login.html"))

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, follow_redirects=False), stub


def _stash_via_authorize(tc, monkeypatch):
    """Hit /oauth/authorize logged out (production auth) so it stashes."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    r = tc.get(
        "/oauth/authorize",
        params={"client_id": "mcp_x", "redirect_uri": "https://claude.ai/cb",
                "response_type": "code", "scope": "mcp"},
    )
    monkeypatch.setenv("ENVIRONMENT", "development")
    assert r.status_code == 302 and r.headers["location"] == "/login.html"


def test_callback_resumes_fresh_authorize_request(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    _stash_via_authorize(tc, monkeypatch)
    tc.get("/auth/login/google")
    r = tc.get("/auth/callback/google")
    assert r.status_code == 302
    assert r.headers["location"].startswith("/oauth/authorize?client_id=mcp_x")


def test_callback_ignores_stale_authorize_request(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    _stash_via_authorize(tc, monkeypatch)
    now = time.time()
    monkeypatch.setattr(
        oauth_resume.time, "time", lambda: now + oauth_resume.OAUTH_NEXT_TTL_SECONDS + 5
    )
    tc.get("/auth/login/google")
    r = tc.get("/auth/callback/google")
    assert r.headers["location"] == "/"


def test_login_with_next_drops_pending_authorize_request(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    _stash_via_authorize(tc, monkeypatch)
    tc.get("/auth/login/google", params={"next": "/flights.html"})
    r = tc.get("/auth/callback/google")
    assert r.headers["location"] == "/flights.html"


def test_authorize_request_is_used_once(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    _stash_via_authorize(tc, monkeypatch)
    tc.get("/auth/login/google")
    assert tc.get("/auth/callback/google").headers["location"].startswith("/oauth/")
    tc.get("/auth/login/google")
    assert tc.get("/auth/callback/google").headers["location"] == "/"


# --- native PKCE flag ---------------------------------------------------------------


_NATIVE = {"platform": "ios", "scheme": "flyfunweather", "state": "state-12345"}


def test_native_login_without_pkce_allowed_by_default(sign_in_app):
    tc, _ = sign_in_app
    assert tc.get("/auth/login/google", params=_NATIVE).status_code == 302


def test_native_login_without_pkce_refused_when_required(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    monkeypatch.setenv("NATIVE_SIGNIN_REQUIRE_PKCE", "1")
    assert tc.get("/auth/login/google", params=_NATIVE).status_code == 400
    ok = tc.get(
        "/auth/login/google",
        params={**_NATIVE, "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "S256"},
    )
    assert ok.status_code == 302


def test_web_login_unaffected_by_pkce_flag(sign_in_app, monkeypatch):
    tc, _ = sign_in_app
    monkeypatch.setenv("NATIVE_SIGNIN_REQUIRE_PKCE", "1")
    assert tc.get("/auth/login/google").status_code == 302


# --- PUBLIC_BASE_URL ---------------------------------------------------------------


def test_provider_redirect_uri_uses_public_base_url(sign_in_app, monkeypatch):
    tc, stub = sign_in_app
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://weather.example.com/")
    tc.get("/auth/login/google", headers={"Host": "attacker.example"})
    assert stub.redirect_uri == "https://weather.example.com/auth/callback/google"


def test_public_base_url_validation(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://app.example.com/path")
    with pytest.raises(ValueError):
        get_public_base_url()
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://app.example.com")
    with pytest.raises(ValueError):
        get_public_base_url()
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://app.example.com/")
    assert get_public_base_url() == "https://app.example.com"


@pytest.mark.parametrize("value", [
    "https://user:pw@app.example.com",
    "https://user@app.example.com",
    "https://app.example.com:443",
    "https://app.example.com:notaport",
])
def test_public_base_url_refuses_misleading_origins(monkeypatch, value):
    """Forms that would not match the registered provider redirect URIs."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("PUBLIC_BASE_URL", value)
    with pytest.raises(ValueError):
        get_public_base_url()


def test_public_base_url_keeps_explicit_non_default_port(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://app.example.com:8443")
    assert get_public_base_url() == "https://app.example.com:8443"
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://localhost:80")
    with pytest.raises(ValueError):
        get_public_base_url()
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://localhost:8000")
    assert get_public_base_url() == "http://localhost:8000"


def test_email_url_requires_base_url_in_production(monkeypatch):
    from starlette.requests import Request

    app = FastAPI()

    @app.get("/auth/verify", name="magic_link_verify")
    def _v():
        return {}

    scope = {"type": "http", "method": "GET", "path": "/", "query_string": b"",
             "headers": [(b"host", b"attacker.example")], "app": app,
             "router": app.router, "scheme": "https", "server": ("attacker.example", 443)}
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    with pytest.raises(PublicBaseUrlMissing):
        email_url_for(Request(scope), "magic_link_verify")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://app.example.com")
    assert email_url_for(Request(scope), "magic_link_verify") == "https://app.example.com/auth/verify"


# --- Origin check -----------------------------------------------------------------


def _origin_app(**kwargs) -> TestClient:
    app = FastAPI()
    app.add_middleware(OriginCheckMiddleware, **kwargs)

    @app.post("/api/change")
    def change():
        return {"ok": True}

    @app.get("/api/read")
    def read():
        return {"ok": True}

    @app.post("/webhooks/stripe")
    def hook():
        return {"ok": True}

    return TestClient(app, base_url="https://weather.example.com")


@pytest.fixture(autouse=False)
def no_env_origins(monkeypatch):
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)


def test_origin_cross_site_cookie_post_refused(no_env_origins):
    tc = _origin_app()
    tc.cookies.set(COOKIE_NAME, "jwt")
    r = tc.post("/api/change", headers={"Origin": "https://sibling.example.com"})
    assert r.status_code == 403


def test_origin_same_origin_cookie_post_allowed(no_env_origins):
    tc = _origin_app()
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change", headers={"Origin": "https://weather.example.com"}).status_code == 200


def test_origin_referer_fallback(no_env_origins):
    tc = _origin_app()
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post(
        "/api/change", headers={"Referer": "https://sibling.example.com/page"}
    ).status_code == 403
    assert tc.post(
        "/api/change", headers={"Referer": "https://weather.example.com/settings.html"}
    ).status_code == 200


def test_origin_null_refused(no_env_origins):
    tc = _origin_app()
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change", headers={"Origin": "null"}).status_code == 403


def test_origin_bearer_and_headerless_requests_pass(no_env_origins):
    tc = _origin_app()
    # Bearer client (no cookie), even with a foreign Origin.
    assert tc.post(
        "/api/change", headers={"Authorization": "Bearer x", "Origin": "https://claude.ai"}
    ).status_code == 200
    # Cookie but no Origin/Referer: not a browser.
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change").status_code == 200
    # Safe methods are never checked.
    assert tc.get("/api/read", headers={"Origin": "https://sibling.example.com"}).status_code == 200


def test_origin_allowlist_exempt_and_report_only(no_env_origins, monkeypatch):
    tc = _origin_app(allowed_origins=["https://apps.example.com"], exempt_paths=["/webhooks/"])
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change", headers={"Origin": "https://apps.example.com"}).status_code == 200
    assert tc.post("/webhooks/stripe", headers={"Origin": "https://evil.example"}).status_code == 200

    monkeypatch.setenv("ALLOWED_ORIGINS", "https://env.example.com")
    tc = _origin_app()
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change", headers={"Origin": "https://env.example.com"}).status_code == 200

    tc = _origin_app(report_only=True)
    tc.cookies.set(COOKIE_NAME, "jwt")
    assert tc.post("/api/change", headers={"Origin": "https://evil.example"}).status_code == 200


def test_origin_exempt_paths_match_on_segment_boundary(no_env_origins):
    tc = _origin_app(exempt_paths=["/api"])
    tc.cookies.set(COOKIE_NAME, "jwt")
    app = tc.app
    assert tc.post("/api/change", headers={"Origin": "https://evil.example"}).status_code == 200
    tc2 = _origin_app(exempt_paths=["/webhooks"])
    tc2.cookies.set(COOKIE_NAME, "jwt")
    assert tc2.post("/webhooks/stripe", headers={"Origin": "https://evil.example"}).status_code == 200
    tc3 = _origin_app(exempt_paths=["/api/ch"])
    tc3.cookies.set(COOKIE_NAME, "jwt")
    assert tc3.post("/api/change", headers={"Origin": "https://evil.example"}).status_code == 403
