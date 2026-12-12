"""Token lifecycle: refresh-grant checks, revocation cascade, reuse,
logout-all, first-party-only routes, and API token issuing."""

from __future__ import annotations

import hashlib
import secrets
from base64 import urlsafe_b64encode
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.middleware.sessions import SessionMiddleware

from flyfun_common.admin import generate_api_token, hash_token
from flyfun_common.auth.config import COOKIE_NAME
from flyfun_common.auth.jwt_utils import create_token
from flyfun_common.auth.router import create_auth_router
from flyfun_common.autorouter import create_autorouter_router
from flyfun_common.db import deps
from flyfun_common.db.deps import (
    current_user_id,
    get_db,
    require_first_party_session,
)
from flyfun_common.db.models import ApiTokenRow, Base, UserRow
from flyfun_common.oauth import router as oauth_router_mod
from flyfun_common.oauth.models import (
    OAuthAuthorizationCodeRow,
    OAuthClientRow,
    OAuthRefreshTokenRow,
)
from flyfun_common.oauth.router import create_oauth_router
from flyfun_common.tokens import (
    issue_api_token,
    revoke_api_token,
    revoke_oauth_grant,
    revoke_user_credentials,
)

SECRET = "test-secret-lifecycle-0123456789abcdef"
USER = "u1"


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(UserRow(id=USER, email="u1@example.com", display_name="U1", approved=True))
    session.commit()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def prod(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", SECRET)
    monkeypatch.setattr(deps, "_BROAD_SCOPES", {"mcp"})


def _app(db_session, *routers) -> FastAPI:
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="s")
    for r in routers:
        app.include_router(r)

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return app


def _client(db_session) -> OAuthClientRow:
    secret = generate_api_token(prefix="mcp_secret_")
    row = OAuthClientRow(
        id="mcp_c1",
        client_secret_hash=hash_token(secret),
        client_name="Connector",
        redirect_uris_json='["https://claude.ai/api/mcp/auth_callback"]',
    )
    db_session.add(row)
    db_session.commit()
    row._plain_secret = secret  # type: ignore[attr-defined]
    return row


def _grant(db_session, client, *, scope="mcp", created_at=None):
    """Seed an access token + refresh token pair; return (at_plain, rt_plain)."""
    at = generate_api_token()
    rt = generate_api_token(prefix="ffr_")
    now = datetime.now(timezone.utc)
    db_session.add(
        ApiTokenRow(
            user_id=USER, token_hash=hash_token(at), name="Connector",
            oauth_client_id=client.id, scope=scope,
            expires_at=now + timedelta(days=7), created_at=created_at or now,
        )
    )
    db_session.add(
        OAuthRefreshTokenRow(
            token_hash=hash_token(rt), client_id=client.id, user_id=USER,
            access_token_hash=hash_token(at), scope=scope,
            created_at=created_at or now, expires_at=now + timedelta(days=90),
        )
    )
    db_session.commit()
    return at, rt


def _refresh(tc, client, rt):
    return tc.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": client.id,
            "client_secret": client._plain_secret,
        },
    )


@pytest.fixture
def oauth_tc(db_session, prod):
    return TestClient(_app(db_session, create_oauth_router()), follow_redirects=False)


# --- refresh grant ------------------------------------------------------------


def test_refresh_works_for_live_grant(db_session, oauth_tc):
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    r = _refresh(oauth_tc, client, rt)
    assert r.status_code == 200, r.text
    assert r.json()["refresh_token"].startswith("ffr_")


def test_refresh_refused_when_access_token_revoked(db_session, oauth_tc):
    client = _client(db_session)
    at, rt = _grant(db_session, client)
    row = db_session.query(ApiTokenRow).filter_by(token_hash=hash_token(at)).one()
    row.revoked = True  # the user revoked it in the token list
    db_session.commit()

    r = _refresh(oauth_tc, client, rt)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"
    rt_row = db_session.query(OAuthRefreshTokenRow).filter_by(token_hash=hash_token(rt)).one()
    db_session.refresh(rt_row)
    assert rt_row.revoked


def test_refresh_refused_when_user_suspended(db_session, oauth_tc):
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    db_session.get(UserRow, USER).approved = False
    db_session.commit()
    r = _refresh(oauth_tc, client, rt)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_refresh_refused_when_grant_predates_session_epoch(db_session, oauth_tc):
    client = _client(db_session)
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    _, rt = _grant(db_session, client, created_at=old)
    db_session.get(UserRow, USER).tokens_valid_after = datetime.now(timezone.utc)
    db_session.commit()
    r = _refresh(oauth_tc, client, rt)
    assert r.status_code == 400


def test_refresh_reuse_within_grace_is_refused_but_keeps_grant(db_session, oauth_tc):
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    first = _refresh(oauth_tc, client, rt)
    assert first.status_code == 200
    # A retry of the same token right away (lost response, parallel refresh).
    again = _refresh(oauth_tc, client, rt)
    assert again.status_code == 400
    # The rotated token still works.
    assert _refresh(oauth_tc, client, first.json()["refresh_token"]).status_code == 200


def test_refresh_reuse_same_second_with_rounded_stamp_keeps_grant(db_session, oauth_tc):
    """MySQL DATETIME rounds the rotation stamp to the second, so it can sit up
    to 0.5 s after the retry's ``now``. That is still a retry, not theft."""
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    first = _refresh(oauth_tc, client, rt)
    assert first.status_code == 200
    new_rt = first.json()["refresh_token"]

    # What MySQL would have stored: the stamp rounded up into the future.
    old_row = db_session.query(OAuthRefreshTokenRow).filter_by(token_hash=hash_token(rt)).one()
    old_row.expires_at = datetime.now(timezone.utc) + timedelta(milliseconds=500)
    db_session.commit()

    again = _refresh(oauth_tc, client, rt)
    assert again.status_code == 400
    # Not treated as reuse: the chain the first refresh issued survives.
    assert _refresh(oauth_tc, client, new_rt).status_code == 200


def test_refresh_reuse_of_outright_revoked_token_keeps_other_grants(db_session, oauth_tc):
    """A token revoked outright (its chain ended on purpose) is refused on
    replay, and the client's other, newer grant is left alone: e.g. a stale
    worker after the user disconnected and reconnected the same client."""
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    _, other_rt = _grant(db_session, client)
    row = db_session.query(OAuthRefreshTokenRow).filter_by(token_hash=hash_token(rt)).one()
    row.revoked = True
    db_session.commit()

    assert _refresh(oauth_tc, client, rt).status_code == 400
    assert _refresh(oauth_tc, client, other_rt).status_code == 200


def test_refresh_reuse_after_disconnect_does_not_kill_reconnected_grant(db_session, oauth_tc):
    """Disconnect (revoke_oauth_grant), reconnect, then the old token comes
    back from a stale worker: refused, and the new connection survives."""
    from flyfun_common.tokens import revoke_oauth_grant

    client = _client(db_session)
    _, old_rt = _grant(db_session, client)
    revoke_oauth_grant(db_session, USER, client.id)
    db_session.commit()
    _, new_rt = _grant(db_session, client)

    assert _refresh(oauth_tc, client, old_rt).status_code == 400
    assert _refresh(oauth_tc, client, new_rt).status_code == 200


def test_refresh_reuse_after_grace_revokes_the_grant(db_session, oauth_tc, monkeypatch):
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    first = _refresh(oauth_tc, client, rt)
    assert first.status_code == 200
    new_at = first.json()["access_token"]
    new_rt = first.json()["refresh_token"]

    monkeypatch.setattr(oauth_router_mod, "REFRESH_REUSE_GRACE", timedelta(seconds=-1))
    replay = _refresh(oauth_tc, client, rt)
    assert replay.status_code == 400

    db_session.expire_all()
    assert db_session.query(ApiTokenRow).filter_by(token_hash=hash_token(new_at)).one().revoked
    assert _refresh(oauth_tc, client, new_rt).status_code == 400


def test_auth_code_refused_for_suspended_user(db_session, oauth_tc):
    client = _client(db_session)
    verifier = secrets.token_urlsafe(48)
    challenge = urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    db_session.add(
        OAuthAuthorizationCodeRow(
            code="code-1", client_id=client.id, user_id=USER,
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
            code_challenge=challenge, scope="mcp",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
    )
    db_session.get(UserRow, USER).approved = False
    db_session.commit()
    r = oauth_tc.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code", "code": "code-1",
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_verifier": verifier, "client_id": client.id,
            "client_secret": client._plain_secret,
        },
    )
    assert r.status_code == 400


# --- revocation helpers --------------------------------------------------------


def test_revoke_api_token_revokes_its_refresh_token(db_session, oauth_tc):
    client = _client(db_session)
    at, rt = _grant(db_session, client)
    row = db_session.query(ApiTokenRow).filter_by(token_hash=hash_token(at)).one()
    assert revoke_api_token(db_session, row) == 1
    db_session.commit()
    assert _refresh(oauth_tc, client, rt).status_code == 400


def test_revoke_oauth_grant(db_session, oauth_tc):
    client = _client(db_session)
    _, rt = _grant(db_session, client)
    counts = revoke_oauth_grant(db_session, USER, client.id)
    db_session.commit()
    assert counts == {"refresh_tokens": 1, "access_tokens": 1}
    assert _refresh(oauth_tc, client, rt).status_code == 400


def test_revoke_user_credentials_keeps_manual_tokens_when_asked(db_session):
    client = _client(db_session)
    _grant(db_session, client)
    row, _ = issue_api_token(db_session, USER, "script")
    counts = revoke_user_credentials(db_session, USER, include_api_tokens=False)
    db_session.commit()
    db_session.refresh(row)
    assert counts["access_tokens"] == 1 and counts["refresh_tokens"] == 1
    assert not row.revoked


# --- session epoch and first-party sessions ------------------------------------


@pytest.fixture
def guarded_tc(db_session, prod):
    app = _app(db_session, create_auth_router(), create_autorouter_router())

    @app.get("/api/read")
    def read(uid: str = Depends(current_user_id)):
        return {"uid": uid}

    @app.post("/api/admin-like")
    def admin_like(uid: str = Depends(require_first_party_session)):
        return {"uid": uid}

    return TestClient(app, follow_redirects=False)


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _manual_token(db_session, scope=None, created_at=None) -> str:
    plain = generate_api_token()
    db_session.add(
        ApiTokenRow(
            user_id=USER, token_hash=hash_token(plain), name="t", scope=scope,
            created_at=created_at or datetime.now(timezone.utc),
        )
    )
    db_session.commit()
    return plain


def test_api_token_older_than_session_epoch_is_refused(db_session, guarded_tc):
    old = _manual_token(db_session, created_at=datetime.now(timezone.utc) - timedelta(hours=1))
    assert guarded_tc.get("/api/read", headers=_bearer(old)).status_code == 200
    db_session.get(UserRow, USER).tokens_valid_after = datetime.now(timezone.utc)
    db_session.commit()
    assert guarded_tc.get("/api/read", headers=_bearer(old)).status_code == 401


@pytest.mark.parametrize("scope", [None, "mcp"])
def test_first_party_route_refuses_api_tokens(db_session, guarded_tc, scope):
    token = _manual_token(db_session, scope=scope)
    assert guarded_tc.get("/api/read", headers=_bearer(token)).status_code == 200
    r = guarded_tc.post("/api/admin-like", headers=_bearer(token))
    assert r.status_code == 403


def test_first_party_route_accepts_cookie_and_app_jwt(db_session, guarded_tc):
    jwt_token = create_token(USER, "u1@example.com", "U1", SECRET)
    assert guarded_tc.post("/api/admin-like", headers=_bearer(jwt_token)).status_code == 200
    guarded_tc.cookies.set(COOKIE_NAME, jwt_token)
    assert guarded_tc.post("/api/admin-like").status_code == 200


def test_first_party_called_directly_with_explicit_db(db_session, prod):
    """The require_admin pattern: call it as a function, passing db."""
    from starlette.requests import Request

    token = _manual_token(db_session, scope="mcp")
    scope = {
        "type": "http", "method": "GET", "path": "/x", "query_string": b"",
        "headers": [(b"authorization", f"Bearer {token}".encode())],
    }
    with pytest.raises(HTTPException) as exc:
        require_first_party_session(Request(scope), db_session)
    assert exc.value.status_code == 403


def test_delete_account_needs_first_party_session(db_session, guarded_tc):
    token = _manual_token(db_session, scope="mcp")
    assert guarded_tc.delete("/auth/account", headers=_bearer(token)).status_code == 403
    assert db_session.get(UserRow, USER) is not None


def test_autorouter_linking_needs_first_party_session(db_session, guarded_tc, monkeypatch):
    monkeypatch.setenv("AUTOROUTER_CLIENT_ID", "x")
    token = _manual_token(db_session, scope="mcp")
    h = _bearer(token)
    assert guarded_tc.post("/autorouter/unlink", headers=h).status_code == 403
    assert guarded_tc.post(
        "/autorouter/link-ticket", json={"scheme": "flyfunweather"}, headers=h
    ).status_code == 403
    assert guarded_tc.post(
        "/autorouter/link-complete", json={"code": "x"}, headers=h
    ).status_code == 403
    # Reading the link status stays open to the connector.
    assert guarded_tc.get("/autorouter/status", headers=h).status_code == 200


def test_logout_all_revokes_grants_and_api_tokens(db_session, guarded_tc):
    client = _client(db_session)
    at, rt = _grant(db_session, client)
    manual = _manual_token(db_session)
    db_session.add(
        OAuthAuthorizationCodeRow(
            code="pending", client_id=client.id, user_id=USER,
            redirect_uri="https://claude.ai/cb", code_challenge="",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
    )
    db_session.commit()

    # An API token cannot trigger it.
    assert guarded_tc.post("/auth/logout-all", headers=_bearer(manual)).status_code == 403

    jwt_token = create_token(USER, "u1@example.com", "U1", SECRET)
    r = guarded_tc.post("/auth/logout-all", headers=_bearer(jwt_token))
    assert r.status_code == 302

    db_session.expire_all()
    assert all(t.revoked for t in db_session.query(ApiTokenRow).all())
    assert all(t.revoked for t in db_session.query(OAuthRefreshTokenRow).all())
    assert db_session.query(OAuthAuthorizationCodeRow).count() == 0
    assert guarded_tc.get("/api/read", headers=_bearer(manual)).status_code == 401
    assert guarded_tc.get("/api/read", headers=_bearer(at)).status_code == 401

    oauth_tc = TestClient(_app(db_session, create_oauth_router()))
    assert _refresh(oauth_tc, client, rt).status_code == 400


def test_unregister_broad_scope_makes_mcp_default_deny(db_session, guarded_tc):
    token = _manual_token(db_session, scope="mcp")
    deps.unregister_broad_scope("mcp")
    assert guarded_tc.get("/api/read", headers=_bearer(token)).status_code == 403
    deps.register_scope_paths("mcp", [("GET", r"/api/read")])
    try:
        assert guarded_tc.get("/api/read", headers=_bearer(token)).status_code == 200
    finally:
        deps._SCOPE_ALLOWLIST.pop("mcp", None)


# --- consent needs a session ---------------------------------------------------


def test_authorize_with_api_token_goes_to_login(db_session, oauth_tc):
    client = _client(db_session)
    token = _manual_token(db_session, scope="mcp")
    r = oauth_tc.get(
        "/oauth/authorize",
        params={
            "client_id": client.id, "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "response_type": "code", "scope": "mcp",
        },
        headers=_bearer(token),
    )
    assert r.status_code == 302
    assert r.headers["location"] == "/auth/login/google"


# --- issuing API tokens ---------------------------------------------------------


def test_issue_api_token_sets_expiry(db_session):
    row, plain = issue_api_token(db_session, USER, "script")
    assert plain.startswith("ff_")
    assert row.expires_at is not None
    exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    assert timedelta(days=364) < exp - datetime.now(timezone.utc) <= timedelta(days=365)


def test_issue_api_token_caps_active_tokens(db_session):
    for i in range(2):
        issue_api_token(db_session, USER, f"t{i}", max_active=2)
    with pytest.raises(HTTPException) as exc:
        issue_api_token(db_session, USER, "t3", max_active=2)
    assert exc.value.status_code == 409


def test_issue_api_token_limits_creations_per_day(db_session):
    for i in range(3):
        row, _ = issue_api_token(db_session, USER, f"t{i}", max_per_day=3)
        revoke_api_token(db_session, row)  # revoking does not reset the count
    with pytest.raises(HTTPException) as exc:
        issue_api_token(db_session, USER, "t4", max_per_day=3)
    assert exc.value.status_code == 429


def test_issue_api_token_ignores_oauth_tokens_in_cap(db_session):
    client = _client(db_session)
    for _ in range(3):
        _grant(db_session, client)
    issue_api_token(db_session, USER, "t", max_active=1)


def test_reuse_grace_is_judged_per_chain(db_session, oauth_tc):
    """A second, older chain for the same client must not make a retry on
    the first chain look like theft."""
    client = _client(db_session)
    old = datetime.now(timezone.utc) - timedelta(hours=3)
    _, other_rt = _grant(db_session, client, created_at=old)
    _, rt = _grant(db_session, client)
    first = _refresh(oauth_tc, client, rt)
    assert first.status_code == 200
    assert _refresh(oauth_tc, client, rt).status_code == 400  # retry within grace
    assert _refresh(oauth_tc, client, first.json()["refresh_token"]).status_code == 200
    assert _refresh(oauth_tc, client, other_rt).status_code == 200


def test_malformed_public_base_url_fails_at_router_creation(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", SECRET)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://host/with/path")
    with pytest.raises(ValueError):
        create_auth_router()
