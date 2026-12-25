"""Basic tests for shared auth utilities."""

import os
import pytest
from flyfun_common.auth.jwt_utils import create_token, decode_token
from flyfun_common.auth.config import get_jwt_secret


def test_jwt_roundtrip():
    secret = "test-secret"
    token = create_token("user-123", "test@example.com", "Test User", secret)
    payload = decode_token(token, secret)
    assert payload["sub"] == "user-123"
    assert payload["email"] == "test@example.com"
    assert payload["name"] == "Test User"


def test_jwt_wrong_secret():
    import jwt

    token = create_token("user-123", "a@b.com", "A", "secret-1")
    with pytest.raises(jwt.InvalidSignatureError):
        decode_token(token, "secret-2")


def test_dev_mode_secret():
    os.environ.pop("JWT_SECRET", None)
    os.environ["ENVIRONMENT"] = "development"
    secret = get_jwt_secret()
    assert secret  # should return dev default


def test_is_dev_mode_known_values(monkeypatch):
    from flyfun_common.auth.config import is_dev_mode

    for v in ["development", "dev", "test", "testing", "local", "ci"]:
        monkeypatch.setenv("ENVIRONMENT", v)
        assert is_dev_mode() is True, v
    for v in ["production", "prod", "Production", "PRODUCTION", " production "]:
        monkeypatch.setenv("ENVIRONMENT", v)
        assert is_dev_mode() is False, v


def test_is_dev_mode_needs_environment(monkeypatch):
    """Dev mode has no login: a missing or empty ENVIRONMENT must not enable it."""
    from flyfun_common.auth.config import is_dev_mode as cfg_is_dev
    from flyfun_common.db.engine import is_dev_mode as eng_is_dev

    for is_dev_mode in (cfg_is_dev, eng_is_dev):
        monkeypatch.delenv("ENVIRONMENT", raising=False)
        with pytest.raises(RuntimeError, match="ENVIRONMENT is not set"):
            is_dev_mode()
        for v in ["", "  "]:
            monkeypatch.setenv("ENVIRONMENT", v)
            with pytest.raises(RuntimeError, match="ENVIRONMENT is not set"):
                is_dev_mode()


def test_is_dev_mode_rejects_unknown_fail_closed(monkeypatch):
    """A typo like 'staging' or garbage must NOT silently enable dev mode."""
    from flyfun_common.auth.config import is_dev_mode as cfg_is_dev
    from flyfun_common.db.engine import is_dev_mode as eng_is_dev

    for v in ["staging", "pruduction", "produktion", "xyz", "stage"]:
        monkeypatch.setenv("ENVIRONMENT", v)
        with pytest.raises(RuntimeError):
            cfg_is_dev()
        with pytest.raises(RuntimeError):
            eng_is_dev()  # parallel definition must behave identically


def test_email_if_verified():
    from flyfun_common.auth.router import _email_if_verified

    # Missing claim → trusted (don't break providers that omit it)
    assert _email_if_verified({}, "a@b.com") == "a@b.com"
    assert _email_if_verified({"email_verified": True}, "a@b.com") == "a@b.com"
    assert _email_if_verified({"email_verified": "true"}, "a@b.com") == "a@b.com"
    # Explicitly unverified → dropped
    assert _email_if_verified({"email_verified": False}, "a@b.com") == ""
    assert _email_if_verified({"email_verified": "false"}, "a@b.com") == ""
    # No email to begin with → unchanged
    assert _email_if_verified({"email_verified": False}, "") == ""


def test_shared_db_roundtrip(tmp_path):
    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from flyfun_common.db.engine import get_engine, init_shared_db, reset_engine, SessionLocal, ensure_dev_user
    from flyfun_common.db.models import UserRow

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    try:
        ensure_dev_user(session)
        user = session.get(UserRow, "dev-user-001")
        assert user is not None
        assert user.display_name == "Dev User"
        assert user.approved is True
    finally:
        session.close()
        reset_engine()


def test_find_orphaned_user_ids(tmp_path):
    """find_orphaned_user_ids detects tokens for deleted users."""
    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from flyfun_common.db.engine import (
        get_engine, init_shared_db, reset_engine, SessionLocal, ensure_dev_user,
        find_orphaned_user_ids,
    )
    from flyfun_common.db.models import ApiTokenRow, UserRow

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    try:
        ensure_dev_user(session)

        # No orphans yet
        assert find_orphaned_user_ids(session, ApiTokenRow) == []

        # Create a token for a non-existent user (simulates post-deletion orphan)
        session.add(ApiTokenRow(
            user_id="ghost-user",
            token_hash="orphan_hash",
            name="orphan token",
        ))
        session.commit()

        orphaned = find_orphaned_user_ids(session, ApiTokenRow)
        assert orphaned == ["ghost-user"]
    finally:
        session.close()
        reset_engine()


def test_delete_account(tmp_path):
    """DELETE /auth/account removes user, tokens, prefs and clears cookie."""
    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db.engine import get_engine, init_shared_db, reset_engine, SessionLocal, ensure_dev_user
    from flyfun_common.db.models import ApiTokenRow, CostLedgerRow, UserPreferencesRow, UserRow

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    try:
        ensure_dev_user(session)

        # Add an API token and a cost ledger entry for the dev user
        session.add(ApiTokenRow(
            user_id="dev-user-001", token_hash="abc123hash", name="test token",
        ))
        session.add(CostLedgerRow(
            user_id="dev-user-001", service="test", action="test", cost=1.0,
        ))
        session.commit()

        # Track whether on_delete_user callback was invoked
        callback_calls = []

        def on_delete(user_id, db):
            callback_calls.append(user_id)

        app = FastAPI()
        app.add_middleware(SessionMiddleware, secret_key="test")
        app.include_router(create_auth_router(on_delete_user=on_delete))

        client = TestClient(app)
        resp = client.delete("/auth/account")
        assert resp.status_code == 204

        # Cookie should be cleared
        set_cookie = resp.headers.get("set-cookie", "")
        assert "flyfun_auth" in set_cookie
        assert 'Max-Age=0' in set_cookie

        # Callback was invoked
        assert callback_calls == ["dev-user-001"]

        # Shared data deleted
        session.expire_all()
        assert session.get(UserRow, "dev-user-001") is None
        assert session.query(ApiTokenRow).filter_by(user_id="dev-user-001").count() == 0
        assert session.query(UserPreferencesRow).filter_by(user_id="dev-user-001").count() == 0

        # Cost ledger retained for audit
        assert session.query(CostLedgerRow).filter_by(user_id="dev-user-001").count() == 1
    finally:
        session.close()
        reset_engine()


def test_delete_account_sweeps_oauth_grants(tmp_path):
    """DELETE /auth/account revokes the user's OAuth grants.

    The OAuth tables key on user_id with no FK, so nothing cascades when the
    user row goes. A surviving refresh token would stay usable: the refresh
    grant validates hash/revoked/expiry/client but never that the user still
    exists, so it would keep minting access tokens for a deleted account.
    """
    from datetime import datetime, timedelta, timezone

    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db.engine import (
        SessionLocal, ensure_dev_user, get_engine, init_shared_db, reset_engine,
    )
    from flyfun_common.oauth.models import (
        OAuthAuthorizationCodeRow, OAuthRefreshTokenRow,
    )

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    try:
        ensure_dev_user(session)

        expires = datetime.now(timezone.utc) + timedelta(days=90)
        session.add(OAuthRefreshTokenRow(
            token_hash="refresh-hash-dev", client_id="client-1",
            user_id="dev-user-001", access_token_hash="access-hash-dev",
            expires_at=expires,
        ))
        session.add(OAuthAuthorizationCodeRow(
            code="code-dev", client_id="client-1", user_id="dev-user-001",
            redirect_uri="https://example.test/cb", code_challenge="chal",
            expires_at=expires,
        ))
        # A second user's grants must survive — the sweep is scoped to the
        # authenticated caller, not a blanket delete.
        session.add(OAuthRefreshTokenRow(
            token_hash="refresh-hash-other", client_id="client-1",
            user_id="other-user", access_token_hash="access-hash-other",
            expires_at=expires,
        ))
        session.commit()

        app = FastAPI()
        app.add_middleware(SessionMiddleware, secret_key="test")
        app.include_router(create_auth_router())

        client = TestClient(app)
        assert client.delete("/auth/account").status_code == 204

        session.expire_all()
        assert session.query(OAuthRefreshTokenRow).filter_by(
            user_id="dev-user-001"
        ).count() == 0
        assert session.query(OAuthAuthorizationCodeRow).filter_by(
            user_id="dev-user-001"
        ).count() == 0
        assert session.query(OAuthRefreshTokenRow).filter_by(
            user_id="other-user"
        ).count() == 1
    finally:
        session.close()
        reset_engine()


def test_delete_account_sweeps_magic_link_tokens(tmp_path):
    """DELETE /auth/account removes the user's magic-link tokens.

    They are keyed on the (lowercased) email, and hold the address and IP.
    """
    from datetime import datetime, timedelta, timezone

    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db.engine import (
        SessionLocal, ensure_dev_user, get_engine, init_shared_db, reset_engine,
    )
    from flyfun_common.db.models import MagicLinkTokenRow, UserRow

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    try:
        ensure_dev_user(session)
        # OAuth providers' emails are stored with their case; tokens are not.
        session.get(UserRow, "dev-user-001").email = "Pilot@Example.com"

        now = datetime.now(timezone.utc)
        for tid, email, used_at in (
            ("used", "pilot@example.com", now),
            ("unused", "pilot@example.com", None),
            ("other", "other@example.com", None),
        ):
            session.add(MagicLinkTokenRow(
                id=tid, email=email, token_hash=f"hash-{tid}",
                expires_at=now + timedelta(minutes=15), used_at=used_at,
                requested_ip="192.0.2.1",
            ))
        session.commit()

        app = FastAPI()
        app.add_middleware(SessionMiddleware, secret_key="test")
        app.include_router(create_auth_router())

        client = TestClient(app)
        assert client.delete("/auth/account").status_code == 204

        session.expire_all()
        assert [r.id for r in session.query(MagicLinkTokenRow)] == ["other"]
    finally:
        session.close()
        reset_engine()
