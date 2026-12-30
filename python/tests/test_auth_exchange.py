"""Tests for the native auth-code deep-link flow (H8 hardening).

Covers the exchange-code helpers and the POST /auth/exchange endpoint:
single-use signed code (per process), state binding (login-CSRF defense), expiry, forged
codes, and the exact-scheme allowlist on /auth/login.
"""

import os

import jwt as pyjwt
import pytest


def _fresh_app(tmp_path):
    """Build an app + seeded dev user + TestClient, mirroring test_auth."""
    os.environ["ENVIRONMENT"] = "development"
    os.environ["DATA_DIR"] = str(tmp_path)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db.engine import (
        SessionLocal,
        ensure_dev_user,
        get_engine,
        init_shared_db,
        reset_engine,
    )

    reset_engine()
    get_engine()
    init_shared_db()

    session = SessionLocal()
    ensure_dev_user(session)
    session.commit()

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(create_auth_router())
    return app, TestClient(app), session


# --- exchange-code helpers ---------------------------------------------------


def test_exchange_code_roundtrip():
    from flyfun_common.auth.jwt_utils import (
        create_exchange_code,
        decode_exchange_code,
    )

    code = create_exchange_code("user-1", "state-abc", "secret")
    claims = decode_exchange_code(code, "secret")
    assert claims["uid"] == "user-1"
    assert claims["state"] == "state-abc"
    assert claims["purpose"] == "oauth_exchange"


def test_decode_exchange_code_rejects_session_token():
    """A normal session JWT must not be accepted as an exchange code."""
    from flyfun_common.auth.jwt_utils import create_token, decode_exchange_code

    token = create_token("user-1", "a@b.com", "A", "secret")
    with pytest.raises(pyjwt.InvalidTokenError):
        decode_exchange_code(token, "secret")


def test_decode_exchange_code_rejects_expired():
    from flyfun_common.auth.jwt_utils import (
        create_exchange_code,
        decode_exchange_code,
    )

    code = create_exchange_code("user-1", "s", "secret", ttl_seconds=-1)
    with pytest.raises(pyjwt.ExpiredSignatureError):
        decode_exchange_code(code, "secret")


# --- POST /auth/exchange -----------------------------------------------------


def test_exchange_happy_path(tmp_path):
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code, decode_token

    app, client, session = _fresh_app(tmp_path)
    try:
        code = create_exchange_code("dev-user-001", "state-1", get_jwt_secret())
        resp = client.post("/auth/exchange", json={"code": code, "state": "state-1"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["user_id"] == "dev-user-001"
        # The returned token is a valid session JWT for the user.
        claims = decode_token(body["token"], get_jwt_secret())
        assert claims["sub"] == "dev-user-001"
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


def test_exchange_state_mismatch_rejected(tmp_path):
    """The login-CSRF regression test: wrong state must not authenticate."""
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    app, client, session = _fresh_app(tmp_path)
    try:
        code = create_exchange_code("dev-user-001", "real-state", get_jwt_secret())
        resp = client.post(
            "/auth/exchange", json={"code": code, "state": "attacker-state"}
        )
        assert resp.status_code == 400
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


def test_exchange_forged_code_rejected(tmp_path):
    """A code signed with the wrong secret must 400 (never authenticate)."""
    from flyfun_common.auth.jwt_utils import create_exchange_code

    app, client, session = _fresh_app(tmp_path)
    try:
        forged = create_exchange_code("dev-user-001", "s", "not-the-server-secret")
        resp = client.post("/auth/exchange", json={"code": forged, "state": "s"})
        assert resp.status_code == 400
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


def test_exchange_expired_code_rejected(tmp_path):
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    app, client, session = _fresh_app(tmp_path)
    try:
        code = create_exchange_code(
            "dev-user-001", "s", get_jwt_secret(), ttl_seconds=-1
        )
        resp = client.post("/auth/exchange", json={"code": code, "state": "s"})
        assert resp.status_code == 400
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


# --- single use ----------------------------------------------------------------


def _exchange_env(tmp_path):
    _app, client, session = _fresh_app(tmp_path)

    def done():
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()

    return client, done


def test_exchange_code_works_once(tmp_path):
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    client, done = _exchange_env(tmp_path)
    try:
        body = {"code": create_exchange_code("dev-user-001", "s-1", get_jwt_secret()), "state": "s-1"}
        assert client.post("/auth/exchange", json=body).status_code == 200
        again = client.post("/auth/exchange", json=body)
        assert (again.status_code, again.json()) == (400, {"detail": "Invalid or expired code"})
        # Another code for the same user still works.
        other = {"code": create_exchange_code("dev-user-001", "s-1", get_jwt_secret()), "state": "s-1"}
        assert client.post("/auth/exchange", json=other).status_code == 200
    finally:
        done()


def test_failed_attempt_does_not_use_up_the_code(tmp_path):
    """A wrong state or verifier is refused without spending the code."""
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    client, done = _exchange_env(tmp_path)
    try:
        verifier, challenge = _pkce_pair()
        code = create_exchange_code(
            "dev-user-001", "s-1", get_jwt_secret(), code_challenge=challenge
        )
        bad_state = {"code": code, "state": "other", "code_verifier": verifier}
        bad_verifier = {"code": code, "state": "s-1", "code_verifier": _pkce_pair()[0]}
        assert client.post("/auth/exchange", json=bad_state).status_code == 400
        assert client.post("/auth/exchange", json=bad_verifier).status_code == 400
        good = {"code": code, "state": "s-1", "code_verifier": verifier}
        assert client.post("/auth/exchange", json=good).status_code == 200
        assert client.post("/auth/exchange", json=good).status_code == 400
    finally:
        done()


def test_code_from_another_process_is_refused(tmp_path):
    """Only the process that minted a code remembers it was used."""
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    client, done = _exchange_env(tmp_path)
    try:
        code = create_exchange_code(
            "dev-user-001", "s-1", get_jwt_secret(), instance="another-process"
        )
        r = client.post("/auth/exchange", json={"code": code, "state": "s-1"})
        assert (r.status_code, r.json()) == (400, {"detail": "Invalid or expired code"})
    finally:
        done()


@pytest.mark.parametrize("drop", ["jti", "ins"])
def test_code_without_single_use_claims_is_refused(tmp_path, drop):
    """A code in the old format (no ``jti`` / ``ins``) is refused."""
    import jwt as pyjwt

    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import (
        JWT_ALGORITHM,
        create_exchange_code,
        decode_exchange_code,
    )

    client, done = _exchange_env(tmp_path)
    try:
        claims = decode_exchange_code(
            create_exchange_code("dev-user-001", "s-1", get_jwt_secret()), get_jwt_secret()
        )
        del claims[drop]
        code = pyjwt.encode(claims, get_jwt_secret(), algorithm=JWT_ALGORITHM)
        r = client.post("/auth/exchange", json={"code": code, "state": "s-1"})
        assert r.status_code == 400
    finally:
        done()


def test_process_instance_changes_in_a_forked_child(monkeypatch):
    from flyfun_common.auth import single_use

    here = single_use.process_instance()
    assert single_use.process_instance() == here
    monkeypatch.setattr(single_use.os, "getpid", lambda: -1)
    assert single_use.process_instance() != here


def test_exchange_codes_are_distinct():
    from flyfun_common.auth.jwt_utils import create_exchange_code, decode_exchange_code

    a = decode_exchange_code(create_exchange_code("u", "s", "secret"), "secret")
    b = decode_exchange_code(create_exchange_code("u", "s", "secret"), "secret")
    assert a["jti"] != b["jti"] and len(a["jti"]) == 32
    assert a["ins"] == b["ins"]


# --- scheme allowlist --------------------------------------------------------


def test_scheme_allowlist(monkeypatch):
    from flyfun_common.auth.config import get_allowed_callback_schemes

    monkeypatch.delenv("OAUTH_ALLOWED_SCHEMES", raising=False)
    schemes = get_allowed_callback_schemes()
    assert schemes == frozenset({"flyfunweather", "flyfunforms", "flyfunboarding"})
    assert "flyfunmalicious" not in schemes

    monkeypatch.setenv("OAUTH_ALLOWED_SCHEMES", "flyfunweather, flyfunnew")
    schemes = get_allowed_callback_schemes()
    assert schemes == frozenset({"flyfunweather", "flyfunnew"})


def test_login_rejects_unknown_scheme(tmp_path):
    """/auth/login with a non-allowlisted scheme is a 400 before any redirect."""
    app, client, session = _fresh_app(tmp_path)
    try:
        # Disable redirect-following so a would-be 302 is visible as != 400.
        resp = client.get(
            "/auth/login/google",
            params={"platform": "ios", "scheme": "evilapp"},
            follow_redirects=False,
        )
        assert resp.status_code == 400
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


# --- PKCE (RFC 7636) on the native flow ---------------------------------------


def _pkce_pair():
    import hashlib
    import secrets
    from base64 import urlsafe_b64encode

    verifier = secrets.token_urlsafe(48)
    challenge = (
        urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


@pytest.mark.parametrize(
    "verifier_kind, expected",
    [("right", 200), ("wrong", 400), ("missing", 400)],
)
def test_exchange_requires_verifier_when_code_has_challenge(tmp_path, verifier_kind, expected):
    """A code bound to a challenge can only be redeemed with its verifier, so
    an app that intercepts the callback (code + state) gets nothing."""
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    app, client, session = _fresh_app(tmp_path)
    try:
        verifier, challenge = _pkce_pair()
        code = create_exchange_code(
            "dev-user-001", "state-1", get_jwt_secret(), code_challenge=challenge
        )
        body = {"code": code, "state": "state-1"}
        if verifier_kind == "right":
            body["code_verifier"] = verifier
        elif verifier_kind == "wrong":
            body["code_verifier"] = _pkce_pair()[0]
        resp = client.post("/auth/exchange", json=body)
        assert resp.status_code == expected
        if expected != 200:
            assert "token" not in resp.json()
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


def test_exchange_without_challenge_ignores_verifier(tmp_path):
    """Clients that never sent a challenge keep working unchanged."""
    from flyfun_common.auth.config import get_jwt_secret
    from flyfun_common.auth.jwt_utils import create_exchange_code

    app, client, session = _fresh_app(tmp_path)
    try:
        code = create_exchange_code("dev-user-001", "state-1", get_jwt_secret())
        resp = client.post(
            "/auth/exchange",
            json={"code": code, "state": "state-1", "code_verifier": _pkce_pair()[0]},
        )
        assert resp.status_code == 200
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()


@pytest.mark.parametrize(
    "params",
    [
        {"code_challenge": "x" * 43},  # method missing (RFC default "plain")
        {"code_challenge": "x" * 43, "code_challenge_method": "plain"},
        {"code_challenge": "too-short", "code_challenge_method": "S256"},
        {"code_challenge": "x" * 42 + "!", "code_challenge_method": "S256"},
    ],
)
def test_login_rejects_bad_code_challenge(tmp_path, params):
    app, client, session = _fresh_app(tmp_path)
    try:
        resp = client.get(
            "/auth/login/google",
            params={"platform": "ios", "scheme": "flyfunforms", "state": "state-123", **params},
            follow_redirects=False,
        )
        assert resp.status_code == 400
    finally:
        session.close()
        from flyfun_common.db.engine import reset_engine

        reset_engine()
