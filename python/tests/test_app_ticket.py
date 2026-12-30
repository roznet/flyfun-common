"""App tickets: POST /auth/app-ticket and /auth/app-ticket/redeem (issue #21).

Runs in production mode with a real JWT_SECRET, so the session checks are the
real ones. All ids and subjects are invented.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import jwt as pyjwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware

SECRET = "app-ticket-test-secret-0123456789abcdef"
APPLE_SUB = "000123.applesubjectfortests.0042"


def _session_jwt(sub: str, *, iat: datetime | None = None, **extra) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub, "email": f"{sub}@example.com", "name": sub,
        "iat": iat or now - timedelta(seconds=5), "exp": now + timedelta(days=1), **extra,
    }
    return pyjwt.encode(payload, SECRET, algorithm="HS256")


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def env(monkeypatch, tmp_path):
    from flyfun_common.auth.app_ticket import reset_app_ticket_state
    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db import SessionLocal, UserRow, get_engine, init_shared_db
    from flyfun_common.db.engine import reset_engine

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("JWT_SECRET", SECRET)
    monkeypatch.setenv("APP_TICKET_AUDIENCES", "boarding, other")
    monkeypatch.delenv("JWT_SECRET_ACCEPTED", raising=False)
    monkeypatch.delenv("APP_TICKET_REDEEM_PER_MINUTE", raising=False)
    reset_engine()
    init_shared_db(get_engine())
    reset_app_ticket_state()
    with SessionLocal() as db:
        db.add_all([
            UserRow(id="u-apple", provider="apple", provider_sub=APPLE_SUB,
                    email="a@example.com", display_name="Apple Person", approved=True),
            UserRow(id="u-google", provider="google", provider_sub="google-sub-77",
                    email="g@example.com", display_name="Google Person", approved=True),
            UserRow(id="u-pending", provider="google", provider_sub="google-sub-88",
                    email="p@example.com", display_name="Pending", approved=False),
        ])
        db.commit()

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(create_auth_router())
    client = TestClient(app, base_url="https://test")
    yield client, SessionLocal
    reset_app_ticket_state()
    reset_engine()


def _ticket(client, user="u-apple", app="boarding") -> str:
    r = client.post("/auth/app-ticket", json={"app": app}, headers=_bearer(_session_jwt(user)))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["expires_in"] == 60
    assert r.headers["cache-control"] == "no-store"
    return body["ticket"]


def _redeem(client, ticket, app="boarding"):
    return client.post("/auth/app-ticket/redeem", json={"app": app, "ticket": ticket})


# --- the happy path ----------------------------------------------------------


def test_apple_user_redeems_with_provider_sub(env):
    client, _ = env
    r = _redeem(client, _ticket(client))
    assert r.status_code == 200
    body = r.json()
    assert len(body.pop("handle")) == 64
    assert body == {"user_id": "u-apple", "provider": "apple", "provider_sub": APPLE_SUB}
    assert r.headers["cache-control"] == "no-store"


def test_google_user_gets_no_provider_sub_email_or_name(env):
    client, _ = env
    r = _redeem(client, _ticket(client, user="u-google"))
    assert r.status_code == 200
    body = r.json()
    assert len(body.pop("handle")) == 64
    assert body == {"user_id": "u-google", "provider": "google", "provider_sub": None}


def test_cookie_session_can_get_a_ticket(env):
    client, _ = env
    client.cookies.set("flyfun_auth", _session_jwt("u-google"))
    r = client.post("/auth/app-ticket", json={"app": "boarding"})
    client.cookies.clear()
    assert r.status_code == 200
    assert _redeem(client, r.json()["ticket"]).json()["user_id"] == "u-google"


def test_ticket_claims(env):
    from flyfun_common.auth.keys import derive_secret

    client, _ = env
    claims = pyjwt.decode(
        _ticket(client), derive_secret("app-ticket"), algorithms=["HS256"], audience="boarding"
    )
    assert claims["purpose"] == "app_ticket"
    assert claims["uid"] == "u-apple"
    assert claims["exp"] - claims["iat"] == 60
    assert len(claims["jti"]) >= 16
    assert "sub" not in claims and "email" not in claims


# --- off by default ----------------------------------------------------------


def test_endpoints_are_404_without_audiences(env, monkeypatch):
    client, _ = env
    monkeypatch.setenv("APP_TICKET_AUDIENCES", "")
    # 404 even for a signed-in user and even without a session.
    assert client.post(
        "/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(_session_jwt("u-apple"))
    ).status_code == 404
    assert client.post("/auth/app-ticket", json={"app": "boarding"}).status_code == 404
    assert _redeem(client, "x").status_code == 404


def test_unlisted_app_gets_no_ticket(env, monkeypatch):
    client, _ = env
    r = client.post(
        "/auth/app-ticket", json={"app": "weather"}, headers=_bearer(_session_jwt("u-apple"))
    )
    assert r.status_code == 404
    # Same answer as the feature being off.
    monkeypatch.setenv("APP_TICKET_AUDIENCES", "")
    off = client.post(
        "/auth/app-ticket", json={"app": "weather"}, headers=_bearer(_session_jwt("u-apple"))
    )
    assert off.text == r.text


def test_invalid_audience_entries_are_ignored(monkeypatch):
    from flyfun_common.auth.app_ticket import app_ticket_audiences

    monkeypatch.setenv("APP_TICKET_AUDIENCES", "boarding, Bad App!, ,x")
    assert app_ticket_audiences() == frozenset({"boarding", "x"})


# --- who may get a ticket ----------------------------------------------------


def test_no_session_gets_no_ticket(env):
    client, _ = env
    assert client.post("/auth/app-ticket", json={"app": "boarding"}).status_code == 401


@pytest.mark.parametrize("scope", [None, "mcp"])
def test_ff_token_cannot_get_a_ticket(env, scope):
    from flyfun_common.tokens import issue_api_token

    client, SessionLocal = env
    with SessionLocal() as db:
        _, plain = issue_api_token(db, "u-apple", "script", scope=scope)
        db.commit()
    r = client.post("/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(plain))
    assert r.status_code == 403


def test_pending_user_cannot_get_a_ticket(env):
    client, _ = env
    r = client.post(
        "/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(_session_jwt("u-pending"))
    )
    assert r.status_code == 403


def test_exchange_code_is_not_a_session_for_a_ticket(env):
    from flyfun_common.auth.jwt_utils import create_exchange_code

    client, _ = env
    code = create_exchange_code("u-apple", "state-123", SECRET)
    r = client.post("/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(code))
    assert r.status_code == 401


# --- a ticket is not a session ----------------------------------------------


def test_ticket_is_refused_as_bearer_session(env):
    client, _ = env
    ticket = _ticket(client)
    r = client.get("/auth/me", headers=_bearer(ticket))
    assert r.status_code == 401
    r = client.post("/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(ticket))
    assert r.status_code == 401


def test_ticket_is_refused_as_cookie_session(env):
    client, _ = env
    ticket = _ticket(client)
    client.cookies.set("flyfun_auth", ticket)
    r = client.get("/auth/me")
    client.cookies.clear()
    assert r.status_code == 401


def test_ticket_is_refused_as_exchange_code(env):
    client, _ = env
    r = client.post("/auth/exchange", json={"code": _ticket(client), "state": ""})
    assert r.status_code == 400


def test_ticket_signed_with_raw_jwt_secret_is_refused(env):
    """Even with every right claim, a ticket must be signed with the derived key."""
    client, _ = env
    now = datetime.now(timezone.utc)
    forged = pyjwt.encode(
        {"purpose": "app_ticket", "uid": "u-apple", "aud": "boarding", "jti": "j" * 22,
         "iat": now, "exp": now + timedelta(seconds=60)},
        SECRET, algorithm="HS256",
    )
    assert _redeem(client, forged).status_code == 401


# --- what redeem refuses -----------------------------------------------------


def test_session_jwt_is_refused_as_ticket(env):
    client, _ = env
    assert _redeem(client, _session_jwt("u-apple")).status_code == 401


def test_exchange_code_is_refused_as_ticket(env):
    from flyfun_common.auth.jwt_utils import create_exchange_code

    client, _ = env
    assert _redeem(client, create_exchange_code("u-apple", "s", SECRET)).status_code == 401


def test_session_shaped_token_on_ticket_key_is_refused(env):
    """A token on the ticket key without the ticket purpose is not a ticket."""
    from flyfun_common.auth.keys import derive_secret

    client, _ = env
    now = datetime.now(timezone.utc)
    token = pyjwt.encode(
        {"uid": "u-apple", "aud": "boarding", "jti": "j" * 22, "iat": now,
         "exp": now + timedelta(seconds=60)},
        derive_secret("app-ticket"), algorithm="HS256",
    )
    assert _redeem(client, token).status_code == 401


def test_ticket_naming_several_apps_is_refused(env):
    """Even signed with the ticket key, a list ``aud`` is not a ticket for one app."""
    from flyfun_common.auth.keys import derive_secret

    client, _ = env
    now = datetime.now(timezone.utc)
    token = pyjwt.encode(
        {"purpose": "app_ticket", "uid": "u-apple", "aud": ["boarding", "other"],
         "jti": "j" * 22, "iat": now, "exp": now + timedelta(seconds=60)},
        derive_secret("app-ticket"), algorithm="HS256",
    )
    assert _redeem(client, token).status_code == 401


def test_ticket_for_another_app_is_refused(env):
    client, _ = env
    ticket = _ticket(client, app="other")
    r = _redeem(client, ticket, app="boarding")
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid ticket"}
    # The refusal didn't burn it for its own app.
    assert _redeem(client, ticket, app="other").status_code == 200


def test_ticket_for_unlisted_app_is_refused(env, monkeypatch):
    client, _ = env
    ticket = _ticket(client, app="other")
    monkeypatch.setenv("APP_TICKET_AUDIENCES", "boarding")
    assert _redeem(client, ticket, app="other").status_code == 401


def test_expired_ticket_is_refused(env):
    from flyfun_common.auth.app_ticket import create_app_ticket

    client, _ = env
    assert _redeem(client, create_app_ticket("u-apple", "boarding", ttl_seconds=-1)).status_code == 401


def test_second_use_is_refused(env):
    client, _ = env
    ticket = _ticket(client)
    assert _redeem(client, ticket).status_code == 200
    r = _redeem(client, ticket)
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid ticket"}


def test_ticket_after_logout_all_is_refused(env):
    client, _ = env
    session = _session_jwt("u-apple")
    r = client.post("/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(session))
    ticket = r.json()["ticket"]
    r = client.post("/auth/logout-all", headers=_bearer(session), follow_redirects=False)
    assert r.status_code == 302
    assert _redeem(client, ticket).status_code == 401


def test_ticket_minted_in_the_same_second_as_logout_all_is_refused(env):
    """Logout-all moves the epoch to the next whole second: same-second tickets die."""
    from flyfun_common.auth.app_ticket import create_app_ticket
    from flyfun_common.db import UserRow
    from flyfun_common.db.deps import bump_session_epoch

    client, SessionLocal = env
    ticket = create_app_ticket("u-apple", "boarding")
    with SessionLocal() as db:
        bump_session_epoch(db.get(UserRow, "u-apple"))
        db.commit()
    assert _redeem(client, ticket).status_code == 401


def test_ticket_for_suspended_user_is_refused(env):
    from flyfun_common.db import UserRow

    client, SessionLocal = env
    ticket = _ticket(client)
    with SessionLocal() as db:
        db.get(UserRow, "u-apple").approved = False
        db.commit()
    assert _redeem(client, ticket).status_code == 401


def test_ticket_for_deleted_user_is_refused(env):
    client, _ = env
    session = _session_jwt("u-google")
    ticket = client.post(
        "/auth/app-ticket", json={"app": "boarding"}, headers=_bearer(session)
    ).json()["ticket"]
    assert client.delete("/auth/account", headers=_bearer(session)).status_code == 204
    assert _redeem(client, ticket).status_code == 401


def test_garbage_and_oversized_tickets(env):
    client, _ = env
    assert _redeem(client, "not-a-jwt").status_code == 401
    assert _redeem(client, "a" * 5000).status_code == 422


def test_refusals_all_look_the_same(env):
    from flyfun_common.auth.app_ticket import create_app_ticket

    client, _ = env
    used = _ticket(client)
    _redeem(client, used)
    bodies = {
        _redeem(client, t, app=a).text
        for t, a in [
            ("junk", "boarding"),
            (used, "boarding"),
            (create_app_ticket("u-apple", "boarding", ttl_seconds=-1), "boarding"),
            (create_app_ticket("nobody", "boarding"), "boarding"),
            (_ticket(client, app="other"), "boarding"),
            (_ticket(client), "weather"),
        ]
    }
    assert bodies == {'{"detail":"Invalid ticket"}'}


# --- rate limit --------------------------------------------------------------


def test_redeem_is_rate_limited_per_address(env, monkeypatch):
    client, _ = env
    monkeypatch.setenv("APP_TICKET_REDEEM_PER_MINUTE", "3")
    here = {"X-Real-IP": "203.0.113.7"}
    codes = [
        client.post("/auth/app-ticket/redeem", json={"app": "boarding", "ticket": "x"}, headers=here).status_code
        for _ in range(4)
    ]
    assert codes == [401, 401, 401, 429]
    # Malformed bodies count too: the limit runs before validation.
    monkeypatch.setenv("APP_TICKET_REDEEM_PER_MINUTE", "1")
    there = {"X-Real-IP": "203.0.113.9"}
    assert client.post("/auth/app-ticket/redeem", json={}, headers=there).status_code == 422
    assert client.post("/auth/app-ticket/redeem", json={}, headers=there).status_code == 429
    # Another address is not affected.
    other = client.post(
        "/auth/app-ticket/redeem", json={"app": "boarding", "ticket": "x"},
        headers={"X-Real-IP": "203.0.113.8"},
    )
    assert other.status_code == 401


def test_limiter_window_slides():
    from flyfun_common.auth.app_ticket import SlidingWindowLimiter

    limiter = SlidingWindowLimiter(window_seconds=0.05)
    assert limiter.allow("a", 1)
    assert not limiter.allow("a", 1)
    import time

    time.sleep(0.06)
    assert limiter.allow("a", 1)


def test_used_tickets_are_forgotten_after_expiry():
    import time

    from flyfun_common.auth.app_ticket import UsedTickets

    used = UsedTickets()
    assert used.consume("j1", time.time() - 10)
    # Expired long ago: dropped on the next call, so the store stays small.
    assert used.consume("j2", time.time() + 60)
    assert "j1" not in used._used
    assert not used.consume("j2", time.time() + 60)


# --- what became of an app's users -------------------------------------------


def _handle(client, user="u-apple", app="boarding") -> str:
    return _redeem(client, _ticket(client, user, app), app).json()["handle"]


def _users(client, *handles, app="boarding", **kwargs):
    return client.post(
        "/auth/app-ticket/users", json={"app": app, "handles": list(handles)}, **kwargs
    )


def _state(client, handle, **kwargs) -> dict:
    r = _users(client, handle, **kwargs)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    return r.json()["users"][handle]


def test_handle_is_the_same_at_each_sign_in_and_differs_per_app(env):
    client, _ = env
    mine = _handle(client)
    assert _handle(client) == mine
    assert len({mine, _handle(client, "u-google"), _handle(client, app="other")}) == 3


def test_state_of_active_users(env):
    client, _ = env
    a, g = _handle(client), _handle(client, "u-google")
    assert _users(client, a, g).json() == {"users": {
        a: {"state": "active", "user_id": "u-apple", "valid_after": None},
        g: {"state": "active", "user_id": "u-google", "valid_after": None},
    }}


def test_state_after_logout_all(env):
    client, _ = env
    handle = _handle(client)
    before = int(datetime.now(timezone.utc).timestamp())
    client.post(
        "/auth/logout-all", headers=_bearer(_session_jwt("u-apple")), follow_redirects=False
    )
    state = _state(client, handle)
    assert state["state"] == "active"
    assert before < state["valid_after"] <= before + 3


def test_state_of_suspended_user(env):
    from flyfun_common.db import UserRow

    client, SessionLocal = env
    handle = _handle(client)
    with SessionLocal() as db:
        db.get(UserRow, "u-apple").approved = False
        db.commit()
    assert _state(client, handle)["state"] == "suspended"


def test_state_of_deleted_user(env):
    client, _ = env
    handle = _handle(client, "u-google")
    r = client.delete("/auth/account", headers=_bearer(_session_jwt("u-google")))
    assert r.status_code == 204
    assert _state(client, handle) == {"state": "deleted"}


def test_merged_user_is_not_deleted(env):
    """A merge moves ``user_id`` and deletes the other account in one transaction."""
    from flyfun_common.db import AppUserHandleRow, UserRow

    client, SessionLocal = env
    absorbed, kept = _handle(client, "u-google"), _handle(client)
    with SessionLocal() as db:
        db.query(AppUserHandleRow).filter_by(user_id="u-google").update({"user_id": "u-apple"})
        db.query(UserRow).filter_by(id="u-google").delete()
        db.commit()
    for handle in (absorbed, kept):
        assert _state(client, handle)["user_id"] == "u-apple"


def test_unknown_handles_are_never_deleted(env):
    client, _ = env
    assert _state(client, "0" * 64) == {"state": "unknown"}
    # Nor does a handle say anything to another app.
    assert _state(client, _handle(client), app="other") == {"state": "unknown"}


def test_no_state_without_any_user(env):
    from flyfun_common.db import UserRow

    client, SessionLocal = env
    handle = _handle(client)
    with SessionLocal() as db:
        db.query(UserRow).delete()
        db.commit()
    assert _users(client, handle).status_code == 503


def test_users_request_is_bounded_and_limited(env, monkeypatch):
    client, _ = env
    assert _users(client).status_code == 422
    assert _users(client, "u-apple").status_code == 422  # a user id is no handle
    assert _users(client, *["0" * 64] * 501).status_code == 422
    assert _users(client, *[f"{i:064x}" for i in range(500)]).status_code == 200
    assert _users(client, "0" * 64, app="weather").status_code == 404
    monkeypatch.setenv("APP_TICKET_REDEEM_PER_MINUTE", "1")
    here = {"X-Real-IP": "203.0.113.20"}
    assert _users(client, "0" * 64, headers=here).status_code == 200
    assert _users(client, "0" * 64, headers=here).status_code == 429
    # Sign-ins are counted apart.
    r = client.post(
        "/auth/app-ticket/redeem", json={"app": "boarding", "ticket": "x"}, headers=here
    )
    assert r.status_code == 401
    monkeypatch.setenv("APP_TICKET_AUDIENCES", "")
    assert _users(client, "0" * 64).status_code == 404


def test_code_from_before_logout_all_is_refused(env):
    from flyfun_common.auth.jwt_utils import create_exchange_code
    from flyfun_common.db import UserRow
    from flyfun_common.db.deps import bump_session_epoch

    client, SessionLocal = env
    body = {"code": create_exchange_code("u-apple", "state-1", SECRET), "state": "state-1"}
    # A second code from the same sign-in moment: codes are single use.
    later = {"code": create_exchange_code("u-apple", "state-1", SECRET), "state": "state-1"}
    assert client.post("/auth/exchange", json=body).status_code == 200
    with SessionLocal() as db:
        bump_session_epoch(db.get(UserRow, "u-apple"))
        db.commit()
    r = client.post("/auth/exchange", json=later)
    assert (r.status_code, r.json()["detail"]) == (400, "Invalid or expired code")


# --- logs --------------------------------------------------------------------


def test_tickets_and_provider_sub_never_logged(env, caplog):
    client, _ = env
    caplog.set_level(logging.DEBUG)
    ticket = _ticket(client)
    r = _redeem(client, ticket)
    assert r.status_code == 200
    handle = r.json()["handle"]
    assert _users(client, handle).status_code == 200
    assert _redeem(client, ticket).status_code == 401
    assert _redeem(client, ticket + "x").status_code == 401
    other = _ticket(client, app="other")
    assert _redeem(client, other).status_code == 401
    text = "\n".join(
        r.getMessage() + " " + str(r.args) + " " + str(getattr(r, "exc_text", "")) for r in caplog.records
    )
    assert ticket not in text
    assert other not in text
    assert handle not in text
    assert APPLE_SUB not in text
    assert "App ticket redeemed for user u-apple" in text
