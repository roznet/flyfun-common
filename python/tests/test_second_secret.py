"""JWT_SECRET_ACCEPTED: replacing JWT_SECRET without signing anyone out."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt as pyjwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

OLD = "old-secret-0123456789abcdef0123456789"
NEW = "new-secret-0123456789abcdef0123456789"
OTHER = "someone-else-0123456789abcdef01234567"


def _token(secret: str, *, days: float = 29, sub: str = "u1", **claims) -> str:
    now = datetime.now(timezone.utc)
    return pyjwt.encode(
        {"sub": sub, "email": "u@example.com", "name": "U", "iat": now - timedelta(minutes=1),
         "exp": now + timedelta(days=days), **claims},
        secret, algorithm="HS256",
    )


def _signed_by(token: str) -> str:
    for name, secret in (("old", OLD), ("new", NEW)):
        try:
            pyjwt.decode(token, secret, algorithms=["HS256"])
            return name
        except pyjwt.InvalidSignatureError:
            pass
    return "nobody"


@pytest.fixture
def client(monkeypatch, tmp_path):
    from flyfun_common.auth.middleware import SlidingSessionMiddleware
    from flyfun_common.db import SessionLocal, UserRow, current_user_id, get_engine, init_shared_db
    from flyfun_common.db.engine import reset_engine

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("JWT_SECRET", NEW)
    monkeypatch.setenv("JWT_SECRET_ACCEPTED", OLD)
    reset_engine()
    init_shared_db(get_engine())
    with SessionLocal() as db:
        db.add(UserRow(id="u1", provider="google", provider_sub="s1", email="u@example.com",
                       display_name="U", approved=True))
        db.commit()
    app = FastAPI()
    app.add_middleware(SlidingSessionMiddleware)

    @app.get("/me")
    def me(user_id: str = Depends(current_user_id)):
        return {"id": user_id}

    @app.get("/public")
    def public():
        return {"ok": True}

    yield TestClient(app, base_url="https://test")
    reset_engine()


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_app_login_moves_to_the_new_secret(client):
    r = client.get("/me", headers=_bearer(_token(OLD)))
    assert r.status_code == 200 and r.json() == {"id": "u1"}
    renewed = r.headers["x-renewed-token"]
    assert _signed_by(renewed) == "new"
    again = client.get("/me", headers=_bearer(renewed))
    assert again.status_code == 200
    assert "x-renewed-token" not in again.headers


def test_browser_login_moves_to_the_new_secret(client):
    r = client.get("/me", headers={"Cookie": f"flyfun_auth={_token(OLD)}"})
    assert r.status_code == 200
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith("flyfun_auth="))
    assert _signed_by(cookie.split(";")[0].split("=", 1)[1]) == "new"


def test_only_an_authenticated_request_renews(client):
    assert "x-renewed-token" not in client.get("/public", headers=_bearer(_token(OLD))).headers
    r = client.get("/me", headers=_bearer(_token(OLD, sub="unknown")))
    assert r.status_code == 401 and "x-renewed-token" not in r.headers


@pytest.mark.parametrize("token", [
    _token(OLD, days=-1), _token(NEW, days=-1), _token(OTHER), _token(OLD, purpose="oauth_exchange"),
])
def test_what_was_refused_stays_refused(client, token):
    r = client.get("/me", headers=_bearer(token))
    assert r.status_code == 401 and "x-renewed-token" not in r.headers


def test_old_logins_end_when_the_setting_goes(client, monkeypatch):
    monkeypatch.delenv("JWT_SECRET_ACCEPTED")
    assert client.get("/me", headers=_bearer(_token(OLD))).status_code == 401
    assert client.get("/me", headers=_bearer(_token(NEW))).status_code == 200


def test_first_step_accepts_the_next_secret_and_signs_with_the_current_one(client, monkeypatch):
    """Every app accepts NEW before any app signs with it."""
    monkeypatch.setenv("JWT_SECRET", OLD)
    monkeypatch.setenv("JWT_SECRET_ACCEPTED", NEW)
    r = client.get("/me", headers=_bearer(_token(OLD)))
    assert r.status_code == 200 and "x-renewed-token" not in r.headers
    r = client.get("/me", headers=_bearer(_token(NEW)))
    assert r.status_code == 200 and _signed_by(r.headers["x-renewed-token"]) == "old"


def test_logout_everywhere_ends_logins_of_both_secrets(client):
    from flyfun_common.db import SessionLocal, UserRow

    with SessionLocal() as db:
        db.get(UserRow, "u1").tokens_valid_after = datetime.now(timezone.utc)
        db.commit()
    for secret in (OLD, NEW):
        r = client.get("/me", headers=_bearer(_token(secret)))
        assert r.status_code == 401 and "x-renewed-token" not in r.headers


def test_codes_in_flight_survive_the_switch(client):
    from flyfun_common.auth.config import get_jwt_secrets
    from flyfun_common.auth.jwt_utils import create_exchange_code, decode_exchange_code
    from flyfun_common.autorouter import create_link_ticket, decode_link_ticket

    assert decode_exchange_code(create_exchange_code("u1", "st", OLD), get_jwt_secrets())["uid"] == "u1"
    assert decode_link_ticket(create_link_ticket("u1", "flyfunweather", OLD), get_jwt_secrets())["uid"] == "u1"


def test_setting(monkeypatch):
    from flyfun_common.auth.config import _DEV_JWT_SECRET, get_jwt_secrets
    from flyfun_common.auth.keys import derive_secret

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", NEW)
    monkeypatch.delenv("JWT_SECRET_ACCEPTED", raising=False)
    assert get_jwt_secrets() == (NEW,)
    derived = derive_secret("x")
    for unset in ("", "  ", NEW):
        monkeypatch.setenv("JWT_SECRET_ACCEPTED", unset)
        assert get_jwt_secrets() == (NEW,)
    monkeypatch.setenv("JWT_SECRET_ACCEPTED", OLD)
    assert get_jwt_secrets() == (NEW, OLD)
    assert derive_secret("x") == derived
    monkeypatch.setenv("JWT_SECRET_ACCEPTED", _DEV_JWT_SECRET)
    with pytest.raises(ValueError):
        get_jwt_secrets()
