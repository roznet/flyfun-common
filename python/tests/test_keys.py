"""Per-purpose keys (derive_secret) and the session-token type check."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt as pyjwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient


def test_hkdf_matches_rfc5869_case_1():
    from flyfun_common.auth.keys import hkdf_sha256

    okm = hkdf_sha256(
        bytes.fromhex("0b" * 22),
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        length=42,
    )
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_derive_secret_is_per_purpose_and_never_the_raw_secret(monkeypatch):
    from flyfun_common.auth.keys import derive_secret, session_middleware_secret

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", "a-production-secret-of-some-length")
    a = derive_secret("starlette-session")
    assert a == session_middleware_secret() == derive_secret("starlette-session")
    assert len(a) == 64
    assert a != derive_secret("pack-hmac")
    assert "a-production-secret" not in a

    monkeypatch.setenv("JWT_SECRET", "another-production-secret-value")
    assert derive_secret("starlette-session") != a

    with pytest.raises(ValueError):
        derive_secret(" ")


def test_derive_secret_needs_jwt_secret_in_production(monkeypatch):
    from flyfun_common.auth.keys import session_middleware_secret

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValueError):
        session_middleware_secret()


SECRET = "typ-check-secret-0123456789abcdef"


def _purpose_tokens():
    from flyfun_common.auth.jwt_utils import create_exchange_code
    from flyfun_common.autorouter import create_link_ticket

    return [
        create_exchange_code("u1", "state", SECRET),
        create_link_ticket("u1", "flyfunweather", SECRET),
        # A purpose token that also carries sub must still be refused.
        pyjwt.encode(
            {"purpose": "anything", "sub": "u1",
             "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
            SECRET, algorithm="HS256",
        ),
    ]


def test_decode_session_token_refuses_purpose_tokens():
    from flyfun_common.auth.jwt_utils import create_token, decode_session_token

    assert decode_session_token(create_token("u1", "e", "n", SECRET), SECRET)["sub"] == "u1"
    for token in _purpose_tokens():
        with pytest.raises(pyjwt.InvalidTokenError):
            decode_session_token(token, SECRET)


@pytest.fixture
def prod_app(tmp_path, monkeypatch):
    from flyfun_common.db.deps import current_user_id
    from flyfun_common.db.engine import SessionLocal, get_engine, init_shared_db, reset_engine
    from flyfun_common.db.models import UserRow

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", SECRET)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/k.db")
    reset_engine()
    get_engine()
    init_shared_db()
    s = SessionLocal()
    s.add(UserRow(id="u1", provider="email", provider_sub="u@e.com", email="u@e.com"))
    s.commit()
    s.close()

    app = FastAPI()

    @app.get("/me")
    def me(user_id: str = Depends(current_user_id)):
        return {"user_id": user_id}

    yield TestClient(app)
    reset_engine()


def test_purpose_tokens_do_not_authenticate(prod_app):
    from flyfun_common.auth.config import COOKIE_NAME
    from flyfun_common.auth.jwt_utils import create_token

    good = create_token("u1", "u@e.com", "U", SECRET)
    assert prod_app.get("/me", headers={"Authorization": f"Bearer {good}"}).status_code == 200
    for token in _purpose_tokens():
        assert prod_app.get("/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
        prod_app.cookies.set(COOKIE_NAME, token)
        assert prod_app.get("/me").status_code == 401
        prod_app.cookies.clear()
