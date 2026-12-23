"""Blocking database work stays off the event loop, and the races that the
loop used to hide stay closed now that handlers run in parallel threads."""

import hashlib
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from flyfun_common.db.deps import find_event_loop_db, get_db

N = 12


@pytest.fixture
def prod(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", "test-prod-secret-long-enough-for-hs256")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/prod.db")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://app.example.com")
    from flyfun_common.db.engine import SessionLocal, get_engine, init_shared_db, reset_engine

    reset_engine()
    get_engine()
    init_shared_db()
    yield SessionLocal
    reset_engine()


def _app(sent=None):
    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.autorouter import create_autorouter_router
    from flyfun_common.oauth.router import create_oauth_router

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(
        create_auth_router(send_magic_link_email=lambda *a: sent.append(a) if sent is not None else None)
    )
    app.include_router(create_oauth_router())
    app.include_router(create_autorouter_router())
    return app


def _parallel(call, n=N):
    """Run ``call(i)`` n times, all released together."""
    barrier = threading.Barrier(n)

    def one(i):
        barrier.wait()
        return call(i)

    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(one, range(n)))


def _seed(SessionLocal, email, n=1):
    from flyfun_common.db.models import MagicLinkTokenRow

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        for i in range(n):
            db.add(
                MagicLinkTokenRow(
                    id=str(uuid.uuid4()), email=email,
                    token_hash=hashlib.sha256(f"tok{i}".encode()).hexdigest(),
                    otp_code_hash=hashlib.sha256(b"123456").hexdigest(),
                    created_at=now, expires_at=now + timedelta(minutes=15),
                )
            )
        db.commit()


def test_no_library_route_uses_the_db_on_the_event_loop(prod):
    # Both await a provider first and do their database part in a thread.
    assert set(find_event_loop_db(_app())) == {
        "GET /auth/callback/{provider}",
        "POST /auth/callback/{provider}",
        "GET /auth/callback/autorouter",
    }


def test_find_event_loop_db():
    app = FastAPI()

    async def async_dep(db: Session = Depends(get_db, scope="function")):
        return db

    @app.get("/bad")
    async def bad(db: Session = Depends(get_db, scope="function")): ...

    @app.get("/nested")
    def nested(x=Depends(async_dep)): ...

    @app.get("/ok")
    def ok(db: Session = Depends(get_db, scope="function")): ...

    @app.get("/no-db")
    async def no_db(): ...

    assert find_event_loop_db(app) == ["GET /bad", "GET /nested"]


def test_parallel_first_sign_ins_create_one_account(prod):
    from flyfun_common.auth.magic_link import _find_or_create_user_by_email
    from flyfun_common.auth.router import _find_or_create_user
    from flyfun_common.db.models import UserRow

    welcomed = []

    def sign_in(i):
        with prod() as db:
            if i % 2:
                u = _find_or_create_user_by_email(db, "new@gmail.com")
            else:
                u = _find_or_create_user(
                    db, "google", "sub-1", "new@gmail.com", "New", link_email="new@gmail.com",
                    on_new_user=lambda *a: welcomed.append(a), request=object.__new__(_FakeRequest),
                )
            db.commit()
            return u.id

    ids = _parallel(sign_in)
    with prod() as db:
        assert db.query(UserRow).count() == 1
    assert len(set(ids)) == 1
    assert len(welcomed) <= 1


class _FakeRequest:
    client = None
    headers: dict = {}


def test_parallel_link_is_used_once(prod):
    _seed(prod, "a@example.com")
    client = TestClient(_app(), follow_redirects=False)
    # Under the per-IP attempt limit, which would refuse the rest anyway.
    codes = _parallel(
        lambda i: client.post("/auth/magic-link/consume", json={"token": "tok0"}).status_code, n=4
    )
    assert sorted(codes) == [302, 400, 400, 400]


def test_parallel_guesses_are_all_counted(prod, monkeypatch):
    from flyfun_common.auth import magic_link

    monkeypatch.setattr(magic_link, "check_ip_consume_rate", lambda *a, **k: True)
    compared = []
    real = magic_link.hmac.compare_digest
    monkeypatch.setattr(
        magic_link.hmac, "compare_digest", lambda a, b: compared.append(1) or real(a, b)
    )
    _seed(prod, "b@example.com")
    client = TestClient(_app())
    codes = _parallel(
        lambda i: client.post(
            "/auth/magic-link/consume-code", json={"email": "b@example.com", "code": f"{i:06d}"}
        ).status_code
    )
    assert set(codes) == {400}
    assert len(compared) == magic_link.MAX_OTP_ATTEMPTS


def test_right_code_on_the_last_attempt_works(prod, monkeypatch):
    from flyfun_common.auth import magic_link

    monkeypatch.setattr(magic_link, "check_ip_consume_rate", lambda *a, **k: True)
    _seed(prod, "c@example.com")
    client = TestClient(_app())

    def guess(code):
        return client.post(
            "/auth/magic-link/consume-code", json={"email": "c@example.com", "code": code}
        ).status_code

    assert [guess("000000") for _ in range(magic_link.MAX_OTP_ATTEMPTS - 1)] == [400] * 4
    assert guess("123456") == 200
    assert guess("123456") == 400


def test_parallel_link_requests_keep_the_mailbox_limit(prod):
    from flyfun_common.auth.rate_limit import EMAIL_REQUEST_LIMIT

    sent = []
    client = TestClient(_app(sent))
    codes = _parallel(
        lambda i: client.post("/auth/magic-link/request", json={"email": "d@example.com"}).status_code
    )
    assert codes.count(200) == len(sent) == EMAIL_REQUEST_LIMIT


def test_parallel_client_registrations_keep_the_limit(prod):
    client = TestClient(_app())
    body = {"client_name": "x", "redirect_uris": ["https://example.com/cb"]}
    codes = _parallel(lambda i: client.post("/oauth/register", json=body).status_code, n=30)
    from flyfun_common.oauth.models import OAuthClientRow

    with prod() as db:
        assert db.query(OAuthClientRow).count() == codes.count(200)
    assert 0 < codes.count(200) < 30


def test_a_refusal_releases_the_lock(prod):
    from flyfun_common.db.serial import serialized

    with prod() as db:
        with pytest.raises(ValueError):
            with serialized(db):
                raise ValueError
        with serialized(db):
            pass


def test_lock_wait_timeout_is_a_number(monkeypatch):
    from flyfun_common.db import engine as mod

    seen = {}
    monkeypatch.setattr(mod, "create_engine", lambda url, **kw: seen.update(kw) or _stop())
    monkeypatch.setattr(mod, "_engine", None)
    for value, expected in (("10", "SET SESSION innodb_lock_wait_timeout = 10"), ("", None)):
        monkeypatch.setenv("MYSQL_LOCK_WAIT_TIMEOUT", value)
        with pytest.raises(StopIteration):
            mod.get_engine("mysql+pymysql://u:p@h/d")
        assert seen["connect_args"].get("init_command") == expected
    monkeypatch.setenv("MYSQL_LOCK_WAIT_TIMEOUT", "1; DROP TABLE users")
    with pytest.raises(ValueError):
        mod.get_engine("mysql+pymysql://u:p@h/d")


def _stop():
    raise StopIteration
