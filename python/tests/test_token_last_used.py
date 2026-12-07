"""``api_tokens.last_used_at``: stamped on its own connection, at most once per window.

It used to be set on the request session's row and flushed, which held the row
lock until the request committed, so parallel requests on one token (an MCP
connector's tool calls) queued behind each other.
"""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from flyfun_common.admin import generate_api_token, hash_token
from flyfun_common.db import deps
from flyfun_common.db.deps import current_user_id, get_db
from flyfun_common.db.models import ApiTokenRow, Base, UserRow


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(UserRow(id="u1", email="u1@example.com", display_name="U1", approved=True))
    session.commit()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def client(db_session, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", "test-secret")
    monkeypatch.setattr(deps, "_LAST_TOKEN_STAMP", {})
    monkeypatch.setattr(deps, "_token_stamp_failure_logged", False)

    app = FastAPI()

    @app.get("/me")
    def me(uid: str = Depends(current_user_id)):
        return {"uid": uid}

    @app.get("/boom")
    def boom(uid: str = Depends(current_user_id)):
        raise HTTPException(status_code=404, detail="nope")

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


@pytest.fixture
def token(db_session) -> dict[str, str]:
    plain = generate_api_token()
    db_session.add(ApiTokenRow(user_id="u1", token_hash=hash_token(plain), name="t", scope="mcp"))
    db_session.commit()
    return {"Authorization": f"Bearer {plain}"}


def _as_utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def _last_used(db_session) -> datetime | None:
    db_session.expire_all()
    return _as_utc(db_session.query(ApiTokenRow).one().last_used_at)


def _set_last_used(db_session, value: datetime) -> None:
    db_session.query(ApiTokenRow).update({"last_used_at": value})
    db_session.commit()


def _just_now(value: datetime | None) -> bool:
    return value is not None and datetime.now(timezone.utc) - value < timedelta(minutes=1)


def test_first_use_stamps_a_null(client, db_session, token):
    assert _last_used(db_session) is None
    assert client.get("/me", headers=token).status_code == 200
    assert _just_now(_last_used(db_session))


def test_no_second_stamp_inside_the_window_in_this_process(client, db_session, token):
    client.get("/me", headers=token)
    old = datetime.now(timezone.utc) - timedelta(minutes=30)
    _set_last_used(db_session, old)

    client.get("/me", headers=token)
    assert _last_used(db_session) == old


def test_sql_guard_keeps_another_processs_recent_stamp(client, db_session, token):
    recent = datetime.now(timezone.utc) - timedelta(minutes=3)
    _set_last_used(db_session, recent)

    client.get("/me", headers=token)  # this process has never stamped it
    assert _last_used(db_session) == recent


def test_stamped_again_once_the_window_is_over(client, db_session, token, monkeypatch):
    _set_last_used(db_session, datetime.now(timezone.utc) - timedelta(minutes=30))
    client.get("/me", headers=token)
    assert _just_now(_last_used(db_session))


def test_stamp_commits_on_its_own_connection(tmp_path, monkeypatch):
    # A file DB with the default pool, so the stamp really takes a second
    # connection (the StaticPool fixture would hand back the session's own).
    # The request session's flushed change is rolled back; the stamp stays.
    engine = create_engine(f"sqlite:///{tmp_path / 'auth.db'}", connect_args={"timeout": 1})
    Base.metadata.create_all(engine)
    plain = generate_api_token()
    with sessionmaker(bind=engine)() as setup:
        setup.add(UserRow(id="u1", email="u1@example.com", display_name="U1", approved=True))
        setup.add(ApiTokenRow(user_id="u1", token_hash=hash_token(plain), name="t"))
        setup.commit()
    monkeypatch.setattr(deps, "_LAST_TOKEN_STAMP", {})

    request_session = sessionmaker(bind=engine)()
    request_session.query(ApiTokenRow).one()  # the auth SELECT
    deps._touch_token_last_used(request_session, hash_token(plain))
    request_session.get(UserRow, "u1").display_name = "changed"
    request_session.flush()
    request_session.rollback()
    request_session.close()

    with sessionmaker(bind=engine)() as check:
        assert _just_now(_as_utc(check.query(ApiTokenRow).one().last_used_at))
        assert check.get(UserRow, "u1").display_name == "U1"
    engine.dispose()


def test_server_databases_stamp_through_a_small_fail_fast_pool(monkeypatch):
    from types import SimpleNamespace

    from sqlalchemy.engine import make_url

    created: list[tuple] = []
    monkeypatch.setattr(deps, "_STAMP_ENGINES", {})
    monkeypatch.setattr(deps, "create_engine", lambda url, **kw: created.append((url, kw)) or object())
    url = make_url("mysql+pymysql://app:s3cret@db.internal/weatherbrief")
    bound = SimpleNamespace(dialect=SimpleNamespace(name="mysql"), url=url)
    session = SimpleNamespace(get_bind=lambda: bound)

    first = deps._stamp_engine(session)
    assert deps._stamp_engine(session) is first  # one per database, cached
    [(got_url, kwargs)] = created
    assert got_url.password == "s3cret"
    assert kwargs["pool_size"] == 1 and kwargs["max_overflow"] == 1
    assert kwargs["pool_timeout"] == deps.STAMP_POOL_TIMEOUT_S


def test_sqlite_stamps_through_the_sessions_own_engine(db_session):
    assert deps._stamp_engine(db_session) is db_session.get_bind()


def test_a_failing_stamp_never_breaks_auth(client, db_session, token, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("db gone")

    monkeypatch.setattr(deps, "update", broken)
    assert client.get("/me", headers=token).status_code == 200
    assert _last_used(db_session) is None
