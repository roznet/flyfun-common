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


def _last_used(db_session) -> datetime | None:
    db_session.expire_all()
    value = db_session.query(ApiTokenRow).one().last_used_at
    if value is not None and value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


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


def test_stamp_is_not_part_of_the_request_session(client, db_session, token):
    # Committed on its own connection: a request that fails after auth (its
    # session rolled back) keeps the stamp, and nothing is left pending on the
    # request session to hold a row lock until it commits.
    assert client.get("/boom", headers=token).status_code == 404
    assert not db_session.dirty
    db_session.rollback()
    assert _just_now(_last_used(db_session))


def test_a_failing_stamp_never_breaks_auth(client, db_session, token, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("db gone")

    monkeypatch.setattr(deps, "update", broken)
    assert client.get("/me", headers=token).status_code == 200
    assert _last_used(db_session) is None
