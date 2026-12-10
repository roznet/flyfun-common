"""Tests for the new-account limits (auth.signup_guard)."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request


@pytest.fixture
def prod_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("JWT_SECRET", "test-prod-secret-long-enough-for-hs256")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/prod.db")
    monkeypatch.delenv("FLYFUN_SIGNUP_ALLOWED_DOMAINS", raising=False)
    monkeypatch.delenv("FLYFUN_SIGNUP_ALLOWED_DOMAINS_FILE", raising=False)
    from flyfun_common.db.engine import get_engine, init_shared_db, reset_engine

    reset_engine()
    get_engine()
    init_shared_db()
    yield
    reset_engine()


@pytest.fixture
def db(prod_env):
    from flyfun_common.db.engine import SessionLocal

    s = SessionLocal()
    yield s
    s.close()


def _req(ip: str) -> Request:
    return Request({"type": "http", "headers": [], "client": (ip, 1234)})


def _email_signup(db, email, ip, on_refused=None):
    from flyfun_common.auth.magic_link import _find_or_create_user_by_email

    user = _find_or_create_user_by_email(
        db, email, request=_req(ip), on_signup_refused=on_refused
    )
    db.commit()
    return user


def _oauth_signup(db, provider, email, ip):
    from flyfun_common.auth.router import _find_or_create_user

    user = _find_or_create_user(
        db, provider, f"sub-{uuid.uuid4().hex}", email, "Pilot", request=_req(ip)
    )
    db.commit()
    return user


def _status(fn, *a, **k) -> int:
    try:
        fn(*a, **k)
    except HTTPException as exc:
        return exc.status_code
    return 200


def _events(db, outcome=None):
    from flyfun_common.db.models import SignupEventRow

    q = db.query(SignupEventRow)
    if outcome:
        q = q.filter(SignupEventRow.outcome == outcome)
    return q.all()


# --- acceptance (issue) ------------------------------------------------------


def test_third_email_signup_from_one_ip_is_429(db):
    assert _status(_email_signup, db, "a@gmail.com", "1.2.3.4") == 200
    assert _status(_email_signup, db, "b@gmail.com", "1.2.3.4") == 200
    assert _status(_email_signup, db, "c@gmail.com", "1.2.3.4") == 429
    # Another IP is unaffected.
    assert _status(_email_signup, db, "c@gmail.com", "5.6.7.8") == 200


def test_third_account_on_unknown_domain_across_ips_is_429(db):
    assert _status(_email_signup, db, "p1@example-unknown.tld", "10.0.0.1") == 200
    assert _status(_email_signup, db, "p2@example-unknown.tld", "10.0.0.2") == 200
    assert _status(_email_signup, db, "p3@example-unknown.tld", "10.0.0.3") == 429
    refused = _events(db, "refused")
    assert [r.reason for r in refused] == ["domain_day"]


def test_gmail_signups_on_many_ips_unaffected(db):
    for i in range(6):
        assert _status(_email_signup, db, f"pilot{i}@gmail.com", f"10.1.0.{i}") == 200


def test_allowlisted_domain_unaffected(db, monkeypatch):
    monkeypatch.setenv("FLYFUN_SIGNUP_ALLOWED_DOMAINS", "aeroclub.example, other.example")
    for i in range(6):
        assert _status(_email_signup, db, f"m{i}@aeroclub.example", f"10.2.0.{i}") == 200


def test_allowlist_file(db, monkeypatch, tmp_path):
    path = tmp_path / "allow.txt"
    path.write_text("# clubs\naeroclub.example\n")
    monkeypatch.setenv("FLYFUN_SIGNUP_ALLOWED_DOMAINS_FILE", str(path))
    for i in range(4):
        assert _status(_email_signup, db, f"m{i}@aeroclub.example", f"10.3.0.{i}") == 200


def test_existing_user_sign_in_never_limited(db):
    _email_signup(db, "a@gmail.com", "1.2.3.4")
    _email_signup(db, "b@gmail.com", "1.2.3.4")
    for _ in range(5):
        assert _status(_email_signup, db, "a@gmail.com", "1.2.3.4") == 200
    assert len(_events(db, "refused")) == 0


# --- other rules -------------------------------------------------------------


def test_week_limit_on_unknown_domain(db):
    from flyfun_common.db.models import SignupEventRow

    # Five accounts spread over the last week (none in the last 24 h).
    old = datetime.now(timezone.utc) - timedelta(days=3)
    for i in range(5):
        db.add(SignupEventRow(
            created_at=old, ip=f"9.9.9.{i}", email=f"o{i}@slow.example",
            email_domain="slow.example", provider="email", outcome="created",
        ))
    db.commit()
    assert _status(_email_signup, db, "new@slow.example", "8.8.8.8") == 429
    assert _events(db, "refused")[0].reason == "domain_week"


def test_disposable_domain_refused_with_400(db):
    assert _status(_email_signup, db, "x@euploading.com", "1.1.1.1") == 400
    # Subdomain of a disposable domain too.
    assert _status(_email_signup, db, "x@mx.euploading.com", "1.1.1.2") == 400


def test_refusal_carries_reason_header(db):
    from flyfun_common.auth.signup_guard import SIGNUP_REFUSED_HEADER

    with pytest.raises(HTTPException) as exc:
        _email_signup(db, "x@euploading.com", "1.1.1.1")
    assert exc.value.headers == {SIGNUP_REFUSED_HEADER: "disposable"}


def test_oauth_signups_have_looser_ip_limit(db):
    for i in range(5):
        assert _status(_oauth_signup, db, "google", f"g{i}@gmail.com", "2.2.2.2") == 200
    assert _status(_oauth_signup, db, "google", "g5@gmail.com", "2.2.2.2") == 429


def test_oauth_signups_skip_domain_limits(db):
    for i in range(4):
        assert _status(
            _oauth_signup, db, "google", f"w{i}@company.example", f"3.3.3.{i}"
        ) == 200


def test_email_and_oauth_ip_counts_are_separate(db):
    for i in range(2):
        _email_signup(db, f"e{i}@gmail.com", "4.4.4.4")
    assert _status(_oauth_signup, db, "apple", "a@icloud.com", "4.4.4.4") == 200


def test_alert_once_per_ip_per_day(db):
    calls = []

    def on_refused(refusal, _db):
        calls.append(refusal)

    _email_signup(db, "a@gmail.com", "1.2.3.4")
    _email_signup(db, "b@gmail.com", "1.2.3.4")
    for e in ("c@gmail.com", "d@gmail.com", "e@gmail.com"):
        assert _status(_email_signup, db, e, "1.2.3.4", on_refused) == 429
    assert len(calls) == 1
    r = calls[0]
    assert (r.reason, r.ip, r.created_count, r.limit) == ("ip_limit", "1.2.3.4", 2, 2)
    assert sorted(r.created_emails) == ["a@gmail.com", "b@gmail.com"]
    assert len(_events(db, "refused")) == 3


def test_dev_mode_skips_limits(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    from flyfun_common.db.engine import SessionLocal, get_engine, init_shared_db, reset_engine

    reset_engine()
    get_engine()
    init_shared_db()
    s = SessionLocal()
    try:
        for i in range(4):
            assert _status(_email_signup, s, f"d{i}@gmail.com", "1.2.3.4") == 200
        # Created rows are still logged.
        assert len(_events(s, "created")) == 4
    finally:
        s.close()
        reset_engine()


def test_fail_open_when_table_missing(db):
    from sqlalchemy import text

    db.execute(text("DROP TABLE signup_events"))
    db.commit()
    for i in range(3):
        assert _status(_email_signup, db, f"f{i}@gmail.com", "1.2.3.4") == 200


def test_delete_account_blanks_email_but_keeps_count(db):
    from flyfun_common.auth.jwt_utils import create_token
    from flyfun_common.auth.router import create_auth_router

    u = _email_signup(db, "gone@gmail.com", "1.2.3.4")
    _email_signup(db, "kept@gmail.com", "1.2.3.4")
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(create_auth_router())
    client = TestClient(app)
    token = create_token(u.id, u.email, u.display_name, "test-prod-secret-long-enough-for-hs256")
    resp = client.delete("/auth/account", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 204, resp.text
    db.expire_all()
    emails = sorted(r.email for r in _events(db, "created"))
    assert emails == ["", "kept@gmail.com"]
    # The deleted account still counts toward the IP limit.
    assert _status(_email_signup, db, "again@gmail.com", "1.2.3.4") == 429


def test_purge_old_signup_events(db):
    from flyfun_common.auth.signup_guard import purge_old_signup_events
    from flyfun_common.db.models import SignupEventRow

    db.add(SignupEventRow(
        created_at=datetime.now(timezone.utc) - timedelta(days=91), ip="1.1.1.1",
        email="old@gmail.com", email_domain="gmail.com", provider="email",
        outcome="created",
    ))
    db.commit()
    _email_signup(db, "new@gmail.com", "1.1.1.1")
    assert purge_old_signup_events(db) == 1
    db.commit()
    assert [r.email for r in _events(db)] == ["new@gmail.com"]


# --- HTTP path ---------------------------------------------------------------


def test_consume_code_returns_429_and_creates_no_user(db):
    from flyfun_common.auth.router import create_auth_router
    from flyfun_common.db.models import MagicLinkTokenRow, UserRow

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(create_auth_router(send_magic_link_email=lambda *a: None))
    client = TestClient(app)

    def seed(email):
        now = datetime.now(timezone.utc)
        db.add(MagicLinkTokenRow(
            id=str(uuid.uuid4()), email=email,
            token_hash=hashlib.sha256(uuid.uuid4().hex.encode()).hexdigest(),
            otp_code_hash=hashlib.sha256(b"123456").hexdigest(),
            created_at=now, expires_at=now + timedelta(minutes=15),
        ))
        db.commit()

    resps = []
    for e in ("h1@gmail.com", "h2@gmail.com", "h3@gmail.com"):
        seed(e)
        resps.append(client.post(
            "/auth/magic-link/consume-code", json={"email": e, "code": "123456"},
        ))
    assert [r.status_code for r in resps] == [200, 200, 429]
    assert resps[2].headers["X-Signup-Refused"] == "ip_limit"
    assert "X-Signup-Refused" not in resps[0].headers
    db.expire_all()
    assert sorted(u.email for u in db.query(UserRow).all()) == ["h1@gmail.com", "h2@gmail.com"]
    # The refused row survived get_db's rollback.
    assert [r.email for r in _events(db, "refused")] == ["h3@gmail.com"]


# --- digest helpers ----------------------------------------------------------


@pytest.mark.parametrize("email,scripted", [
    ("scan1765200000@euploading.com", True),
    ("probe-a@x.tld", True),
    ("idor_test@x.tld", True),
    ("race2@x.tld", True),
    ("grace.pilot@gmail.com", False),
    ("contest@gmail.com", False),
    ("jean.dupont@orange.fr", False),
    ("pilot+0612345678@gmail.com", False),  # 10 digits but not a 1xxxxxxxxx stamp
])
def test_looks_scripted(email, scripted):
    from flyfun_common.auth.signup_guard import looks_scripted

    assert looks_scripted(email) is scripted


def test_signup_activity_groups(db):
    from flyfun_common.auth.signup_guard import signup_activity

    _email_signup(db, "a@gmail.com", "1.2.3.4")
    _email_signup(db, "probe1@gmail.com", "1.2.3.4")
    _status(_email_signup, db, "c@gmail.com", "1.2.3.4")
    _email_signup(db, "solo@gmail.com", "7.7.7.7")
    _email_signup(db, "x@odd.example", "8.8.8.8")
    now = datetime.now(timezone.utc)
    act = signup_activity(db, now - timedelta(hours=24), now + timedelta(minutes=1))
    assert [g.key for g in act.by_ip] == ["1.2.3.4"]
    assert act.by_ip[0].created == ["a@gmail.com", "probe1@gmail.com"]
    assert act.by_ip[0].refused == ["c@gmail.com"]
    assert [g.key for g in act.by_domain] == ["odd.example"]
    assert act.scripted == ["probe1@gmail.com"]
    assert act.refused_count == 1
