"""purge_orphans: an app clears its rows for users deleted from another app (D1)."""

from __future__ import annotations

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class _AppBase(DeclarativeBase):
    pass


class UsageRow(_AppBase):
    __tablename__ = "test_usage"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


_meta = MetaData()
owner_table = Table(
    "test_files", _meta,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("owner_id", String(64)),
)


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from flyfun_common.db.engine import SessionLocal, get_engine, init_shared_db, reset_engine

    reset_engine()
    engine = get_engine()
    init_shared_db()
    _AppBase.metadata.create_all(engine)
    _meta.create_all(engine)
    session = SessionLocal()
    yield session
    session.close()
    reset_engine()


def _user(db, uid):
    from flyfun_common.db.models import UserRow

    db.add(UserRow(id=uid, provider="email", provider_sub=uid, email=f"{uid}@x.com"))
    db.commit()


def _usage_ids(db):
    return sorted((r.user_id or "-") for r in db.query(UsageRow).all())


def test_purges_rows_of_deleted_users_only(db):
    from flyfun_common.db import purge_orphans

    _user(db, "alive")
    db.add_all([UsageRow(user_id=u) for u in ["alive", "gone", "gone", "gone2", None, ""]])
    db.commit()

    purged = purge_orphans(db, UsageRow)
    db.commit()

    assert sorted(purged) == ["gone", "gone2"]
    assert _usage_ids(db) == ["-", "-", "alive"]
    assert purge_orphans(db, UsageRow) == []


def test_core_table_and_custom_column(db):
    from flyfun_common.db import purge_orphans

    _user(db, "alive")
    db.execute(owner_table.insert(), [{"owner_id": "alive"}, {"owner_id": "gone"}])
    db.commit()

    assert purge_orphans(db, owner_table, "owner_id", batch_size=1) == ["gone"]
    db.commit()
    assert [r.owner_id for r in db.execute(select(owner_table)).all()] == ["alive"]


def test_on_orphan_runs_first_and_failure_keeps_rows(db):
    from flyfun_common.db import purge_orphans

    _user(db, "alive")
    db.add_all([UsageRow(user_id="gone-ok"), UsageRow(user_id="gone-fail")])
    db.commit()
    seen = []

    def on_orphan(user_id):
        seen.append(user_id)
        if user_id == "gone-fail":
            raise OSError("disk busy")

    assert purge_orphans(db, UsageRow, on_orphan=on_orphan) == ["gone-ok"]
    db.commit()
    assert sorted(seen) == ["gone-fail", "gone-ok"]
    assert _usage_ids(db) == ["gone-fail"]  # retried on the next run


def test_refuses_when_users_table_is_empty(db):
    from flyfun_common.db import purge_orphans

    db.add(UsageRow(user_id="someone"))
    db.commit()
    assert purge_orphans(db, UsageRow) == []
    assert _usage_ids(db) == ["someone"]


def test_after_account_deletion_elsewhere(db):
    """End to end: the shared account is deleted (as another app's DELETE
    /auth/account does); this app's sweep then removes its rows."""
    from flyfun_common.db import purge_orphans
    from flyfun_common.db.models import UserRow

    _user(db, "keeper")
    _user(db, "leaver")
    db.add_all([UsageRow(user_id="keeper"), UsageRow(user_id="leaver")])
    db.commit()
    db.query(UserRow).filter(UserRow.id == "leaver").delete()
    db.commit()

    assert purge_orphans(db, UsageRow) == ["leaver"]
    db.commit()
    assert _usage_ids(db) == ["keeper"]
