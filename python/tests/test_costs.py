"""Tests for cost ledger utilities."""

import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from flyfun_common.db.models import Base, UserRow
from flyfun_common.costs import (
    get_cost_breakdown,
    get_cost_since,
    get_total_cost,
    record_cost,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(UserRow(id="u1", approved=True))
    session.flush()
    yield session
    session.close()
    engine.dispose()


def test_record_and_total(db):
    record_cost(db, "u1", "weather", "briefing", 0.05)
    record_cost(db, "u1", "weather", "gramet", 0.02)
    assert get_total_cost(db, "u1") == pytest.approx(0.07)
    assert get_total_cost(db, "u1", service="weather") == pytest.approx(0.07)


def test_cost_since(db):
    old = record_cost(db, "u1", "weather", "briefing", 1.0)
    old.created_at = datetime(2024, 1, 1, tzinfo=timezone.utc)
    db.flush()

    record_cost(db, "u1", "weather", "briefing", 2.0)
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    assert get_cost_since(db, "u1", since) == pytest.approx(2.0)


def test_cost_breakdown(db):
    record_cost(db, "u1", "weather", "briefing", 0.05, metadata={"tokens": 100})
    record_cost(db, "u1", "weather", "gramet", 0.02)
    rows = get_cost_breakdown(db, "u1")
    assert len(rows) == 2
    assert rows[0].action == "gramet"  # newest first


def test_service_filter(db):
    record_cost(db, "u1", "weather", "briefing", 1.0)
    record_cost(db, "u1", "customs", "lookup", 0.5)
    assert get_total_cost(db, "u1", service="customs") == pytest.approx(0.5)


def test_record_cost_extended_fields(db):
    row = record_cost(
        db, "u1", "weather", "briefing", 0.05,
        category="briefing",
        description="Briefing cost (5.00 credits)",
        detail_json='{"total_usd": 0.05, "token_cost_usd": 0.03}',
        reference_id="42",
    )
    assert row.category == "briefing"
    assert row.description == "Briefing cost (5.00 credits)"
    assert row.detail_json == '{"total_usd": 0.05, "token_cost_usd": 0.03}'
    assert row.reference_id == "42"


def test_record_cost_extended_fields_default_none(db):
    """Existing callers that don't pass extended fields get None."""
    row = record_cost(db, "u1", "weather", "briefing", 0.05)
    assert row.category is None
    assert row.description is None
    assert row.detail_json is None
    assert row.reference_id is None


# --- reference_id clipping ---------------------------------------------------
# A charge must never fail on the length of what it points at: a 183-char
# route-derived flight id broke every live-highlight charge for that flight.

def test_reference_id_that_fits_is_stored_as_is(db):
    ref = "x" * 183
    assert record_cost(db, "u1", "weather", "live_highlight", 0.01, reference_id=ref).reference_id == ref


def test_reference_id_over_the_column_is_clipped_deterministically(db):
    from flyfun_common.costs import REFERENCE_ID_MAX_LEN, clip_reference_id

    long_a = "a" * 300
    long_b = "a" * 299 + "b"  # same prefix, different tail
    stored = record_cost(db, "u1", "weather", "live_highlight", 0.01, reference_id=long_a).reference_id

    assert REFERENCE_ID_MAX_LEN == 256
    assert len(stored) == REFERENCE_ID_MAX_LEN
    assert stored == clip_reference_id(long_a)
    assert stored.startswith("a" * (REFERENCE_ID_MAX_LEN - 9) + "-")
    assert clip_reference_id(long_b) != stored


def test_reference_id_none_stays_none():
    from flyfun_common.costs import clip_reference_id

    assert clip_reference_id(None) is None
