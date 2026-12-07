"""Cost ledger utilities: record and query."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from flyfun_common.db.models import CostLedgerRow

logger = logging.getLogger(__name__)

REFERENCE_ID_MAX_LEN = CostLedgerRow.__table__.c.reference_id.type.length


def clip_reference_id(reference_id: str | None, max_len: int = REFERENCE_ID_MAX_LEN) -> str | None:
    """Fit *reference_id* in the column: unchanged if it fits, else a prefix
    plus ``-`` and 8 hex chars of its SHA-1, so the result is still unique and
    deterministic. A charge must never fail on the length of what it points at.
    """
    if reference_id is None or len(reference_id) <= max_len:
        return reference_id
    digest = hashlib.sha1(reference_id.encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
    clipped = f"{reference_id[: max_len - 9]}-{digest}"
    logger.warning(
        "cost_ledger reference_id length %d exceeds %d, clipped to %s",
        len(reference_id), max_len, clipped,
    )
    return clipped


def record_cost(
    db: Session,
    user_id: str,
    service: str,
    action: str,
    cost: float,
    metadata: dict | None = None,
    *,
    category: str | None = None,
    description: str | None = None,
    detail_json: str | None = None,
    reference_id: str | None = None,
) -> CostLedgerRow:
    """Record a cost entry in the ledger."""
    row = CostLedgerRow(
        user_id=user_id,
        service=service,
        action=action,
        cost=cost,
        metadata_json=json.dumps(metadata) if metadata else None,
        category=category,
        description=description,
        detail_json=detail_json,
        reference_id=clip_reference_id(reference_id),
    )
    db.add(row)
    db.flush()
    return row


def get_total_cost(db: Session, user_id: str, service: str | None = None) -> float:
    """Sum of all costs for a user, optionally filtered by service."""
    q = db.query(func.coalesce(func.sum(CostLedgerRow.cost), 0.0)).filter(
        CostLedgerRow.user_id == user_id
    )
    if service:
        q = q.filter(CostLedgerRow.service == service)
    return float(q.scalar())


def get_cost_since(
    db: Session, user_id: str, since: datetime, service: str | None = None
) -> float:
    """Sum of costs since a given time."""
    q = db.query(func.coalesce(func.sum(CostLedgerRow.cost), 0.0)).filter(
        CostLedgerRow.user_id == user_id,
        CostLedgerRow.created_at >= since,
    )
    if service:
        q = q.filter(CostLedgerRow.service == service)
    return float(q.scalar())


def get_cost_breakdown(
    db: Session,
    user_id: str,
    service: str | None = None,
    since: datetime | None = None,
    limit: int = 50,
) -> list[CostLedgerRow]:
    """Return recent cost entries for a user."""
    q = db.query(CostLedgerRow).filter(CostLedgerRow.user_id == user_id)
    if service:
        q = q.filter(CostLedgerRow.service == service)
    if since:
        q = q.filter(CostLedgerRow.created_at >= since)
    return q.order_by(CostLedgerRow.created_at.desc()).limit(limit).all()
