"""API token lifecycle: issue with expiry and limits, revoke with cascade.

``api_tokens`` holds three kinds of ``ff_`` token: ones a user creates for
their own scripts, agent tokens, and OAuth access tokens (``oauth_client_id``
set), each paired with a refresh token in ``oauth_refresh_tokens``. Revoking
an OAuth access token must also revoke its refresh token, or the client mints
a new access token on its next refresh.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from flyfun_common.admin import generate_api_token, hash_token
from flyfun_common.db.models import ApiTokenRow, UserRow

# Imported from the models module, as auth.router does.
from flyfun_common.oauth.models import (
    OAuthAuthorizationCodeRow,
    OAuthRefreshTokenRow,
)

logger = logging.getLogger(__name__)

# Lifetime of a user-created API token. A token that is never used again
# should not stay valid forever; a user re-creates one when it lapses.
DEFAULT_API_TOKEN_TTL = timedelta(days=365)
# Defaults for ``issue_api_token``'s limits.
DEFAULT_MAX_ACTIVE_TOKENS = 5
DEFAULT_MAX_TOKENS_PER_DAY = 10


def _now() -> datetime:
    return datetime.now(timezone.utc)


def revoke_api_token(db: Session, token: ApiTokenRow) -> int:
    """Revoke ``token`` and every refresh token issued alongside it.

    Returns the number of refresh tokens revoked (0 for a non-OAuth token).
    Use this wherever a user or admin revokes a single token, so that
    disconnecting an OAuth app sticks.
    """
    token.revoked = True
    result = db.execute(
        update(OAuthRefreshTokenRow)
        .where(
            OAuthRefreshTokenRow.access_token_hash == token.token_hash,
            OAuthRefreshTokenRow.revoked == False,  # noqa: E712
        )
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    )
    db.flush()
    return result.rowcount or 0


def revoke_user_credentials(
    db: Session, user_id: str, *, include_api_tokens: bool = True
) -> dict[str, int]:
    """Revoke every delegated credential of ``user_id``.

    OAuth refresh tokens and access tokens, pending authorization codes
    (deleted), and, with ``include_api_tokens``, every other ``ff_`` token
    the user holds. Session JWTs are revoked separately by bumping
    ``users.tokens_valid_after`` with ``db.deps.bump_session_epoch`` (see
    ``/auth/logout-all``). Returns counts.
    """
    refresh = db.execute(
        update(OAuthRefreshTokenRow)
        .where(
            OAuthRefreshTokenRow.user_id == user_id,
            OAuthRefreshTokenRow.revoked == False,  # noqa: E712
        )
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    access_filter = [
        ApiTokenRow.user_id == user_id,
        ApiTokenRow.revoked == False,  # noqa: E712
    ]
    if not include_api_tokens:
        access_filter.append(ApiTokenRow.oauth_client_id.is_not(None))
    access = db.execute(
        update(ApiTokenRow)
        .where(*access_filter)
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    codes = (
        db.query(OAuthAuthorizationCodeRow)
        .filter(
            OAuthAuthorizationCodeRow.user_id == user_id,
            OAuthAuthorizationCodeRow.used == False,  # noqa: E712
        )
        .delete(synchronize_session=False)
    )
    db.flush()
    return {"refresh_tokens": refresh, "access_tokens": access, "codes": codes}


def revoke_oauth_grant(db: Session, user_id: str, client_id: str) -> dict[str, int]:
    """Disconnect one OAuth client from ``user_id``: revoke all its tokens."""
    refresh = db.execute(
        update(OAuthRefreshTokenRow)
        .where(
            OAuthRefreshTokenRow.user_id == user_id,
            OAuthRefreshTokenRow.client_id == client_id,
            OAuthRefreshTokenRow.revoked == False,  # noqa: E712
        )
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    access = db.execute(
        update(ApiTokenRow)
        .where(
            ApiTokenRow.user_id == user_id,
            ApiTokenRow.oauth_client_id == client_id,
            ApiTokenRow.revoked == False,  # noqa: E712
        )
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    db.flush()
    return {"refresh_tokens": refresh, "access_tokens": access}


def _active_manual_tokens(db: Session, user_id: str, now: datetime):
    return db.query(ApiTokenRow).filter(
        ApiTokenRow.user_id == user_id,
        ApiTokenRow.revoked == False,  # noqa: E712
        ApiTokenRow.oauth_client_id.is_(None),
        or_(ApiTokenRow.expires_at.is_(None), ApiTokenRow.expires_at > now),
    )


def issue_api_token(
    db: Session,
    user_id: str,
    name: str,
    *,
    scope: str | None = None,
    expires_in: timedelta | None = DEFAULT_API_TOKEN_TTL,
    max_active: int | None = DEFAULT_MAX_ACTIVE_TOKENS,
    max_per_day: int | None = DEFAULT_MAX_TOKENS_PER_DAY,
) -> tuple[ApiTokenRow, str]:
    """Create a user API token; return ``(row, plaintext)``.

    The plaintext is shown once and never stored. Limits, each ``None`` to
    disable: ``max_active`` live non-OAuth tokens (409), ``max_per_day``
    created in the last 24 hours, revoked ones included (429). The user row
    is locked first so concurrent requests cannot both pass the count.
    ``expires_in=None`` creates a token that never expires (service tokens
    only).

    Call it only from a route guarded by ``require_first_party_session``: a
    delegated token must not be able to mint more tokens.
    """
    now = _now()
    # Serialise token creation per user (row lock on MySQL; SQLite locks the
    # whole database on write anyway).
    db.query(UserRow).filter(UserRow.id == user_id).with_for_update().first()

    # The counts below are *locking* reads. Under REPEATABLE READ (prod MySQL)
    # a plain SELECT reads the snapshot the transaction opened at its first
    # read (the auth check, before the lock), so it would miss a token the
    # other request committed while this one waited on the lock. A locking
    # read always sees the latest committed rows. At most a handful of ids.
    if max_active is not None:
        active = len(_active_manual_tokens(db, user_id, now).with_entities(ApiTokenRow.id).with_for_update().all())
        if active >= max_active:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"You already have {active} active tokens (limit {max_active}). "
                    "Revoke one first."
                ),
            )
    if max_per_day is not None:
        recent = len(
            db.query(ApiTokenRow.id)
            .filter(
                ApiTokenRow.user_id == user_id,
                ApiTokenRow.oauth_client_id.is_(None),
                ApiTokenRow.created_at >= now - timedelta(days=1),
            )
            .with_for_update()
            .all()
        )
        if recent >= max_per_day:
            raise HTTPException(
                status_code=429,
                detail="Too many tokens created today; try again tomorrow.",
            )

    plaintext = generate_api_token()
    row = ApiTokenRow(
        user_id=user_id,
        token_hash=hash_token(plaintext),
        name=name,
        created_at=now,
        expires_at=(now + expires_in) if expires_in is not None else None,
        scope=scope,
    )
    db.add(row)
    db.flush()
    logger.info("User %s created API token id=%d", user_id, row.id)
    return row, plaintext
