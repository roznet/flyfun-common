"""Database engine: singleton pattern, SQLite (dev) or MySQL (prod)."""

from __future__ import annotations

import logging
import os
from typing import Callable

from sqlalchemy import Table, create_engine, delete, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from flyfun_common.db.models import Base, UserPreferencesRow, UserRow

logger = logging.getLogger(__name__)

_engine: Engine | None = None
SessionLocal: sessionmaker[Session] = sessionmaker()

DEV_USER_ID = "dev-user-001"

# Kept in sync with auth/config.py (duplicated to avoid an auth<->db import
# cycle). Unknown ENVIRONMENT values fail closed rather than enabling dev mode.
_DEV_ENVIRONMENTS = frozenset(
    {"development", "dev", "test", "testing", "local", "ci"}
)
_PROD_ENVIRONMENTS = frozenset({"production", "prod"})


def is_dev_mode() -> bool:
    raw = os.environ.get("ENVIRONMENT", "")
    env = raw.strip().lower()
    if not env:
        # Dev mode has no login and everyone is an admin: never by omission.
        raise RuntimeError(
            "ENVIRONMENT is not set: use 'production', or 'development' for a "
            "local setup without login."
        )
    if env in _PROD_ENVIRONMENTS:
        return False
    if env in _DEV_ENVIRONMENTS:
        return True
    raise RuntimeError(
        f"Unrecognized ENVIRONMENT={raw!r}; expected 'production' or one of "
        f"{sorted(_DEV_ENVIRONMENTS)}. Refusing to start to "
        "avoid silently enabling the dev auth bypass."
    )


def get_engine(db_url: str | None = None) -> Engine:
    """Return a singleton SQLAlchemy engine.

    Dev: sqlite:///{DATA_DIR}/flyfun.db
    Prod: DATABASE_URL env var (MySQL / PostgreSQL)
    """
    global _engine
    if _engine is not None:
        return _engine

    if db_url is None:
        if not is_dev_mode():
            db_url = os.environ.get("DATABASE_URL")
            if not db_url:
                raise ValueError("DATABASE_URL must be set in production")
        else:
            data_dir = os.environ.get("DATA_DIR", "data")
            os.makedirs(data_dir, exist_ok=True)
            db_url = f"sqlite:///{data_dir}/flyfun.db"

    connect_args = {}
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30

    lock_wait = os.environ.get("MYSQL_LOCK_WAIT_TIMEOUT", "").strip()
    if lock_wait and db_url.startswith("mysql"):
        # Seconds a statement waits for a row lock (server default: 50) before
        # it fails. Read as an int: it goes into a SQL statement.
        connect_args["init_command"] = (
            f"SET SESSION innodb_lock_wait_timeout = {int(lock_wait)}"
        )

    pool_kwargs = {}
    if not db_url.startswith("sqlite"):
        pool_kwargs["pool_pre_ping"] = True
        pool_kwargs["pool_recycle"] = 3600

    _engine = create_engine(db_url, connect_args=connect_args, **pool_kwargs)
    SessionLocal.configure(bind=_engine)

    if db_url.startswith("sqlite"):

        @event.listens_for(_engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    safe_url = db_url.split("@")[-1] if "@" in db_url else db_url.split("///")[-1]
    logger.info("Shared DB engine created: %s", safe_url)
    return _engine


def reset_engine() -> None:
    """Reset the singleton engine (for testing)."""
    global _engine
    if _engine is not None:
        _engine.dispose()
    _engine = None
    SessionLocal.configure(bind=None)


def init_shared_db(engine: Engine | None = None) -> None:
    """Create shared tables (users, api_tokens). Dev only; prod uses Alembic."""
    engine = engine or get_engine()
    Base.metadata.create_all(engine)
    logger.info("Shared tables created")


def ensure_dev_user(session: Session) -> None:
    """Create dev user for local development."""
    user = session.get(UserRow, DEV_USER_ID)
    if user is None:
        user = UserRow(
            id=DEV_USER_ID,
            provider="local",
            provider_sub="dev",
            email="dev@localhost",
            display_name="Dev User",
            approved=True,
        )
        session.add(user)
        session.flush()
        session.add(UserPreferencesRow(user_id=DEV_USER_ID))
        session.commit()
        logger.info("Dev user created: %s", DEV_USER_ID)


def _user_id_column(model_or_table, user_id_col: str):
    """The user-id column of a mapped class or a Core ``Table``."""
    if isinstance(model_or_table, Table):
        return model_or_table.c[user_id_col]
    return getattr(model_or_table, user_id_col)


def find_orphaned_user_ids(
    db: Session, model: type | Table, user_id_col: str = "user_id"
) -> list[str]:
    """Return user IDs referenced in *model* that no longer exist in the users table.

    Usage::

        from flyfun_common.db import find_orphaned_user_ids
        from myapp.models import UsageRow

        orphaned = find_orphaned_user_ids(db, UsageRow)
        # → ["deleted-user-abc", "deleted-user-xyz"]

    Args:
        db: SQLAlchemy session.
        model: A mapped class or a Core ``Table`` with a user-id column.
        user_id_col: Column name on *model* that holds the user ID
                     (default ``"user_id"``).

    Rows with a NULL or empty user id belong to no one and are not reported.
    """
    col = _user_id_column(model, user_id_col)
    rows = (
        db.query(col)
        .distinct()
        .outerjoin(UserRow, col == UserRow.id)
        .filter(UserRow.id.is_(None), col.is_not(None), col != "")
        .all()
    )
    return [r[0] for r in rows]


def purge_orphans(
    db: Session,
    model: type | Table,
    user_id_col: str = "user_id",
    *,
    on_orphan: Callable[[str], None] | None = None,
    batch_size: int = 500,
) -> list[str]:
    """Delete this app's rows for users that no longer exist; return their ids.

    Account deletion runs only the ``on_delete_user`` of the app it was
    requested from, then deletes the shared ``users`` row: every other app's
    user-keyed rows (and files) are left behind. Each app calls this for each
    of its user-keyed tables, at startup and from its periodic retention loop,
    to catch up with deletions made elsewhere (see ``designs/db.md``).

    ``on_orphan(user_id)``, if given, runs for each orphaned id *before* its
    rows go, to remove what the database doesn't hold (files on disk, cache
    entries). It must be idempotent: if it raises, that id is logged and its
    rows are kept, so the next run retries; and if the caller's transaction
    rolls back after it ran, it runs again next time.

    Does nothing (and logs a warning) when the ``users`` table is empty: an
    app pointed at the wrong or a fresh database would otherwise see every
    row as orphaned. The table must live in the same database as ``users``.
    The caller commits.
    """
    if db.query(UserRow.id).limit(1).first() is None:
        logger.warning(
            "purge_orphans(%s): users table is empty, refusing to purge",
            _table_name(model),
        )
        return []

    col = _user_id_column(model, user_id_col)
    table = col.table
    purged: list[str] = []
    for user_id in find_orphaned_user_ids(db, model, user_id_col):
        if on_orphan is not None:
            try:
                on_orphan(user_id)
            except Exception:
                logger.exception(
                    "purge_orphans(%s): on_orphan failed for %s; rows kept",
                    _table_name(model), user_id,
                )
                continue
        purged.append(user_id)

    deleted = 0
    for i in range(0, len(purged), batch_size):
        batch = purged[i : i + batch_size]
        result = db.execute(
            delete(table)
            .where(col.in_(batch))
            .execution_options(synchronize_session=False)
        )
        deleted += result.rowcount or 0
    if purged:
        logger.info(
            "purge_orphans(%s): deleted %d rows of %d deleted users",
            _table_name(model), deleted, len(purged),
        )
    return purged


def _table_name(model: type | Table) -> str:
    if isinstance(model, Table):
        return model.name
    return getattr(model, "__tablename__", repr(model))
