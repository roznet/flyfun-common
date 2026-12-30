"""Database models and engine for shared user tables."""

from flyfun_common.db.models import (
    Base,
    UserRow,
    ApiTokenRow,
    UserPreferencesRow,
    CostLedgerRow,
    MagicLinkTokenRow,
    MagicLinkConsumeAttemptRow,
    SignupEventRow,
    AppUserHandleRow,
)
from flyfun_common.db.engine import (
    get_engine,
    reset_engine,
    init_shared_db,
    ensure_dev_user,
    find_orphaned_user_ids,
    purge_orphans,
    SessionLocal,
    DEV_USER_ID,
)
from flyfun_common.db.serial import serialized

# Lazy imports to avoid circular dependency (deps → auth.config → auth → router → deps)


def __getattr__(name: str):
    if name in (
        "get_db",
        "current_user_id",
        "optional_user_id",
        "find_request_scoped_db",
        "find_event_loop_db",
        "register_broad_scope",
        "unregister_broad_scope",
        "register_scope_paths",
        "require_first_party_session",
        "optional_first_party_user_id",
        "register_passive_paths",
        "bump_session_epoch",
    ):
        from flyfun_common.db import deps

        return getattr(deps, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "Base",
    "UserRow",
    "ApiTokenRow",
    "UserPreferencesRow",
    "CostLedgerRow",
    "MagicLinkTokenRow",
    "MagicLinkConsumeAttemptRow",
    "SignupEventRow",
    "AppUserHandleRow",
    "get_engine",
    "reset_engine",
    "init_shared_db",
    "ensure_dev_user",
    "find_orphaned_user_ids",
    "purge_orphans",
    "SessionLocal",
    "DEV_USER_ID",
    "get_db",
    "current_user_id",
    "optional_user_id",
    "find_request_scoped_db",
    "find_event_loop_db",
    "serialized",
    "register_broad_scope",
    "unregister_broad_scope",
    "register_scope_paths",
    "require_first_party_session",
    "optional_first_party_user_id",
    "register_passive_paths",
    "bump_session_epoch",
]
