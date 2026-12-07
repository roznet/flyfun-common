"""FastAPI dependencies: DB session and auth.

Supports three auth methods (in priority order):
1. Dev mode bypass → DEV_USER_ID
2. JWT cookie (set by OAuth login)
3. Bearer token: JWT or hashed API token (ff_ prefix)
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from collections.abc import Generator
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy import create_engine, or_, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from flyfun_common.auth.config import COOKIE_NAME, get_jwt_secret
from flyfun_common.auth.jwt_utils import decode_token
from flyfun_common.auth.middleware import mark_session_authenticated
from flyfun_common.db.engine import DEV_USER_ID, SessionLocal, is_dev_mode
from flyfun_common.db.models import ApiTokenRow, UserRow

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "ff_"
_LEGACY_TOKEN_PREFIX = "wb_"  # accept old tokens during migration

# ---------------------------------------------------------------------------
# OAuth scope enforcement (least-privilege for scoped access tokens)
#
# A token's ``scope`` is space-delimited. NULL/empty scope means UNRESTRICTED —
# cookie sessions, JWTs, manually-created API tokens, and legacy/pre-scope OAuth
# tokens all carry no scope and keep full access.
#
# A token carrying a *broad* scope (``mcp`` by default, see
# ``register_broad_scope``) has full access. Every other scope is limited and
# DEFAULT-DENY: it may reach only the (method, path) endpoints this process
# registered for it via ``register_scope_paths``; everything else is 403
# insufficient_scope. The registry is per process while ``api_tokens`` is
# shared across apps, so a scope one app issues (e.g. weather's
# ``flights:read``) reaches nothing on an app that never registered it.
# ---------------------------------------------------------------------------
_SCOPE_ALLOWLIST: dict[str, list[tuple[str, re.Pattern[str]]]] = {}


def register_scope_paths(scope: str, rules: list[tuple[str, str]]) -> None:
    """Register the endpoints a limited ``scope`` is allowed to reach.

    ``rules`` is a list of ``(method, path_regex)`` pairs; ``method`` may be
    ``"*"`` to match any verb. The regex is matched against ``request.url.path``
    with ``re.fullmatch`` semantics (anchor explicitly if you use ``.*``).
    Idempotent — re-registering a scope replaces its rules.
    """
    _SCOPE_ALLOWLIST[scope] = [(m.upper(), re.compile(p)) for m, p in rules]


_BROAD_SCOPES: set[str] = {"mcp"}


def register_broad_scope(scope: str) -> None:
    """Mark ``scope`` as broad: a token carrying it has full access.

    ``mcp`` is broad by default (the claude.ai/Cowork connector scope). The
    registry is per process, like the scope allowlist: broad applies only in
    the app that registers it. Only use it for scopes whose consent screen
    already promises full account access.
    """
    _BROAD_SCOPES.add(scope)


def _enforce_scope(request: Request, scope: str | None) -> None:
    """Raise 403 if a scoped token may not reach this (method, path).

    No-op for unrestricted tokens (no scope) and for tokens carrying a broad
    scope. Any other scope is allowed only on the endpoints registered for it
    in this process; an unregistered scope reaches nothing.
    """
    if not scope:
        return
    granted = scope.split()
    if any(s in _BROAD_SCOPES for s in granted):
        return
    method = request.method.upper()
    path = request.url.path
    for s in granted:
        for allowed_method, pattern in _SCOPE_ALLOWLIST.get(s, ()):
            if allowed_method in (method, "*") and pattern.fullmatch(path):
                return
    raise HTTPException(
        status_code=403,
        detail="insufficient_scope",
        headers={
            "WWW-Authenticate": (
                'Bearer error="insufficient_scope", '
                f'scope="{" ".join(granted)}"'
            )
        },
    )


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session, committing on success or rolling back on error.

    Declare it as ``Depends(get_db, scope="function")``. The default
    ("request") scope runs the commit after the response has been sent, so a
    client's immediate follow-up request can read the pre-write state, and a
    failed commit is never reported to the client. ``"function"`` commits after
    the endpoint and its response serialization, before anything is sent.

    Every dependency in this library uses ``"function"``, and FastAPI caches
    a dependency per (callable, scope): an app that mixes in a bare
    ``Depends(get_db)`` gets a second session in the same request. Check an
    app with ``find_request_scoped_db``.
    """
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def find_request_scoped_db(app) -> list[str]:
    """List the routes of ``app`` that resolve ``get_db`` without ``scope="function"``.

    Each entry is ``"METHODS path"``. Meant for an app's test suite:
    ``assert find_request_scoped_db(app) == []``. It matches ``get_db``
    itself: a wrapper generator (``yield from get_db()``) is not seen, and
    needs ``scope="function"`` on its own ``Depends``.
    """

    def _uses_request_scope(dependant) -> bool:
        for sub in dependant.dependencies:
            # ``scope`` is what FastAPI checks to pick the function exit stack.
            if sub.call is get_db and sub.scope != "function":
                return True
            if _uses_request_scope(sub):
                return True
        return False

    return [
        label
        for label, dependant in _iter_route_dependants(app.routes)
        if _uses_request_scope(dependant)
    ]


def _iter_route_dependants(routes, prefix: str = ""):
    """Yield ``("METHODS path", dependant)`` for every route, mounts included.

    FastAPI >= 0.140 keeps an included router as one lazy entry whose
    effective contexts carry each route's dependant with the include-level
    dependencies merged in. Older releases flatten into ``APIRoute``s.
    """
    for route in routes:
        contexts = getattr(route, "effective_route_contexts", None)
        if callable(contexts):
            for context in contexts():
                if getattr(context, "dependant", None) is not None:
                    yield from _iter_route_dependants([context], prefix)
                else:
                    yield from _iter_route_dependants(
                        [context.starlette_route or context.original_route], prefix
                    )
            continue
        dependant = getattr(route, "dependant", None)
        if dependant is not None:
            methods = ",".join(sorted(getattr(route, "methods", None) or ["WS"]))
            yield f"{methods} {prefix}{route.path}", dependant
            continue
        sub_routes = getattr(getattr(route, "app", None), "routes", None)
        if sub_routes is not None:
            yield from _iter_route_dependants(sub_routes, prefix + getattr(route, "path", ""))


def _is_api_token(token: str) -> bool:
    """Check if a bearer token is an API token (vs a JWT)."""
    return token.startswith(TOKEN_PREFIX) or token.startswith(_LEGACY_TOKEN_PREFIX)


def _authenticate_bearer_token(token: str, db: Session) -> tuple[str, str | None]:
    """Validate a hashed API token; return ``(user_id, scope)``.

    ``scope`` is the space-delimited OAuth scope stored on the token, or
    ``None`` for unscoped (manually-created / legacy / pre-scope) tokens.
    """
    if not _is_api_token(token):
        raise HTTPException(status_code=401, detail="Invalid token format")

    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = (
        db.query(ApiTokenRow)
        .filter(ApiTokenRow.token_hash == token_hash)
        .first()
    )
    if not row:
        raise HTTPException(status_code=401, detail="Invalid token")
    if row.revoked:
        raise HTTPException(status_code=401, detail="Token revoked")
    if row.expires_at:
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Token expired")

    _touch_token_last_used(db, token_hash)
    return row.user_id, row.scope


# ---------------------------------------------------------------------------
# Usage stamps (``api_tokens.last_used_at``, ``users.last_seen_at``) commit on a
# connection of their own, never the request session's. On a server database
# that connection comes from a dedicated two-connection pool that gives up
# after half a second: borrowing it from the app's pool instead means a request
# that already holds one connection waits for a second, and when the pool is
# full (every token's first request after a restart) every such request stalls
# for the whole ``pool_timeout`` before the stamp fails anyway.
# ---------------------------------------------------------------------------
STAMP_POOL_TIMEOUT_S = 0.5
_STAMP_ENGINES: dict[str, Engine] = {}
_STAMP_ENGINES_LOCK = threading.Lock()


def _stamp_engine(db: Session) -> Engine:
    """The engine a usage stamp writes through, for the request session *db*."""
    bind = db.get_bind()
    engine = getattr(bind, "engine", bind)
    if engine.dialect.name == "sqlite":
        # An in-memory (StaticPool) database exists only on its own engine,
        # and SQLite has no connection pool worth protecting.
        return engine
    key = engine.url.render_as_string(hide_password=False)
    with _STAMP_ENGINES_LOCK:
        stamp = _STAMP_ENGINES.get(key)
        if stamp is None:
            stamp = create_engine(
                engine.url,
                pool_size=1,
                max_overflow=1,
                pool_timeout=STAMP_POOL_TIMEOUT_S,
                pool_pre_ping=True,
                pool_recycle=3600,
            )
            _STAMP_ENGINES[key] = stamp
    return stamp


# ``api_tokens.last_used_at``: same shape as the ``users.last_seen_at`` stamp
# below. Setting it on the request session's row and flushing took a row lock
# held until the request committed, so concurrent requests on one token (an MCP
# connector's parallel tool calls) queued behind each other: 2.8 s of lock wait
# for one UPDATE in the 2026-12-07 slow log. A conditional UPDATE on its own
# connection, committed at once, at most once per resolution window, holds
# nothing for the rest of the request.
TOKEN_LAST_USED_RESOLUTION = timedelta(minutes=10)
# token_hash -> monotonic time of the last stamp attempt in this process.
_LAST_TOKEN_STAMP: dict[str, float] = {}
_token_stamp_failure_logged = False


def _touch_token_last_used(db: Session, token_hash: str) -> None:
    """Advance ``api_tokens.last_used_at``, at most once per resolution window.

    Checked in-process first, then in SQL so another process's recent stamp is
    respected too. A NULL is always stamped. Never raises: a failed stamp costs
    a logged warning, never an auth error.
    """
    global _token_stamp_failure_logged
    mono = time.monotonic()
    last = _LAST_TOKEN_STAMP.get(token_hash)
    if last is not None and mono - last < TOKEN_LAST_USED_RESOLUTION.total_seconds():
        return
    _LAST_TOKEN_STAMP[token_hash] = mono
    now = datetime.now(timezone.utc)
    try:
        with _stamp_engine(db).begin() as conn:
            conn.execute(
                update(ApiTokenRow)
                .where(
                    ApiTokenRow.token_hash == token_hash,
                    or_(
                        ApiTokenRow.last_used_at.is_(None),
                        ApiTokenRow.last_used_at < now - TOKEN_LAST_USED_RESOLUTION,
                    ),
                )
                .values(last_used_at=now)
            )
    except Exception:  # noqa: BLE001 - a usage stamp must never fail a request
        if not _token_stamp_failure_logged:
            _token_stamp_failure_logged = True
            logger.warning("api_tokens.last_used_at stamp failed", exc_info=True)


def _decode_user_id(
    request: Request, db: Session
) -> tuple[str, int | None, str | None]:
    """Extract (user_id, token_iat, scope) from a JWT cookie or Bearer token.

    ``token_iat`` is the JWT ``iat`` (epoch seconds) for cookie/Bearer-JWT
    auth, used by the session-epoch revocation check. It is ``None`` for
    dev-mode and ``ff_`` API-token auth, which the epoch check does not
    apply to (API tokens are revoked individually via the api_tokens table).

    ``scope`` is the OAuth scope of an ``ff_`` API token, or ``None`` for
    every full-access path (dev mode, cookie, Bearer-JWT, unscoped tokens).

    Priority: dev mode → cookie → Bearer (JWT or API token).
    """
    if is_dev_mode():
        return DEV_USER_ID, None, None

    secret = get_jwt_secret()

    # Try JWT cookie
    cookie = request.cookies.get(COOKIE_NAME)
    if cookie:
        try:
            payload = decode_token(cookie, secret)
            return payload["sub"], payload.get("iat"), None
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Session expired")
        except (jwt.InvalidTokenError, KeyError):
            raise HTTPException(status_code=401, detail="Invalid session")

    # Try Bearer token
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        bearer_token = auth_header[7:]
        if not _is_api_token(bearer_token):
            try:
                payload = decode_token(bearer_token, secret)
                return payload["sub"], payload.get("iat"), None
            except jwt.ExpiredSignatureError:
                raise HTTPException(status_code=401, detail="Token expired")
            except (jwt.InvalidTokenError, KeyError):
                raise HTTPException(status_code=401, detail="Invalid token")
        user_id, scope = _authenticate_bearer_token(bearer_token, db)
        return user_id, None, scope

    raise HTTPException(status_code=401, detail="Not authenticated")


def _is_session_revoked(user: UserRow, token_iat: int | None) -> bool:
    """True if a JWT issued at ``token_iat`` predates the user's revocation
    epoch (set on "log out everywhere" / suspected compromise)."""
    if token_iat is None or user.tokens_valid_after is None:
        return False
    valid_after = user.tokens_valid_after
    if valid_after.tzinfo is None:
        valid_after = valid_after.replace(tzinfo=timezone.utc)
    return token_iat < valid_after.timestamp()


# ---------------------------------------------------------------------------
# Last-seen tracking (``users.last_seen_at``)
#
# Stamped by ``current_user_id`` for first-party sessions (JWT cookie / Bearer
# JWT), at most once per ``LAST_SEEN_RESOLUTION`` per user. The stamp is its
# own conditional UPDATE on a separate connection, committed at once and never
# raised: it holds no lock on the user row for the rest of the request (where
# a child-row INSERT could deadlock against it), survives the request failing,
# and a DB without the column only costs a logged failure, never an auth error.
# Requests an app makes without the user looking (a background badge sync
# woken by a silent push, a polling timer) are registered as *passive*.
# ---------------------------------------------------------------------------
LAST_SEEN_RESOLUTION = timedelta(minutes=10)

_PASSIVE_PATHS: list[tuple[str, re.Pattern[str]]] = []
# user_id -> monotonic time of the last stamp attempt in this process, so an
# active user costs one UPDATE per resolution window, not one per request.
_LAST_STAMP: dict[str, float] = {}
_stamp_failure_logged = False


def register_passive_paths(rules: list[tuple[str, str]]) -> None:
    """Register endpoints that authenticate a user without counting as a visit.

    Same ``(method, path_regex)`` shape as ``register_scope_paths`` (``"*"``
    matches any verb, a ``GET`` rule also covers ``HEAD``, ``re.fullmatch`` on
    ``request.url.path``). Additive — each call appends to the registry.
    """
    _PASSIVE_PATHS.extend((m.upper(), re.compile(p)) for m, p in rules)


def _is_passive(request: Request) -> bool:
    method = request.method.upper()
    methods = {method, "GET"} if method == "HEAD" else {method}
    path = request.url.path
    return any(
        (m == "*" or m in methods) and pattern.fullmatch(path)
        for m, pattern in _PASSIVE_PATHS
    )


def _touch_last_seen(
    request: Request, db: Session, user_id: str, token_iat: int | None,
) -> None:
    """Advance ``users.last_seen_at`` for a first-party session request.

    No-op for ``ff_`` API tokens (``token_iat`` is None), passive paths, and
    within the resolution window (checked in-process, then in SQL so another
    process's recent stamp is respected too).
    """
    global _stamp_failure_logged
    if token_iat is None or _is_passive(request):
        return
    mono = time.monotonic()
    last = _LAST_STAMP.get(user_id)
    if last is not None and mono - last < LAST_SEEN_RESOLUTION.total_seconds():
        return
    _LAST_STAMP[user_id] = mono
    now = datetime.now(timezone.utc)
    try:
        with _stamp_engine(db).begin() as conn:
            conn.execute(
                update(UserRow)
                .where(
                    UserRow.id == user_id,
                    or_(
                        UserRow.last_seen_at.is_(None),
                        UserRow.last_seen_at < now - LAST_SEEN_RESOLUTION,
                    ),
                )
                .values(last_seen_at=now)
            )
    except Exception:  # noqa: BLE001 - analytics must never fail a request
        if not _stamp_failure_logged:
            _stamp_failure_logged = True
            logger.warning("users.last_seen_at stamp failed (column missing?)", exc_info=True)


def _mark_if_session(request: Request, user_id: str, token_iat: int | None) -> None:
    """Allow SlidingSessionMiddleware to renew this request's session JWT.

    Only for JWT auth (``token_iat`` set); ``ff_`` API tokens are never
    renewed. Called only after every check above has passed.
    """
    if token_iat is not None:
        mark_session_authenticated(request, user_id)


def current_user_id(
    request: Request,
    db: Session = Depends(get_db, scope="function"),
) -> str:
    """Return the authenticated user ID. Raises 401/403 on failure."""
    user_id, token_iat, scope = _decode_user_id(request, db)
    _enforce_scope(request, scope)

    if is_dev_mode():
        return user_id

    user = db.query(UserRow).filter(UserRow.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if not user.approved:
        raise HTTPException(status_code=403, detail="Account suspended")
    if _is_session_revoked(user, token_iat):
        raise HTTPException(
            status_code=401, detail="Session revoked, please sign in again"
        )

    _touch_last_seen(request, db, user_id, token_iat)
    _mark_if_session(request, user_id, token_iat)
    return user_id


def optional_user_id(
    request: Request,
    db: Session = Depends(get_db, scope="function"),
) -> str | None:
    """Return the authenticated user ID, or None if not authenticated.

    A successfully-authenticated token whose scope forbids this endpoint still
    raises 403 ``insufficient_scope`` (it is authenticated, just not authorized) —
    only unauthenticated requests fall through to ``None``.
    """
    try:
        user_id, token_iat, scope = _decode_user_id(request, db)
    except HTTPException:
        return None

    _enforce_scope(request, scope)

    if is_dev_mode():
        return user_id

    user = db.query(UserRow).filter(UserRow.id == user_id).first()
    if not user or not user.approved:
        return None
    if _is_session_revoked(user, token_iat):
        return None

    _mark_if_session(request, user_id, token_iat)
    return user_id
