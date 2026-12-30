"""App tickets: a FlyFun sign-in for an app whose server must not hold ``JWT_SECRET``.

An app that validates ``flyfun_auth`` cookies or Bearer session JWTs needs
``JWT_SECRET``, and that key also *signs* them: whoever breaks into such a
server can sign in as anyone on every app. A small app (first: flyfunboarding)
recognises a FlyFun user this way instead:

1. Its iOS app, signed in to FlyFun, asks ``POST /auth/app-ticket``
   ``{"app": "boarding"}`` with its session (cookie or Bearer session JWT,
   never an ``ff_`` token) and gets a ticket that lives 60 seconds.
2. It hands the ticket to its own server, which calls
   ``POST /auth/app-ticket/redeem`` ``{"app": "boarding", "ticket": ...}``
   over https and learns ``user_id`` (plus ``provider``, and ``provider_sub``
   for Apple accounts). No email, no name. It also gets a ``handle`` for
   that user, to ask ``POST /auth/app-ticket/users`` later whether the
   account is still active, signed out everywhere, suspended or deleted.
3. That server then runs its own session. It never holds ``JWT_SECRET``, the
   shared database password, or anything that signs in elsewhere.

The ticket is a JWT signed with ``derive_secret(APP_TICKET_KEY_PURPOSE)``,
not the raw ``JWT_SECRET``: a session decoder can't verify it, and a ticket
decoder can't verify a session JWT or an exchange code. It also carries
``purpose`` (refused by ``decode_session_token``), ``aud`` = the app, a random
``jti`` and a 60-second ``exp``.

Single use and the redeem rate limit are kept **in this process's memory**:
no table, no migration. That is safe only while one process answers
``/auth/app-ticket/redeem``, which is why the endpoints are off (404) unless
``APP_TICKET_AUDIENCES`` is set, and it should be set on one server only
(weather). A restart forgets used tickets: a ticket redeemed in the last 60
seconds before it could be redeemed once more, for the same app only.
See designs/auth.md, "App tickets".
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flyfun_common.auth.client_ip import client_ip
from flyfun_common.auth.config import is_dev_mode
from flyfun_common.auth.jwt_utils import JWT_ALGORITHM
from flyfun_common.auth.keys import derive_secret
from flyfun_common.db.deps import (
    _epoch_second,
    get_db,
    issued_before_epoch,
    require_first_party_session,
)
from flyfun_common.db.models import AppUserHandleRow, UserRow

logger = logging.getLogger(__name__)

APP_TICKET_TTL_SECONDS = 60
# derive_secret purpose: changing it changes the key (invalidates tickets).
APP_TICKET_KEY_PURPOSE = "app-ticket"
# The ``purpose`` claim, so a ticket is never taken for a session JWT.
APP_TICKET_CLAIM_PURPOSE = "app_ticket"

APP_TICKET_AUDIENCES_ENV = "APP_TICKET_AUDIENCES"
APP_TICKET_REDEEM_PER_MINUTE_ENV = "APP_TICKET_REDEEM_PER_MINUTE"
# Every user of an app comes through that app's server, so one address
# carries all of them: generous enough for that, tight enough for a flood.
DEFAULT_REDEEM_PER_MINUTE = 60

# App names: short, lower case, as in APP_TICKET_AUDIENCES.
_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
# A real ticket is ~250 characters; anything far longer is junk.
_MAX_TICKET_LENGTH = 2048

# Handles in one call of /app-ticket/users: an app asks for all its users.
MAX_HANDLES = 500

REFUSED_DETAIL = "Invalid ticket"


class AppTicketInvalid(Exception):
    """A ticket that must be refused. The reason is for logs, never the caller."""


_warned_audiences: set[str] = set()


def app_ticket_audiences() -> frozenset[str]:
    """Apps allowed to get tickets (``APP_TICKET_AUDIENCES``, comma separated).

    Empty (the default) turns both endpoints off. Names that aren't short
    lower-case identifiers are ignored, with a warning (once per value).
    """
    raw = os.environ.get(APP_TICKET_AUDIENCES_ENV, "")
    names = set()
    for part in raw.split(","):
        name = part.strip()
        if not name:
            continue
        if _APP_NAME_RE.fullmatch(name):
            names.add(name)
        elif raw not in _warned_audiences:
            _warned_audiences.add(raw)
            logger.warning("Ignoring invalid %s entry", APP_TICKET_AUDIENCES_ENV)
    return frozenset(names)


def _ticket_key() -> str:
    return derive_secret(APP_TICKET_KEY_PURPOSE)


def create_app_ticket(
    user_id: str, app: str, *, ttl_seconds: int = APP_TICKET_TTL_SECONDS
) -> str:
    """Sign a ticket for ``user_id`` that only ``app`` can redeem."""
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": APP_TICKET_CLAIM_PURPOSE,
        "uid": user_id,
        "aud": app,
        "jti": secrets.token_urlsafe(16),
        "iat": now,
        "exp": now + timedelta(seconds=ttl_seconds),
    }
    return jwt.encode(payload, _ticket_key(), algorithm=JWT_ALGORITHM)


def decode_app_ticket(ticket: str, app: str) -> dict:
    """Verify signature, expiry, audience and purpose; return the claims.

    Raises ``AppTicketInvalid``. Doesn't check single use or the user: see
    ``redeem_app_ticket``.
    """
    try:
        claims = jwt.decode(
            ticket,
            _ticket_key(),
            algorithms=[JWT_ALGORITHM],
            audience=app,
            options={"require": ["exp", "iat", "aud", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AppTicketInvalid("expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise AppTicketInvalid("other audience") from exc
    except jwt.InvalidTokenError as exc:
        raise AppTicketInvalid("bad token") from exc
    if claims.get("purpose") != APP_TICKET_CLAIM_PURPOSE:
        raise AppTicketInvalid("not a ticket")
    # PyJWT accepts a list ``aud``; a ticket names exactly one app.
    if claims.get("aud") != app:
        raise AppTicketInvalid("other audience")
    if not isinstance(claims.get("uid"), str) or not claims["uid"]:
        raise AppTicketInvalid("no user")
    if not isinstance(claims.get("jti"), str) or not claims["jti"]:
        raise AppTicketInvalid("no id")
    return claims


class UsedTickets:
    """Ticket ids already redeemed, kept until the ticket would expire anyway."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: dict[str, float] = {}

    def consume(self, jti: str, expires_at: float) -> bool:
        """Mark ``jti`` used. False if it already was (a replay)."""
        now = time.time()
        with self._lock:
            for key in [k for k, exp in self._used.items() if exp < now]:
                del self._used[key]
            if jti in self._used:
                return False
            # Keep it a little past expiry: clocks of decode and here differ.
            self._used[jti] = expires_at + 5
            return True

    def clear(self) -> None:
        with self._lock:
            self._used.clear()


class SlidingWindowLimiter:
    """At most ``limit`` events per key in a sliding minute, in memory."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self._window = window_seconds
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def allow(self, key: str, limit: int) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            for k in [k for k, q in self._events.items() if not q or q[-1] < cutoff]:
                del self._events[k]
            events = self._events.setdefault(key, deque())
            while events and events[0] < cutoff:
                events.popleft()
            if len(events) >= limit:
                return False
            events.append(now)
            return True

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


_used_tickets = UsedTickets()
_redeem_limiter = SlidingWindowLimiter()


def reset_app_ticket_state() -> None:
    """Forget used tickets and rate-limit counts (tests)."""
    _used_tickets.clear()
    _redeem_limiter.clear()
    _warned_audiences.clear()


def _redeem_per_minute() -> int:
    raw = os.environ.get(APP_TICKET_REDEEM_PER_MINUTE_ENV, "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_REDEEM_PER_MINUTE
    return value if value > 0 else DEFAULT_REDEEM_PER_MINUTE


def redeem_app_ticket(db: Session, ticket: str, app: str) -> UserRow:
    """The user a ticket names, once. Raises ``AppTicketInvalid``.

    Refuses a ticket for another app, expired, already redeemed, issued
    before the user's ``tokens_valid_after`` (log out everywhere), or for a
    user that is unknown or not approved.
    """
    if app not in app_ticket_audiences():
        raise AppTicketInvalid("app not allowed")
    claims = decode_app_ticket(ticket, app)
    if not _used_tickets.consume(claims["jti"], float(claims["exp"])):
        raise AppTicketInvalid("already used")
    user = db.get(UserRow, claims["uid"])
    if user is None:
        raise AppTicketInvalid("unknown user")
    if not user.approved:
        raise AppTicketInvalid("user not approved")
    issued_at = datetime.fromtimestamp(claims["iat"], tz=timezone.utc)
    if issued_before_epoch(user, issued_at):
        raise AppTicketInvalid("issued before log out everywhere")
    return user


def user_handle(db: Session, user_id: str, app: str) -> str:
    """The handle ``app`` knows this user by: always the same, made at first use.

    The caller commits. Two first sign-ins at once may make two, both valid.
    """
    handle = db.scalar(
        select(AppUserHandleRow.handle)
        .where(AppUserHandleRow.user_id == user_id, AppUserHandleRow.app == app)
        .order_by(AppUserHandleRow.id)
        .limit(1)
    )
    if handle is None:
        # Hex: the shared MySQL compares text ignoring case.
        handle = secrets.token_hex(32)
        db.add(AppUserHandleRow(handle=handle, app=app, user_id=user_id))
        db.flush()
    return handle


class UsersUnavailable(Exception):
    """There are no users at all: a wrong or half-restored database."""


def user_states(db: Session, app: str, handles: list[str]) -> dict[str, dict]:
    """State of the users behind ``handles``, by handle.

    ``active`` and ``suspended`` come with the current ``user_id`` (another one
    after a merge) and ``valid_after``, the epoch second before which every
    sign-in was ended, or None. ``deleted``: this app was given the handle and
    the account is gone. ``unknown``: not a handle of this app, which says
    nothing about any account.
    """
    rows = db.execute(
        select(AppUserHandleRow.handle, AppUserHandleRow.user_id, UserRow)
        .outerjoin(UserRow, UserRow.id == AppUserHandleRow.user_id)
        .where(AppUserHandleRow.app == app, AppUserHandleRow.handle.in_(handles))
    ).all()
    states: dict[str, dict] = {h: {"state": "unknown"} for h in handles}
    for handle, user_id, user in rows:
        if user is None:
            states[handle] = {"state": "deleted"}
        else:
            states[handle] = {
                "state": "active" if user.approved else "suspended",
                "user_id": user_id,
                "valid_after": _epoch_second(user),
            }
    gone = any(s["state"] == "deleted" for s in states.values())
    if gone and db.scalar(select(UserRow.id).limit(1)) is None:
        raise UsersUnavailable()
    return states


class AppTicketRequest(BaseModel):
    app: str = Field(min_length=1, max_length=64)


class AppTicketRedeemRequest(BaseModel):
    app: str = Field(min_length=1, max_length=64)
    ticket: str = Field(min_length=1, max_length=_MAX_TICKET_LENGTH)


class AppTicketUsersRequest(BaseModel):
    app: str = Field(min_length=1, max_length=64)
    handles: list[Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]] = Field(
        min_length=1, max_length=MAX_HANDLES
    )


_NOT_FOUND = "Not Found"


def _require_enabled() -> None:
    if not app_ticket_audiences():
        raise HTTPException(status_code=404, detail=_NOT_FOUND)


def _limit(request: Request, what: str) -> None:
    if is_dev_mode():
        return
    ip = client_ip(request) or "unknown"
    if not _redeem_limiter.allow(f"{what} {ip}", _redeem_per_minute()):
        raise HTTPException(status_code=429, detail="Too many requests")


def _limit_users(request: Request) -> None:
    """As ``_limit_redeem``, counted apart so neither uses up the other."""
    _limit(request, "users")


def _limit_redeem(request: Request) -> None:
    """Per-address redeem limit. A route dependency, so it runs before body
    validation and counts malformed calls too. Skipped in dev mode."""
    _limit(request, "redeem")


def build_app_ticket_router() -> APIRouter:
    """``/app-ticket``, ``/redeem`` and ``/users`` below it, mounted under ``/auth``."""
    router = APIRouter()

    # The on/off check is a route dependency so it runs before the sign-in
    # check: off means 404 for everyone, signed in or not.
    @router.post("/app-ticket", dependencies=[Depends(_require_enabled)])
    def issue_app_ticket(
        body: AppTicketRequest,
        response: Response,
        user_id: str = Depends(require_first_party_session),
    ):
        """A 60-second ticket for ``body.app``. Needs a signed-in session."""
        if body.app not in app_ticket_audiences():
            raise HTTPException(status_code=404, detail=_NOT_FOUND)
        response.headers["Cache-Control"] = "no-store"
        return {
            "ticket": create_app_ticket(user_id, body.app),
            "expires_in": APP_TICKET_TTL_SECONDS,
        }

    @router.post(
        "/app-ticket/redeem",
        dependencies=[Depends(_require_enabled), Depends(_limit_redeem)],
    )
    def redeem(
        body: AppTicketRedeemRequest,
        response: Response,
        db: Session = Depends(get_db, scope="function"),
    ):
        """Who a ticket belongs to, for the app's own server. One use."""
        try:
            user = redeem_app_ticket(db, body.ticket, body.app)
        except AppTicketInvalid as exc:
            # The reason only: never the ticket, the user's subject or the app
            # name as sent (it is caller input).
            logger.info("App ticket refused: %s", exc)
            raise HTTPException(status_code=401, detail=REFUSED_DETAIL)
        response.headers["Cache-Control"] = "no-store"
        logger.info("App ticket redeemed for user %s by %s", user.id, body.app)
        return {
            "user_id": user.id,
            "provider": user.provider,
            "provider_sub": user.provider_sub if user.provider == "apple" else None,
            "handle": user_handle(db, user.id, body.app),
        }

    @router.post(
        "/app-ticket/users",
        dependencies=[Depends(_require_enabled), Depends(_limit_users)],
    )
    def users(
        body: AppTicketUsersRequest,
        response: Response,
        db: Session = Depends(get_db, scope="function"),
    ):
        """What became of an app's users, for the app's own server."""
        if body.app not in app_ticket_audiences():
            raise HTTPException(status_code=404, detail=_NOT_FOUND)
        try:
            states = user_states(db, body.app, body.handles)
        except UsersUnavailable:
            logger.error("No users in the database: no state given")
            raise HTTPException(status_code=503, detail="Try again later")
        response.headers["Cache-Control"] = "no-store"
        return {"users": states}

    return router
