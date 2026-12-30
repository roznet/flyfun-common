"""Shared SQLAlchemy models: users, API tokens, preferences, cost ledger.

App-specific models (flights, briefings, usage, etc.) stay in each app.
Apps can add relationships to UserRow via SQLAlchemy backref or explicit
relationship() on their own models pointing to "users.id".
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class UserRow(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), default="local")
    provider_sub: Mapped[str] = mapped_column(String(256), default="")
    email: Mapped[str] = mapped_column(String(256), default="")
    display_name: Mapped[str] = mapped_column(String(256), default="")
    approved: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    # Session-epoch revocation: any JWT whose `iat` predates this timestamp is
    # rejected by `current_user_id`. Set on "log out everywhere" / suspected
    # compromise to kill all of a user's outstanding (and self-renewing) tokens
    # at once. NULL = never revoked (the common case; no UX impact).
    tokens_valid_after: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    # Last request authenticated by a first-party session (web cookie or app
    # JWT), at ``LAST_SEEN_RESOLUTION`` granularity — the "who used the app"
    # signal for admin activity counts. API/OAuth tokens track their own
    # ``ApiTokenRow.last_used_at`` and never touch this. NULL = not seen since
    # the column shipped. Created by the weather app's Alembic (shared DB).
    # Deferred so loading a user never selects it: an app on this version
    # keeps authenticating against a DB that doesn't have the column yet
    # (the stamp then fails quietly, see ``deps._touch_last_seen``).
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None, deferred=True
    )


class ApiTokenRow(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(256), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    oauth_client_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    # OAuth scope granted to this token (space-delimited). NULL/empty means
    # unrestricted — legacy tokens, manually-created tokens, and cookie sessions
    # carry no scope and keep full access. A non-empty scope is enforced per the
    # scope→endpoint registry in db.deps (see register_scope_paths).
    scope: Mapped[str | None] = mapped_column(
        String(256), nullable=True, default=None
    )


class UserPreferencesRow(Base):
    __tablename__ = "user_preferences"

    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    setup_completed: Mapped[bool] = mapped_column(Boolean, default=False)
    encrypted_creds_json: Mapped[str] = mapped_column(Text, default="")
    app_prefs_json: Mapped[str] = mapped_column(Text, default="{}")


class MagicLinkTokenRow(Base):
    __tablename__ = "magic_link_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(256), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    otp_code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    requested_ip: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None, index=True
    )
    # Failed-OTP counter. The token is burned (used_at set) once this reaches
    # MAX_OTP_ATTEMPTS, bounding brute force of the 6-digit code regardless of
    # per-IP rate limiting.
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )


class MagicLinkConsumeAttemptRow(Base):
    __tablename__ = "magic_link_consume_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    attempted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )


class SignupEventRow(Base):
    """One new-account attempt: created, or refused by ``auth.signup_guard``.

    The log the signup limits count over (per IP, per email domain) and the
    source of the admin digest's "new accounts by IP / domain" section. Rows
    are written only when an account would be *created*; signing in to an
    existing account never touches this table. Kept 90 days
    (``purge_old_signup_events``). Created by the weather app's Alembic
    (shared DB), like ``cost_ledger``.
    """

    __tablename__ = "signup_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    email: Mapped[str] = mapped_column(String(256), default="")
    # Lower-cased part after the last "@"; "" when the provider gave no email.
    email_domain: Mapped[str] = mapped_column(String(191), default="", index=True)
    provider: Mapped[str] = mapped_column(String(32))  # email | google | apple
    # "created" or "refused". Limits count "created" rows only.
    outcome: Mapped[str] = mapped_column(String(16))
    # Why it was refused (ip_limit | domain_day | domain_week | disposable);
    # NULL when created.
    reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # The new user's id when created. No FK: the row outlives a deleted user.
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AppUserHandleRow(Base):
    """A FlyFun user as known to an app that signs in with app tickets.

    ``auth.app_ticket`` gives that app's server the handle when it redeems a
    ticket; the server later asks for the user's state with it. A row whose
    user no longer exists means the account was deleted: rows are kept for
    that, and there is no FK. So whatever merges two accounts must move
    ``user_id`` to the surviving one in the transaction that deletes the other
    (weather's ``merge_users.py`` moves every ``user_id`` column). One user may
    then have several handles for an app, all valid. Created by the weather
    app's Alembic (shared DB), like ``cost_ledger``.
    """

    __tablename__ = "app_user_handles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Random. In clear, so that each sign-in returns the same one: it only
    # answers "what state is this user in", and signs nobody in.
    handle: Mapped[str] = mapped_column(String(64), unique=True)
    app: Mapped[str] = mapped_column(String(32))
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class CostLedgerRow(Base):
    __tablename__ = "cost_ledger"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    service: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    cost: Mapped[float] = mapped_column(Float)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    # Extended columns for richer cost attribution (all nullable for backward compat)
    category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str | None] = mapped_column(String(256), nullable=True)
    detail_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 256, not 128: a live-highlight charge references its flight id, and a
    # route-derived id reached 183 characters (2026-12-07), failing the INSERT.
    # Matches weather's flights.id; ``record_cost`` clips anything longer.
    reference_id: Mapped[str | None] = mapped_column(String(256), nullable=True)


class DonationRow(Base):
    """Voluntary donations (money *in*), kept separate from the cost ledger.

    Distinct from CostLedgerRow on purpose: donations carry a charged currency,
    a Stripe reference, and a refundable status — a different shape from the cost
    ledger's "always positive USD = cost" invariant. USD is the canonical
    accounting currency: ``amount``/``currency`` are what Stripe charged, and
    ``amount_usd`` is converted once at webhook time so historical totals don't
    drift with FX.

    The actual ``donation_ledger`` table is created by each consuming app's
    Alembic migration (flyfun-common ships no migrations of its own), the same
    way ``cost_ledger`` is.
    """

    __tablename__ = "donation_ledger"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Nullable, no FK: anonymous/logged-out donors are allowed, and an
    # attributed donation must survive deletion of the donor's user row.
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    service: Mapped[str] = mapped_column(String(64))
    amount: Mapped[float] = mapped_column(Float)  # charged amount in `currency`, positive
    currency: Mapped[str] = mapped_column(String(3))  # ISO 4217 as charged
    amount_usd: Mapped[float] = mapped_column(Float)  # converted to USD at donation time
    fx_rate: Mapped[float] = mapped_column(Float)  # rate used, recorded for auditability
    # USD net of the Stripe fee, when known from the balance transaction.
    net_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    recurring: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="succeeded")
    provider: Mapped[str] = mapped_column(String(32), default="stripe")
    # Stripe PaymentIntent / Checkout Session id. Unique for webhook idempotency;
    # capped at 191 chars for MySQL utf8mb4 unique-index limits.
    provider_ref: Mapped[str] = mapped_column(String(191), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,  # yearly community rollups filter/sort on this
    )
