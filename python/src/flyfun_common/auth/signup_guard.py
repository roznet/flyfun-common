"""Limits on creating new accounts (per IP, per email domain).

Sign-in to an existing account is never limited here: every entry point is
called only on the branch that is about to *create* a user
(``magic_link._find_or_create_user_by_email`` and
``router._find_or_create_user``).

Limits, all sliding windows over ``signup_events`` rows with
``outcome="created"``:

* per IP, email (magic-link) signups:   ``EMAIL_IP_LIMIT`` / 24 h
* per IP, Google/Apple signups:         ``OAUTH_IP_LIMIT`` / 24 h (costly to fake)
* per email domain, email signups on a domain that is neither standard
  (``domain_lists/standard_email_domains.txt``) nor allowlisted
  (``FLYFUN_SIGNUP_ALLOWED_DOMAINS``):  ``DOMAIN_DAY_LIMIT`` / 24 h and
  ``DOMAIN_WEEK_LIMIT`` / 7 days, across all IPs
* disposable domains (``domain_lists/disposable_email_domains.txt``, vendored from the
  disposable-email-domains project; refresh with
  ``scripts/refresh_disposable_domains.py``): email signups refused outright

A refusal is logged as an ``outcome="refused"`` row, committed before the
HTTP error (``get_db`` rolls back on exceptions), and reported to the app's
``on_signup_refused`` callback at most once per IP or domain per 24 h.

Checks are skipped in dev mode, like ``auth.rate_limit``. They fail *open*:
if ``signup_events`` is missing (app on this version, migration not yet run)
the signup goes through and an error is logged, so a deploy-order slip can't
lock every new pilot out.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib import resources
from typing import Callable

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from flyfun_common.auth.config import is_dev_mode
from flyfun_common.db.models import SignupEventRow, UserRow

logger = logging.getLogger(__name__)

EMAIL_IP_LIMIT = 2
OAUTH_IP_LIMIT = 5
IP_WINDOW = timedelta(hours=24)

DOMAIN_DAY_LIMIT = 2
DOMAIN_DAY_WINDOW = timedelta(hours=24)
DOMAIN_WEEK_LIMIT = 5
DOMAIN_WEEK_WINDOW = timedelta(days=7)

ALERT_DEDUP_WINDOW = timedelta(hours=24)
RETENTION = timedelta(days=90)

EMAIL_PROVIDER = "email"

ALLOWED_DOMAINS_ENV = "FLYFUN_SIGNUP_ALLOWED_DOMAINS"
ALLOWED_DOMAINS_FILE_ENV = "FLYFUN_SIGNUP_ALLOWED_DOMAINS_FILE"

SIGNUP_REFUSED_HEADER = "X-Signup-Refused"

REASON_IP_LIMIT = "ip_limit"
REASON_DOMAIN_DAY = "domain_day"
REASON_DOMAIN_WEEK = "domain_week"
REASON_DISPOSABLE = "disposable"

_DOMAIN_REASONS = (REASON_DOMAIN_DAY, REASON_DOMAIN_WEEK, REASON_DISPOSABLE)

_MESSAGES = {
    REASON_IP_LIMIT: (
        429,
        "Too many new accounts from this network today. "
        "Please try again tomorrow or contact support.",
    ),
    REASON_DOMAIN_DAY: (
        429,
        "Too many new accounts on this email domain today. "
        "Please try again later or contact support.",
    ),
    REASON_DOMAIN_WEEK: (
        429,
        "Too many new accounts on this email domain this week. "
        "Please contact support.",
    ),
    REASON_DISPOSABLE: (
        400,
        "Disposable email addresses can't be used. "
        "Please sign up with a permanent address.",
    ),
}


# --- domain lists ------------------------------------------------------------


def _read_domain_lines(text: str) -> frozenset[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.add(line)
    return frozenset(out)


@lru_cache(maxsize=None)
def _packaged_list(name: str) -> frozenset[str]:
    text = resources.files("flyfun_common.auth").joinpath("domain_lists", name).read_text(
        encoding="utf-8"
    )
    return _read_domain_lines(text)


def standard_domains() -> frozenset[str]:
    return _packaged_list("standard_email_domains.txt")


def disposable_domains() -> frozenset[str]:
    return _packaged_list("disposable_email_domains.txt")


def allowed_domains() -> frozenset[str]:
    """Admin allowlist (clubs, companies): env var and/or file, read per call.

    Read on each call rather than cached so an edit to the file takes effect
    without a restart.
    """
    domains = set(_read_domain_lines(os.environ.get(ALLOWED_DOMAINS_ENV, "").replace(",", "\n")))
    path = os.environ.get(ALLOWED_DOMAINS_FILE_ENV, "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                domains |= _read_domain_lines(f.read())
        except OSError:
            logger.warning("Signup allowlist file %s unreadable", path)
    return frozenset(domains)


def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].strip().lower() if "@" in (email or "") else ""


def _parents(domain: str) -> list[str]:
    """``a.b.example.com`` -> [a.b.example.com, b.example.com, example.com]."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def is_disposable_domain(domain: str) -> bool:
    lst = disposable_domains()
    return any(d in lst for d in _parents(domain))


def is_allowlisted_domain(domain: str) -> bool:
    lst = allowed_domains()
    return any(d in lst for d in _parents(domain))


def is_standard_domain(domain: str) -> bool:
    """Mainstream provider (exact match) or admin-allowlisted (incl. subdomains)."""
    return domain in standard_domains() or is_allowlisted_domain(domain)


# --- decision ----------------------------------------------------------------


@dataclass
class SignupRefusal:
    """What the app's ``on_signup_refused`` callback receives."""

    reason: str  # one of the REASON_* constants
    provider: str
    email: str
    email_domain: str
    ip: str | None
    # Accounts created in the window that tripped (per IP or per domain).
    created_count: int
    limit: int
    window_hours: int
    # Emails of accounts created in that window (what the limit counted).
    created_emails: list[str] = field(default_factory=list)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _created_since(db: Session, since: datetime, *conditions) -> list[str]:
    rows = (
        db.query(SignupEventRow.email)
        .filter(
            SignupEventRow.outcome == "created",
            SignupEventRow.created_at >= since,
            *conditions,
        )
        .all()
    )
    return [r[0] for r in rows]


def _ip_provider_filter(provider: str):
    if provider == EMAIL_PROVIDER:
        return SignupEventRow.provider == EMAIL_PROVIDER
    return SignupEventRow.provider != EMAIL_PROVIDER


def evaluate_signup(
    db: Session, *, provider: str, email: str, ip: str | None
) -> SignupRefusal | None:
    """Return a ``SignupRefusal`` if creating this account breaks a limit."""
    domain = email_domain(email)
    now = _now()
    is_email = provider == EMAIL_PROVIDER

    def refusal(reason, emails, limit, window):
        return SignupRefusal(
            reason=reason, provider=provider, email=email, email_domain=domain,
            ip=ip, created_count=len(emails), limit=limit,
            window_hours=int(window.total_seconds() // 3600),
            created_emails=emails,
        )

    if is_email and domain and is_disposable_domain(domain) and not is_allowlisted_domain(domain):
        return refusal(REASON_DISPOSABLE, [], 0, DOMAIN_DAY_WINDOW)

    if ip:
        limit = EMAIL_IP_LIMIT if is_email else OAUTH_IP_LIMIT
        emails = _created_since(
            db, now - IP_WINDOW, SignupEventRow.ip == ip, _ip_provider_filter(provider)
        )
        if len(emails) >= limit:
            return refusal(REASON_IP_LIMIT, emails, limit, IP_WINDOW)

    if is_email and domain and not is_standard_domain(domain):
        for reason, limit, window in (
            (REASON_DOMAIN_DAY, DOMAIN_DAY_LIMIT, DOMAIN_DAY_WINDOW),
            (REASON_DOMAIN_WEEK, DOMAIN_WEEK_LIMIT, DOMAIN_WEEK_WINDOW),
        ):
            emails = _created_since(
                db, now - window,
                SignupEventRow.email_domain == domain,
                SignupEventRow.provider == EMAIL_PROVIDER,
            )
            if len(emails) >= limit:
                return refusal(reason, emails, limit, window)
    return None


def _first_refusal_today(db: Session, refusal: SignupRefusal) -> bool:
    """True if no refusal for the same IP (or domain) was logged in 24 h."""
    q = db.query(func.count(SignupEventRow.id)).filter(
        SignupEventRow.outcome == "refused",
        SignupEventRow.created_at >= _now() - ALERT_DEDUP_WINDOW,
    )
    if refusal.reason == REASON_IP_LIMIT:
        q = q.filter(
            SignupEventRow.reason == REASON_IP_LIMIT,
            SignupEventRow.ip == refusal.ip,
        )
    else:
        q = q.filter(
            SignupEventRow.reason.in_(_DOMAIN_REASONS),
            SignupEventRow.email_domain == refusal.email_domain,
        )
    return (q.scalar() or 0) == 0


OnSignupRefused = Callable[[SignupRefusal, Session], None]


def guard_new_account(
    db: Session,
    *,
    provider: str,
    email: str,
    ip: str | None,
    on_signup_refused: OnSignupRefused | None = None,
) -> None:
    """Raise ``HTTPException`` (429, or 400 for a disposable domain) if this
    new account breaks a limit; otherwise return and let the caller create it.

    Call only when about to create a user, never on sign-in.
    """
    if is_dev_mode():
        return
    email = (email or "").strip().lower()
    try:
        with db.begin_nested():
            refusal = evaluate_signup(db, provider=provider, email=email, ip=ip)
            if refusal is None:
                return
            alert = _first_refusal_today(db, refusal)
            db.add(_event(provider, email, ip, "refused", reason=refusal.reason))
    except SQLAlchemyError:
        logger.exception("Signup guard unavailable; allowing signup (fail-open)")
        return

    logger.warning(
        "Signup refused (%s): provider=%s domain=%s ip=%s count=%d",
        refusal.reason, provider, refusal.email_domain, ip, refusal.created_count,
    )
    # get_db rolls back on HTTPException: commit so the refusal row (and the
    # alert de-dup it provides) survives.
    db.commit()
    if alert and on_signup_refused is not None:
        try:
            on_signup_refused(refusal, db)
        except Exception:
            logger.warning("on_signup_refused callback failed", exc_info=True)
    status, detail = _MESSAGES[refusal.reason]
    # The header lets clients tell a signup refusal (show ``detail`` to the
    # user) from other 400/429s on the same routes (expired link, bad code).
    raise HTTPException(
        status_code=status,
        detail=detail,
        headers={SIGNUP_REFUSED_HEADER: refusal.reason},
    )


def _event(provider, email, ip, outcome, *, reason=None, user_id=None) -> SignupEventRow:
    return SignupEventRow(
        created_at=_now(), ip=ip, email=email[:256],
        email_domain=email_domain(email)[:191], provider=provider,
        outcome=outcome, reason=reason, user_id=user_id,
    )


def record_new_account(
    db: Session, *, provider: str, email: str, ip: str | None, user_id: str
) -> None:
    """Log a created account (what the limits count). Never raises."""
    email = (email or "").strip().lower()
    try:
        with db.begin_nested():
            db.add(_event(provider, email, ip, "created", user_id=user_id))
    except SQLAlchemyError:
        logger.exception("Could not record signup event for %s", user_id)


def purge_old_signup_events(db: Session, *, older_than: timedelta = RETENTION) -> int:
    """Delete signup events older than ``older_than``. Apps call this from
    their retention loop (flyfun-common does not schedule)."""
    n = (
        db.query(SignupEventRow)
        .filter(SignupEventRow.created_at < _now() - older_than)
        .delete(synchronize_session=False)
    )
    db.flush()
    return n


# --- admin digest ------------------------------------------------------------

# A 10-digit Unix timestamp (2001-2286), or a probing word not inside a longer
# word ("test1", "probe-x" match; "contest", "grace" don't).
_SCRIPTED_RE = re.compile(
    r"(?<!\d)1\d{9}(?!\d)|(?<![a-z])(probe|idor|race|test)(?![a-z])"
)


def looks_scripted(email: str, display_name: str = "") -> bool:
    local = (email or "").split("@", 1)[0].lower()
    name = (display_name or "").lower()
    return bool(_SCRIPTED_RE.search(local) or (name != (email or "").lower() and _SCRIPTED_RE.search(name)))


@dataclass
class SignupGroup:
    key: str  # an IP or an email domain
    created: list[str] = field(default_factory=list)  # emails
    refused: list[str] = field(default_factory=list)  # emails


@dataclass
class SignupActivity:
    """New accounts in a window, grouped for the admin digest."""

    by_ip: list[SignupGroup] = field(default_factory=list)  # IPs with 2+ attempts
    by_domain: list[SignupGroup] = field(default_factory=list)  # non-standard domains
    scripted: list[str] = field(default_factory=list)  # emails of new users
    refused_count: int = 0


def signup_activity(db: Session, since: datetime, until: datetime) -> SignupActivity:
    """Group the window's signup events by IP (2+ attempts) and by
    non-standard domain, and flag new users whose name looks scripted."""
    rows = (
        db.query(SignupEventRow)
        .filter(SignupEventRow.created_at >= since, SignupEventRow.created_at <= until)
        .order_by(SignupEventRow.created_at)
        .all()
    )
    by_ip: dict[str, SignupGroup] = {}
    by_domain: dict[str, SignupGroup] = {}
    refused = 0
    for r in rows:
        bucket = "created" if r.outcome == "created" else "refused"
        refused += bucket == "refused"
        if r.ip:
            getattr(by_ip.setdefault(r.ip, SignupGroup(r.ip)), bucket).append(r.email)
        if r.email_domain and not is_standard_domain(r.email_domain):
            g = by_domain.setdefault(r.email_domain, SignupGroup(r.email_domain))
            getattr(g, bucket).append(r.email)

    def ordered(groups):
        return sorted(groups, key=lambda g: (-(len(g.created) + len(g.refused)), g.key))

    users = (
        db.query(UserRow.email, UserRow.display_name)
        .filter(UserRow.created_at >= since, UserRow.created_at <= until)
        .all()
    )
    return SignupActivity(
        by_ip=ordered(g for g in by_ip.values() if len(g.created) + len(g.refused) >= 2),
        by_domain=ordered(by_domain.values()),
        scripted=[e for e, n in users if looks_scripted(e, n)],
        refused_count=refused,
    )
