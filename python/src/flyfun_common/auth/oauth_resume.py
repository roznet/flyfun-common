"""Resume an OAuth authorize request after sign-in (``oauth_next``).

``/oauth/authorize`` reached without a session stores where to come back to,
then sends the user to the login page; the sign-in callback sends them back.
The stored value is only the same-origin path and query, and it expires: a
request the user abandoned must not take over a later, unrelated sign-in.
"""

from __future__ import annotations

import time
from urllib.parse import urlparse

SESSION_KEY = "oauth_next"
# Long enough to pick a provider and finish a Google/Apple sign-in. (The
# magic-link path does not resume an authorize request.)
OAUTH_NEXT_TTL_SECONDS = 15 * 60


def _authorize_path(url: str) -> str | None:
    """``/oauth/...?query`` from an absolute or relative URL, else None."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    path = parsed.path
    if not path.startswith("/oauth/") or path.startswith("//") or "\\" in path:
        return None
    return path + (f"?{parsed.query}" if parsed.query else "")


def stash_oauth_next(session, url: str) -> None:
    """Remember the authorize request ``url`` (path and query only)."""
    target = _authorize_path(url)
    if target is None:
        session.pop(SESSION_KEY, None)
        return
    session[SESSION_KEY] = {"url": target, "at": int(time.time())}


def peek_oauth_next(session) -> str | None:
    """The stored authorize path if it is still fresh; drops a stale one."""
    value = session.get(SESSION_KEY)
    if value is None:
        return None
    if not isinstance(value, dict):  # pre-expiry format: treat as stale
        session.pop(SESSION_KEY, None)
        return None
    url, at = value.get("url"), value.get("at")
    if (
        not isinstance(url, str)
        or not isinstance(at, int)
        or not 0 <= time.time() - at <= OAUTH_NEXT_TTL_SECONDS
        or _authorize_path(url) != url
    ):
        session.pop(SESSION_KEY, None)
        return None
    return url


def pop_oauth_next(session) -> str | None:
    """The stored authorize path if fresh, removing it either way."""
    url = peek_oauth_next(session)
    session.pop(SESSION_KEY, None)
    return url


def clear_oauth_next(session) -> None:
    session.pop(SESSION_KEY, None)
