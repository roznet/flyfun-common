"""Refuse cross-origin state changes made with the session cookie.

The ``flyfun_auth`` cookie is scoped to the parent domain (``.flyfun.aero``)
and ``SameSite=Lax``, so a page on any sibling subdomain is "same-site" and
the browser attaches the cookie to its form posts and ``fetch`` calls. This
middleware closes that: an unsafe request (POST, PUT, PATCH, DELETE) that
carries the cookie must come from the app's own origin or an allowed one.

* Judged by ``Origin``, or the origin of ``Referer`` when ``Origin`` is
  absent. With neither header (not a browser), the request passes.
* Only HTTP requests are checked, not websockets. The scheme is not
  compared (TLS usually ends at the proxy), only the host.
* A page on a sibling subdomain that legitimately posts with the cookie
  needs its origin in ``allowed_origins`` / ``ALLOWED_ORIGINS``; roll out
  with ``report_only=True`` first.
* Requests without the cookie are not checked: Bearer clients (native apps,
  MCP, ``ff_`` tokens), webhooks and server-to-server OAuth calls.
* The app's own origin is the request's ``Host`` (as the browser sent it)
  and ``PUBLIC_BASE_URL``; add others with ``allowed_origins`` or the
  ``ALLOWED_ORIGINS`` environment variable (comma-separated).

    app.add_middleware(OriginCheckMiddleware)
    app.add_middleware(OriginCheckMiddleware, report_only=True)  # log, don't block
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable
from urllib.parse import urlparse

from starlette.types import ASGIApp, Receive, Scope, Send

from flyfun_common.auth.config import COOKIE_NAME, get_public_base_url

logger = logging.getLogger(__name__)

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _origin_of(url: str) -> str | None:
    """``scheme://host[:port]`` lower-cased, or None if ``url`` has none."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _env_origins() -> list[str]:
    raw = os.environ.get("ALLOWED_ORIGINS", "")
    return [o.strip() for o in raw.split(",") if o.strip()]


class OriginCheckMiddleware:
    """403 on cookie-authenticated unsafe requests from a foreign origin.

    ``allowed_origins``: extra origins (``https://host[:port]``) allowed to
    send cookie-authenticated unsafe requests, on top of the app's own.
    ``exempt_paths``: path prefixes never checked.
    ``report_only``: log what would be refused, refuse nothing (rollout).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_origins: Iterable[str] = (),
        exempt_paths: Iterable[str] = (),
        report_only: bool = False,
    ) -> None:
        self.app = app
        self.exempt_paths = tuple(exempt_paths)
        self.report_only = report_only
        origins = {o for o in (_origin_of(x) for x in (*allowed_origins, *_env_origins())) if o}
        base = get_public_base_url()
        if base:
            origins.add(_origin_of(base))
        self.allowed_origins = frozenset(origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"].upper() not in UNSAFE_METHODS:
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if any(
            path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/")
            for p in self.exempt_paths
        ):
            await self.app(scope, receive, send)
            return

        headers = _headers(scope)
        if not _has_session_cookie(headers.get("cookie", "")):
            await self.app(scope, receive, send)
            return

        origin_header = headers.get("origin")
        if origin_header is not None:
            source = origin_header.strip()
            # "null" (sandboxed frame, opaque redirect) is never ours.
            origin = None if source.lower() == "null" else _origin_of(source)
        elif headers.get("referer"):
            source = headers["referer"]
            origin = _origin_of(source)
        else:
            await self.app(scope, receive, send)  # not a browser request
            return

        if origin is not None and self._is_allowed(origin, headers.get("host", "")):
            await self.app(scope, receive, send)
            return

        logger.warning(
            "%s cross-origin %s %s from %r",
            "Would refuse" if self.report_only else "Refused",
            scope["method"], path, source[:200],
        )
        if self.report_only:
            await self.app(scope, receive, send)
            return
        body = json.dumps({"detail": "Cross-origin request refused"}).encode()
        await send({
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    def _is_allowed(self, origin: str, host: str) -> bool:
        if origin in self.allowed_origins:
            return True
        # Same origin: the browser's Origin host equals the Host it addressed.
        # The scheme is not compared, since TLS usually ends at the proxy.
        return bool(host) and urlparse(origin).netloc == host.strip().lower()


def _headers(scope: Scope) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in scope.get("headers", []):
        name = key.decode("latin-1").lower()
        text = value.decode("latin-1")
        out[name] = f"{out[name]}; {text}" if name == "cookie" and name in out else text
    return out


def _has_session_cookie(cookie_header: str) -> bool:
    for chunk in cookie_header.split(";"):
        name, _, value = chunk.strip().partition("=")
        if name == COOKIE_NAME and value:
            return True
    return False
