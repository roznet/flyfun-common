"""Trusted client IP of a request, for rate limits and signup limits."""

from __future__ import annotations

from fastapi import Request


def client_ip(request: Request) -> str | None:
    """Best-effort trusted client IP for rate limiting.

    The leftmost ``X-Forwarded-For`` entry is client-supplied and therefore
    spoofable (our edge proxy appends, it does not replace). Prefer
    ``X-Real-IP`` (Caddy sets it to the real peer via
    ``header_up X-Real-IP {remote_host}``); otherwise take the *rightmost*
    XFF token (the one our own proxy appended), matching the weather app's
    ``security._client_ip``.
    """
    real_ip = request.headers.get("x-real-ip")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[-1].strip() or None
    if request.client:
        return request.client.host
    return None
