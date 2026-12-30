"""Single-use ids for short-lived signed codes, kept in this process's memory.

A short-lived code (an app ticket, a sign-in exchange code) carries a random
``jti``. ``UsedIds.consume`` records it the first time it is spent and refuses
it after that, until the code would have expired anyway. Nothing is stored in
the database: no table, no migration.

Memory is per process, so it only holds if one process answers for a code.
Exchange codes therefore also carry ``PROCESS_INSTANCE``, a random id drawn
when this module is first imported: ``/auth/exchange`` accepts only codes this
same process minted. Two servers that share ``JWT_SECRET``, or a restarted
one, refuse each other's codes, and the app signs in again. A server that runs
several worker processes behind one address would refuse most codes, so it
needs a shared store (a table with ``jti`` as primary key and ``expires_at``)
before it adds workers.
"""

from __future__ import annotations

import secrets
import threading
import time

# Random per process: codes minted by another process (or before a restart)
# carry a different value.
PROCESS_INSTANCE = secrets.token_hex(8)


class UsedIds:
    """Ids already spent, kept until the code they belong to would expire."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: dict[str, float] = {}

    def consume(self, jti: str, expires_at: float) -> bool:
        """Mark ``jti`` used. False if it already was, or is empty."""
        if not jti:
            return False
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
