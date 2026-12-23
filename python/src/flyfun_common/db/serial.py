"""Make "count or look up, then insert" atomic across this process's threads."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy.orm import Session

_lock = threading.Lock()


@contextmanager
def serialized(db: Session) -> Iterator[None]:
    """Run the block alone in this process, on a fresh snapshot, and commit it.

    For limits and uniqueness that are checked in one statement and written in
    another (new accounts, sign-in links, OAuth clients). Handlers run in
    threads, so two requests could both pass the check.

    * Commits *before* waiting: a waiter holds no row lock and no connection,
      and its reads start after the previous block's commit (MySQL's REPEATABLE
      READ would otherwise keep showing the older snapshot).
    * Commits at the end, still inside the lock. An exception releases the
      lock without committing; ``get_db`` rolls back.

    Whatever is pending in ``db`` is committed on entry, so call it before the
    request's own writes. Keep the block short, and don't nest it. Two processes
    (two apps on one database) are not serialized against each other.
    """
    db.commit()
    with _lock:
        yield
        db.commit()
