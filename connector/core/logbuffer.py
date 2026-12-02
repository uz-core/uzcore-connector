"""In-memory tail of recent log records, for the admin UI.

The service logs to stderr/journald as before; this keeps the last N records in
a ring buffer as well, so an operator onboarding a connector can see why a
collect failed without SSH-ing to the host and running journalctl.

Bounded by construction (`collections.deque(maxlen=...)`): a long-running
service must not accumulate its own logs in memory.

Records are stored already-formatted. Nothing here tries to scrub secrets --
that is handled upstream, where it belongs: `Config.__repr__` masks credentials,
and adapters never log them. What this file must not do is widen the exposure,
so it captures only the `connector.*` logger tree and never the root logger,
which could pick up third-party libraries logging request bodies.
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from typing import Any, Dict, List

DEFAULT_CAPACITY = 500


class RingBufferHandler(logging.Handler):
    def __init__(self, capacity: int = DEFAULT_CAPACITY):
        super().__init__()
        self._records: deque = deque(maxlen=capacity)
        self._lock_ = threading.Lock()
        self._seq = 0

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = self.format(record)
        except Exception:                       # noqa: BLE001 - logging must never raise
            return
        with self._lock_:
            self._seq += 1
            self._records.append({
                "seq": self._seq,
                "at": record.created,
                "level": record.levelname,
                "logger": record.name,
                "message": message,
            })

    def tail(self, limit: int = 200, after: int = 0) -> List[Dict[str, Any]]:
        """Most recent records, oldest first. `after` lets the UI poll for only
        what it has not seen, so refreshing does not re-render the whole pane."""
        with self._lock_:
            rows = [r for r in self._records if r["seq"] > after]
        return rows[-limit:]


_installed: RingBufferHandler | None = None


def install(capacity: int = DEFAULT_CAPACITY, level: int = logging.INFO) -> RingBufferHandler:
    """Attach the buffer to the `connector` logger tree. Idempotent."""
    global _installed
    if _installed is not None:
        return _installed
    handler = RingBufferHandler(capacity)
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(message)s"))
    tree = logging.getLogger(__name__)
    # The logger filters before the handler ever sees a record, so attaching an
    # INFO handler to a tree that inherits root's WARNING silently captures
    # nothing. Lower the tree only if it is currently stricter -- never raise it,
    # or this would undo `-v`.
    if tree.getEffectiveLevel() > level:
        tree.setLevel(level)
    tree.addHandler(handler)
    _installed = handler
    return handler


def buffer() -> RingBufferHandler | None:
    return _installed
