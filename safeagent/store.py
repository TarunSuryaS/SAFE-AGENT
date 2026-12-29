"""SQLite persistence. One connection per transaction, safe across reruns."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from safeagent import audit

_ACTIONS = """
CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, snapshot TEXT NOT NULL,
    action_hash TEXT NOT NULL, grant_json TEXT NOT NULL, decision TEXT NOT NULL,
    status TEXT NOT NULL, expires_at TEXT NOT NULL, dedupe_key TEXT UNIQUE
)
"""


class Store:
    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            raise ValueError("Store needs a file so that state survives reruns")
        self._path = str(path)
        with self.transaction() as conn:
            conn.execute(_ACTIONS)
            conn.execute(audit.SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Exclusive writer: commits on success, rolls back on any error."""
        conn = sqlite3.connect(self._path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()
