"""SQLite persistence. One connection per transaction, safe across reruns."""

from __future__ import annotations

import os
import secrets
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
    """The database, plus two files beside it that protect its audit log.

    `<db>.key` keys the hash chain (or set SAFEAGENT_AUDIT_KEY to keep the key
    elsewhere). `<db>.head` records the newest event. Both are created only for a
    brand-new database. If they later go missing, the log reads as broken.
    """

    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            raise ValueError("Store needs a file so that state survives reruns")
        self._path = str(path)
        self.key_file = Path(f"{self._path}.key")
        self.head_file = Path(f"{self._path}.head")
        self._key = os.environ.get("SAFEAGENT_AUDIT_KEY", "").encode()
        with self.transaction() as conn:
            new = conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is None
            conn.key = self._key = self._key or self._file_key(create=new)
            conn.execute(_ACTIONS)
            conn.execute(audit.SCHEMA)
            if new and not self.head_file.exists():
                self.head_file.write_text(audit.head_record(self._key, 0, "-"), encoding="ascii")

    def _file_key(self, create: bool) -> bytes:
        if create:
            try:
                with self.key_file.open("x", encoding="ascii") as file:
                    file.write(secrets.token_hex(32))
            except FileExistsError:
                pass
        try:
            return self.key_file.read_text(encoding="ascii").encode()
        except FileNotFoundError:
            # A lost key is not replaced on disk: nothing old will verify.
            return secrets.token_bytes(32)

    def _connect(self) -> audit.Connection:
        conn = sqlite3.connect(
            self._path, timeout=10, isolation_level=None, factory=audit.Connection
        )
        conn.row_factory = sqlite3.Row
        conn.key, conn.head = self._key, self.head_file
        return conn

    @contextmanager
    def transaction(self) -> Iterator[audit.Connection]:
        """Exclusive writer: commits on success, rolls back on any error."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            if conn.appended:
                # Head first: if it cannot be written, nothing is committed.
                audit.write_head(conn)
            conn.execute("COMMIT")
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()
