"""Hash-chained audit events. Callers own the database transaction."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from typing import Any

GENESIS = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, run_id TEXT NOT NULL,
    action_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL
)
"""


def _digest(prev: str, seq: int, ts: str, run_id: str, action_id: str, kind: str, payload: str) -> str:
    record = json.dumps([prev, seq, ts, run_id, action_id, kind, payload])
    return hashlib.sha256(record.encode("utf-8")).hexdigest()


def redact(value: Any, key: str = "") -> Any:
    """Keep message bodies and long strings out of the log, but identifiable."""
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value]
    if isinstance(value, str) and (key == "body" or len(value) > 200):
        digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
        return {"redacted_chars": len(value), "sha256": digest}
    return value


def append(
    conn: sqlite3.Connection,
    now: datetime,
    run_id: str,
    action_id: str,
    kind: str,
    payload: dict[str, Any],
) -> None:
    last = conn.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
    ts = now.isoformat()
    body = json.dumps(payload, sort_keys=True)
    conn.execute(
        "INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?)",
        (seq, ts, run_id, action_id, kind, body, prev,
         _digest(prev, seq, ts, run_id, action_id, kind, body)),
    )


def first_broken_event(conn: sqlite3.Connection) -> int | None:
    """Sequence number of the first inconsistent event, or None if intact."""
    prev, expected = GENESIS, 1
    rows = conn.execute(
        "SELECT seq, ts, run_id, action_id, kind, payload, prev_hash, hash "
        "FROM audit_events ORDER BY seq"
    )
    for seq, ts, run_id, action_id, kind, payload, prev_hash, digest in rows:
        if seq != expected or prev_hash != prev:
            return expected
        if digest != _digest(prev, seq, ts, run_id, action_id, kind, payload):
            return seq
        prev, expected = digest, seq + 1
    return None


def events(conn: sqlite3.Connection, action_id: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT seq, ts, run_id, action_id, kind, payload FROM audit_events"
    params: tuple[str, ...] = ()
    if action_id is not None:
        query, params = query + " WHERE action_id = ?", (action_id,)
    return [
        {"seq": s, "ts": t, "run_id": r, "action_id": a, "kind": k, "payload": json.loads(p)}
        for s, t, r, a, k, p in conn.execute(query + " ORDER BY seq", params)
    ]
