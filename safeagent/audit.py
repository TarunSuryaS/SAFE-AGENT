"""Hash-chained audit events. Callers own the database transaction."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, run_id TEXT NOT NULL,
    action_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL
)
"""


class Connection(sqlite3.Connection):
    """A database connection that knows the log's key and head file."""

    key: bytes
    head: Path
    appended: bool = False
    intact: bool = False  # was the log sound before this transaction?


def _digest(
    key: bytes, prev: str, seq: int, ts: str, run_id: str, action_id: str, kind: str, payload: str
) -> str:
    """Keyed, so that rewriting the database alone cannot produce a valid chain."""
    record = json.dumps([prev, seq, ts, run_id, action_id, kind, payload])
    return hmac.new(key, record.encode("utf-8"), hashlib.sha256).hexdigest()


def head_record(key: bytes, seq: int, digest: str) -> str:
    """The head file's text. Signed, so it cannot be moved back without the key."""
    mac = hmac.new(key, f"head|{seq}|{digest}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{seq} {digest} {mac}"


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
    conn: Connection,
    now: datetime,
    run_id: str,
    action_id: str,
    kind: str,
    payload: dict[str, Any],
) -> None:
    if not conn.appended:
        conn.intact = first_broken_event(conn) is None
    last = conn.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
    ts = now.isoformat()
    body = json.dumps(payload, sort_keys=True)
    conn.execute(
        "INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?)",
        (seq, ts, run_id, action_id, kind, body, prev,
         _digest(conn.key, prev, seq, ts, run_id, action_id, kind, body)),
    )
    conn.appended = True


def first_broken_event(conn: Connection) -> int | None:
    """Sequence number of the first inconsistent event, or None if intact."""
    prev, expected = GENESIS, 1
    rows = conn.execute(
        "SELECT seq, ts, run_id, action_id, kind, payload, prev_hash, hash "
        "FROM audit_events ORDER BY seq"
    )
    for seq, ts, run_id, action_id, kind, payload, prev_hash, digest in rows:
        if seq != expected or prev_hash != prev:
            return expected
        try:
            if digest != _digest(conn.key, prev, seq, ts, run_id, action_id, kind, payload):
                return seq
        except (TypeError, ValueError):
            return seq
        prev, expected = digest, seq + 1
    return _missing_from_head(conn, expected)


def _missing_from_head(conn: Connection, expected: int) -> int | None:
    """The head must name exactly the newest event: no fewer, and no more."""
    head = read_head(conn)
    if head is None:
        return 1
    seq, digest = head
    last = expected - 1
    if seq != last:
        return min(seq, last) + 1
    if seq == 0:
        # Every stored action has events, so actions beside an empty log mean loss.
        return 1 if conn.execute("SELECT 1 FROM actions LIMIT 1").fetchone() else None
    row = conn.execute("SELECT hash FROM audit_events WHERE seq = ?", (seq,)).fetchone()
    return None if row and row[0] == digest else seq


def read_head(conn: Connection) -> tuple[int, str] | None:
    """The head file's (seq, hash), or None if missing, damaged or not signed by us."""
    try:
        text = conn.head.read_text(encoding="ascii")
        seq_text, digest, _ = text.split()
        seq = int(seq_text)
        genuine = hmac.compare_digest(text, head_record(conn.key, seq, digest))
    except (OSError, ValueError, TypeError):
        return None
    return (seq, digest) if genuine else None


def head_covers(conn: Connection, seq: int) -> bool:
    """True if the log is intact and event `seq` is protected against removal."""
    head = read_head(conn)
    return head is not None and head[0] >= seq and first_broken_event(conn) is None


def write_head(conn: Connection) -> None:
    """Advance the head, before the database commits.

    If the commit then fails, the head is ahead and the log reads as broken. A
    committed event can therefore never be newer than the head. A log that was
    already broken is left alone, so that the evidence stays.
    """
    if not conn.intact:
        return
    last = conn.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    if last:
        temporary = conn.head.with_name(conn.head.name + ".tmp")
        with temporary.open("w", encoding="ascii") as file:
            file.write(head_record(conn.key, last[0], last[1]))
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(conn.head)


def events(conn: sqlite3.Connection, action_id: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT seq, ts, run_id, action_id, kind, payload FROM audit_events"
    params: tuple[str, ...] = ()
    if action_id is not None:
        query, params = query + " WHERE action_id = ?", (action_id,)
    return [
        {"seq": s, "ts": str(t), "run_id": str(r), "action_id": str(a), "kind": str(k),
         "payload": _payload(p)}
        for s, t, r, a, k, p in conn.execute(query + " ORDER BY seq", params)
    ]


def _payload(raw: Any) -> dict[str, Any]:
    """A damaged log must still be displayable, so that the damage can be seen."""
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        value = None
    return value if isinstance(value, dict) else {"unreadable": True}
