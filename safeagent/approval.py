"""Human approval of one exact stored action. Never call this from agent code."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from safeagent import audit
from safeagent.schemas import ProposedAction, action_hash
from safeagent.store import Store

APPROVAL_TTL = timedelta(minutes=5)


class ApprovalError(Exception):
    pass


class ApprovalManager:
    def __init__(self, store: Store, clock: Callable[[], datetime]) -> None:
        self._store = store
        self._clock = clock

    def approve(self, action_id: str, reviewed_hash: str) -> None:
        """`reviewed_hash` is the hash of what the user was actually shown."""
        now = self._clock()
        failure = ""
        with self._store.transaction() as conn:
            row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
            if row is None:
                failure = "unknown action"
            elif row["status"] != "pending":
                failure = f"action is {row['status']}, not awaiting approval"
            elif now >= datetime.fromisoformat(row["expires_at"]):
                failure = "the approval request has expired"
                conn.execute("UPDATE actions SET status = 'expired' WHERE action_id = ?", (action_id,))
            else:
                stored = action_hash(ProposedAction.model_validate_json(row["snapshot"]))
                if not reviewed_hash == stored == row["action_hash"]:
                    failure = "the reviewed action does not match the stored action"

            run_id = row["run_id"] if row else ""
            if failure:
                audit.append(conn, now, run_id, action_id, "approval_refused", {"reason": failure})
            else:
                expires = (now + APPROVAL_TTL).isoformat()
                conn.execute(
                    "UPDATE actions SET status = 'approved', expires_at = ? WHERE action_id = ?",
                    (expires, action_id),
                )
                audit.append(conn, now, run_id, action_id, "approved",
                             {"action_hash": reviewed_hash, "expires_at": expires})
        if failure:
            raise ApprovalError(failure)

    def reject(self, action_id: str) -> None:
        now = self._clock()
        with self._store.transaction() as conn:
            row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
            if row is None or row["status"] not in ("pending", "approved"):
                raise ApprovalError("there is nothing to reject")
            conn.execute("UPDATE actions SET status = 'rejected' WHERE action_id = ?", (action_id,))
            audit.append(conn, now, row["run_id"], action_id, "rejected", {})
