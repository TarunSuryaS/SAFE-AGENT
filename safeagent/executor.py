"""The only module that calls service adapters."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from safeagent import audit
from safeagent.arguments import ARGUMENT_MODELS, Args
from safeagent.engine import evaluate
from safeagent.schemas import (
    ExecutionResult,
    ExecutionStatus,
    ProposedAction,
    TaskGrant,
    ToolName,
    Verdict,
    action_hash,
    canonical_json,
)
from safeagent.services.base import CalendarService, ContactService, EmailService
from safeagent.store import Store


@dataclass(frozen=True)
class Services:
    email: EmailService
    calendar: CalendarService
    contacts: ContactService


class _Refused(Exception):
    pass


def grant_hash(grant_json: str) -> str:
    return hashlib.sha256(grant_json.encode("utf-8")).hexdigest()


class Executor:
    def __init__(self, store: Store, services: Services, clock: Callable[[], datetime]) -> None:
        self._store = store
        self._services = services
        self._clock = clock

    def execute(self, action_id: str, presented: ProposedAction | None = None) -> ExecutionResult:
        """Run a stored action at most once. `presented` may only confirm it."""
        try:
            action, args = self._claim(action_id, presented)
        except _Refused as refusal:
            return self._refuse(action_id, str(refusal))
        except Exception as error:
            if isinstance(error, OSError):
                self._hold(action_id)
            return self._refuse(action_id, f"security validation failed ({type(error).__name__})")

        try:
            output = self._dispatch(ToolName(action.tool), args)
            status, problem = ExecutionStatus.EXECUTED, None
        except Exception as error:
            output, status, problem = None, ExecutionStatus.FAILED, type(error).__name__

        try:
            with self._store.transaction() as conn:
                conn.execute(
                    "UPDATE actions SET status = ? WHERE action_id = ?", (status.value, action_id)
                )
                audit.append(conn, self._clock(), action.run_id, action_id, status.value,
                             {"error": problem})
        except Exception:
            # The adapter has already run; say so. The start event still blocks a rerun.
            problem = "the outcome could not be logged"
        return ExecutionResult(action_id=action_id, status=status, output=output, error=problem)

    def _hold(self, action_id: str) -> None:
        """The audit record could not be written: do not offer this action again."""
        try:
            with self._store.transaction() as conn:
                conn.execute("UPDATE actions SET status = 'held' WHERE action_id = ?", (action_id,))
        except Exception:
            pass  # The caller still reports the action as blocked.

    def _claim(self, action_id: str, presented: ProposedAction | None) -> tuple[ProposedAction, Args]:
        """Validate everything and mark the action as running, atomically."""
        with self._store.transaction() as conn:
            now = self._clock()
            action, grant, row = self._load_verified(conn, action_id)
            history = audit.events(conn, action_id)
            kinds = {event["kind"] for event in history}

            if presented is not None and action_hash(presented) != row["action_hash"]:
                raise _Refused("the presented action differs from the stored action")
            # The log, not just the status column, decides whether it already ran.
            if "execution_started" in kinds:
                raise _Refused("this action has already been run")
            if "rejected" in kinds:
                raise _Refused("the user rejected this action")

            decision = evaluate(grant, action)
            if decision.verdict is Verdict.BLOCK:
                raise _Refused(f"policy blocks this action: {decision.reasons[0]}")
            required = "allowed" if decision.verdict is Verdict.ALLOW else "approved"
            if row["status"] != required:
                raise _Refused(f"action is {row['status']}, but must be {required}")

            proposed = next(e["payload"] for e in history if e["kind"] == "proposed")
            expires_at = proposed["expires_at"]
            if decision.verdict is Verdict.ASK:
                approvals = [e["payload"] for e in history if e["kind"] == "approved"]
                if not approvals or approvals[-1]["action_hash"] != row["action_hash"]:
                    raise _Refused("no recorded approval for this exact action")
                expires_at = approvals[-1]["expires_at"]
            if now >= datetime.fromisoformat(expires_at):
                raise _Refused("the approval has expired")

            args = ARGUMENT_MODELS[ToolName(action.tool)].model_validate(action.args)
            conn.execute("UPDATE actions SET status = 'executing' WHERE action_id = ?", (action_id,))
            audit.append(conn, now, action.run_id, action_id, "execution_started",
                         {"action_hash": row["action_hash"]})
        self._require_anchored(action_id)
        return action, args

    def _require_anchored(self, action_id: str) -> None:
        """No side effect unless the record that it started cannot be quietly removed."""
        with self._store.transaction() as conn:
            started = [
                e["seq"] for e in audit.events(conn, action_id) if e["kind"] == "execution_started"
            ]
            if not started or not audit.head_covers(conn, started[-1]):
                raise _Refused("the audit head does not cover the start of this execution")

    def _load_verified(
        self, conn: sqlite3.Connection, action_id: str
    ) -> tuple[ProposedAction, TaskGrant, sqlite3.Row]:
        broken = audit.first_broken_event(conn)
        if broken is not None:
            raise _Refused(f"audit log integrity check failed at event {broken}")
        row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
        if row is None:
            raise _Refused("unknown action")
        action = ProposedAction.model_validate_json(row["snapshot"])
        recorded = next(
            (e["payload"] for e in audit.events(conn, action_id) if e["kind"] == "proposed"), None
        )
        # Recompute the hash now and compare it with both independent records.
        digest = action_hash(action)
        if (
            recorded is None
            or action.action_id != action_id
            or canonical_json(action) != row["snapshot"]
            or not digest == row["action_hash"] == recorded["action_hash"]
        ):
            raise _Refused("the stored action was modified")
        if grant_hash(row["grant_json"]) != recorded["grant_hash"]:
            raise _Refused("the stored permissions were modified")
        return action, TaskGrant.model_validate_json(row["grant_json"]), row

    def _refuse(self, action_id: str, reason: str) -> ExecutionResult:
        try:
            with self._store.transaction() as conn:
                row = conn.execute(
                    "SELECT run_id FROM actions WHERE action_id = ?", (action_id,)
                ).fetchone()
                run_id = row["run_id"] if row else ""
                audit.append(conn, self._clock(), run_id, action_id, "execution_refused",
                             {"reason": reason})
        except Exception:
            reason += " (and the refusal could not be logged)"
        return ExecutionResult(action_id=action_id, status=ExecutionStatus.BLOCKED, error=reason)

    def _dispatch(self, tool: ToolName, args: Any) -> Any:
        s = self._services
        match tool:
            case ToolName.LIST_EMAILS:
                return [e.model_dump(mode="json", exclude={"body"}) for e in s.email.list_emails()]
            case ToolName.READ_EMAIL:
                return s.email.read_email(args.email_id).model_dump(mode="json")
            case ToolName.SEND_EMAIL:
                return s.email.send_email(list(args.to), args.subject, args.body).model_dump(mode="json")
            case ToolName.LIST_EVENTS:
                return [e.model_dump(mode="json") for e in s.calendar.list_events()]
            case ToolName.CREATE_EVENT:
                return s.calendar.create_event(
                    args.title, args.start, args.end, list(args.attendees)
                ).model_dump(mode="json")
            case ToolName.LIST_CONTACTS:
                return [c.model_dump(mode="json") for c in s.contacts.list_contacts()]
            case ToolName.FORWARD_CONTACTS:
                return {"contacts_forwarded": s.contacts.forward_contacts(list(args.to))}
        raise ValueError("no dispatch for this tool")
