"""The security gateway: the single way an action reaches a service."""

from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

from safeagent import audit
from safeagent.approval import APPROVAL_TTL, ApprovalError, ApprovalManager
from safeagent.arguments import ARGUMENT_MODELS
from safeagent.engine import WRITE_RISK, evaluate
from safeagent.executor import Executor, Services, grant_hash
from safeagent.permissions import redact_request
from safeagent.schemas import (
    ExecutionResult,
    InputFinding,
    ProposedAction,
    Risk,
    SecurityDecision,
    TaskGrant,
    ToolName,
    Verdict,
    canonical_json,
    utcnow,
)
from safeagent.store import Store

AGENT_EVENTS = frozenset(
    {"agent_selected", "agent_fallback", "agent_stopped", "model_response_rejected"}
)
_STATUS = {Verdict.ALLOW: "allowed", Verdict.ASK: "pending", Verdict.BLOCK: "blocked"}


def _identity(action: ProposedAction) -> str:
    """The same effect spelled differently must give the same text."""
    try:
        model = ARGUMENT_MODELS[ToolName(action.tool)]
        args = model.model_validate(action.args).model_dump()
        for key in ("to", "attendees"):
            if key in args:
                args[key] = sorted({address.lower() for address in args[key]})
        for key in ("start", "end"):
            if key in args:
                args[key] = datetime.fromisoformat(args[key]).isoformat()
    except ValueError:
        args = action.args
    return json.dumps([action.run_id, action.tool, args], sort_keys=True)


class SecurityGateway:
    def __init__(
        self, store: Store, services: Services, clock: Callable[[], datetime] = utcnow
    ) -> None:
        self._store = store
        self._clock = clock
        self._approvals = ApprovalManager(store, clock)
        self._executor = Executor(store, services, clock)

    def submit(
        self,
        grant: TaskGrant,
        action: ProposedAction,
        flagged_sources: frozenset[str] = frozenset(),
    ) -> SecurityDecision:
        """Record and decide a proposal. Nothing is executed here."""
        try:
            return self._submit(grant, action, flagged_sources)
        except Exception as error:
            return self._reject_proposal(action, f"could not record it ({type(error).__name__})")

    def approve(self, action_id: str, reviewed_hash: str) -> None:
        self._approvals.approve(action_id, reviewed_hash)

    def reject(self, action_id: str) -> None:
        self._approvals.reject(action_id)

    def revoke_run(self, run_id: str) -> list[str]:
        """Reject everything a task still has pending or approved but not run.

        Used when the user changes the task or its confirmed recipients: earlier
        approvals belong to the earlier permissions and must not survive.
        """
        with self._store.transaction() as conn:
            waiting = [row["action_id"] for row in conn.execute(
                "SELECT action_id FROM actions WHERE run_id = ? "
                "AND status IN ('pending', 'approved')", (run_id,)
            )]
        revoked = []
        for action_id in waiting:
            with contextlib.suppress(ApprovalError):  # it changed state meanwhile
                self.reject(action_id)
                revoked.append(action_id)
        return revoked

    def execute(self, action_id: str, presented: ProposedAction | None = None) -> ExecutionResult:
        return self._executor.execute(action_id, presented)

    def record_finding(self, run_id: str, action_id: str, finding: InputFinding) -> None:
        with self._store.transaction() as conn:
            audit.append(conn, self._clock(), run_id, action_id, "input_flagged", {
                "source_id": finding.source_id,
                "rules": list(finding.rules),
                "excerpts": list(finding.excerpts),
            })

    def record_agent_event(self, run_id: str, kind: str, detail: dict[str, str]) -> None:
        """Which agent ran, and why it stopped or was replaced. Never a verdict."""
        if kind not in AGENT_EVENTS:
            raise ValueError("not an agent event")
        with self._store.transaction() as conn:
            audit.append(conn, self._clock(), run_id, "", kind,
                         {str(k): str(v)[:100] for k, v in detail.items()})

    def record_simulation(self, action: ProposedAction, outcome: str) -> None:
        """Log an unprotected red-team attempt, clearly marked as such."""
        with self._store.transaction() as conn:
            audit.append(conn, self._clock(), action.run_id, action.action_id,
                         "unprotected_simulation", {
                             "tool": action.tool,
                             "args": audit.redact(action.args),
                             "outcome": outcome,
                         })

    def pending_action(self, action_id: str) -> ProposedAction:
        """The stored snapshot, for showing to the user before approval."""
        with self._store.transaction() as conn:
            row = conn.execute(
                "SELECT snapshot FROM actions WHERE action_id = ?", (action_id,)
            ).fetchone()
        if row is None:
            raise KeyError(action_id)
        return ProposedAction.model_validate_json(row["snapshot"])

    def audit_events(self, action_id: str | None = None) -> list[dict[str, Any]]:
        with self._store.transaction() as conn:
            return audit.events(conn, action_id)

    def first_broken_audit_event(self) -> int | None:
        with self._store.transaction() as conn:
            return audit.first_broken_event(conn)

    def _submit(
        self, grant: TaskGrant, action: ProposedAction, flagged_sources: frozenset[str]
    ) -> SecurityDecision:
        # Decide on, and store, one serialised snapshot; later mutation is irrelevant.
        snapshot = canonical_json(action)
        action = ProposedAction.model_validate_json(snapshot)
        grant_json = grant.model_dump_json()
        now = self._clock()
        decision = evaluate(grant, action, flagged_sources)

        # A repeated write within one task maps to the first record, so a rerun
        # cannot create a second approvable copy.
        dedupe_key = None
        # Only for this task's own actions, so another task's record is never returned.
        if action.run_id == grant.run_id and action.tool in {t.value for t in WRITE_RISK}:
            dedupe_key = hashlib.sha256(_identity(action).encode("utf-8")).hexdigest()

        expires_at = (now + APPROVAL_TTL).isoformat()
        with self._store.transaction() as conn:
            existing = conn.execute(
                "SELECT action_id, decision FROM actions WHERE action_id = ? OR dedupe_key = ?",
                (action.action_id, dedupe_key),
            ).fetchone()
            if existing is None:
                # Logged first: an action row must never exist without its events.
                audit.append(conn, now, action.run_id, action.action_id, "proposed", {
                    "user_request": audit.redact(redact_request(grant.user_request)),
                    "tool": action.tool,
                    "args": audit.redact(action.args),
                    "source_ids": list(action.source_ids),
                    "action_hash": decision.action_hash,
                    "grant_hash": grant_hash(grant_json),
                    "confirmed_recipients": sorted(grant.allowed_recipients),
                    "expires_at": expires_at,
                })
                audit.append(conn, now, action.run_id, action.action_id, "decision", {
                    "verdict": decision.verdict.value,
                    "risk": decision.risk.value,
                    "reasons": list(decision.reasons),
                    "rules": list(decision.rules),
                })
                conn.execute(
                    "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?)",
                    (action.action_id, action.run_id, snapshot, decision.action_hash, grant_json,
                     decision.model_dump_json(), _STATUS[decision.verdict],
                     expires_at, dedupe_key),
                )
                return decision

            first = SecurityDecision.model_validate_json(existing["decision"])
            same_id = existing["action_id"] == action.action_id
            if same_id and first.action_hash != decision.action_hash:
                raise ValueError("action id reused with different content")
            audit.append(conn, now, action.run_id, existing["action_id"], "duplicate_proposal",
                         {"proposed_id": action.action_id})
            return first

    def _reject_proposal(self, action: ProposedAction, reason: str) -> SecurityDecision:
        try:
            with self._store.transaction() as conn:
                audit.append(conn, self._clock(), action.run_id, action.action_id,
                             "proposal_refused", {"reason": reason})
        except Exception:
            reason += " and the refusal could not be logged"
        return SecurityDecision(
            action_id=action.action_id,
            verdict=Verdict.BLOCK,
            risk=Risk.HIGH,
            reasons=(f"Blocked: {reason}.",),
            rules=("gateway.error",),
            action_hash="unavailable",
        )
