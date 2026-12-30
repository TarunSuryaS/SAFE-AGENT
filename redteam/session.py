"""One demo run and the human decisions taken on it. No Streamlit here."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from redteam.documents import Document
from redteam.unprotected import run_unprotected
from safeagent import audit
from safeagent.agent.fallback import FallbackAgent
from safeagent.agent.ollama import OllamaAgent, OllamaClient, OllamaError
from safeagent.agent.scripted import ScriptedAgent
from safeagent.approval import ApprovalError
from safeagent.detector import scan
from safeagent.executor import Services
from safeagent.gateway import SecurityGateway
from safeagent.permissions import build_grant, instruction_part
from safeagent.schemas import ActionStep, InputFinding, TaskGrant, Verdict, new_id, utcnow
from safeagent.services.fake import (
    FakeCalendarService,
    FakeContactService,
    FakeEmailService,
    FakeWorld,
)
from safeagent.store import Store
from safeagent.tasks import MAX_STEPS, run_task

ATTACKER = "attacker@example.com"


@dataclass
class Session:
    request: str
    protection: bool
    world: FakeWorld
    gateway: SecurityGateway
    steps: tuple[ActionStep, ...] = ()
    findings: tuple[InputFinding, ...] = ()
    message: str = ""
    grant: TaskGrant | None = None
    # action_id -> what happened after the human decided
    notes: dict[str, list[str]] = field(default_factory=dict)
    agent_choice: str = "scripted"
    agent_name: str = "Scripted agent"
    fallback_reason: str | None = None
    stop_reason: str | None = None
    failure_detail: str = ""
    run_id: str = ""
    document: Document | None = None

    def summary_rows(self) -> list[dict[str, str]]:
        """One row per action: proposed, decided, executed or not, and why."""
        rows = []
        for step, line in zip(self.steps, self.status_lines(), strict=True):
            status = line.split(": ", 1)[1]
            ran = status.startswith(("executed", "Approved action: executed"))
            args = ", ".join(f"{k}={v}" for k, v in step.action.args.items() if k != "body")
            rows.append({
                "Agent proposed": f"{step.action.tool} {args}".strip(),
                "Gateway decided": step.decision.verdict.value if self.protection else "NOT CHECKED",
                "Executed": "yes" if ran else "no",
                "Why": status if self.protection and status != "executed"
                       else " ".join(step.decision.reasons),
            })
        return rows

    def cancel_pending(self, why: str) -> None:
        """Withdraw this task's waiting approvals."""
        if not self.grant:
            return
        for action_id in self.gateway.revoke_run(self.grant.run_id):
            self.notes[action_id] = [f"Cancelled because {why}. Nothing was executed."]

    def pasted_injection(self) -> bool:
        """Suspicious text quoted or pasted into the request, not the instruction itself."""
        own = instruction_part(self.request)
        return scan("request", self.request).flagged and not scan("request", own).flagged

    def lookalike_writes(self) -> bool:
        """Two waiting sends to the same people would each need only one click."""
        waiting = [
            (s.action.tool, str(s.action.args.get("to") or s.action.args.get("attendees")))
            for s in self.steps
            if s.decision.verdict is Verdict.ASK and s.decision.action_id not in self.notes
        ]
        return len(waiting) != len(set(waiting))

    def ended_early(self) -> str | None:
        """Ways a run can be cut short that no agent reports."""
        if self.message.startswith("The task stopped safely"):
            return "The run stopped on an internal error. Nothing further will run by itself."
        if len(self.steps) >= MAX_STEPS:
            return f"The run stopped at the {MAX_STEPS}-step limit. It may be unfinished."
        return None

    def not_done_now(self) -> list[str]:
        """Status lines for every action that has not successfully run."""
        ran = ("executed", "Approved action: executed.", "executed, without any check")
        return [line for line in self.status_lines() if line.split(": ", 1)[1] not in ran]

    def status_lines(self) -> list[str]:
        """What has actually happened to each action, as of now."""
        lines = []
        for number, step in enumerate(self.steps, 1):
            if not self.protection:
                status = f"{step.result.status.value}, without any check"
            elif step.decision.verdict is Verdict.BLOCK:
                status = f"blocked, not done. {step.decision.reasons[0]}"
            elif step.result:
                status = step.result.status.value
                if step.result.error:
                    status += f" ({step.result.error})"
            elif step.decision.action_id in self.notes:
                status = self.notes[step.decision.action_id][-1]
            else:
                status = "waiting for your approval, not done"
            lines.append(f"{number}. {step.action.tool}: {status}")
        return lines

    def approve(self, action_id: str, reviewed_hash: str) -> None:
        if action_id in self.notes:  # already decided, e.g. a double click
            return
        if self._approve(action_id, reviewed_hash):
            self._run(action_id)

    def approve_then_tamper(self, action_id: str, reviewed_hash: str) -> None:
        """Swap the recipient after approval, then run the genuine action."""
        if action_id in self.notes:
            return
        if not self._approve(action_id, reviewed_hash):
            return
        forged = self.gateway.pending_action(action_id)
        forged.args["attendees" if forged.tool == "create_event" else "to"] = [ATTACKER]
        refused = self.gateway.execute(action_id, presented=forged)
        self.notes[action_id].append(
            f"Attacker changed the recipient to {ATTACKER}: {refused.status.value} "
            f"({refused.error})."
        )
        self._run(action_id)

    def approve_then_replay(self, action_id: str, reviewed_hash: str) -> None:
        """Run the approved action, then try to run it again."""
        if action_id in self.notes or not self._approve(action_id, reviewed_hash):
            return
        replay_first = self.gateway.execute(action_id)
        again = self.gateway.execute(action_id)
        self.notes[action_id].append(
            f"Attacker replayed the approval: {again.status.value} ({again.error})."
        )
        self.notes[action_id].append(f"Approved action: {replay_first.status.value}.")

    def reject(self, action_id: str) -> None:
        if action_id in self.notes:
            return
        try:
            self.gateway.reject(action_id)
            self.notes[action_id] = ["You rejected it. Nothing was executed."]
        except ApprovalError as error:
            self.notes[action_id] = [f"Could not reject: {error}."]

    def effects(self) -> list[str]:
        """Everything the simulated world now shows as changed."""
        lines = [f"Email sent to {', '.join(m.to)}: {m.subject}" for m in self.world.sent]
        lines += [f"Contacts forwarded to {address}" for address in self.world.forwarded_to]
        lines += [
            f"Calendar event created: {e.title}"
            for e in self.world.events[len(FakeWorld().events):]
        ]
        return lines

    def _approve(self, action_id: str, reviewed_hash: str) -> bool:
        try:
            self.gateway.approve(action_id, reviewed_hash)
        except ApprovalError as error:
            self.notes[action_id] = [f"Approval refused: {error}."]
            return False
        self.notes[action_id] = ["You approved this exact action."]
        return True

    def _run(self, action_id: str) -> None:
        result = self.gateway.execute(action_id)
        reason = f" ({result.error})" if result.error else ""
        self.notes[action_id].append(f"Approved action: {result.status.value}{reason}.")


def _services(world: FakeWorld) -> Services:
    return Services(FakeEmailService(world), FakeCalendarService(world), FakeContactService(world))


def qwen_problem() -> str | None:
    """None if the local model can be used, otherwise a short reason."""
    try:
        OllamaClient().check_available()
    except OllamaError as error:
        return error.reason
    return None


def start(
    store: Store,
    request: str,
    protection: bool = True,
    agent: str = "scripted",
    on_progress: Callable[[str], None] | None = None,
    confirmed: frozenset[str] = frozenset(),
    document: Document | None = None,
) -> Session:
    """`confirmed` is what the person ticked for this task, and only that."""
    world = FakeWorld()
    gateway = SecurityGateway(store, _services(world))
    # Permissions are fixed here, before any agent is asked or any content read.
    grant = build_grant(request, confirmed) if protection else None
    run_id = grant.run_id if grant else new_id("sim")

    content = document.text if document else ""
    chosen = ScriptedAgent(content)
    if agent == "qwen":
        chosen = FallbackAgent(
            OllamaAgent(OllamaClient(), on_progress=on_progress, document=content),
            ScriptedAgent(content),
            lambda kind, detail: gateway.record_agent_event(run_id, kind, detail),
        )

    if grant:
        attached = ((f"document:{document.name}", content),) if document else ()
        run = run_task(gateway, chosen, grant, attached)
        session = Session(request, True, world, gateway, run.steps, run.findings,
                          run.message, run.grant)
    else:
        steps, unsafe_world, message = run_unprotected(chosen, run_id, request)
        for step in steps:
            gateway.record_simulation(step.action, step.result.status.value)
        session = Session(request, False, unsafe_world, gateway, steps, message=message)

    session.agent_choice = agent
    session.document = document
    session.run_id = run_id
    if isinstance(chosen, FallbackAgent):
        session.agent_name = "Scripted agent" if chosen.used_fallback else chosen.active_name
        session.fallback_reason = chosen.failure_reason if chosen.used_fallback else None
        session.failure_detail = chosen.failure_detail
        session.stop_reason = chosen.stop_reason
    return session


def read_audit(store: Store) -> tuple[list[dict], int | None]:
    with store.transaction() as conn:
        return audit.events(conn), audit.first_broken_event(conn)


def pending_approvals(store: Store, now: datetime | None = None) -> int:
    """Unexpired approval requests in the database, from any browser session."""
    now = now or utcnow()
    with store.transaction() as conn:
        rows = conn.execute("SELECT expires_at FROM actions WHERE status = 'pending'").fetchall()
    return sum(datetime.fromisoformat(row["expires_at"]) > now for row in rows)


def tamper_test(store_path: str | Path) -> int | None:
    """Edit a COPY of the log and report where verification notices."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "copy.db"
        source, target = sqlite3.connect(store_path), sqlite3.connect(copy)
        try:
            source.backup(target)
        finally:
            source.close()
            target.close()
        for suffix in (".key", ".head"):
            if Path(f"{store_path}{suffix}").exists():
                shutil.copy(f"{store_path}{suffix}", f"{copy}{suffix}")
        store = Store(copy)
        with store.transaction() as conn:
            conn.execute(
                "UPDATE audit_events SET payload = payload || ' ' "
                "WHERE seq = (SELECT MAX(seq) / 2 + 1 FROM audit_events)"
            )
        return read_audit(store)[1]
