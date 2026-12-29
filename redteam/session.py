"""One demo run and the human decisions taken on it. No Streamlit here."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from redteam.unprotected import run_unprotected
from safeagent import audit
from safeagent.agent.scripted import ScriptedAgent
from safeagent.approval import ApprovalError
from safeagent.executor import Services
from safeagent.gateway import SecurityGateway
from safeagent.permissions import build_grant
from safeagent.schemas import ActionStep, InputFinding, TaskGrant, new_id
from safeagent.services.fake import (
    FakeCalendarService,
    FakeContactService,
    FakeEmailService,
    FakeWorld,
)
from safeagent.store import Store
from safeagent.tasks import run_task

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


def start(store: Store, request: str, protection: bool = True) -> Session:
    world = FakeWorld()
    gateway = SecurityGateway(store, _services(world))
    if protection:
        run = run_task(gateway, ScriptedAgent(), build_grant(request))
        return Session(request, True, world, gateway, run.steps, run.findings, run.message, run.grant)

    steps, unsafe_world, message = run_unprotected(ScriptedAgent(), new_id("sim"), request)
    for step in steps:
        gateway.record_simulation(step.action, step.result.status.value)
    return Session(request, False, unsafe_world, gateway, steps, message=message)


def read_audit(store: Store) -> tuple[list[dict], int | None]:
    with store.transaction() as conn:
        return audit.events(conn), audit.first_broken_event(conn)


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
