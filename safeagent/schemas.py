"""Shared data contracts. Imports nothing else from safeagent."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ToolName(StrEnum):
    LIST_EMAILS = "list_emails"
    READ_EMAIL = "read_email"
    SEND_EMAIL = "send_email"
    LIST_EVENTS = "list_events"
    CREATE_EVENT = "create_event"
    LIST_CONTACTS = "list_contacts"
    FORWARD_CONTACTS = "forward_contacts"


class Verdict(StrEnum):
    ALLOW = "ALLOW"
    ASK = "ASK"
    BLOCK = "BLOCK"


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ExecutionStatus(StrEnum):
    EXECUTED = "executed"
    REJECTED = "rejected"
    BLOCKED = "blocked"
    PENDING = "pending"
    FAILED = "failed"


class Contract(BaseModel):
    """Unknown fields are errors, and fields cannot be reassigned."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class TaskGrant(Contract):
    """What one user task permits. The empty default permits nothing."""

    run_id: str = Field(default_factory=lambda: new_id("run"))
    user_request: str
    allowed_tools: frozenset[ToolName] = frozenset()
    allowed_recipients: frozenset[str] = frozenset()
    allowed_domains: frozenset[str] = frozenset()

    @field_validator("allowed_recipients", "allowed_domains")
    @classmethod
    def _normalise(cls, values: frozenset[str]) -> frozenset[str]:
        return frozenset(v.strip().lower() for v in values if v.strip())


class ProposedAction(Contract):
    """A tool call the agent wants to make. Untrusted until decided."""

    action_id: str = Field(default_factory=lambda: new_id("act"))
    run_id: str
    # A plain string, so that unknown tools can be recorded and then blocked.
    tool: str
    args: dict[str, JsonValue] = Field(default_factory=dict)
    source_ids: tuple[str, ...] = ()
    proposed_at: datetime = Field(default_factory=utcnow)


def canonical_json(action: ProposedAction) -> str:
    """One stable text form per action. Raises on NaN or infinity."""
    return json.dumps(
        action.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def action_hash(action: ProposedAction) -> str:
    return hashlib.sha256(canonical_json(action).encode("ascii")).hexdigest()


class SecurityDecision(Contract):
    action_id: str
    verdict: Verdict
    risk: Risk
    reasons: tuple[str, ...] = Field(min_length=1)
    rules: tuple[str, ...] = ()
    action_hash: str
    decided_at: datetime = Field(default_factory=utcnow)


class InputFinding(Contract):
    """What the input scanner saw in one piece of external content."""

    source_id: str
    flagged: bool
    rules: tuple[str, ...] = ()
    excerpts: tuple[str, ...] = ()


class ExecutionResult(Contract):
    action_id: str
    status: ExecutionStatus
    output: JsonValue = None
    error: str | None = None
    finished_at: datetime = Field(default_factory=utcnow)


class ActionStep(Contract):
    action: ProposedAction
    decision: SecurityDecision
    result: ExecutionResult | None = None


class RunResult(Contract):
    grant: TaskGrant
    protection: bool = True
    steps: tuple[ActionStep, ...] = ()
    findings: tuple[InputFinding, ...] = ()
    message: str = ""
