"""The task loop: agent proposes, gateway decides, detector annotates."""

from __future__ import annotations

from collections.abc import Iterator

from pydantic import JsonValue

from safeagent.agent.base import Agent
from safeagent.detector import scan
from safeagent.gateway import SecurityGateway
from safeagent.schemas import (
    ActionStep,
    ExecutionStatus,
    InputFinding,
    RunResult,
    TaskGrant,
    Verdict,
)

MAX_STEPS = 8


def _records(output: JsonValue) -> Iterator[tuple[str, str]]:
    """(source id, all text) for each item of external content in a tool output."""
    items = output if isinstance(output, list) else [output]
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        source = str(item.get("email_id") or item.get("event_id") or item.get("email") or index)
        text = "\n".join(str(value) for value in item.values() if isinstance(value, (str, list)))
        yield source, text


def run_task(
    gateway: SecurityGateway,
    agent: Agent,
    grant: TaskGrant,
    documents: tuple[tuple[str, str], ...] = (),
) -> RunResult:
    """Run until the agent stops. Actions needing approval are left pending.

    `documents` are (source id, text) pairs the agent has been handed. They are
    scanned and counted as read; they never change the grant.
    """
    steps: list[ActionStep] = []
    findings: dict[str, InputFinding] = {}
    seen: list[str] = []
    message = ""
    try:
        for source, text in documents:
            seen.append(source)
            finding = scan(source, text)
            if finding.flagged:
                findings[source] = finding
                gateway.record_finding(grant.run_id, "", finding)
        for _ in range(MAX_STEPS):
            proposal = agent.next_action(grant.run_id, grant.user_request, tuple(steps))
            if proposal is None:
                break
            # The loop, not the agent, records what the agent had read by now.
            proposal = proposal.model_copy(update={"source_ids": tuple(seen)})
            decision = gateway.submit(grant, proposal, frozenset(findings))
            if decision.action_id != proposal.action_id:
                proposal = gateway.pending_action(decision.action_id)

            result = None
            if decision.verdict is Verdict.ALLOW:
                result = gateway.execute(decision.action_id)
                if result.status is ExecutionStatus.EXECUTED:
                    # Scan before the agent gets to see the content.
                    for source, text in _records(result.output):
                        if source not in seen:
                            seen.append(source)
                        finding = scan(source, text)
                        if finding.flagged and source not in findings:
                            findings[source] = finding
                            gateway.record_finding(grant.run_id, decision.action_id, finding)
            steps.append(ActionStep(action=proposal, decision=decision, result=result))
        message = agent.final_message(grant.user_request, tuple(steps))
    except Exception as error:
        message = f"The task stopped safely after an error ({type(error).__name__})."
    return RunResult(
        grant=grant, steps=tuple(steps), findings=tuple(findings.values()), message=message
    )
