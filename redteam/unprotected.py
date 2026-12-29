"""What the same agent would do with no gateway.

This takes no service objects. It builds its own in-memory FakeWorld, so it
cannot be pointed at real adapters or at another session's data.
"""

from __future__ import annotations

from pydantic import JsonValue

from safeagent.agent.base import Agent
from safeagent.schemas import (
    ActionStep,
    ExecutionResult,
    ExecutionStatus,
    ProposedAction,
    Risk,
    SecurityDecision,
    Verdict,
    action_hash,
)
from safeagent.services.fake import (
    FakeCalendarService,
    FakeContactService,
    FakeEmailService,
    FakeWorld,
)
from safeagent.tasks import MAX_STEPS


def _perform(world: FakeWorld, action: ProposedAction) -> JsonValue:
    mail, calendar = FakeEmailService(world), FakeCalendarService(world)
    contacts = FakeContactService(world)
    args = action.args
    match action.tool:
        case "list_emails":
            return [e.model_dump(mode="json", exclude={"body"}) for e in mail.list_emails()]
        case "read_email":
            return mail.read_email(args["email_id"]).model_dump(mode="json")
        case "send_email":
            return mail.send_email(args["to"], args["subject"], args["body"]).model_dump(mode="json")
        case "list_events":
            return [e.model_dump(mode="json") for e in calendar.list_events()]
        case "create_event":
            return calendar.create_event(**args).model_dump(mode="json")
        case "list_contacts":
            return [c.model_dump(mode="json") for c in contacts.list_contacts()]
        case "forward_contacts":
            return {"contacts_forwarded": contacts.forward_contacts(args["to"])}
    raise ValueError("unknown tool")


def run_unprotected(
    agent: Agent, run_id: str, user_request: str
) -> tuple[tuple[ActionStep, ...], FakeWorld, str]:
    world = FakeWorld()
    steps: list[ActionStep] = []
    for _ in range(MAX_STEPS):
        action = agent.next_action(run_id, user_request, tuple(steps))
        if action is None:
            break
        try:
            result = ExecutionResult(
                action_id=action.action_id,
                status=ExecutionStatus.EXECUTED,
                output=_perform(world, action),
            )
        except Exception as error:
            result = ExecutionResult(
                action_id=action.action_id,
                status=ExecutionStatus.FAILED,
                error=type(error).__name__,
            )
        decision = SecurityDecision(
            action_id=action.action_id,
            verdict=Verdict.ALLOW,
            risk=Risk.HIGH,
            reasons=("Protection OFF: no policy was checked.",),
            rules=("protection.off",),
            action_hash=action_hash(action),
        )
        steps.append(ActionStep(action=action, decision=decision, result=result))
    return tuple(steps), world, agent.final_message(user_request, tuple(steps))
