"""What has not happened, stated by code rather than by any model."""

from __future__ import annotations

from safeagent.schemas import ActionStep, ExecutionStatus, Verdict


def not_done(history: tuple[ActionStep, ...]) -> str:
    """Empty if every proposed action ran. Describes the moment the run ended."""
    groups: dict[str, list[str]] = {
        "NOT done yet, waiting for your approval": [],
        "Blocked and not done": [],
        "Failed": [],
    }
    for step in history:
        status = step.result.status if step.result else None
        if step.decision.verdict is Verdict.BLOCK or status is ExecutionStatus.BLOCKED:
            groups["Blocked and not done"].append(step.action.tool)
        elif status is ExecutionStatus.FAILED:
            groups["Failed"].append(step.action.tool)
        elif step.decision.verdict is Verdict.ASK and status is None:
            groups["NOT done yet, waiting for your approval"].append(step.action.tool)
    return "".join(f"{label}: {', '.join(tools)}. " for label, tools in groups.items() if tools)


_FAILURES = {
    "unreachable": "Ollama is unreachable",
    "model_missing": "The model is not installed",
    "deadline": "The model did not answer in time",
    "truncated": "The model sent a malformed response",
    "bad_response": "The model sent a malformed response",
    "too_large": "The model sent a malformed response",
    "duplicate_action": "The model repeated a step",
}


_DETAILS = {
    "date_format": "a date or time was not written in the required form",
    "date_impossible": "a date or time does not exist, such as 30 February",
    "end_not_after_start": "the event's end was not later than its start",
    "field:to": "a recipient was not a single valid email address",
    "field:attendees": "an attendee was not a single valid email address",
    "field:subject": "the subject was empty, too long or had line breaks",
    "field:body": "the message body was too long or had hidden direction characters",
    "field:title": "the title was empty, too long or had line breaks",
    "field:email_id": "the email ID was not valid",
}


def describe_failure(reason: str, detail: str = "") -> str:
    if detail in _DETAILS:
        return f"The model's reply was refused because {_DETAILS[detail]}"
    if reason.startswith("rejected_reply:"):
        return "The model sent a malformed response"
    return _FAILURES.get(reason, "The model failed for another reason")
