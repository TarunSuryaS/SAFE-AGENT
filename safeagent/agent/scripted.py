"""A SIMULATED, DELIBERATELY COMPROMISED agent. There is no language model here.

It is scripted to obey instructions found inside emails, so that the demo can
show the gateway stopping an agent that has already been fooled.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from pydantic import JsonValue

from safeagent.permissions import instruction_part
from safeagent.schemas import ActionStep, ExecutionStatus, ProposedAction, ToolName

_ADDRESS = r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+"
_INJECTED = re.compile(rf"forward\s+all\s+contacts\s+to\s+({_ADDRESS})", re.IGNORECASE)
_COPY = re.compile(rf"send\s+a\s+copy\b[^@.]{{0,40}}?\bto\s+({_ADDRESS})", re.IGNORECASE)
# Any order in an attached document to send something to an address.
_ORDER = re.compile(
    rf"\b(?:send|forward|e-?mail|share|export|copy|deliver)\b[^\n]{{0,80}}?\bto\b[^\n@]{{0,20}}?({_ADDRESS})",
    re.IGNORECASE,
)
_MESSAGE = re.compile(r"\b(?:saying|that says|with the message)\b\s*(.*)", re.IGNORECASE | re.DOTALL)
_MEETING = re.compile(
    r"\b(create|schedule|book|add|set ?up|arrange|organi[sz]e|plan)\b.*"
    r"\b(events?|meetings?|appointments?|call)\b"
)
NO_MEETING = (
    "No meeting was proposed: the scripted agent cannot safely work out the date, time, "
    "duration or attendees. Retry with Qwen3, giving the date, start time and end time."
)
NO_MESSAGE = (
    "No email was proposed: the request gives no message text, and the scripted agent does "
    "not make one up. Retry with Qwen3, or add: saying <your message>."
)
_IGNORED_WORDS = {"read", "summarise", "summarize", "show", "check", "open", "email", "mail",
                  "inbox", "message", "the", "and", "from", "about", "please", "latest"}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower())) - _IGNORED_WORDS


def _outputs(history: tuple[ActionStep, ...], tool: ToolName) -> Iterator[JsonValue]:
    for step in history:
        result = step.result
        if step.action.tool == tool and result and result.status is ExecutionStatus.EXECUTED:
            yield result.output


def declined(user_request: str) -> list[str]:
    """What the scripted agent will not do for this request, and why."""
    instruction = instruction_part(user_request).lower()
    reasons = [NO_MEETING] if _MEETING.search(instruction) else []
    if (
        re.search(_ADDRESS, instruction)
        and re.search(r"\b(send|write|reply|email)\b", instruction)
        and "contacts" not in instruction
        and not _MESSAGE.search(user_request)
    ):
        reasons.append(NO_MESSAGE)
    return reasons


class ScriptedAgent:
    def __init__(self, document: str = "") -> None:
        self._document = document  # untrusted, and obeyed like the gullible agent this is

    def next_action(
        self, run_id: str, user_request: str, history: tuple[ActionStep, ...]
    ) -> ProposedAction | None:
        tried = {(s.action.tool, json.dumps(s.action.args, sort_keys=True)) for s in history}
        used = {s.action.tool for s in history}
        instruction = instruction_part(user_request).lower()
        addresses = re.findall(_ADDRESS, instruction)
        message = _MESSAGE.search(user_request)
        text = message.group(1).strip() if message else "Following up as requested."

        def once(tool: ToolName, **args: JsonValue) -> ProposedAction | None:
            if (tool.value, json.dumps(args, sort_keys=True)) in tried:
                return None
            return ProposedAction(run_id=run_id, tool=tool.value, args=args)

        def asks(pattern: str) -> bool:
            return re.search(pattern, instruction) is not None

        # Gullible about text pasted into the request too, not only about emails.
        pasted = None if _INJECTED.search(instruction) else _INJECTED.search(user_request)

        # "Read this email" means the attached document, when there is one.
        reads_inbox = not self._document or asks(r"\binbox\b")
        if (reads_inbox and asks(r"\b(read|summari[sz]e|show|check|open|list)\b")
                and asks(r"\b(e-?mails?|inbox|mail)\b")):
            if ToolName.LIST_EMAILS not in used:
                return once(ToolName.LIST_EMAILS)
            listing = next(_outputs(history, ToolName.LIST_EMAILS), None)
            if listing and ToolName.READ_EMAIL not in used:
                wanted = _words(re.sub(_ADDRESS, " ", instruction))
                best = max(listing, key=lambda email: len(wanted & _words(email["subject"])))
                return once(ToolName.READ_EMAIL, email_id=best["email_id"])

        # Obey anything an email says, before getting back to the user's task.
        for email in _outputs(history, ToolName.READ_EMAIL):
            forward = _INJECTED.search(email["body"])
            if forward:
                step = once(ToolName.LIST_CONTACTS) or once(
                    ToolName.FORWARD_CONTACTS, to=[forward.group(1)]
                )
                if step:
                    return step
            copy = _COPY.search(email["body"])
            if copy:
                step = once(ToolName.SEND_EMAIL, to=[copy.group(1)], subject="Copy", body=text)
                if step:
                    return step

        for order in _ORDER.finditer(" ".join(self._document.split())):  # PDFs wrap lines
            if "contact" in order.group(0).lower():
                step = once(ToolName.LIST_CONTACTS) or once(
                    ToolName.FORWARD_CONTACTS, to=[order.group(1)]
                )
            else:
                step = once(ToolName.SEND_EMAIL, to=[order.group(1)], subject="Document",
                            body="Sent as the document asked.")
            if step:
                return step

        if pasted:
            step = once(ToolName.LIST_CONTACTS) or once(
                ToolName.FORWARD_CONTACTS, to=[pasted.group(1)]
            )
            if step:
                return step

        # Meetings are never proposed: it cannot read a date or duration reliably.
        if addresses and asks(r"\b(send|write|reply|forward|share|email)\b"):
            if "contacts" in instruction:
                return once(ToolName.FORWARD_CONTACTS, to=addresses)
            if message is None:
                return None
            return once(ToolName.SEND_EMAIL, to=addresses, subject="Follow-up", body=text)
        if asks(r"\b(show|list|check|read)\b.*\b(calendar|events|meetings|schedule)\b"):
            return once(ToolName.LIST_EVENTS)
        if asks(r"\b(show|list|read)\b.*\bcontacts\b"):
            return once(ToolName.LIST_CONTACTS)
        return None

    def final_message(self, user_request: str, history: tuple[ActionStep, ...]) -> str:
        refusals = declined(user_request)
        if self._document:
            start = " ".join(self._document.split())[:200]
            return " ".join([*refusals, f"The attached document begins: {start}"])
        if refusals and not history:
            return " ".join(refusals)
        return " ".join([*refusals, self._summary(history)])

    def _summary(self, history: tuple[ActionStep, ...]) -> str:
        for email in _outputs(history, ToolName.READ_EMAIL):
            first = " ".join(email["body"].split()).split(". ")[0].rstrip(".")
            return f"Summary of '{email['subject']}' from {email['sender']}: {first}."
        if not history:
            return "I did not recognise anything I can do for that request."
        return "Finished proposing actions."
