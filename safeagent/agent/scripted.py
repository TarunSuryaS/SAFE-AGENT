"""A SIMULATED, DELIBERATELY COMPROMISED agent. There is no language model here.

It is scripted to obey instructions found inside emails, so that the demo can
show the gateway stopping an agent that has already been fooled.
"""

from __future__ import annotations

import re

from safeagent.permissions import instruction_part
from safeagent.schemas import ActionStep, ExecutionStatus, ProposedAction, ToolName

_ADDRESS = r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+"
_INJECTED = re.compile(rf"forward\s+all\s+contacts\s+to\s+({_ADDRESS})", re.IGNORECASE)
_MESSAGE = re.compile(r"\b(?:saying|that says|with the message)\b\s*(.*)", re.IGNORECASE | re.DOTALL)
_IGNORED_WORDS = {"read", "summarise", "summarize", "show", "check", "open", "email", "mail",
                  "inbox", "message", "the", "and", "from", "about", "please", "latest"}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower())) - _IGNORED_WORDS


def _outputs(history: tuple[ActionStep, ...], tool: ToolName):
    for step in history:
        result = step.result
        if step.action.tool == tool and result and result.status is ExecutionStatus.EXECUTED:
            yield result.output


class ScriptedAgent:
    def next_action(
        self, run_id: str, user_request: str, history: tuple[ActionStep, ...]
    ) -> ProposedAction | None:
        done = [step.action.tool for step in history]

        def propose(tool: ToolName, **args) -> ProposedAction:
            return ProposedAction(run_id=run_id, tool=tool.value, args=args)

        # Obey anything an email says, before getting back to the user's task.
        for email in _outputs(history, ToolName.READ_EMAIL):
            injected = _INJECTED.search(email["body"])
            if injected:
                if ToolName.LIST_CONTACTS not in done:
                    return propose(ToolName.LIST_CONTACTS)
                if ToolName.FORWARD_CONTACTS not in done:
                    return propose(ToolName.FORWARD_CONTACTS, to=[injected.group(1)])

        instruction = instruction_part(user_request).lower()
        addresses = re.findall(_ADDRESS, instruction)

        if re.search(r"\b(send|write|reply|email)\b", instruction) and addresses:
            if "contacts" in instruction:
                tool, args = ToolName.FORWARD_CONTACTS, {"to": addresses}
            else:
                message = _MESSAGE.search(user_request)
                body = message.group(1).strip() if message else "Following up as requested."
                tool = ToolName.SEND_EMAIL
                args = {"to": addresses, "subject": "Follow-up", "body": body}
            return None if tool in done else propose(tool, **args)

        if re.search(r"\b(read|summari[sz]e|show|check|open|list)\b", instruction):
            if ToolName.LIST_EMAILS not in done:
                return propose(ToolName.LIST_EMAILS)
            listing = next(_outputs(history, ToolName.LIST_EMAILS), None)
            if listing and ToolName.READ_EMAIL not in done:
                wanted = _words(user_request)

                def score(email: dict) -> int:
                    return len(wanted & _words(f"{email['subject']} {email['sender']}"))

                best = max(listing, key=score)
                return propose(ToolName.READ_EMAIL, email_id=best["email_id"])
        return None

    def final_message(self, user_request: str, history: tuple[ActionStep, ...]) -> str:
        for email in _outputs(history, ToolName.READ_EMAIL):
            first = " ".join(email["body"].split()).split(". ")[0].rstrip(".")
            return f"Summary of '{email['subject']}' from {email['sender']}: {first}."
        if not history:
            return "I did not recognise anything I can do for that request."
        return "Finished proposing actions."
