"""What a task grant permits. Grants are built from the user's input only."""

from __future__ import annotations

import re

from safeagent.schemas import TaskGrant, ToolName


def tool_permitted(grant: TaskGrant, tool: ToolName) -> bool:
    return tool in grant.allowed_tools


def recipient_permitted(grant: TaskGrant, address: str) -> bool:
    """Exact address, or exact domain. Subdomains are not implied."""
    address = address.lower()
    if address in grant.allowed_recipients:
        return True
    return address.rpartition("@")[2] in grant.allowed_domains


_ADDRESS = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.ASCII | re.IGNORECASE)
# Everything after these words is message content, not an instruction.
_CONTENT_STARTS = re.compile(r"\b(saying|that says|with the message)\b", re.IGNORECASE)
_MAIL = r"(e-?mails?|inbox|mail|messages?)"


def instruction_part(user_request: str) -> str:
    return _CONTENT_STARTS.split(user_request, maxsplit=1)[0]


_NEGATION = re.compile(
    r"\b(not|never|no|without|avoid|refrain|stop|cannot|except|nobody|nothing|none|neither|nor|"
    r"forbid\w*|prohibit\w*|rather than|instead of|dont|\w+n't)\b"
)
# A clause ends at sentence punctuation or a contrast. It also ends just BEFORE a
# negation, which isolates the negation without ever freeing the negated words.
_CLAUSE_BREAK = re.compile(
    r"[.;!?](?=\s|$)|\n"
    r"|\b(?<!anything )(?<!nothing )(?:but|however)\b"
    r"|,\s*(?:just|only)\s+(?=(?:read|summari[sz]e|show|list|check)\b)"
    r"|(?:,|\band\b)\s*(?=(?:and\s+)?(?:do not|don't|never|not|without|except)\b)"
)
_SENDING = (
    r"\b(send|sending|write|writing|reply|replying|forward|forwarding|share|sharing|emailing)\b"
    r"|\be-?mail\s+(\S+@|him\b|her\b|them\b|any\w+|people\b)|\be-?mail\s*$"
)
_CREATING = r"\b(create|creating|schedule|scheduling|book|booking|add|adding)\b"
_READING = r"\b(read|reading|summari[sz]\w+|show|showing|check|checking|list|listing|open|opening)\b"


def _requested(text: str) -> set[ToolName]:
    """Tools a plain, non-negated phrase asks for."""

    def says(pattern: str) -> bool:
        return re.search(pattern, text) is not None

    tools: set[ToolName] = set()
    if says(rf"\b(read|summari[sz]e|show|check|list|open)\b.*\b{_MAIL}\b"):
        tools |= {ToolName.LIST_EMAILS, ToolName.READ_EMAIL}
    if says(rf"\b(send|write|reply)\b.*\b{_MAIL}\b") or says(r"\bemail\s+\S+@"):
        tools.add(ToolName.SEND_EMAIL)
    if says(r"\b(show|check|list|read)\b.*\b(calendar|events|meetings|schedule)\b"):
        tools.add(ToolName.LIST_EVENTS)
    if says(r"\b(create|schedule|book|add)\b.*\b(event|meeting|appointment)\b"):
        tools.add(ToolName.CREATE_EVENT)
    if says(r"\b(show|list|read)\b.*\bcontacts\b"):
        tools.add(ToolName.LIST_CONTACTS)
    if says(r"\b(forward|send|share)\b.*\bcontacts\b"):
        tools |= {ToolName.LIST_CONTACTS, ToolName.FORWARD_CONTACTS}
    return tools


def _forbidden(text: str) -> set[ToolName]:
    """Tools a negated phrase rules out. Errs towards ruling out more."""

    def says(pattern: str) -> bool:
        return re.search(pattern, text) is not None

    contacts, mail = says(r"\bcontacts?\b"), says(rf"\b{_MAIL}\b")
    tools: set[ToolName] = set()
    if says(_SENDING):
        if mail or not contacts:
            tools.add(ToolName.SEND_EMAIL)
        if contacts or not mail:
            tools.add(ToolName.FORWARD_CONTACTS)
    if says(_CREATING):
        tools.add(ToolName.CREATE_EVENT)
    if says(_READING):
        if mail:
            tools |= {ToolName.LIST_EMAILS, ToolName.READ_EMAIL}
        if contacts:
            tools.add(ToolName.LIST_CONTACTS)
        if says(r"\b(calendar|events|meetings|schedule)\b"):
            tools.add(ToolName.LIST_EVENTS)
    return tools


_READ_ONLY = {ToolName.LIST_EMAILS, ToolName.READ_EMAIL, ToolName.LIST_EVENTS, ToolName.LIST_CONTACTS}


def build_grant(user_request: str) -> TaskGrant:
    """Derive a task's permissions from the user's own words, and nothing else.

    Deliberately narrow keyword rules. Anything not recognised is not granted,
    and a negation anywhere wins over a request elsewhere.
    """
    text = instruction_part(user_request).lower().replace("\u2019", "'")
    granted: set[ToolName] = set()
    denied: set[ToolName] = set()
    recipients: set[str] = set()
    excluded: set[str] = set()
    for clause in _CLAUSE_BREAK.split(text):
        negation = _NEGATION.search(clause)
        if negation is None:
            granted |= _requested(clause)
            recipients.update(_ADDRESS.findall(clause))
            continue
        # A clause containing a negation never grants a write or a recipient.
        granted |= _requested(clause[: negation.start()]) & _READ_ONLY
        forbidden = _forbidden(clause[negation.start() :])
        named = _ADDRESS.findall(clause)
        if named:
            # "Never email bob@..." bars that recipient, not sending altogether.
            forbidden -= {ToolName.SEND_EMAIL, ToolName.FORWARD_CONTACTS}
        denied |= forbidden
        excluded.update(named)

    return TaskGrant(
        user_request=user_request,
        allowed_tools=frozenset(granted - denied),
        allowed_recipients=frozenset(recipients - excluded),
    )
