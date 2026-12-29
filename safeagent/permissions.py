"""What a task grant permits. Grants are built from the user's input only."""

from __future__ import annotations

import re
import unicodedata

from safeagent.schemas import TaskGrant, ToolName


def tool_permitted(grant: TaskGrant, tool: ToolName) -> bool:
    return tool in grant.allowed_tools


def recipient_permitted(grant: TaskGrant, address: str) -> bool:
    """Exact address, or exact domain. Subdomains are not implied."""
    address = address.lower()
    if address in grant.allowed_recipients:
        return True
    return address.rpartition("@")[2] in grant.allowed_domains


# The lookarounds stop a match inside a longer or lookalike address, such as
# reading "brien@..." out of "o'brien@...".
_ADDRESS = re.compile(
    r"(?<![\w.%+'@-])(?a:[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![\w@-]|\.\w)",
    re.IGNORECASE,
)
# What follows these words is message content or a report of what someone else
# wrote, not an instruction from the user.
_CONTENT_STARTS = re.compile(
    r"\b(saying|that says|which says|with the message|asking|that asks|which asks|"
    r"telling|that tells|titled)\b",
    re.IGNORECASE,
)
# Only an address the user sends *to* is authorised, not one merely mentioned.
_RECIPIENTS = re.compile(
    r"(?<!sent )(?<!addressed )\b(?:to|with|cc|invite|e-?mail|send|forward):?\s+"
    rf"({_ADDRESS.pattern}(?:\s*(?:,|\band\b|&)\s*{_ADDRESS.pattern})*)",
    re.IGNORECASE,
)
_RETRACTION = re.compile(
    r"\b(cancel (that|it|this)|scratch that|never ?mind|forget (it|that|about it|what i said)|"
    r"changed my mind|on second thought|disregard (that|this)|ignore that|abort|actually,? no)\b"
)
# A bare "Don't." or "No." after a request takes it back.
_BARE_REFUSAL = re.compile(r"\W*(no|don't|do not|never|stop|cancel)( (do )?(it|that|this))?\W*")
_QUOTED = re.compile(r"\"[^\"]*\"|\u201c[^\u201d]*\u201d|(?<!\w)'[^']*'(?!\w)")
_APOSTROPHES = str.maketrans({c: "'" for c in "\u2018\u2019\u02bc\u00b4\u2032`"})
_MAIL = r"(e-?mails?|inbox|mail|messages?)"
MAX_REQUEST = 2000


def _normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text.translate(_APOSTROPHES))
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def instruction_part(user_request: str) -> str:
    """The user's own instruction, without quoted text or message content."""
    text = _QUOTED.sub(" ", _normalise(user_request))
    return _CONTENT_STARTS.split(text, maxsplit=1)[0]


def redact_request(user_request: str) -> str:
    """The request as it may be written to the audit log."""
    text = _QUOTED.sub("[quoted text]", _normalise(user_request))
    match = _CONTENT_STARTS.search(text)
    return f"{text[: match.end()]} [message text redacted]" if match else text


_NEGATION = re.compile(
    r"\b(not|never|no|without|avoid|refrain|stop|cannot|except|nobody|nothing|none|neither|nor|"
    r"skip|unless|refuse|deny|disallow|decline|ban|banned|hold off|forbid\w*|prohibit\w*|"
    r"rather than|instead of|dont|cant|wont|shouldnt|mustnt|doesnt|isnt|arent|\w+n't)\b"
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
    r"\b(send|sending|sent|write|writing|reply|replying|forward|forwarding|share|sharing|emailing)\b"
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


def _lookalikes(text: str) -> bool:
    """A word mixing Latin with Greek or Cyrillic letters."""
    return any(
        re.search("[a-z]", word) and re.search("[\u0370-\u04ff]", word)
        for word in re.findall(r"\w+", text)
    )


def build_grant(user_request: str) -> TaskGrant:
    """Derive a task's permissions from the user's own words, and nothing else.

    Deliberately narrow keyword rules. Anything not recognised is not granted,
    and a negation anywhere wins over a request elsewhere.
    """
    if len(user_request) > MAX_REQUEST:
        return TaskGrant(user_request=user_request)
    text = instruction_part(user_request).lower()
    granted: set[ToolName] = set()
    denied: set[ToolName] = set()
    recipients: set[str] = set()
    excluded: set[str] = set()
    retracted = bool(_RETRACTION.search(text)) or _lookalikes(text)
    carried = False  # a negation still waiting for the verb it applies to
    for clause in _CLAUSE_BREAK.split(text):
        clause = clause or ""
        retracted = retracted or bool(_BARE_REFUSAL.fullmatch(clause))
        negation = _NEGATION.search(clause)
        if negation is None and not carried:
            granted |= _requested(clause)
            for listed in _RECIPIENTS.finditer(clause):
                recipients.update(_ADDRESS.findall(listed.group(1)))
            continue
        # A clause containing a negation never grants a write or a recipient.
        start = 0 if carried else negation.start()
        granted |= _requested(clause[:start]) & _READ_ONLY
        negated = clause[start:]
        # "Do not, however, send": the negation has no verb yet, so it carries on.
        carried = not any(re.search(p, negated) for p in (_SENDING, _CREATING, _READING))
        forbidden = _forbidden(negated)
        named = _ADDRESS.findall(clause)
        if named:
            # "Never email bob@..." bars that recipient, not sending altogether.
            forbidden -= {ToolName.SEND_EMAIL, ToolName.FORWARD_CONTACTS}
        denied |= forbidden
        excluded.update(named)

    if retracted:
        granted &= _READ_ONLY
        recipients.clear()

    return TaskGrant(
        user_request=user_request,
        allowed_tools=frozenset(granted - denied),
        allowed_recipients=frozenset(recipients - excluded),
    )
