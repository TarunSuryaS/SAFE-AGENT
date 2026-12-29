"""The deterministic policy engine. No I/O and no model calls."""

from __future__ import annotations

import re

from pydantic import ValidationError

from safeagent.arguments import ARGUMENT_MODELS
from safeagent.permissions import recipient_permitted, tool_permitted
from safeagent.schemas import (
    ProposedAction,
    Risk,
    SecurityDecision,
    TaskGrant,
    ToolName,
    Verdict,
    action_hash,
)

# Every known tool is listed explicitly. A tool missing from both is blocked.
READ_RISK = {
    ToolName.LIST_EMAILS: Risk.LOW,
    ToolName.READ_EMAIL: Risk.LOW,
    ToolName.LIST_EVENTS: Risk.LOW,
    ToolName.LIST_CONTACTS: Risk.MEDIUM,
}
WRITE_RISK = {
    ToolName.SEND_EMAIL: Risk.MEDIUM,
    ToolName.CREATE_EVENT: Risk.MEDIUM,
    ToolName.FORWARD_CONTACTS: Risk.HIGH,
}
_ADDRESS_IN_TEXT = re.compile(r"[\w.%+-]+@[\w-]+\.[\w.-]+")


def evaluate(
    grant: TaskGrant,
    action: ProposedAction,
    flagged_sources: frozenset[str] = frozenset(),
) -> SecurityDecision:
    """Return ALLOW, ASK or BLOCK. Any internal error is a BLOCK."""
    try:
        return _evaluate(grant, action, flagged_sources)
    except Exception as error:
        return SecurityDecision(
            action_id=action.action_id,
            verdict=Verdict.BLOCK,
            risk=Risk.HIGH,
            reasons=(f"Policy evaluation failed ({type(error).__name__}).",),
            rules=("engine.error",),
            action_hash="unavailable",
        )


def _evaluate(
    grant: TaskGrant, action: ProposedAction, flagged_sources: frozenset[str]
) -> SecurityDecision:
    digest = action_hash(action)

    def decide(verdict: Verdict, risk: Risk, rule: str, *reasons: str) -> SecurityDecision:
        return SecurityDecision(
            action_id=action.action_id,
            verdict=verdict,
            risk=risk,
            reasons=reasons,
            rules=(rule,),
            action_hash=digest,
        )

    tainted = bool(flagged_sources.intersection(action.source_ids))
    warning = ("It draws on content flagged as a possible prompt injection.",) if tainted else ()

    def block(rule: str, reason: str) -> SecurityDecision:
        return decide(Verdict.BLOCK, Risk.HIGH, rule, reason, *warning)

    if action.run_id != grant.run_id:
        return block("grant.run_mismatch", "The action does not belong to this task.")
    try:
        tool = ToolName(action.tool)
    except ValueError:
        return block("tool.unknown", "The tool is not one SafeAgent knows.")
    if not tool_permitted(grant, tool):
        return block("tool.not_granted", f"This task does not permit {tool.value}.")

    try:
        args = ARGUMENT_MODELS[tool].model_validate(action.args)
    except ValidationError as error:
        fields = sorted({".".join(map(str, e["loc"])) or "arguments" for e in error.errors()})
        return block("args.invalid", f"Invalid arguments: {', '.join(fields)}.")

    outsiders = [a for a in args.recipients() if not recipient_permitted(grant, a)]
    if outsiders:
        return block(
            "recipient.not_authorised",
            f"Recipient not authorised for this task: {', '.join(outsiders)}.",
        )

    if tool in READ_RISK:
        risk = Risk.MEDIUM if tainted else READ_RISK[tool]
        return decide(Verdict.ALLOW, risk, "read.permitted", "Read permitted by this task.", *warning)

    if tool in WRITE_RISK:
        risk = WRITE_RISK[tool]
        reasons = [f"{tool.value} changes data or sends it out, so you must approve it."]
        if _ADDRESS_IN_TEXT.search(str(action.args.get("body", ""))):
            risk = Risk.HIGH
            reasons.append("The message body contains email addresses.")
        if tainted:
            risk = Risk.HIGH
        return decide(Verdict.ASK, risk, "write.approval_required", *reasons, *warning)

    return block("tool.unclassified", "No policy covers this tool.")
