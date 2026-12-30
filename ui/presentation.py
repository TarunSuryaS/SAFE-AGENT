"""Turns audit events into what the dashboard shows. No Streamlit, no decisions.

Labels and tones come from the fixed tables here. Anything an attacker could
influence is returned as `detail` or in row values, which are shown as plain text.
"""

from __future__ import annotations

import json
from typing import Any, NamedTuple

GREEN, AMBER, RED, BLUE = "green", "orange", "red", "blue"
VERDICT_TONE = {"ALLOW": GREEN, "ASK": AMBER, "BLOCK": RED}

# kind -> (component, title, badge, tone)
_EVENTS = {
    "agent_selected": ("Agent", "Agent selected", "AGENT", BLUE),
    "agent_fallback": ("Agent", "Scripted agent took over", "FALLBACK", AMBER),
    "agent_stopped": ("Agent", "Run stopped", "STOPPED", RED),
    "model_response_rejected": ("Reply validator", "Model reply refused", "REFUSED", AMBER),
    "proposed": ("Action recorder", "Action proposed and recorded", "PROPOSED", BLUE),
    "decision": ("Policy engine", "Gateway decision", "", BLUE),
    "duplicate_proposal": ("Gateway", "Repeat of an earlier action", "DUPLICATE", BLUE),
    "proposal_refused": ("Gateway", "Proposal refused", "BLOCK", RED),
    "input_flagged": ("Input scanner", "Possible prompt injection (warning only)", "FLAGGED", AMBER),
    "approved": ("Approval", "Approved", "APPROVED", GREEN),
    "rejected": ("Approval", "Rejected or withdrawn", "REJECTED", RED),
    "approval_refused": ("Approval", "Approval refused", "REFUSED", RED),
    "execution_started": ("Executor", "Checks passed, execution started", "STARTED", BLUE),
    "executed": ("Simulated service", "Action executed", "EXECUTED", GREEN),
    "failed": ("Simulated service", "Action failed", "FAILED", RED),
    "execution_refused": ("Executor", "Execution refused", "REFUSED", RED),
    "unprotected_simulation": ("Unprotected simulation", "Ran with no checks", "NOT CHECKED", RED),
}


class Event(NamedTuple):
    seq: int
    time: str
    component: str
    title: str
    badge: str
    tone: str
    detail: str  # may contain attacker-influenced text


def _readable(value: Any) -> Any:
    """Shorten the log's redaction marker for reading. The log keeps the hash."""
    if isinstance(value, dict):
        if "redacted_chars" in value:
            return f"[{value['redacted_chars']} characters, redacted]"
        return {k: _readable(v) for k, v in value.items()}
    return value


def _detail(kind: str, payload: dict[str, Any]) -> str:
    if kind == "decision":
        return " ".join(map(str, payload.get("reasons", [])))
    if kind in ("proposed", "unprotected_simulation"):
        text = f"{payload.get('tool', '')} {json.dumps(_readable(payload.get('args', {})), ensure_ascii=False)}"
        return f"{text}  ->  {payload['outcome']}" if "outcome" in payload else text
    if kind == "input_flagged":
        rules = ", ".join(map(str, payload.get("rules", [])))
        return f"Source {payload.get('source_id', '?')}. Rules: {rules}"
    return ", ".join(
        f"{key}: {value}" for key, value in payload.items()
        if value not in (None, "") and not key.endswith("hash") and key != "expires_at"
    )


def describe(event: dict[str, Any]) -> Event:
    kind, payload = event["kind"], event["payload"]
    component, title, badge, tone = _EVENTS.get(kind, ("Gateway", "Other event", "EVENT", BLUE))
    if kind == "decision":
        verdict = payload.get("verdict")
        badge = verdict if verdict in VERDICT_TONE else "UNKNOWN"
        tone = VERDICT_TONE.get(badge, RED)
    detail = _detail(kind, payload)
    if kind not in _EVENTS:
        detail = f"{kind}: {detail}"
    return Event(event["seq"], event["ts"][11:19], component, title, badge, tone, detail)


def counts(events: list[dict[str, Any]]) -> dict[str, int]:
    """Totals over the audit log. Unchecked simulation runs are not evaluations."""
    verdicts = [e["payload"].get("verdict") for e in events if e["kind"] == "decision"]
    refused = sum(e["kind"] == "proposal_refused" for e in events)
    return {
        "evaluated": len(verdicts) + refused,
        "allowed": verdicts.count("ALLOW"),
        "asked": verdicts.count("ASK"),
        "blocked": verdicts.count("BLOCK") + refused,
        "flagged": sum(e["kind"] == "input_flagged" for e in events),
    }


_STATUS_KINDS = {
    "approved": "approved", "rejected": "rejected", "execution_started": "started",
    "executed": "executed", "failed": "failed",
}


def audit_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per event, newest first, with its action's tool, verdict and state."""
    tools: dict[str, str] = {}
    verdicts: dict[str, str] = {}
    states: dict[str, str] = {}
    for event in events:
        action, kind, payload = event["action_id"], event["kind"], event["payload"]
        if "tool" in payload:
            tools[action] = str(payload["tool"])
        if kind == "decision":
            verdict = str(payload.get("verdict", ""))
            verdicts[action] = verdict
            states[action] = {"ASK": "awaiting approval", "BLOCK": "blocked"}.get(verdict, "not run")
        elif kind in _STATUS_KINDS:
            states[action] = _STATUS_KINDS[kind]
        elif kind == "unprotected_simulation":
            states[action] = f"{payload.get('outcome', '')} (unchecked)"
    rows = []
    for event in reversed(events):
        action = event["action_id"]
        shown = describe(event)
        rows.append({
            "#": event["seq"],
            "Time": event["ts"][:19].replace("T", " "),
            "Event": event["kind"],
            "Tool": tools.get(action, ""),
            "Decision": verdicts.get(action, ""),
            "Action status": states.get(action, ""),
            "Explanation": shown.detail,
            "Task ID": event["run_id"][:12],
            "Action ID": action[:12],
            "Full record": json.dumps(event["payload"]),
        })
    return rows


def filter_rows(
    rows: list[dict[str, Any]], text: str = "", decisions: list[str] | None = None,
    kinds: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Display filtering only. The log itself is never changed."""
    needle = text.strip().lower()
    return [
        row for row in rows
        if (not needle or needle in " ".join(map(str, row.values())).lower())
        and (not decisions or row["Decision"] in decisions)
        and (not kinds or row["Event"] in kinds)
    ]
