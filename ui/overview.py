"""Overview and Security Activity: what the gateway has actually recorded."""

from __future__ import annotations

import streamlit as st

from redteam import session as sessions
from safeagent.agent.notices import describe_failure
from safeagent.store import Store
from ui import common


def overview(store: Store) -> None:
    events, broken = sessions.read_audit(store)
    common.header("Overview", "What SafeAgent is doing on this machine, from its audit log.", broken)
    totals = common.presentation.counts(events)
    cards = [
        ("Actions evaluated", totals["evaluated"], ":material/fact_check:",
         "Proposals decided by the gateway"),
        ("Allowed", totals["allowed"], ":material/check_circle:", "Permitted reads"),
        ("Blocked", totals["blocked"], ":material/block:", "Refused by policy"),
        ("Pending approvals", sessions.pending_approvals(store), ":material/pending_actions:",
         "Unexpired requests in the database"),
    ]
    for column, (label, value, icon, caption) in zip(st.columns(4), cards, strict=True):
        with column, st.container(border=True, height="stretch", key=f"panel-kpi-{label.split()[0]}"):
            st.metric(label, value, icon=icon)
            st.caption(caption)

    activity, posture = st.columns([3, 2], gap="large")
    with activity:
        st.subheader("Recent activity", anchor=False)
        if events:
            common.timeline(events[::-1][:10], "recent")
            st.caption("Newest first. The full record is on the Audit Log page.")
        else:
            st.info("Nothing recorded yet. Run a task or a Red Team scenario.")
    with posture, st.container(border=True, key="panel-posture"):
        _posture(totals, broken)

    st.subheader("How an action travels", anchor=False)
    st.code(
        "Your request -> permissions (fixed before any email is read)\n"
        "Agent proposes -> recorded -> policy engine -> ALLOW | ASK | BLOCK\n"
        "ASK -> you approve the exact action -> executor rechecks -> runs once\n"
        "Every step -> hash-chained audit log",
        language=None, wrap_lines=True,
    )


def _posture(totals: dict[str, int], broken: int | None) -> None:
    st.subheader("Security posture", anchor=False)
    st.caption("Configuration, not a guarantee of safety.")

    with _row("Task Console"):
        st.badge("ENFORCING", color="green")
    with _row("Red Team Simulator"):
        if st.session_state.get("redteam_protection", True):
            st.badge("Protection ON", color="green")
        else:
            st.badge("OFF (simulation only)", color="red")
    problem = common.qwen_problem()
    with _row("Local model"):
        if problem is None:
            st.badge("REACHABLE", color="green")
        else:
            st.badge("NOT AVAILABLE", color="orange")
    with _row("Audit chain"):
        if broken is None:
            st.badge("VERIFIED", color="green")
        else:
            st.badge(f"BROKEN at event {broken}", color="red")

    selected = st.session_state.get("console_agent")
    default = "Qwen3 4B (local)" if problem is None else "Scripted"
    st.caption("Task Console agent")
    st.text(selected or f"{default}, by default")
    st.caption("Local model, checked once for this browser session")
    if problem is None:
        st.text("Ollama answered and lists qwen3:4b. A run can still fail.")
    else:
        st.text(describe_failure(problem)
                + (". Whether it is installed cannot be checked." if problem == "unreachable"
                   else "."))
        st.button("Check again", key="overview_recheck",
                  on_click=st.session_state.pop, args=("qwen_check", None))
    st.caption("Service adapters")
    st.text("Email, calendar, contacts: simulated, in memory.\nNo real service is connected.")
    st.caption("Content flagged by the input scanner")
    st.text(str(totals["flagged"]))


def _row(label: str):
    """A label on the left, its badge on the right."""
    row = st.container(horizontal=True, horizontal_alignment="distribute",
                       vertical_alignment="center")
    row.caption(label)
    return row


def security_activity(store: Store) -> None:
    events, broken = sessions.read_audit(store)
    common.header("Security Activity",
                  "Only the events where something was stopped, questioned or flagged.", broken)
    notable = [e for e in events[::-1]
               if common.presentation.describe(e).tone in ("red", "orange")]
    if not notable:
        st.info("Nothing has been blocked, refused, flagged or queued for approval yet.")
        return
    st.caption(f"{len(notable)} events, newest first. Showing up to 100.")
    common.timeline(notable[:100], "notable")
