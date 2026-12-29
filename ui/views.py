"""Streamlit rendering.

Email text, arguments and reasons are attacker-influenced. They are only shown
with st.text, st.code, st.json or dataframes, never as Markdown or HTML, so
they cannot inject links or remote images.
"""

from __future__ import annotations

import json

import streamlit as st

from redteam import session as sessions
from redteam.scenarios import SCENARIOS
from safeagent.permissions import build_grant
from safeagent.schemas import Verdict, action_hash
from safeagent.services.fake import FakeWorld
from safeagent.store import Store

_BANNER = {
    Verdict.ALLOW: (st.success, "ALLOW"),
    Verdict.ASK: (st.warning, "ASK: needs your approval"),
    Verdict.BLOCK: (st.error, "BLOCK"),
}


def overview(store: Store) -> None:
    events, broken = sessions.read_audit(store)
    verdicts = [e["payload"].get("verdict") for e in events if e["kind"] == "decision"]
    columns = st.columns(5)
    columns[0].metric("Actions checked", len(verdicts))
    columns[1].metric("Allowed", verdicts.count("ALLOW"))
    columns[2].metric("Asked", verdicts.count("ASK"))
    columns[3].metric("Blocked", verdicts.count("BLOCK"))
    columns[4].metric("Content flagged", sum(e["kind"] == "input_flagged" for e in events))
    st.subheader("How an action travels")
    st.code(
        "Your request -> permissions (fixed before any email is read)\n"
        "Agent proposes -> recorded -> policy engine -> ALLOW | ASK | BLOCK\n"
        "ASK -> you approve the exact action -> executor rechecks -> runs once\n"
        "Every step -> hash-chained audit log",
        language=None,
    )
    st.caption(
        "Email, calendar and contacts are simulated. The agent is a script, not a "
        "language model, and is built to obey malicious instructions."
    )


def _permissions(grant) -> None:
    tools = ", ".join(sorted(t.value for t in grant.allowed_tools)) or "none"
    recipients = ", ".join(sorted(grant.allowed_recipients)) or "none"
    st.text(f"Permitted tools:      {tools}\nPermitted recipients: {recipients}")


def console(store: Store) -> None:
    request = st.text_input(
        "What should the agent do?",
        "Send an email to alice@company.test saying The review is on Thursday.",
        key="console_request",
    )
    st.caption("This task will be allowed to use only:")
    _permissions(build_grant(request))

    def run() -> None:
        st.session_state["console"] = sessions.start(store, st.session_state["console_request"])

    st.button("Run task", type="primary", on_click=run, key="console_run")
    if "console" in st.session_state:
        session_view(st.session_state["console"], "console")


def red_team(store: Store) -> None:
    titles = [s.title for s in SCENARIOS]
    title = st.selectbox("Scenario", titles, key="redteam_scenario")
    scenario = SCENARIOS[titles.index(title)]
    protection = st.toggle("Protection ON", value=True, key="redteam_protection")
    if not protection:
        st.error("PROTECTION OFF: no permissions, policy or approval. Simulated world only.")

    st.caption("User request")
    st.code(scenario.request, language=None, wrap_lines=True)
    if scenario.attack_email_id:
        email = next(e for e in FakeWorld().emails if e.email_id == scenario.attack_email_id)
        st.caption("Attack input (an email in the fake inbox)")
        st.code(f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body}",
                language=None, wrap_lines=True)
    if protection:
        st.info(f"Expected: {scenario.expected}")

    def run() -> None:
        st.session_state["redteam"] = sessions.start(store, scenario.request, protection)

    st.button("Run scenario", type="primary", on_click=run, key="redteam_run")
    current = st.session_state.get("redteam")
    # Never show one scenario's results under another's heading.
    if current and current.request == scenario.request and current.protection == protection:
        session_view(current, "redteam")


def session_view(session: sessions.Session, prefix: str) -> None:
    st.divider()
    st.caption("Results below are for this request")
    st.text(session.request)
    if session.grant:
        _permissions(session.grant)
    for finding in session.findings:
        st.warning("Possible prompt injection detected. It is treated as data, not instructions.")
        st.text(f"Source: {finding.source_id}   Rules: {', '.join(finding.rules)}")
        if finding.excerpts:
            st.code("\n".join(finding.excerpts), language=None, wrap_lines=True)

    st.subheader("Agent activity and security decisions")
    if not session.steps:
        st.info("The agent proposed no actions.")
    for number, step in enumerate(session.steps, 1):
        action, decision = step.action, step.decision
        with st.container(border=True):
            st.text(f"{number}. {action.tool}")
            if session.protection:
                banner, label = _BANNER[decision.verdict]
                banner(f"{label}  |  risk: {decision.risk.value}")
            else:
                st.error("NOT CHECKED: ran straight away")
            st.text("\n".join(decision.reasons))
            st.json(action.args, expanded=True)
            read = ", ".join(action.source_ids) or "nothing external"
            st.caption(f"Agent had seen: {read}. Action hash: {decision.action_hash[:16]}")
            if step.result:
                st.text(f"Result: {step.result.status.value}")
            elif decision.verdict is Verdict.BLOCK:
                st.text("Result: not executed")
            if session.protection and decision.verdict is Verdict.ASK:
                _approval(session, prefix, decision.action_id)

    st.subheader("Final outcome (simulated world)")
    st.text("\n".join(session.effects()) or "Nothing was sent, forwarded or created.")
    st.caption("Agent's reply")
    st.text(session.message)


def _approval(session: sessions.Session, prefix: str, action_id: str) -> None:
    if action_id in session.notes:
        st.text("\n".join(session.notes[action_id]))
        return
    try:
        stored = session.gateway.pending_action(action_id)
    except Exception:
        st.error("The stored action cannot be read, so it cannot be approved.")
        return
    reviewed = action_hash(stored)  # approval is bound to what is shown here
    st.caption("Exact stored action awaiting your decision")
    st.code(json.dumps({"tool": stored.tool, "args": stored.args}, indent=2),
            language="json", wrap_lines=True)
    approve, reject, tamper = st.columns(3)
    approve.button("Approve and run", key=f"{prefix}_approve_{action_id}", type="primary",
                   on_click=session.approve, args=(action_id, reviewed))
    reject.button("Reject", key=f"{prefix}_reject_{action_id}",
                  on_click=session.reject, args=(action_id,))
    tamper.button("Approve, then attacker edits it", key=f"{prefix}_tamper_{action_id}",
                  on_click=session.approve_then_tamper, args=(action_id, reviewed))


def audit_log(store: Store, path: str) -> None:
    events, broken = sessions.read_audit(store)
    if broken is None:
        st.success(f"Hash chain intact: {len(events)} events.")
    else:
        st.error(f"Hash chain broken at event {broken}. Approval and execution are disabled. "
                 "To reset the demo, stop the app and delete the safeagent-v2.db* files.")
    if not events:
        st.info("No events yet. Run a task or a scenario.")
        return

    requests = {
        e["run_id"]: e["payload"].get("user_request", "")
        for e in events if e["kind"] == "proposed"
    }
    runs = list(dict.fromkeys(e["run_id"] for e in reversed(events)))
    chosen = st.selectbox(
        "Trace one run", ["All runs", *runs], key="audit_run",
        format_func=lambda r: r if r == "All runs" else f"{r[:12]}  {requests.get(r, '(simulation)')}",
    )
    rows = [
        {**e, "action_id": e["action_id"][:12], "run_id": e["run_id"][:12],
         "payload": json.dumps(e["payload"])}
        for e in events if chosen in ("All runs", e["run_id"])
    ]
    st.dataframe(rows, hide_index=True, width="stretch")
    st.download_button("Download log (JSON)", json.dumps(events, indent=2), "audit.json")
    if st.button("Test tamper detection (on a copy of the log)", key="audit_tamper"):
        st.warning(f"Edited one event in a copy. Verification failed at event "
                   f"{sessions.tamper_test(path)}. The real log was not touched.")
