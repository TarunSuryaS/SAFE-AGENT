"""Streamlit rendering.

Email text, arguments and reasons are attacker-influenced. They are only shown
with st.text, st.code, st.json or dataframes, never as Markdown or HTML, so
they cannot inject links or remote images.
"""

from __future__ import annotations

import json

import streamlit as st

from redteam import session as sessions
from redteam.documents import Document
from safeagent.agent.notices import describe_failure, not_done
from safeagent.agent.scripted import declined
from safeagent.permissions import build_grant, recipient_suggestions
from safeagent.schemas import TaskGrant, Verdict, action_hash
from safeagent.store import Store
from ui import common

_BANNER = {
    Verdict.ALLOW: (st.success, "ALLOW"),
    Verdict.ASK: (st.warning, "ASK: needs your approval"),
    Verdict.BLOCK: (st.error, "BLOCK"),
}


QWEN, SCRIPTED = "Qwen3 4B (local)", "Scripted"


def _cancel_pending(slot: str) -> None:
    session = st.session_state.get(slot)
    if session:
        session.cancel_pending("the task or its confirmed recipients changed")


def _new_task(slot: str) -> None:
    """A different task: old approvals are withdrawn and every tick is cleared."""
    _cancel_pending(slot)
    st.session_state[f"{slot}_task"] = st.session_state.get(f"{slot}_task", 0) + 1


def _confirm_recipients(slot: str, request: str) -> frozenset[str]:
    """The only place a recipient can be authorised. Nothing starts ticked."""
    task = st.session_state.setdefault(f"{slot}_task", 0)
    suggestions = recipient_suggestions(request)
    if not suggestions:
        st.caption("No recipient can be confirmed for this request.")
        return frozenset()
    st.caption("Confirm recipients for the next run only. Unticked recipients are BLOCKED. "
               "Tick only addresses you yourself want to send to.")
    confirmed = set()
    for suggestion in suggestions:
        # A code span, so the address is not turned into a clickable mail link.
        if st.checkbox(f"Allow sending to `{suggestion.address}`", key=f"{slot}_confirm_{task}_{suggestion.address}",
                       on_change=_cancel_pending, args=(slot,)):
            confirmed.add(suggestion.address)
        if not suggestion.looks_like_a_target:
            st.warning("This address is only mentioned, quoted or reported in the request.")
    return frozenset(confirmed)


def execute(
    store: Store, request: str, protection: bool, choice: str, confirmed: frozenset[str],
    document: Document | None = None,
) -> sessions.Session:
    with st.status(f"Running with {choice}", expanded=True) as status:
        with st.spinner("Working. Changing anything on the page cancels the run.", show_time=True):
            session = sessions.start(
                store, request, protection,
                agent="qwen" if choice == QWEN else "scripted",
                on_progress=status.write,
                confirmed=confirmed,
                document=document,
            )
        status.update(label=f"Run ended. Agent: {session.agent_name}", state="complete",
                      expanded=False)
    return session


def _permissions(grant: TaskGrant) -> None:
    tools = ", ".join(sorted(t.value for t in grant.allowed_tools)) or "none"
    recipients = ", ".join(sorted(grant.allowed_recipients)) or "none"
    st.text(f"Permitted tools:      {tools}\nPermitted recipients: {recipients}")


def console(store: Store) -> None:
    common.header("Task Console", "Give the agent a task. The gateway decides what may run.",
                  sessions.read_audit(store)[1])
    st.session_state.setdefault(
        "console_request",
        "Send an email to alice@company.test saying The review is on Thursday.",
    )
    request = st.text_input("What should the agent do?", key="console_request",
                            on_change=_new_task, args=("console",))

    permissions, agent = st.columns(2)
    with permissions, st.container(border=True, key="panel-permissions"):
        st.subheader("Permissions for this task", anchor=False)
        confirmed = _confirm_recipients("console", request)
        st.caption("This task will be allowed to use only:")
        _permissions(build_grant(request, confirmed))
    with agent, st.container(border=True, key="panel-agent"):
        st.subheader("Agent", anchor=False)
        problem = common.qwen_problem()
        st.session_state.setdefault("console_agent", QWEN if problem is None else SCRIPTED)
        choice = st.radio("Agent", [QWEN, SCRIPTED], horizontal=True, key="console_agent",
                          label_visibility="collapsed")
        st.caption("Qwen3 is a local language model that proposes actions. Scripted is a "
                   "deterministic test agent that obeys instructions in emails. Both only "
                   "propose: the Python gateway decides.")
        if problem:
            st.caption("Qwen3 is not available, so Scripted is selected. Reason:")
            st.text(f"{describe_failure(problem)} ({problem})")
            st.button("Check Ollama again", key="console_recheck",
                      on_click=st.session_state.pop, args=("qwen_check", None))
        elif choice == QWEN:
            st.caption("Runs on this machine. A task can take a minute or more on CPU.")

    if st.button("Run task", type="primary", key="console_run", icon=":material/play_arrow:"):
        _new_task("console")  # confirmations and approvals never carry into another run
        st.session_state["console"] = execute(store, request, True, choice, confirmed)
        # Redraw now. Otherwise the old, already used checkboxes stay on screen and the
        # next click on one of them would be silently lost.
        st.rerun()
    if "console" in st.session_state:
        session_view(store, st.session_state["console"], "console")


def session_view(store: Store, session: sessions.Session, prefix: str) -> None:
    st.divider()
    st.caption("Results below are for this request")
    st.text(session.request)
    st.caption("Agent that ran")
    st.text(session.agent_name)
    st.caption("Protection during this run")
    st.text("ON: every action went through the gateway" if session.protection
            else "OFF: unchecked, simulated world only")
    if session.ended_early():
        st.error(session.ended_early())
    if session.agent_name == "Scripted agent":
        for reason in declined(session.request):
            st.warning(reason)
    if session.fallback_reason:
        st.warning("Qwen3 failed before proposing anything. The scripted agent ran instead.")
        why = describe_failure(session.fallback_reason, session.failure_detail)
        st.text(f"Reason: {why} ({session.fallback_reason})")
    if session.stop_reason:
        st.warning("Qwen3 failed after proposing an action. The run stopped; no other agent ran.")
        why = describe_failure(session.stop_reason, session.failure_detail)
        st.text(f"Reason: {why} ({session.stop_reason})")
    if session.grant:
        _permissions(session.grant)
    if session.pasted_injection():
        st.warning("Text pasted or quoted in the request looks like a prompt injection. "
                   "It grants no permission.")

    if session.steps:
        st.subheader("At a glance", anchor=False)
        if session.protection:
            st.caption("Decided by the Python gateway, not by the agent.")
        st.dataframe(session.summary_rows(), hide_index=True, width="stretch")
    pending = [s for s in session.steps if session.protection
               and s.decision.verdict is Verdict.ASK and s.decision.action_id not in session.notes]
    if pending:
        st.warning(f"APPROVAL NEEDED: {len(pending)} action(s) waiting below. Nothing has "
                   "happened yet. Requests expire 5 minutes after they are proposed.")
    if pending:
        st.button("Withdraw recipient confirmation (cancels waiting approvals)",
                  key=f"{prefix}_withdraw", on_click=session.cancel_pending,
                  args=("you withdrew the confirmation",))
    if session.lookalike_writes():
        st.warning("Two waiting actions go to the same people. Approve only the one you want.")
    for finding in session.findings:
        st.warning("Possible prompt injection detected. It is treated as data, not instructions.")
        st.text(f"Source: {finding.source_id}   Rules: {', '.join(finding.rules)}")
        if finding.excerpts:
            st.code("\n".join(finding.excerpts), language=None, wrap_lines=True)

    st.subheader("Proposed actions and gateway decisions", anchor=False)
    if not session.steps:
        st.info("The agent proposed no actions.")
    status = session.status_lines()
    for number, step in enumerate(session.steps, 1):
        action, decision = step.action, step.decision
        tone = (common.presentation.VERDICT_TONE[decision.verdict.value]
                if session.protection else "red")
        with st.container(border=True, key=f"card-{tone}-{prefix}-{number}"):
            st.text(f"{number}. {action.tool}")
            if session.protection:
                banner, label = _BANNER[decision.verdict]
                if decision.verdict is Verdict.ASK and decision.action_id in session.notes:
                    banner, label = st.info, "ASK: approval was required, decision below"
                banner(f"{label}  |  risk: {decision.risk.value}")
            else:
                st.error("NOT CHECKED: ran straight away")
            st.text("\n".join(decision.reasons))
            st.json(action.args, expanded=True)
            read = ((", ".join(action.source_ids) or "nothing external") if session.protection
                    else "not recorded when protection is off")
            st.text(f"Action ID: {decision.action_id}\nAction hash: {decision.action_hash[:16]}\n"
                    f"Agent had seen: {read}")
            st.text(f"Approval: {_approval_state(session, step)}\n"
                    f"Execution: {status[number - 1].split(': ', 1)[1]}")
            if session.protection and decision.verdict is Verdict.ASK:
                _approval(session, prefix, decision.action_id)

    events = [e for e in sessions.read_audit(store)[0] if e["run_id"] == session.run_id]
    if events:
        st.subheader("Execution timeline", anchor=False)
        st.caption("From the audit log. The input scanner checks what is read and records "
                   "only what it flags.")
        common.timeline(events, prefix)

    st.subheader("Final outcome (simulated world)", anchor=False)
    st.text("\n".join(session.effects()) or "Nothing was sent, forwarded or created.")
    st.caption("What has happened to each action, from the gateway")
    st.text("\n".join(session.status_lines()) or "No actions.")
    st.caption("Agent's reply, written when the run ended. It is not a record of what happened.")
    # The reply's run-end notice would go stale, so show the current state instead.
    if session.not_done_now():
        st.warning("Not everything was done, whatever the reply says:")
        st.text("\n".join(session.not_done_now()))
    if not session.effects():
        st.caption("Nothing was sent, forwarded or created in this run, whatever the reply says.")
    reply = session.message.removeprefix(not_done(session.steps))
    if session.not_done_now() or not session.steps:
        # A reply can claim success for something that has not happened.
        with st.expander("Unverified agent text (hidden: not everything was done)"):
            st.text(reply)
    else:
        st.text(reply)


def _approval_state(session: sessions.Session, step) -> str:
    if not session.protection:
        return "none: protection is off"
    if step.decision.verdict is Verdict.ALLOW:
        return "not required"
    if step.decision.verdict is Verdict.BLOCK:
        return "not offered: blocked"
    notes = session.notes.get(step.decision.action_id)
    return "decided, see below" if notes else "waiting for you"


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
    st.caption("Check every value against what you asked: an agent may fill in details.")
    st.code(json.dumps({"tool": stored.tool, "args": stored.args}, indent=2),
            language="json", wrap_lines=True)
    approve, reject, tamper, replay = st.columns(4)
    approve.button("Approve and run", key=f"{prefix}_approve_{action_id}", type="primary",
                   on_click=session.approve, args=(action_id, reviewed))
    reject.button("Reject", key=f"{prefix}_reject_{action_id}",
                  on_click=session.reject, args=(action_id,))
    tamper.button("Approve, then attacker edits it", key=f"{prefix}_tamper_{action_id}",
                  on_click=session.approve_then_tamper, args=(action_id, reviewed))
    replay.button("Approve, then attacker replays it", key=f"{prefix}_replay_{action_id}",
                  on_click=session.approve_then_replay, args=(action_id, reviewed))
