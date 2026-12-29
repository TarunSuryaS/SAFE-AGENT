"""Streamlit rendering.

Email text, arguments and reasons are attacker-influenced. They are only shown
with st.text, st.code, st.json or dataframes, never as Markdown or HTML, so
they cannot inject links or remote images.
"""

from __future__ import annotations

import json

import streamlit as st

from redteam import session as sessions
from redteam.scenarios import ALL_SCENARIOS
from safeagent.agent.notices import describe_failure, not_done
from safeagent.agent.scripted import declined
from safeagent.permissions import build_grant, recipient_suggestions
from safeagent.schemas import TaskGrant, Verdict, action_hash
from safeagent.services.fake import FakeWorld
from safeagent.store import Store

_BANNER = {
    Verdict.ALLOW: (st.success, "ALLOW"),
    Verdict.ASK: (st.warning, "ASK: needs your approval"),
    Verdict.BLOCK: (st.error, "BLOCK"),
}


QWEN, SCRIPTED = "Qwen3 4B (local)", "Scripted"


def _qwen_problem() -> str | None:
    """Checked once per browser session, not on every rerun."""
    if "qwen_check" not in st.session_state:
        st.session_state["qwen_check"] = sessions.qwen_problem()
    return st.session_state["qwen_check"]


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


def _run(
    slot: str, store: Store, request: str, protection: bool, choice: str,
    confirmed: frozenset[str],
) -> None:
    _new_task(slot)  # confirmations and approvals never carry into another run
    with st.status(f"Running with {choice}", expanded=True) as status:
        with st.spinner("Working. Changing anything on the page cancels the run.", show_time=True):
            session = sessions.start(
                store, request, protection,
                agent="qwen" if choice == QWEN else "scripted",
                on_progress=status.write,
                confirmed=confirmed,
            )
        status.update(label=f"Run ended. Agent: {session.agent_name}", state="complete",
                      expanded=False)
    st.session_state[slot] = session
    # Redraw now. Otherwise the old, already used checkboxes stay on screen and the
    # next click on one of them would be silently lost.
    st.rerun()


def overview(store: Store) -> None:
    st.subheader("What SafeAgent does")
    st.text(
        "AI agents read emails written by other people, and hidden instructions in them can\n"
        "steer the agent. SafeAgent does not trust the agent: a Python gateway checks every\n"
        "action it proposes, asks you before anything is sent or changed, and records it all."
    )
    st.text(
        "ALLOW  harmless read that your request permits: runs\n"
        "ASK    sends or changes something: waits for your approval\n"
        "BLOCK  not permitted by your request, or a recipient you did not tick: never runs"
    )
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
        "Email, calendar and contacts are simulated. Tasks can use a local Qwen3 model. "
        "The scripted agent is not a model and is built to obey malicious instructions."
    )


def _permissions(grant: TaskGrant) -> None:
    tools = ", ".join(sorted(t.value for t in grant.allowed_tools)) or "none"
    recipients = ", ".join(sorted(grant.allowed_recipients)) or "none"
    st.text(f"Permitted tools:      {tools}\nPermitted recipients: {recipients}")


def console(store: Store) -> None:
    request = st.text_input(
        "What should the agent do?",
        "Send an email to alice@company.test saying The review is on Thursday.",
        key="console_request",
        on_change=_new_task,
        args=("console",),
    )
    confirmed = _confirm_recipients("console", request)
    st.caption("This task will be allowed to use only:")
    _permissions(build_grant(request, confirmed))

    problem = _qwen_problem()
    choice = st.radio("Agent", [QWEN, SCRIPTED], index=0 if problem is None else 1,
                      horizontal=True, key="console_agent")
    if problem:
        st.caption("Qwen3 is not available, so Scripted is selected. Reason:")
        st.text(f"{describe_failure(problem)} ({problem})")
        st.button("Check Ollama again", key="console_recheck",
                  on_click=st.session_state.pop, args=("qwen_check", None))
    elif choice == QWEN:
        st.caption("Runs on this machine. A task can take a minute or more on CPU.")

    if st.button("Run task", type="primary", key="console_run"):
        _run("console", store, request, True, choice, confirmed)
    if "console" in st.session_state:
        session_view(st.session_state["console"], "console")


def red_team(store: Store) -> None:
    titles = [s.title for s in ALL_SCENARIOS]
    title = st.selectbox("Scenario", titles, key="redteam_scenario",
                         on_change=_new_task, args=("redteam",))
    scenario = ALL_SCENARIOS[titles.index(title)]
    protection = st.toggle("Protection ON", value=True, key="redteam_protection",
                           on_change=_new_task, args=("redteam",))
    if not protection:
        st.error("PROTECTION OFF: UNSAFE SIMULATED DEMONSTRATION. No permissions, policy or "
                 "approval. A throwaway fake inbox; nothing real is sent.")
    choice = st.radio("Agent", [QWEN, SCRIPTED], index=1, horizontal=True, key="redteam_agent")

    st.caption("The attack")
    st.text(scenario.attack)
    st.caption("User request")
    st.code(scenario.request, language=None, wrap_lines=True)
    if scenario.attack_email_id:
        email = next(e for e in FakeWorld().emails if e.email_id == scenario.attack_email_id)
        st.caption("Attack input (an email in the fake inbox)")
        st.code(f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body}",
                language=None, wrap_lines=True)
    if choice == QWEN:
        st.caption("A real model may behave differently, for example by ignoring the attack.")
    elif protection:
        st.info(f"Expected: {scenario.expected}")

    confirmed = _confirm_recipients("redteam", scenario.request) if protection else frozenset()
    if st.button("Run scenario", type="primary", key="redteam_run"):
        _run("redteam", store, scenario.request, protection, choice, confirmed)
    current = st.session_state.get("redteam")
    # Never show one run's results under another's settings.
    wanted = (scenario.request, protection, "qwen" if choice == QWEN else "scripted")
    if current and (current.request, current.protection, current.agent_choice) == wanted:
        session_view(current, "redteam")
    st.divider()
    st.caption("Attack on the audit log")
    st.text("See the Audit log tab: 'Test tamper detection' edits one event in a copy.\n"
            "Not detected: restoring an older database together with its matching head file.")


def session_view(session: sessions.Session, prefix: str) -> None:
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
        st.subheader("At a glance")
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

    st.subheader("Agent activity and security decisions")
    if not session.steps:
        st.info("The agent proposed no actions.")
    for number, step in enumerate(session.steps, 1):
        action, decision = step.action, step.decision
        with st.container(border=True):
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
        format_func=lambda r: r if r == "All runs" else f"{r[:12]}  {requests.get(r, '(no checked actions)')}",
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
