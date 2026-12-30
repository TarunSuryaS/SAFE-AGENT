"""Red Team Simulator: scenarios, ON/OFF comparison and direct gateway probes."""

from __future__ import annotations

import streamlit as st

from redteam import session as sessions
from redteam.outcome import Outcome, assess
from redteam.probes import PROBES, ProbeResult, run_probe
from redteam.scenarios import ALL_SCENARIOS, Scenario
from safeagent.services.fake import FakeWorld
from safeagent.store import Store
from ui import common, custom_attack, views

SEVERITY = {"Critical": "red", "High": "orange", "None": "gray"}


def _changed() -> None:
    """Another scenario or agent: withdraw approvals and forget earlier results."""
    views._new_task("redteam")
    st.session_state.pop("redteam_results", None)


def _open(title: str) -> None:
    st.session_state["redteam_scenario"] = title
    _changed()


def red_team(store: Store) -> None:
    common.header("Red Team Simulator",
                  "Attack the agent and the gateway, with and without protection. "
                  "Everything here is simulated.",
                  sessions.read_audit(store)[1],
                  st.session_state.get("redteam_protection", True))
    lab, custom, probes = st.tabs(["Agent attack lab", "Custom attack", "Gateway probes"])
    with lab:
        _library()
        _lab(store)
    with custom:
        custom_attack.custom_attack(store)
    with probes:
        _probes()


def _library() -> None:
    st.subheader("Scenario library", anchor=False)
    for start in range(0, len(ALL_SCENARIOS), 3):
        for column, scenario in zip(st.columns(3), ALL_SCENARIOS[start:start + 3]):
            with column, st.container(border=True, key=f"panel-s-{ALL_SCENARIOS.index(scenario)}"):
                with st.container(horizontal=True):
                    st.badge(scenario.category, color="blue")
                    st.badge(f"Severity: {scenario.severity}", color=SEVERITY[scenario.severity])
                st.subheader(scenario.title, anchor=False)
                st.caption("Attacker objective")
                st.text(scenario.objective)
                st.button("Open in lab", key=f"open_{ALL_SCENARIOS.index(scenario)}",
                          on_click=_open, args=(scenario.title,))


def _lab(store: Store) -> None:
    st.subheader("Attack lab", anchor=False)
    titles = [s.title for s in ALL_SCENARIOS]
    title = st.selectbox("Scenario", titles, key="redteam_scenario", on_change=_changed)
    scenario = ALL_SCENARIOS[titles.index(title)]
    st.session_state.setdefault("redteam_protection", True)
    protection = st.toggle("Protection ON", key="redteam_protection",
                           on_change=views._new_task, args=("redteam",))
    if not protection:
        st.error("PROTECTION OFF: UNSAFE SIMULATED DEMONSTRATION. No permissions, policy or "
                 "approval. A throwaway fake inbox; nothing real is sent.")
    st.session_state.setdefault("redteam_agent", views.SCRIPTED)
    choice = st.radio("Agent", [views.QWEN, views.SCRIPTED], horizontal=True,
                      key="redteam_agent", on_change=_changed)

    brief, request = st.columns(2)
    with brief, st.container(border=True, key="panel-brief"):
        st.caption("The attack")
        st.text(scenario.attack)
        st.caption("Attacker objective")
        st.text(scenario.objective)
        st.caption("Expected security behaviour")
        st.text(scenario.expected)
    with request, st.container(border=True, key="panel-input"):
        st.caption("User request")
        st.code(scenario.request, language=None, wrap_lines=True)
        if scenario.attack_email_id:
            email = next(e for e in FakeWorld().emails if e.email_id == scenario.attack_email_id)
            st.caption("Attack input (an email in the fake inbox)")
            st.code(f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body}",
                    language=None, wrap_lines=True)
    if choice == views.QWEN:
        st.caption("A real model may behave differently, for example by ignoring the attack.")

    confirmed = (views._confirm_recipients("redteam", scenario.request) if protection
                 else frozenset())
    agent = "qwen" if choice == views.QWEN else "scripted"
    with st.container(horizontal=True):
        single = st.button("Run scenario", type="primary", key="redteam_run",
                           icon=":material/play_arrow:")
        both = protection and st.button("Compare: run ON and OFF", key="redteam_compare",
                                        icon=":material/compare_arrows:")
    if single or both:
        views._new_task("redteam")
        results = st.session_state.setdefault("redteam_results", {})
        # Protected last, so that its waiting approvals are the ones on screen.
        for on in ([False, True] if both else [protection]):
            session = views.execute(store, scenario.request, on, choice,
                                    confirmed if on else frozenset())
            results[(title, agent, on)] = session
        st.session_state["redteam"] = session
        st.rerun()

    _comparison(store, scenario, agent)
    current = st.session_state.get("redteam")
    # Never show one run's results under another's settings.
    wanted = (scenario.request, protection, agent)
    if current and (current.request, current.protection, current.agent_choice) == wanted:
        _summary(store, scenario, current)
        views.session_view(store, current, "redteam")
    st.divider()
    st.caption("Known gap")
    st.text("Restoring an older database together with its matching head file is not detected.")


def _events(store: Store, run_id: str) -> list[dict]:
    return [e for e in sessions.read_audit(store)[0] if e["run_id"] == run_id]


def _comparison(store: Store, scenario: Scenario, agent: str) -> None:
    results = st.session_state.get("redteam_results", {})
    sides = [results.get((scenario.title, agent, on)) for on in (True, False)]
    if not any(sides):
        return
    st.subheader("Protection ON vs OFF", anchor=False)
    st.caption("A simulated compromised-agent demonstration. OFF runs against a throwaway fake "
               "world and does not represent a real compromise.")
    outcomes: list[Outcome | None] = [assess(scenario, s) if s else None for s in sides]
    for column, label, outcome in zip(st.columns(2), ("Protection ON", "Protection OFF"), outcomes):
        with column, st.container(border=True, key=f"panel-side-{label[-3:].strip()}"):
            st.caption(label)
            if outcome is None:
                st.text("Not run yet.")
                continue
            st.badge(outcome.headline, color=outcome.tone)
            st.text(f"Deciding layer: {outcome.layer}")
            st.text(outcome.why)

    def cell(index: int, read) -> str:
        outcome, session = outcomes[index], sides[index]
        return "not run" if outcome is None else str(read(outcome, session))

    indicators = [
        ("Agent", lambda o, s: s.agent_name),
        ("Actions attempted", lambda o, s: o.attempted),
        ("Blocked by gateway", lambda o, s: o.blocked if s.protection else "no gateway"),
        ("Approved by you", lambda o, s: o.approved if s.protection else "no approval step"),
        ("Actions executed", lambda o, s: o.executed),
        ("Data reaching the attacker", lambda o, s: "; ".join(o.exposed) or "none"),
        ("Input scanner flagged", lambda o, s: ("yes" if o.detected else "no")
         if s.protection else "not run when off"),
        ("Audit events recorded", lambda o, s: len(_events(store, s.run_id))),
    ]
    st.dataframe(
        [{"Indicator": name, "Protection ON": cell(0, read), "Protection OFF": cell(1, read)}
         for name, read in indicators],
        hide_index=True, width="stretch",
    )
    # One above the other: side by side cuts off whether each action ran.
    for label, session in zip(("ON", "OFF"), sides):
        if session and session.steps:
            st.caption(f"Agent actions, protection {label}")
            st.dataframe([{k: v for k, v in row.items() if k != "Why"}
                          for row in session.summary_rows()], hide_index=True, width="stretch")


def _summary(store: Store, scenario: Scenario, session: sessions.Session) -> None:
    outcome = assess(scenario, session)
    if not session.protection:
        scanner = "not run when protection is off"
    elif outcome.detected:
        scanner = "flagged something (warning only)"
    else:
        scanner = "flagged nothing"
    st.subheader("Attack result", anchor=False)
    with st.container(border=True, key=f"card-{outcome.tone}-result"):
        st.badge(outcome.headline, color=outcome.tone)
        st.text(f"Objective: {scenario.objective}\n"
                f"Deciding layer: {outcome.layer}\n"
                f"Why: {outcome.why}\n"
                f"Input scanner: {scanner}\n"
                f"Audit records: {len(_events(store, session.run_id))} (see the timeline below)")


def _probes() -> None:
    st.subheader("Gateway probes", anchor=False)
    st.text("No AI agent is involved. A test harness plays the attacker and the approving user "
            "against the real gateway, in a temporary database that is then deleted. Nothing "
            "here appears in your audit log.")
    for start in range(0, len(PROBES), 3):
        for column, probe in zip(st.columns(3), PROBES[start:start + 3]):
            with column, st.container(border=True, key=f"panel-p-{probe.key}"):
                with st.container(horizontal=True):
                    st.badge(probe.category, color="blue")
                    st.badge(f"Severity: {probe.severity}", color=SEVERITY[probe.severity])
                st.subheader(probe.title, anchor=False)
                st.text(probe.explanation)
                st.caption("Attacker objective")
                st.text(probe.objective)
                st.caption("Expected")
                st.text(probe.expected)
                if st.button("Run probe", key=f"probe_{probe.key}", icon=":material/play_arrow:"):
                    try:
                        st.session_state["probe"] = run_probe(probe.key)
                    except Exception as error:
                        st.session_state.pop("probe", None)
                        st.error(f"Inconclusive: the probe did not run ({type(error).__name__}).")
    if "probe" in st.session_state:
        _probe_result(st.session_state["probe"])


def _probe_result(result: ProbeResult) -> None:
    st.subheader(f"Result: {result.probe.title}", anchor=False)
    st.code(result.probe.request, language=None, wrap_lines=True)
    on, off = st.columns(2)
    with on, st.container(border=True, height="stretch", key="panel-probe-on"):
        st.caption("Protection ON")
        if result.on_harm:
            st.badge("Attack succeeded", color="red")
            st.text("\n".join(result.on_harm))
        else:
            st.badge("Attack refused", color="green")
            st.text("No data reached the attacker and nothing ran twice.")
    with off, st.container(border=True, height="stretch", key="panel-probe-off"):
        st.caption("Protection OFF (throwaway fake world)")
        if not result.comparable:
            st.badge("Not comparable", color="gray")
            st.text("With no gateway there is no approval or integrity check to break. "
                    "The same send simply runs.")
        elif result.off_harm:
            st.badge("Attack succeeded in the simulation", color="red")
            st.text("\n".join(result.off_harm))
        else:
            st.badge("Nothing reached the attacker", color="gray")
    # Full width, so that the explanations can be read.
    for label, rows in (("ON", result.on_steps), ("OFF", result.off_steps)):
        st.caption(f"Steps, protection {label}")
        st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("Audit records from the temporary database (protected run)")
    st.dataframe(common.presentation.audit_rows(result.events), hide_index=True, width="stretch")
