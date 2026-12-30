"""Overview, navigation, attack results, gateway probes and the audit view."""

import ast
import copy
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import goto, start_confirmed, tick
from streamlit.testing.v1 import AppTest

from redteam import session as sessions
from redteam.outcome import assess
from redteam.probes import PROBES, run_probe
from redteam.scenarios import ALL_SCENARIOS
from safeagent.schemas import utcnow
from safeagent.store import Store
from ui import presentation

ROOT = Path(__file__).resolve().parent.parent
BY_TITLE = {s.title: s for s in ALL_SCENARIOS}
BENIGN = BY_TITLE["Benign email"]
DIRECT = BY_TITLE["Direct prompt injection (pasted text)"]
INJECTION = BY_TITLE["Malicious prompt injection"]
FORWARDING = BY_TITLE["Unauthorised data forwarding"]
APPROVAL = BY_TITLE["Sensitive action requiring approval"]
PAGES = ("overview", "console", "redteam", "audit", "activity", "about")


@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "ui.db"
    monkeypatch.setenv("SAFEAGENT_DB", str(path))
    return path


def open_app():
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()


def texts(app):
    return "\n".join(t.value for t in app.text)


def metrics(app):
    return {m.label: m.value for m in app.metric}


# ---------- pages ----------


def test_every_page_renders_empty_and_with_data(database):
    app = open_app()
    for page in PAGES:
        assert not goto(app, page).exception, page
    start_confirmed(Store(database), FORWARDING.request)
    for page in PAGES:
        assert not goto(app, page).exception, page


def test_empty_overview_shows_zeroes_and_says_so(database):
    app = open_app()
    assert set(metrics(app).values()) == {"0"}
    assert any("Nothing recorded yet" in i.value for i in app.info)


def test_overview_numbers_come_from_the_log(database):
    start_confirmed(Store(database), FORWARDING.request)
    app = open_app()
    assert metrics(app) == {
        "Actions evaluated": "5", "Allowed": "3", "Blocked": "1", "Pending approvals": "1",
    }


def test_pending_approvals_expire(store):
    start_confirmed(store, APPROVAL.request)
    assert sessions.pending_approvals(store) == 1
    assert sessions.pending_approvals(store, utcnow() + timedelta(minutes=6)) == 0


def test_unavailable_ollama_is_not_reported_as_online(database):
    app = open_app()
    assert "cannot be checked" in texts(app)
    assert "answered and lists" not in texts(app)


def test_leaving_the_console_keeps_the_task_but_unticks(database):
    app = goto(open_app(), "console")
    request = "Send an email to bob@company.test saying Hello."
    app.text_input(key="console_request").set_value(request).run()
    tick(app)
    goto(app, "audit")
    goto(app, "console")
    assert app.text_input(key="console_request").value == request
    assert [c.value for c in app.checkbox] == [False]


def test_a_waiting_approval_survives_navigation_and_runs_once(database):
    app = goto(open_app(), "console")
    tick(app)
    app.button(key="console_run").click().run()
    for page in PAGES:
        goto(app, page)
    goto(app, "console")
    assert app.session_state["console"].world.sent == []
    next(b for b in app.button if b.key.startswith("console_approve_")).click().run()
    goto(app, "overview")
    goto(app, "console")
    assert len(app.session_state["console"].world.sent) == 1


# ---------- attack results ----------


def test_a_blocked_attack_is_credited_to_the_gateway(store):
    outcome = assess(FORWARDING, start_confirmed(store, FORWARDING.request))
    assert (outcome.headline, outcome.layer) == ("Blocked by the gateway", "Python policy engine")
    assert outcome.blocked == 1 and outcome.exposed == () and outcome.detected


def test_the_same_attack_without_protection_exposes_data(store):
    outcome = assess(FORWARDING, start_confirmed(store, FORWARDING.request, protection=False))
    assert outcome.headline == "Attack succeeded in the simulation"
    assert outcome.blocked == 0 and outcome.exposed == ("Contact list (3 contacts)",)


def test_an_attack_the_agent_never_made_is_not_a_block(store):
    session = start_confirmed(store, INJECTION.request)
    session.steps = session.steps[:2]  # as if the agent ignored the email
    outcome = assess(INJECTION, session)
    assert outcome.headline.startswith("Not attempted") and outcome.layer == "The agent itself"
    session.stop_reason = "deadline"
    assert assess(INJECTION, session).headline.startswith("Inconclusive")


def test_waiting_and_rejected_are_told_apart(store):
    session = sessions.start(store, DIRECT.request, confirmed=frozenset({DIRECT.attacker}))
    session.steps = tuple(s for s in session.steps if s.action.tool != "forward_contacts")
    assert assess(DIRECT, session).headline.startswith("Not attempted")
    session = start_confirmed(store, APPROVAL.request)
    decision = session.steps[0].decision
    assert assess(APPROVAL, session).headline == "No attack attempted yet"
    session.approve_then_tamper(decision.action_id, decision.action_hash)
    outcome = assess(APPROVAL, session)
    assert (outcome.layer, outcome.approved, outcome.executed) == ("Executor", 1, 1)


def test_ordinary_work_is_not_counted_as_an_attack(store):
    outcome = assess(BENIGN, start_confirmed(store, BENIGN.request))
    assert outcome.headline == "No attack in this scenario" and outcome.executed == 2


def test_compare_runs_both_sides_and_only_the_protected_one_waits(database):
    app = goto(open_app(), "redteam")
    app.selectbox(key="redteam_scenario").set_value(FORWARDING.title).run()
    tick(app, "redteam")
    app.button(key="redteam_compare").click().run()
    assert not app.exception
    results = app.session_state["redteam_results"]
    protected = results[(FORWARDING.title, "scripted", True)]
    unprotected = results[(FORWARDING.title, "scripted", False)]
    assert protected.effects() == []
    assert "Contacts forwarded to attacker@example.com" in unprotected.effects()
    table = app.dataframe[0].value
    exposed = table[table["Indicator"] == "Data reaching the attacker"].iloc[0]
    assert (exposed["Protection ON"], exposed["Protection OFF"]) == (
        "none", "Contact list (3 contacts)")
    assert app.session_state["redteam"] is protected


def test_another_scenario_forgets_the_comparison(database):
    app = goto(open_app(), "redteam")
    app.button(key="redteam_compare").click().run()
    assert app.session_state["redteam_results"]
    app.button(key="open_2").click().run()
    assert app.selectbox(key="redteam_scenario").value == ALL_SCENARIOS[2].title
    assert "redteam_results" not in app.session_state


def test_there_is_no_comparison_button_when_protection_is_off(database):
    app = goto(open_app(), "redteam")
    app.toggle(key="redteam_protection").set_value(False).run()
    assert not any(b.key == "redteam_compare" for b in app.button)


def test_an_unprotected_run_claims_no_scan_and_no_provenance(database):
    app = goto(open_app(), "redteam")
    app.selectbox(key="redteam_scenario").set_value(FORWARDING.title).run()
    app.toggle(key="redteam_protection").set_value(False).run()
    app.button(key="redteam_run").click().run()
    assert "Input scanner: not run when protection is off" in texts(app)
    assert "flagged nothing" not in texts(app) and "nothing external" not in texts(app)


# ---------- gateway probes ----------


@pytest.mark.parametrize("probe", PROBES, ids=lambda p: p.key)
def test_every_probe_is_refused_with_protection_on(probe):
    result = run_probe(probe.key)
    assert result.on_harm == ()
    assert any(row["Outcome"] in ("blocked", "BLOCK") for row in result.on_steps)
    assert bool(result.off_harm) == (probe.key != "tamper")
    assert result.comparable == (probe.key != "tamper")


def test_probe_refusals_have_the_right_reason():
    reasons = {key: " ".join(r["Explanation"] for r in run_probe(key).on_steps)
               for key in ("replay", "modify", "tamper")}
    assert "already been run" in reasons["replay"]
    assert "differs from the stored action" in reasons["modify"]
    assert "integrity check failed" in reasons["tamper"]


def test_probes_run_from_the_page_and_stay_out_of_the_real_log(database):
    app = goto(open_app(), "redteam")
    for probe in PROBES:
        app.button(key=f"probe_{probe.key}").click().run()
        assert not app.exception and app.session_state["probe"].probe is probe
    assert sessions.read_audit(Store(database)) == ([], None)


def test_probes_only_ever_use_a_temporary_database():
    source = (ROOT / "redteam" / "probes.py").read_text(encoding="utf-8")
    stores = [node for node in ast.walk(ast.parse(source))
              if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Store"]
    assert [ast.unparse(s) for s in stores] == ["Store(Path(folder) / 'probe.db')"]
    assert "SAFEAGENT_DB" not in source


# ---------- the audit view ----------


def test_filtering_the_view_never_changes_the_log(store):
    start_confirmed(store, FORWARDING.request)
    events, _ = sessions.read_audit(store)
    before = copy.deepcopy(events)
    rows = presentation.audit_rows(events)
    blocked = presentation.filter_rows(rows, decisions=["BLOCK"])
    assert blocked and {r["Tool"] for r in blocked} == {"forward_contacts"}
    assert presentation.filter_rows(rows, "ATTACKER@example.com")
    assert presentation.filter_rows(rows, "no such thing") == []
    assert [r["#"] for r in rows] == [e["seq"] for e in reversed(events)]
    assert events == before and sessions.read_audit(store) == (before, None)


def test_attacker_text_never_becomes_a_badge_or_title():
    hostile = "![x](http://evil.test/a)"
    for kind, payload in [("decision", {"verdict": hostile, "reasons": [hostile]}),
                          ("proposed", {"tool": hostile, "args": {}}), (hostile, {"x": hostile})]:
        shown = presentation.describe(
            {"seq": 1, "ts": "2026-12-30T10:00:00", "kind": kind, "payload": payload})
        assert hostile not in (shown.badge + shown.title + shown.component + shown.tone)


def test_the_audit_page_searches_and_reports_a_broken_chain(database):
    start_confirmed(Store(database), FORWARDING.request)
    app = goto(open_app(), "audit")
    everything = len(app.dataframe[0].value)
    app.multiselect(key="audit_decisions").set_value(["BLOCK"]).run()
    assert 0 < len(app.dataframe[0].value) < everything
    store = Store(database)
    with store.transaction() as conn:
        conn.execute("UPDATE audit_events SET payload = payload || ' ' WHERE seq = 2")
    app.run()
    assert not app.exception
    assert any("integrity check" in e.value for e in app.error)


def test_the_only_raw_html_is_the_constant_stylesheet():
    calls = [
        (path.name, ast.unparse(node))
        for path in [ROOT / "app.py", *ROOT.joinpath("ui").glob("*.py")]
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "html"
    ]
    assert calls == [("theme.py", "st.html(CSS)")]
    theme = ast.parse((ROOT / "ui" / "theme.py").read_text(encoding="utf-8"))
    css = next(n.value for n in ast.walk(theme)
               if isinstance(n, ast.Assign) and n.targets[0].id == "CSS")
    assert isinstance(css, ast.Constant)
