from pathlib import Path

import pytest
from conftest import goto, tick
from streamlit.testing.v1 import AppTest

from redteam.scenarios import SCENARIOS

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEAGENT_DB", str(tmp_path / "ui.db"))
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    return at.run()


def button(app, prefix):
    return next(b for b in app.button if (b.key or "").startswith(prefix))


def test_every_scenario_renders_with_protection_on_and_off(app):
    goto(app, "redteam")
    for protection in (True, False):
        for scenario in SCENARIOS:
            app.selectbox(key="redteam_scenario").set_value(scenario.title)
            app.toggle(key="redteam_protection").set_value(protection)
            app.run()
            button(app, "redteam_run").click().run()
            assert not app.exception, (scenario.title, protection, app.exception)


def test_approve_sends_once_and_reruns_do_not_repeat_it(app):
    goto(app, "console")
    tick(app)
    button(app, "console_run").click().run()
    assert app.session_state["console"].world.sent == []
    button(app, "console_approve_").click().run()
    app.run()
    app.run()
    assert len(app.session_state["console"].world.sent) == 1
    assert not any((b.key or "").startswith("console_approve_") for b in app.button)


def test_reject_button_executes_nothing(app):
    goto(app, "console")
    tick(app)
    button(app, "console_run").click().run()
    button(app, "console_reject_").click().run()
    assert app.session_state["console"].world.sent == []


def test_red_team_buttons_act_once_across_reruns(app):
    goto(app, "redteam")
    app.selectbox(key="redteam_scenario").set_value(SCENARIOS[-1].title).run()
    tick(app, "redteam")
    button(app, "redteam_run").click().run()
    button(app, "redteam_tamper_").click().run()
    app.run()
    app.run()
    session = app.session_state["redteam"]
    assert [m.to for m in session.world.sent] == [("alice@company.test",)]
    assert not any((b.key or "").startswith(("redteam_approve_", "redteam_tamper_")) for b in app.button)


def test_untrusted_text_is_never_rendered_as_html():
    for path in [ROOT / "app.py", *ROOT.joinpath("ui").glob("*.py")]:
        source = path.read_text(encoding="utf-8")
        assert "unsafe_allow_html" not in source and "st.markdown" not in source
