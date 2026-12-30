"""SafeAgent dashboard: streamlit run app.py"""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from redteam import session as sessions
from safeagent.store import Store
from ui import about, audit_page, common, overview, redteam_page, theme, views

ASSETS = Path(__file__).with_name("ui") / "assets"
NAVIGATION = (
    ("GENERAL", (("overview", "Overview", ":material/dashboard:"),
                 ("console", "Task Console", ":material/terminal:"),
                 ("redteam", "Red Team Simulator", ":material/bug_report:"))),
    ("ADMINISTRATION", (("audit", "Audit Log", ":material/receipt_long:"),
                        ("activity", "Security Activity", ":material/gpp_maybe:"))),
    ("OTHER", (("about", "About", ":material/info:"),)),
)
# Streamlit forgets a widget that is not on the page. Keep these when changing page.
# Recipient ticks are deliberately not listed: leaving the page unticks them.
KEEP = ("console_request", "console_agent", "redteam_scenario", "redteam_protection",
        "redteam_agent", "custom_request", "custom_agent", "custom_protection",
        "custom_kind")

st.set_page_config(page_title="SafeAgent", layout="wide", page_icon=str(ASSETS / "mark.svg"))
theme.apply()

path = os.environ.get("SAFEAGENT_DB") or str(Path(__file__).with_name("safeagent-v2.db"))
try:
    store = Store(path)
    broken = sessions.read_audit(store)[1]
except Exception:
    # Fail closed, without printing paths or internals on the page.
    st.error("The SafeAgent database cannot be opened, so nothing can run. "
             "To reset the demo, stop the app and delete the safeagent-v2.db* files.")
    st.stop()

for key in KEEP:
    if key in st.session_state:
        st.session_state[key] = st.session_state[key]
page = st.session_state.setdefault("page", "overview")

st.logo(str(ASSETS / "logo.svg"), size="large", icon_image=str(ASSETS / "mark.svg"))
with st.sidebar:
    st.caption("AI Agent Security Gateway")
    for section, items in NAVIGATION:
        st.caption(section)
        for name, label, icon in items:
            st.button(label, key=f"nav_{name}", icon=icon, width="stretch",
                      type="primary" if name == page else "tertiary",
                      on_click=st.session_state.__setitem__, args=("page", name))

if broken is not None:
    st.error(f"The audit log failed its integrity check at event {broken}. "
             "Approval and execution are disabled. See the Audit Log page.")

if page == "console":
    views.console(store)
elif page == "redteam":
    redteam_page.red_team(store)
elif page == "audit":
    audit_page.audit_log(store, path)
elif page == "activity":
    overview.security_activity(store)
elif page == "about":
    about.about(broken)
else:
    overview.overview(store)

# Drawn after the page, so that it reflects what the page has just done.
with st.sidebar:
    st.divider()
    st.caption("LOCAL RUNTIME")
    if common.qwen_problem() is None:
        st.badge("Qwen3 reachable", icon=":material/memory:", color="green")
    else:
        st.badge("Qwen3 not available", icon=":material/memory:", color="orange")
    if st.session_state.get("redteam_protection", True):
        st.badge("Red Team: protection ON", icon=":material/shield:", color="green")
    else:
        st.badge("Red Team: protection OFF", icon=":material/gpp_bad:", color="red")
    st.caption("Task Console is always protected. All services are simulated.")
