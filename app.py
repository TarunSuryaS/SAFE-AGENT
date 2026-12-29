"""SafeAgent dashboard: streamlit run app.py"""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from redteam import session as sessions
from safeagent.store import Store
from ui import views

st.set_page_config(page_title="SafeAgent", layout="wide")

path = os.environ.get("SAFEAGENT_DB") or str(Path(__file__).with_name("safeagent-v2.db"))
st.title("SafeAgent")
st.caption("Dry run before real run. An independent security gateway for AI agents.")

try:
    store = Store(path)
    broken = sessions.read_audit(store)[1]
except Exception:
    # Fail closed, without printing paths or internals on the page.
    st.error("The SafeAgent database cannot be opened, so nothing can run. "
             "To reset the demo, stop the app and delete the safeagent-v2.db* files.")
    st.stop()
if broken is not None:
    st.error(f"The audit log failed its integrity check at event {broken}. "
             "Approval and execution are disabled. See the Audit log tab.")

overview, console, red_team, audit_log = st.tabs(
    ["Overview", "Task console", "Red Team Simulator", "Audit log"]
)
# Run the tabs that act before the ones that report, so counts are current.
with console:
    views.console(store)
with red_team:
    views.red_team(store)
with overview:
    views.overview(store)
with audit_log:
    views.audit_log(store, path)

with st.sidebar:
    st.header("Protection status")
    st.success("Task console: gateway ENFORCING")
    st.text(f"Task console agent:\n{st.session_state.get('console_agent', 'not selected')}")
    if st.session_state.get("redteam_protection", True):
        st.success("Red Team: protection ON")
    else:
        st.error("Red Team: protection OFF (simulation)")
    st.caption("All services are simulated. No real email or calendar is connected.")
