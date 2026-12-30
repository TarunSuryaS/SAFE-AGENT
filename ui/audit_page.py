"""The audit log: search and filter for reading. Nothing here changes it."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from redteam import session as sessions
from safeagent.store import Store
from ui import common

_TINT = {"ALLOW": "#10B981", "ASK": "#F59E0B", "BLOCK": "#EF4444"}


def _pill(value: str) -> str:
    colour = _TINT.get(value)
    return f"color: {colour}; background-color: {colour}22; font-weight: 600" if colour else ""


def audit_log(store: Store, path: str) -> None:
    events, broken = sessions.read_audit(store)
    common.header("Audit Log", "Every proposal, decision, approval and result, hash chained.",
                  broken)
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
    search, decision, kind = st.columns([2, 1, 1])
    text = search.text_input("Search", key="audit_search",
                             placeholder="Tool, ID, address, reason")
    decisions = decision.multiselect("Decision", ["ALLOW", "ASK", "BLOCK"], key="audit_decisions")
    kinds = kind.multiselect("Event type", sorted({e["kind"] for e in events}), key="audit_kinds")
    chosen = st.selectbox(
        "Trace one run", ["All runs", *runs], key="audit_run",
        format_func=lambda r: r if r == "All runs" else f"{r[:12]}  {requests.get(r, '(no checked actions)')}",
    )
    # Rows are built from the whole log so that each keeps its action's tool and state.
    rows = common.presentation.audit_rows(events)
    if chosen != "All runs":
        rows = [r for r in rows if r["Task ID"] == chosen[:12]]
    rows = common.presentation.filter_rows(rows, text, decisions, kinds)
    st.caption(f"Showing {len(rows)} of {len(events)} events, newest first. Times are UTC.")
    if rows:
        st.dataframe(pd.DataFrame(rows).style.map(_pill, subset=["Decision"]),
                     hide_index=True, width="stretch", height=480)
    else:
        st.info("No events match these filters.")
    with st.container(horizontal=True):
        st.download_button("Download full log (JSON)", json.dumps(events, indent=2), "audit.json")
        tamper = st.button("Test tamper detection (on a copy of the log)", key="audit_tamper")
    if tamper:
        st.warning(f"Edited one event in a copy. Verification failed at event "
                   f"{sessions.tamper_test(path)}. The real log was not touched.")
    st.caption("Not detected: restoring an older database together with its matching head file.")
