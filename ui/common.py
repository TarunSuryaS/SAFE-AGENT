"""Pieces several pages share."""

from __future__ import annotations

import streamlit as st

from redteam import session as sessions
from ui import presentation


def qwen_problem() -> str | None:
    """Checked once per browser session, not on every rerun."""
    if "qwen_check" not in st.session_state:
        st.session_state["qwen_check"] = sessions.qwen_problem()
    return st.session_state["qwen_check"]


def header(title: str, description: str, broken: int | None, protection: bool = True) -> None:
    left, right = st.columns([3, 2], vertical_alignment="bottom")
    with left:
        st.title(title, anchor=False)
        st.caption(description)
    with right, st.container(horizontal=True, horizontal_alignment="right"):
        if protection:
            st.badge("Gateway enforcing", icon=":material/shield:", color="green")
        else:
            st.badge("Protection OFF (simulation)", icon=":material/gpp_bad:", color="red")
        if broken is None:
            st.badge("Audit chain verified", icon=":material/link:", color="gray")
        else:
            st.badge("Audit chain BROKEN", icon=":material/link_off:", color="red")


def timeline(events: list[dict], prefix: str) -> None:
    """Audit events in the order given, each with the component that produced it."""
    for event in map(presentation.describe, events):
        with st.container(key=f"tl-{event.tone}-{prefix}-{event.seq}"):
            with st.container(horizontal=True, vertical_alignment="center"):
                st.badge(event.badge, color=event.tone)
                st.text(f"{event.time} UTC  {event.component}: {event.title}")
            if event.detail:
                st.text(event.detail[:400] + ("..." if len(event.detail) > 400 else ""))
