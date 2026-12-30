"""What SafeAgent is, and what it does not protect against."""

from __future__ import annotations

import streamlit as st

from ui import common


def about(broken: int | None) -> None:
    common.header("About", "Dry run before real run.", broken)
    st.subheader("What SafeAgent does", anchor=False)
    st.text("AI agents read emails written by other people, and hidden instructions in them can\n"
            "steer the agent. SafeAgent does not trust the agent: a Python gateway checks every\n"
            "action it proposes, asks you before anything is sent or changed, and records it all.")
    for tone, label, meaning in (
        ("green", "ALLOW", "A harmless read that your request permits. It runs."),
        ("orange", "ASK", "Sends or changes something. It waits for your approval."),
        ("red", "BLOCK", "Not permitted, or a recipient you did not tick. It never runs."),
    ):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.badge(label, color=tone)
            st.text(meaning)
    st.subheader("What it does not do", anchor=False)
    st.text("- Email, calendar and contacts are simulated.\n"
            "- There is no login; the dashboard listens on this machine only.\n"
            "- The input scanner is pattern based and can be evaded.\n"
            "- Which tools a task gets comes from keyword rules.\n"
            "- A coordinated rollback of the database and its head file is not detected.\n"
            "See README.md and docs/THREAT_MODEL.md in the project folder.")
