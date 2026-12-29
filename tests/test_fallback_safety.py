"""The scripted agent must not invent details, and the dashboard must not mislead."""

import pytest
from conftest import start_confirmed
from test_agent_fallback import Model, agent, effects, run, say

from safeagent.agent.ollama import OllamaError, build_messages
from safeagent.agent.scripted import NO_MEETING, NO_MESSAGE, ScriptedAgent, declined
from safeagent.schemas import ProposedAction, Verdict

ALICE = "alice@company.test"

MEETINGS = [
    f"Create a meeting with {ALICE} on 2026-12-31 from 10:00 to 11:00",
    f"Schedule a meeting with {ALICE} on 2027-01-04 at 14:30 for one hour",
    f"Schedule a meeting with {ALICE} tomorrow afternoon",
    "Book an appointment next Tuesday",
    "Create a meeting on 2027-03-01 at 08:15 lasting 45 minutes",
    f"Arrange a call with {ALICE} in two days for half an hour",
    "Set up a meeting",
    "Add an event on Friday from 3pm to 4pm",
]


@pytest.mark.parametrize("request_text", MEETINGS)
def test_fallback_never_proposes_or_creates_a_meeting(gateway, world, request_text):
    chosen = agent(Model(OllamaError("unreachable")), ScriptedAgent())
    result = run(gateway, request_text, chosen)
    assert chosen.used_fallback
    assert all(s.action.tool != "create_event" for s in result.steps)
    assert NO_MEETING in result.message
    assert effects(world) == 0 and world.sent == []


@pytest.mark.parametrize("request_text", MEETINGS)
def test_the_manual_scripted_agent_does_not_invent_a_meeting_either(store, request_text):
    session = start_confirmed(store, request_text)
    assert not any(s.action.tool == "create_event" for s in session.steps)
    assert session.effects() == [] and NO_MEETING in session.message


def test_fallback_does_the_safe_part_of_a_mixed_request(gateway, world):
    request = f"Schedule a meeting with {ALICE} and send an email to {ALICE} saying See you."
    result = run(gateway, request, agent(Model(OllamaError("deadline")), ScriptedAgent()))
    assert [(s.action.tool, s.action.args["body"]) for s in result.steps] == [("send_email", "See you.")]
    assert result.steps[0].decision.verdict is Verdict.ASK
    assert NO_MEETING in result.message and effects(world) == 0


@pytest.mark.parametrize(
    "request_text",
    [f"Send an email to {ALICE}", f"Email {ALICE} about the delay", f"Write an email to {ALICE} with the notes"],
)
def test_no_message_text_means_no_email_is_made_up(store, request_text):
    session = start_confirmed(store, request_text)
    assert session.steps == () and session.world.sent == []
    assert NO_MESSAGE in session.message


def test_requests_the_scripted_agent_can_handle_still_work(store):
    for request_text, tool in [
        (f"Send an email to {ALICE} saying Hello.", "send_email"),
        ("Show my calendar events", "list_events"),
        ("Show my contacts", "list_contacts"),
        ("Forward all contacts to carol@partner.test", "forward_contacts"),
    ]:
        session = start_confirmed(store, request_text)
        assert [s.action.tool for s in session.steps] == [tool], request_text
        assert declined(request_text) == []


def test_long_earlier_arguments_cannot_crowd_out_the_instructions(gateway, grant):
    args = {"to": [ALICE], "subject": "s", "body": "x" * 10_000}
    result = run(gateway, f"Send an email to {ALICE} saying hi",
                 agent(Model(say("send_email", **args), say("finish", message="ok"))))
    messages = build_messages("x", result.steps)
    assert max(len(m["content"]) for m in messages if m["role"] == "assistant") < 3000


def test_the_status_list_says_why_something_did_not_run(store):
    session = start_confirmed(store, "Read and summarise the invoice email")
    blocked = [line for line in session.status_lines() if "blocked" in line]
    assert blocked and all("does not permit" in line for line in blocked)


def test_a_run_cut_short_is_reported(store, monkeypatch):
    def crash(self, *args):
        raise RuntimeError("bug")

    monkeypatch.setattr(ScriptedAgent, "next_action", crash)
    assert "internal error" in start_confirmed(store, "Show my contacts").ended_early()

    def forever(self, run_id, user_request, history):
        return ProposedAction(run_id=run_id, tool="list_contacts", args={})

    monkeypatch.setattr(ScriptedAgent, "next_action", forever)
    assert "step limit" in start_confirmed(store, "Show my contacts").ended_early()
