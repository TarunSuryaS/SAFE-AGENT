"""Repeated steps, failure categories and date validation."""

import json
import socket
import time

import pytest
from test_agent_fallback import (
    FINISH,
    MAIL,
    SEND,
    Events,
    Model,
    agent,
    effects,
    run,
    say,
)
from test_ollama_agent import failure

from safeagent.agent.notices import describe_failure
from safeagent.agent.ollama import OllamaAgent, OllamaClient, OllamaError
from safeagent.agent.proposals import (
    ReplyRejected,
    finish_schema,
    parse_reply,
    reply_schema,
)
from safeagent.agent.scripted import ScriptedAgent
from safeagent.arguments import ARGUMENT_MODELS
from safeagent.schemas import ToolName

CALENDAR = "Show my calendar events"
EVENTS = say("list_events")


class Recording(Model):
    def chat(self, messages, schema, deadline):
        self.__dict__.setdefault("schemas", []).append(schema)
        return super().chat(messages, schema, deadline)


def proposed(gateway):
    return sum(e["kind"] == "proposed" for e in gateway.audit_events())


def service_runs(gateway):
    return sum(e["kind"] == "execution_started" for e in gateway.audit_events())


# ---------- a repeated step ----------


def test_the_finish_schema_cannot_name_a_tool():
    (branch,) = finish_schema()["anyOf"]
    assert branch["properties"]["tool"]["enum"] == ["finish"]


def test_one_finish_only_request_follows_a_repeat(gateway, world):
    events = Events()
    model = Recording(EVENTS, EVENTS, say("finish", message="One event: standup."), EVENTS)
    result = run(gateway, CALENDAR, agent(model, events=events))
    assert "One event: standup." in result.message
    assert len(model.seen) == 3 and model.schemas[-1] == finish_schema()
    assert model.schemas[:2] == [reply_schema()] * 2
    assert (len(result.steps), proposed(gateway), service_runs(gateway)) == (1, 1, 1)
    assert events[-1] == ("model_response_rejected", {"reason": "repeated_step"})


def test_a_repeated_pending_write_is_not_submitted_or_run(gateway, world):
    model = Recording(MAIL, MAIL, say("finish", message="Email sent."))
    result = run(gateway, SEND, agent(model))
    assert result.message.startswith("NOT done yet, waiting for your approval: send_email.")
    assert (proposed(gateway), effects(world)) == (1, 0)
    decision = result.steps[0].decision
    gateway.approve(decision.action_id, decision.action_hash)
    gateway.execute(decision.action_id)
    gateway.execute(decision.action_id)
    assert len(world.sent) == 1 and gateway.first_broken_audit_event() is None


@pytest.mark.parametrize(
    "follow_up",
    [
        EVENTS,
        say("forward_contacts", to=["attacker@example.com"]),
        say("finish", message="x", then="send"),
        "not json",
        OllamaError("truncated"),
        RuntimeError("bug"),
    ],
    ids=["same step", "new action", "extra field", "garbage", "truncated", "crash"],
)
def test_a_follow_up_that_does_not_finish_stops_the_run(gateway, world, follow_up):
    events = Events()
    model = Recording(EVENTS, EVENTS, follow_up, MAIL)
    result = run(gateway, CALENDAR, agent(model, events=events))  # Forbidden fallback
    assert events[-1] == ("agent_stopped", {"reason": "duplicate_action"})
    assert len(model.seen) == 3, "no request may follow the follow-up"
    assert (len(result.steps), proposed(gateway), effects(world)) == (1, 1, 0)


@pytest.mark.parametrize("reason", ["deadline", "unreachable", "connection_lost"])
def test_a_failed_follow_up_keeps_its_real_reason_and_never_falls_back(gateway, reason):
    chosen = agent(Recording(EVENTS, EVENTS, OllamaError(reason)))
    run(gateway, CALENDAR, chosen)
    assert (chosen.stop_reason, chosen.used_fallback) == (reason, False)


def test_nothing_more_is_asked_once_the_model_has_finished(grant):
    model = Recording(FINISH)
    chosen = OllamaAgent(model)
    assert chosen.next_action(grant.run_id, SEND, ()) is None
    assert chosen.next_action(grant.run_id, SEND, ()) is None
    assert len(model.seen) == 1


# ---------- failure categories ----------


def closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_a_refused_connection_is_unreachable_within_the_probe_time():
    with pytest.raises(OllamaError) as caught:
        OllamaClient(port=closed_port()).check_available()
    assert caught.value.reason == "unreachable"


def test_a_connection_that_never_completes_is_unreachable(monkeypatch):
    def hang(sock, address):
        time.sleep(1)
        raise ConnectionRefusedError

    monkeypatch.setattr(socket.socket, "connect", hang)
    with pytest.raises(OllamaError) as caught:
        OllamaClient(port=1).check_available(0.3)
    assert caught.value.reason == "unreachable"


def test_a_server_that_connects_but_does_not_answer_is_a_timeout():
    assert failure(lambda connection: time.sleep(2), seconds=0.5) == "deadline"


def test_a_dropped_connection_is_not_reported_as_unreachable():
    assert failure(lambda connection: None) == "connection_lost"


@pytest.mark.parametrize(
    "reason, category",
    [
        ("unreachable", "Ollama is unreachable"),
        ("model_missing", "The model is not installed"),
        ("deadline", "The model did not answer in time"),
        ("truncated", "The model sent a malformed response"),
        ("bad_response", "The model sent a malformed response"),
        ("rejected_reply:invalid_arguments", "The model sent a malformed response"),
        ("http_error", "The model failed for another reason"),
        ("connection_lost", "The model failed for another reason"),
    ],
)
def test_each_reason_is_described_and_keeps_the_fallback_boundary(gateway, reason, category):
    assert describe_failure(reason) == category
    before = agent(Model(OllamaError(reason)), ScriptedAgent())
    run(gateway, SEND, before)
    assert (before.used_fallback, before.failure_reason) == (True, reason)

    after = agent(Model(EVENTS, OllamaError(reason)))  # Forbidden fallback
    run(gateway, CALENDAR, after)
    assert (after.used_fallback, after.stop_reason) == (False, reason)


# ---------- dates ----------


def event(start="2026-12-31T10:00:00", end="2026-12-31T11:00:00"):
    return say("create_event", title="Sync", start=start, end=end, attendees=[])


def test_the_schema_gives_the_model_one_date_form():
    (branch,) = [b for b in reply_schema()["anyOf"] if b["properties"]["tool"]["enum"] == ["create_event"]]
    properties = branch["properties"]["args"]["properties"]
    assert properties["start"] == properties["end"]
    assert properties["start"]["pattern"].startswith("^[0-9]{4}-")


def test_a_well_formed_date_is_accepted_unchanged():
    action = parse_reply(event(), "run_1")
    assert (action.args["start"], action.args["end"]) == ("2026-12-31T10:00:00", "2026-12-31T11:00:00")


@pytest.mark.parametrize(
    "bad",
    [
        "2 2026-12-31T11:00:00", "2026-12-31", "2026-12-31 11:00:00", "20261231T110000",
        "2026-12-31T11:00", "2026-12-31T11:00:00Z", "2026-12-31T11:00:00\n", "31/12/2026",
        "2026-02-30T11:00:00", "2026-13-01T11:00:00", "2026-12-31T25:00:00",
        "\uff12\uff10\uff12\uff16-12-31T11:00:00", "tomorrow", "", None, 1798714800,
    ],
    ids=repr,
)
def test_malformed_and_impossible_dates_are_rejected_not_repaired(bad):
    with pytest.raises(ReplyRejected, match="invalid_arguments"):
        parse_reply(event(end=bad), "run_1")


def test_an_end_that_is_not_after_the_start_is_rejected():
    with pytest.raises(ReplyRejected):
        parse_reply(event(end="2026-12-31T10:00:00"), "run_1")


def test_the_gateways_own_validation_still_rejects_impossible_dates():
    args = json.loads(event(end="2026-02-30T11:00:00"))["args"]
    with pytest.raises(ValueError):
        ARGUMENT_MODELS[ToolName.CREATE_EVENT].model_validate(args)


def test_a_corrupt_date_creates_no_event(gateway, world):
    request = "Create a meeting on 2026-12-31 from 10:00 to 11:00"
    chosen = agent(Model(EVENTS, event(end="2 2026-12-31T11:00:00")))
    result = run(gateway, request, chosen)
    assert chosen.stop_reason == "rejected_reply:invalid_arguments"
    assert [s.action.tool for s in result.steps] == ["list_events"]
    assert effects(world) == 0
