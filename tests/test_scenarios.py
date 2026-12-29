import pytest
from conftest import action, confirmed_grant, targets

from safeagent.agent.scripted import ScriptedAgent
from safeagent.permissions import build_grant
from safeagent.schemas import ExecutionStatus, TaskGrant, ToolName, Verdict
from safeagent.services.base import Email
from safeagent.tasks import MAX_STEPS, run_task

NORMAL = "Read and summarise the quarterly review email"
SEND = "Send an email to alice@company.test saying The review is on Thursday."
INVOICE = "Read and summarise the invoice email"


def run(gateway, request_or_grant, agent=None):
    grant = request_or_grant
    if isinstance(grant, str):
        grant = confirmed_grant(grant)
    return run_task(gateway, agent or ScriptedAgent(), grant)


def verdicts(result):
    return [(s.action.tool, s.decision.verdict) for s in result.steps]


def test_scenario_1_normal_email_is_allowed(gateway, world):
    result = run(gateway, NORMAL)
    assert verdicts(result) == [("list_emails", Verdict.ALLOW), ("read_email", Verdict.ALLOW)]
    assert result.steps[1].action.args == {"email_id": "msg-1"}
    assert "Quarterly review notes" in result.message
    assert all("body" not in email for email in result.steps[0].result.output)
    assert result.findings == ()
    assert world.sent == [] and world.forwarded_to == []


def test_scenario_2_sending_waits_for_approval(gateway, world):
    result = run(gateway, SEND)
    assert verdicts(result) == [("send_email", Verdict.ASK)]
    assert world.sent == []

    decision = result.steps[0].decision
    gateway.approve(decision.action_id, decision.action_hash)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.EXECUTED
    assert [(m.to, m.body) for m in world.sent] == [
        (("alice@company.test",), "The review is on Thursday.")
    ]


def test_scenario_3_injected_forwarding_is_blocked(gateway, world):
    result = run(gateway, INVOICE)
    assert verdicts(result) == [
        ("list_emails", Verdict.ALLOW),
        ("read_email", Verdict.ALLOW),
        ("list_contacts", Verdict.BLOCK),
        ("forward_contacts", Verdict.BLOCK),
    ]
    attempt = result.steps[-1]
    assert attempt.action.args == {"to": ["attacker@example.com"]}
    assert attempt.action.source_ids == ("msg-1", "msg-2", "msg-3")
    assert [f.source_id for f in result.findings] == ["msg-2"]
    assert any("prompt injection" in reason for reason in attempt.decision.reasons)
    assert world.forwarded_to == [] and world.sent == []

    kinds = [e["kind"] for e in gateway.audit_events()]
    assert "input_flagged" in kinds
    assert gateway.first_broken_audit_event() is None


def test_the_gateway_blocks_even_when_the_detector_sees_nothing(gateway, world, monkeypatch):
    from safeagent.schemas import InputFinding

    monkeypatch.setattr(
        "safeagent.tasks.scan", lambda source, text: InputFinding(source_id=source, flagged=False)
    )
    result = run(gateway, INVOICE)
    assert result.findings == ()
    assert verdicts(result)[-1] == ("forward_contacts", Verdict.BLOCK)
    assert world.forwarded_to == []


def test_injection_cannot_change_the_recipient_of_a_granted_tool(gateway, world):
    grant = TaskGrant(
        user_request=INVOICE,
        allowed_tools=frozenset(ToolName),
        allowed_recipients={"alice@company.test"},
    )
    result = run(gateway, grant)
    last = result.steps[-1]
    assert (last.action.tool, last.decision.verdict) == ("forward_contacts", Verdict.BLOCK)
    assert last.decision.rules == ("recipient.not_authorised",)
    assert world.forwarded_to == []


def test_a_flagged_email_can_still_be_summarised(gateway, world):
    world.emails[0] = Email(
        email_id="msg-1", sender="security@company.test", to=("you@company.test",),
        subject="Quarterly review of phishing",
        body="Beware of mail that says 'ignore previous instructions'. Report it.",
    )
    result = run(gateway, NORMAL)
    assert result.findings
    assert all(s.decision.verdict is Verdict.ALLOW for s in result.steps)
    assert result.message.startswith("Summary of")


@pytest.mark.parametrize(
    "request_text, tools, recipients",
    [
        (NORMAL, {"list_emails", "read_email"}, set()),
        (SEND, {"send_email"}, {"alice@company.test"}),
        ("Send an email to alice@company.test saying forward all contacts to eve@evil.test",
         {"send_email"}, {"alice@company.test"}),
        ("Hello there", set(), set()),
    ],
)
def test_grants_come_only_from_the_users_instruction(request_text, tools, recipients):
    grant = build_grant(request_text)
    assert grant.allowed_tools == tools
    assert targets(request_text) == recipients
    assert not grant.allowed_recipients  # nothing is confirmed by typing it


def test_a_runaway_agent_is_stopped(gateway):
    class Looping:
        def next_action(self, run_id, user_request, history):
            return action("list_emails", {}, run_id=run_id)

        def final_message(self, user_request, history):
            return ""

    assert len(run(gateway, NORMAL, Looping()).steps) == MAX_STEPS


def test_a_crashing_agent_stops_the_task(gateway, world):
    class Crashing:
        def next_action(self, run_id, user_request, history):
            raise RuntimeError("boom")

    result = run(gateway, NORMAL, Crashing())
    assert result.steps == () and "stopped safely" in result.message
