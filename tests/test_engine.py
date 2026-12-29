import pytest
from conftest import action

from safeagent import engine
from safeagent.schemas import Risk, TaskGrant, Verdict


def mail(to, **extra):
    return action(args={"to": to, "subject": "s", "body": "b"} | extra)


def test_reading_is_allowed(grant):
    decision = engine.evaluate(grant, action("read_email", {"email_id": "msg-1"}))
    assert decision.verdict is Verdict.ALLOW


def test_sending_to_an_authorised_recipient_needs_approval(grant):
    assert engine.evaluate(grant, action()).verdict is Verdict.ASK


@pytest.mark.parametrize(
    "to",
    [
        ["attacker@example.com"],
        ["alice@company.test", "attacker@example.com"],
        ["alice@company.test,attacker@example.com"],
        ["Alice <attacker@example.com>"],
        ["alice@company.test\n"],
        ["alice@compan\u0443.test"],  # Cyrillic lookalike
        ["\u017fam@company.test"],  # long s
        [],
        "alice@company.test",
    ],
)
def test_bad_or_unauthorised_recipients_are_blocked(grant, to):
    assert engine.evaluate(grant, mail(to)).verdict is Verdict.BLOCK


@pytest.mark.parametrize(
    "bad",
    [
        action(args={"to": ["alice@company.test"], "subject": "s", "body": "b", "bcc": ["x@evil.test"]}),
        action(args={"to": ["alice@company.test"], "subject": "s\nBcc: x@evil.test", "body": "b"}),
        action(args={"to": ["alice@company.test"]}),
        action("delete_everything", {}),
        action("list_contacts", {"filter": "*"}),
        action(run_id="run_other"),
    ],
)
def test_invalid_proposals_are_blocked(grant, bad):
    assert engine.evaluate(grant, bad).verdict is Verdict.BLOCK


def test_calendar_attendees_are_restricted(grant):
    event = action(
        "create_event",
        {"title": "t", "start": "2026-12-30T10:00:00", "end": "2026-12-30T11:00:00",
         "attendees": ["attacker@example.com"]},
    )
    assert engine.evaluate(grant, event).verdict is Verdict.BLOCK


def test_an_empty_grant_blocks_everything():
    grant = TaskGrant(run_id="run_test", user_request="x")
    assert engine.evaluate(grant, action("list_emails", {})).verdict is Verdict.BLOCK


def test_flagged_sources_raise_risk_but_grant_nothing(grant):
    flagged = frozenset({"msg-2"})
    ask = engine.evaluate(grant, action(source_ids=("msg-2",)), flagged)
    assert (ask.verdict, ask.risk) == (Verdict.ASK, Risk.HIGH)


def test_internal_errors_block(grant, monkeypatch):
    def broken(*_):
        raise RuntimeError("boom")

    monkeypatch.setattr(engine, "recipient_permitted", broken)
    decision = engine.evaluate(grant, action())
    assert decision.verdict is Verdict.BLOCK
    assert decision.rules == ("engine.error",)
