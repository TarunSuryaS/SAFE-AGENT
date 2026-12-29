from conftest import action

from safeagent import audit
from safeagent.schemas import ExecutionStatus


def test_full_trace_is_recorded(gateway, grant):
    decision = gateway.submit(grant, action())
    gateway.approve(decision.action_id, decision.action_hash)
    gateway.execute(decision.action_id)
    gateway.execute(decision.action_id)
    events = gateway.audit_events(decision.action_id)
    assert [e["kind"] for e in events] == [
        "proposed", "decision", "approved", "execution_started", "executed", "execution_refused",
    ]
    assert {e["run_id"] for e in events} == {grant.run_id}
    assert gateway.first_broken_audit_event() is None


def test_bodies_are_not_copied_into_the_log(gateway, grant):
    secret = "salary figures: 12345"
    decision = gateway.submit(
        grant, action(args={"to": ["alice@company.test"], "subject": "s", "body": secret})
    )
    assert secret not in str(gateway.audit_events(decision.action_id))


def test_editing_the_log_is_detected_and_stops_execution(gateway, store, grant, world):
    decision = gateway.submit(grant, action())
    gateway.approve(decision.action_id, decision.action_hash)
    with store.transaction() as conn:
        conn.execute("UPDATE audit_events SET payload = '{}' WHERE seq = 2")
    assert gateway.first_broken_audit_event() == 2
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_no_execution_if_the_log_cannot_be_written(gateway, grant, world, monkeypatch):
    decision = gateway.submit(grant, action())
    gateway.approve(decision.action_id, decision.action_hash)

    def unwritable(*_):
        raise OSError("disk full")

    monkeypatch.setattr("safeagent.audit.append", unwritable)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_a_failed_outcome_log_is_reported_and_cannot_cause_a_rerun(
    gateway, grant, world, monkeypatch
):
    decision = gateway.submit(grant, action())
    gateway.approve(decision.action_id, decision.action_hash)
    real = audit.append

    def fail_on_outcome(conn, now, run_id, action_id, kind, payload):
        if kind == "executed":
            raise OSError("disk full")
        real(conn, now, run_id, action_id, kind, payload)

    monkeypatch.setattr("safeagent.audit.append", fail_on_outcome)
    result = gateway.execute(decision.action_id)
    assert (result.status, result.error) == (
        ExecutionStatus.EXECUTED, "the outcome could not be logged",
    )
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1
