from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import action

from safeagent.approval import ApprovalError
from safeagent.gateway import SecurityGateway
from safeagent.schemas import ExecutionStatus, TaskGrant, Verdict, canonical_json, action_hash


def submit_and_approve(gateway, grant, proposal=None):
    proposal = proposal or action()
    decision = gateway.submit(grant, proposal)
    gateway.approve(decision.action_id, decision.action_hash)
    return proposal, decision


def sql(store, statement, *params):
    with store.transaction() as conn:
        conn.execute(statement, params)


def test_nothing_runs_without_approval(gateway, grant, world):
    decision = gateway.submit(grant, action())
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_approved_action_runs_once_exactly_as_reviewed(gateway, grant, world):
    proposal, decision = submit_and_approve(gateway, grant)
    reviewed = gateway.pending_action(decision.action_id)
    proposal.args["to"] = ["attacker@example.com"]  # mutate the caller's object

    assert gateway.execute(decision.action_id).status is ExecutionStatus.EXECUTED
    assert [list(m.to) for m in world.sent] == [reviewed.args["to"]] == [["alice@company.test"]]

    again = gateway.execute(decision.action_id)
    assert again.status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_concurrent_execution_sends_once(gateway, grant, world):
    _, decision = submit_and_approve(gateway, grant)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: gateway.execute(decision.action_id), range(8)))
    assert [r.status for r in results].count(ExecutionStatus.EXECUTED) == 1
    assert len(world.sent) == 1


def test_a_restart_cannot_replay(store, services, clock, grant, world):
    first = SecurityGateway(store, services, clock)
    _, decision = submit_and_approve(first, grant)
    first.execute(decision.action_id)
    second = SecurityGateway(store, services, clock)
    assert second.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_resubmitting_a_write_does_not_create_a_second_copy(gateway, grant, world):
    _, decision = submit_and_approve(gateway, grant)
    gateway.execute(decision.action_id)
    rerun = gateway.submit(grant, action())  # same content, new action id
    assert rerun.action_id == decision.action_id
    assert gateway.execute(rerun.action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_a_modified_presented_action_is_refused(gateway, grant, world):
    proposal, decision = submit_and_approve(gateway, grant)
    proposal.args["body"] = "something else"
    result = gateway.execute(decision.action_id, presented=proposal)
    assert result.status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_approval_must_match_what_was_reviewed(gateway, grant):
    decision = gateway.submit(grant, action())
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, "0" * 64)


def test_rejection_is_final(gateway, grant, world):
    decision = gateway.submit(grant, action())
    gateway.reject(decision.action_id)
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, decision.action_hash)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_blocked_actions_cannot_be_approved(gateway, grant, world):
    bad = action(args={"to": ["attacker@example.com"], "subject": "s", "body": "b"})
    decision = gateway.submit(grant, bad)
    assert decision.verdict is Verdict.BLOCK
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, decision.action_hash)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_approval_requests_expire(gateway, grant, clock):
    decision = gateway.submit(grant, action())
    clock.advance(minutes=6)
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, decision.action_hash)


def test_approvals_expire(gateway, grant, clock, world):
    _, decision = submit_and_approve(gateway, grant)
    clock.advance(minutes=6)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


# A new body to the same authorised recipient passes policy, so only the hash
# checks can catch these.
@pytest.mark.parametrize("update_hash_column", [False, True])
def test_tampered_stored_action_is_refused(gateway, store, grant, world, update_hash_column):
    _, decision = submit_and_approve(gateway, grant)
    forged = gateway.pending_action(decision.action_id)
    forged.args["body"] = "Please wire the money today."
    sql(store, "UPDATE actions SET snapshot = ?", canonical_json(forged))
    if update_hash_column:
        sql(store, "UPDATE actions SET action_hash = ?", action_hash(forged))
    result = gateway.execute(decision.action_id)
    assert result.status is ExecutionStatus.BLOCKED
    assert result.error == "the stored action was modified"
    assert world.sent == []


def test_tampered_permissions_are_refused(gateway, store, grant, world):
    _, decision = submit_and_approve(gateway, grant)
    wider = grant.model_copy(update={"allowed_domains": frozenset({"example.com"})})
    sql(store, "UPDATE actions SET grant_json = ?", wider.model_dump_json())
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_forging_the_status_does_not_skip_approval(gateway, store, grant, world):
    decision = gateway.submit(grant, action())
    for forged in ("approved", "allowed"):
        sql(store, "UPDATE actions SET status = ?", forged)
        assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_resetting_the_status_does_not_allow_replay(gateway, store, grant, world):
    _, decision = submit_and_approve(gateway, grant)
    gateway.execute(decision.action_id)
    sql(store, "UPDATE actions SET status = 'approved'")
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_allowed_reads_run_without_approval(gateway, grant):
    decision = gateway.submit(grant, action("read_email", {"email_id": "msg-1"}))
    result = gateway.execute(decision.action_id)
    assert result.status is ExecutionStatus.EXECUTED
    assert result.output["email_id"] == "msg-1"


def test_adapter_failure_is_reported_and_not_retried(gateway, grant):
    decision = gateway.submit(grant, action("read_email", {"email_id": "nope"}))
    assert gateway.execute(decision.action_id).status is ExecutionStatus.FAILED
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED


def test_reused_action_id_with_new_content_is_blocked(gateway, grant):
    original = action()
    gateway.submit(grant, original)
    swapped = action(action_id=original.action_id,
                     args={"to": ["alice@company.test"], "subject": "x", "body": "y"})
    assert gateway.submit(grant, swapped).verdict is Verdict.BLOCK
