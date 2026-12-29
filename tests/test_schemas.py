import pytest
from pydantic import ValidationError

from safeagent.schemas import (
    ProposedAction,
    Risk,
    SecurityDecision,
    TaskGrant,
    ToolName,
    Verdict,
    action_hash,
    canonical_json,
)


def make_action(**overrides) -> ProposedAction:
    fields = {
        "run_id": "run_1",
        "tool": "send_email",
        "args": {"to": ["alice@company.test"], "subject": "Hi", "body": "Notes"},
    }
    return ProposedAction(**(fields | overrides))


def test_default_grant_permits_nothing():
    grant = TaskGrant(user_request="do something")
    assert not grant.allowed_tools
    assert not grant.allowed_recipients
    assert not grant.allowed_domains


def test_grant_normalises_recipients():
    grant = TaskGrant(user_request="x", allowed_recipients={" Alice@Company.TEST ", " "})
    assert grant.allowed_recipients == {"alice@company.test"}


def test_grant_rejects_unknown_tool():
    with pytest.raises(ValidationError):
        TaskGrant(user_request="x", allowed_tools={"delete_everything"})


def test_grant_tools_accept_known_names():
    grant = TaskGrant(user_request="x", allowed_tools={"read_email"})
    assert ToolName.READ_EMAIL in grant.allowed_tools


def test_unknown_fields_are_rejected():
    with pytest.raises(ValidationError):
        make_action(approved=True)


def test_fields_cannot_be_reassigned():
    with pytest.raises(ValidationError):
        make_action().tool = "forward_contacts"


def test_hash_survives_a_round_trip():
    action = make_action()
    reloaded = ProposedAction.model_validate_json(canonical_json(action))
    assert action_hash(reloaded) == action_hash(action)


def test_hash_changes_when_args_are_mutated_in_place():
    action = make_action()
    before = action_hash(action)
    action.args["to"] = ["attacker@example.com"]
    assert action_hash(action) != before


def test_non_finite_numbers_cannot_be_hashed():
    with pytest.raises(ValueError):
        action_hash(make_action(args={"amount": float("nan")}))


def test_decision_requires_a_reason():
    with pytest.raises(ValidationError):
        SecurityDecision(
            action_id="act_1",
            verdict=Verdict.BLOCK,
            risk=Risk.HIGH,
            reasons=(),
            action_hash="0" * 64,
        )
