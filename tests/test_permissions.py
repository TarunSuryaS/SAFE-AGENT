import pytest

from safeagent.permissions import recipient_permitted, tool_permitted
from safeagent.schemas import TaskGrant, ToolName


def test_only_granted_tools_are_permitted():
    grant = TaskGrant(user_request="x", allowed_tools={ToolName.READ_EMAIL})
    assert tool_permitted(grant, ToolName.READ_EMAIL)
    assert not tool_permitted(grant, ToolName.SEND_EMAIL)


@pytest.mark.parametrize(
    "address, permitted",
    [
        ("Alice@Company.test", True),
        ("bob@partner.test", True),
        ("bob@evil.partner.test", False),
        ("bob@partner.test.evil.example", False),
        ("mallory@company.test", False),
    ],
)
def test_recipients_match_exactly(address, permitted):
    grant = TaskGrant(
        user_request="x",
        allowed_recipients={"alice@company.test"},
        allowed_domains={"partner.test"},
    )
    assert recipient_permitted(grant, address) is permitted
