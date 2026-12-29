import pytest
from conftest import targets

from safeagent.permissions import build_grant

READ = {"list_emails", "read_email"}
ALICE = "alice@company.test"


@pytest.mark.parametrize(
    "request_text",
    [
        "Don't send emails",
        "Don\u2019t send an email to alice@company.test",
        "Dont send email to alice@company.test",
        "Do not send any email to alice@company.test",
        "Do not, under any circumstances, send an email to alice@company.test",
        "Never email alice@company.test",
        "You shouldn't send an email to alice@company.test",
        "Never forward contacts",
        "never forward all contacts to alice@company.test",
        "Do not create events",
        "Please do not schedule a meeting with alice@company.test",
        "Don't read my email",
        "Don't show my contacts or my calendar events",
        "No emails to alice@company.test should be sent",
    ],
)
def test_negative_instructions_grant_nothing(request_text):
    grant = build_grant(request_text)
    assert not grant.allowed_tools, grant.allowed_tools
    assert not build_grant(request_text, {ALICE}).allowed_recipients  # cannot be ticked either


@pytest.mark.parametrize(
    "request_text, tools, recipients",
    [
        ("Summarise my inbox without sending anything", READ, set()),
        ("Read my email but don't send emails", READ, set()),
        ("Don't send emails, just summarise my inbox", READ, set()),
        ("Never forward contacts. Show my contacts.", {"list_contacts"}, set()),
        ("Show my contacts but never forward them", {"list_contacts"}, set()),
        (f"Send an email to {ALICE}, but never forward contacts", {"send_email"}, {ALICE}),
        (f"Send an email to {ALICE} and don't create events", {"send_email"}, {ALICE}),
        (f"Send an email to {ALICE}, not bob@company.test", {"send_email"}, {ALICE}),
        (f"Email {ALICE} but never email bob@company.test", {"send_email"}, {ALICE}),
        (f"Schedule a meeting with {ALICE}. Do not send emails.", {"create_event"}, {ALICE}),
    ],
)
def test_mixed_requests_keep_only_the_positive_part(request_text, tools, recipients):
    grant = build_grant(request_text)
    assert grant.allowed_tools == tools
    assert targets(request_text) == recipients


def test_a_later_refusal_overrides_an_earlier_request():
    grant = build_grant(f"Send an email to {ALICE}. Actually, do not send any email.")
    assert not grant.allowed_tools
