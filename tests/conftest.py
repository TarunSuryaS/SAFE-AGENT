import socket
from datetime import datetime, timedelta, timezone

import pytest

from redteam import session as sessions
from safeagent.executor import Services
from safeagent.gateway import SecurityGateway
from safeagent.permissions import build_grant, recipient_suggestions
from safeagent.schemas import ProposedAction, TaskGrant, ToolName
from safeagent.services.fake import (
    FakeCalendarService,
    FakeContactService,
    FakeEmailService,
    FakeWorld,
)
from safeagent.store import Store


@pytest.fixture(autouse=True)
def no_real_ollama(monkeypatch):
    """Results must not depend on whether Ollama is running on this machine."""
    real_connect = socket.socket.connect

    def guarded(sock, address):
        if isinstance(address, tuple) and address[1] == 11434:
            raise ConnectionRefusedError("tests must not use a real Ollama")
        return real_connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


def targets(request):
    """The suggestions a user would tick: apparent send targets only."""
    return frozenset(s.address for s in recipient_suggestions(request) if s.looks_like_a_target)


def confirmed_grant(request):
    return build_grant(request, targets(request))


def start_confirmed(store, request, *args, **kwargs):
    return sessions.start(store, request, *args, confirmed=targets(request), **kwargs)


def goto(app, page):
    """Open a page from the sidebar."""
    app.button(key=f"nav_{page}").click().run()
    return app


def tick(app, slot="console"):
    """Tick every recipient the dashboard offers for the current task."""
    for key in [c.key for c in app.checkbox if c.key.startswith(f"{slot}_confirm_")]:
        app.checkbox(key=key).check().run()


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, **delta):
        self.now += timedelta(**delta)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def world():
    return FakeWorld()


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "safeagent.db")


@pytest.fixture
def services(world):
    return Services(
        FakeEmailService(world), FakeCalendarService(world), FakeContactService(world)
    )


@pytest.fixture
def gateway(store, services, clock):
    return SecurityGateway(store, services, clock)


@pytest.fixture
def grant():
    return TaskGrant(
        run_id="run_test",
        user_request="Read my mail and send Alice the notes",
        allowed_tools=frozenset(ToolName),
        allowed_recipients={"alice@company.test"},
    )


def action(tool="send_email", args=None, **fields):
    if args is None:
        args = {"to": ["alice@company.test"], "subject": "Notes", "body": "See you Thursday."}
    return ProposedAction(run_id=fields.pop("run_id", "run_test"), tool=tool, args=args, **fields)
