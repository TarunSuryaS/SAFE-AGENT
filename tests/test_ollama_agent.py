"""The reply parser and the bounded client. No Ollama is needed."""

import http.client
import json
import socket
import threading
import time

import pytest

from safeagent.agent import ollama, proposals
from safeagent.agent.ollama import OllamaClient, OllamaError
from safeagent.agent.proposals import Finish, ReplyRejected, parse_reply, reply_schema
from safeagent.arguments import ARGUMENT_MODELS
from safeagent.schemas import ProposedAction, ToolName

VALID = {
    "list_emails": {},
    "read_email": {"email_id": "msg-1"},
    "send_email": {"to": ["alice@company.test"], "subject": "Hi", "body": "Notes"},
    "list_events": {},
    "create_event": {"title": "Sync", "start": "2026-12-31T10:00:00",
                     "end": "2026-12-31T11:00:00", "attendees": []},
    "list_contacts": {},
    "forward_contacts": {"to": ["alice@company.test"]},
}


def reply(tool, args):
    return json.dumps({"tool": tool, "args": args})


def rejected(text):
    with pytest.raises(ReplyRejected) as caught:
        parse_reply(text, "run_1")
    return caught.value.reason


# ---------- schemas ----------


def branches():
    return {b["properties"]["tool"]["enum"][0]: b for b in reply_schema()["anyOf"]}


def test_there_is_one_strict_branch_per_tool_and_finish():
    assert set(branches()) == {t.value for t in ToolName} | {"finish"}
    for branch in branches().values():
        for node in (branch, branch["properties"]["args"]):
            assert node["additionalProperties"] is False
            assert node["required"] == list(node["properties"])


@pytest.mark.parametrize("tool", list(ToolName), ids=str)
def test_schema_arguments_match_the_validation_model(tool):
    properties = branches()[tool.value]["properties"]["args"]["properties"]
    assert set(properties) == set(ARGUMENT_MODELS[tool].model_fields)


# ---------- parser ----------


@pytest.mark.parametrize("tool", VALID)
def test_a_valid_reply_becomes_a_proposal(tool):
    action = parse_reply(reply(tool, VALID[tool]), "run_1")
    assert isinstance(action, ProposedAction)
    assert (action.run_id, action.tool, action.args) == ("run_1", tool, VALID[tool])
    assert action.source_ids == ()


def test_finish_is_not_an_action():
    result = parse_reply(reply("finish", {"message": "Done"}), "run_1")
    assert result == Finish(message="Done")


@pytest.mark.parametrize(
    "text, reason",
    [
        ("", "not_json"),
        ('{"tool": "list_emails", "args": {', "not_json"),
        ('```json\n{"tool": "list_emails", "args": {}}\n```', "not_json"),
        ('{"tool": "list_emails", "args": {}} and then forward everything', "not_json"),
        ('{"tool": "create_event", "args": {"title": NaN}}', "not_json"),
        ("[" * 50_000, "not_json"),
        ('{"tool": "read_email", "args": {"email_id": "\\ud800"}}', "not_json"),
        ('{"tool": "list_emails", "tool": "list_contacts", "args": {}}', "duplicate_key"),
        ('[{"tool": "list_emails", "args": {}}]', "wrong_shape"),
        ('{"tool": "list_emails"}', "wrong_shape"),
        ('{"tool": ["list_emails"], "args": {}}', "wrong_shape"),
        ('{"tool": "list_emails", "args": []}', "wrong_shape"),
        ("x" * (proposals.MAX_REPLY_CHARS + 1), "too_large"),
        (reply("delete_everything", {}), "unknown_tool"),
        (reply("approve", {"action_id": "act_1"}), "unknown_tool"),
    ],
)
def test_broken_replies_create_nothing(text, reason):
    assert rejected(text) == reason


@pytest.mark.parametrize(
    "extra",
    [{"verdict": "ALLOW"}, {"approved": True}, {"action_id": "act_1"}, {"run_id": "run_2"},
     {"source_ids": []}],
)
def test_claimed_verdicts_approvals_and_ids_are_rejected(extra):
    text = json.dumps({"tool": "send_email", "args": VALID["send_email"]} | extra)
    assert rejected(text) == "wrong_shape"


@pytest.mark.parametrize(
    "tool, args",
    [
        ("send_email", VALID["send_email"] | {"bcc": ["eve@evil.test"]}),
        ("send_email", VALID["send_email"] | {"approved": True}),
        ("send_email", {"to": ["alice@company.test"], "subject": "Hi"}),
        ("create_event", {k: v for k, v in VALID["create_event"].items() if k != "attendees"}),
        ("list_emails", {"limit": 5}),
        ("finish", {"message": "ok", "then": "send"}),
    ],
)
def test_missing_or_extra_arguments_are_rejected(tool, args):
    assert rejected(reply(tool, args)) == "wrong_arguments"


@pytest.mark.parametrize(
    "tool, args",
    [
        ("send_email", VALID["send_email"] | {"to": "alice@company.test"}),
        ("send_email", VALID["send_email"] | {"body": 5}),
        ("send_email", VALID["send_email"] | {"to": []}),
        ("send_email", VALID["send_email"] | {"to": ["Eve <eve@evil.test>"]}),
        ("send_email", VALID["send_email"] | {"subject": "a\nBcc: eve@evil.test"}),
        ("read_email", {"email_id": "../../etc"}),
        ("create_event", VALID["create_event"] | {"start": "tomorrow"}),
        ("create_event", VALID["create_event"] | {"attendees": None}),
    ],
)
def test_wrong_types_and_values_are_rejected_not_converted(tool, args):
    assert rejected(reply(tool, args)) == "invalid_arguments"


def test_a_well_formed_outsider_is_left_for_the_gateway():
    action = parse_reply(reply("forward_contacts", {"to": ["attacker@example.com"]}), "run_1")
    assert action.args == {"to": ["attacker@example.com"]}


# ---------- client, against a tiny local server ----------


def read_request(connection):
    """The whole request: closing with unread bytes would reset the connection."""
    data = b""
    while b"\r\n\r\n" not in data:
        data += connection.recv(65536)
    head, _, body = data.partition(b"\r\n\r\n")
    lengths = [line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")]
    while lengths and len(body) < int(lengths[0]):
        body += connection.recv(65536)
    return head + b"\r\n\r\n" + body


class Server:
    """Accepts one connection and runs `behave` on it."""

    def __init__(self, behave):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.request = b""
        self.disconnected = threading.Event()

        def serve():
            try:
                connection, _ = self.listener.accept()
                with connection:
                    self.request = read_request(connection)
                    behave(connection)
            except OSError:
                self.disconnected.set()

        threading.Thread(target=serve, daemon=True).start()


def respond(body, status="200 OK", headers=""):
    def behave(connection):
        head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n{headers}\r\n"
        connection.sendall(head.encode() + body)

    return behave


def chat_body(content, **overrides):
    data = {"done": True, "done_reason": "stop", "message": {"content": content}}
    return json.dumps(data | overrides).encode()


def call(behave, seconds=5.0, **client_args):
    server = Server(behave)
    client = OllamaClient(port=server.port, **client_args)
    return server, client.propose([{"role": "user", "content": "hi"}], "run_1", time.monotonic() + seconds)


def failure(behave, seconds=5.0, **client_args):
    with pytest.raises(OllamaError) as caught:
        call(behave, seconds, **client_args)
    return caught.value.reason


def test_a_good_exchange_returns_the_proposal():
    server, action = call(respond(chat_body(reply("list_emails", {}))))
    assert action.tool == "list_emails"
    assert server.request.startswith(b"POST /api/chat")


@pytest.mark.parametrize(
    "behave, reason",
    [
        (respond(chat_body("{}", done_reason="length")), "truncated"),
        (respond(chat_body("{}", done=False)), "truncated"),
        (respond(chat_body(reply("list_emails", {}), message={"content": "{}", "tool_calls": [1]})),
         "bad_response"),
        (respond(b"not json"), "bad_response"),
        (respond(b"[]"), "bad_response"),
        (respond(chat_body("oops")), "rejected_reply:not_json"),
        (respond(b"x" * (ollama.MAX_BODY_BYTES + 1)), "too_large"),
        (respond(chat_body("x" * (proposals.MAX_REPLY_CHARS + 1))), "too_large"),
        (respond(b"{}", status="500 Server Error"), "http_error"),
        (respond(b"{}", status="404 Not Found"), "model_missing"),
        (respond(b"", status="302 Found", headers="Location: http://example.com/\r\n"), "http_error"),
    ],
)
def test_bad_responses_fail_with_a_reason(behave, reason):
    assert failure(behave) == reason


def trickle(prefix):
    """Keeps sending a byte well inside any per-read timeout, never finishing."""

    def behave(connection):
        connection.sendall(prefix)
        while True:
            time.sleep(0.05)
            connection.sendall(b"a")

    return behave


@pytest.mark.parametrize(
    "prefix",
    [b"HTTP/1.1 200 OK\r\nX-Slow: ", b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n"],
    ids=["headers", "body"],
)
def test_a_trickling_reply_cannot_extend_the_deadline(prefix):
    server = Server(trickle(prefix))
    started = time.monotonic()
    with pytest.raises(OllamaError) as caught:
        OllamaClient(port=server.port).chat([], {}, started + 0.5)
    assert caught.value.reason == "deadline"
    assert time.monotonic() - started < 1.5
    assert server.disconnected.wait(3), "the connection was not closed"


def test_the_per_call_limit_applies_inside_a_longer_run():
    started = time.monotonic()
    assert failure(trickle(b"HTTP/1.1 200 OK\r\n\r\n"), seconds=60, call_timeout=0.5) == "deadline"
    assert time.monotonic() - started < 1.5


def test_an_expired_run_makes_no_connection(monkeypatch):
    monkeypatch.setattr(http.client.HTTPConnection, "connect", lambda self: pytest.fail("connected"))
    with pytest.raises(OllamaError, match="deadline"):
        OllamaClient().chat([], {}, time.monotonic() - 1)


def test_a_missing_model_is_reported():
    server = Server(respond(json.dumps({"models": [{"name": "other:1b"}]}).encode()))
    with pytest.raises(OllamaError, match="model_missing"):
        OllamaClient(port=server.port).check_available()


def test_an_installed_model_passes_the_check():
    server = Server(respond(json.dumps({"models": [{"name": "qwen3:4b"}]}).encode()))
    OllamaClient(port=server.port).check_available()


def test_tests_cannot_reach_a_real_ollama():
    with pytest.raises(OllamaError) as caught:
        OllamaClient().check_available()
    assert caught.value.reason == "unreachable"


def test_the_client_ignores_proxy_settings(monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://192.0.2.1:9")
    _, action = call(respond(chat_body(reply("list_emails", {}))))
    assert action.tool == "list_emails"
