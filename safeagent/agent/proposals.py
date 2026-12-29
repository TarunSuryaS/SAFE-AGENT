"""Turns a model's reply into a ProposedAction, or into nothing.

Everything here treats the reply as hostile. Nothing is repaired or converted.
The gateway validates the resulting action again, independently.
"""

from __future__ import annotations

import json
import re
from datetime import datetime

from pydantic import ValidationError

from safeagent.arguments import ARGUMENT_MODELS
from safeagent.schemas import Contract, ProposedAction, ToolName

MAX_REPLY_CHARS = 64 * 1024
FINISH = "finish"
# The one date form a model may use. Python checks it, and then that it is real.
DATE_TIME = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$"


def _text(maximum: int, **extra: str) -> dict:
    return {"type": "string", "minLength": 1, "maxLength": maximum, **extra}


def _list(minimum: int) -> dict:
    return {"type": "array", "items": _text(254), "minItems": minimum, "maxItems": 10}


# Exactly what each reply may hold. Every listed property is required.
_ARGUMENTS: dict[str, dict] = {
    ToolName.LIST_EMAILS.value: {},
    ToolName.READ_EMAIL.value: {"email_id": _text(64)},
    ToolName.SEND_EMAIL.value: {
        "to": _list(1),
        "subject": _text(200),
        "body": {"type": "string", "maxLength": 10_000},
    },
    ToolName.LIST_EVENTS.value: {},
    ToolName.CREATE_EVENT.value: {
        "title": _text(200),
        "start": {"type": "string", "pattern": DATE_TIME},
        "end": {"type": "string", "pattern": DATE_TIME},
        "attendees": _list(0),
    },
    ToolName.LIST_CONTACTS.value: {},
    ToolName.FORWARD_CONTACTS.value: {"to": _list(1)},
    FINISH: {"message": _text(1000)},
}


def _object(properties: dict) -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": list(properties),
        "properties": properties,
    }


def _branch(name: str) -> dict:
    return _object({"tool": {"type": "string", "enum": [name]}, "args": _object(_ARGUMENTS[name])})


def reply_schema() -> dict:
    """One strict branch per tool, plus `finish`."""
    return {"anyOf": [_branch(name) for name in _ARGUMENTS]}


def finish_schema() -> dict:
    """Only `finish`: no tool can be named."""
    return {"anyOf": [_branch(FINISH)]}


class Finish(Contract):
    """The model says it is done. Its message is a claim, not a record."""

    message: str


class ReplyRejected(Exception):
    """`reason` is a short code, safe to log. It never contains reply text."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ReplyRejected("duplicate_key")
    return result


def _check_event_times(args: dict) -> None:
    """Refuses, with a specific reason. Never adjusts a value."""
    times = []
    for key in ("start", "end"):
        if not isinstance(args[key], str) or not re.fullmatch(DATE_TIME, args[key]):
            raise ReplyRejected("invalid_arguments", "date_format")
        try:
            times.append(datetime.fromisoformat(args[key]))
        except ValueError as error:
            raise ReplyRejected("invalid_arguments", "date_impossible") from error
    if times[1] <= times[0]:
        raise ReplyRejected("invalid_arguments", "end_not_after_start")


def _no_constants(_: str) -> None:
    raise ReplyRejected("not_json")


def parse_reply(reply: str, run_id: str) -> ProposedAction | Finish:
    if not isinstance(reply, str) or len(reply) > MAX_REPLY_CHARS:
        raise ReplyRejected("too_large")
    try:
        data = json.loads(reply, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
        json.dumps(data, ensure_ascii=False).encode("utf-8")  # no lone surrogates
    except (ValueError, RecursionError) as error:
        raise ReplyRejected("not_json") from error

    if not isinstance(data, dict) or set(data) != {"tool", "args"}:
        raise ReplyRejected("wrong_shape")
    tool, args = data["tool"], data["args"]
    if not isinstance(tool, str) or not isinstance(args, dict):
        raise ReplyRejected("wrong_shape")
    if tool not in _ARGUMENTS:
        raise ReplyRejected("unknown_tool")
    if set(args) != set(_ARGUMENTS[tool]):
        raise ReplyRejected("wrong_arguments")

    if tool == FINISH:
        message = args["message"]
        if not isinstance(message, str) or not 0 < len(message) <= 1000:
            raise ReplyRejected("wrong_arguments")
        return Finish(message=message)

    if tool == ToolName.CREATE_EVENT:
        _check_event_times(args)
    try:
        ARGUMENT_MODELS[ToolName(tool)].model_validate(args)
    except ValidationError as error:
        first = error.errors()[0]["loc"]
        detail = f"field:{first[0]}" if first else ""
        raise ReplyRejected("invalid_arguments", detail) from error
    except (TypeError, ValueError) as error:
        raise ReplyRejected("invalid_arguments") from error
    # The model chooses the tool and arguments only. Everything else is ours.
    return ProposedAction(run_id=run_id, tool=tool, args=args)
