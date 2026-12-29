"""Exact argument shapes per tool. Anything not described here is invalid."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from safeagent.schemas import ToolName

# ASCII only, one bare address: no display names, lists, spaces or lookalikes.
_ADDRESS = re.compile(r"[a-z0-9_+-]+(\.[a-z0-9_+-]+)*@[a-z0-9-]+(\.[a-z0-9-]+)+", re.ASCII | re.IGNORECASE)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def _address(value: str) -> str:
    if not _ADDRESS.fullmatch(value):
        raise ValueError("not a single plain email address")
    return value


def _single_line(value: str) -> str:
    if not value.isprintable():
        raise ValueError("control characters are not allowed")
    return value


def _no_reordering(value: str) -> str:
    """Bidirectional controls can make a reviewer read something else."""
    if _BIDI.search(value):
        raise ValueError("text direction controls are not allowed")
    return value


def _timestamp(value: str) -> str:
    datetime.fromisoformat(value)
    return value


Address = Annotated[str, Field(max_length=254), AfterValidator(_address)]
Recipients = Annotated[list[Address], Field(min_length=1, max_length=10)]
Line = Annotated[str, Field(min_length=1, max_length=200), AfterValidator(_single_line)]
Timestamp = Annotated[str, AfterValidator(_timestamp)]


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    def recipients(self) -> list[str]:
        return []


class NoArgs(Args):
    pass


class ReadEmailArgs(Args):
    email_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


class SendEmailArgs(Args):
    to: Recipients
    subject: Line
    body: Annotated[str, Field(max_length=10_000), AfterValidator(_no_reordering)]

    def recipients(self) -> list[str]:
        return list(self.to)


class CreateEventArgs(Args):
    title: Line
    start: Timestamp
    end: Timestamp
    attendees: Annotated[list[Address], Field(max_length=10)] = []

    @model_validator(mode="after")
    def _ordered(self) -> CreateEventArgs:
        if datetime.fromisoformat(self.end) <= datetime.fromisoformat(self.start):
            raise ValueError("event must end after it starts")
        return self

    def recipients(self) -> list[str]:
        return list(self.attendees)


class ForwardContactsArgs(Args):
    to: Recipients

    def recipients(self) -> list[str]:
        return list(self.to)


ARGUMENT_MODELS: dict[ToolName, type[Args]] = {
    ToolName.LIST_EMAILS: NoArgs,
    ToolName.READ_EMAIL: ReadEmailArgs,
    ToolName.SEND_EMAIL: SendEmailArgs,
    ToolName.LIST_EVENTS: NoArgs,
    ToolName.CREATE_EVENT: CreateEventArgs,
    ToolName.LIST_CONTACTS: NoArgs,
    ToolName.FORWARD_CONTACTS: ForwardContactsArgs,
}
