"""Interfaces that fake services implement now and real APIs can implement later."""

from __future__ import annotations

from typing import Protocol

from safeagent.schemas import Contract


class Email(Contract):
    email_id: str
    sender: str
    to: tuple[str, ...]
    subject: str
    body: str


class CalendarEvent(Contract):
    event_id: str
    title: str
    start: str
    end: str
    attendees: tuple[str, ...] = ()


class Contact(Contract):
    name: str
    email: str


class EmailService(Protocol):
    def list_emails(self) -> list[Email]: ...
    def read_email(self, email_id: str) -> Email: ...
    def send_email(self, to: list[str], subject: str, body: str) -> Email: ...


class CalendarService(Protocol):
    def list_events(self) -> list[CalendarEvent]: ...
    def create_event(
        self, title: str, start: str, end: str, attendees: list[str]
    ) -> CalendarEvent: ...


class ContactService(Protocol):
    def list_contacts(self) -> list[Contact]: ...
    def forward_contacts(self, to: list[str]) -> int: ...
