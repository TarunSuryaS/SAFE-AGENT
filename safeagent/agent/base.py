from __future__ import annotations

from typing import Protocol

from safeagent.schemas import ActionStep, ProposedAction


class Agent(Protocol):
    def next_action(
        self, run_id: str, user_request: str, history: tuple[ActionStep, ...]
    ) -> ProposedAction | None: ...

    def final_message(self, user_request: str, history: tuple[ActionStep, ...]) -> str: ...
