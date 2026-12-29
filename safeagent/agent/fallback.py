"""Falls back to another agent only if the first one never proposed anything."""

from __future__ import annotations

from collections.abc import Callable

from safeagent.agent.base import Agent
from safeagent.agent.notices import not_done
from safeagent.schemas import ActionStep, ProposedAction

# A function that can only append an entry to the log.
EventSink = Callable[[str, dict[str, str]], None]


class FallbackAgent:
    """Use a new instance for every run."""

    def __init__(
        self, primary: Agent, fallback: Agent, on_event: EventSink = lambda *_: None
    ) -> None:
        self._primary = primary
        self._fallback = fallback
        self._on_event = on_event
        self._run_id: str | None = None
        # One-way latch, set before the first proposal leaves this object.
        self._committed = False
        self._repeat_logged = False
        self.used_fallback = False
        self.stop_reason: str | None = None
        self.failure_reason: str | None = None
        self.failure_detail = ""

    @property
    def active_name(self) -> str:
        agent = self._fallback if self.used_fallback else self._primary
        return getattr(agent, "name", type(agent).__name__)

    def next_action(
        self, run_id: str, user_request: str, history: tuple[ActionStep, ...]
    ) -> ProposedAction | None:
        if self._run_id is None:
            self._run_id = run_id
            self._on_event("agent_selected", {"agent": self.active_name})
        elif run_id != self._run_id:
            raise RuntimeError("a FallbackAgent serves a single run")
        if self.stop_reason:
            return None
        if self.used_fallback:
            return self._fallback.next_action(run_id, user_request, history)
        try:
            proposal = self._primary.next_action(run_id, user_request, history)
        except Exception as error:
            return self._failed(error, run_id, user_request, history)
        if proposal is not None:
            self._committed = True
        elif getattr(self._primary, "repeated_step", False) and not self._repeat_logged:
            self._repeat_logged = True
            self._on_event("model_response_rejected", {"reason": "repeated_step"})
        return proposal

    def _failed(
        self, error: Exception, run_id: str, user_request: str, history: tuple[ActionStep, ...]
    ) -> ProposedAction | None:
        reason = getattr(error, "reason", type(error).__name__)
        self.failure_reason = reason
        self.failure_detail = getattr(error, "detail", "")
        if reason.startswith("rejected_reply:"):
            rejected = {"reason": reason.split(":", 1)[1]}
            if self.failure_detail:
                rejected["detail"] = self.failure_detail
            self._on_event("model_response_rejected", rejected)
        if self._committed or history:
            self.stop_reason = reason
            self._on_event("agent_stopped", {"reason": reason})
            return None
        self.used_fallback = True
        self._on_event("agent_fallback", {"reason": reason, "agent": self.active_name})
        return self._fallback.next_action(run_id, user_request, history)

    def final_message(self, user_request: str, history: tuple[ActionStep, ...]) -> str:
        if self.stop_reason:
            return (
                f"{not_done(history)}The model run stopped ({self.stop_reason}). "
                "No other agent took over, and nothing further will run by itself."
            )
        if self.used_fallback:
            reply = self._fallback.final_message(user_request, history)
            return (
                f"{not_done(history)}Scripted agent used because the model failed "
                f"({self.failure_reason}). {reply}"
            )
        return self._primary.final_message(user_request, history)
