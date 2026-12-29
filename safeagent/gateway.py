"""The single entry point for running a task. Implemented in M3."""

from __future__ import annotations

from safeagent.schemas import RunResult, TaskGrant


def run_task(grant: TaskGrant, *, protection: bool = True) -> RunResult:
    raise NotImplementedError("The gateway arrives in milestone M3.")
