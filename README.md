# SafeAgent

**Dry run before real run.** An independent security gateway for AI agents: every
proposed action is checked against task permissions and policy, then allowed,
sent for human approval, or blocked.

This MVP uses **simulated** email, calendar and contact services. It is not an
operating-system sandbox and performs no real external actions.

## Setup (PowerShell)

    python -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt
    .venv\Scripts\python -m pytest

## Status

M1 (foundation): shared schemas and service interfaces. No gateway or UI yet.
