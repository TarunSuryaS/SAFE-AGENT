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

M2 (security engine): fake services, permissions, policy, approval, executor and
audit log. The agent, injection detector and dashboard are not built yet.

## How an action runs

`submit` (decide and record) -> `approve` or `reject` if ASK -> `execute` (once).

## Known limitations

- Isolation is logical: agent and gateway share one Python process.
- The audit chain is unkeyed. It detects edits, but someone who can write to the
  database could rebuild it or cut off its newest events.
- `approve` trusts its caller; there is no user authentication.
