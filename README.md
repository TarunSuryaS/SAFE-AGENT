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

## Run it (PowerShell)

    .venv\Scripts\python -m streamlit run app.py    # dashboard, local only
    .venv\Scripts\python demo.py                    # scenarios 1-3 in the terminal

The dashboard opens at http://127.0.0.1:8501. No API key or model is needed. The
demo agent is **simulated and deliberately compromised**: it is scripted to obey
instructions found in emails.

**Protection OFF** exists only in the Red Team Simulator. It runs the same agent
against a throwaway in-memory inbox with no checks, to show what the gateway
prevents. It cannot be given real services.

## How an action runs

`submit` (decide and record) -> `approve` or `reject` if ASK -> `execute` (once).

## Known limitations

- Isolation is logical: agent and gateway share one Python process.
- The audit chain is unkeyed. It detects edits, but someone who can write to the
  database could rebuild it or cut off its newest events.
- `approve` trusts its caller; there is no user authentication.
- The injection detector matches patterns, so paraphrased or non-English attacks pass.
- Task permissions come from simple keyword rules over the request.
