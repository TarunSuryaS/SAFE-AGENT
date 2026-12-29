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
- The audit chain is keyed, and its newest event is recorded, signed, beside the
  database. Someone who can also read the key file can still forge both. Set
  SAFEAGENT_AUDIT_KEY to keep the key elsewhere.
- **Coordinated rollback is not protected against.** Restoring an older database
  and its matching head file together, or deleting log rows until they match an
  old copy of the head, is not detected and needs no key. It can run an approved
  action again until that approval expires (5 minutes, or longer if the clock is
  also set back). Rolling back to before an approval lets it be approved, and
  run, a second time. Removing the database, key and head together looks like a
  first install, so history is lost unnoticed. Only a record kept outside the
  attacker's reach can prevent this, and none is implemented.

## Crash recovery

The signed head is written before the database commits.

- If the head cannot be written, nothing is committed. An action about to run
  does not run and is marked `held`. That mark is an ordinary database field,
  which someone who can edit the database could clear.
- If the head cannot be written after an action has run, its start is already
  recorded, so it is not run again, but its outcome is missing from the log.
- A crash between writing the head and committing leaves the log marked broken,
  and approval and execution stop.
- A power loss can also lose the head file's last update. The log then reads as
  broken, but someone who can edit the database could trim it to match the older
  head, as in coordinated rollback.

To reset the demo, stop the app and delete the `safeagent-v2.db*` files.

## Other limitations

- `approve` trusts its caller; there is no user authentication.
- The injection detector matches patterns, so paraphrased or non-English attacks pass.
- Task permissions come from simple keyword rules over the request.
