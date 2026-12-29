# Architecture

## Idea

An agent that reads untrusted text must be assumed to be fooled. So it is given
no power: it can only *propose*. One Python path decides and executes.

    Your request --> recipient_suggestions() --> unticked boxes in the dashboard
                 --> build_grant(request, ticked)   fixed before any reading
                          |
    Agent (Qwen3 or scripted) --proposal--> gateway.submit()
          ^                                   |  record, then engine.evaluate()
          |                             ALLOW | ASK | BLOCK
          |                                   |
          |                    ASK: approval.approve(action_id, reviewed_hash)
          |                                   |
          |                             executor.execute(action_id)
          |                                   |  recheck everything, run once
          +---- results (scanned) ----- simulated services

Every arrow into the gateway, and every outcome, is written to the audit log.

## Components

| Module | Responsibility |
|---|---|
| `safeagent/schemas.py` | Shared immutable contracts and the action hash |
| `safeagent/permissions.py` | Tools from the user's words; recipients only from their ticks |
| `safeagent/arguments.py` | Exact argument shape of each of the seven tools |
| `safeagent/engine.py` | Pure function: ALLOW, ASK or BLOCK, with reasons |
| `safeagent/gateway.py` | The only entry point: record, decide, approve, execute |
| `safeagent/approval.py` | Approval or rejection of one stored action |
| `safeagent/executor.py` | The only module that calls service adapters |
| `safeagent/audit.py`, `store.py` | Keyed hash-chained log and SQLite persistence |
| `safeagent/detector.py` | Pattern-based injection warning; raises risk only |
| `safeagent/tasks.py` | The loop: propose, submit, execute if ALLOW, scan |
| `safeagent/agent/` | Agents: proposal parser, Ollama client, scripted agent, fallback |
| `safeagent/services/` | Interfaces and in-memory fake email, calendar, contacts |
| `redteam/`, `ui/`, `app.py` | Scenarios, demo sessions and the Streamlit dashboard |

`tests/test_architecture.py` fails the build if an agent imports the gateway,
store or services, or if anything but the executor imports a service adapter.
This is separation by code structure within one process, not isolation.

## Security decision flow

1. The proposal is serialised once; that snapshot is what is judged and stored.
2. Wrong task, unknown tool or tool not granted: **BLOCK**.
3. Arguments must match the tool's strict model, or **BLOCK**.
4. Every recipient and attendee must have been confirmed for this task, or **BLOCK**.
5. Reads (`list_emails`, `read_email`, `list_events`, `list_contacts`): **ALLOW**.
6. Writes (`send_email`, `create_event`, `forward_contacts`): **ASK**.
7. Any internal error: **BLOCK**.

## Permissions model

A grant holds the permitted tools and recipients, and belongs to one run. It is
frozen before anything is read, and its hash is logged with each action.

**Tools** come from deterministic keyword rules over the request. Negations and
retractions remove writes, and quoted text, `saying ...` content and some
reported or pasted forms are ignored. These rules are heuristics: they cannot
reliably tell your instruction from text you are describing. A tool granted in
error still needs a confirmed recipient where it has one, and approval.

**Recipients** do not depend on those rules for authorisation:

- `recipient_suggestions()` offers addresses found anywhere in the request,
  except excluded or retracted ones. It labels those that do not look like a
  target. Nothing is ticked.
- `build_grant(request, confirmed)` allows only addresses that are both ticked
  and offered by that request. Only the dashboard session passes `confirmed`;
  tests check that no agent code references it.
- Ticks are cleared after every run and on a change of task. A change, or the
  withdraw button, calls `gateway.revoke_run()`, which rejects that run's
  pending and approved actions. Executed actions cannot be undone.

The confirmation is a claim by whoever uses the dashboard. There is no login, and
code in the same process could call `build_grant` with any set.

## Human approval

The screen shows the stored action and its hash. Approval records that hash and
expiry in the log. Just before running, the executor recomputes the hash,
re-evaluates policy, checks the stored permissions, verifies the log, confirms
the action has not run or been rejected, and marks it started. It runs at most
once. A request expires 5 minutes after proposal; an approval 5 minutes later.

## Audit logging

Each event is chained with HMAC-SHA256. The newest event is named in a signed
head file written before the database commits. Message bodies and text after
`saying` are not copied into the log. See the threat model for what this does
and does not detect.

## Local model

`agent/ollama.py` talks only to `127.0.0.1:11434`, asks for one JSON action at a
time, and enforces a 60 s request limit and a 150 s run limit. `agent/proposals.py`
rejects anything that is not exactly one well-formed action; nothing is repaired.
If the model fails before its first proposal, the scripted agent takes over.
Afterwards the run stops. The limits are checked when a reply arrives, so a
computer that sleeps mid-request reports the timeout only after waking.

## Future improvements

- Keep the audit head, or a counter, on a separate machine to catch rollback.
- Run the agent in a separate process with no filesystem access.
- User accounts and authentication for approval.
- Real email and calendar adapters with idempotency keys, behind the same gateway.
- Permissions chosen explicitly in the interface instead of inferred from text.
