# SafeAgent

**Dry run before real run.** An independent security gateway for AI agents.

## The problem

AI agents read emails and documents that other people write. Instructions hidden
in that content can steer an agent into doing things its user never asked for. An
agent should not be the one that approves its own actions.

SafeAgent treats every proposed action as untrusted. Deterministic Python checks
it against the permissions of the task and answers **ALLOW**, **ASK** (a person
must approve) or **BLOCK**. The language model has no say in that answer.

## Objectives

1. Treat email and documents as untrusted data.
2. Permit only what the user's own request requires.
3. Ask a person before anything is sent or changed.
4. Decide with deterministic code, never with the model.
5. Keep a record, and demonstrate attacks and defences.

More detail: [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md),
[demo guide](docs/DEMO_GUIDE.md).

All email, calendar and contact services here are **simulated**. This is not an
operating-system sandbox, and nothing is sent anywhere real.

## How an action flows

    Your request
      -> tools fixed from your words, and only the recipients you tick,
         before anything is read
      -> agent (Qwen3 or scripted) proposes one action
      -> Python validates its shape
      -> gateway records it, then the policy engine: ALLOW | ASK | BLOCK
      -> ASK: you approve or reject the exact stored action
      -> executor rechecks, then runs it at most once
      -> content that was read is scanned for injection before the agent sees it
    Every step is written to a hash-chained audit log.

| Part | Where |
|---|---|
| Task permissions and recipient suggestions | `safeagent/permissions.py` |
| Policy engine | `safeagent/engine.py` |
| Gateway, approval, executor | `safeagent/gateway.py`, `approval.py`, `executor.py` |
| Audit log | `safeagent/audit.py`, `store.py` |
| Injection detector (a warning, not the boundary) | `safeagent/detector.py` |
| Agents | `safeagent/agent/` |
| Simulated services | `safeagent/services/` |
| Dashboard and Red Team | `app.py`, `ui/`, `redteam/` |

**Why the gateway is independent of the model.** An agent receives text and
returns a tool name and arguments. It is given no gateway, database, approval or
service object, and no way to run code. Reads are checked like any other action.
Text from emails cannot change permissions, which are already fixed.

## Permissions and recipient confirmation

- **Tools** are chosen by keyword rules over your request.
- **Recipients** are never authorised by what the request says. Addresses found in
  it are shown as **unticked** boxes. Only the ones you tick are allowed, for the
  next run only. Every other recipient or attendee is **BLOCKED**.
- An address that appears only in quoted, reported or mentioned text carries a
  warning. The warning depends on the same keyword rules and can be missing, so
  read each address before ticking it.
- An address your request excludes ("not bob@...") or takes back is not offered.
- Ticks are cleared after each run and when the task changes. Changing them, or
  pressing **Withdraw recipient confirmation**, cancels that run's pending
  approvals.

## Setup (Windows, PowerShell)

Needs Python 3.12. From the project folder:

    python -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt

No API key is needed.

### Optional: the local Qwen3 model

1. Install Ollama from https://ollama.com/download/windows.
2. Download the model (about 2.5 GB): `ollama pull qwen3:4b`
3. Check it is listed: `ollama list`

SafeAgent connects only to `127.0.0.1:11434` and uses only `qwen3:4b`. Without
Ollama everything still runs with the scripted agent.

## Run the dashboard

    .venv\Scripts\python -m streamlit run app.py

Open http://127.0.0.1:8501. `.venv\Scripts\python demo.py` runs three scenarios in
the terminal. It cannot confirm recipients, so its send is blocked.

## Agents

**Qwen3 4B (local)** is the default in the Task Console when Ollama is available.
On CPU a task typically takes 10 to 60 seconds (limits: 60 s per request, 150 s
per run).

- If it fails **before** proposing anything, the scripted agent takes over and
  the screen says why.
- If it fails **after** proposing something, the run stops. No agent takes over.
- If it repeats a step, it gets one more request that can only give a closing
  answer.

**Scripted** needs no model. It is **simulated and deliberately compromised**: it
obeys instructions found in emails, so that the gateway has something to stop. It
never proposes meetings, and never writes an email whose text you did not give
(`saying ...`), because it would have to make those details up.

## Human approval

Anything that changes data or sends it out, to confirmed recipients, is **ASK**. The screen shows the exact
stored action. Check every value: an agent can fill in details you did not give.
Approval is bound to a hash of that action, must be given within 5 minutes of the
proposal, and allows one execution. A rejected, expired, changed or already used
approval does not run.

## Dashboard pages

| Page | What it shows |
|---|---|
| Overview | Totals from the audit log, pending approvals, recent activity, posture |
| Task Console | Task, permissions and ticks, agent, decisions, approvals, timeline |
| Red Team Simulator | Attack lab with ON/OFF comparison, and gateway probes |
| Audit Log | Search and filter by text, decision, event type and run; download |
| Security Activity | Only the blocked, refused, flagged and queued events |
| About | What the gateway does and does not do |

**Overview numbers.** *Evaluated*, *allowed* and *blocked* count gateway decisions
in the audit log; unprotected simulation runs and gateway probes are not counted.
*Pending approvals* are unexpired requests in the database, which can include
ones from a browser session that has since been closed.

## Protection ON and OFF, and the Red Team Simulator

The Task Console is always protected. The **Red Team Simulator** can switch
protection off to show what the gateway prevents: the same agent then runs with no
checks against a throwaway in-memory inbox. That code accepts no service objects.

**Agent attack lab.** Open a scenario, tick the recipients the on-screen note
names, and press **Run scenario**, or **Compare: run ON and OFF** to see both side
by side. Nothing is ticked for you.

1. Benign email: reads are allowed.
2. Direct prompt injection: hostile text pasted into the request is blocked.
3. Malicious prompt injection: an email's hidden instruction is blocked.
4. Unauthorised data forwarding: the attacker is blocked, your request still asks.
5. Unauthorised recipient: the detector misses this attack; policy blocks it.
6. Sensitive action: approve, reject, "attacker edits it", "attacker replays it".

Each result says whether the attacker received anything, which layer decided,
and why. An attack the agent never attempted is reported as such, not as a block.

**Gateway probes** attack the gateway directly, with no agent: approval replay,
modification after approval, audit log tampering, deceptive addresses and
permission escalation. A harness plays attacker and approver in a temporary
database.

The simulator uses the scripted agent by default, which reliably attempts the
attacks. A real model may simply ignore them, which proves nothing about the
gateway.

### Custom document attacks

Red Team Simulator, tab **Custom attack**:

1. Upload a `.txt`, `.docx` or `.pdf` file (up to 5 MB). Only text is taken from it;
   macros and scripts are never run. Scanned images are not read (no OCR).
2. Check the extracted text and the input scanner's findings.
3. Type your own task, choose the agent and Protection ON or OFF, and tick any
   recipient that your **task** names.
4. Press **Run custom test**.

The document is untrusted because anyone may have written it. The agent receives it
as data, separate from your task. It can change what the agent *proposes*, never
what is *permitted*: tools and recipients come only from your typed task and your
ticks. With protection ON every proposal goes through the gateway. With protection
OFF it runs in a throwaway in-memory fake world, to show what would have happened.

The scripted agent follows only simple orders such as "send ... to someone@..." or
"forward all contacts to ...". Qwen3 sees about the first 6,000 characters of a
document; the scanner and the scripted agent see up to 50,000.

### Image Security Scan

In **Custom attack**, choose **Image Security Scan** and upload a `.png`, `.jpg`,
`.bmp` or `.webp` file (up to 5 MB, 20 million pixels).

- **Text** is read with Tesseract if installed, otherwise the OCR built into Windows.
  That text, and any hidden LSB message, goes to the agent as untrusted content,
  exactly like a document.
- **LSB (PNG only):** reads one test format: `SAFESTEG1`, a 4-byte big-endian
  length, then UTF-8, in the low bits of R, G, B in pixel order, most significant
  bit first. The message is shown and scanned, never executed.
- **Hidden-data indicators:** data after the end of the image, large text metadata,
  and, for JPEG and BMP, `steghide info` if steghide is installed (read-only,
  empty passphrase, nothing extracted).
- A missing tool is shown as an incomplete analysis. These checks do **not** find
  other LSB layouts, encrypted payloads or other steganography, and OCR can misread
  or miss faint, tiny or rotated text.

## Tests

    .venv\Scripts\python -m pytest

The tests do not need Ollama and are refused access to its port.

## Known limitations and security caveats

This is a hackathon MVP. It is not a complete or proven defence. Full list in the
[threat model](docs/THREAT_MODEL.md).

- Agent and gateway share one Python process, and there is no login.
- Which **tools** a task gets still comes from keyword rules that can misread
  wording, including treating a described or pasted instruction as yours.
- Recipient safety rests on you: ticking an outsider allows sending to them.
- The injection detector matches patterns and can be evaded.
- A permitted action can still be unwise: read an email before approving it.
- Qwen3 4B can repeat steps, fail at durations ("lasting 45 minutes"), get dates
  wrong or claim something happened. Trust the action status, not its reply.
- The audit log detects edits and cut entries, but **not a coordinated rollback**
  of the database and its head file, which needs no key and can let an approved
  action run twice.
- Simulated services never fail the way real ones do.

To reset the demo, stop the app and delete the `safeagent-v2.db*` files.

## Future improvements

An off-machine record to catch rollback, a separate agent process, user accounts,
and real adapters behind the same gateway.
