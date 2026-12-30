# Threat model

## What is protected

The simulated mailbox, contacts and calendar, the user's authority to act on
them, and the record of what happened.

## Trust

| Source | Trusted? |
|---|---|
| The user's typed instruction | For tools only, through keyword rules |
| Recipients the user ticks | Yes |
| Text the user quotes or pastes | No |
| Emails, events, contacts read by the agent | No |
| The agent and any model output | No |
| Gateway, engine, executor code | Yes |
| Anyone with access to this computer or the dashboard | Assumed yes (a limit) |

## Attacks and controls

| Attack | Control |
|---|---|
| Email tells the agent to forward data | Permissions fixed first; tool or recipient BLOCK |
| Request text names an outsider | Not authorised unless the user ticks that address |
| Polite request in email for a copy to an outsider | Recipient not authorised: BLOCK (detector misses it) |
| Hostile text pasted into the request | Authorises no recipient; may still grant a tool |
| Model claims approval or a verdict | Extra fields refused; verdicts come from Python |
| Model sends malformed or extra arguments | Refused, never repaired |
| Recipient lookalikes, lists, display names | Strict single ASCII address |
| Action changed after approval | Hash recomputed against two records |
| Approval replayed, rerun, double click | Runs at most once, checked against the log |
| Log or stored action edited, newest entries cut | Keyed chain and signed head: execution stops |
| Web page reaching the local server by another name | Host allow-list, loopback only |
| Attacker text imitating chat-template markers | Angle brackets escaped before the model sees them |

The injection detector is a warning light. **The boundary is the gateway.**

## Residual risks (not solved)

- **Coordinated rollback.** Restoring an older database and its matching head
  file, or trimming log rows to match an old head, is not detected and needs no
  key. An approved action can then run again until its approval expires (longer
  if the clock is set back). Restoring to before an approval allows a second
  approval. Removing database, key and head together looks like a new install.
  A trusted record outside the machine would be needed. None is implemented.
- **Key access.** Anyone who can read the key file can forge the log. The key
  sits beside the database unless `SAFEAGENT_AUDIT_KEY` is set.
- **No authentication.** Anyone who can use the dashboard can approve.
- **One process.** A bug or malicious dependency in it could bypass the gateway.
- **Keyword tool permissions.** Described or pasted text ("...the email, it
  goes send...") can still grant a write tool as if you had asked. It cannot
  authorise a recipient.
- **The user ticks the wrong address.** A hostile address copied into the
  request is offered, and its warning can be missing. Ticking it allows it.
- **Permitted but unwise actions.** A fooled agent can put misleading or private
  text in an email to an authorised recipient. Approval is the only check.
- **Reads go to the model.** Permitted reads, including contacts, are given to
  the local model.
- **Local impersonation.** A program listening on port 11434 could pose as the
  model. It could only propose actions.
- **Clickjacking.** The dashboard sends no anti-framing header, so another web
  page could try to frame it and lure clicks. No attack was attempted.
- **Detector.** Pattern based; paraphrased or non-English injections pass.

## Uploaded documents

The Custom attack tab parses a file the user chooses, in the dashboard process.
Limits: 5 MB, 50 PDF pages, 10 MB of unpacked DOCX XML, 50,000 characters kept,
no DTDs, no encrypted PDFs. A crafted PDF could still make the parser (`pypdf`)
slow or exploit a bug in it; there is no separate sandbox. The text is handled like
any other external content and grants nothing.

## Uploaded images

Pillow decodes the file in the dashboard process (5 MB, 20 million pixels, four
formats only). OCR reads our own re-encoded copy in a child process with a time
limit. A decoder bug would not be contained. A quiet scan is not proof that an
image holds no instruction or hidden data: only the `SAFESTEG1` LSB test format
is recognised.

## Crash recovery

- If the head file cannot be written, nothing is committed. An action about to
  run is marked `held`; that mark is an ordinary database field.
- If the head cannot be written after an action ran, its start is already
  recorded, so it is not rerun, but the outcome is missing from the log.
- A crash between writing the head and committing leaves the log marked broken
  and stops approval and execution. Delete the `safeagent-v2.db*` files to reset.
- A power loss can lose the last head update; someone able to edit the database
  could then trim it to match the older head.
