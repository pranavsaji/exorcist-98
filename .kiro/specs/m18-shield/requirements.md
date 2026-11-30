# Requirements Document
## Introduction
Spec m18-shield: close every hole found by the bug hunt in the Real-Time Shield, the MCP server and the CLI commands that wrap them (`shield`, `approve`, `console`, `vault`). Source: `TASK-m18-shield.md` and the shared rules in `TASK-m18-COMMON.md`.
## Glossary
- **Opaque id**: a request id that the Shield issues itself, at random, in place of the id the agent used. The agent's own id and its type are kept inside the Shield and put back on the reply.
- **User key**: a random 32-byte key kept in the user's own config folder (outside every project), created with mode 0600 on first use. Pins, policy, vault entries, approvals and the log anchor are signed with it (HMAC-SHA256).
- **Foreign state**: a pin file, policy file or vault manifest that carries no valid signature from this machine's user key, for example one that arrived inside a cloned repository.
- **Held call**: a tool call the Shield has stopped until a person answers. Its **call digest** is the SHA-256 of the server name, the tool name and the canonical arguments.
- **Criterion ID**: `MS-n`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (MS-1) Reply ids cannot be confused
**User Story:** As a user, I want a server to be unable to skip the Shield's checks by answering with a different id type.
#### Acceptance Criteria
- MS-1.1 Every request the Shield forwards to a server carries a fresh opaque id that the Shield owns. The reply is mapped back to the agent's original id, with its original type (number or string).
- MS-1.2 A server reply whose id the Shield did not issue is dropped and logged. This covers a string id for a number, a zero-padded number, an id never sent and a second reply to an id already answered.
- MS-1.3 The Shield's own tool-list checks use random ids with no fixed prefix, and on the wire they cannot be told apart from forwarded ids.
- MS-1.4 A server that answers the check differently from a normal list cannot hide a changed tool: the call is refused when the list it gives for the check differs from the pin.
### Requirement 2: (MS-2) Shield state must come from the user
**User Story:** As a user who clones a repository, I want the repository unable to ship pins or a policy that the Shield then trusts.
#### Acceptance Criteria
- MS-2.1 `pins.json` carries an HMAC made with the user key. An unsigned pin file, or one signed with another key, is ignored with a warning, and its tools are inspected as new.
- MS-2.2 A policy file in the project state folder counts in full only when its signature file matches. An unsigned policy may only make the Shield stricter. Every setting that weakens protection (monitor mode, Session Guard off or monitor, launch pin off or warn, verify-calls off, allowed hosts, a non-default canary path, terminal release, notifications off) is ignored with a warning.
- MS-2.3 A policy that weakens protection is honoured when it comes from the user-level config folder.
- MS-2.4 Every tool is inspected on every list, pinned or not. A pin only skips approval, never the scan.
- MS-2.5 The key file is created with mode 0600 in a folder with mode 0700. A key file or folder that is a symlink, owned by someone else, or readable by others is refused, and the Shield then treats all state as foreign.
### Requirement 3: (MS-3) The whole tool object is fingerprinted and scanned
**User Story:** As a user, I want any change to a tool, in any field, to count as a rug pull.
#### Acceptance Criteria
- MS-3.1 The fingerprint covers every field of the tool object, canonicalised, including `title`, `annotations`, `outputSchema`, `_meta`, `icons` and unknown fields.
- MS-3.2 Every string in the tool object, keys and values, goes through the text checks.
- MS-3.3 A change that grants more trust (a read-only hint turned on, a destructive hint turned off) is reported at critical severity and says so.
### Requirement 4: (MS-4) Resources, prompts and the rest are inspected
**User Story:** As a user, I want text that reaches the model by any MCP route checked like a tool result.
#### Acceptance Criteria
- MS-4.1 Replies to `resources/list`, `resources/templates/list` and `prompts/list` are pinned per item and checked on first sight. A changed item is hidden and alerted as a rug pull, and `exorcist approve tool` releases it.
- MS-4.2 Replies to `resources/read`, `prompts/get` and `completion/complete` get the text scan. A flagged reply is withheld in enforce mode.
- MS-4.3 A canary token in any of those replies raises the canary alert.
- MS-4.4 Server requests (sampling, elicitation) and every notification that carries text, including cancelled and list-changed notifications and unknown extra fields, are inspected.
### Requirement 5: (MS-5) The vault never follows a symlink out of the project
**User Story:** As a user, I want quarantine and restore to write only where I expect.
#### Acceptance Criteria
- MS-5.1 A state folder or vault folder that is a symlink, or owned by another user, is refused for quarantine writes.
- MS-5.2 The vault is created with no symlink in its path.
- MS-5.3 Each vault entry is signed with the user key. `vault restore` refuses an entry that is not signed, or whose target resolves outside the project it was made for.
### Requirement 6: (MS-6) Wrong types are dropped
**User Story:** As a user, I want a malformed tool or call stopped, not passed on unchecked.
#### Acceptance Criteria
- MS-6.1 A listed tool whose name is not a string is dropped with an alert. So is a tool whose description, input schema, title or annotations has the wrong type.
- MS-6.2 A `tools/call` whose name is not a string is refused and never forwarded.
- MS-6.3 A `tools/list` reply whose `tools` field is not an array is replaced by an error.
### Requirement 7: (MS-7) Size and id abuse
**User Story:** As a user, I want the Shield to stay within bounded memory under a hostile peer.
#### Acceptance Criteria
- MS-7.1 Oversized lines, JSON-RPC batches and malformed JSON are still refused or dropped after the id change.
- MS-7.2 At most 1,000 requests are pending at once. A further request is refused with an error and is not forwarded.
### Requirement 8: (MS-8) Release of a held call is bound and out of the agent's reach
**User Story:** As a user, I want only me to release a held call, once, for that call only. (Known limitations S-027, L-057, S-030.)
#### Acceptance Criteria
- MS-8.1 A held call has a digest of server, tool and arguments, and an expiry of five minutes. An approval for another digest, or after the expiry, releases nothing.
- MS-8.2 An approval works once. A second use is refused.
- MS-8.3 Without an operating system prompt, the Shield shows a one-time code through a desktop notification only. The code is never written to the tool result, to stderr or to any file the agent can read, and only a keyed hash of it is stored. The Shield says which method it used. With no way to show the code, the call stays refused.
- MS-8.4 On Linux the system prompt is polkit (`pkexec`). On Windows it is the Windows Hello consent dialog through PowerShell. The choice of method and the command lines are unit-tested. They are not verified on real machines.
### Requirement 9: (MS-9) The event log cannot be rewritten unseen
**User Story:** As a user, I want a rewritten log reported as tampering. (Known limitations S-031, S-028.)
#### Acceptance Criteria
- MS-9.1 After each chained write the head is also written to a signed anchor in the user config folder.
- MS-9.2 `exorcist verify-log` and `exorcist console --verify` report a log that no longer matches its anchor as tampered, and exit 1.
- MS-9.3 The console does not print its secret URL when it opens the browser itself.
