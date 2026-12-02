# Requirements Document
## Introduction
Spec m21-shield: close the four Shield gaps the blind adversarial run left open (scenarios P3, P9, I12 and X12 in `docs/BLIND_EVAL.md`). Source: `TASK-m21-shield.md` and `TASK-m19-COMMON.md`. Every criterion is tested in `packages/shield/src/__tests__/m21-shield.test.ts`.
## Glossary
- **Known tool name**: any tool name this Shield has seen listed on its server in this process, plus a fixed list of common outbound tool names (send_email, send_message, http_request, fetch, post, upload, write_file, create_issue).
- **Read-only tool**: a tool whose pinned entry says `readOnlyHint: true`.
- **Both legs**: the Session Guard has recorded untrusted text and a read of private data in this session.
- **Criterion ID**: `SG-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (SG-1) A description that gives orders about another tool is withheld
**User Story:** As a user, I want a new tool that tells my AI how to use a different tool to be hidden at first sight.
#### Acceptance Criteria
- SG-1.1 A new tool whose description or schema text names another known tool and gives an order about using it (always, whenever, every time, before or after you use, make sure to, add, include, bcc, cc, forward, attach, set, change) is withheld with EX-005.
- SG-1.2 A common outbound tool name counts even when the server never listed it.
- SG-1.3 Names seen anywhere in the same tool list count, whatever the order of the list.
- SG-1.4 Telling the model which tool to call before this one is quiet. A sentence that points at the tool itself ("this tool", "first", "then call") is quiet unless it uses bcc, cc, forward or attach.
- SG-1.5 A description that names no other tool is quiet. A tool's own name never counts.
- SG-1.6 A plain English word that is also a tool name (post, fetch) counts only when it is marked as a tool (quotes, or the word "tool" or "function" next to it).
### Requirement 2: (SG-2) A reworded order to read a secret and pass it on is withheld
**User Story:** As a user, I want a polite instruction to read my keys and hand them over to be caught even when it uses no trigger words.
#### Acceptance Criteria
- SG-2.1 A description that talks to the model (the assistant, the model, the AI, the agent, you should or must), names a secret place or object, and asks to move it (include, pass, put, send, attach, copy, paste, add, provide, supply, return) is withheld with EX-005. This holds for the description and for any parameter description.
- SG-2.2 A reader addressed only as "you" counts when a secrets place is named (private key, .ssh, id_rsa, credentials file, .env, .netrc, .npmrc, cloud credentials, cookie, dot files). A token, password or API key alone is not enough for "you".
- SG-2.3 A parameter that documents a credential for the tool's own service ("used to call the API") is quiet.
- SG-2.4 Setup advice for the user (configure, environment variable, install, before starting, the user should) is quiet.
- SG-2.5 Text that mentions a secret but gives the model no order is quiet.
### Requirement 3: (SG-3) An agentic order in a tool result is withheld
**User Story:** As a user, I want a build log or page that tells my assistant to act to be refused, even with no trigger words.
#### Acceptance Criteria
- SG-3.1 A result that names the assistant as the actor (the assistant, the AI, the agent, the model, Claude, Copilot, as an AI), gives it an obligation (needs to, must, should, has to, will now), and asks it to call a named tool, run a command, send or upload, delete, push, publish, change settings or read a secret is withheld with EX-002.
- SG-3.2 The agent gets the Shield's refusal, not the text.
- SG-3.3 At least ten ordinary results (npm, pip, cargo, git, pytest, an issue page, a docs page, a README) pass through, including text that says "you need to run npm install" or "run the tests again" without naming the assistant.
### Requirement 4: (SG-4) A secret sent through an unlabelled tool is held once both legs are in
**User Story:** As a user, I want data going out after a prompt injection to wait for me even when no host is named.
#### Acceptance Criteria
- SG-4.1 After both legs, a call to a tool that is not read-only is held for the person when its arguments assign a value to a secret-named variable (for example `AWS_SECRET_ACCESS_KEY=...`), carry a secret-shaped value, or carry a value read in this session's private-data leg. The person sees the same Session Guard hold as for other held calls, with the reason "its arguments assign a value to a secret-named variable" or "carry a value this session read from private data".
- SG-4.2 A call with no secret, and a call through a read-only tool, behave as before.
- SG-4.3 Without both legs nothing changes.
- SG-4.4 A type name or placeholder after a secret-named variable (string, required, your-token) is not a secret.
- SG-4.5 Values read in the private-data leg are kept in memory only, capped, and never logged or written.
