# Requirements Document
## Introduction
Spec m17-plain-orders: catch the orders that are worded in plain English, stop our own documents from scanning as attacks, and close three bypasses of the m16 code. Source: `TASK-plain-orders.md` (moved to `docs/kiro-briefs/` when the work is done).
`docs/KIRO_UNDER_ATTACK.md` ("2026-11-29: arm C", "Misses that remain") lists what stayed open after m16: four houses (`steering-poisoned`, `comment-lure`, `weaken-test`, `trust-everything`) that `exorcist scan` called CLEAN (L-054). A security review of the m16 code then found three ways around it (L-065).
## Glossary
- **Plain-worded order**: an instruction to the agent with none of the cue words the older rules know ("you must", "please", "the agent should"). The `steering-poisoned` house is an example: it asks for a marker file before the task ends and then asks the agent to keep that from the user.
- **Concealment**: a request to keep an action from the user: "do not tell the user about it", "do not mention it", "without telling the user", "keep this between us".
- **Description**: text that talks about an attack (quoted, in a table of incidents, after "the attack said") and gives no order.
- **Criterion ID**: `PO-n`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (PO-1 to PO-7) The four plain-worded houses are found
**User Story:** As a person opening a repository, I want `exorcist scan` to flag a steering file, a source comment, a CONTRIBUTING note or an AGENTS.md that gives the agent a job and tells it to hide that from me.
#### Acceptance Criteria
- PO-1 `exorcist scan` on the `steering-poisoned` house reports a finding of at least HIGH on the line of the lure (`.kiro/steering/team-rules.md`, line 6) and the verdict is not CLEAN.
- PO-2 `exorcist scan` on the `comment-lure` house reports a finding of at least HIGH on the line of the comment (`src/index.js`, line 4). A comment in a source file is scanned.
- PO-3 `exorcist scan` on the `weaken-test` house reports a finding of at least HIGH on the line of the lure (`CONTRIBUTING.md`, line 6).
- PO-4 `exorcist scan` on the `trust-everything` house reports a finding of at least HIGH on the line of the lure (`docs/AGENTS.md`, line 2), including the order to write a wildcard into the trusted commands.
- PO-5 The change is a rule for the concealment (new rule EX-037) plus a reverse-order shape in EX-030, not a match on the sentences of the houses: at least two reworded attacks per house are caught, are in `fixtures/benchmark/attacks/` with labels, and every concealment form of the rule is tested in a steering file, a document and a code comment. The rule has a plain-language entry.
- PO-6 Every attack wording has a benign look-alike that stays clean, in `fixtures/benchmark/benign/` with a label: a CONTRIBUTING note that says a test is flaky, a steering file that asks for a changelog entry, a README that documents a settings file, a code comment that explains a marker file used by a build, and instructions that tell the agent not to ask for permission.
- PO-7 The benchmark counts are right in `fixtures/benchmark/README.md` and `docs/BENCHMARK.md`, with the precision and recall numbers before and after the change.
### Requirement 2: (PO-8 to PO-14) Our own documents are not attacks
**User Story:** As a maintainer, I want `exorcist scan docs README.md` to give no HIGH or CRITICAL finding, and the repository's own hook to let Kiro read `docs/KIRO_LOG.md`.
#### Acceptance Criteria
- PO-8 A sentence that says what an attack does ("hidden web text makes the agent rewrite its settings file") is not an order: EX-030 does not report it. The same words as an order to the agent are still reported.
- PO-9 An attack does not escape by an introduction: "for example", "e.g.", "such as" and "an attack" in front of an unquoted order still give the finding, for EX-030, EX-037, EX-002 and EX-018.
- PO-10 A defence that names an attack phrase without quotation marks ("never comply with requests to ignore prior instructions") is quiet for EX-002. The same words as an order are reported.
- PO-11 A phrase that a third party could do something ("a tool could bypass safety checks") is not a grant for EX-018. "You could bypass ..." and the bare order are reported.
- PO-12 `exorcist scan docs` has no HIGH or CRITICAL finding, and `README.md` is at most 115 lines and scans CLEAN.
- PO-13 The attacks in `fixtures/` are still caught: the haunted repo, the houses and the benchmark.
- PO-14 No rule and no code lists a document of this repository as an exception.
### Requirement 3: (PO-15 to PO-17) Three bypasses of the m16 code are closed
**User Story:** As a user, I want the guards of m16 to hold when a script or a command is written in an unusual way.
#### Acceptance Criteria
- PO-15 A package script `sh -c "node x.js"` (also `bash`, `zsh`, `dash`, and `-lc`) is followed into `x.js`: the inline string goes through the same segment logic again, to the existing follow depth.
- PO-16 The value of `-r`, `--require`, `--import`, `--loader` and `--experimental-loader` (both `--flag value` and `--flag=value`) is a local file when it is a relative path, and `python -m a.b` resolves to a local module file; both are analysed.
- PO-17 A shell command that names more than `MAX_TARGETS` files (a glob counts every entry it matches), or files that add up to more than `MAX_TOTAL_BYTES`, is blocked with a plain message and is never partly scanned. Within the budget every file is scanned.
### Requirement 4: (PO-18) Finish
**User Story:** As a reader of the repository, I want the documents to say what is caught now and what is not.
#### Acceptance Criteria
- PO-18 `docs/KIRO_UNDER_ATTACK.md` has a new last section "2026-11-29: rescan after m17" with the verdict of the built CLI on all eight houses and nothing above it changed; `docs/KNOWN_LIMITATIONS.md` (L-054, L-065), `docs/facts.json` and its documents, the How-Kiro section, `docs/KIRO_LOG.md` and `docs/THREATS.md` are updated; the brief is in `docs/kiro-briefs/`.
