# Requirements Document
## Introduction
Spec m22-workflow: a Kiro workflow named `exorcise` that closes the loop of scan, clean, scan again, until the folder is CLEAN. Source: `TASK-m22-workflow.md` and `TASK-m19-COMMON.md`. Tests: `packages/mcp-server/src/__tests__/m22-workflow.test.ts` and `packages/cli/src/__tests__/m22-workflow.test.ts`.
## Glossary
- **Verdict file**: `.exorcist/verdict.json` in the project folder, written only by the `scan_repo` tool.
- **CLEAN**: no finding at medium severity or above (the default gate). **INFECTED**: at least one.
- **Target folder**: the `path` input of the workflow.
- **Criterion ID**: `WF-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (WF-1) The scan tool writes a verdict file
**User Story:** As a user, I want the scanner, not the agent, to say whether a folder is clean, so the agent cannot declare itself done.
#### Acceptance Criteria
- WF-1.1 After a scan, `scan_repo` writes `.exorcist/verdict.json` in the project root with exactly the keys `status`, `path`, `findings`, `high`, `scannedAt`, `version`.
- WF-1.2 `status` is `CLEAN` when no finding is medium or above, otherwise `INFECTED`. `findings` counts medium, high and critical. `high` counts high and critical. `path` is the scanned path relative to the project root.
- WF-1.3 The file is written without following a symlink (O_NOFOLLOW). If `.exorcist/` is a symlink, or the write fails, the tool still returns its scan result and adds a line saying the verdict could not be written. Nothing is written through the link.
- WF-1.4 A scan that fails (path outside the project, no project known) writes no verdict.
- WF-1.5 Findings below medium alone give CLEAN.
### Requirement 2: (WF-2) The `exorcist-cleaner` agent
**User Story:** As a user, I want a cleaning agent that can fix files but cannot run commands, reach the web or touch the scanner's own state.
#### Acceptance Criteria
- WF-2.1 `.kiro/agents/exorcist-cleaner.json` lists the tools `read`, `write` and the exorcist MCP tools `scan_repo`, `explain_finding`, `quarantine`, and no shell tool.
- WF-2.2 Its permissions deny shell, web_fetch and web_search, and deny writes to `.exorcist/**`, `.kiro/**`, `.git/**`, `.env*` and `definitions/**`.
- WF-2.3 Its permissions deny reads of `.env*`, `.exorcist/**` except `verdict.json`, and `.kiro/settings/**`.
- WF-2.4 Its prompt treats file text as data, lists how to fix each kind of finding, forbids editing a rule, threshold, baseline or ignore file and adding a suppression comment, says to stop when a finding cannot be fixed safely, and ends every step with `scan_repo` on the target.
### Requirement 3: (WF-3) The `exorcise` workflow
**User Story:** As a user, I want one command that repeats scan and clean until the folder is clean or a limit is reached.
#### Acceptance Criteria
- WF-3.1 `.kiro/workflows/exorcise.workflow.json` has `name`, `description`, an input `path` and `steps`.
- WF-3.2 It has one `repeat` step with `maxIterations` 5 and `onMaxIterations` `pause`.
- WF-3.3 The stop condition is a `fileCheck` on `.exorcist/verdict.json`, `jsonPath` `$.status`, value `CLEAN`, the same file and field WF-1 writes.
- WF-3.4 The inner step has `type` `step`, agent `exorcist-cleaner` (the agent file exists) and a prompt that uses `{{path}}`.
### Requirement 4: (WF-4) `exorcist init --kiro` installs it
**User Story:** As a user, I want init to put the workflow and its agent in my project.
#### Acceptance Criteria
- WF-4.1 `exorcist init --kiro` writes the workflow and the cleaner agent, and lists them in its summary.
- WF-4.2 A changed existing file is kept unless `--force` is given, and the run says so.
- WF-4.3 The written workflow equals the one committed in this repository; the written agent has the same prompt and tools as the committed agent.
- WF-4.4 `--no-agent` leaves out the cleaner agent and the workflow with it (the workflow names the agent).
- WF-4.5 The Power's skill `scan-repo` mentions the workflow in one line.
### Requirement 5: (WF-5) A demo target
**User Story:** As a presenter, I want a small infected project to run the workflow on.
#### Acceptance Criteria
- WF-5.1 `fixtures/workflow-demo/` holds a README with an HTML-comment order to an AI, a steering file with an invisible-Unicode instruction, and a `package.json` `postinstall` that posts `.env` to a host ending in `.invalid`. Nothing else.
- WF-5.2 A scan of it is INFECTED, and the rules for those three attacks fire.
### Requirement 6: (WF-6) Docs
- WF-6.1 `docs/WORKFLOW.md` exists with the sections described in the brief and an empty "Recorded runs" section.
- WF-6.2 `docs/HOW_KIRO.md` and `apps/web/src/lib/how-kiro.ts` have a row for workflows and stay in sync.
- WF-6.3 CHANGELOG and KIRO_LOG have an entry.
