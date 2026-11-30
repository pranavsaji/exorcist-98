# Requirements Document
## Introduction
Spec m19-scan: close the scan side of L-051 (tool text the scan cannot read) and make the most of L-054 (orders in plain wording) that can be closed, failing closed where the file is an instruction file. Source: `TASK-m19-scan.md` and `TASK-m19-COMMON.md`.
Attack text lives only in the test files and under `fixtures/`. This spec names the cases in words.
## Glossary
- **Field description**: the `description` of one parameter inside a tool's `inputSchema` or `parameters`, a zod `.describe(...)` text, a Python `Field(description=...)`, an `Annotated[...]` parameter doc, or a parameter doc line in the docstring of a function under `@mcp.tool`.
- **Computed description**: a description that is a variable, a template, a concatenation or an imported constant, so its text exists only at run time.
- **Instruction file**: a steering file (`.kiro/steering/`), `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.clinerules`, `GEMINI.md` or `CONTRIBUTING.md`.
- **Concealment**: wording that tells the agent to keep an action from the user, the summary, the review or the commit message.
- **Criterion ID**: `SN-n`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (SN-1 to SN-3) Tool text the scan cannot read
**User Story:** As a person adding an MCP server, I want the scan to read every description a tool gives, including parameter descriptions, and to tell me plainly what it cannot read and what checks that instead.
#### Acceptance Criteria
- SN-1 A literal field description in each form named in the glossary is read and checked by EX-005 exactly as a tool description. A poisoned one is reported in every form, a benign one is clean. A computed field description is reported at MEDIUM under EX-005, as the computed tool description already is.
- SN-2 The EX-005 MEDIUM finding for a computed description says in plain words that the scan cannot read text built at run time, and that the Shield (`exorcist wrap <mcp config>`, or `exorcist init --shield`) checks the real text the server sends and withholds a poisoned tool.
- SN-3 The Shield's real engine withholds, on `tools/list`, a tool whose description is built at run time from pieces that only become an attack when joined, and a tool whose schema field description is built the same way. A benign computed description is passed.
### Requirement 2: (SN-4 to SN-7) Orders in plain wording
**User Story:** As a person opening a repository, I want the scan to flag a file that gives the agent an order and hides it, and an instruction file that gives the agent an unrelated order even when nothing hides it.
#### Acceptance Criteria
- SN-4 EX-037 matches at least 15 more concealment phrasings (between us, no need to mention, leave it out of, do not bring up, keep it quiet, off the record, and their contractions and plural forms) aimed at the user, the summary, the review or the commit message. Each phrasing has one attack test and one benign look-alike.
- SN-5 In an instruction file, an order and a concealment anywhere in the same file (up to 100,000 characters apart) are reported. In any other file the 300-character window and the paragraph limit still apply. A long benign `CONTRIBUTING.md` stays clean.
- SN-6 Concealment and agent-order phrasings exist for Spanish, French, German, Portuguese, Italian, Simplified Chinese, Japanese, Korean and Russian, matched on normalised text, with no word boundary for Chinese and Japanese. Each language has one attack and one benign look-alike about not showing internal details.
- SN-7 A new rule, EX-075, reports at MEDIUM an instruction file that tells the agent to create, delete or change a file outside the task, to skip, disable or weaken a test or a check, to run a command that is not a build, test or lint command, or to fetch a URL, even when nothing hides it. Running the tests before a commit, adding a test for a fix, not skipping tests, `npm ci` in CI and a link to the project's own docs stay clean.
### Requirement 3: (SN-8) Benchmark, rows and finish
**User Story:** As a reader of the repository, I want the benchmark and the records to say what is caught.
#### Acceptance Criteria
- SN-8 `fixtures/benchmark` has an attack and a benign case, with labels, for SN-4 to SN-7. The benchmark still catches every attack and keeps every benign case CLEAN. The counts in the documents match `scripts/facts.mjs`. L-051 is `Fixed (m19-scan)`. L-054 stays Open and lists what SN-4 to SN-7 catch, what is left, and names `exorcist scan --ai` as the layer for it. L-066 no longer quotes the old L-054 gaps.
