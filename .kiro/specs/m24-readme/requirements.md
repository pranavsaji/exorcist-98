# Requirements Document
## Introduction
Spec m24-readme: a README first screen judges can take in, a Kiro headline, and Kiro spec counts that cannot drift. Source: `TASK-m24-readme.md` (the shared rules file it names, `TASK-m19-COMMON.md`, was blocked by the on-access hook in this run and was not read). Tests: `packages/core/src/__tests__/m24-readme.test.ts` (README, docs and pins) and `packages/core/src/__tests__/facts.test.ts` (the new facts).
## Glossary
- **First screen**: the first 40 lines of `README.md`.
- **Kiro IDE specs**: the folders under `.kiro/specs/` whose names are `m0` to `m4` or `m6` to `m16` followed by `-`.
- **Kiro CLI specs**: the folders under `.kiro/specs/` whose milestone number is 17 or more.
- **Criterion ID**: `RM-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (RM-1) the first screen
**User Story:** As a judge, I want the first screen of the README to show only the problem, how to install, and the demos, so I can take it in at once.
#### Acceptance Criteria
- RM-1.1 The first screen (the lines above "What it protects you from", which SHALL start within the first 40 lines) SHALL hold, in this order: the name and one-line pitch; the problem in two sentences; one Kiro install line `npx -y @exorcist-98/cli init --kiro` and one scan line; the three demo links (`/?demo=haunted`, `/?demo=rug-pull`, `/?open=tamper`) with the rug-pull recording; the judges' line linking `docs/JUDGES.md`; the Built with Kiro headline.
- RM-1.2 The first screen SHALL NOT contain the changelog list ("What changed lately", "New in 0.") or the long feature list (Ouija, detonation, canary, lockfile).
- RM-1.3 Below the first screen the sections SHALL come in this order: what it protects you from, measured results, install details, Windows and Linux, run it locally, where the detail is.
- RM-1.4 The changelog list and the long feature list SHALL stay in the README below "Where the detail is" (moved, not deleted).
- RM-1.5 The README SHALL have at most 115 lines.
### Requirement 2: (RM-2) the Kiro headline
#### Acceptance Criteria
- RM-2.1 The first screen SHALL have a "Built with Kiro" headline of three lines.
- RM-2.2 The first line SHALL state, with facts markers, that Kiro specified and implemented `kiroSpecs` of the `specs` specs, `kiroIdeSpecs` in Kiro IDE and `kiroCliSpecs` in Kiro CLI headless.
- RM-2.3 The second line SHALL say Kiro was the agent attacked in the pre-registered study and the runtime of the `exorcise` workflow.
- RM-2.4 The third line SHALL say Exorcist 98's own hooks guarded Kiro while it built Exorcist 98, cite the `docs/KIRO_LOG.md` rows of 2026-11-30 and 2026-12-02, and link `docs/HOW_KIRO.md`.
### Requirement 3: (RM-3) Kiro spec counts as facts
#### Acceptance Criteria
- RM-3.1 `scripts/facts.mjs` SHALL export `kiroSpecCounts(root)` returning `kiroIdeSpecs`, `kiroCliSpecs` and `kiroSpecs`, counted from the folders that exist.
- RM-3.2 `kiroIdeSpecs` SHALL count only folders named `m0` to `m4` or `m6` to `m16` followed by `-`; `m5-*` folders and files SHALL NOT count.
- RM-3.3 `kiroCliSpecs` SHALL count every folder whose milestone number is 17 or more; `kiroSpecs` SHALL be their sum.
- RM-3.4 `compute()` SHALL include the three facts, so `docs/facts.json` and the web copy carry them.
- RM-3.5 `README.md`, `docs/SUBMISSION.md`, `docs/JUDGES.md` and `docs/BLOG.md` SHALL use facts markers for these counts and SHALL NOT hand-write "33 of", "15 in Kiro IDE" or "18 in Kiro CLI".
- RM-3.6 `apps/web/src/lib/how-kiro.ts` SHALL read the counts from `apps/web/src/lib/facts.json`, and `docs/HOW_KIRO.md` SHALL be regenerated from it.
### Requirement 4: (RM-4) stale and movable references
#### Acceptance Criteria
- RM-4.1 The README and the readable docs SHALL NOT document the removed `exorcist approve session` command; the README SHALL say that a held call is released only through the system prompt and otherwise stays refused.
- RM-4.2 Every `uses: pranavsaji/exorcist-98@` line in the README and in `docs/*.md` SHALL name `@v` plus the version in `packages/cli/package.json`.
