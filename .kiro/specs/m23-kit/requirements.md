# Requirements Document
## Introduction
Spec m23-kit: three small tools for the judges and the maintainer. Source: `TASK-m23-kit.md` and `TASK-m19-COMMON.md`. Tests: `packages/cli/src/__tests__/m23-kit.test.ts` (the repo keeps script tests in the cli package).
## Glossary
- **Outside-AI co-author line**: a `Co-Authored-By:` trailer, in any letter case, that names an AI other than Kiro.
- **Criterion ID**: `KIT-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (KIT-1) `scripts/demo-workflow.sh`
**User Story:** As a person recording the video, I want one command that runs the exorcise workflow on the demo folder, so the cleaning shows as a diff.
#### Acceptance Criteria
- KIT-1.1 The script makes a temp folder with `mktemp -d`, copies `fixtures/workflow-demo/` to `<tmp>/demo/` and makes it a git repository with one commit.
- KIT-1.2 It runs `init --kiro` with the built CLI inside `<tmp>`, then prints a header and the before scan (`scan demo --fail-on none`).
- KIT-1.3 It turns workflows on, runs the command recorded in `docs/WORKFLOW.md` ("Recorded runs") with `--path demo`, and turns the setting off again in an exit `trap`.
- KIT-1.4 The stream-json output is saved to `<tmp>/run.jsonl`; the terminal shows one readable line per tool call.
- KIT-1.5 It prints the verdict file, `git diff --stat`, the diff and the after scan.
- KIT-1.6 `--dry-run` prints every command in order (init, before scan, settings on, workflow command, settings off, after scan) and runs none. `--keep` is accepted; the temp folder is never deleted.
- KIT-1.7 It never pushes, publishes, logs in or reads credential files.
### Requirement 2: (KIT-2) `scripts/kiro-share.mjs`
#### Acceptance Criteria
- KIT-2.1 `classify(logText)` returns `{ total, outsideAi, other }`, each `{commits, added, removed}`.
- KIT-2.2 A commit with a non-Kiro AI co-author line counts as outside-AI; a commit without one, or with only a Kiro mention, counts as other.
- KIT-2.3 Trailer matching ignores letter case.
- KIT-2.4 Binary numstat lines (`-\t-\tfile`) add 0 lines.
- KIT-2.5 The CLI runs only the read-only git log command and prints a markdown table plus a sentence saying "other" does not prove Kiro wrote the commit and that `docs/KIRO_LOG.md` is the record.
### Requirement 3: (KIT-3) `scripts/check-links.mjs`
#### Acceptance Criteria
- KIT-3.1 A relative Markdown link must resolve to an existing file or folder.
- KIT-3.2 A `#anchor` must match a heading slug in the target file (lower case, spaces to `-`, punctuation dropped), or an HTML `id` or `name` attribute on an `<a>` tag, which GitHub also honors.
- KIT-3.3 A repository `blob` or `tree` link on GitHub must name a path that exists in the working tree.
- KIT-3.4 The CLI prints one `file:line target reason` line per broken link and exits 1; it exits 0 when none is broken. Root `package.json` has the script `check-links`.
- KIT-3.5 The check is offline.
