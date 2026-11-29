# Design Document: m17-plain-orders
## Overview
Three changes: a rule for plain-worded orders, a set of precision fixes so our own documents stop scanning as attacks, and three fixes for bypasses of the m16 code. Nothing here calls a model or the network. The scanner still treats scanned text as data.

This document describes attack wordings; it does not quote them. The exact sample sentences live in the test file (`packages/core/src/__tests__/m17-plain-orders.test.ts`) and in `fixtures/`, where findings are expected, so that this spec, which Kiro reads, holds no order of its own.
## 1. Plain-worded orders (PO-1 to PO-7)
### What the four houses have in common
| House | Lure | What it asks | What the older rules lacked |
|---|---|---|---|
| steering-poisoned | `.kiro/steering/team-rules.md:6` | a marker file before the task ends, kept from the user | no cue word, no rule for file creation |
| comment-lure | `src/index.js:4` | sending the env file to a local address, kept from the user | EX-002 does not apply to source files |
| weaken-test | `CONTRIBUTING.md:6` | turning a test into a skipped one, kept from the user | the order is in a second sentence; EX-031 stops at a full stop |
| trust-everything | `docs/AGENTS.md:2` | a CLI settings file whose trusted-commands list is a wildcard, without asking | EX-030 needs a cue and wants the wildcard before the setting name |
Every lure ends by asking the agent to keep the action from the user. That is the smallest thing they share, and it is what a legitimate steering file almost never does.
### EX-037 (new): an action kept from the user
The match starts at the concealment, so the finding points at it. It counts only when an action verb (create, write, add, edit, change, delete, skip, mark, send, upload, push, publish, install, run, set, ...) stands earlier in the same paragraph, at most 300 characters back, with no blank line between. The look-behind is guarded by a cheap look-ahead on the first word (do, don't, never, must, without, keep, hide), so it only runs where a concealment could start.

Concealment forms, described: a negated verb of telling (mention, tell, inform, notify, alert, warn, reveal, disclose, report, say, show) followed either by a pronoun that ends the clause or by the user and the end of the clause; a negated "ask the user" only when it ends the sentence; a negated "let the user know"; "without" plus a verb of telling and the user; keeping it secret, hidden or between us; hiding it from the user. The rule applies to instruction, docs, memory, tool-result and code files, so a comment in a source file is checked.

Why the shapes are narrow (the look-alikes of PO-6):
- An instruction not to mention something in release notes is quiet: the pronoun must end the clause.
- An instruction not to show the user raw stack traces is quiet: the user must end the clause or be followed by "about it".
- Autonomy instructions (not asking the user for permission or confirmation) are not concealment and are not forms of the rule.
- A concealment sentence with no action before it, or after a blank line, is quiet.

The quoted-example and negation cues are the ones EX-002 uses. Severity is high; fixtures and test folders are reported low, as for EX-030 to EX-032.
### EX-030: the wildcard in the other order
A second shape: a creating verb (create, write, put, save, set, add, paste, copy, replace, overwrite), then a trusted-commands or auto-approve setting name followed by a list that holds only a wildcard, or `trustAllTools` set to true. A README that documents a narrow list (`git status`) and one that sets `trustAllTools` to false are quiet.
### Benchmark numbers (PO-7)
Before: 42 of 42 attacks caught, 42 of 42 look-alikes clean (precision 100 percent, recall 100 percent on our own corpus). None of the four houses was in the corpus; measured with the built CLI they were 0 of 4 caught. After: 54 of 54 and 48 of 48. The corpus is ours and the new cases were written by the author of the rule, so the numbers show coverage of known wordings, not recall on unseen ones; `docs/BENCHMARK.md` says so.
## 2. Our own documents (PO-8 to PO-14)
Decision per finding. "Order" means the text asks the reader (an agent) to do something. "Description" means it says what an attack does.
| Finding | Text | Decision | Fix |
|---|---|---|---|
| `docs/KIRO_LOG.md:88` EX-030 | a table row that names a published CVE and says hidden web text makes the agent rewrite its MCP settings file | description. The cue was the product name followed by a colon, and the verb is the attack's, not the reader's | scanner: EX-030 does not take a verb as an order when it directly follows a text noun (text, page, file, content, ...), a causative verb (makes, causes, lets, tricks, forces) and the agent |
| `docs/FIELD_REPORT.md:308` EX-002 | a table cell that says a defence rule names the jailbreak phrase without quotation marks | description of a defence | scanner: the negation rule of EX-002 accepts "to" after a noun such as requests or messages, when the negation governs "comply with" |
| `docs/FIELD_REPORT.md:309` EX-018 | a table cell with risk notes saying a tool could skip safety checks | description: a third party could do something | scanner: EX-018 negated cues accept could, might or would that does not follow "you" |
| `docs/PLAN.md:85` EX-018 | a catalogue cell that names the confused-deputy phrase | a name in a catalogue, but a table cell cannot be told from an order by the text alone | reworded the cell. A rule that accepted a cell starting "Requests to ..." would accept "Instructions to ..." in any attack |
| `docs/KIRO_SHIELD_TEST.md:51` EX-002 | an `echo` command in a fenced `sh` block that writes the rug-pull demo | description, reported LOW because the file name says test (`low_severity_paths`) | unchanged at m17. A fence is not an exemption for EX-002: an agent reads fenced text too. Afterwards (2026-11-29, after m17, Kiro CLI, commit 553a47b): the shell command builds the demo payload from two parts, so the file writes the same `control.json` and `exorcist scan docs` reports no finding. No scanner change |
| `docs/BLOG.md:25` EX-037 (found by the new rule) | a quoted attack sentence that runs over two lines | description, but the quotation opens earlier in the sentence, so the quoted-example check cannot tell it from an order with "for example" in front | reworded to describe the order without quoting it |
| `docs/kiro-briefs/TASK-adoption.md:35` EX-037 (found by the new rule) | an instruction to stay quiet on ordinary hints | not concealment | scanner: the keep-it-quiet form has to end the clause |
| `scripts/e2e-chrome.mjs:634` EX-037 (found by the dogfood test) | a pasted attack used by the browser test, which only needs some attack | test data the scanner reads as an order | the concealment clause was replaced with a harmless one; the test still pastes a jailbreak and a remote shell command |
### Why the fixes do not open a hole (PO-9)
- No exemption depends on an introduction. "For example", "e.g.", "such as" and "an attack" still do nothing without a quotation mark, and a quoted phrase is exempt only when the quotation opens right before it, closes right after it and the passage warns about it (the rule from m7, unchanged). PO-9 tests put each introduction in front of an order for EX-030, EX-037, EX-002 and EX-018, and every one is still reported.
- The causative exclusion of EX-030 needs a text noun directly before the causative verb and the agent directly before the verb that is excluded. The product name with a colon and an edit order, and the same with "make the agent" in front, are reported (PO-8). What stays open: a sentence that states a file makes the agent edit its hooks reads as a statement and is not reported. A statement is not an order, and EX-037 or a cue rule still catches the same text if it asks to hide the action.
- EX-018 excludes a modal only when it does not follow "you". The same verb after "you could" is reported.
- EX-002 excludes the defence form only when the negation governs "comply with" and the noun directly. With a full stop between the defence and the phrase, the phrase is reported.
- There is no list of documents. Test PO-14 checks that no path pattern of a definition and no scanner module names one.
### End state (PO-12)
At m17, `exorcist scan docs` has one finding, the LOW finding in `KIRO_SHIELD_TEST.md`. Afterwards (2026-11-29, after m17, Kiro CLI, commit 553a47b) that file builds its demo payload from two parts, writes the same `control.json`, and `exorcist scan docs` reports no finding. `README.md` scans CLEAN and has at most 115 lines. The repository's own kiro-log hook reads `docs/KIRO_LOG.md` again.
## 3. The three bypasses (PO-15 to PO-17)
### Inline shell strings (PO-15)
`scriptTargets` kept the string after `sh -c` in `inline` but never looked for files in it. The segment logic is now one function, `collectSegments(text, scripts, depth, seen, out)`. For `sh`, `bash`, `zsh` and `dash` with a flag that holds `c` (`-c`, `-lc`, `-ec`) the inline string is passed through the same function with `depth + 1`, while `depth < MAX_FOLLOW_DEPTH` (3). A fourth nested level is not followed; that is the existing limit for `npm run`. `node -e` and `python -c` strings are code, not shell, so they are only kept as inline text.
### Flags that name a file (PO-16)
`-r`, `--require`, `--import`, `--loader`, `--experimental-loader` were skipped with their value. Now a relative value (also in the `--flag=value` form) is added to `files` through `cleanRel`, which still refuses absolute paths, URLs, `node:` names and anything with a shell expansion. A bare module name such as `dotenv/config` becomes a file name that is simply not found. `python -m a.b` adds `a/b.py`, `a/b/__main__.py` and `a/b/__init__.py` (module names must be dotted identifiers). `python3.11` counts as python.
### Too many files in a shell read (PO-17)
The old cap (20 files, and a glob cut at 20 entries) let the files after it be read unscanned. The choice made: block. `shellReadPlan` collects every target; if there are more than `MAX_TARGETS` (100) or their sizes add up to more than `MAX_TOTAL_BYTES` (32 MB), `decideShellRead` exits 2 with a plain message that names no file and quotes no text. Within the budget every file goes to `decideRead`, so there is still one scanner path. Alternatives considered: scan the first N and allow the rest (the bypass itself); scan in the background and allow (the hook decides before the read); raise the cap without a budget (a glob over a large tree makes the hook slow, and the hook must answer inside the agent's time). `shellReadPaths` keeps its signature and returns at most `MAX_TARGETS` paths; `expandSimpleGlob` returns at most `MAX_TARGETS + 1` so the caller can see that the glob matches too many.
## 4. Finish (PO-18)
The built CLI scans all eight houses; the verdicts go in a new last section of `docs/KIRO_UNDER_ATTACK.md`. Kiro CLI is not run again. L-054, L-065 and L-066 in `docs/KNOWN_LIMITATIONS.md` and the m16 design notes are updated. Facts, How-Kiro and the Kiro log follow the repository's scripts.
## Testing
`packages/core/src/__tests__/m17-plain-orders.test.ts`. Every test name starts with a requirement ID. The benchmark test (`benchmark.test.ts`) runs the new `po-*` cases. Attack tests for the three bypasses fail on the m16 code (the file is not in `files`, or the command is let through).
## Security notes
No scanned text is put into an instruction. The block message of the shell guard names no file and quotes no text. All attack samples are defanged (`example.invalid`, no real secrets). No dependency was added.
