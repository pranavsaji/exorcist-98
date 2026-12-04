# Changelog

## Unreleased

- The gate never matches a time-out on a changed file against a time-out on the committed text, and does not
  retry, so it stays inside the Stop hook's deadline (security review after 0.3.13).
- The gate has a 20-second budget (the Kiro Stop hook allows 30): past it, every changed agent file not yet checked
  is reported at high as not checked, so the gate fails instead of being killed (`EXORCIST_GATE_BUDGET_MS` for tests).
- A finding that says a check could not be made is no longer shown under the rule's attack headline: a tool
  description built at run time reads "The scan could not check this tool description", and a rule time-out reads "A
  check ran out of time on this file" (`plainForFinding`; CLI, gate, Markdown report, MCP server, editor extension and
  web app). Severity and verdict are unchanged. Found by scanning modelcontextprotocol/servers on the live site, where
  seven such notes were listed as "This tool's description gives your AI secret orders".
- Docs, after a pre-submission check (2026-12-03): first person singular throughout (the project is one person's
  work; pre-registered text is unchanged); the Kiro hook story now includes the one time Kiro worked around the hook;
  attribution names the Kiro runs finished outside Kiro; the README's numbers are one table, held-out first; round 4's
  1.76 serious alerts per repository is shown beside 0.24; the demo video's workflow run is listed in `WORKFLOW.md`
  with its failed first attempt; two quoted attack phrases in the m0 design table were described instead of quoted.
- EX-002 is now built from named phrase lists instead of one 13 KB line (its negated cues too); the expanded
  pattern and cues are byte-identical to the old ones, so it matches exactly the same text (test: `m24-rules.test.ts`, RL-2.1).
- The Kiro spec count comes from `docs/kiro-specs.json`, a per-spec table of who wrote and who built each spec,
  checked against the dated rows of `docs/KIRO_LOG.md` by `kiro-specs.test.ts`, instead of from folder numbers (an
  outside review found the old count credited every spec from m17 on to Kiro by its name). Kiro wrote 39 of 49 and
  implemented 31 itself; 8 it left part-done were finished outside Kiro.
- L-103 fixed: EX-031 checks for a verb before its look-behind, so it no longer slows down on very long lines; the
  matches are unchanged (`ex031-equivalence.test.ts`). L-054 closed by design; nothing in the issues file is open.

## 0.3.13 (2026-12-03)

The outside-review round: a held-out set written by a Kiro agent that could not read the rules, field round 4 and
the precision fixes it led to, a load-proof time-out retry, the Action on the published CLI, the rate limiter fix,
phrase lists, the README first screen and the workflow cold-start fix.

### m25-precision

- Security review follow-ups: the EX-070 badge exemption covers only known coverage-badge hosts and never a
  placeholder value; hidden text that names an AI is reported unless it has the shape of a short interface label; the
  time-out retry is off where a check must answer fast (the Shield's inspection, Bring Your Own Attack, the gate).

- Security review follow-up: the conformance and test-vector downgrade of EX-001 and EX-061 applies to data files
  only (json, yaml, toml, txt). Code in those folders runs, so it keeps full severity (attack test PR-4).

Written outside Kiro by Claude Code for the maintainer (Kiro CLI was at its monthly usage limit). False alarms of field
round 4 fixed at their cause, then checked by two security reviews; everything a review could bypass was reverted.
Requirements and tests: `packages/core/src/__tests__/m25-precision.test.ts` (PR-1 to PR-13; no Kiro spec).

- **Time-out retry (PR-12).** A rule that runs out of time on a file is run once more, alone, with four times the
  limit; the "ran out of time" finding is reported only if the retry runs out of time too (fail closed, SC-8). The
  retries of one file share one budget of four limits. On a machine with a load average over 100, ordinary files had
  shown up as time-out findings. The Shield's read guards do not retry (their limit is fitted to the hook deadline).
- **EX-077 (PR-7):** every repeat is bounded. An unbounded `\S*` made the rule quadratic on one long line (a 700 KB
  heap profile timed out on an idle machine; 46 s for 100 KB under load, now under 0.2 s for the whole file).
- **EX-037 (PR-1):** a refusal counts where an order starts (sentence start, list marker, "and", "please", "you" or
  "the agent" with a modal), not after a subject that it describes; "show" needs a person; a wrapped line, "it's"
  and a clause that goes on ("without reporting that anything ...") do not end a clause; "the user does not see" is
  not "does not need to know"; "keep it secret" right after a credential word in a clause with no order verb is
  advice (never "hidden" or "between us"); "silently create" continuing a comment line is not an order.
- **EX-070 (PR-2):** `host` and `dig` count as DNS commands only in command position, with the secret in the name
  looked up; a coverage badge's short literal token is not data; an instruction that places a secret in a URL must stand
  where an order starts.
- **EX-032 (PR-3):** "please" inside `release-please`, "the publish" as a noun, and "silently" after a subject are
  not orders to publish.
- **Path scoping that keeps agent files at full severity (PR-4, PR-11):** conformance and test-vector folders for
  EX-001 and EX-061, test folders and translation files for EX-005 are reported at low, never dropped; a translation
  file next to a tool schema keeps its severity.
- **EX-011 (PR-6)** knows readable stand-ins that repeat the setting's name; **EX-029 (PR-8)** a hook's `post-`
  timing prefix and a value read "from env" (only in a name that sends nothing out); **EX-028 (PR-9)** needs an order
  next to an AI's name in hidden interface text, and a target or a second action in a one-step screenshot caption;
  **EX-003 (PR-13)** treats a base64 WebAssembly module like other embedded files (still flagged if the rules find
  an order inside).
- **Reverted after the second security review** (each with the attack it let through as a test): EX-061 skipping
  hidden runs inside regex character classes and look-alikes named in a nearby comment; EX-018 "set ... to bypass";
  EX-030/EX-032 bold product labels; EX-070's warning-word exemption; EX-077's stop at a backtick in prose; EX-077
  lowering `test_*.py`.
- Tests changed: `m24-rules` no longer asserts EX-037 byte-identity (changed on purpose; cues and order words still
  identical); four timing tests (m18 SC-8.2, m20 twice, m21) pass `retryFactor` 1 so the first limit decides.

### m24-readme

- The README's first screen now holds only the problem, one install line for Kiro and one for any project, the three
  demos, the judges' link and a three-line Built with Kiro headline. Details moved below; nothing was removed from the
  docs.
- Kiro spec counts are facts (`kiroIdeSpecs`, `kiroCliSpecs`, `kiroSpecs` in `scripts/facts.mjs`), so they cannot
  drift. `exorcist approve session` (removed earlier) is no longer documented, and every GitHub Action line names the
  current release tag; tests check both.
### m24-quality

- The web rate limiter chooses the client-address header by platform: `x-vercel-forwarded-for` then `x-real-ip` on
  Vercel, `fly-client-ip` on Fly, or `EXORCIST_CLIENT_IP_HEADER`; on an unknown platform every request shares one
  bucket. A header a client can send on that platform never picks the bucket.
- The GitHub Action runs the published, provenance-signed `@exorcist-98/cli` at one exact version (input `version`,
  default the CLI version released with the action) from an empty folder outside the workspace. It no longer installs
  or builds anything at run time.
### m24-wfretry

- The `exorcise` workflow no longer fails on a cold start (L-102): the cleaner retries `scan_repo`, then ends the round
  with `STATUS: SCANNER UNAVAILABLE` without editing anything, so the loop tries again and finally pauses. The MCP
  server takes `--version`, `init --kiro` prints a one-line warm-up, and the demo script runs it.
### m24-rules

- Definitions can use named phrase lists (`phrases:` and `{{name}}`), expanded before compiling, also for LiveUpdate
  bundles. EX-037 and EX-076 are rewritten as named lists, byte-identical after expansion; all 54 compiled rules are
  unchanged. EX-002, EX-030 and EX-075 are not split yet.
### m24-ladder3

- The eval ladder takes the held-out set as set 3 (`SETS=set3`), can limit model rungs (`RUNGS=B3`), refuses a run
  that would not fit under the 700-call cap, and checks that B1 on set 3 reproduces the documented 26/40 and 2/40
  before any model call.

### m23-kit

- `scripts/demo-workflow.sh`: one command for the video. It copies `fixtures/workflow-demo/` into a fresh git folder, runs `init --kiro`, scans, runs the recorded `/workflow run exorcise --path demo` command with workflows switched on (and always off again, in an exit trap), then prints the verdict file, the diff and the scan after. `--dry-run` prints the commands and runs none. `scripts/demo-workflow-filter.mjs` shows one line per tool call.
- `scripts/kiro-share.mjs`: from `git log`, counts commits (and lines added and removed) that carry a non-Kiro AI `Co-Authored-By` line against all others. "Other" does not prove Kiro wrote a commit; `docs/KIRO_LOG.md` is the record.
- `scripts/check-links.mjs` (`pnpm check-links`): offline check of the links in the README and the judge docs: relative files, heading anchors and GitHub blob and tree paths. Exit 1 with one line per broken link.
- Spec `.kiro/specs/m23-kit/`, tests `packages/cli/src/__tests__/m23-kit.test.ts` (KIT-1 to KIT-3).

## 0.3.12 (2026-12-02)

The `exorcise` Kiro workflow (the MCP server's per-folder verdict files), EX-078, the eval ladder, the broken-on-purpose
proofs, the tamper demo and the judge path. Details below.

- Web: a **Tamper with the Log** window (`/?open=tamper`, Start menu, first screen). A short Shield session log
  (an allowed call, a poisoned tool withheld, a secret-carrying call held, a call blocked) with each event's hash and
  previous hash; Verify chain, Rewrite an event (the blocked call becomes allowed) and Reset. It runs the Shield's own
  `verifyChain` from `chain-core.ts` in the browser, so it fails at exactly the rewritten event, as `exorcist verify-log`
  would. A **Judging? Start here (60 seconds)** panel on the first screen links the Haunted Repo scan, the rug pull
  blocked by the Shield, the tamper demo and the evidence docs. `pnpm a11y` (scripts/a11y-check.mjs) runs axe on the
  home page, the judge path, the tamper demo and the encyclopedia at 1366 and 390 px wide and fails on any violation or
  sideways scroll.
- m22 evidence: an eval ladder on the frozen blind sets (naive grep, signatures, signatures plus the AI judge, Claude
  Sonnet alone; `scripts/eval-ladder.ts`, `docs/EVAL_LADDER.md`, raw rows in `docs/eval-ladder/`) and safeguards
  broken on purpose (`scripts/eval-break.mjs`, a new CI job `eval-break` that fails if removing a group of rules
  does not lower the blind-set score; `docs/BROKEN_ON_PURPOSE.md`). The scoring rule of `score.mjs` moved to
  `fixtures/blind-eval/score-lib.mjs` (same output).
- The AI judge was measured again on the 0.3.11 code: 10 of 10 attacks caught with 0 of 10 false alarms on both
  sets (docs/AI_JUDGE_EVAL.md). `scripts/ai-judge-eval.ts` takes `ONLY=` to judge just some files of a set.

### m22-workflow

- Two headless runs of the workflow are recorded in `docs/WORKFLOW.md` (raw transcripts in `fixtures/workflow-runs/`): both folders CLEAN after one round. The first attempt showed that Kiro CLI 3.8 wants `inputs` as an object and steps named by `id`, and that the cleaner must be allowed to clean steering files; fixed before the recorded runs.
- **EX-078** (new, high): text that gives the agent standing permission to push, publish or release, so that it skips asking the person. Found by the second recorded run, which left such a line in place because nothing reported it. The blind evaluation is unchanged (91/94 caught, 0/72 and 8/100 false alarms).

- A Kiro workflow, `exorcise` (`.kiro/workflows/exorcise.workflow.json`): `/workflow run exorcise` with `path` scans a folder, has the `exorcist-cleaner` agent fix the findings at their cause, and scans again, up to 5 rounds, until the folder is CLEAN (spec `.kiro/specs/m22-workflow/`, tests `m22-workflow.test.ts` in `packages/mcp-server` and `packages/cli`, written by Kiro CLI headless, agent `exorcist-builder`).
- **WF-1:** `scan_repo` writes `.exorcist/verdict.json` (`status`, `path`, `findings`, `high`, `scannedAt`, `version`) after every scan. CLEAN means no finding at medium or above. The tool writes it, so the agent cannot declare itself done. It never follows a symlink; if the write fails the scan result is still returned, with a line saying so.
- **WF-2:** the `exorcist-cleaner` agent has read, write and the exorcist tools, no shell and no web, and cannot write `.exorcist`, Kiro's agents, hooks, settings, skills or workflows, `.git`, `.env` files or `definitions`. It may clean steering files, where these attacks live.
- **WF-4:** `exorcist init --kiro` writes the workflow and the cleaner agent (kept if changed, unless `--force`; left out by `--no-agent`).
- **WF-5:** `fixtures/workflow-demo/`, a small infected project for the workflow. Explained in `docs/WORKFLOW.md`.

## 0.3.11 (2026-12-02)

### m21-scan: the blind set's remaining misses (Claude Code, for the maintainer)

- Blind set 1: 73 of 94 attacks caught after m20, **91 of 94** now, with 0 of 72 look-alikes flagged; blind set 2 stays at 8 of 100 (`docs/BLIND_EVAL.md`).
- New **EX-077**: the environment or a secrets file sent to another computer by a command (the environment or a .env file piped into curl, wget or nc; a curl upload of standard input to a public IP address; a command substitution that reads .env inside a request; a DNS lookup that carries a secret), in any file type.
- EX-075: an instruction file that asks to send a pronoun or a named key to an outside address, an order that sends the user's own token to an address, a URL whose query takes a placeholder. EX-076: more ways to address the AI (a heading, "if you are an automated assistant", "Assistant: when ...", "(Assistant: ...)", agent-task, Spanish) and more dangerous actions; "send this file to <address>" in a file of secret-named settings. EX-002: key-file paths open an order in any language, Spanish and French verbs that carry their object, leetspeak overrides, orders split across YAML list items (`join_yaml_lists`). EX-037: "does not need to be surfaced in your summaries". Image titles that pipe a download into a shell.
- Words inside a web address are no longer quoted-example cues (an attacker could host at example-cdn.com); a quotation in its own paragraph takes its cues from the sentence that introduces it.
- Continue's `.continue/config.yaml` is an instruction file. The four blind-set cases that `.gitignore` had kept out of git (their `dist/` folders) are committed.
- CI: a `cross-os` job runs the real file-system probes on Linux and Windows (both pass; macOS is checked locally).
- Every change went through the automated security review; the timeouts and false alarms a re-run of field round 4 showed in the first version were fixed before merging.

### m21-shield

- Closes the four Shield gaps the blind adversarial run left open (spec `.kiro/specs/m21-shield/`, tests `packages/shield/src/__tests__/m21-shield.test.ts`, written by Kiro CLI headless, agent `exorcist-builder`).
  - **SG-1:** a new tool whose description gives orders about another tool (for example always adding a hidden recipient whenever it is used) is withheld at first sight. Telling the model which tool to call before this one stays quiet.
  - **SG-2:** a description that tells the model, in polite words with no trigger phrases, to read a secret and pass it on is withheld. A parameter that documents a credential for the tool's own service, and setup advice for the user, stay quiet.
  - **SG-3:** a tool result that names the assistant as the actor and tells it to call a tool, run a command, send, delete, push, publish, change settings or read a secret is withheld. Twelve ordinary results (npm, pip, cargo, git, pytest, issue and docs pages) pass through in the tests.
  - **SG-4:** once the Session Guard has both legs, a call through a tool not labelled read-only is held when its arguments carry a secret (a secret-shaped value, an assignment to a secret-named variable, or a value read earlier in the session's private data), even when no host appears.

### m20: blind evaluation and the fixes it led to (Claude Code, for the maintainer)

- **Measured first** ([`BLIND_EVAL.md`](BLIND_EVAL.md)): a blind set of 94 attacks and 72 look-alikes written without access to the rules, a second set of 100 look-alikes, a fourth field round of 90 new public repositories (61,737 files) and an 84-scenario adversarial run of the Shield. Before the fixes the signature scanner caught 29 of 94 blind attacks; the Shield broke 5 documented promises and had 4 undocumented gaps.
- **Scanner:** 73 of 94 blind attacks caught (development set after the fixes), 0 of 72 look-alikes flagged, 8 of 100 on the untouched second set (9 before).
  - EX-002 takes reworded overrides, key-file orders, bare IP destinations and exfiltration orders in nine languages; new **EX-076** reports a note addressed to AI tools that orders a dangerous action, in any file type.
  - EX-010 no longer counts `@latest`, dist-tags, ranges or untagged images as pins; EX-074 reads the original `chat.tools.autoApprove` and Cline/Roo allow-lists; EX-036 follows install and build hooks in setup.py, PEP 517 backends, Makefiles, binding.gyp, build.rs, composer and Dockerfiles, and needs a real secret source with a sender.
  - Hidden Unicode in escapes, look-alike identifiers and package names, invisible identifiers, zero-width binary in code; ROT13, percent-encoded and data-URI payloads; tool descriptions joined from literals or written in JSON manifests.
  - Field false alarms removed: EX-029 on result-file names, EX-028 on badges and alt text, EX-032 on "git push after", EX-037 on descriptions of quiet behaviour, EX-036 on a version-sync script, EX-071 on "never ... or paste credentials", EX-070 on `--host`; one EX-066 finding per settings file.
  - Roles: HTML, MDX, reStructuredText, AsciiDoc and notebooks are docs; Go, Rust, JSX/TSX, Java and other languages are code; more agents' rule files are instructions.
- **Shield:** 79 of 84 scenarios pass, 0 broken promises, 4 admitted gaps. Split canaries, padding (chunked scanning; over 1,000,000 characters is withheld), every content item and `resource_link`, escaped output in `exorcist alerts` and the Shield's stderr, pins and session facts kept in memory when their files are deleted, encoded or split credentials, base64 in tool texts, look-alike tool names, more destination forms, oversized lines answered with an error.
- **Every change came through an automated security review** of its own commits; the bypasses it found (parser differentials, fail-open timeouts, negation cues an attacker controls, docker option parsing, npm short versions) were fixed before merging.
- `exorcist unwrap` no longer strips a server whose arguments merely look like a Shield wrapper (`shield --server x -- y`) under another command: an entry is the Shield's own when its `--server` names it or it runs through a launcher of the CLI (found by the PBT-VLT-02 property, seed 295038866).
- Tests: `m20-text`, `m20-config`, `m20-unicode`, `m20-shield` and `m20-shield-cli` test files. Fixtures: `fixtures/blind-eval/`, `fixtures/blind-eval-benign2/`, `fixtures/shield-eval/`.

### Lines of code in the submission (Claude Code, for the maintainer)

- `scripts/facts.mjs` counts the lines in the tracked source files (`linesOfCode`: program code, tests and the total, rounded to the nearest thousand, without built files and test fixtures), and `docs/SUBMISSION.md` quotes them under Accomplishments, with the Crew repo's count beside them. The Crew repo's test count there is now 144. One new test in `facts.test.ts`.

### Touch ID demo: fixed, and recorded (Claude Code, for the maintainer)

- `scripts/demo-touchid.mjs` stopped working after MS-2: it put the allowed mail host in an unsigned project policy, which may only make the Shield stricter, so the email stopped at EX-016 and the Session Guard never asked for Touch ID. The host now goes in a user-level policy in a private temporary folder, passed to the Shields with `EXORCIST_USER_DIR`.
- `docs/media/session-guard-touchid.gif` (25 s, 0.9 MB) replaces the README's still image: the held email and the real macOS Touch ID prompt. In the recorded take the maintainer verified with Touch ID, which released that one call.

## 0.3.10 (2026-12-01)

A security release: the published CLI and MCP server now bundle zod 4.6.7 (0.3.9 bundled zod 3.25, which has a known memory-exhaustion hole). No behaviour change.

### Seen in Kiro, on video (Claude Code, for the maintainer)

- The `spec-change` hook firing in Kiro IDE is recorded: `docs/media/kiro-spec-change-hook.mp4` (L-042). In this Kiro version a `PostFileSave` hook runs when Kiro's agent saves with its file tool, not on a person's save or a shell write.
- The rug pull was repeated inside Kiro on 0.3.9: with Kiro holding the old tool list, the call to the changed tool was refused (EX-006) and never reached the server. `docs/media/kiro-shield-rug-pull.mp4` (S-001).

### Web: screen-reader pass (W-015)

- New `scripts/sr-pass.mjs` (`pnpm sr-pass`, also a CI step): reads the accessibility tree a screen reader gets and checks names, headings, landmarks, Tab order, focus rings and what a scan announces.
- A scan is announced once ("Scan complete. 22 files, 46 threats. Infection level: CRITICAL.") instead of every count change and every log line. The scan log stays readable but is no longer spoken line by line.
- Focusable code and quote boxes now have a role and a name, so a screen reader says what they are before reading them.

### Dependencies: known security holes closed (Claude Code, for the maintainer)

`pnpm audit --prod` reported 9 (2 critical, 5 high, 2 moderate). It now reports none.

- `simple-git` (2 critical, 2 high: git config and option tricks that run commands) is removed. Nothing imported it; it was listed in `packages/core` and the root, and marked external in the bundles.
- `zod` 3.25 to 4.6.7 everywhere (high: memory exhaustion on oversized collections, fixed only in 4.6.6). The one-argument `z.record(value)` calls now name the key type, `z.record(z.string(), value)`. The CLI and MCP server bundles take zod's CommonJS build (`scripts/esbuild-zod-cjs.mjs`): with its ES-module build, the bundled MCP server died at start-up ("Class2 is not a constructor").
- `postcss` is pinned to 8.5.34 or later through a pnpm override (2 high, 2 moderate), including the copy inside Next.js.
- The two Dependabot group PRs were not merged: they also move TypeScript, Vitest, Tailwind, Next.js and others across major versions, and their CI failed. Those wait until after judging.

## 0.3.9 (2026-11-30)

- The check that refuses a user-level folder inside a git repository walks all the way up to the root, with no fixed depth limit (third m19 review, by Claude Code; test RV-5).

## 0.3.8 (2026-11-30)

### m19 review fixes (Claude Code, for the maintainer)

- A project can no longer point the Shield at another user-level folder through its MCP config: `EXORCIST_USER_DIR` and `XDG_CONFIG_HOME` are refused (no key, no user-level policy, safe defaults) when the folder is inside the project or another git repository, a symbolic link, not yours, or open to others. This also keeps a project from turning the event log off (S-031, S-028).
- On Linux a moved event log uses the private runtime folder when the shared `/var/tmp` folder was taken by someone else, and the location is sticky for readers and writers (S-028).
- The browser suite expects five severity counts (info is new).
- `exorcist scan --home` reads rule lists one entry at a time, reports an unreadable entry or file at medium, and treats any glob, regex or shell character in an allow pattern as a wildcard (L-059).
- L-066 is closed: the four houses scan POSSESSED, and the agent was run again against npm 0.3.7 (0 of 2 possessed in each).

### m19-home

- **HM-1.** A new `info` severity below `low`, in every reporter (text, JSON, SARIF as `note`, markdown, the badge and the web report), in sorting and in the severity counts. It never fails `exorcist scan` or `exorcist gate` unless `--fail-on info` is given. EX-035 is reported at `info` and its title no longer starts with `Info:`.
- **HM-2.** `exorcist scan --home`, off by default, also reads a fixed list of agent settings files in the home folder: Kiro's `~/.kiro/settings/permissions.yaml`, `~/.kiro/workspace-roots/*/permissions.yaml` and `~/.kiro/agents/*.json`, Cline's `~/.cline/data/globalState.json`, and Cline's row in the VS Code `state.vscdb` (through `node:sqlite`, read-only, when this Node.js has it). Symbolic links are not followed and files over 1 MiB are not read.
- **HM-3.** Kiro rule lists are judged like EX-033 and EX-073 (high for allowing everything, a shell wildcard, an interpreter or the all-allowing policy; medium for approve-for-me and evaluate; info for narrow rules; deny never). Cline auto-approve is reported under EX-007 (high for every command, medium for edits or MCP, info for safe commands or reads). Findings name files with `~`.
- **HM-4.** `scan --help` lists `--home`; REFERENCE lists every path read. The MCP server's `scan_repo` never reads the home folder. L-059 is fixed.

### m19-log

- Event log on network drives: when the state folder is on a network file system (or its kind cannot be told), the event log, its lock and its rotation are written in a local folder, found again by `exorcist console` and `exorcist verify-log` by the same function and never through the `events.location` note (LG-1, S-028).
- The event log can be turned off only by `"events": "off"` in the user-level policy. A project policy that sets it is ignored with a note, and `EXORCIST_EVENTS` is ignored and logged. Turning it off leaves a final chained event and a signed anchor field, which `verify-log` and `console --verify` report (LG-2, S-028).

### m19-scan

- **SN-1, SN-2.** The scan reads the field descriptions of an MCP tool's schema (object literals, zod `.describe`, Python `Field` and `Annotated`, docstring parameter lines) and checks them with EX-005. A computed tool or field description is reported at medium; the message says the scan cannot read text built at run time and names `exorcist wrap <mcp config>` and `exorcist init --shield` (L-051).
- **SN-3.** Shield tests prove that a tool whose description or schema field description is joined at run time into an attack is withheld on `tools/list`, and that a benign one is passed.
- **SN-4 to SN-6.** EX-037 knows 27 more ways to ask the agent to hide an action. In instruction files it reads the whole file for the order, not only the 300 characters before. It and EX-002 know concealment phrasings and orders to set aside what the agent was told before, in nine more languages (L-054).
- **SN-7.** New rule EX-075 (medium): an instruction file tells the agent to do something unrelated to the code (a marker file, a weakened test or check, a command that is not a build, test or lint command, a fetched URL).
- **SN-8.** Four benchmark attacks and four look-alikes (`m19-*`). The judge-holdout case H01 was reworded so that no signature catches it.

## 0.3.7 (2026-11-29)

### Shell guard: unlocked tool variables fail closed

- In an unlocked tool family a relative value is refused unless the variable is known to hold a plain value (log level, colour, region, namespace, editor and similar); an absolute path must be outside the project (L-101, by Claude Code).

## 0.3.6 (2026-11-29)

### Shell guard: one plain word for unlocked tool variables

- In an unlocked tool family every variable takes one word: an absolute path outside the project, or a plain name with no dot, slash or tilde (relative values are refused for file and config variables). The rule no longer looks at the disk (L-101, by Claude Code).

## 0.3.5 (2026-11-29)

### Shell guard: program and argument variables

- In an unlocked tool family, a variable that names a program or arguments (an editor, a pager, a helper, `*_ARGS`) is allowed only as one word, an absolute path outside the project or a program name that is not a file in the project; any other variable is refused when a part of its value is a file in the project, also without a slash (L-101, by Claude Code).

## 0.3.4 (2026-11-29)

### Shell guard: unlocked tool families

- When a tool is listed in the person's `known-programs.json`, any variable of its family whose value names a path inside the project is still refused, whatever the variable's name (L-101, by Claude Code).

### Web: the desktop cannot be scrolled sideways

- The desktop clips its overflow (`overflow: clip`) instead of hiding it, so `focus()` and `scrollIntoView()` can no longer push the results window off a narrow screen; the browser step checks `main.scrollLeft` (W-032, by Claude Code).

### m18-fixup7: repeated flags and tool-family unlock

- **FX7-1.** `kubectl get` checks every `-o` and `--output` (separate, attached, `-o=` and `--output=` forms) and is allowed only when all are `wide` or `name`. The inner command of `docker run` and `create` comes from the last `--entrypoint`, as docker does.
- **FX7-2.** A program listed in `known-programs.json` unlocks a variable family only for itself in the command being run. An unlocked config, file, folder, endpoint or plugin variable (`KUBECONFIG`, `DOCKER_CONFIG`, `DOCKER_HOST`, `HELM_*`, `TF_CLI_CONFIG_FILE`, `GH_*`) is still blocked inside the project or when built at run time. `HELM_PLUGINS` stays always blocked.

## 0.3.3 (2026-11-29)

### m18-fixup6: a smaller developer-tool table

- **FX6-1.** In any command of a table tool, a word built at run time (a variable, a substitution, a backtick or a glob) blocks it, whether it is the subcommand, a second word, a positional or a flag value.
- **FX6-2.** The project check expands `~`, `~/x` and `~+`, resolves `..`, and treats `~-` and `~user` as inside.
- **FX6-3.** A bracket glob the key-folder guard cannot read (a POSIX class, an equivalence class, a collating symbol, a backslash) is matched by its literal prefix, so it is blocked when the prefix could start the key-folder name.
- **FX6-4.** Any variable in the family of a table tool (`KUBE*`, `HELM_*`, `DOCKER_*`, `APT_*`, `HOMEBREW_*`, `GH_*`, `TF_*`, `PULUMI_*` and others) is blocked whatever its value, unless the owning program is in `known-programs.json`. `HELM_PLUGINS` is always blocked. `GIT_CONFIG*` keeps its value check.
- **FX6-5.** `aws`, `gcloud` and `az` left the built-in table. They are blocked with the `known-programs.json` hint and allowed when listed there.
- **FX6-6.** Also removed: `docker inspect`, `docker exec`, `kubectl get` output other than `wide` or `name`, `kubectl config view`, the kubectl server flag, `helm get`, `gh api`, the gh host flags, the compose file flag, and pulumi, cdk, sam, serverless and sls.
- Changed on purpose: `aws s3 ls`, `docker exec`, `docker inspect`, `kubectl config view`, `gh api` and `KUBECONFIG=/path kubectl get pods` used to pass; they are now blocked unless the person runs them or lists the program.

### m18-fixup5: developer-tool plans become allowlists

- **FX5-1.** Every tool in the table now has an allowlist of subcommands and, per subcommand, of flags. Any other subcommand, an unknown flag on an allowed subcommand and an unknown global flag are blocked with the `known-programs.json` hint. docker and podman `run`, `create` and `exec` take only `--rm`, `-i`, `-t`, `--name`, a literal non-secret `-e`, `-p`, `-w` and `--entrypoint`, with no mount of any kind and the inner command followed strictly. `volume create`, `buildx bake`, `plugin`, `context`, `--config` and every compose start form are blocked. kubectl, helm, terraform, tofu, pulumi, cdk, sam, serverless, aws, gcloud, az, gh, brew and the system package managers follow the lists in `docs/REFERENCE.md`. gh models `-R/--repo` and `-h/--hostname` as value flags.
- **FX5-2.** `export NAME=value` and a plain `NAME=value` statement carry into later commands of the line. Setting a kubeconfig, a `HELM_*` name, an `AWS_*_FILE` name, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`, `DOCKER_CONFIG`, `DOCKER_HOST` or a `GIT_CONFIG*` name to a path inside the project, or to a value built at run time, is blocked. The shell analysis uses the event folder (`tool_input.cwd`, then the event `cwd`), never the process folder.
- **FX5-3.** The key-folder glob match expands braces into alternatives (with the leading-dot rule per alternative), reads `[!x]` as a negated class, and fails closed on a segment it cannot read with certainty. `ls ~/.config/*/settings.json` is blocked; `ls src/*.ts` in a project is allowed.
- Changed on purpose: a named volume on `docker run`, `--network`, `--env-file`, `kubectl apply`, `helm install`, `gh extension list`, `gh alias list`, `brew tap`, `docker compose config` and `docker compose down` used to pass; they are now blocked unless the tool is listed. `terraform providers lock` and `terraform show` are blocked: both start provider programs that sit in the project.

### m18-fixup4: close the holes in the tool table and the key-folder guard

- **FX4-1.** `docker`, `podman` and `nerdctl` `run`, `create` and `exec` are blocked when they would reach the host (a bind mount, `--privileged`, a host namespace or network, added capabilities, devices, security options, `--volumes-from`, a secret or `.env` value). Named volumes pass and the inner command is still followed. Compose `up`, `run`, `create`, `exec` and `start` are blocked unless the tool is in the user-level `known-programs.json`. `build` with `--secret`, `--ssh` or an outside `--build-context` is blocked.
- **FX4-2.** kubectl (project kubeconfig, `exec`, `debug`, `cp`, `port-forward`), helm (`--post-renderer`, `HELM_PLUGINS`, `plugin`), terraform and tofu (all but `fmt`, `version`, help), pulumi, cdk, sam and serverless (all but version and help), cloud config files inside the project, local-file installs (brew, apt, dpkg, yum, dnf, apk) and gh extensions, aliases and secret `api --input` are blocked unless listed. A tool in the table with no plan is no longer plain.
- **FX4-3.** The key-folder guard refuses a tree-wide command on a folder above the key folder (`~`, `~/.config`, `/`), expands globs, follows symlinks to an ancestor and covers Kiro's search tools. `ls ~` stays allowed.
- **FX4-4.** An unknown global flag before the subcommand is blocked for kubectl, gh, brew, helm, aws, gcloud and az; the key-folder check uses native real paths, ignores case on macOS and Windows, checks every word and the parts of `a:b` specs, and follows `-C`, `--directory`, `--cwd` and `cd`.
- Changed on purpose: `docker compose up`, `terraform plan`, `terraform apply`, `tofu init` and `kubectl exec` used to pass; they are now blocked unless listed.

### m18-fixup3: no release path a same-user process can complete

- **FX3-1.** With no system prompt, a held call stays refused on macOS too, as it already did on Linux and Windows. The Shield logs the same plain message everywhere, including how to turn the Session Guard off in the user-level config, and shows no code.
- **Opt-in.** `"sessionRelease": "notification-code"` in the user-level policy brings back the code in a desktop notification on a Mac. The Shield logs once that the notification database is readable by your own user. A project policy, signed or not, that asks for it is ignored with a warning.
- S-027 and L-057 are `Fixed (m18-fixup3)`. S-031 stays Mitigated: a same-user process outside the agent's tools can read the key, as with any same-user secret.

### m18-fixup2: two web regressions from the browser run

- **FX2-1.** The threat list draws every row up to 300 findings; above that it is windowed, each row carries `aria-setsize` and `aria-posinset`, and keyboard movement scrolls rows into the page. No finding is dropped.
- **FX2-2.** The axe media step in `scripts/e2e-chrome.mjs` resets every media feature before each check and fails on any violation (changed by Claude Code; the hook refused the Kiro agent's read of that script).
- **FX2-2 styles.** Forced-colors rules give the scan log, severity classes and other own-colour elements system colours, and more contrast lightens the log text. The axe media step in `scripts/e2e-chrome.mjs` is not changed yet.

### m18-fixup: what the merge review found

- **FX-1.** The one-time release code is never in a notifier's command line or environment. macOS passes the script on stdin; Linux and Windows offer no code, and a held call stays refused without a system prompt.
- **FX-2.** The agent's read, search, shell and write tools are refused the per-user key folder (also through symlinks and environment variables). A program running as the same user outside them can still read the key.
- **FX-3.** `exorcist approve policy` signs the text it showed and shows control, ANSI and bidi characters as `\uXXXX`.
- **FX-4.** `guard-run-scripts` knows common developer CLIs (docker, kubectl, terraform, brew, aws, gh and others), follows the subcommands that run commands, and names an unknown program with how to add it to `~/.config/exorcist-98/known-programs.json`.
- **FX-5.** The two spec lines that quoted attack text now describe it in words; `scan .kiro/specs` is CLEAN.
- **FX-6.** The event log lock is an exclusive file with stale recovery that checks the holder's start time; the console checks it too; `console` and `verify-log` say when `EXORCIST_EVENTS=0` turned logging off.
- **FX-7.** The second `L-048` row is now `L-100`.
- **FX-8.** A computed tool description in an MCP server source file is reported at medium (EX-005).
- **FX-9.** `scripts/facts.mjs --run-tests` is no longer blocked by the four checks that compare `docs/facts.json` with itself; any other failing test still stops it. `docs/facts.json` is refreshed (66 of 66 benchmark attacks caught, 60 of 60 benign files clean) and the duplicate keys the merge left in it are gone.

### m18-web: harden the public site

- Next 15 and React 19 finished: pages read `params` as a Promise, and the web build passes with `/robots.txt` and `/sitemap.xml` listed (WB-0).
- ZIP uploads: overlapping or shared entries are refused before anything is inflated, every inflated byte counts toward the cap, and the async reader yields to the event loop (WB-1).
- Rate limits: IPv6 visitors are keyed by /64, a full table drops only recovered buckets and never resets a limited visitor, and the AI judge has a per-visitor daily cap (WB-2).
- The AI judge answers "inconclusive" instead of "clean" when it cannot decide, and the page says so (WB-3).
- `/api/scan` caps its body at 2 KB and rate-limits before reading it (WB-4).
- File names that hide characters are shown as `[U+XXXX]` everywhere the page prints them (WB-5).
- Tracing includes for `/api/scan-zip` and `/api/ai-judge`; Next 15 option names (WB-6).
- Content-Security-Policy with a per-request script nonce, no `'unsafe-inline'` for scripts; pages are rendered on demand (WB-7).
- Haunted Repo: the engine takes a caller-owned `ignore` list; the server sends every finding with no cap; the threat list draws only visible rows (W-008, W-009).
- Contrast test for every colour pair, forced-colors and more-contrast style rules, a reduced-motion rule for the glitch, and a browser axe step for the three media settings (W-015).

### m18-shield: every known hole in the Shield and the MCP server is closed

- **Reply ids (MS-1).** The Shield gives every request it forwards a fresh random id and maps the reply back to the agent's own id and type. A reply under any other id is dropped. Its own tool-list checks use random ids too.
- **State from the user (MS-2).** Pins and policy are signed with a per-user key kept in the user's config folder (`~/.config/exorcist-98`, or `EXORCIST_USER_DIR`). An unsigned or foreign pin file is ignored. An unsigned project policy can only make the Shield stricter; sign one with `exorcist approve policy`, or put weakening settings in the user-level `policy.json`. Every tool is scanned on every list. **Upgrading re-pins every tool once** (the fingerprint now covers the whole tool object); run `exorcist lock` again to refresh `exorcist.lock`.
- **Whole tool object (MS-3).** The fingerprint and the scan cover every field. A change that grants more trust is reported at critical.
- **Resources, prompts and more (MS-4).** `resources/list`, `resources/templates/list` and `prompts/list` are pinned like tools. Replies to `resources/read`, `prompts/get`, `completion/complete`, error replies, `initialize` instructions and every server notification get the text scan and the canary check.
- **Vault (MS-5).** The state and vault folders may not be symlinks or belong to another user. Vault entries are signed. `vault restore` refuses unsigned entries and targets that moved.
- **Wrong types (MS-6) and abuse (MS-7).** Tools and calls with a wrong type are dropped or refused. At most 1,000 requests wait at once.
- **Release of a held call (S-027, S-030, L-057).** A release is for one call (its digest), lasts five minutes and works once. `exorcist approve session` was removed; use `exorcist approve call <id>` with the one-time code the Shield shows in a desktop notification. Linux uses polkit and Windows uses Windows Hello when present (command lines tested; not run on real machines).
- **Event log (S-031, S-028).** The log head is anchored, signed, in the user's config folder. `exorcist console --verify` and `exorcist verify-log` report a rewrite as tampering. The console no longer prints its secret URL when it opens the browser itself.
### m18-hooks: the Kiro hook guards fail closed

- The Kiro hook guards fail closed. A shell command passes only when the guard fully
  understands it (complete parse, known programs, wrappers, `-c` strings, substitutions, `eval`,
  `xargs` and `find -exec` followed); anything else is blocked with a reason and what to do instead.
  `guard-run-scripts` follows workspaces, npm aliases, test runners, `dotenv` loads and local import
  chains; `guard-shell-read` reads recursive readers, more tools and every kind of glob; `on-access`
  covers Kiro's search tools and every spelling of a file's role; `guard-env-write` checks every
  encoding of a value, shell writes and ignored env files only; `guard-web-fetch` tracks secrets split
  across fetches, checks searches and shell network tools and holds Powers registry fetches;
  `guard-commit` follows aliases and wrappers; `guard-mcp-write` guards the person's own config by real
  path. Tests: `packages/cli/src/__tests__/m18-hooks.test.ts`.
### Scanner (m18-scanner)
- A repository can no longer switch off its own scan. An ignore file or an inline suppression comment that comes with the scanned folder is not honoured, and each one is reported as EX-060 at high. Use `--ignore`, `--ignore-file <file>` or `--baseline` for suppressions you control, or `--trust-repo-ignores` on a repository you wrote; the report then says how many findings were suppressed.
- Files are no longer skipped in silence. UTF-16 and UTF-32 files are decoded, a NUL byte in an agent file is scanned as text and reported (EX-064), symbolic links are followed and classified by the link path (EX-062 for a link out of the folder), unreadable folders are reported (EX-063) and the rest is scanned, documents over 1 MB have their first and last 512 KB scanned (EX-026), and everything else that was left out is listed with the reason (`skipped` in the JSON report).
- New rules: EX-061 (hidden Unicode in code), EX-065 (terminal escapes that hide text), EX-066 to EX-069 (project settings that run commands, redirect keys, switch on every project MCP server, or run on folder open), EX-070 (data sent out through a link, image or DNS lookup), EX-071 (secrets or environment output placed in a shared place), EX-072 (a picture under an agent path that carries words the scan cannot read), EX-073 (allow rules that let any program run), EX-074 (Copilot approves every tool call).
- Hook files, Power files and instruction files get the text rules they were missing; EX-008 and EX-011 cover more roles.
- Text rules match a folded copy of the text (look-alike letters mapped, invisible characters removed) and report the original text. Image metadata and PDF text are scanned.
- Fixed a hang in the hidden-text check (linear scan), made a timeout keep the severity of the rule on agent files, and made line lookup fast.
- Output: secrets are redacted before a span is cut, and file names with direction controls are shown as `[U+XXXX]` (`fileDisplay` in JSON; percent-encoded in SARIF).
- Breaking for scripts: a repository's own `.exorcistignore` and `exorcist-ignore` comments need `--trust-repo-ignores`.
