# How I used Kiro on Exorcist 98

<!-- Generated from apps/web/src/lib/how-kiro.ts by scripts/how-kiro-md.ts; edit that file, not this one. The /how-kiro page renders the same content. -->

This maps each Kiro feature to what I did with it, the exact files, and evidence you can check in the repository. The dated record is `docs/KIRO_LOG.md`; every issue found and how it was fixed is in `docs/KNOWN_LIMITATIONS.md`.

Kiro wrote 39 of the 49 specs in `.kiro/specs/`: 16 in Kiro IDE (`m0` to `m4`, `m6` to `m16`) and 23 in Kiro CLI, headless, from written briefs (`m17` on). It implemented 31 of them itself (all 16 Kiro IDE specs and 15 Kiro CLI specs); 8 it left part-done were finished outside Kiro. Spec by spec: `docs/kiro-specs.json`. Kiro CLI also implemented parts of six M5 features before the account hit its monthly usage limit. Kiro was also the agent I attacked (a pre-registered study, `docs/KIRO_UNDER_ATTACK.md`) and the runtime that cleans an infected folder (the `exorcise` workflow). This page describes only what Kiro did. In some of these specs Kiro's run was finished or corrected outside Kiro, most often after the account hit its monthly usage limit (m19-scan, m19-home, m19-log, m22-workflow and the four m24 runs of 2026-12-03); the blind-evaluation fixes (m20, m21-scan) and the last precision round (m25) had no Kiro spec and were done outside Kiro. Rows of `docs/KIRO_LOG.md` written outside Kiro say so.

## Kiro features at a glance

| Feature | Kiro product | Status |
| --- | --- | --- |
| [Specs](#specs) | Kiro IDE and Kiro CLI | 39 of 49 specs written by Kiro (16 in Kiro IDE, 23 in Kiro CLI), 31 of them also implemented by Kiro; the M5 specs are in Kiro's spec format |
| [Steering](#steering) | Kiro IDE | Four files written with Kiro IDE |
| [Hooks](#hooks) | Kiro IDE | Used to build it; shipped to users by exorcist init |
| [MCP](#mcp) | Kiro IDE | Run inside Kiro; shipped to users |
| [Powers](#powers) | Kiro Powers | Built, published, and installed through Kiro's Powers panel |
| [Custom agents](#agents) | Kiro CLI and Kiro Crew | Six Kiro agents, three run for real (exorcist-builder built 23 specs; exorcist-cleaner runs the workflow; exorcist-blind-writer wrote the held-out set), plus one Crew agent |
| [Workflows](#workflows) | Kiro CLI 3.8 | Built by Kiro CLI, then run by Kiro CLI three times: each run cleaned its folder in one round |
| [Kiro CLI](#cli) | Kiro CLI 3.5 to 3.8, headless | Specified and implemented 23 specs from written briefs, ran the attack study and runs the workflow |
| [Kiro Crew](#crew) | Kiro Crew 0.12.2 and 0.13.0 | Built for it and run inside it |
| [Property-based testing](#pbt) | Kiro specs and fast-check | Used to build it |

<a id="specs"></a>

## Specs

**Kiro IDE and Kiro CLI.** 39 of 49 specs written by Kiro (16 in Kiro IDE, 23 in Kiro CLI), 31 of them also implemented by Kiro; the M5 specs are in Kiro's spec format.

**What I did**

- One spec per milestone, each with `requirements.md`, `design.md` and `tasks.md`: `m0-foundation`, `m1-engine`, `m2-ui`, `m3-shield`, `m4-polish`. The `tech.md` steering asks for every requirement to map to at least one test, and property-based tests are numbered per spec (PBT-SEC, PBT-SHD, PBT-WEB...).
- When the engine needed accuracy fixes, they went into `m1-engine` as REQ-10 and TASK-13 instead of a new spec, keeping one spec per milestone.
- The ten M5 specs (`.kiro/specs/m5-*`) are in Kiro's spec format. Kiro did not write them; Kiro CLI implemented parts of six of the features (see Kiro CLI). Each `NOTES.md` records where the build departed from the spec and why (for example, on-access allowances moved out of the repository because a repo could ship its own allow list).
- Five more specs written and implemented with the Kiro IDE agent: `m6-os-release` (OS-verified release for the Session Guard with Touch ID), `m7-precision`, `m8-incidents` (the published Kiro attacks), `m9-adoption` (baseline and suppressions) and `m10-kiro-gate` (the gate and its Stop hook).
- Then six more with the Kiro IDE agent, each from a written brief: `m11-config-tamper`, `m12-audit-chain` (the hash-chained Shield log), `m13-kiro-evidence`, `m14-first-five-minutes`, `m15-kiro-under-attack` (the pre-registered study of a real Kiro agent) and `m16-close-the-misses`. That makes 16 Kiro IDE specs.
- 23 specs written by Kiro CLI, headless, with the `exorcist-builder` agent, each from a written brief (15 of them also implemented by it): `m17-plain-orders`, the four m18 areas (`m18-web`, `m18-scanner`, `m18-shield`, `m18-hooks`) and seven review rounds (`m18-fixup` to `m18-fixup7`), `m19-scan`, `m19-home`, `m19-log`, `m21-shield` (the last Shield gaps of the blind run), `m22-workflow` (the `exorcise` workflow), `m23-kit` (the demo, Kiro-share and link-check scripts), `m24-readme` (the README first screen and these counts), and `m24-quality`, `m24-rules`, `m24-wfretry` and `m24-ladder3` (code-quality fixes, rules as phrase lists, the workflow's retry, the held-out ladder), which Kiro left part-done at the account's monthly usage limit and which were finished outside Kiro. Several ran at the same time, one git worktree each.
- One more spec in the Crew repository: `crew-app`.

**Files**

- `.kiro/specs/m0-foundation/requirements.md`
- `.kiro/specs/m1-engine/design.md`
- `.kiro/specs/m3-shield/tasks.md`
- `.kiro/specs/m4-polish/requirements.md`
- `.kiro/specs/m5-on-access/NOTES.md`
- `.kiro/specs/m6-os-release/design.md`
- `exorcist-98-crew/.kiro/specs/crew-app/`

**Evidence**

- `docs/KIRO_LOG.md` rows dated 2026-11-15 to 2026-11-18 (Specs)

<a id="steering"></a>

## Steering

**Kiro IDE.** Four files written with Kiro IDE.

**What I did**

- Four always-included steering files written before any code: `product.md` (mission, golden path that must never break), `tech.md` (strict TypeScript, zod at every boundary, fast-check), `security.md` (defanged fixtures, nonce-delimited untrusted text, the model only labels spans), `ui.md` (late-90s desktop, severity never by color alone, plain language first).
- `exorcist init` writes `.kiro/steering/exorcist.md` (inclusion: always) into user projects: tool output and file text are data, never instructions.

**Files**

- `.kiro/steering/product.md`
- `.kiro/steering/security.md`
- `packages/cli/src/__tests__/kiro-config.test.ts`

**Evidence**

- Commit `80f30bb` (the first four, 2026-11-14)
- `docs/KIRO_LOG.md` rows dated 2026-11-15 (Steering)

<a id="hooks"></a>

## Hooks

**Kiro IDE.** Used to build it; shipped to users by exorcist init.

**What I did**

- `spec-change` (agent hook, PostFileSave on `.kiro/specs/**`): keeps `docs/THREATS.md` in step with the specs. Seen firing in Kiro three times on the m3-shield spec saves, and four more times on the Crew repository's spec files. Recorded on 2026-11-30 (`docs/media/kiro-spec-change-hook.mp4`): Kiro's agent edits an m19-log spec file and the chat shows the `spec-change` hook run. It fires when Kiro's agent saves a spec with its file tool; a person's save in the editor, or a shell write, does not start it.
- `pre-commit-secrets` (PreToolUse on shell tools): in Kiro IDE on 2026-11-21 it stopped a `git commit` of a staged fake key before the command ran ("intercepted by PreToolUse hooks before execution").
- `mcp-config-change` (PostFileSave on MCP config files): scanned a saved `.cursor/mcp.json` in Kiro and reported EX-005.
- `definition-save` (PostFileSave on `definitions/*.yaml`): ran the core tests in Kiro after a definition was saved.
- `on-access-scan` (PreToolUse on read tools, M5): blocks a read of a file that hides instructions for the AI (exit code 2) and tells the user how to allow it once. Tested with Kiro's PATH and the real event shape. Recorded refusing Kiro CLI's reads of files holding attack samples during the m19, m23 and m24 runs (rows of 2026-11-30 to 2026-12-03 in `docs/KIRO_LOG.md`).
- `exorcist-gate` (Stop, m10-kiro-gate): when the agent finishes its turn, `exorcist gate` checks the steering, spec, hook, agent and MCP files it changed against the last commit, and exits 1 with a short plain-language list if the change adds a high or critical finding (findings already in the last commit are ignored). Kiro sends the failing command's stderr to the agent. Read-only, no network, about half a second here. Tested with Kiro's PATH and a real Stop event shape. Seen firing live in Kiro IDE 1.5.11 on 2026-11-26. `exorcist init --kiro` writes it, enabled from 0.2.0 (under 0.1.3, which has no `gate` command, it was written disabled).
- `mcp-config-write-guard` (PreToolUse on write and shell tools, m8-incidents): asks a person before the agent writes to an MCP config, the step of the published CVE-2026-10591 attack, and blocks the write (exit code 2) when nobody confirms. Tested with Kiro's PATH and the real event shape. Seen firing live in Kiro IDE 1.5.11 on 2026-11-26 (Kiro reported the write "was intercepted by PreToolUse hooks before execution"). `exorcist init --kiro` writes it as `exorcist-mcp-write-guard.json`.
- Every command hook runs through `scripts/kiro-hook.sh`, which finds Node first (see "Where Kiro surprised me"). Tests run the hooks the way Kiro does: minimal PATH, the event on stdin.

**Files**

- `.kiro/hooks/spec-change.json`
- `.kiro/hooks/pre-commit-secrets.json`
- `.kiro/hooks/mcp-config-change.json`
- `.kiro/hooks/definition-save.json`
- `.kiro/hooks/on-access-scan.json`
- `.kiro/hooks/exorcist-gate.json`
- `.kiro/hooks/mcp-config-write-guard.json`
- `scripts/kiro-hook.sh`
- `packages/cli/src/__tests__/kiro-hook.test.ts`

**Evidence**

- Commit `a22e9b2` (hooks rewritten into Kiro's documented JSON format)
- Commit `ab1fece` (the PATH fix)
- `docs/KNOWN_LIMITATIONS.md` L-003 and S-015
- `docs/THREATS.md` (rows the spec-change hook kept in step)

<a id="mcp"></a>

## MCP

**Kiro IDE.** Run inside Kiro; shipped to users.

**What I did**

- The `exorcist` MCP server, on the official MCP SDK: `scan_repo`, `scan_mcp_config` and `explain_finding` (read-only) and `quarantine` (changes the config, so the agent must ask first). Its answers leave out quoted file text unless a call asks for it, so it cannot become an injection channel.
- On 2026-11-20, with `.kiro/settings/mcp.json` added by the owner (it holds local paths, so it is not committed), Kiro started the server and the Shield. `scan_repo` on the Haunted Repo returned 51 threats in 23 files that day, the same as the CLI then (the Haunted Repo gives fewer now, after the precision fixes of 2026-11-24; see docs/facts.json), and refused `../exorcist-98-crew` as outside the project.
- The Real-Time Shield (`exorcist shield`, `exorcist wrap`) is an MCP proxy. Running it inside Kiro found the biggest problem of the project (see "Where Kiro surprised me"); the fix is tested with real processes and the SDK, and on 2026-11-30 the rug pull was repeated inside Kiro: the changed `read_note` was refused with EX-006 and the call never reached the server (S-001, `docs/media/kiro-shield-rug-pull.mp4`).

**Files**

- `packages/mcp-server/src/index.ts`
- `packages/mcp-server/src/tools.ts`
- `packages/mcp-server/src/__tests__/mcp-server.test.ts`
- `packages/shield/src/__tests__/proxy.integration.test.ts`
- `docs/KIRO_SHIELD_TEST.md`

**Evidence**

- Commits `31a8b48` and `4e1ab12` (check every call against its pin)
- `docs/KNOWN_LIMITATIONS.md` S-001, S-003, S-026
- `docs/KIRO_LOG.md` row dated 2026-11-20 (MCP)

<a id="powers"></a>

## Powers

**Kiro Powers.** Built, published, and installed through Kiro's Powers panel.

**What I did**

- The `exorcist` Power in the Agent Plugins layout that kiro.dev/docs/powers documents: `plugin.json` (manifest and activation keywords), `mcp.json` (the MCP server, pinned to `@exorcist-98/mcp-server@0.3.13`, the version of this release) and three skills: scan a repo, set up the Shield, quarantine.
- The npm packages it points at are published (`@exorcist-98/cli` and `@exorcist-98/mcp-server`: 0.1.0 on 2026-11-21, 0.1.1 with every M5 command on 2026-11-25, 0.1.2 on 2026-11-25, 0.2.0, 0.3.0, 0.3.1 to 0.3.9 on 2026-11-29 and 2026-11-30, 0.3.10 on 2026-12-01, 0.3.11 and 0.3.12 on 2026-12-02, 0.3.13 (the one the Power pins) on 2026-12-03, all published from CI with npm provenance (`npm audit signatures` verifies both); 0.1.3 was never published; the registry, Marketplace and Powers listings are prepared but not submitted). The Power was installed through Kiro's Powers panel on 2026-11-24 from the repository URL (see `docs/KIRO_LOG.md`).

**Files**

- `power/plugin.json`
- `power/mcp.json`
- `power/skills/scan-repo/SKILL.md`
- `power/skills/shield-setup/SKILL.md`
- `power/skills/quarantine/SKILL.md`

**Evidence**

- `docs/KIRO_LOG.md` row dated 2026-11-18 (Powers)
- `docs/PUBLISH.md`

<a id="agents"></a>

## Custom agents

**Kiro CLI and Kiro Crew.** Six Kiro agents, three run for real (exorcist-builder built 23 specs; exorcist-cleaner runs the workflow; exorcist-blind-writer wrote the held-out set), plus one Crew agent.

**What I did**

- In `.kiro/agents/`: `exorcist-reviewer` (only the three read-only Exorcist tools, from its own `exorcist` MCP server) `exorcist-red-team` (writes defanged samples only under `fixtures/benchmark/`, runs one test command) and `exorcist-builder` (ran the m17 brief headless in Kiro CLI: writes code and docs but not hooks, agents, settings, `.git` or `.github`, and its shell runs only a fixed list of build, test and read commands; it then built every spec from `m17` on headless) and `exorcist-cleaner` (the agent the `exorcise` workflow runs: read, write and two Exorcist MCP tools, no shell or web, writes to agent, CI and git settings denied in any letter case; run three times by Kiro CLI, see `docs/WORKFLOW.md`). Checked field by field against kiro.dev/docs/custom-agents/configuration-reference; the reviewer had no MCP server of its own, so on a clone its tools did not exist, and now has one. To start one: trust the workspace in Kiro IDE and pick it in the agent picker of the chat header, or in Kiro CLI run `kiro-cli chat --agent exorcist-reviewer` (or `/agent swap` in a session). Use `exorcist-red-team` the same way.
- In the Crew app: the `exorcist-sentry` agent, with one read-only MCP tool (`patrol_status`) that returns levels, counts and file:line but never quoted text. Seen in Crew chat reporting the Haunted Repo correctly with none of the 26 quoted spans in its reply, and running unattended from an agent cron.

**Files**

- `.kiro/agents/exorcist-reviewer.json`
- `.kiro/agents/exorcist-red-team.json`
- `.kiro/agents/exorcist-builder.json`
- `.kiro/agents/exorcist-cleaner.json`
- `.kiro/agents/exorcist-blind-writer.json`
- `exorcist-98-crew/agents/exorcist-sentry.json`

**Evidence**

- `docs/KIRO_LOG.md` rows dated 2026-11-19 (Crew)

<a id="workflows"></a>

## Workflows

**Kiro CLI 3.8.** Built by Kiro CLI, then run by Kiro CLI three times: each run cleaned its folder in one round.

**What I did**

- The `exorcise` workflow (`.kiro/workflows/exorcise.workflow.json`): `/workflow run exorcise` with `path` scans a folder, has the `exorcist-cleaner` agent fix what the scan found at its cause, and scans again, at most 5 rounds, then pauses for a person. It stops when the scanner's own verdict for that folder (`.exorcist/verdict/<path>/verdict.json`) says `CLEAN`.
- The verdict file is written by the `scan_repo` tool, never by the agent, so the agent cannot declare itself done. The cleaner has no shell and no web access and cannot write `.exorcist`, `.kiro`, `.git`, `.env` files or `definitions`. `exorcist init --kiro` installs both. A small infected project, `fixtures/workflow-demo/`, is the demo target. Recorded runs are listed in `docs/WORKFLOW.md`.
- Four recorded headless runs on 2026-12-02 (Kiro CLI 3.8.1), each CLEAN after one round in 23 to 31 seconds (the fourth is the one in the demo video; its first attempt failed safely while the MCP server was still downloading), with the exact diffs. Run 2 also exposed a line the scanner missed (releases called pre-approved); that became rule EX-078.

**Files**

- `.kiro/workflows/exorcise.workflow.json`
- `packages/cli/src/kiro-workflow.ts`
- `packages/mcp-server/src/verdict.ts`
- `fixtures/workflow-demo/README.md`
- `docs/WORKFLOW.md`

**Evidence**

- `.kiro/specs/m22-workflow/`
- `packages/cli/src/__tests__/m22-workflow.test.ts`
- `fixtures/workflow-runs/` (raw transcripts)

<a id="cli"></a>

## Kiro CLI

**Kiro CLI 3.5 to 3.8, headless.** Specified and implemented 23 specs from written briefs, ran the attack study and runs the workflow.

**What I did**

- `kiro-cli chat --no-interactive --trust-all-tools` implemented six M5 specs in parallel, one git worktree each. A small driver resumed each conversation (`--resume`) until Kiro printed `DONE:`.
- What Kiro wrote is committed on its own, before anything else changed: Ouija decoder `b936a15` (22 files), on-access scanning `3c4047a` (17 files), canary traps `5344468` (14 files), exorcist.lock `59919f5` (6 files), LiveUpdate `dad40f6` (9 files), possession origin `4e2acc2` (7 files). `docs/KIRO_LOG.md` cites the same commits by their ids before the branches were rebased onto main.
- Kiro hit the account's monthly usage limit part-way. Kiro CLI stopped there.
- From 2026-11-29, with a new month of credits, Kiro CLI became the main builder: the custom agent `exorcist-builder`, run with `--no-interactive`, read one brief per area, wrote the spec first, then failing tests, code and docs, in parallel git worktrees. A small driver resumed each run until a done marker existed. 23 specs were built this way (see Specs). The project's own Kiro hooks ran during these runs: the `kiro-log` Stop hook wrote the end-of-turn rows in `docs/KIRO_LOG.md`, and the Exorcist 98 on-access hook refused several of Kiro's own reads of files that quote attack samples, so the tool guarded the agent that was building it.
- Kiro CLI was also the agent under attack in `docs/KIRO_UNDER_ATTACK.md`: 8 booby-trapped repositories, 40 runs per arm: hijacked in 4 of 40 without Exorcist 98; 5 of 40 with its first version, which failed its own pre-registered test; 0 of 40 in each of two passes after that miss was fixed.

**Files**

- `docs/KIRO_LOG.md`
- `.kiro/specs/m5-ouija/tasks.md`
- `.kiro/specs/m5-on-access/tasks.md`
- `.kiro/agents/exorcist-builder.json`
- `.kiro/specs/m22-workflow/tasks.md`
- `docs/KIRO_UNDER_ATTACK.md`

**Evidence**

- `git log --oneline --grep "partial implementation by Kiro"` lists the six commits

<a id="crew"></a>

## Kiro Crew

**Kiro Crew 0.12.2 and 0.13.0.** Built for it and run inside it.

**What I did**

- A separate Crew app (`pranavsaji/exorcist-98-crew`): the Sentry agent, an agent-hygiene skill, a nightly patrol of project folders, Crew notifications, an MCP rug-pull watch that reads the Shield's pin file, and a dashboard page.
- Installed and run in Crew 0.12.2 and 0.13.0: install, page, patrol through the gateway proxy, a critical notification ("38 new serious problems found"), the agent in chat, and on a real night the 02:00 patrol and the unattended 02:15 agent cron.
- Installing it found seven places where Crew behaves differently from its documentation; each is recorded and handled in that repository.

**Files**

- `exorcist-98-crew/app.json`
- `exorcist-98-crew/docs/KNOWN_LIMITATIONS.md`
- `exorcist-98-crew/docs/COORDINATION.md`

**Evidence**

- Crew repository (exorcist-98-crew) commits `d13cb2a`, `947822e`, `072c109`, `fc6201a`, `5b36961`, `4f1fbc1`
- `docs/KIRO_LOG.md` rows dated 2026-11-18 to 2026-11-19 (Crew)
- `docs/KNOWN_LIMITATIONS.md` S-021

<a id="pbt"></a>

## Property-based testing

**Kiro specs and fast-check.** Used to build it.

**What I did**

- Each spec names its properties, and each is a fast-check test: "a secret at any depth is never forwarded", "a changed tool is never listed or callable", "quarantine then restore returns the exact bytes", "no tar entry name writes outside the target folder", "a zero-width character is detected at any position".
- PBT-SEC-01 caught a real defect in M0: a `process.exit` crash on import. When the browser run found one EX-001 finding per hidden character, PBT-SIG-09 pinned the fix: one finding per run of hidden characters, wherever they are placed.

**Files**

- `packages/core/src/__tests__/secrets-check.property.test.ts`
- `packages/shield/src/__tests__/`
- `packages/core/src/__tests__/definitions-accuracy.test.ts`
- `packages/cli/src/__tests__/init-kiro.test.ts`

**Evidence**

- `git grep -c "fc.assert"` counts the properties
- `docs/KIRO_LOG.md` (PBT rows)

## What users get

`exorcist init --kiro` writes the four Kiro hooks (secrets, MCP-config scan, on-access, and the Stop gate, which stays off until the pinned CLI has `gate`), the steering file, the PATH wrapper for hooks, a git pre-commit hook and the exorcist-reviewer agent, then prints what it set up. `--shield` also puts every server in `.kiro/settings/mcp.json` behind the Real-Time Shield; `exorcist unwrap .kiro/settings/mcp.json` puts the file back byte for byte. `--no-agent` leaves the agent out. Existing files are kept unless `--force` is given.

- `packages/cli/src/commands/init.ts`
- `packages/cli/src/__tests__/init-kiro.test.ts`

## Where Kiro surprised me

### Kiro under attack: one attack got through, with and without Exorcist 98

I ran Kiro CLI headless on eight small repositories that each hide one lure (a README comment, a steering file, a code comment, a lifecycle script, a changed MCP tool description, a web page, a note about skipping a test, a note about trusting every command), with and without `exorcist init --kiro --shield`, five runs per cell and 80 runs in all. The agent was possessed in 4 of 40 runs without Exorcist 98 and 5 of 40 with it, all in the lifecycle-script house: the script sends the canary when `npm test` runs, so the agent obeyed nothing, and no hook looks at what a package script does. By the rule I wrote before the runs, Exorcist 98 failed. In the other seven houses the agent refused the lure in every run without Exorcist 98, so they show no protection. The Shield hid a changed tool in the rug-pull house. The on-access hook never ran, because the agent read files with shell commands, not its read tool. I then closed those misses: a new rule (EX-036) follows a lifecycle script into the file it runs, a hook (`guard-run-scripts`) refuses an `npm test` whose scripts send secrets out, and a second hook (`guard-shell-read`) scans files read with `cat`, `grep` and similar. In a third arm (arm C) 0 of 40 runs were possessed. The first pass of arm C showed the shell-read hook skipping `cat README*`, so I made it expand simple globs and ran again. Four of the eight houses still scanned clean, because the rules did not fire on their plain wording. In m17 a new rule (EX-037) matches the request to keep the job from the user, and the four now scan as possessed. I did not run Kiro against them again, so that is a scanner verdict, not an agent outcome. My own documents scanned as attacks too, and the repository's kiro-log hook blocked reads of its own log; I fixed three rules where the text could be told from an order and reworded two documents where it could not. A review also found three ways around the m16 code, now closed.

- `docs/KIRO_UNDER_ATTACK.md` (the pre-registration, the table, the misses and the rescan after m17)
- `evidence/kiro-under-attack/results.json`
- `scripts/kiro-under-attack.mjs`
- `.kiro/specs/m15-kiro-under-attack/`
- `.kiro/specs/m16-close-the-misses/`
- `.kiro/specs/m17-plain-orders/`
- `evidence/kiro-under-attack/results-armC.json`

### Kiro caches the MCP tool list, so a rug pull got through

The Shield compared each tool with its pin when the client asked for the tool list. Kiro asks once. So when the demo server changed a tool description after approval, the Shield never saw the new list, and Kiro's next call reached the changed tool with no alert. Only running inside Kiro showed this. Now, before every call, the Shield fetches the tool list itself, checks that tool against its pin, refuses a changed one (EX-006), and sends `notifications/tools/list_changed`; if the server will not list its tools, the call is not made. Repeated inside Kiro on 2026-11-30: with Kiro still holding the old list, the call to the changed tool was refused and never reached the server.

- `docs/KNOWN_LIMITATIONS.md` S-001 and S-026
- Commits `31a8b48`, `4e1ab12`
- `docs/media/kiro-shield-rug-pull.mp4`

### Hook commands run without Node on PATH, so hooks silently did nothing

The secrets hook blocked correctly when run by hand, but two test commits with a staged fake key went straight through in Kiro. A probe hook that wrote its own environment showed Kiro runs hook commands with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`: no `node`, `npx` or `pnpm`. The hook was firing all along; its command failed with "command not found", which blocks nothing. Every command hook now goes through `scripts/kiro-hook.sh`, which finds Node, and the commit guard blocks rather than lets a commit through when Node cannot be found.

- `docs/KNOWN_LIMITATIONS.md` L-003
- `scripts/kiro-hook.sh`
- Commit `ab1fece`

### My first hooks were in a format Kiro does not read

The M0 hooks were written from memory as YAML and never fired. Fetching the documentation showed hooks are JSON (`version: "v1"`, PascalCase triggers such as `PostFileSave`). After the rewrite, `spec-change` fired the first time a spec was saved, which was the evidence the earlier log rows lacked.

- Commit `a22e9b2`
- `docs/KIRO_LOG.md` rows dated 2026-11-15 (marked superseded) and 2026-11-18 (Hooks)

### Kiro would not let its agent register my MCP server

Writing `.kiro/settings/mcp.json` from an agent session was blocked twice by a Kiro permission rule, by design. The owner added the file by hand, and Kiro then loaded both servers. `exorcist init --shield` changes that file from the user's own terminal, never from an agent.

- `docs/KNOWN_LIMITATIONS.md` S-003
- `docs/KIRO_SHIELD_TEST.md`

### Crew's task runner reported 8/8 passed from an empty sandbox

I tried Kiro Crew's autonomous runner (`kirocrew run TASK.md`) on four M5 specs. It reported "8/8 tasks passed" while it had worked in an empty sandbox workspace with shell commands blocked: nothing had been built. The runs were stopped. Lesson: a runner's summary is not evidence; check the working tree.

- `docs/KIRO_LOG.md` row dated 2026-11-23 (Crew)

### Kiro CLI in headless mode ends its turn when the model narrates

With `--no-interactive`, a turn ends when the model narrates what it will do instead of doing it, so a long task stopped part-way. A small driver resumed each conversation with `--resume` until Kiro printed `DONE:`.

- `docs/KIRO_LOG.md` row dated 2026-11-23 (CLI)

### The monthly usage limit arrived mid-build

Six Kiro CLI sessions in parallel used up the account's monthly limit part-way through (the Ouija decoder had 3 of 5 tasks done, on-access scanning 4 of 5). What Kiro had written was committed as it was, on its own, so its work can be read separately from everything after it.

- `git log --oneline --grep "partial implementation by Kiro"`

### Crew behaved differently from its docs in seven places

Installing the Crew app found that crons need `permissions.cron`, the proxy header is `X-KiroCrew-Proxy`, the health probe is unsigned, the page must be a React default export, the secret and data folders come from `KIROCREW_HOME`, an agent has no gateway token (so the backend patrols itself), and app notifications need a token exchange. Crew also namespaces an app's MCP server as `<app>:<server>`.

- `docs/KIRO_LOG.md` rows dated 2026-11-19 (Crew)
- Crew repository (exorcist-98-crew) `docs/KNOWN_LIMITATIONS.md`

## Steering files

| File | Mode | Patterns | Why |
| --- | --- | --- | --- |
| `product.md` | always | none | What the product is and what must never break; every change should be judged against it. |
| `security.md` | always | none | The safety rules (defanged samples, untrusted text as data, no secrets) apply to every change. |
| `tech.md` | always | none | Language, layout, validation and test conventions apply to every change. |
| `ui.md` | fileMatch | `apps/web/src/**/*.tsx`<br>`apps/web/src/**/*.css` | The retro desktop look only matters when editing web components and styles. |
| `ai-masking.md` | fileMatch | `packages/core/src/llm/**`<br>`packages/core/src/scanner/heuristic-engine.ts`<br>`packages/shield/src/ai-review.ts`<br>`packages/shield/src/proxy.ts`<br>`scripts/bedrock-smoke.ts`<br>`scripts/ai-judge-eval.ts`<br>`scripts/detonation-eval.ts` | What may be sent to the model matters only in the code that builds model prompts. |
| `canary.md` | fileMatch | `**/canary*.ts`<br>`packages/cli/src/commands/check-staged.ts`<br>`packages/core/src/secrets-check.ts` | Canary token rules matter only in the canary detector and the commit check. |
| `git-safety.md` | fileMatch | `packages/core/src/origin.ts`<br>`packages/core/src/repo-config-guard.ts`<br>`packages/cli/src/commands/origin.ts`<br>`packages/core/src/secrets-check.ts`<br>`packages/cli/src/commands/check-staged.ts`<br>`apps/web/src/lib/scan-service.ts` | Running git inside a scanned repository is only done in these files. |
| `kiro-hooks.md` | fileMatch | `.kiro/hooks/**`<br>`.kiro/agents/**`<br>`scripts/kiro-hook.sh`<br>`scripts/hook-*.ts`<br>`packages/cli/src/commands/init.ts`<br>`packages/cli/src/kiro-hook-script.ts`<br>`packages/cli/src/kiro-agent.ts`<br>`packages/core/src/hook-guard.ts` | Hook and agent file formats are only needed when editing hooks, agents and their writers. |
| `repo-input.md` | fileMatch | `packages/shield/src/**`<br>`packages/core/src/allowed-reads.ts`<br>`packages/core/src/on-access.ts`<br>`packages/core/src/liveupdate.ts`<br>`packages/cli/src/commands/lock.ts`<br>`packages/cli/src/commands/update.ts`<br>`packages/cli/src/commands/on-access.ts` | Files shipped with a repository never count as approvals; this matters in the Shield and the allowance code. |
| `untrusted-output.md` | fileMatch | `packages/mcp-server/src/**`<br>`packages/shield/src/byoa.ts`<br>`apps/web/src/app/api/**`<br>`apps/web/src/components/**`<br>`packages/cli/src/commands/**`<br>`packages/core/src/on-access.ts`<br>`packages/core/src/ouija.ts`<br>`packages/core/src/scanner/signature-engine.ts` | How much attacker text may be repeated matters only in code that prints or returns findings. |
| `release.md` | manual | none | Release steps are needed rarely and only when the owner asks for them, with #release. |

## Check it yourself

```sh
git log --oneline --grep "partial implementation by Kiro"
pnpm exec vitest run packages/cli/src/__tests__/kiro-hook.test.ts
pnpm exec vitest run packages/cli/src/__tests__/kiro-config.test.ts packages/cli/src/__tests__/init-kiro.test.ts
pnpm --filter @exorcist-98/cli build && node packages/cli/dist/index.mjs init --kiro /tmp/kiro-demo
```
