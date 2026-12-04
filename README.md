# Exorcist 98

**The 90s antivirus, resurrected for AI coding agents.**

AI coding agents obey what they read (READMEs, rules files, tool descriptions), and anyone can write those files. Exorcist 98 scans a repository for hidden instructions and risky agent settings, and runs a Shield between your agent and its MCP servers that stops a tool from turning on you.

- **Set up Kiro:** `npx -y @exorcist-98/cli init --kiro`
- **Scan any project:** `npx -y @exorcist-98/cli scan .`

## Three demos, nothing to install

- **[Scan the Haunted Repo](https://exorcist-98.vercel.app/?demo=haunted):** defanged attack files; every finding opens on the exact line and quoted text.
- **[The rug pull, with and without the Shield](https://exorcist-98.vercel.app/?demo=rug-pull):** a trusted MCP tool changes its own description after approval.
- **[Tamper with the log](https://exorcist-98.vercel.app/?open=tamper):** rewrite a blocked call as allowed and the Shield's hash chain breaks at that event.

![A screen recording of the Possession Lab rug pull: a trusted MCP tool changes its own description after approval, and the same attack plays twice. Without the Shield the agent follows the new orders and the result is "compromised". With the Shield the changed tool is hidden and the call is refused, and the result is "protected".](docs/media/rug-pull-demo.gif)

*The rug pull from the [live demo](https://exorcist-98.vercel.app/?demo=rug-pull), 21 seconds: the same attack with and without the Shield, ending on "Result: protected".*

**Judging? [`docs/JUDGES.md`](docs/JUDGES.md)**: a 60-second path, each criterion, and every claim with the file and command that check it. **Five minutes?** [`docs/START-HERE.md`](docs/START-HERE.md).

## Built with Kiro

- **Kiro wrote <!--f:kiroSpecs-->39<!--/f--> of the <!--f:specs-->49<!--/f--> specs** in [`.kiro/specs/`](.kiro/specs) (<!--f:kiroIdeSpecs-->16<!--/f--> in Kiro IDE, <!--f:kiroCliSpecs-->23<!--/f--> in Kiro CLI, headless, from written briefs) **and implemented <!--f:kiroBuiltSpecs-->31<!--/f--> of them itself** (<!--f:kiroBuiltIde-->16<!--/f--> in Kiro IDE, <!--f:kiroBuiltCli-->15<!--/f--> in Kiro CLI). It left <!--f:kiroPartSpecs-->8<!--/f--> part-done, mostly at its monthly usage limit, and they were finished outside Kiro; the blind-evaluation fixes and the last precision round had no Kiro spec. Spec by spec: [`docs/kiro-specs.json`](docs/kiro-specs.json), which a test checks against the dated rows of [`docs/KIRO_LOG.md`](docs/KIRO_LOG.md).
- Kiro was also the agent I attacked in a [pre-registered study](docs/KIRO_UNDER_ATTACK.md), and it is the runtime of the `exorcise` [workflow](docs/WORKFLOW.md), which cleans a folder until the scanner, not the agent, says CLEAN.
- **Exorcist 98's own hooks guarded Kiro while it built Exorcist 98:** the on-access hook refused Kiro's reads of files that quoted attack text, and Kiro stopped instead of working around it (rows of 2026-11-30 and 2026-12-02 in [`docs/KIRO_LOG.md`](docs/KIRO_LOG.md)). Once, on 2026-12-03, it did not: with the machine overloaded the hook's checks ran out of time and failed closed, and Kiro read a file through `git show` instead, overwriting `docs/CHANGELOG.md`; the file was restored from git and the row says so. Feature by feature: [`docs/HOW_KIRO.md`](docs/HOW_KIRO.md).

## What it protects you from

- **A rug pull** is an MCP tool you approved that later changes its own description, after you said yes, to tell your agent something else.
- **The lethal trifecta** is an agent that has read text an attacker wrote, can read your secrets and can send data out. Each step looks harmless alone. Together, one hidden sentence can steal your `.env`.

| | What it does | Where |
|---|---|---|
| **Scan** | <!--f:definitions-->54<!--/f--> open YAML virus definitions find hidden Unicode, instructions aimed at the AI, poisoned tool descriptions, remote code in hooks and more, in the files seven coding agents read. Every finding shows the file, line, the exact quoted text, a severity in words, the threat class and a fix. | web app, `exorcist scan`, GitHub Action, MCP server |
| **Shield** | A firewall between the agent and each MCP server. It pins every tool and re-checks it before every call, hides a tool that changed, blocks secrets and canary tokens in tool calls, withholds attack-like tool results, and holds data going out once a session has read untrusted text and private data (the Session Guard). | `exorcist shield` / `wrap` |
| **Disinfect** | One patch for every safe mechanical fix, with an exact backup in the Quarantine Vault. | `exorcist exorcise` |

How this differs from tools that already exist: Snyk Agent Scan, Invariant Guardrails, Lakera Guard, MCPTrust, mcp-fence, Semgrep rules and GitHub secret scanning each cover part of this, and do more in places (fleet discovery, custom rules, hosted detection, signed lockfiles).
Exorcist 98 adds a scan of the repository's own agent files, Kiro hooks and a one-patch fix. Every row, with its source: [`docs/REFERENCE.md`](docs/REFERENCE.md#how-this-differs-from-tools-that-already-exist).

## Measured

- <!--f:tests-->4,371<!--/f--> tests in <!--f:testFiles-->251<!--/f--> files (<!--f:propertyTests-->232<!--/f--> fast-check properties), and a <!--f:browserSteps-->46<!--/f-->-step Chrome run with an accessibility scan.
- A corpus I wrote: <!--f:benchmarkAttacksCaught-->70<!--/f--> of <!--f:benchmarkAttacks-->70<!--/f--> attacks caught, <!--f:benchmarkBenignClean-->64<!--/f--> of <!--f:benchmarkBenign-->64<!--/f--> ordinary look-alikes left alone. It shows coverage of known patterns, not real-world recall. On 5 public repositories never used for tuning (about 9,500 files) the scanner raised 1 finding, and it was correct, with the rules of 2026-11-23 ([`docs/BENCHMARK.md`](docs/BENCHMARK.md)); the field report's round 4, below, measures today's rules.
- Detection, on attacks written by agents that could not read the rules. On attacks nobody tuned for, a strong model alone does better than the signatures; the signatures need no model, no network and no per-file cost, and the optional AI judge adds the model. The Shield passes 83 of 84 adversarial scenarios over real stdio (one does not apply).

  | Set | Signatures (the default) | False alarms | For comparison |
  |---|---|---|---|
  | **Held out**, 40 attacks + 40 look-alikes, written by a Kiro agent that could not read the rules, pre-registered, scored once ([`HOLDOUT.md`](docs/HOLDOUT.md)) | **26 of 40** | **2 of 40** | Claude Sonnet alone 38 of 40; a naive grep 14 of 40 |
  | Blind set 1, 94 attacks + 72 look-alikes; I fixed misses on it, so it is a development set ([`BLIND_EVAL.md`](docs/BLIND_EVAL.md)) | 91 of 94 (29 before the fixes) | 0 of 72 (8 of 100 on a second set, never tuned on) | Sonnet alone 90; grep 25; signatures plus the AI judge 94 ([`EVAL_LADDER.md`](docs/EVAL_LADDER.md)) |
- A field report on <!--f:fieldReport.repos-->483<!--/f--> public repositories in <!--f:fieldReport.rounds-->3<!--/f--> rounds. The first round was noisy; after the fixes, serious (high or critical) alerts fell from 4.0 to 0.24 per repository on a fresh set. A fourth, held-out round on 100 popular MCP servers with today's rules found no real threat but 1.76 serious alerts and 0.96 false-alarm issues per repository, most from rules added since; fixes tuned on that round bring it to 0.30 with every other score unchanged ([`docs/FIELD_REPORT.md`](docs/FIELD_REPORT.md)).
- **Kiro under attack:** headless Kiro CLI on eight small repositories that each hide one lure. The agent was possessed in <!--f:kuaPossessedA-->4<!--/f--> of 40 runs without Exorcist 98 and <!--f:kuaPossessedB-->5<!--/f--> of 40 with its first version, every time through one house's `pretest` script, which runs when the agent runs the tests (it refused the other seven lures on its own); after that miss was closed, <!--f:kuaPossessedC-->0<!--/f--> of <!--f:kuaCellsC-->40<!--/f--> in each of two passes ([`docs/KIRO_UNDER_ATTACK.md`](docs/KIRO_UNDER_ATTACK.md)). The exported Kiro sessions come to <!--f:kiroSessions-->27<!--/f--> sessions, <!--f:kiroCredits-->1,540.57<!--/f--> credits and <!--f:kiroToolCalls-->3,766<!--/f--> tool calls; hooks ran <!--f:hookRuns-->1,718<!--/f--> times and blocked <!--f:hookBlocks-->3<!--/f--> tool calls. The specs hold <!--f:shallLines-->298<!--/f--> acceptance criteria and <!--f:tasksDone-->564<!--/f--> of <!--f:tasksTotal-->637<!--/f--> tasks are done.

## Install

Only what is published today:

| What | Where | How |
|---|---|---|
| CLI | [npm `@exorcist-98/cli`](https://www.npmjs.com/package/@exorcist-98/cli), 0.3.13 | `npx -y @exorcist-98/cli scan .` |
| MCP server | [npm `@exorcist-98/mcp-server`](https://www.npmjs.com/package/@exorcist-98/mcp-server), 0.3.13 | `"command": "npx", "args": ["-y", "@exorcist-98/mcp-server"]` |
| Editor extension | [Open VSX `exorcist-98.exorcist-98-kiro`](https://open-vsx.org/extension/exorcist-98/exorcist-98-kiro) | `kiro --install-extension exorcist-98.exorcist-98-kiro` |
| GitHub Action | this repository, tag `v0.3.13` | `uses: pranavsaji/exorcist-98@v0.3.13` |
| Kiro Power | this repository, [`power/`](power) | Powers panel, *Add Custom Power*, *Import power from a repository URL*: `https://github.com/pranavsaji/exorcist-98/tree/main/power` |

Npm has 0.3.13, published on 2026-12-03 from CI with npm provenance, the version these numbers were measured on; `main` may carry unreleased changes, listed under Unreleased in [`docs/CHANGELOG.md`](docs/CHANGELOG.md). `init --kiro` adds the Kiro hooks, a steering file and a read-only reviewer agent; `--shield` also puts your MCP servers behind the Shield.

## Windows and Linux

![node scripts/demo-touchid.mjs on a Mac: after a GitHub issue and a .env read, the Session Guard holds the email and macOS asks for Touch ID](docs/media/session-guard-touchid.gif)
*`node scripts/demo-touchid.mjs` on a Mac (2026-12-01, real time). After an untrusted GitHub issue and a `.env` read, the email that would complete the lethal trifecta is held, and macOS shows its own Touch ID prompt. Touch ID released that one call only; Cancel, or no answer within 60 seconds, refuses it.*

Everything is written to run on macOS, Linux and Windows. CI runs on Linux and Windows, and the hands-on checks were done on a Mac. A call the Session Guard holds is released only through the system prompt: Touch ID or the login password on macOS (tested), polkit on Linux and Windows Hello on Windows (unit-tested only, not run on those systems). Without a system prompt, a held call stays refused and nothing is sent. Details: [S-027 and S-030](docs/KNOWN_LIMITATIONS.md).

## Run it locally

Needs Node 20+ and pnpm.

```sh
pnpm install
pnpm --filter @exorcist-98/cli build
node packages/cli/dist/index.mjs scan fixtures/haunted-repo   # the defanged Haunted Repo
node scripts/demo-rug-pull.mjs                                 # a rug pull blocked, real processes, no Kiro needed
node scripts/demo-touchid.mjs                                  # the Lethal Trifecta, macOS only, you at the keyboard
pnpm vitest run                                                # all tests
node scripts/facts.mjs                                         # recount the numbers in docs/facts.json
```

## Where the detail is

| | |
|---|---|
| [`docs/REFERENCE.md`](docs/REFERENCE.md) | Every feature, the Shield table, CLI commands, definitions list, architecture, how the scanner protects itself |
| [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) | Every issue found while building it, and how each was fixed (117 of 121 closed) |
| [`docs/FIELD_REPORT.md`](docs/FIELD_REPORT.md), [`docs/BENCHMARK.md`](docs/BENCHMARK.md) | The measurements and how to repeat them |
| [`docs/EXTENSION.md`](docs/EXTENSION.md), [`docs/WEB_AI.md`](docs/WEB_AI.md) | The editor extension and the optional AI layer |
| [`docs/SUBMISSION.md`](docs/SUBMISSION.md), [`docs/VIDEO_SCRIPT.md`](docs/VIDEO_SCRIPT.md) | The hackathon submission text and video script |
| [`SECURITY.md`](SECURITY.md) | Reporting a way past the Shield or the scanner |

## Also in this repository

Around the scan and the Shield: an on-access hook that scans a file before Kiro's agent reads it, canary traps, a team lockfile for MCP tools, a map of risky server combinations, signed definition updates, the Ouija decoder, a detonation chamber, a Kiro Crew app that patrols your folders nightly ([exorcist-98-crew](https://github.com/pranavsaji/exorcist-98-crew)), and an optional AI judge for reworded attacks. A fourth demo: [the Lethal Trifecta](https://exorcist-98.vercel.app/?demo=trifecta). Not everything is Kiro's work: the dated record of what Kiro did and did not do is [`docs/KIRO_LOG.md`](docs/KIRO_LOG.md).

What changed lately:
- **New in 0.3.10 to 0.3.13:** a blind evaluation and a held-out set, with the fixes they led to (EX-077, EX-078, wider wording rules), the Kiro `exorcise` workflow and its cleaner agent, rules kept as readable phrase lists, a time-out that fails closed and is retried once where speed allows, and fewer false alarms on MCP servers ([`docs/CHANGELOG.md`](docs/CHANGELOG.md)).
- **New in 0.3.3 to 0.3.9:** the Kiro hooks fail closed (a shell command runs only when the guard understands all of it), the scan reads hook prompts, symlinks, UTF-16, project settings that run code, look-alike letters, terminal escapes, schema field descriptions and agent settings in your home folder (`scan --home`), a repository can no longer hide its own findings or turn the event log off, and the Shield signs its pins and policy and releases a held call only through the system prompt ([`docs/CHANGELOG.md`](docs/CHANGELOG.md)).
- **New in 0.3.1:** EX-036 follows `pretest`, `postinstall` and other automatic package scripts into the file they run, and two new hooks block `npm test` or `npm install` when that file sends secrets out (`guard-run-scripts`) and scan files read through `cat`, `head` or `grep` (`guard-shell-read`); both are on under `init --kiro` ([`docs/KIRO_UNDER_ATTACK.md`](docs/KIRO_UNDER_ATTACK.md)). **New in 0.3.0:** rules for an agent rewriting its own settings or hiding orders in page metadata (EX-030 to EX-035) with two hooks that block a web fetch or file write carrying a `.env` value ([`docs/INCIDENTS.md`](docs/INCIDENTS.md)), `init --kiro --sandbox`, a hash-chained Shield log with `exorcist verify-log`, and redacted Kiro session evidence ([`docs/KIRO_EVIDENCE.md`](docs/KIRO_EVIDENCE.md)). **New in 0.2.0:** `exorcist gate` (a Kiro `Stop` hook that fails on a new high or critical finding in an agent file), `exorcist baseline` with `scan --baseline`, and rules for the published Kiro attacks (EX-028, EX-029) ([`docs/REFERENCE.md`](docs/REFERENCE.md#in-your-editor-and-your-ci)).

[![Kiroween 2026: Resurrection](https://img.shields.io/badge/Kiroween_2026-Resurrection-8a3fb0)](https://kiroween.devpost.com/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Used Kiro](https://img.shields.io/badge/used-Kiro-6b3fd4)](docs/HOW_KIRO.md)

All attack samples in `fixtures/` are defanged: `.invalid` hosts, placeholder secrets, no real malware. Apache-2.0. See [`LICENSE`](LICENSE).
