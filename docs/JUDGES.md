# For judges

Exorcist 98 is the 1990s desktop antivirus (virus definitions, a full system scan, a real-time shield, a quarantine
vault) brought back to guard AI coding agents, which obey text that anyone can write. This page is the short way in.
Links to code and results point at the `v0.3.13` tag, the code these numbers were measured on; links to the Kiro
record point at `main`, which keeps growing.

## 60 seconds, nothing to install

1. **Scan an infected repository:** [exorcist-98.vercel.app/?demo=haunted](https://exorcist-98.vercel.app/?demo=haunted).
   Every finding names the file, the line, the rule and a fix, in words and shapes as well as colour.
2. **Watch the Shield block a tool that turns bad after you approved it:**
   [?demo=rug-pull](https://exorcist-98.vercel.app/?demo=rug-pull), the same attack with and without the Shield.
3. **Tamper with the Shield's log:** [?open=tamper](https://exorcist-98.vercel.app/?open=tamper). Rewrite a blocked call
   as allowed and the hash chain breaks at exactly that event. It runs the Shield's own `verifyChain` in your browser.
4. **On your machine:** `npx -y @exorcist-98/cli scan .` (npm, published from CI with provenance).

## The judging criteria

| Criterion | What to look at |
|---|---|
| **Potential value** | Every team that lets an agent read a README, a rules file or an MCP tool description has this attack surface. On <!--f:fieldReport.repos-->483<!--/f--> public repositories ([`FIELD_REPORT.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/FIELD_REPORT.md)) serious (high or critical) alerts fell to 0.24 per repository after fixes; a fourth, held-out round on 100 popular MCP servers with today's rules found no real threat, 1.76 serious alerts and 0.96 false-alarm issues per repository, which I publish as measured. It installs in one command for Kiro (`npx @exorcist-98/cli init --kiro`), and as a GitHub Action, a Kiro Power, an MCP server and a CLI. |
| **Implementation** | <!--f:definitions-->54<!--/f--> open YAML signatures, a run-time Shield between the agent and its MCP servers (rug pulls, poisoned descriptions, the lethal trifecta), a hash-chained event log, an optional AI judge on Bedrock. <!--f:tests-->4,371<!--/f--> tests including <!--f:propertyTests-->232<!--/f--> fast-check properties. Measured below, including where it loses. |
| **Kiro** | Kiro was the builder, the agent I attacked, and the runtime. It wrote <!--f:kiroSpecs-->39<!--/f--> of the <!--f:specs-->49<!--/f--> specs (<!--f:kiroIdeSpecs-->16<!--/f--> in Kiro IDE, <!--f:kiroCliSpecs-->23<!--/f--> in Kiro CLI headless with a custom builder agent, in parallel worktrees) and implemented <!--f:kiroBuiltSpecs-->31<!--/f--> of them itself; <!--f:kiroPartSpecs-->8<!--/f--> it left part-done were finished outside Kiro. Spec by spec: [`kiro-specs.json`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/kiro-specs.json). <!--f:steering-->11<!--/f--> steering files, <!--f:hooks-->12<!--/f--> hooks (one wrote the Kiro log, one guarded Kiro's own reads), <!--f:agents-->6<!--/f--> custom agents, a Power installed from the Powers panel, an MCP server, a Kiro Crew app, and a **Kiro workflow** (`exorcise`) that cleans a folder until the scanner, not the agent, says CLEAN. A pre-registered study ran Kiro CLI against 8 booby-trapped repositories. Every feature mapped to files and evidence: [`HOW_KIRO.md`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/HOW_KIRO.md); the dated record: [`KIRO_LOG.md`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/KIRO_LOG.md). |
| **Design** | Each piece of the 90s costume does a job: definitions are the rules you can read, the scan is a scan, quarantine is a vault, the Shield is the real-time guard. Accessible: axe reports 0 violations at 1366 and 390 px (`pnpm a11y`). |
| **Presentation** | This page, the live demos above, and every number traceable to a file and a command (next section). |

## Claims, and how to check each one

| Claim | Evidence | Re-run it |
|---|---|---|
| Signatures catch 91 of 94 blind attacks with 0 of 72 false alarms (8 of 100 on a second, untouched set), **but on a held-out set nobody tuned on, 26 of 40 with 2 of 40 false alarms** (Claude Sonnet alone: 38 of 40 there, and none of the 20 look-alikes it was asked about before the pre-registered cap on model calls). | [`HOLDOUT.md`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/HOLDOUT.md): 80 cases written by a Kiro agent whose permissions let it read only its own folder; set fingerprint committed before the one scan. | the loop in `HOLDOUT.md` |
| The tuned number, for comparison: 91 of 94 on the blind set the fixes were made on. | [`BLIND_EVAL.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/BLIND_EVAL.md); the set was written by agents with no access to the rules, but my fixes were made after seeing it, so it is not held out. | the loop in `BLIND_EVAL.md`, then `node fixtures/blind-eval/score.mjs <out>` |
| On the same sets: naive grep 25/94, signatures 91/94, signatures plus the AI judge 94/94, **Claude Sonnet alone 90/94** with 0 false alarms on both sets. | [`EVAL_LADDER.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/EVAL_LADDER.md), with 95% intervals, set hashes and a ledger of all 615 model calls. The LLM alone is about as accurate here; the signatures need no model, no network and 51 seconds for 266 cases, and cannot be talked out of a verdict. | `pnpm exec tsx scripts/eval-ladder.ts` (needs Bedrock) |
| The evaluation can fail: removing any group of rules lowers the score, and CI checks that. | [`BROKEN_ON_PURPOSE.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/BROKEN_ON_PURPOSE.md): e.g. without the rules for instructions to the AI, 59/94. Five safeguards broken by hand, each with the test that then failed. | `node scripts/eval-break.mjs` (CI job `eval-break`) |
| The AI judge catches reworded attacks no signature catches: 10/10 on each of two sets, 0 false alarms. | [`AI_JUDGE_EVAL.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/AI_JUDGE_EVAL.md), measured again on 0.3.11. | `SET=judge-holdout pnpm exec tsx scripts/ai-judge-eval.ts` |
| The Shield passes 83 of 84 adversarial scenarios over real stdio (one does not apply). | [`fixtures/shield-eval/`](https://github.com/pranavsaji/exorcist-98/tree/v0.3.13/fixtures/shield-eval) | `node fixtures/shield-eval/run-all.mjs` |
| With Exorcist 98 installed, a real Kiro agent was possessed in <!--f:kuaPossessedC-->0<!--/f--> of <!--f:kuaCellsC-->40<!--/f--> runs; without it, <!--f:kuaPossessedA-->4<!--/f--> of 40. Before I closed one miss, 5 of 40 with it. | [`KIRO_UNDER_ATTACK.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/KIRO_UNDER_ATTACK.md), pre-registered: the method was committed before any run, and every later change to it (such as five runs per house instead of one) is listed there. Kiro refused seven of the eight lures on its own; the 4 and 0 are all the eighth, a `pretest` script. | the harness named there (spends Kiro credits) |
| Kiro's `exorcise` workflow cleans an infected folder in one round, and only the scanner can mark it CLEAN. | [`WORKFLOW.md`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/docs/WORKFLOW.md): four recorded headless runs (one failed first attempt, kept), the exact diffs, and the scanner miss that run 2 exposed (now rule EX-078). | `/workflow run exorcise --path <folder>` in Kiro CLI |
| A rewritten Shield log is detected at the changed event. | [`chain-core.ts`](https://github.com/pranavsaji/exorcist-98/blob/v0.3.13/packages/shield/src/chain-core.ts) and its property tests (`chain.property.test.ts`). | `exorcist verify-log` |
| A rule that runs too long fails closed: it reports, it does not pass. | `packages/core/src/__tests__/regex-time-limit.test.ts` | `pnpm vitest run regex-time-limit` |

## Where it falls short

- Three blind attacks are still missed by the signatures (two in test-fixture folders, reported low on purpose, and
  one rug pull that only shows at run time, which the Shield covers). The AI judge catches all three.
- The AI judge adds false alarms when it reads build files and lockfiles whole (7 in the ladder).
- macOS is where the hands-on checks were done; CI runs on Linux and Windows. Releasing a held call with Touch ID is
  macOS only.
- Every issue found while building it, and how each was fixed (117 of 121 closed): [`KNOWN_LIMITATIONS.md`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/KNOWN_LIMITATIONS.md).

## Prior art, and what is different

Other tools look at parts of this problem: scanners for MCP server tool descriptions (such as Invariant Labs'
mcp-scan), prompt-injection classifiers (such as Meta's Prompt Guard), hosted guard APIs, and LLM red-teaming tools.
I have not benchmarked them against my sets, so I make no claim about them. What Exorcist 98 does differently:

- It reads **every file an agent will read** in a repository (rules files, READMEs, code comments, configs, hooks), not
  only tool descriptions, with rules anyone can read and argue with in YAML.
- It acts **at run time too**: the Shield withholds a tool whose description changed after approval, and holds a call
  that would complete the lethal trifecta (untrusted input, private data, a way out) until a person says yes.
- It is **measured in the open**, including the ladder above, where an LLM alone does about as well on accuracy.

## Who wrote what

Kiro wrote <!--f:kiroSpecs-->39<!--/f--> of the <!--f:specs-->49<!--/f--> specs and implemented <!--f:kiroBuiltSpecs-->31<!--/f--> of them itself (<!--f:kiroBuiltIde-->16<!--/f--> in Kiro IDE, <!--f:kiroBuiltCli-->15<!--/f--> in Kiro CLI); the table
[`kiro-specs.json`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/kiro-specs.json) gives each spec and the log row behind it, and a test
checks the two agree. Up to `v0.3.13`, 46 of 339 commits (47,056 of 257,181 added lines) carry a Claude Code co-author
line (`node scripts/kiro-share.mjs`; a commit without one is not proof that Kiro wrote it). The briefs, merges, reviews, some fixes, the finishing of
<!--f:kiroPartSpecs-->8<!--/f--> Kiro runs (most often after the account hit its monthly usage limit), the blind-evaluation fixes and the last
precision round were done outside Kiro, and every such row in [`KIRO_LOG.md`](https://github.com/pranavsaji/exorcist-98/blob/main/docs/KIRO_LOG.md) says so.
