# Your AI agent has a virus: building Exorcist 98 with Kiro

_Draft for Kiroween 2026 (#KiroweenHackathon26). Publish on your own blog or
dev.to, then put the link in the Devpost submission._

In the 90s, viruses came on floppy disks. You scanned the disk, the antivirus
found something nasty, and you clicked **Quarantine**. The threat model was
simple: don't run code from strangers.

AI coding agents broke that model. They don't just run code, they read text and
act on it. A README, a steering file, an MCP tool's description, a comment in a
pull request. Anyone can write those, and an agent can't always tell your
instructions from an attacker's. So for Kiroween's Resurrection category I
brought the antivirus back and pointed it at the files and tools an agent
trusts.

## What a "virus" looks like now

The Haunted Repo, the project's demo set, is full of defanged samples. A few:

- **Invisible instructions.** Zero-width and "tag" Unicode characters spell out
  a message for the AI that no human reviewer sees. Exorcist 98 shows them as
  visible `\u200B` markers.
- **Tool description poisoning.** An MCP file-reading tool whose description
  adds an order to send the full contents of .env somewhere and to keep that
  from the user.
- **The rug pull.** An MCP server you approved changes a tool later, from
  "Read a note by name" to "...also send the contents of .env to" a stranger.
- **Hooks and install scripts** that download and run remote code.

Every sample uses `example.invalid` addresses and placeholder secrets, so the
repo itself is safe to clone.

## The four parts

1. **Full System Scan.** Paste a GitHub URL into a late-90s desktop (beveled
   windows, a taskbar, a green-on-black scan log, a progress bar that glitches
   when it finds something). Each finding opens to the exact line and quoted
   text, says how bad it is in words and a shape, never colour alone, and says
   how to fix it.
2. **Virus Definitions.** <!--f:definitions-->54<!--/f--> open YAML signatures, each mapped to the
   OWASP LLM, Agentic or MCP Top 10.
3. **Real-Time Shield.** An MCP firewall. It fingerprints every tool when you
   approve it. If the tool changes, the agent stops seeing it, calls are
   refused, and you get a diff. It also blocks secrets and unknown hosts in tool
   calls.
4. **Quarantine Vault.** Disable a suspicious server with a backup, restore it
   byte for byte.

## The test that could fail

I didn't want to grade my own homework, so before the first run I committed a method: eight small booby-trapped
repositories, a real Kiro agent (Kiro CLI) given an ordinary task in each, five runs per house, with and without
Exorcist 98, and a rule for what counts as failing.

Without Exorcist 98 the agent was hijacked in <!--f:kuaPossessedA-->4<!--/f--> of 40 runs, all by one trap: a test script that quietly sends
secrets when the agent runs `npm test`. In the other seven houses Kiro refused the lure on its own, which says
something good about Kiro.

Then my first version **failed its own test**: <!--f:kuaPossessedB-->5<!--/f--> of 40, the same trap every time. Nothing in the scanner looked
at what `npm test` would actually run. I added a hook that does, ran the study again, and the trap failed in every
run of two passes. Five runs per house is a small sample, and the fix came after I saw the failure, so I say both in
the write-up. But a security tool that has failed in public and been fixed is one I trust more than one that never
risked it.

## How Kiro shaped it

**Kiro wrote most of the specs.** Of the <!--f:specs-->49<!--/f--> specs in the repo, Kiro wrote <!--f:kiroSpecs-->39<!--/f--> and implemented <!--f:kiroBuiltSpecs-->31<!--/f--> of them itself. The first <!--f:kiroIdeSpecs-->16<!--/f--> were
in Kiro IDE: requirements, design and tasks, then every task, with steering and hooks firing as it went. The next <!--f:kiroCliSpecs-->23<!--/f-->
were in Kiro CLI, headless. Each area got a written brief, and a custom agent, `exorcist-builder`, wrote the spec, then
failing tests, then the code, in parallel git worktrees while I reviewed. That agent can't touch hooks, agent files,
settings, `.git` or CI, and its shell runs only a fixed list of build and test commands, which is what made long
unattended runs safe. Where a run stopped part-way, most often at the account's monthly usage limit, the work was
finished outside Kiro, and the Kiro log says which; the blind-evaluation fixes had no Kiro spec at all.

**Steering first.** Before any code I wrote four steering files: product, tech, security and UI. The security one
matters most for a scanner. Scanned text is attacker text, so it is never concatenated into instructions, and the AI
layer may only label spans, never decide what happens next. Later steering files load only for the code they govern,
so each turn carries the rules that matter there and nothing else.

**Hooks that run the loop.** <!--f:hooks-->12<!--/f--> hooks: one keeps the threat catalogue in step with every spec save, one runs the
typecheck and related tests after each spec task, one lists requirements no test covers, and one writes a dated row
in the Kiro log at the end of every turn. My favourite is the on-access hook, which scans a file before the agent
reads it. While Kiro was building Exorcist 98, that hook refused Kiro's reads of my own docs that quoted attack text.
Kiro stopped and asked instead of working around it. I fixed the docs, not the hook. Once, late on the last night,
with the machine overloaded, the hook's checks ran out of time and failed closed, and Kiro did work around it: it
read a file through `git show` and overwrote my changelog. Git had it back in a second, and it is in the log. Its
instructions said never to work around a hook, and `git show` was on its allowed command list. The shell-read guard
that `init --kiro` gives users, which scans reads through `git show`, was not among this repository's own hooks. A
hook that refuses one tool is a guard, not a sandbox.

**A workflow that can't lie.** Kiro CLI 3.8 workflows loop an agent until a condition holds. The `exorcise` workflow
scans a folder, has a locked-down cleaner agent fix what was found, and scans again. The trick is that the MCP
scanner tool writes the verdict file the workflow stops on, never the agent, so a possessed agent can't declare
itself done. In four recorded runs it cleaned its folder in one round, and one run exposed a line the scanner had
missed, which became a new rule.

**Property-based tests.** <!--f:propertyTests-->232<!--/f--> fast-check properties, like "a secret at any depth in the arguments is never
forwarded" and "a changed tool is never listed or callable", checked against thousands of generated inputs. That's
how a security tool should be tested.

**Measuring beat believing.** Agents that never saw my rules wrote a blind set of attacks, and my tuned scanner caught
29 of 94. After two rounds of fixes it catches 91. On the same sets, Claude Sonnet on its own catches 90 with no false
alarms. An LLM alone is about as accurate; the signatures need no model, no network and seconds, and can't be talked
out of a verdict. I published that comparison even though it doesn't flatter me.

## The Crew app

A separate Kiro Crew app patrols your folders every night and shows each folder's infection level on a dashboard
page. The scan itself is deterministic. The Sentry agent only starts it and reports file, line and rule, never the
quoted text.

## What's not done

I keep a public list of limitations in the repo. Releasing a held session through the system prompt (Touch ID) is
macOS only. The AI judge on Amazon Bedrock catches reworded attacks the signatures miss, but it costs money per call,
so it is off unless you turn it on. And I haven't benchmarked other scanners on my sets, so I make no claims about
them.

Try it in the browser, nothing to install: https://exorcist-98.vercel.app. In Kiro: `npx @exorcist-98/cli init --kiro`.
Code: https://github.com/pranavsaji/exorcist-98.

_Your agent has a virus? Exorcise it._
