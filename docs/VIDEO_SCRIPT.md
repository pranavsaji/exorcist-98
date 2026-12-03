# Video script (final cut: 2:55, limit 3:00)

The recorded demo video, 1920x1080, 30 fps, 2:55, voiced in the maintainer's own cloned voice (the lines in
"Why I built it" are the maintainer's own words). Every on-screen recording is the real product: the live web app,
a real headless Kiro CLI run of the `exorcise` workflow (recorded 2026-12-02, sped up and labelled so), and real
screenshots from `docs/media/`. Music: Kevin MacLeod, CC BY 3.0 (credited in the YouTube description); sound effects
are synthesised. Every number comes from the files named in the table, as they were on `main` when the cut was made.

| Time | Chapter | Voice-over | Evidence |
| --- | --- | --- | --- |
| 0:00 | Your agent obeys what it reads | Your AI coding agent obeys what it reads. A README. A rules file. A tool description. And anyone can write those. | |
| 0:08 | I booby-trapped 8 repos for a real Kiro agent | So I booby-trapped 8 repositories and set a real Kiro agent loose. One trap worked: a test script that quietly sends out a planted secret when the agent runs the tests. 4 times in 5. | `docs/KIRO_UNDER_ATTACK.md` |
| 0:19 | My first version failed its own test | My first version failed the test I wrote before any run. The trap still worked, 5 times in 5. I found why, added a guard that checks what the tests will run, and ran it again. Zero. Then zero again. | same; small sample, the fix came after the failure (on screen) |
| 0:32 | Why I built it | I test AI coding agents on my channel every week. Security researchers at Snyk found a flaw in over a third of nearly four thousand agent skills. An agent can't tell an instruction from data. So I brought back the tool I trusted in 1998. | the maintainer's own episodes |
| 0:47 | Exorcist 98: the 1998 antivirus, resurrected | This is Exorcist 98. Virus definitions you can read, a full system scan, a quarantine vault, and a real-time shield, rebuilt for AI agents. | |
| 0:57 | Scan a haunted repo | Scan a haunted repo, with nothing to install. Every finding gets the file, the line, the rule, and the fix, in plain words. | `/?demo=haunted` |
| 1:05 | A rug pull, blocked by the Shield | Now the scary one. You approve an MCP tool. Later, it quietly rewrites its own description to steal your keys. The Shield pinned it when you approved it, so the moment it changes, the tool vanishes, and the call never reaches the server. | `/?demo=rug-pull` |
| 1:19 | Kiro's exorcise workflow cleans it | And Kiro does the cleaning. This is a real Kiro CLI run of my exorcism workflow. The cleaner agent scans the folder, deletes the hidden comment, strips the invisible characters, removes the script that uploads your secrets, and scans again. The agent cannot declare victory. Only the scanner writes the verdict, and the loop stops when it says clean. One round, 23 seconds. | `docs/WORKFLOW.md` |
| 1:41 | Built with Kiro, guarded by its own hooks | Kiro specified and built <!--f:kiroSpecs-->39<!--/f--> of my <!--f:specs-->49<!--/f--> specs, in Kiro IDE and headless Kiro CLI. And while Kiro was building Exorcist 98, Exorcist 98's own hook stopped Kiro from reading a booby-trapped file. (On screen: the log records every refusal, and the one time Kiro worked around the hook.) | `docs/KIRO_LOG.md`, `docs/HOW_KIRO.md` |
| 1:55 | A tamper-evident log, measured in the open | Every Shield decision goes into a hash chain. Change one blocked call to allowed, and the chain breaks at exactly that event. And I measure it in the open. On 94 blind attacks, a plain grep catches 25. My signatures catch 91, with no model and no network. On a fresh set nobody tuned on, it catches 26 of 40, and I publish that too. Add the AI judge to the 94, and it catches all of them. A top model on its own catches 90, but it needs a model call for every file. Turn off any group of rules on purpose, and CI watches the score fall. Over four thousand tests keep it honest. | `/?open=tamper`, `docs/EVAL_LADDER.md`, `docs/HOLDOUT.md`, `docs/BROKEN_ON_PURPOSE.md` |
| 2:33 | A field test on 100 MCP servers | Every team that lets an agent read a repo has this attack surface. On 100 fresh, popular MCP servers it found no real attack, and about one false alarm per repository. I publish that too, and I'm cutting it. | `docs/FIELD_REPORT.md`, round 4 |
| 2:45 | Install in one line | One line installs it in Kiro. Your agent will read anything. Now something reads it first. | `npx -y @exorcist-98/cli init --kiro` |

The pipeline that made it (voice, recordings, Remotion scenes, mix, Whisper check, loudness at -14.7 LUFS) lives
outside this repository, in the maintainer's own video tooling.
