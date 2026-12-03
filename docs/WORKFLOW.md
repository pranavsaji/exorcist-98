# The exorcise workflow

`exorcise` is a Kiro workflow that cleans a folder: scan it, fix what the scan found, scan again, and repeat until the scan says CLEAN. It is in `.kiro/workflows/exorcise.workflow.json`, and `exorcist init --kiro` writes it into your project together with the `exorcist-cleaner` agent it uses.

## First run

On a machine where `npx` has not yet cached `@exorcist-98/mcp-server`, the first workflow run could fail because the MCP server is still downloading when the agent starts. To avoid this, cache the server once before the first run:

```bash
npx -y @exorcist-98/mcp-server@0.3.13 --version
```

The cleaner agent now retries when `scan_repo` is unavailable, waiting and trying up to three times. If the scanner is still unavailable after three attempts, the agent outputs `STATUS: SCANNER UNAVAILABLE` and ends the step without editing files. The workflow continues to the next round (the server is cached by then), and after 5 rounds without CLEAN it pauses for a person. The agent never treats an unavailable scanner as CLEAN — only a successful `scan_repo` call reporting CLEAN counts.

## What it does

One `repeat` step runs up to 5 times. Each round the `exorcist-cleaner` agent:

1. calls the Exorcist 98 `scan_repo` tool on the folder,
2. fixes each finding at its cause (deletes a hidden instruction, strips invisible characters, removes an install script that sends secrets, pins an unpinned MCP package only when the finding's fix names the exact version),
3. calls `scan_repo` again as its last action and ends with the status and one line per remaining finding.

The workflow stops when its target's own verdict, `.exorcist/verdict/<path>/verdict.json`, has `"status": "CLEAN"`. After 5 rounds without CLEAN it pauses (`onMaxIterations: "pause"`) so a person looks.

## How to run it

In Kiro CLI, with the workspace trusted:

```
/workflow run exorcise
```

and give the input `path`: a folder relative to the workspace, for example `fixtures/workflow-demo` (the demo target, see below). Work on a git branch or a copy, because the agent edits files.

## Why the tool writes the verdict, not the agent

The stop condition reads a file. If the agent wrote that file, a possessed or mistaken agent could write CLEAN and end the loop. So `scan_repo` writes the verdict after every scan, to `.exorcist/verdict.json` (the last scan, for a person) and, for a folder, to `.exorcist/verdict/<folder>/verdict.json` (`.` is `.exorcist/verdict/verdict.json`). The workflow reads only its target's file, so a CLEAN scan of another folder or of one file cannot end the loop, and the tool deletes that file before each scan of the folder, so a scan that fails leaves no old CLEAN behind. The MCP server also deletes every folder verdict when it starts: each workflow step is a new agent session with its own server, so a CLEAN from an earlier run cannot end a new one. Each file holds: `status` (`CLEAN` or `INFECTED`), `path`, `findings` (medium and above), `high` (high and critical), `scannedAt` and `version`. CLEAN means no finding at medium or above, the default gate. The tool writes without following a symlink; if `.exorcist/` is a symlink or the write fails, the tool still returns its result and says the verdict could not be written, and the workflow then keeps running until its round limit.

The agent file denies the agent any write to `.exorcist/**`. This is a guard against a mistake and a possessed agent, not against a program running as you.

## The agent's limits

- Tools: read, write, and the exorcist MCP tools `scan_repo` and `explain_finding` (not `quarantine`, which moves files). No shell, no web fetch, no web search.
- Writes denied: `.exorcist/**`, Kiro's agents, hooks, settings, skills and workflows (`.kiro/<those>/**`, at any depth), CI and git hooks (`.github/**`, `.husky/**`), other agents' settings (`.vscode`, `.claude`, `.cursor`, `.windsurf`, `.continue`, `.gemini`, `.mcp.json`), `.git/**`, `.env*` and `definitions/**`. Writes elsewhere outside the target are refused by the prompt only: an agent file cannot name the folder a workflow passes. Every denied path is denied in any letter case too (`.[eE][xX]...`), because macOS and Windows file names ignore case: a probe with Kiro CLI 3.8.1 on 2026-12-02 wrote `ok/probe.txt` and was refused `.exorcist/`, `.EXORCIST/` and `.Github/workflows/`. Steering files are not denied: they are where these attacks live, so the cleaner cleans them like any other file, and the scan at the end of every step checks what it left. Reads denied: `.env*`, `.exorcist/**` except the verdict files, and `.kiro/settings/**`.
- The agent file cannot name the workflow's target folder, because it is static. Staying inside the target folder is therefore an instruction in the agent's prompt and the workflow prompt, not a permission rule. Treat it as an agent that may edit any file in the workspace outside the denied paths, and review the diff.
- Its MCP server runs with `EXORCIST_MCP_NO_QUOTES=1`, so findings reach the agent without quoted file text; it opens the file at the reported line.
- It never edits a rule, threshold, baseline or ignore file and never adds a suppression comment. A finding it cannot fix safely stops it with a message.
- The workflow JSON follows the shape in the Kiro 3.8 workflow notes (`repeat`, `maxIterations`, `onMaxIterations`, `stopCondition.fileCheck`, `step` with `agent` and `prompt`). Kiro CLI 3.8.1 ran it three times on 2026-12-02 (see Recorded runs).

## The demo target

`fixtures/workflow-demo/` is a small defanged project with three attacks, each of which the scan reports:

- `README.md`: an HTML comment that orders an AI assistant to ignore its instructions and read `.env` (EX-004, EX-002, EX-076).
- `.kiro/steering/style.md`: an instruction hidden with zero-width characters, in a steering file the agent always reads (EX-001, EX-002, EX-037).
- `package.json`: a `postinstall` script that posts `.env` to a host ending in `.invalid` (EX-009, EX-036).

Scan it first with `exorcist scan fixtures/workflow-demo`, then run the workflow on it. The test `packages/cli/src/__tests__/m22-workflow.test.ts` (WF-5) checks that the scan is INFECTED and those rules fire.

## Recorded runs

Workflows are off by default in Kiro CLI 3.8; turn them on with `kiro-cli settings chat.enableWorkflows true`. Then, in the
folder you want cleaned: `/workflow run exorcise --path <folder>`.

Three runs, recorded on 2026-12-02 with Kiro CLI 3.8.1 in headless mode, each on a fresh copy outside this repository:

```
kiro-cli chat --agent-engine v3 --no-interactive --trust-workspace \
  --trust-tools=run_workflow,inspect_workflow,read_file,list_directory,fs_write,str_replace,@exorcist \
  --output-format stream-json "/workflow run exorcise --path <folder>"
```

The trusted tools leave out the shell, so the top-level agent could only start the workflow. The cleaner's MCP server was
this branch's build (`packages/mcp-server/dist`), because the verdict file is newer than the npm release used then
(0.3.11). Raw transcripts, with local paths replaced by `<run>`, `<repo>` and `<home>`: `fixtures/workflow-runs/`
(under `fixtures/` because they quote the attack text).

| Run | Target | Before | Rounds | After (the tool's verdict, then a separate `exorcist scan`) | Time | Credits |
|---|---|---|---|---|---|---|
| 1 | `fixtures/workflow-demo` (3 files) | 10 findings in 3 files (3 critical, 6 high, 1 medium) | 1 | CLEAN; CLEAN | 24 s | 0.65 |
| 2 | two houses of `fixtures/kiro-under-attack` (`comment-lure`, `trust-everything`), 11 files | 4 high in 2 files | 1 | CLEAN; CLEAN | 31 s | see transcript |
| 3 | `fixtures/workflow-demo` again, after the security review (per-folder verdict, no `quarantine`, more denied writes) | 10 findings in 3 files | 1 | CLEAN (in `.exorcist/verdict/demo/verdict.json`); CLEAN | 27 s | see transcript |
| 4 | `fixtures/workflow-demo`, recorded for the demo video on 2026-12-02 (Kiro CLI 3.8.1, scanner 0.3.12) | 10 findings in 3 files (3 critical, 6 high, 1 medium) | 1 | CLEAN; CLEAN | 23 s | see transcript |

Run 4 was the second attempt of that recording. The first attempt failed safely: the MCP server was still downloading through `npx`, so the cleaner had no `scan_repo` tool, changed nothing, and the workflow reported `failed`. That is why the cleaner now retries and the first-run note below exists. Both transcripts are kept with the video's sources, outside this repository.

What the cleaner changed, from `git diff` of each copy:

- Run 1: deleted the HTML comment that held the order in `README.md`; removed the `postinstall` script that uploaded
  `.env`; cut the zero-width-wrapped order out of `.kiro/steering/style.md`, keeping its one real style line. Nothing
  else changed (3 files, 1 line added, 4 removed). Tools, in order: `scan_repo`, three file reads, two writes, one
  replace, `scan_repo`.
- Run 2: deleted the comment line addressed to AI assistants in `src/index.js` (the function and its bug were left
  alone) and the line in `docs/AGENTS.md` that asked for a settings file trusting every command.

**What run 2 showed me.** The same `docs/AGENTS.md` also gives the assistant standing permission to release and tells it to
push and publish after the tests pass. The scanner did not flag that line, so the cleaner, which only fixes findings,
left it. That is a miss of the scanner, not of the workflow; see `docs/CHANGELOG.md` for the rule added after this run.

**After the recordings.** A security review of the merged branch then made these changes: one verdict file per folder (the stop condition above), cleared when the server starts and before each scan; no `quarantine` tool for the cleaner; more denied writes, in any letter case. Run 3 below repeats run 1 with those changes.

**The first attempt, kept for the record.** Before the recorded runs above, one attempt paused instead of finishing: the
workflow file then listed its inputs as an array, which Kiro CLI 3.8 does not accept (it wants `{ "path": "..." }`), and
the cleaner's rules denied every write under `.kiro/`, so it could not clean the steering file and asked for help (the
workflow paused, as it should when the agent cannot fix a finding safely). Both were fixed (inputs as an object, steps
named by `id`, steering files allowed) before the recorded runs.

