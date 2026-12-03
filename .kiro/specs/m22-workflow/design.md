# Design
## Verdict file (WF-1)
`writeVerdict(root, input)` in `packages/mcp-server/src/verdict.ts` is a small function. It `lstat`s `<root>/.exorcist`: a symlink or a non-folder is refused; a missing folder is made (mode 0700). It then opens `verdict.json` with `O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW` and writes the JSON. It returns a problem in words, or null. `buildVerdict` is pure: findings in, verdict out. `scanRepoTool` calls both after a successful scan and appends one line when the write failed. The package version comes from `Ctx.version` (set by `index.ts`).
## Agent (WF-2)
`.kiro/agents/exorcist-cleaner.json`, in the format of the other agents. Kiro permission rules cannot name the workflow's target folder, because the agent file is static. The agent file therefore allows writes everywhere except the listed protected paths, and the prompt and the workflow confine it to the target. `docs/WORKFLOW.md` says so. `packages/cli/src/kiro-workflow.ts` holds the agent and workflow as data for `init`, and a test keeps them equal to the committed files.
## Workflow (WF-3)
A JSON file as the brief describes. The stop condition reads the verdict file the tool wrote.
## Init (WF-4)
`init.ts` adds two planned files when the agent is installed, through the existing keep-or-force path.
## Demo (WF-5)
Three infected files under `fixtures/workflow-demo/`. The explanation is in `docs/WORKFLOW.md`.
