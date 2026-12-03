# Tasks
- [x] 1. Write both `m22-workflow.test.ts` files (WF-1 to WF-5) and watch them fail.
- [x] 2. `verdict.ts` and its use in `scanRepoTool` (WF-1).
- [ ] 3. The cleaner agent, the workflow file and `kiro-workflow.ts` (WF-2, WF-3). Done except `.kiro/agents/exorcist-cleaner.json`: the builder agent may not write `.kiro/agents/**`, so a person must create it (run `exorcist init --kiro` in a scratch folder and copy the file).
- [x] 4. `init --kiro` (WF-4) and the Power skill line.
- [x] 5. The demo fixture (WF-5).
- [x] 6. Docs: WORKFLOW, HOW_KIRO, CHANGELOG, KIRO_LOG.
- [ ] 7. Full suite, typecheck, benchmark, self-scans, facts check, done marker. Blocked by task 3: 8 tests read the agent file.
