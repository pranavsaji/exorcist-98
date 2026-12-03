# m24-wfretry: Design

## Problem analysis

The workflow failed on cold start because:

1. `npx @exorcist-98/mcp-server` hadn't been cached yet
2. The cleaner agent started while npm was still downloading the package
3. The agent found `scan_repo` unavailable and reported an error
4. The workflow step ended with error status
5. The workflow marked as "failed" instead of continuing or pausing

This is a **workflow-level failure**, not a scanner failure. The scanner was fine; it just hadn't arrived yet.

## Solution: Three defenses

### 1. Agent retry logic (WR-1)

**Where:** In `CLEANER_PROMPT` and `EXORCISE_STEP_PROMPT` in `packages/cli/src/kiro-workflow.ts`

**What changes:**
- Add instruction: "If scan_repo is unavailable or errors, wait and try it again (up to three attempts)."
- Add instruction: "If still unavailable after three attempts, do not edit anything, and end the step normally with the line `STATUS: SCANNER UNAVAILABLE`."
- Clarify: Never treat unavailability as CLEAN. Only the scan result counts.

**Why three attempts:** Gives enough time for npx to cache a ~100KB package (typically 5-10 seconds on a typical connection). One second between attempts is reasonable.

**Why output SCANNER UNAVAILABLE:** This signals to observers (and future monitoring) that the step didn't scan. The workflow continues because:
- No verdict file is written (the scanner never ran successfully)
- The `stopCondition` checks for `.exorcist/verdict/{{path}}/verdict.json` with status CLEAN
- Without the verdict file, the condition is false, so another round runs
- By round 2, the package is cached, the scanner works, and the workflow proceeds normally
- After 5 rounds without CLEAN, the workflow pauses for a person (existing design)

**Safety:** This can't hide a real CLEAN verdict as INFECTED, because:
- The cleaner explicitly says "SCANNER UNAVAILABLE" (not "CLEAN" or "INFECTED")
- It doesn't write a verdict file
- It doesn't edit any files when the scanner is unavailable

### 2. MCP server --version flag (WR-2)

**Where:** `packages/mcp-server/src/index.ts`

**Implementation:**
```typescript
// Before await server.connect(...)
if (process.argv.includes('--version')) {
  console.log(VERSION);
  process.exit(0);
}
```

**Why before connect:** 
- `server.connect(new StdioServerTransport())` starts reading stdin
- We want to print and exit without starting the transport
- This avoids hanging if no MCP client is connected

**Output format:** Just the version string, like `0.3.12`, same as most CLI tools

### 3. Cache warm-up instructions (WR-3, WR-4)

**In init command (`packages/cli/src/commands/init.ts`):**

Add one line to the `--kiro` summary output:
```
To cache the MCP server before the first workflow run:
  npx -y @exorcist-98/mcp-server@0.3.12 --version
```

This goes near the "Next:" section at the end, before the npx note if `isDefaultBin`.

**In demo script (`scripts/demo-workflow.sh`):**

Add a "Cache the MCP server" step before the workflow run:
```bash
header "Cache the MCP server (avoids cold-start failure)"
step npx -y @exorcist-98/mcp-server@0.3.12 --version
```

Place it after the init step, before "Run the exorcise workflow".

**Version extraction:** Parse `DEFAULT_MCP_BIN` to get the version. It's currently `npx -y @exorcist-98/mcp-server@0.3.12`. Extract the version after the `@` at the end.

## Alternative designs considered

**Retry in the workflow step itself:** Kiro workflows don't have built-in retry logic per step. The agent prompt is the right place.

**Longer timeout before first call:** Doesn't help - the agent calls the tool as soon as it can. The download happens in parallel, not before the agent starts.

**Pre-cache in init:** Requires network access during init, and init is about writing files, not installing packages. Better to document the separate warm-up step.

**Fail open (treat unavailable as CLEAN):** Dangerous. An attack could make the scanner unavailable (kill the process, block the network) and get through.

**Fail closed (block the workflow):** Too strict for a transient issue. Retry with eventual pause (after 5 rounds) is the right balance.

## Testing strategy

**WR-1 (prompts contain retry rules):**
- Read `CLEANER_PROMPT` and `EXORCISE_STEP_PROMPT` as strings
- Assert they contain "unavailable" or "errors"
- Assert they contain "three attempts" or "3"
- Assert they contain "SCANNER UNAVAILABLE"
- Assert they say not to treat unavailability as CLEAN

**WR-2 (--version works):**
- Spawn the MCP server with `--version`
- Assert exit code 0
- Assert output contains the VERSION string
- Assert it completes in <2 seconds (doesn't hang reading stdin)

**WR-3 (init prints warm-up):**
- Run `initCommand` with `--kiro` in a mock
- Assert output contains "npx -y @exorcist-98/mcp-server"
- Assert output contains "--version"
- Assert the version matches `DEFAULT_MCP_BIN`

**WR-4 (demo script shows warm-up):**
- Run `demo-workflow.sh --dry-run` and capture output
- Assert it lists the warm-up command before the workflow run
- Assert the command is `npx -y @exorcist-98/mcp-server@<version> --version`

## Edge cases

**What if npx itself is not cached?** The warm-up will cache it too. That's fine.

**What if there's no network?** The warm-up fails, the user sees the error, and they know not to run the workflow yet. Better than a mysterious workflow failure.

**What if the scanner is unavailable for another reason (bug, permissions)?** After 5 rounds, the workflow pauses for a person. The agent's output will say "SCANNER UNAVAILABLE" in every round, making the problem obvious.

**What if the agent ignores the retry instruction?** The workflow will pause after 5 rounds. This is a best-effort improvement, not a guarantee. The workflow's existing pause-on-max-iterations is the ultimate safety net.

## Files changed

- `packages/cli/src/kiro-workflow.ts` - add retry logic to prompts
- `packages/mcp-server/src/index.ts` - add --version flag
- `packages/cli/src/commands/init.ts` - print warm-up instruction
- `scripts/demo-workflow.sh` - run warm-up before workflow
- `packages/cli/src/__tests__/m24-wfretry.test.ts` - all tests (new file)
- `.kiro/agents/exorcist-cleaner.json` - regenerated after changes (committed file)
- `.kiro/workflows/exorcise.workflow.json` - unchanged (workflow structure stays the same)

## Documentation updates

- `docs/WORKFLOW.md` - add "First run" section about cold-cache and warm-up
- `docs/KNOWN_LIMITATIONS.md` - mark the cold-start row as Fixed (m24-wfretry)
- `docs/CHANGELOG.md` - add entry under "Unreleased" or a new version section
- `docs/KIRO_LOG.md` - add row: Kiro CLI, headless, exorcist-builder, specified and implemented m24-wfretry
