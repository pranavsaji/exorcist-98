# m24-wfretry: Requirements

## Problem

A recorded run on 2026-12-02 (Kiro CLI 3.8.1) started the exorcise workflow on a machine where `npx` had not yet cached `@exorcist-98/mcp-server`. The cleaner's MCP server was still being fetched when the agent began, the agent reported that `scan_repo` was unavailable, and the step ended as an error, so the whole workflow ended "failed" instead of pausing for a person. A second run with the package cached was CLEAN in 23 seconds.

## WR-1: Cleaner retries when scanner unavailable

**Requirement:** The cleaner agent prompt and workflow step prompt instruct the agent: if `scan_repo` is unavailable or errors, wait and try it again (up to three attempts in the step). If it is still unavailable after three attempts, do not edit anything, and end the step normally with the line `STATUS: SCANNER UNAVAILABLE`.

**Rationale:** When the scanner is unavailable, the verdict file is not written. The workflow's `repeat` with `stopCondition` checking `.exorcist/verdict/{{path}}/verdict.json` for status CLEAN will run another round. After 5 rounds without CLEAN, the workflow pauses for a person, as designed. This prevents treating a missing scanner as CLEAN and failing the workflow on cold start.

**Success criteria:**
- Both `CLEANER_PROMPT` and `EXORCISE_STEP_PROMPT` contain the retry instruction
- The instructions specify up to three attempts
- The instructions specify outputting `STATUS: SCANNER UNAVAILABLE` when unavailable
- The instructions say not to treat unavailability as CLEAN

## WR-2: MCP server supports --version flag

**Requirement:** The MCP server (`packages/mcp-server/src/index.ts`) accepts a `--version` flag that prints the version and exits with code 0 without reading stdin or starting the server.

**Rationale:** Allows warming up the npx cache before the first workflow run, without starting an actual MCP server session that would wait on stdin.

**Success criteria:**
- `npx @exorcist-98/mcp-server --version` prints the version
- It exits with code 0
- It does not read stdin or start the MCP transport

## WR-3: Init prints cache warm-up command

**Requirement:** `exorcist init --kiro` prints one line after writing the workflow explaining how to cache the MCP server once before the first run.

**Rationale:** Users need to know about the warm-up step to avoid cold-start failures.

**Success criteria:**
- After installing agents/workflow, init prints a line about caching the server
- The line shows the exact command to run: `npx -y @exorcist-98/mcp-server@<version> --version`
- The command uses the correct package name and version from `DEFAULT_MCP_BIN`

## WR-4: Demo workflow runs warm-up

**Requirement:** `scripts/demo-workflow.sh` runs the cache warm-up command before starting the workflow, and shows it in `--dry-run`.

**Rationale:** The demo should demonstrate best practices and not fail on cold start.

**Success criteria:**
- The script runs `npx -y @exorcist-98/mcp-server@<version> --version` before the workflow
- The warm-up appears in `--dry-run` output
- The warm-up uses the correct package/version matching what init installs

## WR-5: Tests verify all requirements

**Requirement:** Test file `packages/cli/src/__tests__/m24-wfretry.test.ts` verifies every requirement.

**Success criteria:**
- WR-1: Generated prompts contain retry and `SCANNER UNAVAILABLE` rules
- WR-2: Server's `--version` flag works (exits 0, prints version, doesn't hang)
- WR-3: Init output includes warm-up instruction
- WR-4: Demo script dry-run lists warm-up before workflow
