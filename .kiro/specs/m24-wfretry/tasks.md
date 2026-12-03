# m24-wfretry: Tasks

## Specification
- [x] Write requirements.md
- [x] Write design.md
- [x] Write tasks.md

## Implementation

### Core changes
- [x] WR-2: Add --version flag to MCP server (`packages/mcp-server/src/index.ts`)
- [x] WR-1: Update CLEANER_PROMPT in `packages/cli/src/kiro-workflow.ts`
- [x] WR-1: Update EXORCISE_STEP_PROMPT in `packages/cli/src/kiro-workflow.ts`
- [x] WR-3: Update initCommand to print warm-up instruction (`packages/cli/src/commands/init.ts`)
- [x] WR-4: Update demo-workflow.sh to run warm-up before workflow

### Tests
- [x] WR-5: Create `packages/cli/src/__tests__/m24-wfretry.test.ts`
- [x] WR-2: Test --version flag works (exits 0, prints version, doesn't hang)
- [x] WR-1: Test prompts contain retry instructions
- [x] WR-1: Test prompts contain "SCANNER UNAVAILABLE" output rule
- [x] WR-1: Test prompts say not to treat unavailability as CLEAN
- [x] WR-3: Test init output contains warm-up command
- [x] WR-4: Test demo script dry-run shows warm-up before workflow
- [x] Run single test file and verify all tests pass

### Verification
- [ ] Build: `pnpm build`
- [ ] Typecheck: `pnpm -r typecheck`
- [ ] Full test suite passes
- [ ] Scan specs: `node packages/cli/dist/index.mjs scan .kiro/specs` → CLEAN
- [ ] Scan docs: `node packages/cli/dist/index.mjs scan docs` → CLEAN

### Documentation
- [ ] Update `docs/WORKFLOW.md` - add "First run" section
- [ ] Update `docs/KNOWN_LIMITATIONS.md` - mark cold-start issue as Fixed (m24-wfretry)
- [ ] Update `docs/CHANGELOG.md` - add m24-wfretry entry
- [ ] Update `docs/KIRO_LOG.md` - add row for this work
- [ ] Update facts if test count changed: `node scripts/facts.mjs --docs`

### Finish
- [ ] Note in final reply: `.kiro/agents/exorcist-cleaner.json` must be regenerated
- [ ] Create done marker: `docs/kiro-briefs/.m24-wfretry-done`
