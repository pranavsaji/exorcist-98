# Implementation Plan: m18-hooks

## Overview

Parser, analyser, the guards on top, the init matcher, then docs.

## Tasks

- [x] 1. Tests first: `packages/cli/src/__tests__/m18-hooks.test.ts`, one or more per HK-n
- [x] 2. Parser and analyser (HK-0, HK-1, HK-2)
  - [x] 2.1 `shell-parse.ts`, `shell-analyze.ts`, `shell-words.ts` on top of them
  - [x] 2.2 `pm-commands.ts` (HK-2.4, HK-3, HK-4)
- [x] 3. Script following (HK-5): `source-analysis.ts`, `lifecycle-scripts.ts`, `run-scripts-guard.ts`
- [x] 4. Shell reads (HK-7) and search tools (HK-8), roles (HK-9): `shell-read-guard.ts`, `fs-expand.ts`, `on-access.ts`
- [x] 5. Env writes (HK-10, HK-11), env values (HK-13): `env-write-guard.ts`, `gitignore.ts`, `env-values.ts`
- [x] 6. Fetches (HK-12, L-058): `web-fetch-guard.ts`, `guard-web-fetch.ts`
- [x] 7. Commit guard (HK-14): `hook-guard.ts`, `scripts/kiro-hook.sh`
- [x] 8. MCP write guard (L-055, L-056): `mcp-write-guard.ts`
- [x] 9. `init --kiro` matchers (HK-8, HK-11, HK-12)
- [x] 10. Docs: THREATS, REFERENCE, KNOWN_LIMITATIONS, CHANGELOG, KIRO_LOG; checks
