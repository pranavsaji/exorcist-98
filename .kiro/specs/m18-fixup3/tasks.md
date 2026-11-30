# m18-fixup3: tasks

- [x] Tests first in `packages/shield/src/__tests__/m18-fixup3.test.ts` (FX3-1.1 to FX3-1.6).
- [x] `policy.ts`, `os-auth.ts`, `notify.ts`, `proxy.ts` changes.
- [x] Update the one m18-fixup test whose old default was the gap (FX-2.2).
- [x] KNOWN_LIMITATIONS rows, REFERENCE, CHANGELOG, KIRO_LOG.
- [x] Update `packages/cli/src/__tests__/cli.test.ts` line 807 (old default `no out-of-band way`). Done outside Kiro, by Claude Code acting for the maintainer (commit 6894656), because a pre-read hook refused the Kiro agent's read of the file.
- [x] Full suite green, `node scripts/facts.mjs --run-tests --docs`, `--check`, done marker. Done outside Kiro, by Claude Code acting for the maintainer, 2026-11-29: the full suite passed (all tests) and `facts.mjs --check` passed on `feat/m18-int`; no done marker, since the commit records completion.
