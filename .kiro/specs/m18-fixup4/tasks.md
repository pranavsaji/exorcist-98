# m18-fixup4: tasks

- [x] Tests first: core and cli `m18-fixup4.test.ts`, seen failing.
- [x] `dev-tools.ts`, `shell-analyze.ts` (FX4-1, FX4-2, FX4-4.1).
- [x] `user-dir-guard.ts`, `user-dir-event.ts` (FX4-3, FX4-4.2 to FX4-4.5).
- [x] Update m18-fixup tests whose old behaviour the brief changes (compose up, terraform plan, kubectl exec). `m18-fixup-hooks.test.ts` could not be read (hook), so its `terraform plan` entry is left.
- [x] KNOWN_LIMITATIONS, REFERENCE, THREATS, CHANGELOG, KIRO_LOG.
- [x] Full suite, typecheck, scans, facts, done marker. Before that, Claude Code changed test FX-4.1 in `packages/cli/src/__tests__/m18-fixup-hooks.test.ts` (`terraform plan` is now blocked by FX4-2, so the test allows `terraform fmt` and expects `plan` to be blocked), because a pre-read hook refused the Kiro agent's read of that file. Done outside Kiro, by Claude Code acting for the maintainer, 2026-11-29: the full suite passed (all tests) and `facts.mjs --check` passed on `feat/m18-int`; no done marker, since the commit records completion.
