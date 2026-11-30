# m18-fixup6: tasks

- [x] Tests first: core `m18-fixup6.test.ts`, seen failing.
- [x] `dev-tools.ts`: run-time words, `~` expansion, environment families, cloud CLIs and risky forms removed (FX6-1, 2, 4, 5, 6).
- [x] `shell-analyze.ts`: env prefix check for `env`, `sudo`, `doas`.
- [x] `user-dir-guard.ts`: unreadable brackets fall back to the literal prefix (FX6-3).
- [x] Update older tests whose lenient form this change removes.
- [x] KNOWN_LIMITATIONS, REFERENCE, THREATS, CHANGELOG, KIRO_LOG.
- [x] Full suite, typecheck, scans, facts, done marker.
