# m18-fixup3: tasks

- [x] Tests first in `packages/shield/src/__tests__/m18-fixup3.test.ts` (FX3-1.1 to FX3-1.6).
- [x] `policy.ts`, `os-auth.ts`, `notify.ts`, `proxy.ts` changes.
- [x] Update the one m18-fixup test whose old default was the gap (FX-2.2).
- [x] KNOWN_LIMITATIONS rows, REFERENCE, CHANGELOG, KIRO_LOG.
- [ ] Update `packages/cli/src/__tests__/cli.test.ts` line 807 (old default `no out-of-band way`): blocked, a pre-read hook refused the file.
- [ ] Full suite green, `node scripts/facts.mjs --run-tests --docs`, `--check`, done marker.
