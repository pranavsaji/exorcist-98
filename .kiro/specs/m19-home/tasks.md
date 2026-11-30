# m19-home: tasks

- [x] Tests first: core and CLI `m19-home.test.ts`, seen failing.
- [x] `info` severity in types, schemas, reporters, gate, scan, web and the VS Code extension; EX-035 at info (HM-1).
- [x] `home-settings.ts` analysers and the CLI reader `home.ts`, `scan --home` (HM-2, HM-3).
- [x] Help, REFERENCE, THREATS, KNOWN_LIMITATIONS L-059, CHANGELOG, KIRO_LOG (HM-4).
- [ ] Full suite, typecheck, scans, facts, done marker. Blocked: `pnpm -r typecheck` fails in
      `packages/shield/src/__tests__/byoa.test.ts` line 180 (its severity table needs `info: 4`), a file an
      Exorcist 98 pre-read hook will not let the agent open.
