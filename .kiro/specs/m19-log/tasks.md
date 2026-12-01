# Tasks
- [x] 1. Write `packages/shield/src/__tests__/m19-log.test.ts` (LG-1.x, LG-2.x) and watch it fail.
- [x] 2. `fs-kind.ts` (LG-1.1 to LG-1.4, LG-1.10).
- [x] 3. `log-location.ts` and `EventLog`, `EventTail`, `verifyLogDir`, console model (LG-1.5 to LG-1.9, LG-1.11).
- [x] 4. Policy `events`, anchor `eventsOffSince`, proxy wiring, `verify-log` and `console --verify` notes (LG-2.x).
- [x] 5. Docs: REFERENCE (event-log and off-switch sections), THREATS, KNOWN_LIMITATIONS S-028, CHANGELOG, KIRO_LOG are done. FX-6.1 in `packages/cli/src/__tests__/m18-fixup-hooks.test.ts` was rewritten to the new rule by Claude Code for the maintainer (the hook blocked Kiro from reading that file).
- [x] 6. Review fixes (LG-3.1, LG-3.2): user folder override refused when unsafe, shared log folder falls back to XDG_RUNTIME_DIR. Made by Claude Code after the security reviews; tests RV-3, RV-4, RV-5 in `packages/shield/src/__tests__/m19-review.test.ts`.
