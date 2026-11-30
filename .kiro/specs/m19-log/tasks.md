# Tasks
- [x] 1. Write `packages/shield/src/__tests__/m19-log.test.ts` (LG-1.x, LG-2.x) and watch it fail.
- [x] 2. `fs-kind.ts` (LG-1.1 to LG-1.4, LG-1.10).
- [x] 3. `log-location.ts` and `EventLog`, `EventTail`, `verifyLogDir`, console model (LG-1.5 to LG-1.9, LG-1.11).
- [x] 4. Policy `events`, anchor `eventsOffSince`, proxy wiring, `verify-log` and `console --verify` notes (LG-2.x).
- [ ] 5. Docs: REFERENCE (event-log and off-switch sections), THREATS, KNOWN_LIMITATIONS S-028, CHANGELOG, KIRO_LOG are done. Open: the older test FX-6.1 in `packages/cli/src/__tests__/m18-fixup-hooks.test.ts` still asserts that the readers say logging was "turned off" when only `EXORCIST_EVENTS=0` is set, the behaviour this brief removes. It must be rewritten to the new rule (the variable is ignored; the "turned off" note comes from the user-level setting through the anchor). An Exorcist 98 hook (EX-065, lines 120 and 125) blocks reading that file until the user runs `exorcist allow-read` on it.
