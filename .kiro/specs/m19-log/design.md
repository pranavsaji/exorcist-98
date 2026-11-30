# Design
## Modules
- `packages/shield/src/fs-kind.ts`: `isNetworkFs(dir, deps?)`, `parseDfLocal`, `isUncPath`, `NETWORK_FS_MAGIC`, `clearFsKindCache`. Every external call (statfs, df, powershell) is injectable.
- `packages/shield/src/log-location.ts`: `resolveLogLocation(stateDir, deps?)` returns `{ ok, dir, moved, reason }` or an error. `writeLocationPointer` writes `events.location`. `setLogLocationDeps` is a test hook shared by the readers.
- `events.ts`: `EventLog` resolves the log folder once. Lock, rotation, chain files and the log file live in the log folder. The anchor is written for the state folder. `writeFinalOff` writes the last event and the anchor field. `EventTail` and `verifyLogDir` resolve the folder the same way.
- `anchor.ts`: the anchor gains an optional `eventsOffSince`. It is part of the signed text only when present, so older anchors still verify. An existing field is carried over when the anchor is rewritten.
- `policy.ts`: `events: 'on' | 'off'`, user-level only. A project value is dropped with a note.
- `proxy.ts`: the Shield ignores `EXORCIST_EVENTS`, reads `policy.events`, and writes the notice events.
## Why the log folder is derived, not read
`events.location` is a file in a folder that may be shared or hostile. A reader that followed it could be pointed at a forged log. Readers recompute the folder from the state folder's real path, so the pointer is only a note for a person.
## Errors
Nothing throws across the module boundary. A refused folder gives a typed error; `EventLog` records it as `problem` and writes nothing.
