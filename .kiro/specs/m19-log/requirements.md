# Requirements Document
## Introduction
Spec m19-log: close the two open items of known limitation S-028. The Shield's event log relies on append-only writes and an exclusive lock file, which network file systems do not guarantee. The switch that turns logging off was read from the Shield's environment, which an MCP config can set. Source: `TASK-m19-log.md` and `TASK-m19-COMMON.md`.
## Glossary
- **State folder**: the folder holding pins, policy, alerts and the event log (`.exorcist` by default).
- **Log folder**: the folder that holds the event log, its lock, its rotation, and the chain's head and genesis files. It is the state folder, unless the state folder is on a network file system (or its kind is unknown), in which case it is a local folder (local mode).
- **Anchor**: the signed head of the log, kept in the user's own config folder. It stays keyed by the state folder.
- **User-level setting**: a value in the user-level policy file (`policy.json` in the user config folder).
- **Criterion ID**: `LG-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (LG-1) A network state folder moves the log to a local folder
**User Story:** As a user whose project sits on a network drive, I want the event log written where append and locking work.
#### Acceptance Criteria
- LG-1.1 `isNetworkFs(dir)` returns true, false or null (unknown). On Linux it compares `statfs(dir).type` with the magic numbers of NFS, SMB, CIFS, SMB2, FUSE, Ceph, 9p, AFS, Coda, NCP and Lustre.
- LG-1.2 On macOS it runs `/bin/df -l <dir>` once, without a shell and with a 2 second timeout. Exit 0 with a data line is local. Exit 0 with only the header, or "No such file system", is not local. Anything else is null.
- LG-1.3 On Windows a UNC path is network. A drive letter is network when `(Get-PSDrive -Name X).DisplayRoot` is not empty. An error gives null.
- LG-1.4 The result is cached per folder for the life of the process.
- LG-1.5 When the state folder is network or unknown, the log folder is `<base>/exorcist-98-<uid>/events-<first 16 hex of sha256(real state folder path)>`, where base is `os.tmpdir()` on macOS, `/var/tmp` on Linux and `%LOCALAPPDATA%` on Windows. It is created with mode 0700.
- LG-1.6 Before any write the folder must be owned by this user and not be a symlink, and must not be writable by others. If a check fails, the log is refused (nothing is written, a problem is reported) and the Shield keeps protecting.
- LG-1.7 The Shield writes `events.location` in the state folder with the log folder's path, and logs one plain line saying where events are written and why.
- LG-1.8 The pointer is never trusted. `exorcist console`, `exorcist verify-log` and the anchor code find the log folder by running the same function again.
- LG-1.9 The anchor stays keyed by the state folder.
- LG-1.10 An unknown result counts as network (fail closed into local mode).
- LG-1.11 With a local state folder nothing changes: the log is in the state folder.
### Requirement 2: (LG-2) The off switch belongs to the person
**User Story:** As a user, I want a repository to be unable to switch my event log off.
#### Acceptance Criteria
- LG-2.1 The user-level policy accepts `"events": "off"` (or `"on"`, the default).
- LG-2.2 A project policy that sets `events` is ignored with a note, signed or not.
- LG-2.3 `EXORCIST_EVENTS=0` does not turn the log off. When set, the Shield writes one event saying the variable was set and ignored and that the user-level setting is the way to turn logging off. The message names `EXORCIST_EVENTS`.
- LG-2.4 When the user-level setting turns logging off, the Shield writes one final chained event saying so, with the time, and then writes nothing more. It also writes the signed anchor field `eventsOffSince`.
- LG-2.5 `verify-log` and `console --verify` report "logging was turned off by your user-level config at <time>" from the anchor field.
- LG-2.6 A wrapped server entry whose `env` sets `EXORCIST_EVENTS=0` still logs.
### Requirement 3: (LG-3) A project cannot move the user folder (review fixes)
**User Story:** As a user, I want my user-level settings to stay mine even when a project's MCP config sets the folder variables.
#### Acceptance Criteria
- LG-3.1 An `EXORCIST_USER_DIR` or `XDG_CONFIG_HOME` folder that is inside the project, inside any git repository, a symlink, owned by someone else or open to others is refused. The Shield then skips the user policy with a note and runs on safe defaults. Tests: RV-3 and RV-5 in `packages/shield/src/__tests__/m19-review.test.ts`.
- LG-3.2 When the shared folder for a moved log already belongs to someone else, the Shield uses `XDG_RUNTIME_DIR` instead. Test: RV-4.
