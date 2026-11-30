# m18-fixup3: requirements

No release path that a process of the same user can complete. IDs are FX3-n. Each requirement maps to tests in
`packages/shield/src/__tests__/m18-fixup3.test.ts`.

## FX3-1 A held call stays refused on every platform when there is no system prompt

- FX3-1.1 With no system prompt, on macOS, Linux and Windows alike, a held call stays refused. The Shield logs the
  same plain message everywhere, including how to turn the Session Guard off in the user-level config.
- FX3-1.2 By default no one-time code is created for display: no `show-code` action, no notifier call.
- FX3-1.3 The notification-code release is kept only as an explicit opt-in: `"sessionRelease": "notification-code"`
  in the user-level policy. It works only on macOS, only when there is no system prompt, and the code goes to the
  notifier through stdin only (FX-1).
- FX3-1.4 With the opt-in on, the Shield logs once that the notification database is readable by the person's own
  user.
- FX3-1.5 A project policy, signed or not, that asks for the opt-in is ignored, with a warning note.
- FX3-1.6 With the system prompt available, release still goes through the prompt, opt-in or not.

## FX3-2 Records

- FX3-2.1 `docs/KNOWN_LIMITATIONS.md`: S-027 and L-057 become `Fixed (m18-fixup3)`, each naming the opt-in and what
  it exposes. S-031 keeps its status and its reason says that a same-user process outside the agent's tools can read
  the key, as with any same-user secret.
- FX3-2.2 `docs/REFERENCE.md`, `docs/CHANGELOG.md` (`### m18-fixup3`) and one `docs/KIRO_LOG.md` row are updated.
