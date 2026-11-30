# m18-fixup3: design

- `policy.ts`: `sessionRelease` accepts `notification-code`. `loadPolicy` removes it from the project file before
  merging (signed or not) and adds a note. Only `<user config>/policy.json` can carry it. In the unsigned ranking it
  is the weakest value.
- `os-auth.ts`: `resolveRelease` treats `notification-code` like an absent value: the OS prompt is tried first.
- `notify.ts`: `codeChannelFor` is the one place that decides whether a code may be shown: opt-in, terminal release,
  notifications on, a notifier present, and a platform that can take the text on stdin (macOS).
- `proxy.ts`: `prepareShield` computes the code channel after the release mode is chosen, and logs one of two
  messages. The engine is unchanged: without a code channel it already refuses and shows nothing.
