# Telemetry

`quarry` collects **anonymous** usage data to help us prioritise work:

- command name (e.g. `quarry build`), duration, exit code
- CLI version, OS, CPU architecture
- a random install ID stored in `~/.config/quarry/id`

We do **not** collect file paths, file contents, environment variables, or arguments.

Opt out with any of:
- `quarry telemetry disable`
- `QUARRY_TELEMETRY=0`
- the standard `DO_NOT_TRACK=1`

Events are sent to `https://events.quarry.example.com/v1/batch`. Source: `src/telemetry.ts`.
