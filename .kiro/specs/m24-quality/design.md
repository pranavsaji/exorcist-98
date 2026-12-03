# m24-quality: design

## QA-1
`clientKey(headers, env)` in `apps/web/src/lib/limits.ts` picks a list of header names: the override if set,
else Vercel's two, else Fly's one, else none. It takes the first header whose value is a valid address
(`normalizeClient`), otherwise `shared`. Failing closed means a missing platform gives one shared bucket.

## QA-2
The composite action drops the pnpm install and build step. Each step that ran the built file now runs
`npx -y "@exorcist-98/cli@$CLI_VERSION"`, with the version taken from the `version` input through an
environment variable (never interpolated into the script). The inline Node snippet in the lock step is kept,
since it is plain Node on the runner.

## QA-3
Pure move of code out of the engine class and its helpers into modules by responsibility. `engine.ts` keeps
the `ShieldEngine` class and re-exports every previously exported name.
