# m18-fixup7: design

## Last-wins flags

`tableOutputOnly` looks at every option named `-o` or `--output`, strips one leading `=` from an attached value, and
accepts only `wide` or `name`. In `route`, the inner command of `docker run|create` is built from the last
`--entrypoint`, which is the one the tool honours.

## Family unlock

`envAssignRisk` takes an optional `prog`, the program of the command being run. With a program, a family is unlocked
only when that program owns the family and is listed. With none (an `export` or a bare assignment), any listed owner
unlocks it, and the later run of a table tool checks the exported value again with its own name.
`devToolPlan` now checks the environment before the listed-program shortcut. After an unlock, `unlockedValueRisk`
applies the value check: path-valued names (config, file, folder, home, plugin, certificate) are refused inside the
project, endpoint names are refused when they name a path inside the project, and any value built at run time is
refused. `shell-analyze.ts` passes the program name for prefix assignments and for `env`, `sudo` and `doas` prefixes.

## Test plan

Tests first in `m18-fixup7.test.ts`, seen failing, then the code.
