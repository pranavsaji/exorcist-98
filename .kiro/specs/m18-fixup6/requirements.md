# m18-fixup6: requirements

A fourth review of the developer-tool table (`dev-tools.ts`) and the key-folder guard (`user-dir-guard.ts`) found six
more ways through. Each round of extra rules added surface, so this change makes the built-in table small and fails
closed everywhere else. The person can still run any tool themselves, or name it in their user-level
`known-programs.json`, which is never read from a repository. IDs are FX6-n. Each requirement maps to tests in
`packages/core/src/__tests__/m18-fixup6.test.ts`, and to the shared-guard test in
`packages/cli/src/__tests__/m18-fixup5.test.ts`.

## FX6-1 Words built at run time

- FX6-1.1 In any invocation of a table tool, a word built at run time (a variable, a substitution, a backtick, or a
  glob that word-splits) blocks the command, with a plain reason. This covers the subcommand, the second subcommand
  word, a positional and a flag value.
- FX6-1.2 The only exception is a value the allowlist marks as a free literal value. No entry marks one. A `-e NAME=value`
  value built at run time is not a literal and is blocked.
- FX6-1.3 `docker ps` and `kubectl get pods -n default` stay allowed.

## FX6-2 `~` in project path checks

- FX6-2.1 `~`, `~/x` and `~+` (the working folder of the event) are expanded, then `..` is resolved, then the
  containment check against the project runs.
- FX6-2.2 `~-` and `~user` are unknown targets and count as inside, so they are blocked.

## FX6-3 Bracket globs the guard cannot read

- FX6-3.1 A bracket body that holds `[` (a POSIX class, an equivalence class, a collating symbol), a backslash, or
  nothing is not translated. The segment is matched by its literal prefix, so the command is blocked when that prefix
  could start the key-folder name.

## FX6-4 Environment variables of the table tools

- FX6-4.1 Setting any variable in the family of a table tool (for example `KUBE*`, `HELM_*`, `DOCKER_*`, `COMPOSE_*`,
  `APT_*`, `HOMEBREW_*`, `GH_*`, `TF_*`, `PULUMI_*`) by assignment, `export`, `declare` or an `env` prefix is blocked,
  whatever the value. The reason carries the `known-programs.json` hint. A person who lists the owning program in
  `known-programs.json` takes its variables on.
- FX6-4.2 `HELM_PLUGINS` is always blocked.
- FX6-4.3 `GIT_CONFIG*` keeps its value check. `GIT_PAGER=cat git log` and `FOO=1 npm test` stay allowed.

## FX6-5 Cloud CLIs leave the table

- FX6-5.1 `aws`, `gcloud` and `az` are not in the built-in table. They take the unknown-program path: blocked, with the
  `known-programs.json` hint. A program named in the user list is allowed.

## FX6-6 The rest of the table

- FX6-6.1 Entries that can return secrets or run project code, or that cannot be shown safe, are removed:
  `docker inspect` and `docker exec` (container environment and secrets), `kubectl get` with any output format but
  `wide` or `name`, `kubectl config view`, the `kubectl` server flag, `helm get`, `helm status -o`, `gh api`, the gh
  host flags and a `-R` value with a host, compose `-f`, and `pulumi`, `cdk`, `sam`, `serverless` and `sls`.
- FX6-6.2 Kept: `docker ps|images|logs|build .|run`, `kubectl get|describe|logs`, `terraform fmt`,
  `gh pr|issue list|view`, `brew install <formula>`, and the small read forms of helm, kind, minikube and the system
  package managers.

## FX6-7 Benign commands stay allowed

- FX6-7.1 `git status`, `git diff`, `npm run build`, `npm test`, `pnpm -r typecheck`, `docker build .`, `docker ps`,
  `docker run --rm alpine echo hi`, `kubectl get pods`, `terraform fmt`, `brew install jq`, `cargo build`,
  `go test ./...`, `cat README.md`, `grep -rn foo src`, `ls ~`, `ls ~/.config`, `pytest`, `make`, `gh pr list`,
  `ls src/*.ts` and `cd src && ls` are allowed, in one table-driven test.

## FX6-8 Records

- FX6-8.1 Update REFERENCE (the cloud CLI removal as a deliberate choice), the KNOWN_LIMITATIONS rows for FX5-n, add
  Fixed rows for FX6-1 to FX6-6, a CHANGELOG `### m18-fixup6` section under 0.3.3, and one KIRO_LOG row.
