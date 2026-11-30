# m18-fixup6: design

## A smaller table (dev-tools.ts)

The table now holds docker, podman, nerdctl, the compose forms, kubectl, helm, kind, minikube, terraform, tofu, gh,
brew, apt, apt-get, dpkg, yum, dnf and apk. `aws`, `gcloud`, `az`, `pulumi`, `cdk`, `sam`, `serverless` and `sls` are
removed with their plan code, so they take the unknown-program path and its hint. Within the tools that stay, a form is
removed when it can return secrets, so `docker inspect` and `docker exec`, `helm get`, `gh api`, `kubectl config view`
and a `kubectl get` output other than `wide` or `name` are gone. The kubectl, gh and compose flags that point a request
at another server, host or file are gone too. The gh repository value must be plain OWNER/REPO (a `globalCheck` on the
tool covers a `-R` before the subcommand).

## Run-time words

`devToolPlan` refuses any argument that is dynamic or a glob before it reads the allowlist, so the subcommand, the
second word, positionals and flag values are all covered by one rule. No entry marks a free literal value.
A listed program (`known-programs.json`) is checked first and stays plain.

## `~` expansion

`insideProject` expands `~`, `~/x` and `~+` (the event folder), resolves `..` and compares against the folder.
`~-`, `~user` and `~+` with no folder return inside.

## Environment families

`ENV_FAMILIES` maps a variable-name pattern to the programs that own it. `envAssignRisk` refuses a variable of a family
unless the person listed an owning program in `known-programs.json`, whatever the value. `HELM_PLUGINS` is always
refused. The old value check stays for `GIT_CONFIG*` and the cloud config-file names. `shell-analyze.ts` calls it for
assignments, `export`-style statements and the assignments of an `env`, `sudo` or `doas` prefix.

## Key-folder brackets (user-dir-guard.ts)

`segmentSource` returns null for a bracket whose body holds `[`, a backslash or nothing. The existing fail-closed path
then matches the segment by its literal prefix.

## Test plan

Tests come first in `m18-fixup6.test.ts`, then the code. Older tests whose lenient form this change removes are updated
to the new rule: `m18-fixup.test.ts`, core and cli `m18-fixup4.test.ts`, and `m18-fixup5.test.ts`.
