# m18-fixup5: design

## Allowlist engine (dev-tools.ts)

Each tool has a table that maps a subcommand (one or two words, such as `image ls` or `config view`) to an entry:
the flags that take a value, the boolean flags, and an optional check of the positional words. One parser reads the
words after the subcommand. A flag outside the entry, or outside the small set of flags every subcommand of the tool
shares, blocks the command. Flags before the subcommand are read against the tool's global flags, so a value is never
mistaken for the subcommand (this includes the repository and hostname flags of gh).

- docker, podman and nerdctl: the table in FX5-1.2. `run`, `create` and `exec` stop flag parsing at the image or
  container word and return the inner command as `follow`. The caller follows it strictly (no lenient mode).
- kubectl, helm: tables as in FX5-1.3 and FX5-1.4. A kubeconfig flag is refused in any position.
- terraform, tofu: `fmt` (with a few flags and project-only paths), `version`, help. `providers lock` and `show` are
  refused: both start provider programs that sit in the project.
- aws, gcloud, az: a verb check (describe, list, get, show) plus a few named forms. Flag names are matched by shape,
  because the services have thousands of parameters. Flags that read a file or send a body, and values that start with
  `file://`, `fileb://` or a URL scheme, are refused. A denied word anywhere before the verb (ssh, ssm, cloud-shell, and
  so on) is refused.
- gh: a noun and a read verb, `auth status`, and `api` with a GET method and no field or input flag.
- brew and the system package managers: a subcommand list and a plain-name check of every positional word.
- kind and minikube: a short list of read subcommands. A tool with no table entry is not plain.

The user-level `known-programs.json` still makes a tool plain. A repository can never add to it.

## Environment (shell-analyze.ts)

`resolveCommands` keeps a running environment. A statement that is only assignments, and `export`, `declare`,
`typeset`, `readonly` and `local` words with `NAME=value`, add to it. In agent mode each assignment, prefix or
statement, goes through `envAssignRisk` (dev-tools.ts). That function blocks the names in FX5-2.2 when the value is
inside the project or built at run time. The analysis options gain a `cwd`; `decideRunScripts` passes the event folder.
The project-path helpers take that folder and no longer read the process folder.

## Key-folder globs (user-dir-guard.ts)

`keyPathReach` first expands braces over the whole path (a group may contain a slash), resolves each alternative and
matches it. A segment is matched two ways: exactly when it has no glob character; and as a translated pattern, with
braces expanded per alternative, `[!` turned into `[^` and the leading-dot rule applied to each alternative. A
segment with a construct the translation cannot read with certainty is matched by its literal prefix only, which is
the fail-closed rule. Too many alternatives count as inside.

## Test plan

Core tests cover the engine and the guard. CLI tests cover the benign table and the shared guards.
Older tests that relied on a lenient form (a named volume, a compose config, a tap) are changed to the new rule.
