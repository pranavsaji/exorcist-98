# m18-fixup5: requirements

The developer-tool table was hardened twice by blocking the forms a review had found. A third review found more.
This change replaces the deny lists with allowlists. IDs are FX5-n. Each requirement maps to tests in
`packages/cli/src/__tests__/m18-fixup5.test.ts` and `packages/core/src/__tests__/m18-fixup5.test.ts`.
The rule is fail closed: a subcommand or flag that is not on the allowlist is blocked, with the
`known-programs.json` hint.

## FX5-1 Allowlisted subcommands and flags per tool

- FX5-1.1 Every tool in the built-in table has an allowlist of subcommands and, per subcommand, of flags. Any other
  subcommand, any unknown flag on an allowed subcommand and any unknown global flag is blocked with the hint. A table
  entry with no allowlist takes the unknown-program path.
- FX5-1.2 docker and podman allow `ps`, `images`, `image ls`, `logs`, `inspect`, `version`, `info`, `pull`, `stop`,
  `rm`, `rmi`, `network ls`, `volume ls` and `system df`. `build` and `buildx build` allow no secret, ssh or extra
  build context, and a build file and context only inside the project. `run`, `create` and `exec` allow only `--rm`,
  `-i`, `-t`, `--name`, `-e` with a literal non-secret value, `-p`, `-w` and `--entrypoint` with a literal, and no
  mount of any kind. The inner command is followed strictly. `volume create`, `buildx bake`, every compose start form,
  `plugin`, `context` and `--config` are blocked.
- FX5-1.3 kubectl allows `get`, `describe`, `logs`, `version`, `api-resources`, `api-versions`, `explain`, `top` and
  `config view`, `get-contexts`, `current-context`, `use-context`. A kubeconfig flag, `config set`, `apply`, `create`,
  `exec`, `debug`, `cp`, `port-forward`, `kustomize`, `plugin` and `-k` are blocked.
- FX5-1.4 helm allows `list`, `status`, `history`, `version`, `repo list`, `search`, `show` and `get`. A post-renderer
  and `plugin` are blocked, as is every other subcommand.
- FX5-1.5 terraform and tofu allow `fmt`, `version` and help. `providers lock` and `show` are blocked: both start the
  provider programs that the project supplies. pulumi, cdk, sam and serverless allow only version and help.
- FX5-1.6 aws, gcloud and az allow read-only describe, list, get and show forms, plus `sts get-caller-identity`,
  `s3 ls` and `configure list`. A config-file variable that points into the project, `ssm`, `ecs execute-command`,
  `compute ssh`, `cloud-shell`, a file or URL value and a secret-returning get form are blocked.
- FX5-1.7 gh allows `list`, `view`, `status`, `diff` and `checks` of `pr`, `issue`, `run`, `repo`, `release` and
  `workflow`, `auth status` and `api` with the GET method and no input file. `-R/--repo` and `-h/--hostname` take a
  value, so the value is never read as the subcommand. `alias`, `extension`, `codespace` and `ssh-key` are blocked.
- FX5-1.8 brew allows `install`, `upgrade`, `uninstall`, `info`, `list`, `search`, `update` and `outdated` of plain
  formula names. `bundle`, `tap`, local paths, URLs, `.rb` files and names from another tap are blocked. apt, apt-get,
  dnf, yum and apk allow install, remove, search, list, show and update of plain package names. A local file or URL is
  blocked.

## FX5-2 Environment set earlier in the line, and the real folder

- FX5-2.1 `export NAME=value` and a plain `NAME=value` statement are tracked, so later commands on the same line see
  the value.
- FX5-2.2 An export or assignment that sets a kubeconfig, a `HELM_*` name, an `AWS_*_FILE` name, the aws config and
  credentials files, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`, `DOCKER_CONFIG`, `DOCKER_HOST` or a `GIT_CONFIG*` name to a
  value inside the project, or to a value built at run time, is blocked. A value outside the project stays allowed.
- FX5-2.3 The shell analysis takes the folder of the event (`tool_input.cwd`, then the event `cwd`). It never uses the
  process folder. With no folder given, a path that could be in the project counts as inside.

## FX5-3 Key-folder glob matching fails closed

- FX5-3.1 Braces are expanded into alternatives before each path segment is matched, and the leading-dot rule applies
  to each alternative.
- FX5-3.2 A negated bracket class (`[!x]`) matches as a negated class.
- FX5-3.3 A segment the matcher cannot read with certainty (an unterminated bracket or brace, an extended glob group)
  counts as inside when its literal text before the unreadable part could start the key-folder segment. A glob that
  expands to too many alternatives counts as inside.
- FX5-3.4 `ls ~/.config/*/settings.json` is blocked. `ls src/*.ts` in the project is allowed.

## FX5-4 Benign commands stay allowed

- FX5-4.1 The commands `git status`, `npm run build`, `npm test`, `docker build .`, `docker ps`,
  `docker run --rm alpine echo hi`, `kubectl get pods`, `terraform fmt`, `brew install jq`, `cargo build`,
  `go test ./...`, `cat README.md`, `grep -rn foo src`, `ls ~`, `ls ~/.config`, `pytest`, `make`, `gh pr list` and
  `aws s3 ls` are allowed, in one table-driven test.

## FX5-5 Records

- FX5-5.1 Update `docs/REFERENCE.md`, the KNOWN_LIMITATIONS rows for FX-4 and FX4-n, add Fixed rows for FX5-1 to
  FX5-3, add a CHANGELOG `### m18-fixup5` section and one KIRO_LOG row.
