# m18-fixup4: requirements

Close the holes in the m18-fixup tool table and key-folder guard. IDs are FX4-n. Each requirement maps to tests in
`packages/core/src/__tests__/m18-fixup4.test.ts` and `packages/cli/src/__tests__/m18-fixup4.test.ts`. The rule is
fail closed: a tool whose command can run project-supplied code is not plain.

## FX4-1 docker, podman and compose cannot reach the host

- FX4-1.1 `run`, `create` and `exec` are blocked, with a reason that says the person can run it themselves or add the
  tool to the user-level `known-programs.json`, when any of these is present:
  a bind mount (`-v`, `--volume`, `--mount`) with a host source, including a relative path, `~` and `$PWD`;
  `--privileged`; `--pid`, `--ipc`, `--uts`, `--userns` or `--cgroupns` set to `host`; `--network` or `--net` set to
  `host`; `--cap-add`, `--device`, `--security-opt`, `--volumes-from`; `-e`, `--env` or `--env-file` that passes a
  value from a `.env` file or a secret-looking variable.
- FX4-1.2 A named volume is allowed. With none of the above, the inner command is still followed in lenient mode.
- FX4-1.3 `compose` (`docker compose`, `docker-compose`, `podman-compose`) blocks `up`, `run`, `create`, `exec` and
  `start` (and every subcommand that is not on the plain list) unless the person listed the tool. `ps`, `logs`,
  `config`, `down`, `ls`, `version` and `images` stay plain.
- FX4-1.4 `build` is blocked with `--secret`, `--ssh`, or a `--build-context` that points outside the project.
  `docker build .`, `docker images`, `docker ps` and `docker logs x` stay allowed.
- FX4-1.5 A user-level `known-programs.json` that lists the tool makes compose `up` plain.

## FX4-2 Tools that run code from configuration are not plain

- FX4-2.1 kubectl: blocked when `--kubeconfig` or `KUBECONFIG` (in an env prefix) points inside the project; `exec`,
  `debug`, `cp` and `port-forward` blocked unless listed. `get`, `describe`, `logs`, `version` and `config view` stay plain.
- FX4-2.2 helm: blocked with `--post-renderer`, `HELM_PLUGINS` in an env prefix, and `plugin`.
- FX4-2.3 terraform and tofu: only `fmt`, `version` and help are plain; every other subcommand is blocked unless listed.
- FX4-2.4 pulumi, cdk, sam, serverless: only version and help are plain.
- FX4-2.5 aws, gcloud, az: blocked when `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG` or
  `AZURE_CONFIG_DIR` in an env prefix points into the project. `aws ssm start-session`, `aws ecs execute-command`
  without a readable command, and `gcloud compute ssh` stay blocked.
- FX4-2.6 brew: `install`, `reinstall` and `tap` of a local path, a URL or a `.rb` file are blocked. A formula name is plain.
- FX4-2.7 gh: `extension` (`exec`, `install`), `alias set --shell`, and `api --input` from a secret file are blocked.
- FX4-2.8 apt, dpkg, yum, dnf, apk: installing a local `.deb`, `.rpm` or `.apk` file is blocked. Package names are plain.
- FX4-2.9 Every tool in the built-in table has an explicit plan. A tool with none takes the unknown-program path
  (blocked, with the `known-programs.json` hint).

## FX4-3 The key-folder guard covers ancestor folders

- FX4-3.1 A command that names an ancestor of the key folder (`~`, `$HOME`, the folder that holds it, or `/`) is
  blocked when it acts on the whole tree: recursive readers and searchers, `find`, `cp -r`, `mv`, `rm -r`, `tar`,
  `zip`, `rsync`, `scp -r`, or a glob whose literal prefix is an ancestor.
- FX4-3.2 Globs are expanded before the check. A glob that could match inside the key folder is blocked.
- FX4-3.3 The same holds through a symlink to an ancestor.
- FX4-3.4 Kiro's search tools (grep_search, file_search, glob, list_directory with recursion or content) are blocked
  when the search root is an ancestor.
- FX4-3.5 Non-recursive reads of an ancestor (`ls ~`, `ls ~/.config`) and reads outside the key folder
  (`cat ~/.config/other-tool/settings.json`, `grep -r foo src`) stay allowed.

## FX4-4 Parser differences

- FX4-4.1 In the plans for kubectl, gh, brew, helm, aws, gcloud and az, an unknown global flag before the subcommand
  is blocked. Value-taking global flags are modelled, so a value is never taken as the subcommand.
- FX4-4.2 The key-folder check uses `realpathSync.native` and compares case-insensitively on darwin and win32.
- FX4-4.3 It applies to every word, dynamic or not.
- FX4-4.4 Words of the form `a:b` (volume specs, `scp` and `rsync` remote forms) are split and each part is checked.
- FX4-4.5 A `-C`, `--directory` or `--cwd` value, and a preceding `cd`, change the base folder of the other words.

## FX4-5 Records

- FX4-5.1 Update the L-086 (HK-0) row and the FX-2 and FX-4 rows, add Fixed rows for FX4-1 to FX4-3,
  update `docs/REFERENCE.md` and `docs/THREATS.md`, add a CHANGELOG `### m18-fixup4` section and one KIRO_LOG row.
