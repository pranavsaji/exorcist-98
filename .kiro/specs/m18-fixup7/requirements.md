# m18-fixup7: requirements

A review after 0.3.3 found two gaps in the developer-tool table (`dev-tools.ts`). IDs are FX7-n. Each requirement maps
to tests in `packages/core/src/__tests__/m18-fixup7.test.ts`.

## FX7-1 Repeated output and other last-wins flags

- FX7-1.1 For `kubectl get`, every `-o` or `--output` is checked, in the separate, attached (`-oyaml`), `-o=yaml` and
  `--output=json` forms. The command is allowed only when all of them are `wide` or `name`.
- FX7-1.2 Every other place in the table that reads one flag value while the tool honours the last was checked. The
  inner command of `docker run|create` with `--entrypoint` repeated is the last entrypoint, because the tool uses the
  last one. A single `-o wide` or `-o name` stays allowed.

## FX7-2 Unlocking a tool family keeps the value check

- FX7-2.1 A program listed in the user-level `known-programs.json` unlocks a variable family only for that program in
  the command being run, not for every owner of the family. A listed `helm` does not unlock `KUBECONFIG` for `kubectl`.
- FX7-2.2 An unlocked variable still gets the value check. Config, file, folder, endpoint and plugin variables
  (`KUBECONFIG`, `DOCKER_CONFIG`, `DOCKER_HOST`, `HELM_*`, `TF_CLI_CONFIG_FILE`, `GH_*`) are blocked when set to a path
  inside the project or to a value built at run time. Any unlocked variable is blocked when its value is built at run time.
- FX7-2.3 A listed `kubectl` with `KUBECONFIG=./kc` is blocked. With `KUBECONFIG=/home/u/.kube/config` it is allowed.
- FX7-2.4 `HELM_PLUGINS` stays always blocked.
- FX7-2.5 A listed program also gets the check for variables exported earlier on the same line.

## FX7-3 Benign table

- FX7-3.1 The m18-fixup6 benign table stays allowed.

## FX7-4 Records

- FX7-4.1 KNOWN_LIMITATIONS Fixed rows FX7-1 and FX7-2, REFERENCE where behaviour changed, a CHANGELOG
  `### m18-fixup7` section under `## Unreleased`, and one KIRO_LOG row.
