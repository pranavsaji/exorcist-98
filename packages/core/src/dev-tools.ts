/**
 * dev-tools.ts (m18-fixup FX-4, m18-fixup4 FX4-1, FX4-2, FX4-4.1, m18-fixup5 FX5-1, FX5-2)
 *
 * Common developer CLIs the shell guard knows. The rule is an allowlist: for every tool in the table there is an
 * explicit list of the subcommands, and of the flags on each subcommand, that cannot run code the project
 * supplies and cannot reach the host. Everything else is blocked with the `known-programs.json` hint: any other
 * subcommand, an unknown flag on an allowed subcommand and an unknown global flag. A tool with no list takes the
 * unknown-program path.
 *
 * - `docker run|create|exec` allow a short flag list and no mount of any kind. The inner command is followed
 *   strictly (programs the guard does not know are blocked there too).
 * - A tool the person lists in the user-level `known-programs.json` is plain. The list is never read from a
 *   repository: a project cannot ship its own allowance.
 * - Value-taking global flags are modelled, so a value is never taken as the subcommand.
 * - `envAssignRisk` blocks the variables that point a tool at a config file or a daemon when they are set to a path
 *   inside the project or to a value built at run time. The folder comes from the event, never from the process.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, normalize, relative, resolve } from 'node:path';
import { z } from 'zod';
import type { SWord } from './shell-parse.js';
import { userKeyDirs } from './user-dir-guard.js';

export type DevPlan =
  | { kind: 'plain' }
  | { kind: 'reject'; reason: string }
  /** A command to follow strictly, already split into words. */
  | { kind: 'follow'; words: SWord[] };

export type PlanCtx = { env: Readonly<Record<string, string>>; known: ReadonlySet<string>; cwd?: string };

/** Where the user's own list of extra programs lives, for the block message. */
export const KNOWN_PROGRAMS_HINT = '~/.config/exorcist-98/known-programs.json (a JSON list of program names, or EXORCIST_USER_DIR/known-programs.json)';

/** The block text for a program the guard does not know. */
export function unknownProgramReason(p: string): string {
  return `"${p}" is a program the guard does not know. If you trust it, add "${p}" to the list of programs in your own user config, ${KNOWN_PROGRAMS_HINT} (a list inside a repository is never read)`;
}

const plain: DevPlan = { kind: 'plain' };
/** A refusal that says what the person can do about it. */
const blocked = (tool: string, what: string, why: string): DevPlan => ({
  kind: 'reject',
  reason: `${what} ${why}. If you trust it, the person can run it in their own terminal, or add "${tool}" to the list of programs in their own user config, ${KNOWN_PROGRAMS_HINT} (a list inside a repository is never read)`,
});

/** Tools in the table. */
export const DEV_TOOLS: ReadonlySet<string> = new Set([
  'docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose', 'kubectl', 'helm', 'kind', 'minikube', 'terraform', 'tofu',
  'gh', 'brew', 'apt', 'apt-get', 'dpkg', 'yum', 'dnf', 'apk',
]);

const t = (w: SWord): string => w.text;
const set = (s: string): ReadonlySet<string> => new Set(s.split(' ').filter(Boolean));

// ---- paths and environment ------------------------------------------------------------------------

/** Expand a leading `~`: `~`, `~/x`, `~+` (the working folder). Null when the target is unknown (`~-`, `~user`, `~+` with no folder). */
function expandTilde(raw: string, cwd?: string): string | null {
  const m = /^~([^/]*)(\/[\s\S]*)?$/.exec(raw);
  if (m === null) return null;
  const rest = m[2] ?? '';
  if (m[1] === '') return homedir() + rest;
  if (m[1] === '+' && cwd !== undefined) return cwd + rest;
  return null;
}

/** A path the project can supply (relative, under the working folder, or built at run time). With no folder given, any path that could be in the project counts. */
function insideProject(raw: string, cwd?: string): boolean {
  if (raw === '') return false;
  if (/[$`]/.test(raw)) return true;
  let p = raw;
  if (raw.startsWith('~')) {
    const expanded = expandTilde(raw, cwd);
    if (expanded === null) return true;
    p = expanded;
  }
  if (!isAbsolute(p)) return true;
  if (cwd === undefined) return !raw.startsWith('~');
  const rel = relative(cwd, resolve(p));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}
/** A path that stays inside the project folder. */
function withinProject(raw: string, cwd?: string): boolean {
  if (raw === '' || /[$`~]|:\/\//.test(raw)) return false;
  if (cwd === undefined) return !isAbsolute(raw) && !normalize(raw).split(/[\\/]/).includes('..');
  const rel = relative(cwd, resolve(cwd, raw));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}
const anyInside = (list: string, cwd?: string): boolean => list.split(/[:;]/).some((p) => insideProject(p, cwd));

/** Variables that point a tool at a config file, a plugin folder or a daemon: refused when set inside the project or to a value built at run time. */
const RISK_ENV = /^(?:AWS_.*_FILE|AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|CLOUDSDK_CONFIG|AZURE_CONFIG_DIR|GIT_CONFIG.*)$/;

/**
 * The environment families of the tools in the table (m18-fixup6 FX6-4): config files, plugin folders, endpoints, CA bundles, auth
 * helpers and overrides all change what a tool runs or trusts, so any variable of a family is refused, whatever its value. Each
 * family names the programs that own it: a person who lists one of them in `known-programs.json` takes the family on.
 */
const ENV_FAMILIES: ReadonlyArray<readonly [RegExp, readonly string[]]> = [
  [/^KUBE/, ['kubectl', 'helm', 'kind', 'minikube']],
  [/^HELM_/, ['helm']],
  [/^(?:DOCKER_|COMPOSE_|BUILDKIT_|BUILDX_)/, ['docker', 'docker-compose']],
  [/^(?:PODMAN_|CONTAINERS_|CONTAINER_HOST$)/, ['podman', 'podman-compose']],
  [/^NERDCTL_/, ['nerdctl']],
  [/^MINIKUBE_/, ['minikube']],
  [/^KIND_/, ['kind']],
  [/^(?:TF_|TERRAFORM_)/, ['terraform']],
  [/^TOFU_/, ['tofu']],
  [/^PULUMI_/, ['pulumi']],
  [/^(?:GH_|GITHUB_TOKEN$|GITHUB_ENTERPRISE_TOKEN$)/, ['gh']],
  [/^HOMEBREW_/, ['brew']],
  [/^(?:APT_|DPKG_)/, ['apt', 'apt-get', 'dpkg']],
  [/^(?:DNF_|YUM_)/, ['dnf', 'yum']],
  [/^APK_/, ['apk']],
];

/** The programs that own the family this variable belongs to, or null when it is in no family. */
function envFamilyOwners(name: string): readonly string[] | null {
  for (const [re, owners] of ENV_FAMILIES) if (re.test(name)) return owners;
  return null;
}

/** Variables whose value is a path to a config, file, folder, plugin or certificate. */
const PATH_VAR = /(?:CONFIG|_FILES?|_DIR|_HOME|_PATH|_PLUGINS?|CACHEDIR|_CERT\w*|_CA\w*)$/;
/** Variables whose value is an address, which may be a socket path. */
/** Variables that name a program to run or extra arguments for the tool. */
const PROGRAM_VAR = /(?:EDITOR|PAGER|BROWSER|_CMD|_COMMAND|_HELPER|_PROGRAM|_EXEC|_SHELL|_ARGS(?:_\w+)?)$/u;
const ENDPOINT_VAR = /(?:_HOST|_URL|_ENDPOINT|_SERVER)$/;

/** The value check that still runs after a family is unlocked (FX7-2): a path inside the project, an address that is a path inside the project, or a value built at run time. */
function unlockedValueRisk(name: string, value: string, cwd: string | undefined, dynamic: boolean): string | null {
  const runtime = dynamic || /[$`]/.test(value);
  const say = `${name} is set to a path inside the project, or to a value built at run time, and a tool config can name a program to run or a daemon to reach`;
  if (runtime) return say;
  if (PATH_VAR.test(name) && anyInside(value, cwd)) return say;
  // A variable that names a program or extra arguments (an editor, a pager, a helper, *_ARGS) is allowed only as one
  // word: an absolute path outside the project, or a bare program name that is not a file in the project folder.
  const parts = value.split(/[\s:,;=]+/u).filter((x) => x !== '');
  if (PROGRAM_VAR.test(name)) {
    const only = parts.length === 1 && value.trim() === parts[0] ? parts[0] : undefined;
    const ok = only !== undefined && (isAbsolute(only) ? !insideProject(only, cwd) : !/[/\\~]/u.test(only) && cwd !== undefined && !existsSync(resolve(cwd, only)));
    if (!ok) return `${name} names a program or arguments for the tool, and only one word is allowed: an absolute path outside the project, or a program name that is not a file in the project`;
  }
  // Any other variable of an unlocked family is refused when any part of its value is a path inside the project:
  // a path with a slash or a leading ./ or ~, or a bare name that is a file in the project folder.
  for (const part of parts) {
    if (/^[./~]/u.test(part) || part.includes('/')) {
      if (insideProject(part, cwd)) return say;
    } else {
      const bare = part.replace(/^-+/u, '');
      // With no project folder to look in, fail closed.
      if (bare !== '' && (cwd === undefined || existsSync(resolve(cwd, bare)))) return say;
    }
  }
  if (ENDPOINT_VAR.test(name)) {
    const m = /^(?:unix|npipe|file):\/\/(.*)$/.exec(value);
    const target = m === null ? value : (m[1] as string);
    if ((m !== null || /^[./~]/.test(target)) && insideProject(target, cwd)) return say;
  }
  return null;
}

/** Why setting this variable is refused, or null. Refused: any variable of a table tool's family; a tool-config variable set inside the project or to a value built at run time. */
export function envAssignRisk(name: string, value: string, cwd: string | undefined, dynamic = false, known?: ReadonlySet<string>, prog?: string): string | null {
  const owners = envFamilyOwners(name);
  if (owners !== null) {
    if (name === 'HELM_PLUGINS') return 'HELM_PLUGINS names a folder of helm plugins, which are programs, and the guard always refuses it. The person can run it in their own terminal';
    const list = known ?? userKnownPrograms();
    // Unlocked only for the program being run (any listed owner when no program runs, as with `export`), and the value is still checked.
    const unlocked = prog === undefined ? owners.some((o) => list.has(o)) : owners.includes(prog) && list.has(prog);
    if (unlocked) return unlockedValueRisk(name, value, cwd, dynamic);
    return `${name} belongs to the environment of ${owners[0]}, and its variables change what the tool runs or trusts (config files, plugins, endpoints, certificates, helpers). The guard refuses them whatever the value. To allow it, add "${owners[0]}" to the list of programs in your own user config, ${KNOWN_PROGRAMS_HINT} (a list inside a repository is never read)`;
  }
  if (!RISK_ENV.test(name)) return null;
  if (dynamic || anyInside(value, cwd)) {
    return `${name} is set to a path inside the project, or to a value built at run time, and a tool config can name a program to run or a daemon to reach`;
  }
  return null;
}

const SECRET_NAME = /TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|PRIVATE|CREDENTIAL|AUTH|_KEY$|^KEY$/i;
/** A plain package or formula name: no path, URL, local file or variable. */
const PLAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9@._+:=~-]*$/;
const LOCAL_FILE = /\.(?:rb|deb|rpm|apk)$/i;
const plainNames = (pos: readonly SWord[]): string | null => {
  const bad = pos.find((w) => w.dynamic || !PLAIN_NAME.test(t(w)) || LOCAL_FILE.test(t(w)));
  return bad === undefined ? null : 'takes a local path, a URL, a file or a name from another source, and only plain names are allowed';
};

// ---- the allowlist engine -------------------------------------------------------------------------

type Opt = { name: string; value?: SWord };
type Flags = { value: ReadonlySet<string>; bool: ReadonlySet<string>; shape?: RegExp; deny?: ReadonlySet<string> };
const flags = (value: string, bool: string, shape?: RegExp, deny?: string): Flags => ({
  value: set(value), bool: set(bool), ...(shape ? { shape } : {}), ...(deny ? { deny: set(deny) } : {}),
});
const merge = (a: Flags, b: Flags): Flags => ({
  value: new Set([...a.value, ...b.value]), bool: new Set([...a.bool, ...b.bool]),
  ...((a.shape ?? b.shape) ? { shape: (a.shape ?? b.shape) as RegExp } : {}),
  ...((a.deny ?? b.deny) ? { deny: (a.deny ?? b.deny) as ReadonlySet<string> } : {}),
});

/** The subcommand of a tool: the first word that is not a global flag or the value of one. A string is an error. */
function findSub(args: readonly SWord[], gl: Flags): { at: number; opts: Opt[] } | string {
  const opts: Opt[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i] as SWord;
    const a = t(w);
    if (a === '--') return { at: i + 1, opts };
    if (!a.startsWith('-') || a === '-') {
      if (w.dynamic) return 'the subcommand is built at run time';
      return { at: i, opts };
    }
    const eq = a.indexOf('=');
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (gl.value.has(name)) {
      if (eq > 0) opts.push({ name, value: { ...w, text: a.slice(eq + 1) } });
      else { const v = args[i + 1]; opts.push(v === undefined ? { name } : { name, value: v }); i++; }
      continue;
    }
    if (gl.bool.has(name)) { opts.push({ name }); continue; }
    if (!a.startsWith('--') && a.length > 2 && gl.value.has(a.slice(0, 2))) { opts.push({ name: a.slice(0, 2), value: { ...w, text: a.slice(2) } }); continue; }
    if (!a.startsWith('--') && a.length > 2 && [...a.slice(1)].every((c) => gl.bool.has(`-${c}`))) continue;
    return `was given an option the guard does not know (${a.slice(0, 30)}) before its subcommand`;
  }
  return { at: args.length, opts };
}

type Parsed = { opts: Opt[]; pos: SWord[]; rest?: SWord[] };
/** Read flags and positional words from `from`. With `stop`, the words after that many positionals are returned as `rest`. A string is an error. */
function parseArgs(args: readonly SWord[], from: number, fl: Flags, stop = Infinity): Parsed | string {
  const opts: Opt[] = [];
  const pos: SWord[] = [];
  let afterDD = false;
  for (let i = from; i < args.length; i++) {
    if (pos.length >= stop) return { opts, pos, rest: args.slice(i) };
    const w = args[i] as SWord;
    const a = t(w);
    if (!afterDD && a === '--') { afterDD = true; continue; }
    if (afterDD || !a.startsWith('-') || a === '-') { pos.push(w); continue; }
    const unknown = `the option ${a.slice(0, 30)} is not on the list of allowed flags`;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq > 0 ? a.slice(0, eq) : a;
      if (fl.value.has(name)) {
        if (eq > 0) opts.push({ name, value: { ...w, text: a.slice(eq + 1) } });
        else { const v = args[i + 1]; opts.push(v === undefined ? { name } : { name, value: v }); i++; }
        continue;
      }
      if (fl.bool.has(name)) { opts.push(eq > 0 ? { name, value: { ...w, text: a.slice(eq + 1) } } : { name }); continue; }
      if (fl.shape !== undefined && fl.shape.test(name) && !fl.deny?.has(name)) {
        if (eq > 0) opts.push({ name, value: { ...w, text: a.slice(eq + 1) } });
        else {
          const v = args[i + 1];
          if (v !== undefined && !t(v).startsWith('-')) { opts.push({ name, value: v }); i++; } else opts.push({ name });
        }
        continue;
      }
      return unknown;
    }
    if (fl.value.has(a)) { const v = args[i + 1]; opts.push(v === undefined ? { name: a } : { name: a, value: v }); i++; continue; }
    if (fl.bool.has(a)) { opts.push({ name: a }); continue; }
    if (a.length > 2 && fl.value.has(a.slice(0, 2))) { opts.push({ name: a.slice(0, 2), value: { ...w, text: a.slice(2) } }); continue; }
    if (a.length > 2 && [...a.slice(1)].every((c) => fl.bool.has(`-${c}`))) { for (const c of a.slice(1)) opts.push({ name: `-${c}` }); continue; }
    return unknown;
  }
  return { opts, pos };
}

type Check = (pos: readonly SWord[], opts: readonly Opt[], c: PlanCtx) => string | null;
type Entry = { flags: Flags; stop?: number; check?: Check };
type Tool = {
  name: string;
  globals: Flags;
  /** Flags every subcommand of the tool shares, besides its own. */
  after: Flags;
  tree: ReadonlyMap<string, Entry>;
  /** A flag refused in any position, with the reason. */
  never?: ReadonlyMap<string, string>;
  /** A first word handled by its own plan. */
  delegate?: ReadonlyMap<string, (rest: readonly SWord[], c: PlanCtx) => DevPlan>;
  /** A check of the flags given before the subcommand. */
  globalCheck?: (opts: readonly Opt[]) => string | null;
};

const ent = (value = '', bool = '', check?: Check, stop?: number): Entry => ({
  flags: flags(value, bool), ...(check ? { check } : {}), ...(stop !== undefined ? { stop } : {}),
});
/** One entry under several names. */
const tree = (rows: ReadonlyArray<readonly [string, Entry]>): ReadonlyMap<string, Entry> => {
  const m = new Map<string, Entry>();
  for (const [names, e] of rows) for (const n of names.split('|')) m.set(n, e);
  return m;
};

function route(tool: Tool, args: readonly SWord[], c: PlanCtx): DevPlan {
  const n = tool.name;
  if (tool.never !== undefined) {
    for (const w of args) {
      const a = t(w);
      const why = tool.never.get(a.includes('=') ? a.slice(0, a.indexOf('=')) : a);
      if (why !== undefined) return blocked(n, n, why);
    }
  }
  const p = findSub(args, tool.globals);
  if (typeof p === 'string') return blocked(n, `${n}:`, p);
  const gbad = tool.globalCheck?.(p.opts) ?? null;
  if (gbad !== null) return blocked(n, n, gbad);
  const sw = args[p.at];
  if (sw === undefined) return plain;
  const first = t(sw);
  const d = tool.delegate?.get(first);
  if (d !== undefined) return d(args.slice(p.at + 1), c);
  const nextW = args[p.at + 1];
  let key = first;
  let used = 1;
  if (nextW !== undefined && !nextW.dynamic && !t(nextW).startsWith('-') && tool.tree.has(`${first} ${t(nextW)}`)) { key = `${first} ${t(nextW)}`; used = 2; }
  const entry = tool.tree.get(key);
  if (entry === undefined) return blocked(n, `${n} ${first.slice(0, 30)}`, 'is not on the list of allowed subcommands, because it can run code the project supplies or reach your computer');
  const parsed = parseArgs(args, p.at + used, merge(entry.flags, tool.after), entry.stop);
  if (typeof parsed === 'string') return blocked(n, `${n} ${key}:`, parsed);
  const bad = entry.check?.(parsed.pos, parsed.opts, c) ?? null;
  if (bad !== null) return blocked(n, `${n} ${key}`, bad);
  if (entry.stop !== undefined) {
    // docker honours the last --entrypoint
    const ep = parsed.opts.filter((o) => o.name === '--entrypoint').pop()?.value;
    const inner = [...(ep === undefined ? [] : [ep]), ...(parsed.rest ?? [])];
    return inner.length === 0 ? plain : { kind: 'follow', words: inner };
  }
  return plain;
}

// ---- docker / podman ------------------------------------------------------------------------------

const literalValues: Check = (_pos, opts) => (opts.some((o) => o.value?.dynamic === true) ? 'was given a value built at run time, which cannot be read' : null);

/** A `-e` value that is not a literal, or that names or carries a secret. */
function envOptRisk(o: Opt): boolean {
  if (o.value === undefined || o.value.dynamic) return true;
  const text = t(o.value);
  if (/[$`]/.test(text)) return true;
  const eq = text.indexOf('=');
  const name = eq > 0 ? text.slice(0, eq) : text;
  const val = eq > 0 ? text.slice(eq + 1) : '';
  return SECRET_NAME.test(name) || /\.env\b/.test(val);
}

const runCheck: Check = (pos, opts, c) => {
  const lit = literalValues(pos, opts, c);
  if (lit !== null) return lit;
  if (opts.some((o) => (o.name === '-e' || o.name === '--env') && envOptRisk(o))) return 'passes an environment value that is not a plain literal, or that is a secret or comes from a .env file, into the container';
  return null;
};

const buildCheck: Check = (pos, opts, c) => {
  if (pos.length !== 1 || pos[0] === undefined || !withinProject(t(pos[0]), c.cwd)) return 'uses a build context outside the project, or none';
  for (const o of opts) {
    if (o.value === undefined) continue;
    if (o.name === '-f' || o.name === '--file') { if (o.value.dynamic || !withinProject(t(o.value), c.cwd)) return 'uses a build file outside the project'; }
    if (o.name === '--build-arg' && envOptRisk(o)) return 'passes a secret or a value built at run time as a build argument';
  }
  return null;
};

const DOCKER_AFTER = flags('', '--help');
const dockerEntries: ReadonlyArray<readonly [string, Entry]> = [
  ['ps|container ls|container ps|container list', ent('-f --filter --format -n --last', '-a --all -q --quiet --no-trunc -s --size -l --latest')],
  ['images|image ls|image list', ent('-f --filter --format', '-a --all -q --quiet --no-trunc --digests')],
  ['logs|container logs', ent('--tail --since --until -n', '-f --follow -t --timestamps --details')],
  ['version|info', ent('-f --format')],
  ['pull|image pull', ent('--platform', '-q --quiet -a --all-tags --disable-content-trust')],
  ['stop|container stop', ent('-t --time -s --signal')],
  ['rm|container rm', ent('', '-f --force -v --volumes -l --link')],
  ['rmi|image rm', ent('', '-f --force --no-prune')],
  ['network ls', ent('-f --filter --format', '-q --quiet --no-trunc')],
  ['volume ls', ent('-f --filter --format', '-q --quiet')],
  ['system df', ent('--format', '-v --verbose')],
  ['build|buildx build|image build|builder build', ent('-t --tag -f --file --build-arg --target --platform --progress', '--no-cache --pull -q --quiet --rm --load', buildCheck)],
  ['run|container run|create|container create', ent('-e --env -p --publish -w --workdir --name --entrypoint', '--rm -i --interactive -t --tty', runCheck, 1)],
];

const COMPOSE_TOOL: Tool = {
  name: 'docker-compose',
  globals: flags('-p --project-name --profile', '--help -h --version'),
  after: DOCKER_AFTER,
  tree: tree([
    ['ps', ent('--format --filter --status', '-a --all -q --quiet --services')],
    ['ls', ent('--format --filter', '-a --all -q --quiet')],
    ['logs', ent('--tail --since --until -n', '-f --follow -t --timestamps --no-color --no-log-prefix')],
    ['images', ent('--format', '-q --quiet')],
    ['version', ent('-f --format', '--short')],
  ]),
};
function composePlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  if (c.known.has('compose') || c.known.has('docker-compose') || c.known.has('podman-compose')) return plain;
  return route(COMPOSE_TOOL, args, c);
}

function dockerTool(name: string): Tool {
  return {
    name,
    globals: flags('--context -c -l --log-level', '-D --debug --tls --tlsverify --help -h --version -v'),
    after: DOCKER_AFTER,
    tree: tree(dockerEntries),
    delegate: new Map([['compose', composePlan]]),
  };
}

// ---- kubectl --------------------------------------------------------------------------------------

const KUBE_FLAGS = flags('-n --namespace --context --cluster --user --as --as-group --request-timeout -v --v', '--help -h --version');
const KUBE_NEVER = new Map([
  ['--kubeconfig', 'was given a kubeconfig file, and a kubeconfig can name a program to run'],
  ['-s', 'was given a server address, and the request would carry your credentials to it'],
  ['--server', 'was given a server address, and the request would carry your credentials to it'],
]);
/** `kubectl get` prints a table only: yaml, json and templates return secret values and the environment of pods. */
const tableOutputOnly: Check = (_pos, opts) => {
  // kubectl honours the last -o/--output, so every one must be a table format.
  const outs = opts.filter((x) => x.name === '-o' || x.name === '--output');
  return outs.every((o) => o.value !== undefined && ['wide', 'name'].includes(t(o.value).replace(/^=/, ''))) ? null : 'was asked for an output format other than the plain table (wide or name), and yaml, json and templates return secret values';
};
const KUBECTL_TOOL: Tool = {
  name: 'kubectl',
  globals: KUBE_FLAGS,
  after: KUBE_FLAGS,
  never: KUBE_NEVER,
  tree: tree([
    ['get', ent('-o --output -l --selector --field-selector --sort-by -L --label-columns --chunk-size', '-A --all-namespaces --show-labels --no-headers --ignore-not-found -w --watch --show-kind', tableOutputOnly)],
    ['describe', ent('-l --selector', '-A --all-namespaces --show-events')],
    ['logs', ent('-c --container --tail --since --since-time -l --selector --limit-bytes --max-log-requests', '-f --follow --timestamps -p --previous --all-containers --prefix')],
    ['version', ent('-o --output', '--client --short')],
    ['api-resources', ent('-o --output --api-group --verbs', '--namespaced --no-headers --cached')],
    ['api-versions', ent()],
    ['explain', ent('--api-version', '--recursive')],
    ['top', ent('-l --selector --sort-by', '-A --all-namespaces --containers --no-headers')],
    ['config get-contexts', ent('-o --output', '--no-headers')],
    ['config current-context', ent()],
    ['config use-context', ent()],
  ]),
};

// ---- helm -----------------------------------------------------------------------------------------

const HELM_FLAGS = flags('-n --namespace --kube-context', '--debug -h --help --version');
const HELM_TOOL: Tool = {
  name: 'helm',
  globals: HELM_FLAGS,
  after: HELM_FLAGS,
  never: new Map([
    ['--kubeconfig', 'was given a kubeconfig file, and a kubeconfig can name a program to run'],
    ['--post-renderer', 'was given --post-renderer, a program that runs on the output'],
  ]),
  tree: tree([
    ['list|ls', ent('-o --output -f --filter -l --selector --date --max --offset', '-a --all -A --all-namespaces -q --short --reverse --failed --pending --superseded --uninstalled --uninstalling --deployed -d')],
    ['status', ent('--revision', '--show-desc')],
    ['history', ent('-o --output --max')],
    ['version', ent('--template', '--short')],
    ['repo list', ent('-o --output')],
    ['search repo|search hub', ent('-o --output --version --max-col-width -r --regexp', '-l --versions --devel')],
    ['show chart|show values|show readme|show all|show crds', ent('--version', '--devel')],
  ]),
};

// ---- infrastructure tools that load project code ----------------------------------------------------

const FMT_FLAGS = set('-check -diff -recursive -no-color -list -write');
function iacPlan(tool: string, args: readonly SWord[], c: PlanCtx): DevPlan {
  const chdir = args.filter((w) => t(w).startsWith('-chdir='));
  for (const w of chdir) if (w.dynamic || !withinProject(t(w).slice(7), c.cwd)) return blocked(tool, tool, 'was given a folder outside the project');
  const rest = args.filter((w) => !t(w).startsWith('-chdir='));
  const first = rest[0];
  if (first === undefined) return plain;
  if (first.dynamic) return blocked(tool, tool, 'has a subcommand built at run time');
  const f = t(first);
  if (['-help', '--help', '-h', '-version', '--version', 'version', 'help'].includes(f) && rest.length <= 2) return plain;
  if (f === 'fmt') {
    for (const w of rest.slice(1)) {
      const a = t(w);
      if (a.startsWith('-') && a !== '-') { if (!FMT_FLAGS.has(a.split('=')[0] as string)) return blocked(tool, `${tool} fmt`, `was given ${a.slice(0, 30)}, which is not on the list of allowed flags`); }
      else if (a !== '-' && (w.dynamic || !withinProject(a, c.cwd))) return blocked(tool, `${tool} fmt`, 'was given a path outside the project');
    }
    return plain;
  }
  return blocked(tool, `${tool} ${f.slice(0, 30)}`, 'is not on the list of allowed subcommands: it loads the configuration, providers or program of the project, which is code the project supplies');
}
// ---- kind, minikube -------------------------------------------------------------------------------

const KIND_TOOL: Tool = {
  name: 'kind',
  globals: flags('', '--help -h --version'),
  after: flags('', '--help'),
  tree: tree([['version|help', ent()], ['get clusters|get nodes', ent('-n --name')]]),
};
const MINIKUBE_TOOL: Tool = {
  name: 'minikube',
  globals: flags('-p --profile', '--help -h'),
  after: flags('-p --profile', '--help'),
  tree: tree([['status', ent('-o --output')], ['version', ent('-o --output', '--short')], ['ip|help', ent()]]),
};

// ---- gh -------------------------------------------------------------------------------------------

// No `-h`/`--hostname` (a request to another host) and no `gh api` (it reaches any endpoint of the account).
const GH_FLAGS = flags('-R --repo', '--help --version');
/** `-R` names OWNER/REPO on github.com. HOST/OWNER/REPO would send the request to another host. */
const ghRepoOnly = (opts: readonly Opt[]): string | null => {
  const bad = opts.find((o) => (o.name === '-R' || o.name === '--repo') && (o.value === undefined || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(t(o.value))));
  return bad === undefined ? null : 'was given a repository that is not plain OWNER/REPO, and another host would receive the request';
};
const GH_READ = ent(
  '-L --limit -s --state -a --author -A --assignee -l --label -B --base -H --head -S --search --json -q --jq -t --template -b --branch -e --event -u --user --workflow -m --milestone --app --language --topic --visibility',
  '-c --comments --log --log-failed -v --verbose --exit-status --name-only --patch --color --compact --required --archived --no-archived --fork --source --draft -d --no-color',
  (_pos, opts) => ghRepoOnly(opts),
);
const GH_ROWS: Array<readonly [string, Entry]> = [];
for (const noun of ['pr', 'issue', 'run', 'repo', 'release', 'workflow']) for (const verb of ['list', 'view', 'status', 'diff', 'checks']) GH_ROWS.push([`${noun} ${verb}`, GH_READ]);
GH_ROWS.push(['auth status', ent('', '--active')]);
const GH_TOOL: Tool = { name: 'gh', globals: GH_FLAGS, after: GH_FLAGS, tree: tree(GH_ROWS), globalCheck: ghRepoOnly };

// ---- brew, system package managers ----------------------------------------------------------------

const namesCheck: Check = (pos) => plainNames(pos);
const BREW_GLOBAL = flags('', '-d --debug -v --verbose -q --quiet --version --help -h');
const BREW_INSTALL = ent('', '--formula --formulae --cask --casks -q --quiet -v --verbose --dry-run -n -f --force -d --debug --greedy', namesCheck);
const BREW_TOOL: Tool = {
  name: 'brew',
  globals: BREW_GLOBAL,
  after: flags('', '--help'),
  tree: tree([
    ['install|upgrade|reinstall', BREW_INSTALL],
    ['uninstall|remove', ent('', '--formula --cask -f --force -q --quiet -v --verbose', namesCheck)],
    ['info', ent('', '--json --installed --formula --cask -v --verbose -q --quiet', namesCheck)],
    ['list|ls', ent('', '--formula --formulae --cask --casks --versions -1 -l -r -t --full-name --pinned --multiple -q --quiet -v --verbose', namesCheck)],
    ['search', ent('', '--formula --formulae --cask --casks --desc -q --quiet', namesCheck)],
    ['update', ent('', '-f --force -q --quiet -v --verbose --merge --auto-update')],
    ['outdated', ent('', '--json --formula --cask --greedy -q --quiet -v --verbose')],
  ]),
};

const PM_GLOBAL = flags('', '-y --yes --assume-yes --assumeyes -q --quiet -qq --help -h --version');
const APT_INSTALL = ent('', '-y --yes --assume-yes -q --quiet -qq -s --simulate --dry-run --no-install-recommends -V --verbose-versions', namesCheck);
const APT_READ = ent('', '-q --quiet --installed --upgradable --all-versions -a', namesCheck);
const aptTool = (name: string): Tool => ({
  name,
  globals: PM_GLOBAL,
  after: flags('', '--help'),
  tree: tree([['install|remove', APT_INSTALL], ['search|list|show', APT_READ], ['update', ent('', '-q --quiet -qq')]]),
});
const dnfTool = (name: string): Tool => ({
  name,
  globals: PM_GLOBAL,
  after: flags('', '--help'),
  tree: tree([['install|remove', ent('', '-y --assumeyes -q --quiet --refresh', namesCheck)], ['search|list|info', ent('', '-q --quiet --installed --available', namesCheck)], ['update', ent('', '-y --assumeyes -q --quiet --refresh')]]),
});
const APK_TOOL: Tool = {
  name: 'apk',
  globals: flags('', '-q --quiet --help -h --version'),
  after: flags('', '--help'),
  tree: tree([['add|del', ent('', '--no-cache -q --quiet -U --update --update-cache', namesCheck)], ['search|list|info', ent('', '-q --quiet -v --verbose', namesCheck)], ['update', ent('', '-q --quiet')]]),
};
function dpkgPlan(args: readonly SWord[]): DevPlan {
  const parsed = parseArgs(args, 0, flags('', '-l -s -L -S --list --status --listfiles --search --help --version'));
  if (typeof parsed === 'string') return blocked('dpkg', 'dpkg:', parsed);
  const bad = plainNames(parsed.pos);
  return bad === null ? plain : blocked('dpkg', 'dpkg', bad);
}

const TOOLS: Record<string, Tool> = {
  kubectl: KUBECTL_TOOL, helm: HELM_TOOL, kind: KIND_TOOL, minikube: MINIKUBE_TOOL, gh: GH_TOOL, brew: BREW_TOOL,
  apt: aptTool('apt'), 'apt-get': aptTool('apt-get'), dnf: dnfTool('dnf'), yum: dnfTool('yum'), apk: APK_TOOL,
};

/** What the table says about one command of a listed tool. */
export function devToolPlan(prog: string, args: readonly SWord[], ctx: Partial<PlanCtx> = {}): DevPlan {
  const c: PlanCtx = { env: ctx.env ?? {}, known: ctx.known ?? userKnownPrograms(), ...(ctx.cwd === undefined ? {} : { cwd: ctx.cwd }) };
  for (const [k, v] of Object.entries(c.env)) {
    const risk = envAssignRisk(k, v, c.cwd, false, c.known, prog);
    if (risk !== null) return blocked(prog, prog, `was given ${risk}`);
  }
  if (c.known.has(prog)) return plain;
  const unreadable = args.find((w) => w.dynamic || w.glob);
  if (unreadable !== undefined) return blocked(prog, prog, 'was given a word built at run time (a variable, a substitution or a pattern), and the guard cannot read what it will be');
  switch (prog) {
    case 'docker': case 'podman': case 'nerdctl': return route(dockerTool(prog), args, c);
    case 'docker-compose': case 'podman-compose': return composePlan(args, c);
    case 'terraform': case 'tofu': return iacPlan(prog, args, c);
    case 'dpkg': return dpkgPlan(args);
    default: {
      const tool = TOOLS[prog];
      return tool === undefined ? { kind: 'reject', reason: unknownProgramReason(prog.slice(0, 40)) } : route(tool, args, c);
    }
  }
}

// ---- the user-level list --------------------------------------------------------------------------

const ProgramList = z.union([z.array(z.string()), z.object({ programs: z.array(z.string()) })]);
const cache = new Map<string, { mtime: number; set: ReadonlySet<string> }>();
const NAME = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;

/** Where the list lives: the user config folder, never a project. */
export function knownProgramsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(userKeyDirs(env)[0] as string, 'known-programs.json');
}

/** Programs the person added in their own user config. A missing or damaged file is an empty list. */
export function userKnownPrograms(env: NodeJS.ProcessEnv = process.env): ReadonlySet<string> {
  const path = knownProgramsPath(env);
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > 64 * 1024) return new Set();
    const hit = cache.get(path);
    if (hit && hit.mtime === st.mtimeMs) return hit.set;
    const parsed = ProgramList.safeParse(JSON.parse(readFileSync(path, 'utf8')));
    const names = parsed.success ? (Array.isArray(parsed.data) ? parsed.data : parsed.data.programs) : [];
    const out = new Set(names.filter((n) => NAME.test(n)).map((n) => n.toLowerCase()));
    cache.set(path, { mtime: st.mtimeMs, set: out });
    return out;
  } catch {
    return new Set();
  }
}
