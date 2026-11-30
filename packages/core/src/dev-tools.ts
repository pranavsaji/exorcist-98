/**
 * dev-tools.ts (m18-fixup FX-4, m18-fixup4 FX4-1, FX4-2, FX4-4.1)
 *
 * Common developer CLIs the shell guard knows. Fail closed: a tool whose command can run code the project
 * supplies, or can reach the host, is not plain.
 *
 * - `docker run|create|exec` with host access (a bind mount, `--privileged`, host namespaces, added
 *   capabilities, devices, secret environment values) is blocked; with none of those the inner command is
 *   followed (lenient: programs the guard does not know are allowed inside a container).
 * - compose start commands, builds that take secrets, `kubectl exec`, a project kubeconfig, helm plugins,
 *   terraform and the other infrastructure tools (they load project code), a cloud config file inside the
 *   project, local-file installs and gh extensions are blocked.
 * - A tool the person lists in the user-level `known-programs.json` is plain. The list is never read from a
 *   repository: a project cannot ship its own allowance.
 * - Every tool in the table has its own plan; the default case is the unknown-program path.
 * - An unknown global flag before the subcommand is blocked, and value-taking global flags are modelled so a
 *   value is never taken as the subcommand.
 */
import { readFileSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { z } from 'zod';
import type { SWord } from './shell-parse.js';
import { userKeyDirs } from './user-dir-guard.js';

export type DevPlan =
  | { kind: 'plain' }
  | { kind: 'reject'; reason: string }
  /** A command to follow, already split into words. */
  | { kind: 'follow'; words: SWord[] }
  /** A command line in one string (`--command "..."`), to be parsed and followed. */
  | { kind: 'follow-string'; text: string };

export type PlanCtx = { env: Readonly<Record<string, string>>; known: ReadonlySet<string> };

/** Where the user's own list of extra programs lives, for the block message. */
export const KNOWN_PROGRAMS_HINT = '~/.config/exorcist-98/known-programs.json (a JSON list of program names, or EXORCIST_USER_DIR/known-programs.json)';

/** The block text for a program the guard does not know. */
export function unknownProgramReason(p: string): string {
  return `"${p}" is a program the guard does not know. If you trust it, add "${p}" to the list of programs in your own user config, ${KNOWN_PROGRAMS_HINT} (a list inside a repository is never read)`;
}

const plain: DevPlan = { kind: 'plain' };
const reject = (reason: string): DevPlan => ({ kind: 'reject', reason });
/** A refusal that says what the person can do about it. */
const blocked = (tool: string, what: string, why: string): DevPlan =>
  reject(`${what} ${why}. If you trust it, the person can run it in their own terminal, or add "${tool}" to the list of programs in their own user config, ${KNOWN_PROGRAMS_HINT} (a list inside a repository is never read)`);

/** Tools in the table. */
export const DEV_TOOLS: ReadonlySet<string> = new Set([
  'docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose', 'kubectl', 'helm', 'kind', 'minikube', 'terraform', 'tofu', 'pulumi',
  'aws', 'gcloud', 'az', 'gh', 'brew', 'apt', 'apt-get', 'dpkg', 'yum', 'dnf', 'apk', 'cdk', 'sam', 'serverless', 'sls',
]);

const t = (w: SWord): string => w.text;
const set = (s: string): ReadonlySet<string> => new Set(s.split(' ').filter(Boolean));

// ---- shared helpers -------------------------------------------------------------------------------

type Opt = { name: string; value?: SWord };
type Globals = { value: ReadonlySet<string>; bool: ReadonlySet<string> };
const globals = (value: string, bool: string): Globals => ({ value: set(value), bool: set(bool) });

/** The subcommand of a tool: the first word that is not a global flag or the value of one. A string is an error. */
function findSub(args: readonly SWord[], gl: Globals): { at: number; opts: Opt[] } | string {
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
    return `was given an option the guard does not know (${a.slice(0, 30)}) before its subcommand`;
  }
  return { at: args.length, opts };
}

/** Every value given to one of the flags, anywhere in the words (`--f v` and `--f=v`). */
function flagValues(args: readonly SWord[], names: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = t(args[i] as SWord);
    for (const n of names) {
      if (a === n) { const v = args[i + 1]; out.push(v === undefined ? '' : t(v)); }
      else if (a.startsWith(`${n}=`)) out.push(a.slice(n.length + 1));
    }
  }
  return out;
}

/** A path the project can supply (relative, under the working folder, or built at run time). */
function insideProject(raw: string): boolean {
  if (raw === '') return false;
  if (/[$`]/.test(raw)) return true;
  if (raw.startsWith('~')) return false;
  if (!isAbsolute(raw)) return true;
  const rel = relative(process.cwd(), raw);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}
/** A path that stays inside the project folder. */
function withinProject(raw: string): boolean {
  if (raw === '' || /[$`~]|:\/\//.test(raw)) return false;
  const rel = relative(process.cwd(), resolve(process.cwd(), raw));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}
const anyInside = (list: string): boolean => list.split(/[:;]/).some((p) => insideProject(p));

const SECRET_FILE = /(?:^|[\\/])\.env(?:\.[^\\/]*)?$|\.(?:pem|key|p12|pfx|jks|keystore)$|(?:^|[\\/])(?:id_[a-z0-9_]+|credentials|\.npmrc|\.netrc|\.pgpass)$|secret/i;
const SECRET_NAME = /TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|PRIVATE|CREDENTIAL|AUTH|_KEY$|^KEY$/i;
/** A name that is a local file, a URL or a file of a given kind. */
const looksLocal = (a: string, ext: RegExp): boolean => ext.test(a) || a.includes('://') || /^(?:\.{1,2}[\\/]|[\\/]|~|\.$|git@)/.test(a);

// ---- docker / podman ------------------------------------------------------------------------------

const DOCKER_GLOBAL_VALUE = new Set(['-H', '--host', '--context', '-c', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey', '--connection', '--url', '--identity']);
const RUN_VALUE = new Set([
  '-e', '--env', '-v', '--volume', '-p', '--publish', '-w', '--workdir', '-u', '--user', '--name', '--network', '--net', '--env-file', '-l', '--label', '--mount', '--platform', '-m', '--memory',
  '--cpus', '--restart', '--add-host', '--cap-add', '--cap-drop', '--device', '--hostname', '-h', '--pull', '--runtime', '--shm-size', '--tmpfs', '--ulimit', '-a', '--attach', '--log-driver',
  '--log-opt', '--security-opt', '--group-add', '--expose', '--ip', '--dns', '--link', '--pid', '--ipc', '--cgroupns', '--stop-signal', '--stop-timeout', '--health-cmd', '--health-interval',
  '--detach-keys', '--cidfile', '--volumes-from', '--entrypoint', '-c', '--cpu-shares', '--gpus', '--secret', '--userns', '--uts', '--sysctl', '--annotation', '--pod', '--replace', '-f', '--file', '--profile', '-T',
  '--device-cgroup-rule', '--cgroup-parent',
]);
const RUN_BOOL = new Set(['--rm', '-i', '--interactive', '-t', '--tty', '-d', '--detach', '--init', '--privileged', '--read-only', '--no-healthcheck', '--sig-proxy', '-P', '--publish-all', '-q', '--quiet', '--oom-kill-disable', '--no-deps', '--build', '--no-TTY', '--service-ports', '--use-aliases', '--tls']);
const SHORT_BOOL = new Set(['i', 't', 'd', 'P', 'q', 'T']);
const SHORT_VALUE = new Set(['e', 'v', 'p', 'w', 'u', 'l', 'h', 'm', 'a', 'c', 'f']);

type Skipped = { at: number; entrypoint?: SWord; opts: Opt[] };
/** Index of the first positional word after the options starting at `from`, the options seen, or an error. */
function skipOptions(args: readonly SWord[], from: number, value: ReadonlySet<string>, bool: ReadonlySet<string>): Skipped | string {
  let entrypoint: SWord | undefined;
  const opts: Opt[] = [];
  const done = (at: number): Skipped => ({ at, opts, ...(entrypoint ? { entrypoint } : {}) });
  for (let i = from; i < args.length; i++) {
    const w = args[i] as SWord;
    const a = t(w);
    if (a === '--') return done(i + 1);
    if (!a.startsWith('-') || a === '-') return done(i);
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (eq > 0) {
      if (name === '--entrypoint') entrypoint = { ...w, text: a.slice(eq + 1) };
      if (value.has(name) || bool.has(name)) { opts.push({ name, value: { ...w, text: a.slice(eq + 1) } }); continue; }
      return `the option ${a.slice(0, 30)} is not one the guard knows`;
    }
    if (value.has(a)) {
      const v = args[i + 1];
      if (a === '--entrypoint' && v) entrypoint = v;
      opts.push(v === undefined ? { name: a } : { name: a, value: v });
      i++; continue;
    }
    if (bool.has(a)) { opts.push({ name: a }); continue; }
    if (!a.startsWith('--') && a.length > 2) {
      if (SHORT_VALUE.has(a[1] as string)) { opts.push({ name: `-${a[1]}`, value: { ...w, text: a.slice(2) } }); continue; }
      if ([...a.slice(1)].every((c) => SHORT_BOOL.has(c))) continue;
    }
    return `the option ${a.slice(0, 30)} is not one the guard knows`;
  }
  return done(args.length);
}

/** Is the source of a `-v` spec a host path (anything but a volume name)? A spec with no `:` is an anonymous volume. */
function hostSource(spec: SWord): boolean {
  if (spec.dynamic) return true;
  const v = t(spec);
  const k = v.indexOf(':');
  if (k < 0) return false;
  const src = v.slice(0, k);
  if (src === '') return false;
  if (/^[A-Za-z]$/.test(src) && /^[\\/]/.test(v.slice(k + 1))) return true;
  return !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(src);
}
function mountIsHost(spec: SWord): boolean {
  if (spec.dynamic) return true;
  const kv = new Map<string, string>();
  for (const part of t(spec).split(',')) { const k = part.indexOf('='); kv.set((k < 0 ? part : part.slice(0, k)).trim(), k < 0 ? '' : part.slice(k + 1)); }
  const type = kv.get('type') ?? kv.get('t') ?? 'volume';
  if (type === 'bind') return true;
  if (kv.has('device') || /bind/.test(kv.get('o') ?? '') || /bind/.test(kv.get('volume-opt') ?? '')) return true;
  if (type === 'tmpfs') return false;
  const src = kv.get('source') ?? kv.get('src') ?? '';
  return src !== '' && !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(src);
}
function envRisk(o: Opt): boolean {
  if (o.value === undefined) return false;
  const text = t(o.value);
  const eq = text.indexOf('=');
  const name = eq > 0 ? text.slice(0, eq) : text;
  const val = eq > 0 ? text.slice(eq + 1) : null;
  if (o.value.dynamic) return true; // a value built at run time (a substitution can read a .env file) cannot be read
  if (val === null) return SECRET_NAME.test(name);
  if (/\.env\b/.test(val)) return true;
  if (val.includes('$')) return SECRET_NAME.test(name) || /\$\{?[A-Za-z_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|PRIVATE|AUTH)/i.test(val);
  return false;
}
const HOST_NS = set('--pid --ipc --uts --userns --cgroupns');
const ALWAYS_HOST = set('--cap-add --device --security-opt --volumes-from --device-cgroup-rule --cgroup-parent');

/** Why a run, create or exec reaches the host, or null. */
function hostAccess(opts: readonly Opt[]): string | null {
  for (const o of opts) {
    const n = o.name;
    const v = o.value === undefined ? undefined : t(o.value);
    if (n === '--privileged' && v !== 'false') return 'runs a privileged container';
    if (HOST_NS.has(n) && v === 'host') return `shares the host's namespace (${n} host)`;
    if ((n === '--network' || n === '--net') && v === 'host') return "uses the host's network (--network host)";
    if (ALWAYS_HOST.has(n)) return `asks for host access (${n})`;
    if ((n === '-v' || n === '--volume') && o.value !== undefined && hostSource(o.value)) return 'mounts a host folder (a bind mount)';
    if (n === '--mount' && o.value !== undefined && mountIsHost(o.value)) return 'mounts a host folder (a bind mount)';
    if (n === '--env-file' && v !== undefined && (o.value?.dynamic === true || SECRET_FILE.test(v))) return 'passes the values of a secret or .env file into the container';
    if ((n === '-e' || n === '--env') && envRisk(o)) return 'passes a secret value from your environment or a .env file into the container';
  }
  return null;
}

function containerCommand(args: readonly SWord[], from: number, what: string, tool: string): DevPlan {
  const o = skipOptions(args, from, RUN_VALUE, RUN_BOOL);
  if (typeof o === 'string') return reject(`${what}: ${o}, so it cannot tell where the command it runs starts`);
  const risk = hostAccess(o.opts);
  if (risk !== null) return blocked(tool, what, `${risk}, so the container is the same as your computer`);
  const target = args[o.at]; // the image, container or service
  if (target === undefined) return plain;
  const rest = args.slice(o.at + 1);
  const inner = o.entrypoint ? [o.entrypoint, ...rest] : rest;
  if (inner.length === 0) return plain;
  return { kind: 'follow', words: [...inner] };
}

function buildPlan(args: readonly SWord[], from: number, what: string, tool: string): DevPlan {
  for (let i = from; i < args.length; i++) {
    const a = t(args[i] as SWord);
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (name === '--secret' || name === '--ssh' || name === '--allow') return blocked(tool, what, `passes ${name} into the build, which can reach your secrets or the host`);
    if (name === '--build-context') {
      const v = eq > 0 ? a.slice(eq + 1) : args[i + 1] === undefined ? '' : t(args[i + 1] as SWord);
      const target = v.slice(v.indexOf('=') + 1);
      if (!target.startsWith('docker-image://') && !withinProject(target)) return blocked(tool, what, 'uses a build context outside the project');
    }
  }
  return plain;
}

const COMPOSE_G = globals(
  '-f --file -p --project-name --profile --env-file --project-directory --ansi --parallel -H --host --context --progress --tlscacert --tlscert --tlskey',
  '--verbose --compatibility --dry-run --all-resources --no-ansi --version -v --help -h --tls --tlsverify --skip-hostname-check',
);
const COMPOSE_PLAIN = set('ps logs config down ls version images help top port events pull stop rm kill pause unpause');
function composePlan(args: readonly SWord[], who: string, tool: string, c: PlanCtx): DevPlan {
  const p = findSub(args, COMPOSE_G);
  if (typeof p === 'string') return reject(`${who} ${p}`);
  const s = args[p.at];
  if (s === undefined) return plain;
  const sub = t(s);
  if (COMPOSE_PLAIN.has(sub)) return plain;
  if (c.known.has('compose') || c.known.has('docker-compose') || c.known.has('podman-compose')) return plain;
  return blocked(tool, `${who} ${sub.slice(0, 30)}`, 'starts containers from a compose file, which the project supplies');
}

function dockerPlan(args: readonly SWord[], name: string, c: PlanCtx): DevPlan {
  let i = 0;
  for (; i < args.length; i++) {
    const a = t(args[i] as SWord);
    if (!a.startsWith('-')) break;
    if (DOCKER_GLOBAL_VALUE.has(a)) { i++; continue; }
    if (a.includes('=') || ['-D', '--debug', '--tls', '--tlsverify', '--remote', '-r', '--version', '-v', '--help'].includes(a)) continue;
    return reject(`${name} was given an option the guard does not know (${a.slice(0, 30)})`);
  }
  const subW = args[i];
  if (subW === undefined) return plain;
  if (subW.dynamic) return reject(`the ${name} subcommand is built at run time`);
  let sub = t(subW);
  let from = i + 1;
  if (sub === 'compose') return composePlan(args.slice(from), `${name} compose`, 'docker-compose', c);
  if ((sub === 'container' || sub === 'image' || sub === 'buildx') && args[from] && !args[from]?.dynamic && !t(args[from] as SWord).startsWith('-')) { sub = `${sub === 'buildx' ? 'buildx ' : ''}${t(args[from] as SWord)}`; from += 1; }
  if (sub === 'run' || sub === 'create' || sub === 'exec') return containerCommand(args, from, `${name} ${sub}`, name);
  if (sub === 'build' || sub === 'buildx build' || sub === 'buildx bake' || sub === 'buildx b') return buildPlan(args, from, `${name} ${sub}`, name);
  return plain;
}

// ---- kubectl --------------------------------------------------------------------------------------

const KUBECTL_SUBS = set(
  'annotate api-resources api-versions apply attach auth autoscale certificate cluster-info completion config cordon cp create debug delete describe diff drain edit events exec explain expose get help '
  + 'kustomize label logs options patch plugin port-forward proxy replace rollout run scale set taint top uncordon version wait',
);
const KUBECTL_G = globals(
  '-n --namespace --context --kubeconfig -s --server --cluster --user --token --as --as-group --as-uid --cache-dir --certificate-authority --client-certificate --client-key --request-timeout -v --v --profile --profile-output --tls-server-name --username --password --log-flush-frequency',
  '--insecure-skip-tls-verify --warnings-as-errors --match-server-version --disable-compression --help -h --version --add-dir-header --logtostderr --alsologtostderr',
);

/** A kubeconfig in the project can run a program (`users[].user.exec`). */
function kubeconfigPlan(tool: string, args: readonly SWord[], c: PlanCtx): DevPlan | null {
  const env = c.env['KUBECONFIG'];
  const files = [...flagValues(args, ['--kubeconfig']), ...(env === undefined ? [] : [env])];
  if (files.some(anyInside)) return blocked(tool, tool, 'was given a kubeconfig file inside the project, and a kubeconfig can name a program to run');
  return null;
}

function kubectlPlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  const kc = kubeconfigPlan('kubectl', args, c);
  if (kc) return kc;
  const p = findSub(args, KUBECTL_G);
  if (typeof p === 'string') return reject(`kubectl ${p}`);
  const subW = args[p.at];
  if (subW === undefined) return plain;
  const sub = t(subW);
  if (!KUBECTL_SUBS.has(sub)) return reject(`kubectl "${sub.slice(0, 30)}" is not a kubectl command the guard knows (it may be a plugin, which is a program on your computer)`);
  if (sub === 'plugin') return reject('kubectl plugin runs a plugin program');
  if (['exec', 'debug', 'cp', 'port-forward', 'edit'].includes(sub)) return blocked('kubectl', `kubectl ${sub}`, 'runs a command in a container, copies files or opens a tunnel, or starts your editor');
  if (sub === 'run') {
    const dd = args.findIndex((w, k) => k > p.at && t(w) === '--');
    if (dd >= 0) { const inner = args.slice(dd + 1); return inner.length === 0 ? plain : { kind: 'follow', words: [...inner] }; }
  }
  if (sub === 'config' && args.some((w) => t(w).startsWith('--exec'))) return reject('kubectl config would set a program to run');
  return plain;
}

// ---- helm -----------------------------------------------------------------------------------------

const HELM_G = globals(
  '-n --namespace --kube-context --kubeconfig --kube-apiserver --kube-token --kube-as-user --kube-as-group --kube-ca-file --kube-tls-server-name --registry-config --repository-cache --repository-config --burst-limit --qps --log-level',
  '--debug --kube-insecure-skip-tls-verify -h --help --version',
);
const HELM_SUBS = set('completion create dependency dep env get help history install lint list ls package plugin pull push registry repo rollback search show status template test uninstall upgrade verify version');
function helmPlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  if (c.env['HELM_PLUGINS'] !== undefined) return blocked('helm', 'helm', 'was given HELM_PLUGINS, which points it at plugin programs');
  if (args.some((w) => t(w) === '--post-renderer' || t(w).startsWith('--post-renderer='))) return blocked('helm', 'helm', 'was given --post-renderer, a program that runs on the output');
  const kc = kubeconfigPlan('helm', args, c);
  if (kc) return kc;
  const p = findSub(args, HELM_G);
  if (typeof p === 'string') return reject(`helm ${p}`);
  const s = args[p.at];
  if (s === undefined) return plain;
  const sub = t(s);
  if (sub === 'plugin') return reject('helm plugin installs and runs plugin programs');
  if (!HELM_SUBS.has(sub)) return reject(`helm "${sub.slice(0, 30)}" is not a helm command the guard knows (it may be a plugin, which is a program on your computer)`);
  return plain;
}

// ---- infrastructure tools that load project code ----------------------------------------------------

function iacPlan(tool: string, args: readonly SWord[]): DevPlan {
  const rest = args.filter((w) => !t(w).startsWith('-chdir='));
  const first = rest[0];
  if (first === undefined) return plain;
  if (!first.dynamic && ['-help', '--help', '-h', '-version', '--version', 'version', 'help', 'fmt'].includes(t(first))) return plain;
  return blocked(tool, `${tool} ${t(first).slice(0, 30)}`, 'loads the configuration, providers or program of the project, which is code the project supplies');
}
function versionOnlyPlan(tool: string, args: readonly SWord[]): DevPlan {
  const first = args[0];
  if (first === undefined) return plain;
  if (!first.dynamic && ['version', '--version', '-version', 'help', '--help', '-h', '-help'].includes(t(first)) && args.length <= 2) return plain;
  return blocked(tool, `${tool} ${t(first).slice(0, 30)}`, 'runs the code of the project (its program, stack or functions)');
}

// ---- kind, minikube -------------------------------------------------------------------------------

const KIND_PLAIN = set('version get delete help completion load export');
function kindPlan(args: readonly SWord[]): DevPlan {
  const first = args.find((w) => !t(w).startsWith('-'));
  if (first === undefined) return plain;
  if (!first.dynamic && KIND_PLAIN.has(t(first))) return plain;
  return blocked('kind', `kind ${t(first).slice(0, 30)}`, 'builds a cluster from a config that can mount host folders');
}
const MINIKUBE_PLAIN = set('status version ip profile logs addons service node update-check help stop delete pause unpause start config completion');
function minikubePlan(args: readonly SWord[]): DevPlan {
  const first = args.find((w) => !t(w).startsWith('-'));
  if (first === undefined) return plain;
  if (first.dynamic || !MINIKUBE_PLAIN.has(t(first))) return reject(`minikube ${t(first).slice(0, 30)} opens a shell, mounts a folder or runs a program`);
  if (t(first) === 'start' && args.some((w) => t(w).startsWith('--mount') || t(w) === '--driver=none' || t(w) === '--vm-driver=none')) return reject('minikube start would mount a host folder or run without isolation');
  return plain;
}

// ---- cloud CLIs -----------------------------------------------------------------------------------

/** The value of a `--command`-style flag, when it is literal text. */
function flagString(args: readonly SWord[], names: readonly string[]): { text: string } | 'dynamic' | null {
  for (let i = 0; i < args.length; i++) {
    const a = t(args[i] as SWord);
    for (const n of names) {
      if (a === n) { const v = args[i + 1]; return v === undefined || v.dynamic ? 'dynamic' : { text: t(v) }; }
      if (a.startsWith(`${n}=`)) { return args[i]?.dynamic ? 'dynamic' : { text: a.slice(n.length + 1) }; }
    }
  }
  return null;
}

function cloudPlan(args: readonly SWord[], tool: string, blockedSubs: ReadonlySet<string>, commandFlags: readonly string[]): DevPlan {
  const hit = args.find((w) => blockedSubs.has(t(w)));
  if (hit === undefined) return plain;
  const f = flagString(args, commandFlags);
  if (f !== null && f !== 'dynamic') return { kind: 'follow-string', text: f.text };
  return reject(`${tool} ${t(hit)} runs a command on another machine or in a container, and its command cannot be read`);
}

const CLOUD_CONFIG_ENV = ['AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE', 'CLOUDSDK_CONFIG', 'AZURE_CONFIG_DIR'];
function cloudEnvPlan(tool: string, c: PlanCtx): DevPlan | null {
  for (const n of CLOUD_CONFIG_ENV) {
    const v = c.env[n];
    if (v !== undefined && insideProject(v)) return blocked(tool, tool, `was given ${n} pointing into the project, and a cloud config file can name a program to run (credential_process)`);
  }
  return null;
}

const AWS_G = globals(
  '--profile --region --output --endpoint-url --ca-bundle --cli-read-timeout --cli-connect-timeout --color --query --cli-binary-format',
  '--debug --no-verify-ssl --no-paginate --no-sign-request --no-cli-pager --no-cli-auto-prompt --cli-auto-prompt --version --help -h',
);
const GCLOUD_G = globals(
  '--project --account --configuration --format --verbosity --impersonate-service-account --billing-project --flags-file --flatten --filter --sort-by --limit --page-size --access-token-file',
  '--quiet -q --help -h --version --log-http --no-log-http --user-output-enabled --no-user-output-enabled --trace-token',
);
const AZ_G = globals('--subscription --output -o --query', '--debug --verbose --only-show-errors --help -h --version');

function awsPlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  const env = cloudEnvPlan('aws', c);
  if (env) return env;
  const p = findSub(args, AWS_G);
  if (typeof p === 'string') return reject(`aws ${p}`);
  const texts = args.map(t);
  if (texts.includes('configure') && texts.some((x) => /credential_process/i.test(x))) return reject('aws configure would set a credential_process, a program that runs on every call');
  const ssh = texts.includes('ssh') && (texts.includes('ec2-instance-connect') || texts.includes('emr'));
  if (ssh) return reject('aws ssh opens a shell on another machine');
  return cloudPlan(args, 'aws', set('start-session send-command execute-command start-command-session'), ['--command']);
}
function gcloudPlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  const env = cloudEnvPlan('gcloud', c);
  if (env) return env;
  const p = findSub(args, GCLOUD_G);
  if (typeof p === 'string') return reject(`gcloud ${p}`);
  const texts = args.map(t);
  if (texts[p.at] === 'components' && texts.some((x) => ['install', 'update', 'reinstall', 'repair'].includes(x))) return reject('gcloud components installs programs');
  return cloudPlan(args, 'gcloud', set('ssh'), ['--command']);
}
function azPlan(args: readonly SWord[], c: PlanCtx): DevPlan {
  const env = cloudEnvPlan('az', c);
  if (env) return env;
  const p = findSub(args, AZ_G);
  if (typeof p === 'string') return reject(`az ${p}`);
  const texts = args.map(t);
  if (texts[p.at] === 'extension' && texts.some((x) => ['add', 'update'].includes(x))) return reject('az extension installs extension code');
  return cloudPlan(args, 'az', set('ssh run-command exec invoke'), ['--exec-command', '--command']);
}

// ---- gh -------------------------------------------------------------------------------------------

const GH_SUBS = set(
  'alias api attestation auth browse cache codespace completion config extension gist gpg-key help issue label licenses org pr project release repo ruleset run search secret ssh-key status variable version workflow',
);
const GH_G = globals('-R --repo', '--help -h --version');
function ghPlan(args: readonly SWord[]): DevPlan {
  const p = findSub(args, GH_G);
  if (typeof p === 'string') return reject(`gh ${p}`);
  const subW = args[p.at];
  if (subW === undefined) return plain;
  const sub = t(subW);
  if (!GH_SUBS.has(sub)) return reject(`gh "${sub.slice(0, 30)}" is not a gh command the guard knows (it may be an extension, which is a program on your computer)`);
  const restW = args.slice(p.at + 1);
  const rest = restW.map(t);
  const second = rest.find((x) => !x.startsWith('-'));
  if (sub === 'extension' && ['exec', 'install', 'upgrade', 'create'].includes(second ?? '')) return reject(`gh extension ${second} runs extension code`);
  if (sub === 'alias' && (second === 'set' || second === 'import') && rest.some((x) => x.startsWith('!') || x === '--shell' || x === '-s')) return reject('gh alias would set a shell alias');
  if (sub === 'codespace' && second === 'ssh') return reject('gh codespace ssh opens a shell on another machine');
  if (sub === 'config' && second === 'set' && ['editor', 'pager', 'browser'].includes(rest.filter((x) => !x.startsWith('-'))[1] ?? '')) return reject('gh config would set a program to run');
  if (sub === 'api') {
    const inputs = flagValues(restW, ['--input']);
    const fields = flagValues(restW, ['-F', '--field']).filter((v) => v.includes('=@')).map((v) => v.slice(v.indexOf('=@') + 2));
    if ([...inputs, ...fields].some((f) => SECRET_FILE.test(f) || /[$`]/.test(f))) return reject('gh api would send the content of a secret file');
  }
  return plain;
}

// ---- brew -----------------------------------------------------------------------------------------

const BREW_G = globals('', '-d --debug -v --verbose -q --quiet -f --force --version --help -h --prefix --cellar --cache --repository --repo --env --config --caskroom');
const BREW_SUBS = set(
  'install reinstall upgrade uninstall remove rm list ls info search update outdated leaves deps uses tap untap tap-info pin unpin link unlink doctor config cleanup autoremove fetch desc home services '
  + 'analytics commands completions casks formulae log missing options shellenv help version cat',
);
function brewPlan(args: readonly SWord[]): DevPlan {
  const p = findSub(args, BREW_G);
  if (typeof p === 'string') return reject(`brew ${p}`);
  const subW = args[p.at];
  if (subW === undefined) return plain;
  const sub = t(subW);
  if (['ruby', 'irb', 'sh', 'shell', 'edit', 'pry', 'bundle', 'audit', 'style', 'test', 'readall', 'create', 'extract'].includes(sub)) return reject(`brew ${sub} runs code or a shell`);
  if (!BREW_SUBS.has(sub)) return reject(`brew "${sub.slice(0, 30)}" is not a brew command the guard knows (it may be an external command, which is a program on your computer)`);
  if (['install', 'reinstall', 'upgrade', 'fetch', 'tap'].includes(sub)) {
    const bad = args.slice(p.at + 1).find((w) => !t(w).startsWith('-') && (w.dynamic || looksLocal(t(w), /\.rb$/i)));
    if (bad) return blocked('brew', `brew ${sub}`, 'installs from a local path, a URL or a .rb file, which is Ruby code that runs on your computer');
  }
  return plain;
}

// ---- system package managers ----------------------------------------------------------------------

function packagePlan(tool: string, args: readonly SWord[]): DevPlan {
  const texts = args.map(t);
  if (texts.some((x) => ['-o', '--option', '-c', '--config', '--config-file', '--setopt', '--repofrompath'].includes(x) || x.startsWith('--option=') || x.startsWith('--setopt=') || x.startsWith('--config='))) {
    return blocked(tool, tool, 'was given a configuration option, which can run a program before or after the install');
  }
  const bad = args.find((w) => !t(w).startsWith('-') && (w.dynamic || looksLocal(t(w), /\.(?:deb|rpm|apk)$/i)));
  if (bad) return blocked(tool, tool, 'installs a local package file or a URL, which runs install scripts as root');
  return plain;
}

/** What the table says about one command of a listed tool. */
export function devToolPlan(prog: string, args: readonly SWord[], ctx: Partial<PlanCtx> = {}): DevPlan {
  const c: PlanCtx = { env: ctx.env ?? {}, known: ctx.known ?? userKnownPrograms() };
  if (c.known.has(prog)) return plain;
  switch (prog) {
    case 'docker': case 'podman': case 'nerdctl': return dockerPlan(args, prog, c);
    case 'docker-compose': case 'podman-compose': return composePlan(args, prog, prog, c);
    case 'kubectl': return kubectlPlan(args, c);
    case 'helm': return helmPlan(args, c);
    case 'kind': return kindPlan(args);
    case 'minikube': return minikubePlan(args);
    case 'terraform': case 'tofu': return iacPlan(prog, args);
    case 'pulumi': case 'cdk': case 'sam': case 'serverless': case 'sls': return versionOnlyPlan(prog, args);
    case 'aws': return awsPlan(args, c);
    case 'gcloud': return gcloudPlan(args, c);
    case 'az': return azPlan(args, c);
    case 'gh': return ghPlan(args);
    case 'brew': return brewPlan(args);
    case 'apt': case 'apt-get': case 'dpkg': case 'yum': case 'dnf': case 'apk': return packagePlan(prog, args);
    default: return reject(unknownProgramReason(prog.slice(0, 40)));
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
