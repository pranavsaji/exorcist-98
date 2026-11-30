/**
 * dev-tools.ts (m18-fixup, FX-4)
 *
 * Common developer CLIs the shell guard did not know, so `guard-run-scripts` blocked ordinary commands such
 * as `docker build .`, `kubectl get pods`, `terraform plan` and `brew install jq`. Fail-closed stays for
 * anything that can run another command. For each tool listed here:
 *
 * - a subcommand that runs a command or a shell (`docker run ... sh -c`, `kubectl exec -- ...`,
 *   `aws ecs execute-command`, `gh extension exec`) is followed when its command arguments can be parsed,
 *   and blocked when they cannot;
 * - every other subcommand is allowed after the normal checks (readers, secrets, network).
 *
 * `terraform` and `helm` run code only through their configuration, which the secret and script guards read,
 * so they are plain programs here.
 *
 * Also here: the user-level list of extra programs (`known-programs.json` in the user config folder). It is
 * never read from a repository: a project cannot ship its own allowance.
 */
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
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

const plain: DevPlan = { kind: 'plain' };
const reject = (reason: string): DevPlan => ({ kind: 'reject', reason });

/** Tools in the table. */
export const DEV_TOOLS: ReadonlySet<string> = new Set([
  'docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose', 'kubectl', 'helm', 'kind', 'minikube', 'terraform', 'tofu', 'pulumi',
  'aws', 'gcloud', 'az', 'gh', 'brew', 'apt', 'apt-get', 'dpkg', 'yum', 'dnf', 'apk', 'cdk', 'sam',
]);

const t = (w: SWord): string => w.text;

// ---- docker / podman ----------------------------------------------------------------------------

const DOCKER_GLOBAL_VALUE = new Set(['-H', '--host', '--context', '-c', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey', '--connection', '--url', '--identity']);
const RUN_VALUE = new Set([
  '-e', '--env', '-v', '--volume', '-p', '--publish', '-w', '--workdir', '-u', '--user', '--name', '--network', '--net', '--env-file', '-l', '--label', '--mount', '--platform', '-m', '--memory',
  '--cpus', '--restart', '--add-host', '--cap-add', '--cap-drop', '--device', '--hostname', '-h', '--pull', '--runtime', '--shm-size', '--tmpfs', '--ulimit', '-a', '--attach', '--log-driver',
  '--log-opt', '--security-opt', '--group-add', '--expose', '--ip', '--dns', '--link', '--pid', '--ipc', '--cgroupns', '--stop-signal', '--stop-timeout', '--health-cmd', '--health-interval',
  '--detach-keys', '--cidfile', '--volumes-from', '--entrypoint', '-c', '--cpu-shares', '--gpus', '--secret', '--userns', '--uts', '--sysctl', '--annotation', '--pod', '--replace', '-f', '--file', '--profile', '-T',
]);
const RUN_BOOL = new Set(['--rm', '-i', '--interactive', '-t', '--tty', '-d', '--detach', '--init', '--privileged', '--read-only', '--no-healthcheck', '--sig-proxy', '-P', '--publish-all', '-q', '--quiet', '--oom-kill-disable', '--no-deps', '--build', '--no-TTY', '--service-ports', '--use-aliases', '--tls']);
const SHORT_BOOL = new Set(['i', 't', 'd', 'P', 'q', 'T']);
const SHORT_VALUE = new Set(['e', 'v', 'p', 'w', 'u', 'l', 'h', 'm', 'a', 'c', 'f']);

/** Index of the first positional word after the options starting at `from`, or an error. */
function skipOptions(args: readonly SWord[], from: number, value: ReadonlySet<string>, bool: ReadonlySet<string>): { at: number; entrypoint?: SWord } | string {
  let entrypoint: SWord | undefined;
  for (let i = from; i < args.length; i++) {
    const a = t(args[i] as SWord);
    if (a === '--') return { at: i + 1, ...(entrypoint ? { entrypoint } : {}) };
    if (!a.startsWith('-') || a === '-') return { at: i, ...(entrypoint ? { entrypoint } : {}) };
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (eq > 0) {
      if (name === '--entrypoint') entrypoint = { ...(args[i] as SWord), text: a.slice(eq + 1) };
      if (value.has(name) || bool.has(name)) continue;
      return `the option ${a.slice(0, 30)} is not one the guard knows`;
    }
    if (value.has(a)) {
      if (a === '--entrypoint' && args[i + 1]) entrypoint = args[i + 1] as SWord;
      i++; continue;
    }
    if (bool.has(a)) continue;
    if (!a.startsWith('--') && a.length > 2) {
      if (SHORT_VALUE.has(a[1] as string)) continue;
      if ([...a.slice(1)].every((c) => SHORT_BOOL.has(c))) continue;
    }
    return `the option ${a.slice(0, 30)} is not one the guard knows`;
  }
  return { at: args.length, ...(entrypoint ? { entrypoint } : {}) };
}

function containerCommand(args: readonly SWord[], from: number, what: string, value: ReadonlySet<string> = RUN_VALUE): DevPlan {
  const o = skipOptions(args, from, value, RUN_BOOL);
  if (typeof o === 'string') return reject(`${what}: ${o}, so it cannot tell where the command it runs starts`);
  const target = args[o.at]; // the image, container or service
  if (target === undefined) return plain;
  const rest = args.slice(o.at + 1);
  const inner = o.entrypoint ? [o.entrypoint, ...rest] : rest;
  if (inner.length === 0) return plain;
  return { kind: 'follow', words: [...inner] };
}

function dockerPlan(args: readonly SWord[], name: string): DevPlan {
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
  if (sub === 'compose') {
    const cv = new Set(['-f', '--file', '-p', '--project-name', '--profile', '--env-file', '--project-directory', '--ansi', '--parallel']);
    while (from < args.length && t(args[from] as SWord).startsWith('-')) from += cv.has(t(args[from] as SWord)) ? 2 : 1;
    const s2 = args[from];
    if (s2 === undefined) return plain;
    if (s2.dynamic) return reject(`the ${name} compose subcommand is built at run time`);
    sub = t(s2); from += 1;
  } else if (sub === 'container' && args[from] && !args[from]?.dynamic && !t(args[from] as SWord).startsWith('-')) { sub = t(args[from] as SWord); from += 1; }
  if (sub === 'run' || sub === 'create' || sub === 'exec') return containerCommand(args, from, `${name} ${sub}`);
  return plain;
}

// ---- kubectl --------------------------------------------------------------------------------------

const KUBECTL_SUBS = new Set([
  'annotate', 'api-resources', 'api-versions', 'apply', 'attach', 'auth', 'autoscale', 'certificate', 'cluster-info', 'completion', 'config', 'cordon', 'cp', 'create', 'debug', 'delete', 'describe',
  'diff', 'drain', 'edit', 'events', 'exec', 'explain', 'expose', 'get', 'help', 'kustomize', 'label', 'logs', 'options', 'patch', 'plugin', 'port-forward', 'proxy', 'replace', 'rollout', 'run', 'scale',
  'set', 'taint', 'top', 'uncordon', 'version', 'wait',
]);
const KUBECTL_VALUE = new Set(['-n', '--namespace', '--context', '--kubeconfig', '-s', '--server', '--cluster', '--user', '--token', '--as', '--as-group', '--cache-dir', '--certificate-authority', '--client-certificate', '--client-key', '--request-timeout', '-v', '--v', '--profile', '--tls-server-name']);

function kubectlPlan(args: readonly SWord[]): DevPlan {
  let i = 0;
  for (; i < args.length; i++) {
    const a = t(args[i] as SWord);
    if (!a.startsWith('-')) break;
    if (KUBECTL_VALUE.has(a)) i++;
  }
  const subW = args[i];
  if (subW === undefined) return plain;
  if (subW.dynamic) return reject('the kubectl subcommand is built at run time');
  const sub = t(subW);
  if (!KUBECTL_SUBS.has(sub)) return reject(`kubectl "${sub.slice(0, 30)}" is not a kubectl command the guard knows (it may be a plugin, which is a program on your computer)`);
  if (sub === 'plugin') return reject('kubectl plugin runs a plugin program');
  if (sub === 'exec' || sub === 'run' || sub === 'debug') {
    const dd = args.findIndex((w, k) => k > i && t(w) === '--');
    if (dd >= 0) {
      const inner = args.slice(dd + 1);
      return inner.length === 0 ? plain : { kind: 'follow', words: [...inner] };
    }
    if (sub === 'exec') return reject('kubectl exec has no "--" before its command, so it cannot tell where the command starts');
  }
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

function cloudPlan(args: readonly SWord[], tool: string, blocked: ReadonlySet<string>, commandFlags: readonly string[]): DevPlan {
  const hit = args.find((w) => blocked.has(t(w)));
  if (hit === undefined) return plain;
  const f = flagString(args, commandFlags);
  if (f !== null && f !== 'dynamic') return { kind: 'follow-string', text: f.text };
  return reject(`${tool} ${t(hit)} runs a command on another machine or in a container, and its command cannot be read`);
}

function awsPlan(args: readonly SWord[]): DevPlan {
  const texts = args.map(t);
  if (texts.includes('configure') && texts.some((x) => /credential_process/i.test(x))) return reject('aws configure would set a credential_process, a program that runs on every call');
  const blocked = new Set(['start-session', 'send-command', 'execute-command', 'start-command-session']);
  const ssh = texts.includes('ssh') && (texts.includes('ec2-instance-connect') || texts.includes('emr'));
  if (ssh) return reject('aws ssh opens a shell on another machine');
  return cloudPlan(args, 'aws', blocked, ['--command']);
}

// ---- gh -------------------------------------------------------------------------------------------

const GH_SUBS = new Set([
  'alias', 'api', 'attestation', 'auth', 'browse', 'cache', 'codespace', 'completion', 'config', 'extension', 'gist', 'gpg-key', 'help', 'issue', 'label', 'licenses', 'org', 'pr', 'project', 'release', 'repo',
  'ruleset', 'run', 'search', 'secret', 'ssh-key', 'status', 'variable', 'version', 'workflow',
]);
function ghPlan(args: readonly SWord[]): DevPlan {
  const subW = args.find((w) => !t(w).startsWith('-'));
  if (subW === undefined) return plain;
  if (subW.dynamic) return reject('the gh subcommand is built at run time');
  const sub = t(subW);
  if (!GH_SUBS.has(sub)) return reject(`gh "${sub.slice(0, 30)}" is not a gh command the guard knows (it may be an extension, which is a program on your computer)`);
  const rest = args.slice(args.indexOf(subW) + 1).map(t);
  const second = rest.find((x) => !x.startsWith('-'));
  if (sub === 'extension' && ['exec', 'install', 'upgrade', 'create'].includes(second ?? '')) return reject(`gh extension ${second} runs extension code`);
  if (sub === 'alias' && (second === 'set' || second === 'import') && rest.some((x) => x.startsWith('!') || x === '--shell' || x === '-s')) return reject('gh alias would set a shell alias');
  if (sub === 'codespace' && second === 'ssh') return reject('gh codespace ssh opens a shell on another machine');
  return plain;
}

// ---- brew -----------------------------------------------------------------------------------------

function brewPlan(args: readonly SWord[]): DevPlan {
  const sub = args.find((w) => !t(w).startsWith('-'));
  if (sub === undefined) return plain;
  if (sub.dynamic) return reject('the brew subcommand is built at run time');
  if (['ruby', 'irb', 'sh', 'shell', 'edit', 'pry'].includes(t(sub))) return reject(`brew ${t(sub)} runs code or a shell`);
  return plain;
}

/** What the table says about one command of a listed tool. */
export function devToolPlan(prog: string, args: readonly SWord[]): DevPlan {
  switch (prog) {
    case 'docker': case 'podman': case 'nerdctl': return dockerPlan(args, prog);
    case 'docker-compose': case 'podman-compose': {
      const sub = args.find((w) => !t(w).startsWith('-'));
      return sub !== undefined && (t(sub) === 'run' || t(sub) === 'exec') ? containerCommand(args, args.indexOf(sub) + 1, `${prog} ${t(sub)}`) : plain;
    }
    case 'kubectl': return kubectlPlan(args);
    case 'helm': return args.some((w) => t(w) === 'plugin') ? reject('helm plugin installs and runs plugin programs') : plain;
    case 'minikube': return args.some((w) => t(w) === 'ssh') ? reject('minikube ssh opens a shell on another machine') : plain;
    case 'aws': return awsPlan(args);
    case 'gcloud': return cloudPlan(args, 'gcloud', new Set(['ssh']), ['--command']);
    case 'az': return cloudPlan(args, 'az', new Set(['ssh', 'run-command', 'exec', 'invoke']), ['--exec-command', '--command']);
    case 'gh': return ghPlan(args);
    case 'brew': return brewPlan(args);
    default: return plain; // terraform, tofu, pulumi, kind, helm, apt, dpkg, yum, dnf, apk, cdk, sam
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
    const set = new Set(names.filter((n) => NAME.test(n)).map((n) => n.toLowerCase()));
    cache.set(path, { mtime: st.mtimeMs, set });
    return set;
  } catch {
    return new Set();
  }
}
