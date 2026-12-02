/**
 * package-pin.ts (EX-010, m20-config)
 *
 * Which package or image an MCP server entry runs, and whether that reference is pinned.
 * Pure: a server object goes in, a string comes out. Nothing is fetched.
 *
 * A reference is pinned when it names one exact build:
 *   npm   name@1.2.3 (all three parts: npm reads name@1.2 as a range; 1.2.3-beta.1 is exact too)
 *   PyPI  name==1.2 (any release length after ==)
 *   image name@sha256:<digest>, or name:<tag> where the tag is a version and not a moving
 *         name such as latest, main or nightly
 * Not pinned: no version at all, a dist-tag (@latest, @next, @beta, @canary or any other
 * word), a range (^1.2.0, ~1.2, 1.x, *, >=1, 1 || 2), or an image with no tag or :latest.
 * The newest version or tag can be replaced by whoever publishes it, and the next launch
 * runs the new code with the server's keys.
 */
import { packageArg } from './scanner/signature-engine.js';
import { unwrapLaunch } from './capabilities.js';

const NPM_RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx']);
const CONTAINERS = new Set(['docker', 'podman']);
/**
 * docker/podman run options that take a value (docker run --help, podman run --help). An option that is
 * in neither list makes the image unknown, and an unknown image is reported (fail closed): guessing
 * would let `--some-new-flag value image:latest` pass as a pinned "value".
 */
const DOCKER_VALUE_FLAGS = new Set([
  '--add-host', '--annotation', '-a', '--attach', '--blkio-weight', '--blkio-weight-device', '--cap-add', '--cap-drop',
  '--cgroup-parent', '--cgroupns', '--cidfile', '--cpu-period', '--cpu-quota', '--cpu-rt-period', '--cpu-rt-runtime',
  '-c', '--cpu-shares', '--cpus', '--cpuset-cpus', '--cpuset-mems', '--detach-keys', '--device', '--device-cgroup-rule',
  '--device-read-bps', '--device-read-iops', '--device-write-bps', '--device-write-iops', '--dns', '--dns-option',
  '--dns-search', '--domainname', '--entrypoint', '-e', '--env', '--env-file', '--expose', '--gpus', '--group-add',
  '--health-cmd', '--health-interval', '--health-retries', '--health-start-interval', '--health-start-period',
  '--health-timeout', '-h', '--hostname', '--ip', '--ip6', '--ipc', '--isolation', '--kernel-memory', '-l', '--label',
  '--label-file', '--link', '--link-local-ip', '--log-driver', '--log-opt', '--mac-address', '-m', '--memory',
  '--memory-reservation', '--memory-swap', '--memory-swappiness', '--mount', '--name', '--network', '--net',
  '--network-alias', '--net-alias', '--oom-score-adj', '--pid', '--pids-limit', '--platform', '-p', '--publish',
  '--pull', '--restart', '--runtime', '--security-opt', '--shm-size', '--stop-signal', '--stop-timeout',
  '--storage-opt', '--sysctl', '--tmpfs', '-u', '--user', '--ulimit', '--userns', '--uts', '-v', '--volume',
  '--volume-driver', '--volumes-from', '-w', '--workdir',
  // podman
  '--arch', '--authfile', '--cgroup-conf', '--cgroups', '--chrootdirs', '--conmon-pidfile', '--creds', '--decryption-key',
  '--env-merge', '--gidmap', '--hostuser', '--image-volume', '--init-path', '--log-level', '--os', '--passwd-entry',
  '--personality', '--pod', '--pod-id-file', '--preserve-fds', '--requires', '--sdnotify', '--seccomp-policy', '--secret',
  '--subgidname', '--subuidname', '--systemd', '--timeout', '--tz', '--uidmap', '--umask', '--unsetenv', '--variant', '--workdir',
]);
/** docker/podman run options that take no value. */
const DOCKER_BOOL_FLAGS = new Set([
  '-d', '--detach', '-i', '--interactive', '-t', '--tty', '--rm', '--init', '--privileged', '--read-only', '-P',
  '--publish-all', '--no-healthcheck', '--oom-kill-disable', '--sig-proxy', '--disable-content-trust', '-q', '--quiet',
  '--use-api-socket', '--replace', '--no-hosts', '--http-proxy', '--read-only-tmpfs', '--rmi', '--env-host', '--tls-verify',
]);
const DOCKER_SHORT_VALUE = new Set(['a', 'c', 'e', 'h', 'l', 'm', 'p', 'u', 'v', 'w']);
const DOCKER_SHORT_BOOL = new Set(['d', 'i', 't', 'P', 'q']);
/** A container image reference: [registry[:port]/]path[:tag][@sha256:digest]. */
const IMAGE_REF = /^(?:[a-z0-9.-]+(?::\d+)?\/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*(?::[\w][\w.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$/;

/**
 * The image a `docker run` / `podman run` argument list starts. `unknown` when an option is not known
 * or the argument taken as the image is not an image reference: the caller reports that (fail closed).
 */
function dockerRunImage(args: readonly string[]): { image: string } | { unknown: string } | null {
  const run = args.indexOf('run');
  if (run === -1) return null;
  const all = args.join(' ');
  for (let i = run + 1; i < args.length; i++) {
    const a = args[i] as string;
    if (a === '--') continue;
    if (a.startsWith('--')) {
      if (a.includes('=')) continue;
      if (DOCKER_VALUE_FLAGS.has(a)) { i++; continue; }
      if (DOCKER_BOOL_FLAGS.has(a)) continue;
      return { unknown: all };
    }
    if (a.startsWith('-') && a.length > 1) {
      // A cluster of short options (-it, -dit, -p8080:80, -e X).
      let takesNext = false;
      for (let k = 1; k < a.length; k++) {
        const c = a[k] as string;
        if (DOCKER_SHORT_BOOL.has(c)) continue;
        if (DOCKER_SHORT_VALUE.has(c)) { takesNext = k === a.length - 1; break; }
        return { unknown: all };
      }
      if (takesNext) i++;
      continue;
    }
    return IMAGE_REF.test(a) ? { image: a } : { unknown: all };
  }
  return { unknown: all };
}

const baseName = (cmd: string): string => (cmd.replace(/\\/g, '/').split('/').pop() ?? cmd).toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '');

/**
 * The package or image reference a server entry runs: `npx -y pkg@1`, `uvx --from pkg==1 tool`,
 * `pnpm dlx pkg`, `yarn dlx pkg`, `npm exec pkg`, `pipx run pkg`, `docker run ... image:tag`, also
 * behind `bash -c "..."` or `env X=1 ...`. Null for anything else (a local script, a URL server).
 */
export function serverPackageRef(server: unknown): string | null {
  if (typeof server !== 'object' || server === null || Array.isArray(server)) return null;
  const s = server as Record<string, unknown>;
  if (typeof s['command'] !== 'string') return null;
  const rawArgs = Array.isArray(s['args']) ? s['args'] : [];
  if (!rawArgs.every((a): a is string => typeof a === 'string')) return null;
  // A whole command line in "command" with no args ("npx -y pkg@latest").
  let command = s['command'];
  let args: string[] = rawArgs;
  if (args.length === 0 && /\s/.test(command.trim())) {
    const parts = command.trim().split(/\s+/);
    command = parts[0] ?? '';
    args = parts.slice(1);
  }
  const l = unwrapLaunch(command, args);
  if (l.url !== null) return null;
  const base = baseName(l.command);
  const a = l.args.filter((x) => x !== '--');
  if (NPM_RUNNERS.has(base)) return packageArg(a);
  if ((base === 'pnpm' || base === 'yarn') && a[0] === 'dlx') return packageArg(a.slice(1));
  if (base === 'npm' && (a[0] === 'exec' || a[0] === 'x')) return packageArg(a.slice(1));
  if (base === 'pipx' && a[0] === 'run') return packageArg(a.slice(1));
  if (CONTAINERS.has(base)) {
    const r = dockerRunImage(a);
    if (r === null) return null;
    // An option this parser does not know: the image cannot be told apart from its value. Reported as
    // the whole command (isUnpinnedRef treats it as not pinned).
    return 'image' in r ? r.image : `${base} ${r.unknown}`;
  }
  return null;
}

/** npm: exactly major.minor.patch (npm reads `pkg@1.2` as the range 1.2.x). */
const EXACT_NPM = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
/** Python (`==`): a release of any length (0.6, 2025.1.7, 1.0.0rc1). */
const EXACT_PY = /^v?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?$/i;
const PY_SPEC = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|>=|<=|~=|!=|>|<)\s*(\S.*)$/;
const NPM_SPEC = /^(?:(?:npm|jsr|pypi):)?(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+(\[[^\]]*\])?(?:@(.*))?$/i;
const IMAGE_SPEC = /^(?:[a-z0-9.-]+(?::\d+)?\/)?[a-z0-9._-]+(?:\/[a-z0-9._-]+)*(?::([\w][\w.-]{0,127}))?$/i;
/** Image tags that move to new builds by design. */
const MOVING_TAGS = /^(?:latest|main|master|edge|nightly|dev|develop|stable|beta|alpha|canary|next|rc|unstable|current|lts|release|head|trunk|preview|snapshot)$/i;

/**
 * True when `spec` (a package or image reference) does not name one exact build. Paths, URLs and
 * git references are not registry packages and return false (other rules look at those).
 */
export function isUnpinnedRef(spec: string): boolean {
  const s = spec.trim();
  // A docker/podman command whose image could not be picked out (an unknown option): never provably
  // pinned, whatever digest appears in it (an env value or a label can hold one) and however long it is.
  if (/^(?:docker|podman) run\b/.test(s)) return true;
  if (s === '' || s.length > 300) return false;
  if (/^(?:\.{0,2}\/|~\/|[a-z][a-z0-9+.-]*:\/\/|git\+|file:|[A-Za-z]:[\\/])/i.test(s)) return false;
  if (/@sha256:[0-9a-f]{64}$/i.test(s)) return false;
  const py = PY_SPEC.exec(s);
  if (py) {
    const op = py[3] ?? '';
    const ver = (py[4] ?? '').trim();
    return !((op === '==' || op === '===') && EXACT_PY.test(ver));
  }
  const npm = NPM_SPEC.exec(s);
  if (npm) {
    const ver = npm[3];
    if (ver === undefined || ver === '') return true;
    return !EXACT_NPM.test(ver);
  }
  const img = IMAGE_SPEC.exec(s);
  if (img) {
    const tag = img[1];
    return tag === undefined || MOVING_TAGS.test(tag);
  }
  return false;
}
