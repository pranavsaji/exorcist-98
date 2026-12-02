/**
 * package-pin.ts (EX-010, m20-config)
 *
 * Which package or image an MCP server entry runs, and whether that reference is pinned.
 * Pure: a server object goes in, a string comes out. Nothing is fetched.
 *
 * A reference is pinned when it names one exact build:
 *   npm   name@1.2.3 (a full version; a pre-release such as 1.2.3-beta.1 is exact too)
 *   PyPI  name==1.2 or name@1.2 (uv accepts both)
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
/** docker/podman run flags that take a value (the image comes after them). */
const DOCKER_VALUE_FLAGS = new Set([
  '-e', '--env', '--env-file', '-v', '--volume', '--mount', '--name', '--network', '--net', '-p', '--publish',
  '-w', '--workdir', '-u', '--user', '--entrypoint', '-l', '--label', '--add-host', '--platform', '--pull',
  '--restart', '-m', '--memory', '--cpus', '-h', '--hostname', '--device', '--cap-add', '--cap-drop',
  '--security-opt', '--tmpfs', '--ulimit', '--log-driver', '--log-opt', '--dns', '--runtime', '--gpus',
  '--ipc', '--pid', '--shm-size', '--stop-signal', '--userns', '--volumes-from', '--link', '--expose', '--cidfile',
]);

const baseName = (cmd: string): string => (cmd.replace(/\\/g, '/').split('/').pop() ?? cmd).toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '');

/** The image a `docker run` / `podman run` argument list starts. */
function dockerRunImage(args: readonly string[]): string | null {
  const run = args.indexOf('run');
  if (run === -1) return null;
  for (let i = run + 1; i < args.length; i++) {
    const a = args[i] as string;
    if (a === '--') continue;
    if (a.startsWith('-')) { if (!a.includes('=') && DOCKER_VALUE_FLAGS.has(a)) i++; continue; }
    return a;
  }
  return null;
}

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
  if (CONTAINERS.has(base)) return dockerRunImage(a);
  return null;
}

const EXACT_VERSION = /^v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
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
  if (s === '' || s.length > 300) return false;
  if (/^(?:\.{0,2}\/|~\/|[a-z][a-z0-9+.-]*:\/\/|git\+|file:|[A-Za-z]:[\\/])/i.test(s)) return false;
  if (/@sha256:[0-9a-f]{64}$/i.test(s)) return false;
  const py = PY_SPEC.exec(s);
  if (py) {
    const op = py[3] ?? '';
    const ver = (py[4] ?? '').trim();
    return !((op === '==' || op === '===') && EXACT_VERSION.test(ver));
  }
  const npm = NPM_SPEC.exec(s);
  if (npm) {
    const ver = npm[3];
    if (ver === undefined || ver === '') return true;
    return !EXACT_VERSION.test(ver);
  }
  const img = IMAGE_SPEC.exec(s);
  if (img) {
    const tag = img[1];
    return tag === undefined || MOVING_TAGS.test(tag);
  }
  return false;
}
