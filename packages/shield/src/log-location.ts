/**
 * Where the event log of a state folder lives (m19-log, LG-1; known limitation S-028).
 *
 * On a local state folder the log is in the state folder, as always. When the state folder is on a network
 * file system, or its kind cannot be told (unknown counts as network), the log, its lock, its rotation and the
 * chain's head and genesis files go to a local folder:
 *
 *   <base>/exorcist-98-<uid>/events-<first 16 hex of sha256(real state folder path)>
 *
 * base: `os.tmpdir()` on macOS, `/var/tmp` on Linux, `%LOCALAPPDATA%` on Windows. The folder is made with mode
 * 0700 and, before any write, must be a real folder owned by this user that others cannot write to.
 *
 * The folder is always derived from the state folder's real path by this function. The `events.location` file
 * left in the state folder is a note for a person and is never read by any code.
 */
import { createHash } from 'node:crypto';
import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, realpathSync, writeSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { isNetworkFs } from './fs-kind.js';

export type LocationDeps = {
  /** The probe, injectable for tests. Default: `isNetworkFs`. */
  isNetworkFs?: (dir: string) => boolean | null;
  platform?: NodeJS.Platform;
  /** The local folder that holds `exorcist-98-<uid>`. Default: per platform, see above. */
  base?: string;
  /** Linux only, for tests: the shared folder tried first instead of `/var/tmp`. */
  sharedBase?: string;
  /** The user id the folder must belong to. Default: this process's. */
  uid?: number;
  env?: NodeJS.ProcessEnv;
};

export type LogLocation =
  | { ok: true; dir: string; moved: boolean; /** Why the log was moved, in words. */ reason?: string }
  | { ok: false; error: string };

let hook: LocationDeps | null = null;

/** A test hook: dependencies used by every caller that does not pass its own (the console and verify-log included). */
export function setLogLocationDeps(d: LocationDeps | null): void {
  hook = d;
}

const processUid = (): number | undefined => (typeof process.getuid === 'function' ? process.getuid() : undefined);

/** The nearest folder at or above `p` that exists, so a folder not made yet can still be probed. */
function existingAncestor(p: string): string {
  let cur = resolve(p);
  for (let i = 0; i < 64 && !existsSync(cur); i++) {
    const up = dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return cur;
}

/** The real path of the state folder, also when it does not exist yet (the real path of the part that does). */
function realPathOf(p: string): string {
  const abs = resolve(p);
  const anc = existingAncestor(abs);
  let real = anc;
  try { real = realpathSync(anc); } catch { /* use as is */ }
  return anc === abs ? real : join(real, abs.slice(anc.length));
}

/**
 * The local folders that may hold `exorcist-98-<uid>`, in order. On Linux `/var/tmp` is shared, so another user
 * could make the predictable folder first; then the per-user runtime folder (`XDG_RUNTIME_DIR`, private and
 * local, but emptied at logout) is used instead (m19 review). macOS `os.tmpdir()` is already per user.
 */
function basesFor(platform: NodeJS.Platform, d: LocationDeps): string[] {
  if (d.base !== undefined) return [d.base];
  const env = d.env ?? process.env;
  if (platform === 'win32') {
    const la = env['LOCALAPPDATA'];
    return la !== undefined && la !== '' ? [la] : [];
  }
  if (platform === 'darwin') return [tmpdir()];
  const run = env['XDG_RUNTIME_DIR'];
  const shared = d.sharedBase ?? '/var/tmp';
  return run !== undefined && run.startsWith('/') ? [shared, run] : [shared];
}

function userLabel(uid: number | undefined): string {
  if (uid !== undefined) return String(uid);
  let name = 'user';
  try { name = userInfo().username; } catch { /* keep the default */ }
  return name.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 32) || 'user';
}

/** Is `dir` a real folder of this user that others cannot write to? A problem in words, or null. */
function problemWith(dir: string, uid: number | undefined, windows: boolean): string | null {
  let st;
  try { st = lstatSync(dir); } catch { return `${dir} could not be inspected`; }
  if (st.isSymbolicLink()) return `${dir} is a symbolic link`;
  if (!st.isDirectory()) return `${dir} is not a folder`;
  if (!windows && uid !== undefined && st.uid !== uid) return `${dir} is not owned by this user`;
  if (!windows && (st.mode & 0o022) !== 0) return `${dir} can be changed by other users`;
  return null;
}

/**
 * The folder that holds the event log of `stateDir`. With `create`, the local folder is made (mode 0700). The
 * folder is checked whenever it exists, so a reader and a writer refuse the same folders.
 */
export function resolveLogLocation(stateDir: string, o: LocationDeps & { create?: boolean } = {}): LogLocation {
  const d: LocationDeps = { ...(hook ?? {}), ...o };
  const platform = d.platform ?? process.platform;
  const probe = d.isNetworkFs ?? ((p: string) => isNetworkFs(p));
  const kind = probe(existingAncestor(stateDir));
  if (kind === false) return { ok: true, dir: stateDir, moved: false };

  const bases = basesFor(platform, d);
  if (bases.length === 0) return { ok: false, error: 'the state folder is on a network drive (or its kind is unknown) and there is no local folder for the event log (LOCALAPPDATA is not set)' };
  const windows = platform === 'win32';
  const uid = d.uid ?? processUid();
  const leaf = `events-${createHash('sha256').update(realPathOf(stateDir)).digest('hex').slice(0, 16)}`;
  let dir: string | null = null;
  let refused = '';
  // Sticky (second m19 review): a log that already exists in an acceptable folder is used first, by a reader and a
  // writer alike, so the two never look in different places after the shared folder changes hands.
  for (const base of bases) {
    const parent = join(base, `exorcist-98-${userLabel(uid)}`);
    const candidate = join(parent, leaf);
    if (lstatSyncOrNull(candidate) !== null && checkChain([parent, candidate], uid, windows, false) === null) { dir = candidate; break; }
  }
  if (dir === null) for (const base of bases) {
    const parent = join(base, `exorcist-98-${userLabel(uid)}`);
    const candidate = join(parent, leaf);
    const bad = checkChain([parent, candidate], uid, windows, o.create === true);
    if (bad === null) { dir = candidate; break; }
    refused = bad;
  }
  if (dir === null) return { ok: false, error: `the local event log folder was refused: ${refused}` };
  const reason = kind === null
    ? 'the kind of file system of the state folder could not be told, so it is treated as a network drive'
    : 'the state folder is on a network drive, where appending to a file and lock files are not reliable';
  return { ok: true, dir, moved: true, reason };
}

/** Make (with `create`) and check each folder in turn. A problem in words, or null. */
function checkChain(paths: string[], uid: number | undefined, windows: boolean, create: boolean): string | null {
  for (const p of paths) {
    if (lstatSyncOrNull(p) === null) {
      if (!create) return null; // a reader: nothing there yet, nothing to refuse
      try { mkdirSync(p, { recursive: true, mode: 0o700 }); } catch (e) {
        if ((e as { code?: unknown }).code !== 'EEXIST') return `${p} could not be created`;
      }
    }
    const bad = problemWith(p, uid, windows);
    if (bad !== null) return bad;
  }
  return null;
}

function lstatSyncOrNull(p: string): ReturnType<typeof lstatSync> | null {
  try { return lstatSync(p); } catch { return null; }
}

/** The one plain line the Shield logs when the log was moved. */
export function locationNote(loc: Extract<LogLocation, { ok: true }>): string {
  return `Events are written in ${loc.dir}, not in the state folder: ${loc.reason ?? 'the state folder is not local'}.`;
}

/**
 * Leave a note in the state folder saying where the events are. It is only for a person: no code reads it, so a
 * changed file cannot redirect a reader. Never follows a symlink. Returns a problem in words, or null.
 */
export function writeLocationPointer(stateDir: string, logDir: string): string | null {
  const path = join(stateDir, 'events.location');
  let fd: number | null = null;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
    writeSync(fd, `${logDir}\n`);
    return null;
  } catch (e) {
    return `${basename(path)} could not be written (${(e as { code?: unknown }).code ?? 'error'})`;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
  }
}
