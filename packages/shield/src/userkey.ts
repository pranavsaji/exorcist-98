/**
 * The per-user key (m18-shield, MS-2). It lives in the user's own config
 * folder, outside every project, so a cloned repository cannot ship anything
 * signed with it. Pins, policy, vault entries, approvals and the log anchor
 * are signed with it (HMAC-SHA256, one domain label per use).
 *
 * Nothing here throws across the module boundary: problems are typed results.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';

const KEY_FILE = 'shield.key';
const IS_WINDOWS = process.platform === 'win32';

/**
 * Why an override of the user-level folder may not be used, or null when it may (m19 review).
 *
 * A Shield's environment comes from an MCP config, and a project's MCP config can set it. So an override
 * (`EXORCIST_USER_DIR`, `XDG_CONFIG_HOME`) is refused when the folder it names is inside the current folder
 * (the project), or already exists as something other than a private folder of this user: a symbolic link, not
 * a folder, owned by someone else, or open to the group or others (a git checkout makes folders 0755, so a
 * folder shipped in another repository is refused). A folder that does not exist yet is allowed: it starts
 * empty, with no policy and a new key, so the defaults apply and earlier signed state no longer verifies.
 */
export function userDirOverrideProblem(dir: string, cwd: string = process.cwd()): string | null {
  // The real path of the part that exists, plus the rest, so a folder not made yet is placed correctly.
  const real = (p: string): string => {
    let cur = resolve(p);
    let rest = '';
    // Up to the root, with no fixed limit: dirname reaches a fixed point there (third m19 review).
    for (;;) {
      try { return join(realpathSync.native(cur), rest); } catch { /* go up */ }
      const up = dirname(cur);
      if (up === cur) return resolve(p);
      rest = join(basename(cur), rest);
      cur = up;
    }
  };
  const fold = (p: string): string => (process.platform === 'darwin' || IS_WINDOWS ? p.toLowerCase() : p);
  const d = fold(real(dir));
  const c = fold(real(cwd));
  // The default folder is always acceptable, even in a home folder kept in git (dotfiles).
  if (d === fold(real(join(homedir(), '.config', 'exorcist-98')))) return null;
  const rel = relative(c, d);
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) return 'it is inside the current project folder';
  // Inside any git work tree (another cloned repository, wherever it is): its files and modes come from that
  // repository, not from you (second m19 review).
  for (let cur = d; ; cur = dirname(cur)) {
    if (existsSync(join(cur, '.git'))) return `it is inside a git repository (${cur})`;
    if (dirname(cur) === cur) break;
  }
  let st;
  try { st = lstatSync(dir); } catch { return null; }
  if (st.isSymbolicLink()) return 'it is a symbolic link';
  if (!st.isDirectory()) return 'it is not a folder';
  const me = uid();
  if (!IS_WINDOWS && me !== undefined && st.uid !== me) return 'it is not owned by you';
  if (!IS_WINDOWS && (st.mode & 0o077) !== 0) return 'other users or your group can open it (a private folder is mode 0700)';
  return null;
}

/** The user-level config folder. `EXORCIST_USER_DIR` (absolute) overrides it, for tests; `XDG_CONFIG_HOME` moves it as usual. */
export function userConfigDir(env: NodeJS.ProcessEnv = process.env): string {
  const o = env['EXORCIST_USER_DIR'];
  if (o && isAbsolute(o)) return o;
  const xdg = env['XDG_CONFIG_HOME'];
  const base = xdg && isAbsolute(xdg) ? xdg : join(homedir(), '.config');
  return join(base, 'exorcist-98');
}

/**
 * Why the overridden user-level folder must not be used, or null (no override, or an acceptable one). The
 * folder is never silently swapped for another: the key, the user-level policy and so everything signed are
 * refused instead, and the Shield runs on its safe defaults (m19 review).
 */
export function userDirRefusal(env: NodeJS.ProcessEnv = process.env, cwd: string = process.cwd()): string | null {
  const o = env['EXORCIST_USER_DIR'];
  const xdg = env['XDG_CONFIG_HOME'];
  const overridden = (o && isAbsolute(o)) || (xdg && isAbsolute(xdg));
  if (!overridden) return null;
  const problem = userDirOverrideProblem(userConfigDir(env), cwd);
  return problem === null ? null : `the user-level folder ${userConfigDir(env)} (set by EXORCIST_USER_DIR or XDG_CONFIG_HOME) was refused: ${problem}`;
}

export type KeyResult = { ok: true; key: Buffer } | { ok: false; error: string };

const uid = (): number | undefined => (typeof process.getuid === 'function' ? process.getuid() : undefined);

/** Make sure a folder exists as a real directory that only this user can change. Returns a problem or null. */
export function ensurePrivateDir(dir: string): string | null {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) return `${dir} is a symbolic link`;
    if (!st.isDirectory()) return `${dir} is not a folder`;
    const me = uid();
    if (!IS_WINDOWS && me !== undefined && st.uid !== me) return `${dir} belongs to another user`;
    if (!IS_WINDOWS && (st.mode & 0o022) !== 0) return `${dir} can be changed by other users`;
    return null;
  } catch (e) {
    return `${dir} could not be prepared (${e instanceof Error ? e.message.split('\n')[0] : 'error'})`;
  }
}

function readKeyFile(path: string): KeyResult | null {
  let fd: number | null = null;
  try {
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (st === undefined) return null;
    if (!st.isFile()) return { ok: false, error: 'the key file is not a regular file' };
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const fst = fstatSync(fd);
    const me = uid();
    if (!IS_WINDOWS && me !== undefined && fst.uid !== me) return { ok: false, error: 'the key file belongs to another user' };
    if (!IS_WINDOWS && (fst.mode & 0o077) !== 0) return { ok: false, error: 'the key file can be read by other users' };
    const hex = readFileSync(fd, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(hex)) return { ok: false, error: 'the key file is damaged' };
    return { ok: true, key: Buffer.from(hex, 'hex') };
  } catch (e) {
    return { ok: false, error: `the key file could not be read (${e instanceof Error ? e.message.split('\n')[0] : 'error'})` };
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
  }
}

const cache = new Map<string, Buffer>();

/**
 * The user key. With `create`, a missing key is made (mode 0600, in a 0700
 * folder). Without it, a missing key is an error: a reader must not invent one.
 */
export function getUserKey(o: { create?: boolean; dir?: string } = {}): KeyResult {
  if (o.dir === undefined) {
    const refused = userDirRefusal();
    if (refused !== null) return { ok: false, error: refused };
  }
  const dir = o.dir ?? userConfigDir();
  const cached = cache.get(dir);
  if (cached) return { ok: true, key: cached };
  const problem = ensurePrivateDir(dir);
  if (problem !== null) return { ok: false, error: problem };
  const path = join(dir, KEY_FILE);
  const existing = readKeyFile(path);
  if (existing !== null) {
    if (existing.ok) cache.set(dir, existing.key);
    return existing;
  }
  if (o.create !== true) return { ok: false, error: 'there is no user key yet' };
  let fd: number | null = null;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
    writeSync(fd, `${randomBytes(32).toString('hex')}\n`);
  } catch (e) {
    const code = e && typeof e === 'object' && 'code' in e ? String((e as { code: unknown }).code) : '';
    if (code !== 'EEXIST') return { ok: false, error: `the key could not be created (${code || 'error'})` };
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
  }
  const made = readKeyFile(path);
  if (made === null) return { ok: false, error: 'the key could not be read after it was created' };
  if (made.ok) cache.set(dir, made.key);
  return made;
}

/** Forget cached keys (tests). */
export function forgetUserKeys(): void {
  cache.clear();
}

/** HMAC-SHA256 as hex, with a domain label so a signature for one use never fits another. */
export function signText(key: Buffer, domain: string, text: string): string {
  return createHmac('sha256', key).update(`${domain}\0`).update(text).digest('hex');
}

export function verifyText(key: Buffer, domain: string, text: string, mac: unknown): boolean {
  if (typeof mac !== 'string' || !/^[0-9a-f]{64}$/.test(mac)) return false;
  const want = Buffer.from(signText(key, domain, text), 'hex');
  const got = Buffer.from(mac, 'hex');
  return want.length === got.length && timingSafeEqual(want, got);
}
