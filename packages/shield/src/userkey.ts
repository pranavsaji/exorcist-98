/**
 * The per-user key (m18-shield, MS-2). It lives in the user's own config
 * folder, outside every project, so a cloned repository cannot ship anything
 * signed with it. Pins, policy, vault entries, approvals and the log anchor
 * are signed with it (HMAC-SHA256, one domain label per use).
 *
 * Nothing here throws across the module boundary: problems are typed results.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';

const KEY_FILE = 'shield.key';
const IS_WINDOWS = process.platform === 'win32';

/** The user-level config folder. `EXORCIST_USER_DIR` (absolute) overrides it, for tests. */
export function userConfigDir(env: NodeJS.ProcessEnv = process.env): string {
  const o = env['EXORCIST_USER_DIR'];
  if (o && isAbsolute(o)) return o;
  const xdg = env['XDG_CONFIG_HOME'];
  const base = xdg && isAbsolute(xdg) ? xdg : join(homedir(), '.config');
  return join(base, 'exorcist-98');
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
