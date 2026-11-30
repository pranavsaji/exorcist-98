/**
 * Call-bound approvals (m18-shield, MS-8; known limitations S-027, L-057).
 *
 * A held call is released only by something the agent cannot produce:
 * the operating system's own prompt, or a one-time code that the Shield shows
 * out of band (a desktop notification) and that the person types into
 * `exorcist approve call` in their own terminal.
 *
 * - The code is never written anywhere: the hold record stores only a keyed
 *   hash of it (HMAC with the user key), so reading the file reveals nothing
 *   that can be replayed. Five wrong tries delete the hold.
 * - An approval is bound to one call digest (SHA-256 of server, tool and
 *   canonical arguments), expires after HOLD_TTL_MS and is used once.
 * - The records live in the user's config folder, not in the project or the
 *   state folder.
 */
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, lstatSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalJson } from './canonical.js';
import { ensurePrivateDir, getUserKey, signText, userConfigDir, verifyText } from './userkey.js';

/** How long a hold, a code and an approval stay valid. */
export const HOLD_TTL_MS = 5 * 60 * 1000;
const MAX_TRIES = 5;
const MAX_HOLDS = 64;
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_DOMAIN = 'exorcist-98:code:v1';
const APPROVAL_DOMAIN = 'exorcist-98:approval:v1';
const DIGEST = /^[0-9a-f]{64}$/;

/** SHA-256 of the server, the tool and the canonical arguments of a call. */
export function callDigest(server: string, tool: string, args: unknown): string {
  return createHash('sha256').update(canonicalJson([server, tool, args ?? null])).digest('hex');
}

/** A one-time code of 12 letters and digits (60 bits), shown as XXXX-XXXX-XXXX. */
export function newCode(random: (n: number) => Buffer = randomBytes): string {
  const bytes = random(12);
  let s = '';
  for (let i = 0; i < 12; i++) s += ALPHABET[(bytes[i] ?? 0) % ALPHABET.length];
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}`;
}

export const normalizeCode = (c: string): string => c.toUpperCase().replace(/[^A-Z0-9]/g, '');

export type ApprovalResult<T = void> = (T extends void ? { ok: true } : { ok: true; value: T }) | { ok: false; error: string };

type HoldFile = { v: 1; digest: string; salt: string; codeMac: string; expires: number; tries: number };

export type ApprovalStoreOptions = { dir?: string; now?: () => Date; random?: (n: number) => Buffer };

/** The Shield and `exorcist approve call` both use this. */
export class ApprovalStore {
  private readonly dir: string;
  private readonly now: () => Date;
  private readonly random: (n: number) => Buffer;

  constructor(o: ApprovalStoreOptions = {}) {
    this.dir = o.dir ?? userConfigDir();
    this.now = o.now ?? (() => new Date());
    this.random = o.random ?? randomBytes;
  }

  private sub(name: 'holds' | 'approvals'): string | null {
    const root = ensurePrivateDir(this.dir);
    if (root !== null) return null;
    const d = join(this.dir, name);
    return ensurePrivateDir(d) === null ? d : null;
  }

  private write(path: string, data: unknown): boolean {
    const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    let fd: number | null = null;
    try {
      fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      writeSync(fd, `${JSON.stringify(data)}\n`);
      closeSync(fd);
      fd = null;
      renameSync(tmp, path);
      return true;
    } catch {
      if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
      try { unlinkSync(tmp); } catch { /* nothing to do */ }
      return false;
    }
  }

  private read(path: string): unknown {
    try {
      const st = lstatSync(path, { throwIfNoEntry: false });
      if (st === undefined || !st.isFile() || st.size > 4096) return null;
      return JSON.parse(readFileSync(path, 'utf8')) as unknown;
    } catch {
      return null;
    }
  }

  /** The Shield: a call was held. Returns the one-time code, to be shown out of band and nowhere else. */
  createHold(digest: string): ApprovalResult<string> {
    if (!DIGEST.test(digest)) return { ok: false, error: 'not a call digest' };
    const key = getUserKey({ create: true });
    if (!key.ok) return { ok: false, error: key.error };
    const holds = this.sub('holds');
    if (holds === null) return { ok: false, error: 'the approval folder is not safe to use' };
    this.prune(holds);
    const code = newCode(this.random);
    const salt = this.random(16).toString('hex');
    const file: HoldFile = {
      v: 1, digest, salt, tries: 0,
      codeMac: signText(key.key, CODE_DOMAIN, `${salt}\0${digest}\0${normalizeCode(code)}`),
      expires: this.now().getTime() + HOLD_TTL_MS,
    };
    if (!this.write(join(holds, `${digest}.json`), file)) return { ok: false, error: 'the hold could not be saved' };
    return { ok: true, value: code };
  }

  /** Expired holds and approvals are deleted; the folder never holds more than MAX_HOLDS. */
  private prune(dir: string): void {
    try {
      const names = readdirSync(dir).filter((n) => /^[0-9a-f]{64}\.json$/.test(n));
      for (const n of names) {
        const f = this.read(join(dir, n)) as { expires?: unknown } | null;
        if (f === null || typeof f.expires !== 'number' || f.expires < this.now().getTime()) { try { unlinkSync(join(dir, n)); } catch { /* nothing to do */ } }
      }
      const left = readdirSync(dir).filter((n) => /^[0-9a-f]{64}\.json$/.test(n));
      for (const n of left.slice(0, Math.max(0, left.length - MAX_HOLDS))) { try { unlinkSync(join(dir, n)); } catch { /* nothing to do */ } }
    } catch { /* nothing to prune */ }
  }

  /** Holds that are still open, newest first (digest and seconds left). For `exorcist approve call` with no argument. */
  openHolds(): Array<{ digest: string; secondsLeft: number }> {
    const holds = this.sub('holds');
    if (holds === null) return [];
    const out: Array<{ digest: string; secondsLeft: number }> = [];
    for (const n of readdirSync(holds)) {
      const f = this.read(join(holds, n)) as Partial<HoldFile> | null;
      if (f && typeof f.digest === 'string' && typeof f.expires === 'number' && f.expires > this.now().getTime()) {
        out.push({ digest: f.digest, secondsLeft: Math.round((f.expires - this.now().getTime()) / 1000) });
      }
    }
    return out;
  }

  /** The person, in their own terminal: the code they read in the notification. On success the call is approved once. */
  redeem(digestOrPrefix: string, code: string): ApprovalResult {
    const key = getUserKey();
    if (!key.ok) return { ok: false, error: key.error };
    const holds = this.sub('holds');
    const approvals = this.sub('approvals');
    if (holds === null || approvals === null) return { ok: false, error: 'the approval folder is not safe to use' };
    if (!/^[0-9a-f]{8,64}$/.test(digestOrPrefix)) return { ok: false, error: 'that is not a call id' };
    const matches = readdirSync(holds).filter((n) => n.startsWith(digestOrPrefix) && /^[0-9a-f]{64}\.json$/.test(n));
    if (matches.length !== 1) return { ok: false, error: matches.length === 0 ? 'There is no held call with that id (it may have expired).' : 'That id matches more than one held call; give more characters.' };
    const path = join(holds, matches[0] as string);
    const f = this.read(path) as Partial<HoldFile> | null;
    if (!f || f.v !== 1 || typeof f.digest !== 'string' || typeof f.salt !== 'string' || typeof f.expires !== 'number' || typeof f.tries !== 'number' || !DIGEST.test(f.digest)) {
      try { unlinkSync(path); } catch { /* nothing to do */ }
      return { ok: false, error: 'The hold record is damaged and was removed.' };
    }
    if (f.expires < this.now().getTime()) {
      try { unlinkSync(path); } catch { /* nothing to do */ }
      return { ok: false, error: 'The hold expired. Ask the agent to try the call again.' };
    }
    if (verifyText(key.key, CODE_DOMAIN, `${f.salt}\0${f.digest}\0${normalizeCode(code)}`, f.codeMac)) {
      try { unlinkSync(path); } catch { /* nothing to do */ }
      const expires = this.now().getTime() + HOLD_TTL_MS;
      const rec = { v: 1, digest: f.digest, expires, mac: signText(key.key, APPROVAL_DOMAIN, `${f.digest}\0${expires}`) };
      return this.write(join(approvals, `${f.digest}.json`), rec) ? { ok: true } : { ok: false, error: 'The approval could not be saved.' };
    }
    const tries = f.tries + 1;
    if (tries >= MAX_TRIES) {
      try { unlinkSync(path); } catch { /* nothing to do */ }
      return { ok: false, error: 'Wrong code, too many tries. The hold was removed; ask the agent to try again.' };
    }
    this.write(path, { ...f, tries });
    return { ok: false, error: `Wrong code (${MAX_TRIES - tries} tries left).` };
  }

  /** The Shield: is there an unexpired approval for exactly this call? It is used up here: a second ask is refused. */
  consume(digest: string): boolean {
    if (!DIGEST.test(digest)) return false;
    const key = getUserKey();
    if (!key.ok) return false;
    const approvals = this.sub('approvals');
    if (approvals === null) return false;
    const path = join(approvals, `${digest}.json`);
    const f = this.read(path) as { digest?: unknown; expires?: unknown; mac?: unknown } | null;
    if (!f || f.digest !== digest || typeof f.expires !== 'number') return false;
    try { unlinkSync(path); } catch { return false; } // whoever deletes it first wins: once only
    if (f.expires < this.now().getTime()) return false;
    return verifyText(key.key, APPROVAL_DOMAIN, `${digest}\0${f.expires}`, f.mac);
  }
}
