/**
 * The log anchor (m18-shield, MS-9; known limitation S-031).
 *
 * The hash chain of `events.jsonl` can be rewritten, head file included, by anyone who can write the
 * state folder. So after every chained write the head is also written to a file in the user's own
 * config folder, signed with the user key. A project, a repository or an agent working in the project
 * does not write there. `checkAnchor` compares the log with the anchor and reports a rewrite.
 */
import { createHash } from 'node:crypto';
import { closeSync, constants, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { ensurePrivateDir, getUserKey, signText, userConfigDir, verifyText } from './userkey.js';

const ANCHOR_DOMAIN = 'exorcist-98:anchor:v1';

export type Anchor = { v: 1; dir: string; seq: number; hash: string; mac: string; /** When the user-level setting turned logging off (m19-log, LG-2.4). Signed. */ eventsOffSince?: string };

/** A short stable name for a state folder, so each folder has its own anchor. */
export const folderId = (dir: string): string => createHash('sha256').update(resolve(dir)).digest('hex').slice(0, 32);

export const anchorPath = (dir: string, userDir: string = userConfigDir()): string => join(userDir, 'anchors', `${folderId(dir)}.json`);

/** The signed text. The off-time is added only when present, so anchors written before m19-log still verify. */
const anchorText = (id: string, seq: number, hash: string, off?: string): string => `${id}\0${seq}\0${hash}${off === undefined ? '' : `\0off:${off}`}`;

const isTime = (t: unknown): t is string => typeof t === 'string' && t.length <= 40 && !Number.isNaN(Date.parse(t));

/**
 * Record the head of a state folder's log. Returns a problem in words, or null. Never throws. `eventsOffSince`
 * records that the user-level setting turned logging off; it is carried over from the existing anchor.
 */
export function writeAnchor(dir: string, head: { seq: number; hash: string }, o: { eventsOffSince?: string } = {}): string | null {
  const key = getUserKey({ create: true });
  if (!key.ok) return `the log anchor could not be written (${key.error})`;
  const userDir = userConfigDir();
  const anchors = join(userDir, 'anchors');
  const problem = ensurePrivateDir(anchors);
  if (problem !== null) return `the log anchor could not be written (${problem})`;
  const id = folderId(dir);
  const before = readAnchor(dir);
  const off = o.eventsOffSince ?? (before.ok ? before.anchor?.eventsOffSince : undefined);
  const rec: Anchor = { v: 1, dir: id, seq: head.seq, hash: head.hash, mac: signText(key.key, ANCHOR_DOMAIN, anchorText(id, head.seq, head.hash, off)), ...(off !== undefined ? { eventsOffSince: off } : {}) };
  const path = join(anchors, `${id}.json`);
  const tmp = `${path}.${process.pid}.tmp`;
  let fd: number | null = null;
  try {
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
    writeSync(fd, `${JSON.stringify(rec)}\n`);
    closeSync(fd);
    fd = null;
    renameSync(tmp, path);
    return null;
  } catch (e) {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
    try { unlinkSync(tmp); } catch { /* nothing to do */ }
    return `the log anchor could not be written (${e instanceof Error ? e.message.split('\n')[0] : 'error'})`;
  }
}

export type AnchorRead = { ok: true; anchor: Anchor | null } | { ok: false; error: string };

export function readAnchor(dir: string): AnchorRead {
  const key = getUserKey();
  const path = anchorPath(dir);
  let text: string;
  try {
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (st === undefined) return { ok: true, anchor: null };
    if (!st.isFile()) return { ok: false, error: 'the anchor is not a regular file' };
    text = readFileSync(path, 'utf8');
  } catch { return { ok: false, error: 'the anchor could not be read' }; }
  if (!key.ok) return { ok: false, error: `the anchor cannot be checked (${key.error})` };
  let raw: Partial<Anchor>;
  try { raw = JSON.parse(text) as Partial<Anchor>; } catch { return { ok: false, error: 'the anchor is damaged' }; }
  const id = folderId(dir);
  const off = raw.eventsOffSince;
  if (raw.v !== 1 || raw.dir !== id || typeof raw.seq !== 'number' || typeof raw.hash !== 'string' || (off !== undefined && !isTime(off)) || !verifyText(key.key, ANCHOR_DOMAIN, anchorText(id, raw.seq, raw.hash, off), raw.mac)) {
    return { ok: false, error: 'the anchor was changed or was not written by this machine' };
  }
  return { ok: true, anchor: raw as Anchor };
}

/** When the user-level setting turned logging off for this state folder, from the signed anchor; null when it did not. */
export function readEventsOffSince(dir: string): string | null {
  const a = readAnchor(dir);
  return a.ok && a.anchor?.eventsOffSince !== undefined ? a.anchor.eventsOffSince : null;
}

export type AnchorCheck =
  | { status: 'none' }
  | { status: 'ok'; seq: number }
  | { status: 'tampered'; detail: string };

/**
 * Compare a verified log with the anchor. `head` is the log's head; `hashAt(seq)` gives the hash of an
 * event still present in the log (null when it was rotated away or is missing).
 */
export function checkAnchor(dir: string, head: { seq: number; hash: string } | null, hashAt: (seq: number) => string | null): AnchorCheck {
  const a = readAnchor(dir);
  if (!a.ok) return { status: 'tampered', detail: `The log anchor kept outside the state folder cannot be trusted: ${a.error}.` };
  if (a.anchor === null) return { status: 'none' };
  const { seq, hash } = a.anchor;
  if (head === null) return { status: 'tampered', detail: `The log is empty, but the anchor kept outside the state folder says it reached event ${seq}. It was deleted or replaced.` };
  if (head.seq < seq) return { status: 'tampered', detail: `The log ends at event ${head.seq}, but the anchor kept outside the state folder says it reached event ${seq}. Events were cut off or the log was replaced.` };
  if (head.seq > seq + 1) return { status: 'tampered', detail: `The log runs to event ${head.seq}, but the anchor kept outside the state folder stopped at event ${seq}. Events were added by something other than a Shield.` };
  const at = head.seq === seq ? head.hash : hashAt(seq);
  if (at !== null && at !== hash) return { status: 'tampered', detail: `Event ${seq} no longer matches the anchor kept outside the state folder. The log was rewritten.` };
  return { status: 'ok', seq };
}
