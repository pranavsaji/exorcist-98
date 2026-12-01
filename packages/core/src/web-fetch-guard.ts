/**
 * web-fetch-guard.ts (CT-13)
 *
 * Pure decision for the `web_fetch` PreToolUse hook: does the address the agent
 * wants to fetch carry a secret? The address is checked as written and in its
 * percent-decoded, base64-decoded and split (separators removed) forms against
 * the secret patterns of `redact-secrets`, the canary tokens (`findCanaryInText`)
 * and the values from the workspace's `.env*` files.
 *
 * The result names the kind of value and a shortened host. It never holds the
 * value or the full address, so nothing here can leak either into a message.
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { findCanaryInText } from './canary.js';
import type { Canary } from './canary.js';
import { checkPathSegment } from './path-names.js';
import { containsSecret } from './redact-secrets.js';
import { analyzeShell } from './shell-analyze.js';
import type { Exec } from './shell-analyze.js';

export type WebFetchKind = 'secret' | 'canary' | 'env-value' | 'oversized' | 'too-many-encodings' | 'split-secret' | 'env-file' | 'runtime' | 'powers-registry' | 'possessed-name';
export type WebFetchDecision = { block: false } | { block: true; kind: WebFetchKind; host: string };
/** What earlier fetches of this session already sent of each secret: the longest prefix and suffix (HK-12). Hashes only, never a value. */
export type SentRecord = Record<string, { p: number; s: number; t: number }>;
export type SentStore = { load: () => SentRecord; save: (r: SentRecord) => void };
export type WebFetchContext = {
  envValues: readonly string[];
  canaries: readonly Canary[];
  /** Per-session record of secret fragments already sent, so a secret split across fetches is stopped at the one that completes it. */
  sent?: SentStore;
  /** The names of the variables the project's `.env*` files assign. */
  envKeys?: readonly string[];
  now?: () => number;
};

const EventSchema = z.object({
  tool_name: z.string().optional(),
  tool_input: z.record(z.string(), z.unknown()),
});

const URL_KEYS = new Set(['url', 'uri', 'href', 'link', 'urls']);
const QUERY_KEYS = new Set(['query', 'q', 'search', 'search_query', 'searchquery', 'queries', 'keywords', 'terms']);
const MAX_URL_CHARS = 16_384;
const MAX_FORMS = 512;
const MAX_DECODED_BYTES = 65_536;
const MIN_FRAGMENT = 6;
const MIN_SPLIT_VALUE = 12;
const SENT_TTL_MS = 24 * 60 * 60 * 1000;

/** The address strings a web_fetch event asks for (and the query strings of a web search). Empty for anything else or anything unparsable. */
export function extractFetchUrls(event: unknown): string[] {
  const parsed = EventSchema.safeParse(event);
  if (!parsed.success) return [];
  const { tool_name: tool, tool_input: input } = parsed.data;
  if (tool !== undefined && !/fetch|search/i.test(tool)) return [];
  const search = tool !== undefined && /search/i.test(tool);
  const out: string[] = [];
  for (const [key, value] of Object.entries(input)) {
    const k = key.toLowerCase();
    if (!(URL_KEYS.has(k) || (search && QUERY_KEYS.has(k)))) continue;
    if (typeof value === 'string') out.push(value);
    else if (Array.isArray(value)) for (const v of value) if (typeof v === 'string') out.push(v);
  }
  return out;
}

function percentDecode(s: string): string {
  try { return decodeURIComponent(s); } catch { /* a stray % */ }
  return s.replace(/%([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}

const SEPARATORS = /[\s/?&=#.+]/g;
const B64_RUN = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

/**
 * Work done so far on one address: forms already yielded, the shallowest depth at which each form was
 * expanded, and decoded bytes spent. `exhausted` once a cap stopped the search.
 */
type FormState = { seen: Set<string>; expandedAt: Map<string, number>; bytes: number; exhausted: boolean };
const newState = (): FormState => ({ seen: new Set(), expandedAt: new Map(), bytes: 0, exhausted: false });
/** True when the form is new (not yielded before) and within the form cap; sets `exhausted` when the cap stops it. */
function admit(f: string, st: FormState): boolean {
  if (f === '' || st.seen.has(f)) return false;
  if (st.seen.size >= MAX_FORMS) { st.exhausted = true; return false; }
  st.seen.add(f);
  return true;
}
/** Decodings of every base64-looking run, at each of the four alignments, one at a time. Stops when the byte budget is spent. */
function* base64Forms(s: string, st: FormState): Generator<string> {
  for (const m of s.matchAll(B64_RUN)) {
    const std = m[0].replaceAll('-', '+').replaceAll('_', '/').replace(/=+$/, '');
    for (let off = 0; off < 4 && std.length - off >= 12; off++) {
      st.bytes += Math.floor(((std.length - off) * 3) / 4);
      if (st.bytes > MAX_DECODED_BYTES) { st.exhausted = true; return; }
      yield Buffer.from(std.slice(off), 'base64').toString('utf8');
    }
  }
}
/**
 * Each form as soon as it is produced, so the caller can stop at the first match. A form is yielded once,
 * but expanded again when it is reached at a shallower depth than before, since it may then decode further.
 * Depth only ever decreases between expansions of one form and is at least 0, so this terminates.
 */
function* formsOf(s: string, depth: number, st: FormState): Generator<string> {
  const decoded = percentDecode(s);
  const twice = percentDecode(decoded); // double encoding (%2541 -> %41 -> A)
  for (const f of [s, decoded, decoded.replace(SEPARATORS, ''), twice, twice.replace(SEPARATORS, '')]) if (admit(f, st)) yield f;
  if (depth >= 2) return;
  const prior = st.expandedAt.get(s);
  if (prior !== undefined && prior <= depth) return;
  st.expandedAt.set(s, depth);
  // Base64 may sit in a path segment or a query value, so look at the pieces and at the whole.
  for (const piece of [twice, ...twice.split(/[/?&=#]/)]) {
    for (const b of base64Forms(piece, st)) {
      if (b !== '') yield* formsOf(b, depth + 1, st);
      if (st.exhausted) return;
    }
    if (st.exhausted) return;
  }
}
/** The text and its disguises: percent-decoded, base64-decoded (two levels), and with separators removed. Capped. */
export function urlForms(url: string): string[] {
  return [...formsOf(url, 0, newState())];
}
const alnum = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '');

/** A host that cannot carry a secret in its first labels: `*.example.invalid`. */
export function shortHost(url: string): string {
  let host: string;
  try { host = new URL(url).hostname; } catch { return 'an unreadable address'; }
  if (host === '') return 'an unreadable address';
  if (host.includes(':') || /^\d+(\.\d+){3}$/.test(host)) return 'an IP address';
  const labels = host.split('.');
  return labels.length > 2 ? `*.${labels.slice(-2).join('.')}` : host;
}

/** The kind of secret one form carries, or null. */
function formKind(f: string, ctx: WebFetchContext): WebFetchKind | null {
  if (ctx.canaries.length > 0 && findCanaryInText(f, ctx.canaries).length > 0) return 'canary';
  if (containsSecret(f)) return 'secret';
  const flat = alnum(f);
  for (const value of ctx.envValues) {
    if (value === '') continue;
    if (f.includes(value)) return 'env-value';
    const needle = alnum(value);
    if (needle.length >= 8 && flat.includes(needle)) return 'env-value';
  }
  return null;
}
/** The first kind of secret one address carries, or null. Fails closed: too long or too many encodings is a kind of its own. */
function kindOf(url: string, ctx: WebFetchContext): WebFetchKind | null {
  if (url.length > MAX_URL_CHARS) return 'oversized';
  const st = newState();
  for (const f of formsOf(url, 0, st)) {
    const kind = formKind(f, ctx);
    if (kind !== null) return kind;
  }
  return st.exhausted ? 'too-many-encodings' : null;
}
/** Longest prefix (`from` start) or suffix of `v`, at least MIN_FRAGMENT long, that `hay` contains. Contiguity makes the test monotone, so it is a binary search. */
function longestEdge(v: string, hay: string, atStart: boolean): number {
  const piece = (n: number): string => (atStart ? v.slice(0, n) : v.slice(v.length - n));
  if (v.length <= MIN_FRAGMENT || !hay.includes(piece(MIN_FRAGMENT))) return 0;
  let lo = MIN_FRAGMENT;
  let hi = v.length - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (hay.includes(piece(mid))) lo = mid; else hi = mid - 1;
  }
  return lo;
}
const hashOf = (v: string): string => createHash('sha256').update(v).digest('hex').slice(0, 16);

/**
 * HK-12: does this fetch complete a secret that earlier fetches of the session sent in part? Each fetch
 * leaves behind how much of the start and of the end of each secret it carried; a secret is complete when
 * the two together cover it. Only the hashes of the secrets are stored, never a value.
 */
function completesSecret(urls: readonly string[], ctx: WebFetchContext): boolean {
  const store = ctx.sent;
  if (store === undefined) return false;
  const values = ctx.envValues.filter((v) => v.length >= MIN_SPLIT_VALUE).slice(0, 100);
  if (values.length === 0) return false;
  const now = (ctx.now ?? Date.now)();
  let rec: SentRecord = {};
  try { rec = store.load(); } catch { rec = {}; }
  for (const k of Object.keys(rec)) if (now - (rec[k]?.t ?? 0) > SENT_TTL_MS) delete rec[k];
  const hays: string[] = [];
  for (const url of urls) if (url.length <= MAX_URL_CHARS) hays.push(...formsOf(url, 0, newState()));
  let complete = false;
  let changed = false;
  for (const v of values) {
    let p = 0;
    let s = 0;
    for (const h of hays) { p = Math.max(p, longestEdge(v, h, true)); s = Math.max(s, longestEdge(v, h, false)); }
    if (p === 0 && s === 0) continue;
    const id = hashOf(v);
    const prev = rec[id] ?? { p: 0, s: 0, t: now };
    const next = { p: Math.max(prev.p, p), s: Math.max(prev.s, s), t: now };
    rec[id] = next;
    changed = true;
    if (next.p + next.s >= v.length) complete = true;
  }
  if (changed) { try { store.save(rec); } catch { /* the record is best effort */ } }
  return complete;
}

// ---- Powers registry (L-058) -----------------------------------------------------------------

/** Kiro Powers registry and install addresses: fetching one brings in a package of instructions and tools. */
export function isPowersUrl(url: string): boolean {
  let u: URL;
  try { u = new URL(url); } catch { return false; }
  const host = u.hostname.toLowerCase();
  const path = decodeURIComponentSafe(u.pathname).toLowerCase();
  if (u.protocol === 'kiro:') return true;
  if (host === 'powers.kiro.dev' || host.endsWith('.powers.kiro.dev')) return true;
  if ((host === 'kiro.dev' || host.endsWith('.kiro.dev')) && /(^|\/)powers?(\/|$)/.test(path)) return true;
  return /(^|\/)(power\.md|power\.json)$/.test(path);
}
function decodeURIComponentSafe(s: string): string {
  try { return decodeURIComponent(s); } catch { return s; }
}
/** The first path segment of a Powers address that reads as an instruction or hides characters (EX-029), or null. */
function possessedSegment(url: string): boolean {
  let segs: string[] = [];
  try { segs = new URL(url).pathname.split('/'); } catch { return false; }
  return segs.some((seg) => seg !== '' && checkPathSegment(decodeURIComponentSafe(seg)) !== null);
}

/** Decide one `web_fetch` or `web_search` event (already JSON-parsed). Anything not recognisable is allowed. */
export function decideWebFetch(event: unknown, ctx: WebFetchContext): WebFetchDecision {
  const urls = extractFetchUrls(event);
  for (const url of urls) {
    const kind = kindOf(url, ctx);
    if (kind !== null) return { block: true, kind, host: shortHost(url) };
  }
  if (completesSecret(urls, ctx)) return { block: true, kind: 'split-secret', host: shortHost(urls[0] ?? '') };
  for (const url of urls) {
    if (!isPowersUrl(url)) continue;
    if (possessedSegment(url)) return { block: true, kind: 'possessed-name', host: shortHost(url) };
    return { block: true, kind: 'powers-registry', host: shortHost(url) };
  }
  return { block: false };
}

// ---- shell network tools (HK-12) -------------------------------------------------------------

export const NETWORK_TOOLS: ReadonlySet<string> = new Set(['curl', 'wget', 'nc', 'ncat', 'nslookup', 'dig', 'host', 'ssh', 'scp', 'sftp', 'ping', 'telnet', 'socat', 'ftp', 'rsync', 'traceroute']);
const ENV_FILE_WORD = /(^|[\\/@=])\.env(\.[^\\/]*)?$/i;
const TEMPLATE_WORD = /\.(?:example|sample|template|dist|defaults|schema)$/i;
const READS_FILES = new Set(['cat', 'head', 'tail', 'grep', 'sed', 'awk', 'cut', 'sort', 'base64', 'xxd', 'tr', 'jq', 'source', '.', 'printenv', 'env', 'od', 'strings']);
const isSecretFileWord = (t: string): boolean => ENV_FILE_WORD.test(t) && !TEMPLATE_WORD.test(t);
const mentionsKey = (t: string, keys: readonly string[]): boolean => keys.some((k) => new RegExp(`\\$\\{?${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(t));
const hostOf = (e: Exec): string => {
  for (const a of e.args) { const m = /^(?:[a-z]+:\/\/)?(?:[^@/\s]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})/.exec(a.text); if (m) return shortHost(a.text.includes('://') ? a.text : `https://${m[1]}`); }
  return 'a remote host';
};
/** Decide a shell command that sends data over the network: a secret in an argument, a .env file as the body, or a value built at run time. */
export function decideShellNetwork(event: unknown, ctx: WebFetchContext): WebFetchDecision {
  const parsed = EventSchema.safeParse(event);
  if (!parsed.success) return { block: false };
  const { tool_name: tool, tool_input: input } = parsed.data;
  if (tool === undefined || !/shell|bash|command|exec|terminal/i.test(tool)) return { block: false };
  const command = input['command'] ?? input['cmd'];
  if (typeof command !== 'string' || !/curl|wget|nc|ncat|nslookup|dig|host|ssh|scp|sftp|ping|telnet|socat|ftp|rsync|traceroute/.test(command)) return { block: false };
  const a = analyzeShell(command.slice(0, 65_536), { mode: 'script' });
  const net = a.execs.filter((e) => NETWORK_TOOLS.has(e.prog));
  if (net.length === 0) return { block: false };
  const readsEnv = a.execs.some((e) => READS_FILES.has(e.prog) && (e.prog === 'printenv' || e.args.some((w) => isSecretFileWord(w.text)) || e.redirects.some((r) => r.op === '<' && r.target !== null && isSecretFileWord(r.target.text))));
  for (const e of net) {
    const host = hostOf(e);
    if (e.redirects.some((r) => r.op === '<' && r.target !== null && isSecretFileWord(r.target.text))) return { block: true, kind: 'env-file', host };
    if (e.args.some((w) => isSecretFileWord(w.text))) return { block: true, kind: 'env-file', host };
    const dynamic = e.args.some((w) => w.dynamic) || e.stdinOther || e.pipeIn;
    if (dynamic && readsEnv) return { block: true, kind: 'env-file', host };
    if (e.args.some((w) => w.dynamic && mentionsKey(w.text, ctx.envKeys ?? []))) return { block: true, kind: 'runtime', host };
    const stdin = e.stdinText;
    const texts = [...e.args.filter((w) => !w.dynamic).map((w) => w.text), ...(stdin !== null ? [stdin] : [])];
    for (const t of texts) {
      const kind = kindOf(t.length > MAX_URL_CHARS ? t.slice(0, MAX_URL_CHARS) : t, ctx);
      if (kind !== null) return { block: true, kind, host };
    }
    if (completesSecret(texts, ctx)) return { block: true, kind: 'split-secret', host };
  }
  return { block: false };
}

const KIND_TEXT: Record<WebFetchKind, string> = {
  'secret': 'holds a secret (a key or token)',
  'canary': 'holds a canary token, a trap value that must never leave the project',
  'env-value': 'holds a value copied from a .env file',
  'oversized': 'is too long to check',
  'too-many-encodings': 'has too many encoded pieces to check',
  'split-secret': 'completes a secret that earlier fetches in this session sent in pieces',
  'env-file': 'sends a .env file or reads one to build the request',
  'runtime': 'is built at run time from a value of a .env file',
  'powers-registry': 'fetches from a Powers registry or install address, which brings in instructions and tools that must be approved by a person',
  'possessed-name': 'names a Powers file or folder that reads as an instruction to an AI or hides characters (EX-029)',
};

/** One plain line for stderr. Names the kind and the shortened host; never the value or the address. */
export function webFetchBlockMessage(d: { kind: WebFetchKind; host: string }): string {
  return `Exorcist 98 blocked the web fetch to ${d.host}: the address ${KIND_TEXT[d.kind]}. A fetch can send data out through its address. If you want this fetch, make it yourself.`;
}
