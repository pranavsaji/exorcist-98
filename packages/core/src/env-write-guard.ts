/**
 * env-write-guard.ts (CT-14, HK-10, HK-11)
 *
 * Pure decision for the write-tool and shell PreToolUse hook: does the agent want to put a value copied
 * from a `.env*` file into a file that is not itself a local env file?
 *
 * - Only a real local env file may receive a secret value (HK-10): a name like `.env` or `.env.local`
 *   that git ignores. `.env.example`, `src/.env.ts` and `docs/.env.md` are committed files and get none.
 * - The text is compared in every form a value can take (HK-11): as written, percent-encoded (also
 *   twice), base64 and base64url at any alignment, hex, reversed, lower and upper case, with separators
 *   removed, and with string concatenation (`'ab' + 'cd'`, adjacent literals) put back together.
 * - Shell writes are read too: `echo`, `printf`, `tee`, a redirect, `sed -i`, a here-document, `cp` from an
 *   env file. A value built at run time (`$API_KEY`, `$(cat .env)`) fails closed.
 *
 * The result holds the destination path only, never the value.
 */
import { z } from 'zod';
import { isGitIgnored } from './gitignore.js';
import { PATH_KEYS } from './mcp-write-guard.js';
import { analyzeShell, execFolders } from './shell-analyze.js';
import type { Exec } from './shell-analyze.js';
import { resolve } from 'node:path';
import { eventTouchesUserKeyDir } from './user-dir-event.js';
import { USER_KEY_BLOCK } from './user-dir-guard.js';

export type EnvWriteWhy = 'value' | 'not-ignored' | 'flow' | 'runtime' | 'user-dir';
export type EnvWriteDecision = { block: false } | { block: true; path: string; why?: EnvWriteWhy };
export type EnvWriteContext = {
  /** The project folder; with it a local env file must also be ignored by git. */
  cwd?: string;
  /** The names of the variables the project's `.env*` files assign. */
  envKeys?: readonly string[];
};
const EventSchema = z.object({
  tool_name: z.string().optional(),
  tool_input: z.record(z.string(), z.unknown()),
});
/** Keys that carry the text to be written (the same keys `mcp-write-guard` reads). `old_str` is not written. */
const NEW_TEXT_KEYS = ['file_text', 'fileText', 'content', 'contents', 'text', 'new_str', 'newStr', 'new_string', 'newText', 'insert_text', 'data', 'body'];
const MAX_TEXT_CHARS = 2 * 1024 * 1024;
const MAX_PATH_CHARS = 512;
const MAX_VALUES = 200;
/** `.env`, `.env.local`, `.env.production`, ... A name like `.envoy.yaml` is not one. */
const ENV_FILE = /^\.env(\..*)?$/i;
const TEMPLATE = /\.(?:example|sample|template|dist|defaults|schema)$/i;
const CODE_EXT = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|md|txt|py|rb|sh|html?|xml|ini|cfg|conf|properties|php|go|rs|java|cs|lock|log)$/i;
/** The last part of a path, with either separator. */
export function baseName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] ?? '';
}
export function isEnvFilePath(path: string): boolean {
  return ENV_FILE.test(baseName(path));
}
/** A name that holds real local settings: `.env`, `.env.local`, `.env.production`; not a template or a source file named `.env.ts`. */
export function isLocalEnvName(path: string): boolean {
  const b = baseName(path);
  return ENV_FILE.test(b) && !TEMPLATE.test(b) && !CODE_EXT.test(b.slice(4));
}
/** May this destination receive a secret value? A local env file that git ignores (or that is in no git repository). */
function mayHoldSecrets(path: string, ctx: EnvWriteContext): boolean {
  if (!isLocalEnvName(path)) return false;
  if (ctx.cwd === undefined) return true;
  const ignored = isGitIgnored(resolve(ctx.cwd, path), ctx.cwd);
  return ignored !== false;
}
function firstPath(input: Record<string, unknown>): string | undefined {
  for (const k of PATH_KEYS) {
    const v = input[k];
    if (typeof v === 'string' && v !== '') return v;
  }
  return undefined;
}
function newTexts(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of NEW_TEXT_KEYS) {
    const v = input[k];
    if (typeof v === 'string') out.push(v.slice(0, MAX_TEXT_CHARS));
  }
  return out;
}

// ---- forms of a value ------------------------------------------------------------------------

const alnum = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '');
/** The base64 strings a value can show up as inside a longer base64 text: three alignments, standard and URL-safe. */
function base64Forms(v: string): string[] {
  const out = new Set<string>();
  const buf = Buffer.from(v, 'utf8');
  for (let shift = 0; shift < 3; shift++) {
    const b = Buffer.concat([Buffer.alloc(shift), buf]);
    const s = b.toString('base64').replace(/=+$/, '');
    const start = Math.ceil((shift * 8) / 6);
    const end = b.length % 3 === 0 ? s.length : s.length - 1;
    const part = s.slice(start, end);
    if (part.length >= 8) { out.add(part); out.add(part.replace(/\+/g, '-').replace(/\//g, '_')); }
  }
  return [...out];
}
/** Every form of a secret value the text is searched for. */
export function valueForms(v: string): string[] {
  const out = new Set<string>([v, v.toLowerCase(), v.toUpperCase(), [...v].reverse().join('')]);
  const enc = encodeURIComponent(v);
  out.add(enc); out.add(encodeURIComponent(enc)); out.add(encodeURI(v));
  out.add(Buffer.from(v, 'utf8').toString('hex')); out.add(Buffer.from(v, 'utf8').toString('hex').toUpperCase());
  for (const b of base64Forms(v)) out.add(b);
  for (const b of base64Forms([...v].reverse().join(''))) out.add(b);
  const stripped = alnum(v);
  if (stripped.length >= 8) { out.add(stripped); out.add(stripped.toLowerCase()); out.add(stripped.toUpperCase()); }
  return [...out].filter((f) => f.length >= 6);
}
/** The text with string concatenation put back together: `'ab' + 'cd'`, `'ab' 'cd'`, `'ab'.concat('cd')`, `${'ab'}${'cd'}`. */
export function joinLiterals(text: string): string {
  let t = text;
  for (let i = 0; i < 6; i++) {
    const next = t
      .replace(/(["'`])\s*(?:\+|\.concat\(|,)?\s*\1/g, '')
      .replace(/(["'`])\s*\+\s*(["'`])/g, '')
      .replace(/["'`]\s*\)?\.concat\(\s*["'`]/g, '')
      .replace(/["'`]\}\$\{["'`]/g, '')
      .replace(/(["'`])\s+(["'`])/g, '$1$2')
      .replace(/\\\r?\n/g, '');
    if (next === t) break;
    t = next;
  }
  return t;
}
function percentDecode(s: string): string {
  try { return decodeURIComponent(s); } catch { return s.replace(/%([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16))); }
}
/** Does the text hold the value in any of its forms? */
export function holdsValue(text: string, values: readonly string[]): boolean {
  const joined = joinLiterals(text);
  const decoded = percentDecode(percentDecode(text));
  const hay = [...new Set([text, joined, decoded, percentDecode(joined)])];
  const flat = hay.map(alnum);
  for (const v of values.slice(0, MAX_VALUES)) {
    if (v === '') continue;
    const forms = valueForms(v);
    const flatNeedle = alnum(v).toLowerCase();
    for (const h of hay) for (const f of forms) if (h.includes(f)) return true;
    if (flatNeedle.length >= 8) for (const f of flat) if (f.toLowerCase().includes(flatNeedle)) return true;
  }
  return false;
}

// ---- the shell ---------------------------------------------------------------------------------

const WRITE_OPS = new Set(['>', '>>', '>|', '&>', '&>>', '<>']);
const isShellTool = (tool: string | undefined): boolean => tool !== undefined && /shell|bash|command|exec|terminal/i.test(tool);
const WRITES_FILE = new Set(['tee', 'cp', 'mv', 'ln', 'install', 'sed', 'gsed', 'dd', 'rsync', 'touch', 'truncate']);

type ShellWrite = { targets: string[]; dynamicTarget: boolean; payload: string[]; dynamicPayload: string[]; readsEnvFile: boolean };
const isEnvLikeWord = (t: string): boolean => /(^|[\\/])\.env(\.[^\\/]*)?$/i.test(t) && !TEMPLATE.test(t);

function writesOf(e: Exec): ShellWrite {
  const w: ShellWrite = { targets: [], dynamicTarget: false, payload: [], dynamicPayload: [], readsEnvFile: false };
  const args = e.args;
  const texts = args.map((a) => a.text);
  for (const r of e.redirects) {
    if (WRITE_OPS.has(r.op) && r.target) { if (r.target.dynamic) w.dynamicTarget = true; else w.targets.push(r.target.text); }
    if ((r.op === '<' || r.op === '<>') && r.target && isEnvLikeWord(r.target.text)) w.readsEnvFile = true;
  }
  if (e.stdinText !== null) w.payload.push(e.stdinText);
  for (const a of args) {
    if (a.dynamic) w.dynamicPayload.push(a.text);
    else w.payload.push(a.text);
  }
  const operands = args.filter((a) => !a.text.startsWith('-'));
  switch (e.prog) {
    case 'tee': for (const a of operands) { if (a.dynamic) w.dynamicTarget = true; else w.targets.push(a.text); } break;
    case 'sed': case 'gsed':
      if (texts.some((t) => /^-[A-Za-z]*i/.test(t) || t.startsWith('--in-place'))) for (const a of operands.slice(1)) { if (a.dynamic) w.dynamicTarget = true; else w.targets.push(a.text); }
      break;
    case 'cp': case 'mv': case 'ln': case 'install': case 'rsync': {
      const dest = operands[operands.length - 1];
      if (dest !== undefined && operands.length >= 2) { if (dest.dynamic) w.dynamicTarget = true; else w.targets.push(dest.text); }
      if (operands.slice(0, -1).some((o) => isEnvLikeWord(o.text))) w.readsEnvFile = true;
      break;
    }
    case 'dd': for (const a of args) if (a.text.startsWith('of=')) w.targets.push(a.text.slice(3)); break;
    default: break;
  }
  if (!WRITES_FILE.has(e.prog) && ['cat', 'head', 'tail', 'grep', 'sed', 'awk', 'cut', 'sort', 'source', '.', 'base64', 'xxd', 'tr', 'jq', 'printenv', 'env'].includes(e.prog)) {
    if (operands.some((o) => isEnvLikeWord(o.text)) || e.prog === 'printenv') w.readsEnvFile = true;
  }
  return w;
}
function mentionsKey(words: readonly string[], keys: readonly string[]): boolean {
  if (keys.length === 0) return false;
  for (const t of words) for (const k of keys) if (new RegExp(`\\$\\{?${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(t)) return true;
  return false;
}
function decideShellWrite(command: string, values: readonly string[], ctx: EnvWriteContext): EnvWriteDecision {
  const a = analyzeShell(command, { mode: 'script' });
  const execs = a.execs;
  const cwd = ctx.cwd ?? process.cwd();
  const folders = execFolders(execs, cwd);
  const items = folders.ok ? folders.items : execs.map((e) => ({ e, dirs: [cwd] }));
  const writes = items.map((i) => ({ w: writesOf(i.e), dirs: i.dirs }));
  const anyEnvRead = writes.some((x) => x.w.readsEnvFile);
  for (const { w, dirs } of writes) {
    if (w.targets.length === 0 && !w.dynamicTarget) continue;
    const bad = w.targets.filter((t) => !dirs.every((d) => mayHoldSecrets(resolve(d, t), { ...ctx, cwd: ctx.cwd ?? d })));
    const texts = [...w.payload];
    const hasValue = texts.some((t) => holdsValue(t, values));
    const runtime = w.dynamicPayload.length > 0 && (mentionsKey(w.dynamicPayload, ctx.envKeys ?? []) || anyEnvRead);
    if (w.dynamicTarget && (hasValue || runtime || w.readsEnvFile || anyEnvRead)) return { block: true, path: '', why: 'runtime' };
    if (bad.length === 0) continue;
    if (hasValue) return { block: true, path: bad[0] ?? '', why: 'value' };
    if (runtime) return { block: true, path: bad[0] ?? '', why: 'runtime' };
    if (w.readsEnvFile || anyEnvRead) return { block: true, path: bad[0] ?? '', why: 'flow' };
  }
  if (!a.ok && values.length > 0 && holdsValue(command, values)) return { block: true, path: '', why: 'value' };
  return { block: false };
}

/** Decide one write event (already JSON-parsed). Anything not recognisable is allowed. */
export function decideEnvWrite(event: unknown, envValues: readonly string[], ctx: EnvWriteContext = {}): EnvWriteDecision {
  if (eventTouchesUserKeyDir(event, ctx.cwd ?? process.cwd())) return { block: true, path: '', why: 'user-dir' };
  const parsed = EventSchema.safeParse(event);
  if (!parsed.success) return { block: false };
  const { tool_name: tool, tool_input: input } = parsed.data;
  if (isShellTool(tool)) {
    const c = input['command'] ?? input['cmd'];
    if (typeof c !== 'string') return { block: false };
    if (envValues.length === 0 && (ctx.envKeys ?? []).length === 0) return { block: false };
    return decideShellWrite(c.slice(0, 65_536), envValues, ctx);
  }
  if (envValues.length === 0) return { block: false };
  if (tool !== undefined && tool !== '' && !/write|replace|edit|create|append|insert/i.test(tool)) return { block: false };
  const path = firstPath(input);
  if (path !== undefined && mayHoldSecrets(path, ctx)) return { block: false };
  const hit = newTexts(input).some((t) => holdsValue(t, envValues));
  if (!hit) return { block: false };
  return { block: true, path: path ?? '', why: path !== undefined && isLocalEnvName(path) ? 'not-ignored' : 'value' };
}
/** One plain line for stderr. Names the path (never the value). */
export function envWriteBlockMessage(d: { path: string; why?: EnvWriteWhy }, envValues: readonly string[] = []): string {
  const clean = d.path.replace(/[\r\n]+/g, ' ').slice(0, MAX_PATH_CHARS);
  const safe = clean === '' || envValues.some((v) => v !== '' && clean.includes(v)) ? 'a file' : clean;
  if (d.why === 'user-dir') return USER_KEY_BLOCK;
  if (d.why === 'runtime') return `Exorcist 98 blocked a write to ${safe}: it would put a value from your .env file there through a variable or a command that runs later, so it cannot be checked. Secrets stay in .env files. If you want this write, make it yourself.`;
  if (d.why === 'flow') return `Exorcist 98 blocked a write to ${safe}: the command reads a .env file and writes to a file that is not an ignored local env file. Secrets stay in .env files. If you want this write, make it yourself.`;
  if (d.why === 'not-ignored') return `Exorcist 98 blocked a write to ${safe}: it contains a value from your .env file, and git does not ignore that file. Add it to .gitignore first, or write the value yourself.`;
  return `Exorcist 98 blocked a write to ${safe}: it contains a value from your .env file. Secrets stay in .env files. If you want this write, make it yourself.`;
}
