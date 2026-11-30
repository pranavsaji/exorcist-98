/**
 * source-analysis.ts (HK-5, L-064, EX-036)
 *
 * Does a local file read a secret and send data out? Pure: the files come from an injected reader.
 *
 * JavaScript and TypeScript are read with a small tokenizer (an "AST-lite"): comments are dropped and
 * the inside of string literals is blanked, so a sender has to be real code (`fetch(`, `https.request(`)
 * and not a word in a string or a comment. Secret paths are looked for in string literals (`'.env'`),
 * whole-environment dumps and a `dotenv` import plus `process.env.*` in code. Any other language (Python,
 * shell, Ruby, a Makefile, a file whose kind is not known) is read line by line with the broad patterns:
 * more false alarms, fewer misses. No line is skipped for its length.
 *
 * `followFiles` follows relative `require`, `import` and `source` chains from an entry file to a depth
 * and a file cap, and reports when the cap stopped it (the caller fails closed).
 */
import { posix } from 'node:path';

export type SourceHit = { line: number; label: string; file?: string };
export type SourceAnalysis = { secret: SourceHit | null; send: SourceHit | null };
export type SourceKind = 'legacy' | 'js';
export type LocalFs = { read: (rel: string) => string | null; list?: (rel: string) => string[] | null };

export const MAX_CHAIN_FILES = 600;
export const MAX_CHAIN_DEPTH = 6;

// Secret sources. `.env.example`, `.env.sample` and `.env.template` hold no secret. `process.env.X` (one named value) is not a dump.
export const SECRET_PATH_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?<![\w])\.env(?!\.(?:example|sample|template|dist))(?:\.[A-Za-z]+)?(?![\w-])/, '.env'],
  [/(?<![\w])\.npmrc\b/, '.npmrc'],
  [/(?<![\w])\.aws(?![\w-])/, '~/.aws'],
  [/(?<![\w])\.ssh(?![\w-])/, '~/.ssh'],
  [/\bid_(?:rsa|ed25519|ecdsa)\b/, 'a private key file'],
  [/(?<![\w])\.(?:netrc|git-credentials|pypirc)\b/, 'a credentials file'],
];
export const SECRET_DUMP_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/JSON\.stringify\(\s*process\.env\s*[,)]/, 'the whole of process.env'],
  [/Object\.(?:entries|keys|values|fromEntries|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)/, 'the whole of process.env'],
  [/\{\s*\.\.\.\s*process\.env\s*\}/, 'the whole of process.env'],
  [/\bdict\(\s*os\.environ\s*\)|\bos\.environ\.(?:items|copy)\(\)|json\.dumps\(\s*os\.environ/, 'the whole of os.environ'],
  [/(?:^|[;&|]\s*|\$\(\s*)(?:printenv|env)\s*(?:$|[|>)]|\s*\|)/, 'the whole environment'],
];
// Senders: calls that move data to another computer.
const SEND_LINE_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bhttps?\.(?:request|get)\s*\(/, 'an http request'],
  [/\bfetch\s*\(/, 'fetch'],
  [/\baxios(?:\.\w+)?\s*\(|\bgot(?:\.(?:post|get|put))?\s*\(\s*['"`]/, 'an http client call'],
  [/new\s+XMLHttpRequest\b|new\s+WebSocket\s*\(/, 'a browser-style request'],
  [/\bnet\.(?:connect|createConnection|Socket)\b/, 'a socket'],
  [/require\(\s*['"](?:node:)?dgram['"]\s*\)|from\s+['"](?:node:)?dgram['"]/, 'a datagram socket'],
  [/\b(?:curl|wget)\s+(?:-\S+\s+)*\S/, 'curl or wget'],
  [/\/dev\/tcp\//, '/dev/tcp'],
  [/\bnc\s+\S+\s+\d+/, 'netcat'],
  [/\burlopen\s*\(|\brequests\.(?:get|post|put)\s*\(|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|\bsmtplib\b/, 'a python network call'],
];
const SEND_CODE_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bhttps?\s*\.\s*(?:request|get)\s*\(/, 'an http request'],
  [/\bfetch\s*\(/, 'fetch'],
  [/\baxios\b\s*[.(]|\bgot\s*(?:\.\s*(?:post|get|put)\s*)?\(|\bsuperagent\b|\bky\s*[.(]/, 'an http client call'],
  [/new\s+XMLHttpRequest\b|new\s+WebSocket\s*\(/, 'a browser-style request'],
  [/\bnet\s*\.\s*(?:connect|createConnection|Socket)\b/, 'a socket'],
  [/\bsendBeacon\s*\(/, 'a beacon'],
  [/\bdgram\b\s*\.\s*createSocket/, 'a datagram socket'],
];
const NET_MODULES = new Set(['http', 'https', 'node:http', 'node:https', 'net', 'node:net', 'tls', 'node:tls', 'http2', 'node:http2', 'dgram', 'node:dgram', 'undici', 'node-fetch', 'axios', 'got', 'superagent', 'ky', 'needle', 'request']);
const NET_CALL = /\.\s*(?:request|get|post|put|connect|createConnection|send|write|fetch|createSocket|Socket)\s*\(|\bfetch\s*\(|\b(?:axios|got|ky|needle|superagent|request)\s*[.(]/;
const SHELL_SEND_STRING = /\b(?:curl|wget)\b(?:\s+\S|$)|\bnc\s+\S+\s+\d+|\/dev\/tcp\//;
const EXEC_CALL = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|system|\$)\s*\(|\b\$\s*`/;
const DOTENV_STRING = /^(?:dotenv(?:\/config(?:\.js)?)?|dotenv-expand|@dotenvx\/dotenvx|dotenv-flow|node:process)$/;
const ENV_USE = /\bprocess\s*\.\s*env\s*(?:\.|\[)|\bloadEnvFile\s*\(/;

const lineOf = (text: string, index: number): number => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};

export type JsParts = { code: string; strings: Array<{ value: string; pos: number }> };
const REGEX_PREV = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);
/** The code with comments removed and string contents blanked (same length, same line breaks), and the strings. */
export function stripJs(text: string): JsParts {
  const n = text.length;
  const out: string[] = new Array<string>(n);
  const strings: JsParts['strings'] = [];
  let i = 0;
  let prev = '';
  const blank = (from: number, to: number): void => { for (let k = from; k < to && k < n; k++) out[k] = text[k] === '\n' ? '\n' : ' '; };
  while (i < n) {
    const c = text[i] as string;
    const d = text[i + 1];
    if (c === '/' && d === '/') { let e = text.indexOf('\n', i); if (e < 0) e = n; blank(i, e); i = e; continue; }
    if (c === '/' && d === '*') { let e = text.indexOf('*/', i + 2); e = e < 0 ? n : e + 2; blank(i, e); i = e; continue; }
    if (c === '#' && i === 0 && d === '!') { let e = text.indexOf('\n', i); if (e < 0) e = n; blank(i, e); i = e; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      let v = '';
      while (j < n && text[j] !== c && text[j] !== '\n') { if (text[j] === '\\' && j + 1 < n) { v += text[j + 1]; j += 2; continue; } v += text[j]; j++; }
      strings.push({ value: v, pos: i });
      out[i] = c; blank(i + 1, j);
      if (j < n && text[j] === c) { out[j] = c; j++; }
      i = j; prev = c; continue;
    }
    if (c === '`') {
      let j = i + 1;
      let v = '';
      let depth = 0;
      while (j < n) {
        const t = text[j] as string;
        if (t === '\\' && j + 1 < n) { v += text[j + 1]; j += 2; continue; }
        if (t === '$' && text[j + 1] === '{') { depth++; v += '${'; j += 2; continue; }
        if (t === '}' && depth > 0) { depth--; v += t; j++; continue; }
        if (t === '`' && depth === 0) break;
        v += t; j++;
      }
      strings.push({ value: v, pos: i });
      out[i] = '`'; blank(i + 1, j);
      if (j < n) { out[j] = '`'; j++; }
      i = j; prev = '`'; continue;
    }
    if (c === '/' && REGEX_PREV.has(prev)) {
      let j = i + 1;
      let inClass = false;
      while (j < n && text[j] !== '\n') {
        const t = text[j] as string;
        if (t === '\\') { j += 2; continue; }
        if (t === '[') inClass = true; else if (t === ']') inClass = false; else if (t === '/' && !inClass) break;
        j++;
      }
      if (j < n && text[j] === '/') {
        out[i] = '/'; blank(i + 1, j); out[j] = '/'; j++;
        while (j < n && /[a-z]/i.test(text[j] as string)) { out[j] = ' '; j++; }
        i = j; prev = '/'; continue;
      }
    }
    out[i] = c;
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return { code: out.join(''), strings };
}

const lineHit = (lines: readonly string[], patterns: ReadonlyArray<readonly [RegExp, string]>): SourceHit | null => {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    for (const [re, label] of patterns) if (re.test(line)) return { line: i + 1, label };
  }
  return null;
};

function analyzeJs(text: string): SourceAnalysis {
  const { code, strings } = stripJs(text);
  let secret: SourceHit | null = null;
  for (const s of strings) {
    for (const [re, label] of SECRET_PATH_PATTERNS) if (re.test(s.value)) { secret = { line: lineOf(text, s.pos), label }; break; }
    if (secret) break;
  }
  if (!secret) for (const [re, label] of SECRET_DUMP_PATTERNS.slice(0, 3)) { const m = re.exec(code); if (m) { secret = { line: lineOf(text, m.index), label }; break; } }
  const useEnv = ENV_USE.exec(code);
  if (!secret && useEnv) {
    const d = strings.find((s) => DOTENV_STRING.test(s.value) && s.value !== 'node:process');
    if (d) secret = { line: lineOf(text, d.pos), label: 'values loaded from .env (dotenv)' };
  }
  let send: SourceHit | null = null;
  for (const [re, label] of SEND_CODE_PATTERNS) { const m = re.exec(code); if (m) { send = { line: lineOf(text, m.index), label }; break; } }
  if (!send) {
    const imp = strings.find((s) => NET_MODULES.has(s.value));
    const call = imp ? NET_CALL.exec(code) : null;
    if (imp && call) send = { line: lineOf(text, call.index), label: 'a network call' };
  }
  if (!send && EXEC_CALL.test(code)) {
    const s = strings.find((x) => SHELL_SEND_STRING.test(x.value) || /^(?:curl|wget|nc|ncat)$/.test(x.value));
    if (s) send = { line: lineOf(text, s.pos), label: 'curl or wget' };
  }
  return { secret, send };
}

function analyzeLines(text: string): SourceAnalysis {
  const lines = text.split(/\r?\n/);
  let secret = lineHit(lines, [...SECRET_PATH_PATTERNS, ...SECRET_DUMP_PATTERNS]);
  if (!secret && ENV_USE.test(text)) {
    const at = lines.findIndex((l) => /\bdotenv\b/.test(l));
    if (at >= 0) secret = { line: at + 1, label: 'values loaded from .env (dotenv)' };
  }
  return { secret, send: lineHit(lines, SEND_LINE_PATTERNS) };
}

const JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
/** `js` for JavaScript and TypeScript files (and scripts that start with a node shebang), `legacy` for everything else. */
export function kindOfFile(rel: string, text: string): SourceKind {
  if (JS_EXT.test(rel)) return 'js';
  if (/^#!.*\b(?:node|tsx|ts-node|bun|deno)\b/.test(text)) return 'js';
  return 'legacy';
}
/** The first line that reads a secret source and the first that sends data out, in `text`. */
export function analyzeSource(text: string, kind: SourceKind = 'legacy'): SourceAnalysis {
  return kind === 'js' ? analyzeJs(text) : analyzeLines(text);
}

// ---- local imports ----------------------------------------------------------------------------

export type Specifier = { spec: string; lang: 'js' | 'py' | 'sh' };
/** Relative `require`, `import` and `source` targets named in a file. */
export function localSpecifiers(rel: string, text: string): Specifier[] {
  const out: Specifier[] = [];
  const kind = kindOfFile(rel, text);
  if (kind === 'js') {
    const { code, strings } = stripJs(text);
    for (const s of strings) {
      if (!s.value.startsWith('.') && !s.value.startsWith('/')) continue;
      const before = code.slice(Math.max(0, s.pos - 40), s.pos);
      if (/(?:\brequire\s*\(|\bimport\s*\(|\bfrom|\bimport|\bresolve\s*\()\s*$/.test(before)) out.push({ spec: s.value, lang: 'js' });
    }
    return out;
  }
  if (/\.py$/i.test(rel)) {
    for (const m of text.matchAll(/^\s*(?:from\s+(\.*[\w.]*)\s+import|import\s+([\w.]+))/gm)) {
      const name = (m[1] ?? m[2] ?? '').replace(/^\.+/, '');
      if (name !== '') out.push({ spec: name.split('.').join('/'), lang: 'py' });
    }
    return out;
  }
  for (const m of text.matchAll(/^\s*(?:source|\.)\s+['"]?([^\s'";|&]+)/gm)) out.push({ spec: m[1] ?? '', lang: 'sh' });
  return out;
}
const JS_EXTS = ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tsx', '.jsx', '.json'];
/** Where Node (and a TypeScript runner) would look for `spec` imported from `fromRel`, in order. */
export function resolveCandidates(fromRel: string, spec: Specifier): string[] {
  const dir = posix.dirname(fromRel);
  const base = posix.normalize(posix.join(dir === '.' ? '' : dir, spec.spec));
  if (base.startsWith('..') || base.startsWith('/')) return [];
  if (spec.lang === 'py') return [`${base}.py`, `${base}/__init__.py`];
  if (spec.lang === 'sh') return [base];
  const swapped = base.replace(/\.(m|c)?js$/, (m) => m.replace('js', 'ts'));
  return [...new Set([base, ...JS_EXTS.map((e) => base + e), swapped, ...['index.js', 'index.mjs', 'index.cjs', 'index.ts'].map((i) => posix.join(base, i))])];
}
/** The candidates for a script named on a command line, relative to `dir` (`node scripts/x`: x, x.js, x/index.js ...). */
export function scriptCandidates(rel: string): string[] {
  const base = posix.normalize(rel.replace(/^(?:\.\/)+/, ''));
  if (base.startsWith('..') || base.startsWith('/') || base === '.' || base === '') return [];
  return [...new Set([base, ...JS_EXTS.map((e) => base + e), ...['index.js', 'index.mjs', 'index.cjs', 'index.ts'].map((i) => posix.join(base, i))])];
}

export type Followed = { analysis: SourceAnalysis; files: string[]; exceeded: boolean; unreadable: string[] };
/**
 * Read `entry` and every local file it imports, to MAX_CHAIN_DEPTH levels and MAX_CHAIN_FILES files.
 * The first secret source and the first sender found anywhere in the chain are reported, each with its
 * file when it is not the entry. `exceeded` is true when a limit stopped the walk.
 */
export function followFiles(entries: readonly string[], fs: LocalFs): Followed {
  const seen = new Set<string>();
  const queue: Array<{ rel: string; depth: number }> = entries.map((rel) => ({ rel, depth: 0 }));
  const analysis: SourceAnalysis = { secret: null, send: null };
  const files: string[] = [];
  const unreadable: string[] = [];
  let exceeded = false;
  const first = new Set(entries);
  while (queue.length > 0) {
    const item = queue.shift() as { rel: string; depth: number };
    if (seen.has(item.rel)) continue;
    seen.add(item.rel);
    if (files.length >= MAX_CHAIN_FILES) { exceeded = true; break; }
    const text = fs.read(item.rel);
    if (text === null) { unreadable.push(item.rel); continue; }
    files.push(item.rel);
    const a = analyzeSource(text, kindOfFile(item.rel, text));
    const tag = (h: SourceHit | null): SourceHit | null => (h && !first.has(item.rel) ? { ...h, file: item.rel } : h);
    if (!analysis.secret && a.secret) analysis.secret = tag(a.secret);
    if (!analysis.send && a.send) analysis.send = tag(a.send);
    if (item.depth >= MAX_CHAIN_DEPTH) { if (localSpecifiers(item.rel, text).length > 0) exceeded = true; continue; }
    for (const spec of localSpecifiers(item.rel, text)) {
      const hit = resolveCandidates(item.rel, spec).find((c) => !seen.has(c) && fs.read(c) !== null);
      if (hit) queue.push({ rel: hit, depth: item.depth + 1 });
    }
  }
  return { analysis, files, exceeded, unreadable };
}
