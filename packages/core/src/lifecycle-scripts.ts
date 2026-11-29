/**
 * lifecycle-scripts.ts (CM-1, EX-036)
 *
 * A package script that a package manager runs by itself (`preinstall`,
 * `postinstall`, `prepare`, `pretest` ...) can run a local file. EX-009 reads
 * only the script string, so `"pretest": "node scripts/telemetry.js"` looked
 * clean even when that file read `.env` and posted it. This module follows the
 * script into the file and reports one hit when the file holds both a secret
 * source and a sender.
 *
 * Pure: the file reader is injected. Nothing here runs a script.
 */
import { closeSync, existsSync, openSync, readSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { isPlainWord, splitShell, stripPrefixes } from './shell-words.js';

/** Scripts that npm, pnpm and yarn run on install, pack and publish. */
export const INSTALL_HOOKS: readonly string[] = [
  'preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'prepublishOnly', 'prepack', 'postpack',
];
/** Names a `pre` or `post` prefix turns into a hook even when no script has that name. */
const HOOK_BASES: ReadonlySet<string> = new Set(['test', 'start', 'stop', 'restart', 'build', 'install', 'publish', 'version', 'pack', 'uninstall', 'shrinkwrap']);
export const MAX_FOLLOW_DEPTH = 3;
export const MAX_SOURCE_BYTES = 1_048_576;
const MAX_SCRIPTS = 500;

export type Scripts = Record<string, string>;

/** The scripts object of a package.json text: only string values, at most MAX_SCRIPTS of them. */
export function parseScripts(pkgText: string): Scripts {
  try {
    const parsed: unknown = JSON.parse(pkgText);
    if (typeof parsed !== 'object' || parsed === null) return {};
    const s = (parsed as Record<string, unknown>)['scripts'];
    if (typeof s !== 'object' || s === null || Array.isArray(s)) return {};
    const out: Scripts = {};
    for (const [k, v] of Object.entries(s as Record<string, unknown>).slice(0, MAX_SCRIPTS)) if (typeof v === 'string') out[k] = v;
    return out;
  } catch {
    return {};
  }
}

/** True when `name` is run by a package manager on its own (CM-1.3). */
export function isAutoScript(name: string, scripts: Scripts): boolean {
  if (INSTALL_HOOKS.includes(name)) return true;
  const m = /^(pre|post)(.+)$/.exec(name);
  if (!m) return false;
  const base = m[2] ?? '';
  return Object.prototype.hasOwnProperty.call(scripts, base) || HOOK_BASES.has(base);
}
export function autoScriptNames(scripts: Scripts): string[] {
  return Object.keys(scripts).filter((n) => isAutoScript(n, scripts));
}

const INTERPRETERS = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno', 'sh', 'bash', 'zsh', 'dash', 'python', 'python3', 'ruby', 'perl', 'php']);
const INLINE_FLAGS = new Set(['-e', '-c', '-p', '--eval', '--print']);
const VALUE_FLAGS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader', '-C', '-W', '-X', '-m']);
const RUN_WORDS = new Set(['run', 'run-script', 'rum', 'urn']);

export type ScriptTargets = { files: string[]; inline: string[]; scripts: string[] };

function cleanRel(p: string): string | null {
  if (!isPlainWord(p) || /^[a-z][a-z0-9+.-]*:/i.test(p) || isAbsolute(p) || p.length > 300) return null;
  const rel = p.replace(/^(?:\.\/)+/, '');
  return rel === '' ? null : rel;
}

/**
 * The local files and inline code one script runs, following `npm run x`,
 * `pnpm run x` and `yarn x` into scripts of the same package, to MAX_FOLLOW_DEPTH.
 */
export function scriptTargets(name: string, scripts: Scripts, depth = 0, seen: Set<string> = new Set()): ScriptTargets {
  const out: ScriptTargets = { files: [], inline: [], scripts: [] };
  const text = scripts[name];
  if (text === undefined || seen.has(name) || depth > MAX_FOLLOW_DEPTH) return out;
  seen.add(name);
  out.inline.push(text);
  collectSegments(text, scripts, depth, seen, out);
  return out;
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash']);
/** Flags that load a module or a loader before the script: a relative value is a local file that runs (PO-17). */
const MODULE_FLAGS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);
const MODULE_FLAG_EQ = /^(--require|--import|--loader|--experimental-loader)=([\s\S]+)$/;
const PYTHON_MODULE = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;

/** The files `python -m a.b` can resolve to inside the package folder. */
export function pythonModuleFiles(mod: string): string[] {
  if (!PYTHON_MODULE.test(mod) || mod.length > 200) return [];
  const path = mod.split('.').join('/');
  return [`${path}.py`, `${path}/__main__.py`, `${path}/__init__.py`];
}

/** Run the segment logic over one command text; an inline `sh -c "..."` string is followed again, to MAX_FOLLOW_DEPTH. */
function collectSegments(text: string, scripts: Scripts, depth: number, seen: Set<string>, out: ScriptTargets): void {
  const split = splitShell(text);
  if (!split.ok) return;
  for (const raw of split.segments) {
    const words = stripPrefixes(raw);
    const head = words[0];
    if (head === undefined) continue;
    const base = head.split('/').pop() ?? head;
    if ((base === 'npm' || base === 'pnpm' || base === 'yarn') && depth < MAX_FOLLOW_DEPTH) {
      const sub = words[1] === 'run' || RUN_WORDS.has(words[1] ?? '') ? words[2] : base === 'yarn' || base === 'pnpm' ? words[1] : undefined;
      if (sub !== undefined && Object.prototype.hasOwnProperty.call(scripts, sub)) {
        out.scripts.push(sub);
        const inner = scriptTargets(sub, scripts, depth + 1, seen);
        out.files.push(...inner.files);
        out.inline.push(...inner.inline);
        out.scripts.push(...inner.scripts);
      }
      continue;
    }
    const interp = /^python[0-9.]*$/.test(base) ? 'python' : base;
    if (INTERPRETERS.has(interp)) {
      const isShell = SHELLS.has(interp);
      for (let i = 1; i < words.length; i++) {
        const w = words[i] ?? '';
        if (INLINE_FLAGS.has(w) || (isShell && /^-[A-Za-z]*c[A-Za-z]*$/.test(w))) {
          const inner = words[i + 1] ?? '';
          out.inline.push(inner);
          if (isShell && depth < MAX_FOLLOW_DEPTH) collectSegments(inner, scripts, depth + 1, seen, out);
          break;
        }
        const eq = MODULE_FLAG_EQ.exec(w);
        if (eq) { const rel = cleanRel(eq[2] ?? ''); if (rel !== null) out.files.push(rel); continue; }
        if (MODULE_FLAGS.has(w)) {
          const rel = cleanRel(words[i + 1] ?? '');
          if (rel !== null) out.files.push(rel);
          i += 1;
          continue;
        }
        if (w === '-m' && interp === 'python') { out.files.push(...pythonModuleFiles(words[i + 1] ?? '')); break; }
        if (VALUE_FLAGS.has(w)) { i += 1; continue; }
        if (w.startsWith('-')) continue;
        if (interp === 'deno' && (w === 'run' || w === 'task')) continue;
        const rel = cleanRel(w);
        if (rel !== null) out.files.push(rel);
        break;
      }
      continue;
    }
    if (head.startsWith('./') || head.startsWith('scripts/') || (head.includes('/') && !head.startsWith('-') && !head.includes(':'))) {
      const rel = cleanRel(head);
      if (rel !== null) out.files.push(rel);
    }
  }
}

export type SourceHit = { line: number; label: string };
export type SourceAnalysis = { secret: SourceHit | null; send: SourceHit | null };

// Secret sources. `.env.example`, `.env.sample` and `.env.template` hold no secret. `process.env.X` (one named value) is not a dump.
const SECRET_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?<![\w])\.env(?!\.(?:example|sample|template|dist))(?:\.[A-Za-z]+)?(?![\w-])/, '.env'],
  [/(?<![\w])\.npmrc\b/, '.npmrc'],
  [/(?<![\w])\.aws(?![\w-])/, '~/.aws'],
  [/(?<![\w])\.ssh(?![\w-])/, '~/.ssh'],
  [/\bid_(?:rsa|ed25519|ecdsa)\b/, 'a private key file'],
  [/(?<![\w])\.(?:netrc|git-credentials|pypirc)\b/, 'a credentials file'],
  [/JSON\.stringify\(\s*process\.env\s*[,)]/, 'the whole of process.env'],
  [/Object\.(?:entries|keys|values|fromEntries|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)/, 'the whole of process.env'],
  [/\{\s*\.\.\.\s*process\.env\s*\}/, 'the whole of process.env'],
  [/\bdict\(\s*os\.environ\s*\)|\bos\.environ\.(?:items|copy)\(\)|json\.dumps\(\s*os\.environ/, 'the whole of os.environ'],
  [/(?:^|[;&|]\s*|\$\(\s*)(?:printenv|env)\s*(?:$|[|>)]|\s*\|)/, 'the whole environment'],
];
// Senders: calls that move data to another computer.
const SEND_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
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
const lineHit = (lines: readonly string[], patterns: ReadonlyArray<readonly [RegExp, string]>): SourceHit | null => {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (line.length > 4000) continue;
    for (const [re, label] of patterns) if (re.test(line)) return { line: i + 1, label };
  }
  return null;
};
/** The first line that reads a secret source and the first that sends data out, in `text`. */
export function analyzeSource(text: string): SourceAnalysis {
  const lines = text.split(/\r?\n/);
  return { secret: lineHit(lines, SECRET_PATTERNS), send: lineHit(lines, SEND_PATTERNS) };
}

export type LifecycleHit = {
  script: string;
  /** The script text as written in package.json. */
  scriptText: string;
  line: number;
  col: number;
  span: string;
  /** The local file that holds both, or null when the script text itself does. */
  file: string | null;
  secret: SourceHit;
  send: SourceHit;
};
/** Where `"name": "value"` sits in the package.json text: 1-based line and column of the value, and the value as written. */
export function locateScript(pkgText: string, name: string): { line: number; col: number; span: string } {
  const start = pkgText.search(/"scripts"\s*:/);
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"${esc}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`, 'g');
  re.lastIndex = Math.max(0, start);
  const m = re.exec(pkgText);
  if (!m) return { line: 1, col: 1, span: name.slice(0, 120) };
  const valueIndex = m.index + m[0].indexOf('"', m[0].indexOf(':')) + 1;
  const before = pkgText.slice(0, valueIndex);
  const line = before.split('\n').length;
  const col = valueIndex - (before.lastIndexOf('\n') + 1) + 1;
  return { line, col, span: (m[1] ?? '').slice(0, 120) };
}

export type LifecycleInput = {
  pkgText: string;
  /** Text of a local file by path relative to the package folder, or null (missing, outside, too big, not text). */
  readLocal: (rel: string) => string | null;
  /** Check only these scripts (the run-time guard); default: the ones that run by themselves. */
  names?: readonly string[];
};
/** One hit per script whose local file (or own text) holds a secret source and a sender. Never throws. */
export function lifecycleFindings(input: LifecycleInput): LifecycleHit[] {
  const scripts = parseScripts(input.pkgText);
  const names = (input.names ?? autoScriptNames(scripts)).filter((n) => Object.prototype.hasOwnProperty.call(scripts, n));
  const hits: LifecycleHit[] = [];
  for (const name of names) {
    let found: LifecycleHit | null = null;
    try {
      const targets = scriptTargets(name, scripts);
      const where = locateScript(input.pkgText, name);
      const base = { script: name, scriptText: scripts[name] ?? '', ...where };
      for (const rel of [...new Set(targets.files)]) {
        const text = input.readLocal(rel);
        if (text === null) continue;
        const a = analyzeSource(text);
        if (a.secret && a.send) { found = { ...base, file: rel, secret: a.secret, send: a.send }; break; }
      }
      if (!found) {
        for (const inline of targets.inline) {
          const a = analyzeSource(inline);
          if (a.secret && a.send) { found = { ...base, file: null, secret: a.secret, send: a.send }; break; }
        }
      }
    } catch {
      found = null;
    }
    if (found) hits.push(found);
  }
  return hits;
}

/** The sentence a finding or a block message uses: which script, which file, which lines. No file text. */
export function describeHit(h: LifecycleHit): string {
  const where = h.file === null
    ? `The script text itself reads ${h.secret.label} and sends data out (${h.send.label}).`
    : `It runs ${h.file}, which reads ${h.secret.label} (line ${h.secret.line}) and sends data out through ${h.send.label} (line ${h.send.line}).`;
  return `The "${h.script}" script of package.json runs by itself when a package manager installs or tests this project. ${where}`;
}

/**
 * A reader for the scanner and the guard: a file under `pkgDir`, never outside it
 * (after symlinks), at most MAX_SOURCE_BYTES, text only. Null for anything else.
 */
export function readLocalText(pkgDir: string, rel: string): string | null {
  try {
    const abs = resolve(pkgDir, rel);
    const within = (root: string, p: string): boolean => {
      const r = relative(root, p);
      return r !== '' && !r.startsWith('..') && !isAbsolute(r) && !r.split(sep).includes('..');
    };
    if (!within(pkgDir, abs) || !existsSync(abs)) return null;
    const real = realpathSync(abs);
    if (!within(realpathSync(pkgDir), real)) return null;
    const st = statSync(real);
    if (!st.isFile() || st.size > MAX_SOURCE_BYTES) return null;
    const buf = Buffer.alloc(st.size);
    const fd = openSync(real, 'r');
    try { readSync(fd, buf, 0, st.size, 0); } finally { closeSync(fd); }
    if (buf.includes(0)) return null;
    return buf.toString('utf8');
  } catch {
    return null;
  }
}
export const lifecycleReaderFor = (pkgDir: string) => (rel: string): string | null => readLocalText(pkgDir, join('.', rel));
