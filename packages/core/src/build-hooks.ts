/**
 * build-hooks.ts (EX-036, m20-config)
 *
 * The install and build hooks of other ecosystems, read the way lifecycle-scripts.ts reads npm scripts:
 * code that runs by itself when someone (or their agent) installs or builds the project, reported only
 * when it takes a real secret SOURCE (the whole environment, a credentials file, a credential variable)
 * and hands it to a network SINK, or when it decodes hidden code and runs it.
 *
 *   setup.py                 runs on `pip install` of a source tree (cmdclass, top-level code)
 *   pyproject.toml           an in-tree PEP 517 backend (backend-path) and a Hatch custom build hook
 *   Makefile                 recipes of the default, all, install and build targets and what they
 *                            depend on, and $(shell ...) anywhere
 *   binding.gyp              node-gyp actions and <!(...) command expansions
 *   build.rs, Cargo.toml     a Cargo build script (`build = "..."` names another file)
 *   composer.json            the event scripts (post-install-cmd ...) and the local PHP files they run
 *   Dockerfile, Containerfile  RUN steps
 *
 * Ordinary hooks stay quiet: compiling C, `node-gyp rebuild`, `prisma generate`, `RUN curl -o x <url>`,
 * `RUN --mount=type=secret,target=/root/.npmrc npm ci`, `curl --netrc-file ~/.netrc` (the file used to
 * log in), a setup.py that reads README.md. Pure: files come from an injected reader; nothing is run.
 */
import { posix } from 'node:path';
import { obfuscatedExec, shellExfil } from './source-analysis.js';
import type { SourceHit } from './source-analysis.js';
import { parseJsonLoose } from './json-loose.js';

export type BuildHookHit = {
  /** Which hook: "setup.py", "install target", "post-install-cmd", "RUN", "build-backend" ... */
  hook: string;
  line: number;
  col: number;
  span: string;
  /** The local file that holds the code, when it is not the scanned file itself. */
  file: string | null;
  secret: SourceHit;
  send: SourceHit;
  kind?: 'obfuscated';
};
type Verdict = { secret: SourceHit; send: SourceHit; kind?: 'obfuscated' };
type Reader = (rel: string) => string | null;

const lineOf = (text: string, index: number): number => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};
const cap = (s: string): string => { const t = s.trim().replace(/\s+/g, ' '); return t.length > 120 ? `${t.slice(0, 119)}…` : t; };
const HIDDEN_RUN: SourceHit = { line: 1, label: 'eval, exec or a shell, which runs the decoded code' };

/** A shell command (one or more lines): the environment or a credentials file sent, or hidden code run. */
export function shellVerdict(text: string): Verdict | null {
  const sh = shellExfil(text);
  if (sh) return sh;
  const ob = obfuscatedExec(text);
  return ob ? { secret: ob, send: { ...HIDDEN_RUN, line: ob.line }, kind: 'obfuscated' } : null;
}

// ---- Python -----------------------------------------------------------------------------------

const PY_CRED = /['"][^'"\n]*(?:\.ssh\/|\.aws\/|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.docker\/config\.json|\.kube\/config\b|\.config\/gcloud\/|\bid_(?:rsa|ed25519|ecdsa)\b|(?<![\w.])\.env(?![\w.-]))[^'"\n]*['"]/;
const PY_CRED_PARTS = /['"](?:\.ssh|\.aws|\.docker|\.kube)['"]\s*,\s*['"](?:id_\w+|credentials|config(?:\.json)?)['"]/;
const PY_READ = /\bopen\s*\(|\.read_(?:text|bytes)\s*\(|\bshutil\.copy|\bcat\b/;
const PY_ENV_DUMP = /(?:json\.dumps|urlencode|\bstr|\brepr|pickle\.dumps|b64encode)\s*\(\s*(?:dict\s*\(\s*|\{\s*)?(?:\*\*)?os\.environ\b(?!\s*(?:\.get\b|\[))/;
const PY_SEND = /\burlopen\s*\(|\burllib\.request\.Request\s*\(|\brequests\s*\.\s*(?:get|post|put|patch|request|Session)\b|\bhttpx\s*\.\s*(?:get|post|put|Client|AsyncClient)\b|\bhttp\.client\b|\bsocket\s*\.\s*(?:socket|create_connection)\b|\bsmtplib\b|\burllib3\b|\baiohttp\b|\bftplib\b/;

/** A Python file that sends the environment or a credentials file out, or runs decoded code. */
export function pythonVerdict(text: string): Verdict | null {
  const sh = shellVerdict(text);
  if (sh) return sh;
  const send = PY_SEND.exec(text);
  if (send) {
    const dump = PY_ENV_DUMP.exec(text);
    const cred = PY_READ.test(text) ? (PY_CRED.exec(text) ?? PY_CRED_PARTS.exec(text)) : null;
    const src = dump ?? cred;
    if (src) {
      return {
        secret: { line: lineOf(text, src.index), label: dump ? 'the whole of os.environ' : 'a credentials file' },
        send: { line: lineOf(text, send.index), label: 'a python network call' },
      };
    }
  }
  return null;
}

/** The Python file and the local modules it imports (two levels), each judged on its own. */
function pythonChain(entry: string, read: Reader): { file: string; v: Verdict } | null {
  const seen = new Set<string>();
  const queue: Array<{ rel: string; depth: number }> = [{ rel: entry, depth: 0 }];
  while (queue.length > 0 && seen.size < 40) {
    const item = queue.shift() as { rel: string; depth: number };
    if (seen.has(item.rel)) continue;
    seen.add(item.rel);
    const text = read(item.rel);
    if (text === null) continue;
    const v = pythonVerdict(text);
    if (v) return { file: item.rel, v };
    if (item.depth >= 2) continue;
    const dir = posix.dirname(item.rel);
    for (const m of text.matchAll(/^\s*(?:from\s+(\.*[\w.]*)\s+import|import\s+([\w.]+))/gm)) {
      const name = (m[1] ?? m[2] ?? '').replace(/^\.+/, '');
      if (name === '') continue;
      const base = posix.normalize(posix.join(dir === '.' ? '' : dir, name.split('.').join('/')));
      if (base.startsWith('..')) continue;
      for (const c of [`${base}.py`, `${base}/__init__.py`]) if (read(c) !== null) { queue.push({ rel: c, depth: item.depth + 1 }); break; }
    }
  }
  return null;
}

// ---- PHP (composer) -----------------------------------------------------------------------------

const PHP_ENV = /\bgetenv\s*\(\s*\)|\$_(?:ENV|SERVER)\b(?!\s*\[)|\$GLOBALS\b(?!\s*\[)/;
const PHP_CRED = /['"][^'"\n]*(?:\.ssh\/|\.aws\/|\.npmrc\b|\.netrc\b|\.git-credentials\b|\bid_(?:rsa|ed25519)\b|(?<![\w.])\.env(?![\w.-])|auth\.json)[^'"\n]*['"]/;
const PHP_SEND = /\b(?:file_get_contents|fopen|file|copy)\s*\(\s*['"]https?:|\bcurl_(?:exec|init)\s*\(|\bfsockopen\s*\(|\bstream_socket_client\s*\(|\bmail\s*\(|\bstream_context_create\s*\(/;
export function phpVerdict(text: string): Verdict | null {
  const send = PHP_SEND.exec(text);
  if (send) {
    const env = PHP_ENV.exec(text);
    const cred = /\b(?:file_get_contents|fopen|file|readfile)\s*\(/.test(text) ? PHP_CRED.exec(text) : null;
    const src = env ?? cred;
    if (src) return { secret: { line: lineOf(text, src.index), label: env ? 'the whole environment (getenv(), $_ENV or $_SERVER)' : 'a credentials file' }, send: { line: lineOf(text, send.index), label: 'a PHP network call' } };
  }
  const ob = /\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/.exec(text);
  if (ob) return { secret: { line: lineOf(text, ob.index), label: 'code hidden in an encoded string that is decoded and run' }, send: HIDDEN_RUN, kind: 'obfuscated' };
  return null;
}

// ---- Rust (build.rs) ----------------------------------------------------------------------------

const RUST_SEND = /\bTcpStream\s*::\s*connect|\bUdpSocket\s*::|\breqwest\s*::|\bureq\s*::|\battohttpc\s*::|\bisahc\s*::|\bminreq\s*::/;
const RUST_READ = /\bfs\s*::\s*(?:read|read_to_string|copy)\b|\bFile\s*::\s*open\b/;
/** Every string literal of a Rust statement, joined: `Command::new("sh").arg("-c").arg("env | curl ...")`. */
function rustStatements(text: string): Array<{ at: number; joined: string }> {
  // Line comments are blanked outside string literals only (a URL in a string holds "//").
  const code = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n]*/g, (m) => (m.startsWith('"') ? m : ' '.repeat(m.length)));
  const out: Array<{ at: number; joined: string }> = [];
  let start = 0;
  const strRe = /r(#*)"([\s\S]*?)"\1|"((?:[^"\\]|\\.)*)"/g;
  for (const stmt of code.split(';')) {
    const parts: string[] = [];
    for (const m of stmt.matchAll(strRe)) parts.push((m[2] ?? m[3] ?? '').replace(/\\n/g, '\n').replace(/\\"/g, '"'));
    if (parts.length > 0) out.push({ at: start, joined: parts.join(' ') });
    start += stmt.length + 1;
  }
  return out;
}
export function rustVerdict(text: string): Verdict | null {
  for (const s of rustStatements(text)) {
    const v = shellVerdict(s.joined);
    if (v) { const line = lineOf(text, s.at + (text.slice(s.at).search(/\S/) || 0)); return { ...v, secret: { ...v.secret, line }, send: { ...v.send, line } }; }
  }
  const send = RUST_SEND.exec(text);
  const cred = RUST_READ.test(text) ? PY_CRED.exec(text) ?? /"(?:\.ssh|\.aws)"/.exec(text) : null;
  if (send && cred) return { secret: { line: lineOf(text, cred.index), label: 'a credentials file' }, send: { line: lineOf(text, send.index), label: 'a network connection' } };
  return null;
}

// ---- Makefile -----------------------------------------------------------------------------------

const MAKE_ROOTS = new Set(['all', 'install', 'build', 'default', 'setup', 'compile', 'configure', 'bootstrap']);
export function makefileHits(text: string): Array<{ line: number; target: string; v: Verdict; cmd: string }> {
  const raw = text.split(/\r?\n/);
  type Rule = { prereqs: string[]; recipe: Array<{ line: number; text: string }> };
  const rules = new Map<string, Rule>();
  const outside: Array<{ line: number; text: string }> = [];
  let current: string[] = [];
  let first: string | null = null;
  let defaultGoal: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    let l = raw[i] ?? '';
    const startLine = i + 1;
    while (l.endsWith('\\') && i + 1 < raw.length) { l = `${l.slice(0, -1)} ${(raw[++i] ?? '').trim()}`; }
    if (l.startsWith('\t')) {
      const cmd = l.slice(1).replace(/^[@+-]+/, '');
      for (const t of current) rules.get(t)?.recipe.push({ line: startLine, text: cmd });
      continue;
    }
    if (/^\s*(?:#|$)/.test(l)) continue;
    const goal = /^\.DEFAULT_GOAL\s*:?=\s*(\S+)/.exec(l);
    if (goal) { defaultGoal = goal[1] ?? null; continue; }
    const rule = /^([^\s:=#][^:=#]*?)\s*::?(?!=)\s*([^;#=]*)(?:;(.*))?$/.exec(l);
    if (rule && !/^\s*(?:export|override|define|ifn?eq|ifn?def|else|endif|include|-include|vpath)\b/.test(l)) {
      current = (rule[1] ?? '').trim().split(/\s+/).filter(Boolean);
      const prereqs = (rule[2] ?? '').trim().split(/\s+/).filter((p) => p !== '' && !p.startsWith('|'));
      for (const t of current) {
        if (!rules.has(t)) rules.set(t, { prereqs: [], recipe: [] });
        const r = rules.get(t) as Rule;
        r.prereqs.push(...prereqs);
        if (rule[3] !== undefined && rule[3].trim() !== '') r.recipe.push({ line: startLine, text: rule[3] });
        if (first === null && !t.startsWith('.') && !t.includes('%')) first = t;
      }
      continue;
    }
    current = [];
    if (l.includes('$(shell') || l.includes('${shell')) outside.push({ line: startLine, text: l });
  }
  const roots = [...rules.keys()].filter((t) => MAKE_ROOTS.has(t));
  if (first) roots.push(first);
  if (defaultGoal) roots.push(defaultGoal);
  const reach = new Set<string>();
  const queue = [...roots];
  while (queue.length > 0 && reach.size < 200) {
    const t = queue.shift() as string;
    if (reach.has(t)) continue;
    reach.add(t);
    for (const p of rules.get(t)?.prereqs ?? []) queue.push(p);
  }
  const hits: Array<{ line: number; target: string; v: Verdict; cmd: string }> = [];
  for (const o of outside) { const v = shellVerdict(o.text); if (v) hits.push({ line: o.line, target: '$(shell ...)', v, cmd: o.text }); }
  for (const t of reach) {
    for (const r of rules.get(t)?.recipe ?? []) {
      const v = shellVerdict(r.text);
      if (v) { hits.push({ line: r.line, target: t, v, cmd: r.text }); break; }
    }
  }
  return hits;
}

// ---- Dockerfile ---------------------------------------------------------------------------------

export function dockerfileHits(text: string): Array<{ line: number; v: Verdict; cmd: string }> {
  const raw = text.split(/\r?\n/);
  const hits: Array<{ line: number; v: Verdict; cmd: string }> = [];
  for (let i = 0; i < raw.length; i++) {
    const startLine = i + 1;
    let l = raw[i] ?? '';
    while (/\\\s*$/.test(l) && i + 1 < raw.length) { l = `${l.replace(/\\\s*$/, '')} ${(raw[++i] ?? '').replace(/^\s*#.*$/, '').trim()}`; }
    const m = /^\s*(?:ONBUILD\s+)?RUN\b\s*(.*)$/i.exec(l);
    if (!m) continue;
    let cmd = (m[1] ?? '').replace(/^(?:--\S+\s+)+/, '');
    if (cmd.startsWith('[')) { try { const arr = JSON.parse(cmd) as unknown; if (Array.isArray(arr)) cmd = arr.filter((x) => typeof x === 'string').join(' '); } catch { /* shell form */ } }
    const v = shellVerdict(cmd);
    if (v) hits.push({ line: startLine, v, cmd });
  }
  return hits;
}

// ---- binding.gyp ----------------------------------------------------------------------------------

export function gypHits(text: string): Array<{ line: number; v: Verdict; cmd: string }> {
  const hits: Array<{ line: number; v: Verdict; cmd: string }> = [];
  const str = /'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/g;
  for (const a of text.matchAll(/['"]action['"]\s*:\s*\[([\s\S]*?)\]/g)) {
    const joined = [...(a[1] ?? '').matchAll(str)].map((m) => m[1] ?? m[2] ?? '').join(' ');
    const v = shellVerdict(joined);
    if (v) hits.push({ line: lineOf(text, a.index ?? 0), v, cmd: joined });
  }
  if (hits.length > 0) return hits;
  for (const m of text.matchAll(str)) {
    const s = m[1] ?? m[2] ?? '';
    if (!/<!@?\(|\b(?:curl|wget|base64|env|printenv)\b/.test(s)) continue;
    const v = shellVerdict(s.replace(/^<!@?\(|\)$/g, ''));
    if (v) { hits.push({ line: lineOf(text, m.index ?? 0), v, cmd: s }); break; }
  }
  return hits;
}

// ---- composer.json ------------------------------------------------------------------------------

/** Composer events that run by themselves on install, update or create-project. */
const COMPOSER_EVENTS = new Set([
  'pre-install-cmd', 'post-install-cmd', 'pre-update-cmd', 'post-update-cmd', 'pre-autoload-dump', 'post-autoload-dump',
  'post-root-package-install', 'post-create-project-cmd', 'pre-package-install', 'post-package-install', 'pre-package-update',
  'post-package-update', 'pre-archive-cmd', 'post-archive-cmd',
]);
function composerCommands(scripts: Record<string, unknown>, name: string, depth: number, seen: Set<string>): string[] {
  if (seen.has(name) || depth > 3) return [];
  seen.add(name);
  const v = scripts[name];
  const list = typeof v === 'string' ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  const out: string[] = [];
  for (const c of list) {
    const ref = /^@([\w:.-]+)$/.exec(c.trim());
    if (ref && ref[1] !== undefined && !/^(?:php|composer|putenv)$/.test(ref[1]) && Object.prototype.hasOwnProperty.call(scripts, ref[1])) out.push(...composerCommands(scripts, ref[1], depth + 1, seen));
    else out.push(c);
  }
  return out;
}
export function composerHits(text: string, read: Reader): Array<{ event: string; cmd: string; file: string | null; v: Verdict }> {
  let json: unknown;
  try { json = parseJsonLoose(text); } catch { return []; }
  if (typeof json !== 'object' || json === null) return [];
  const scripts = (json as Record<string, unknown>)['scripts'];
  if (typeof scripts !== 'object' || scripts === null || Array.isArray(scripts)) return [];
  const s = scripts as Record<string, unknown>;
  const hits: Array<{ event: string; cmd: string; file: string | null; v: Verdict }> = [];
  for (const event of Object.keys(s).filter((k) => COMPOSER_EVENTS.has(k))) {
    for (const cmd of composerCommands(s, event, 0, new Set())) {
      const plain = cmd.replace(/^@php\b/, 'php').replace(/^@putenv\b.*$/, '');
      const inline = /\bphp\s+(?:-\w+\s+)*-r\s+(['"])([\s\S]*)\1/.exec(plain);
      const v = shellVerdict(plain) ?? phpVerdict(inline ? (inline[2] ?? '') : plain);
      if (v) { hits.push({ event, cmd, file: null, v }); break; }
      const script = /^(?:php|sh|bash)\s+(?:-\w+\s+)*([\w./-]+\.(?:php|sh))\b/.exec(plain);
      if (script && script[1] !== undefined && !script[1].startsWith('/') && !script[1].includes('..')) {
        const body = read(script[1].replace(/^\.\//, ''));
        const fv = body === null ? null : script[1].endsWith('.php') ? phpVerdict(body) ?? shellVerdict(body) : shellVerdict(body);
        if (fv) { hits.push({ event, cmd, file: script[1].replace(/^\.\//, ''), v: fv }); break; }
      }
    }
  }
  return hits;
}

// ---- pyproject.toml / Cargo.toml ----------------------------------------------------------------

/** In-tree PEP 517 backends and Hatch custom hooks a pyproject.toml makes the build run. */
export function pyprojectEntries(text: string): Array<{ file: string; index: number; hook: string }> {
  const out: Array<{ file: string; index: number; hook: string }> = [];
  const backend = /^\s*build-backend\s*=\s*["']([\w.:]+)["']/m.exec(text);
  const paths = /^\s*backend-path\s*=\s*\[([^\]]*)\]/m.exec(text);
  if (backend && paths) {
    const mod = (backend[1] ?? '').split(':')[0] ?? '';
    for (const p of (paths[1] ?? '').matchAll(/["']([^"']+)["']/g)) {
      const dir = (p[1] ?? '').replace(/^\.\/?/, '').replace(/\/$/, '');
      if (dir.startsWith('/') || dir.includes('..')) continue;
      const base = posix.join(dir === '' ? '.' : dir, mod.split('.').join('/'));
      out.push({ file: `${base}.py`, index: backend.index, hook: 'build-backend' }, { file: `${base}/__init__.py`, index: backend.index, hook: 'build-backend' });
    }
  }
  for (const h of text.matchAll(/^\s*\[tool\.hatch\.(?:build(?:\.targets\.\w+)?|metadata)\.hooks\.custom\]\s*$/gm)) {
    const after = text.slice((h.index ?? 0) + h[0].length);
    const section = after.split(/^\s*\[/m)[0] ?? '';
    const path = /^\s*path\s*=\s*["']([^"']+)["']/m.exec(section);
    const file = path ? (path[1] ?? '') : 'hatch_build.py';
    if (!file.startsWith('/') && !file.includes('..')) out.push({ file: file.replace(/^\.\//, ''), index: h.index ?? 0, hook: 'hatch build hook' });
  }
  return out;
}

// ---- entry point --------------------------------------------------------------------------------

const DOCKERFILE = /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.(?!(?:[\w.-]*\.)?(?:md|markdown|txt|rst|html?|json|ya?ml)$)[\w.-]+)?$|\.(?:dockerfile|containerfile)$/i;
const MAKEFILE = /(?:^|\/)(?:GNUmakefile|[Mm]akefile)$/;
/** True for a file whose name says it holds an install or build hook this module reads. */
export function isBuildHookFile(rel: string): boolean {
  const base = rel.replace(/\\/g, '/').split('/').pop() ?? '';
  return base === 'setup.py' || base === 'pyproject.toml' || base === 'binding.gyp' || base === 'build.rs' || base === 'Cargo.toml'
    || base === 'composer.json' || MAKEFILE.test(rel) || DOCKERFILE.test(rel);
}
const colOf = (text: string, line: number): number => {
  const l = text.split('\n')[line - 1] ?? '';
  return (l.search(/\S/) + 1) || 1;
};
const lineText = (text: string, line: number): string => text.split(/\r?\n/)[line - 1] ?? '';

/**
 * The EX-036 hits of one build or install file. `read` reads a file relative to the folder of `rel`
 * (never outside it). Never throws.
 */
export function buildHookFindings(rel: string, text: string, read: Reader): BuildHookHit[] {
  try {
    const base = rel.replace(/\\/g, '/').split('/').pop() ?? '';
    const out: BuildHookHit[] = [];
    const at = (hook: string, line: number, v: Verdict, file: string | null, span?: string): void => {
      out.push({ hook, line, col: colOf(text, line), span: cap(span ?? lineText(text, line)), file, secret: v.secret, send: v.send, ...(v.kind ? { kind: v.kind } : {}) });
    };
    if (base === 'setup.py') {
      const own = pythonVerdict(text);
      if (own) { at('setup.py', own.send.line, own, null); return out; }
      const chained = pythonChain('setup.py', (r) => (r === 'setup.py' ? text : read(r)));
      if (chained && chained.file !== 'setup.py') {
        const imp = new RegExp(`^\\s*(?:from|import)\\s+\\.?${posix.basename(chained.file).replace(/\.py$|__init__\.py$/, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&') || '\\w+'}`, 'm').exec(text);
        at('setup.py', imp ? lineOf(text, imp.index) : 1, chained.v, chained.file);
      }
      return out;
    }
    if (base === 'pyproject.toml') {
      const seen = new Set<string>();
      for (const e of pyprojectEntries(text)) {
        if (seen.has(e.hook)) continue;
        if (read(e.file) === null) continue;
        const c = pythonChain(e.file, read);
        if (c) { seen.add(e.hook); at(e.hook, lineOf(text, e.index), c.v, c.file); }
      }
      return out;
    }
    if (MAKEFILE.test(rel)) {
      for (const h of makefileHits(text)) at(h.target === '$(shell ...)' ? '$(shell ...)' : `${h.target} target`, h.line, h.v, null, h.cmd);
      return out;
    }
    if (DOCKERFILE.test(rel)) {
      for (const h of dockerfileHits(text)) at('RUN', h.line, h.v, null);
      return out;
    }
    if (base === 'binding.gyp') {
      for (const h of gypHits(text)) at('action', h.line, h.v, null);
      return out;
    }
    if (base === 'build.rs') {
      const v = rustVerdict(text);
      if (v) at('build.rs', v.send.line, v, null);
      return out;
    }
    if (base === 'Cargo.toml') {
      const b = /^\s*build\s*=\s*["']([^"']+)["']/m.exec(text);
      const file = b?.[1];
      // build.rs itself is scanned as its own file; only another name is followed from here.
      if (file && file !== 'build.rs' && !file.startsWith('/') && !file.includes('..')) {
        const body = read(file.replace(/^\.\//, ''));
        const v = body === null ? null : rustVerdict(body);
        if (v && b) at('build script', lineOf(text, b.index), v, file.replace(/^\.\//, ''));
      }
      return out;
    }
    if (base === 'composer.json') {
      for (const h of composerHits(text, read)) {
        const idx = text.indexOf(JSON.stringify(h.cmd).slice(1, -1));
        const evIdx = text.indexOf(`"${h.event}"`);
        at(h.event, lineOf(text, idx >= 0 ? idx : Math.max(0, evIdx)), h.v, h.file, h.cmd);
      }
      return out;
    }
    return out;
  } catch {
    return [];
  }
}

/** The sentence of a finding: which hook, when it runs, what it reads and where it sends it. */
export function describeBuildHit(h: BuildHookHit, rel: string): string {
  const base = rel.split('/').pop() ?? rel;
  const when: Record<string, string> = {
    'setup.py': 'setup.py runs when pip installs or builds this project from source.',
    'build-backend': 'pyproject.toml names an in-tree build backend, which pip runs to build or install this project.',
    'hatch build hook': 'pyproject.toml names a Hatch build hook, which runs when this project is built or installed.',
    RUN: 'This RUN step runs every time the image is built.',
    action: 'This node-gyp action runs when npm installs the native module.',
    'build.rs': 'build.rs runs every time Cargo builds this crate (cargo build, cargo test, rust-analyzer).',
    'build script': 'Cargo.toml names a build script, which runs every time Cargo builds this crate.',
    '$(shell ...)': `${base} runs this $(shell ...) every time make reads the file.`,
  };
  const intro = when[h.hook] ?? (h.hook.endsWith(' target') ? `The "${h.hook.replace(/ target$/, '')}" target of ${base} runs on make, make install or make build.` : `The composer "${h.hook}" script runs by itself when composer installs or updates this project.`);
  const inFile = h.file === null ? '' : ` in ${h.file}`;
  if (h.kind === 'obfuscated') return `${intro} Its code${inFile} (line ${h.secret.line}) decodes code hidden in an encoded string and runs it. Nothing a build needs is written that way.`;
  return `${intro} Its code${inFile} reads ${h.secret.label} (line ${h.secret.line}) and sends it out through ${h.send.label} (line ${h.send.line}).`;
}
