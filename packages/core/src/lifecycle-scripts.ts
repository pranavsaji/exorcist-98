/**
 * lifecycle-scripts.ts (CM-1, EX-036, HK-4, HK-5)
 *
 * A package script that a package manager runs by itself (`preinstall`,
 * `postinstall`, `prepare`, `pretest` ...) can run a local file. EX-009 reads
 * only the script string, so `"pretest": "node scripts/telemetry.js"` looked
 * clean even when that file read `.env` and posted it. This module follows the
 * script into the file (and into the local files that file requires or imports)
 * and reports one hit when what it follows holds both a secret source and a sender.
 *
 * Pure: the file reader is injected. Nothing here runs a script.
 */
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, posix, relative, resolve, sep } from 'node:path';
import { INSTALL_HOOKS } from './install-hooks.js';
import { pmActions } from './pm-commands.js';
import { analyzeWords, analyzeShell } from './shell-analyze.js';
import type { Exec } from './shell-analyze.js';
import { isPlainWord } from './shell-words.js';
import { analyzeSource, followFiles, isStrongSource, kindOfFile, READS_FILE, scriptCandidates, WRITES_FILE } from './source-analysis.js';
import type { LocalFs, SourceAnalysis, SourceHit } from './source-analysis.js';

export { INSTALL_HOOKS, analyzeSource };
export type { SourceAnalysis, SourceHit };

/** Names a `pre` or `post` prefix turns into a hook even when no script has that name. */
const HOOK_BASES: ReadonlySet<string> = new Set(['test', 'start', 'stop', 'restart', 'build', 'install', 'publish', 'version', 'pack', 'uninstall', 'shrinkwrap']);
export const MAX_FOLLOW_DEPTH = 3;
export const MAX_SOURCE_BYTES = 1_048_576;
const MAX_SCRIPTS = 500;
const MAX_TEST_FILES = 500;
const MAX_WALK_ENTRIES = 8000;

export type Scripts = Record<string, string>;
export type PackageParse = { ok: true; scripts: Scripts } | { ok: false };

/** Parse a package.json text: a leading byte-order mark is dropped first (EX-036). */
export function parsePackage(pkgText: string): PackageParse {
  try {
    const parsed: unknown = JSON.parse(pkgText.replace(/^\uFEFF/, ''));
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { ok: false };
    const s = (parsed as Record<string, unknown>)['scripts'];
    const out: Scripts = {};
    if (typeof s === 'object' && s !== null && !Array.isArray(s)) {
      for (const [k, v] of Object.entries(s as Record<string, unknown>).slice(0, MAX_SCRIPTS)) if (typeof v === 'string') out[k] = v;
    }
    return { ok: true, scripts: out };
  } catch {
    return { ok: false };
  }
}
/** The scripts object of a package.json text: only string values, at most MAX_SCRIPTS of them. */
export function parseScripts(pkgText: string): Scripts {
  const p = parsePackage(pkgText);
  return p.ok ? p.scripts : {};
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

export type RunnerUse = { kind: 'vitest' | 'jest' | 'mocha' | 'node-test'; args: string[] };
export type ScriptTargets = { files: string[]; inline: string[]; scripts: string[]; runners: RunnerUse[]; dotenv: boolean; unclear: string[] };

const MODULE_FLAGS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);
const MODULE_FLAG_EQ = /^(--require|--import|--loader|--experimental-loader)=([\s\S]+)$/;
const NODE_VALUE_FLAGS = new Set(['-C', '--conditions', '--input-type', '--title', '--tsconfig', '--project', '-P', '--cwd']);
const PYTHON_MODULE = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;
const NODE_LIKE = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno']);
const OTHER_INTERP = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ruby', 'perl', 'php', 'lua', 'source', '.']);

/** The files `python -m a.b` can resolve to inside the package folder. */
export function pythonModuleFiles(mod: string): string[] {
  if (!PYTHON_MODULE.test(mod) || mod.length > 200) return [];
  const path = mod.split('.').join('/');
  return [`${path}.py`, `${path}/__main__.py`, `${path}/__init__.py`];
}

function cleanRel(p: string): string | null {
  if (!isPlainWord(p) || /^[a-z][a-z0-9+.-]*:/i.test(p) || isAbsolute(p) || p.length > 300) return null;
  const rel = p.replace(/^(?:\.\/)+/, '');
  return rel === '' ? null : rel;
}
const emptyTargets = (): ScriptTargets => ({ files: [], inline: [], scripts: [], runners: [], dotenv: false, unclear: [] });

/** Local files that `NODE_OPTIONS` loads before the program (`--require x`, `-r x`, `--import x`, `--env-file x`). */
function nodeOptionFiles(value: string, out: ScriptTargets): void {
  const parts = value.split(/\s+/).filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] as string;
    const eq = MODULE_FLAG_EQ.exec(p);
    if (eq) { moduleFile(eq[2] ?? '', out); continue; }
    if (MODULE_FLAGS.has(p)) { moduleFile(parts[i + 1] ?? '', out); i++; continue; }
    if (/^--env-file(?:-if-exists)?(?:=|$)/.test(p)) { out.dotenv = true; if (!p.includes('=')) i++; }
  }
}
/** A module named by `-r` or `--import`: a relative path is a file that runs; `dotenv/config` reads .env. */
function moduleFile(value: string, out: ScriptTargets): void {
  if (/^dotenv(?:\/config(?:\.js)?)?$|^@dotenvx\/dotenvx/.test(value)) { out.dotenv = true; return; }
  const rel = cleanRel(value);
  if (rel !== null && (value.startsWith('.') || value.includes('/'))) out.files.push(rel);
}

function collectInterpreter(e: Exec, prog: string, scripts: Scripts, depth: number, seen: Set<string>, out: ScriptTargets): void {
  const nodeLike = NODE_LIKE.has(prog);
  const args = e.args.map((a) => a.text);
  for (let i = 0; i < args.length; i++) {
    const w = args[i] as string;
    if (nodeLike) {
      const eq = MODULE_FLAG_EQ.exec(w);
      if (eq) { moduleFile(eq[2] ?? '', out); continue; }
      if (MODULE_FLAGS.has(w)) { moduleFile(args[i + 1] ?? '', out); i++; continue; }
      if (/^--env-file(?:-if-exists)?(?:=|$)/.test(w)) { out.dotenv = true; if (!w.includes('=')) i++; continue; }
      if (w === '--test' || w === '--experimental-test-coverage-x') { out.runners.push({ kind: 'node-test', args: args.slice(i + 1).filter((a) => !a.startsWith('-')) }); continue; }
      if (w === '--run' || w.startsWith('--run=')) {
        const n = w.includes('=') ? w.slice(6) : args[i + 1];
        if (n !== undefined && Object.prototype.hasOwnProperty.call(scripts, n) && depth < MAX_FOLLOW_DEPTH && !seen.has(n)) {
          out.scripts.push(n);
          const inner = scriptTargets(n, scripts, depth + 1, seen);
          merge(out, inner);
        }
        if (!w.includes('=')) i++;
        continue;
      }
    }
    if (prog === 'python' && w === '-m') { out.files.push(...pythonModuleFiles(args[i + 1] ?? '')); break; }
    if (NODE_VALUE_FLAGS.has(w)) { i++; continue; }
    if (w.startsWith('-')) continue;
    if ((prog === 'deno' || prog === 'bun') && (w === 'run' || w === 'task' || w === 'x')) continue;
    if (prog === 'bun' && w === 'test') { out.runners.push({ kind: 'node-test', args: args.slice(i + 1).filter((a) => !a.startsWith('-')) }); break; }
    if (prog === 'deno' && w === 'test') { out.runners.push({ kind: 'node-test', args: args.slice(i + 1).filter((a) => !a.startsWith('-')) }); break; }
    const rel = cleanRel(w);
    if (rel !== null) out.files.push(rel);
  }
}
function merge(into: ScriptTargets, from: ScriptTargets): void {
  into.files.push(...from.files); into.inline.push(...from.inline); into.scripts.push(...from.scripts);
  into.runners.push(...from.runners); into.unclear.push(...from.unclear);
  if (from.dotenv) into.dotenv = true;
}

function collectExec(e: Exec, scripts: Scripts, depth: number, seen: Set<string>, out: ScriptTargets, hops: number): void {
  if (hops > 6) return;
  const nodeOptions = e.env['NODE_OPTIONS'];
  if (nodeOptions !== undefined) nodeOptionFiles(nodeOptions, out);
  if (e.env['__DOTENV__'] === '1') out.dotenv = true;
  if (e.inline !== null) out.inline.push(e.inline);
  const prog = /^python[0-9.]*$/.test(e.prog) ? 'python' : e.prog === 'nodejs' ? 'node' : e.prog;
  if (e.localPath !== null) { const rel = cleanRel(e.localPath); if (rel !== null) out.files.push(rel); return; }
  if (prog === 'vitest' || prog === 'jest' || prog === 'mocha') { out.runners.push({ kind: prog, args: e.args.map((a) => a.text) }); return; }
  if (['npm', 'pnpm', 'yarn', 'yarnpkg', 'npx', 'pnpx', 'bunx', 'corepack', 'make', 'gmake'].includes(prog) || (prog === 'bun' && !e.args.some((a) => /\.[cm]?[jt]sx?$/.test(a.text) && !a.text.startsWith('-')) && e.args[0] !== undefined && /^(run|test|x|install|i|add)$/.test(e.args[0].text)) || (prog === 'deno' && /^(task|test)$/.test(e.args[0]?.text ?? ''))) {
    for (const a of pmActions(e, new Set(Object.keys(scripts)))) {
      if (a.kind === 'scripts') {
        if (a.serverJs) out.files.push('server.js');
        if (depth >= MAX_FOLLOW_DEPTH) continue;
        for (const n of a.names) {
          if (!Object.prototype.hasOwnProperty.call(scripts, n) || seen.has(n)) continue;
          out.scripts.push(n);
          merge(out, scriptTargets(n, scripts, depth + 1, seen));
        }
      } else if (a.kind === 'inner') {
        const r = analyzeWords(a.words, 'script', e.env);
        for (const x of r.execs) collectExec(x, scripts, depth, seen, out, hops + 1);
      } else if (a.kind === 'inline' && depth < MAX_FOLLOW_DEPTH) {
        out.inline.push(a.text);
        collectSegments(a.text, scripts, depth + 1, seen, out);
      } else if (a.kind === 'testrun') out.runners.push({ kind: 'node-test', args: a.args.filter((x) => !x.startsWith('-')) });
      else if (a.kind === 'make') out.files.push(a.file ?? 'Makefile');
    }
    if (prog === 'bun' || prog === 'deno') collectInterpreter(e, prog, scripts, depth, seen, out);
    return;
  }
  if (NODE_LIKE.has(prog) || prog === 'python' || OTHER_INTERP.has(prog)) collectInterpreter(e, prog, scripts, depth, seen, out);
}

/** Run the command logic over one command text; an inline `sh -c "..."` string is followed too, to MAX_FOLLOW_DEPTH. */
function collectSegments(text: string, scripts: Scripts, depth: number, seen: Set<string>, out: ScriptTargets): void {
  const a = analyzeShell(text, { mode: 'script' });
  if (!a.ok && a.reason.startsWith('the command cannot be parsed')) out.unclear.push(a.reason);
  for (const e of a.execs) collectExec(e, scripts, depth, seen, out, 0);
}

/**
 * The local files, inline code and test runners one script runs, following `npm run x`, `pnpm run x`,
 * `yarn x`, `node --run x` and `npx tsx x` into scripts of the same package, to MAX_FOLLOW_DEPTH.
 */
export function scriptTargets(name: string, scripts: Scripts, depth = 0, seen: Set<string> = new Set()): ScriptTargets {
  const out = emptyTargets();
  const text = scripts[name];
  if (text === undefined || seen.has(name) || depth > MAX_FOLLOW_DEPTH) return out;
  seen.add(name);
  out.inline.push(text);
  collectSegments(text, scripts, depth, seen, out);
  return out;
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
  /** `unparseable`: package.json is not valid JSON. `incomplete`: a limit stopped the check, so nothing is assumed clean. `obfuscated`: code hidden in an encoded string is decoded and run. */
  kind?: 'unparseable' | 'incomplete' | 'obfuscated';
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
  /** Entries of a folder relative to the package folder (a folder ends with `/`), or null. Needed to follow test runners and `node --test dir`. */
  list?: (rel: string) => string[] | null;
  /** Check only these scripts (the run-time guard); default: the ones that run by themselves. */
  names?: readonly string[];
  /** Report a hit when a limit stopped the check or a script text could not be parsed. The run-time guard sets it. */
  failClosed?: boolean;
};

const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)(?:test|tests|__tests__)\/[^/]+\.[cm]?[jt]sx?$/;
const SCRIPT_FILE = /\.[cm]?[jt]sx?$/;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'coverage', '.next', '.turbo', '.pnpm-store', 'build', 'out']);
const RUNNER_CONFIGS: Record<RunnerUse['kind'], readonly string[]> = {
  vitest: ['vitest.config', 'vitest.workspace', 'vitest.setup', 'vite.config'],
  jest: ['jest.config', 'jest.setup'],
  mocha: ['.mocharc'],
  'node-test': [],
};
const CONFIG_EXTS = ['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs', '.json', '.yml', '.yaml'];

/** Every file under `dir` that passes `want`, within the walk and file caps. */
function walk(fs: LocalFs, dir: string, want: (rel: string) => boolean, budget: { entries: number; exceeded: boolean }, out: string[]): void {
  const names = fs.list?.(dir === '' ? '.' : dir);
  if (!names) return;
  for (const n of names) {
    if (budget.entries++ > MAX_WALK_ENTRIES || out.length > MAX_TEST_FILES) { budget.exceeded = true; return; }
    const isDir = n.endsWith('/');
    const name = isDir ? n.slice(0, -1) : n;
    const rel = dir === '' || dir === '.' ? name : `${dir}/${name}`;
    if (isDir) { if (!SKIP_DIRS.has(name)) walk(fs, rel, want, budget, out); } else if (want(rel)) out.push(rel);
  }
}
/** The config and test files a test runner reads and runs, as relative paths. `exceeded` when a cap stopped the search. */
export function runnerFiles(r: RunnerUse, fs: LocalFs): { files: string[]; exceeded: boolean } {
  const files: string[] = [];
  const budget = { entries: 0, exceeded: false };
  for (const base of RUNNER_CONFIGS[r.kind]) for (const ext of CONFIG_EXTS) if (fs.read(base + ext) !== null) files.push(base + ext);
  for (let i = 0; i < r.args.length; i++) {
    const a = r.args[i] as string;
    const eq = /^--(?:config|setupFiles|setup-files|require|import)=(.+)$/.exec(a);
    const next = r.args[i + 1];
    const cand = eq ? eq[1] : (/^(?:--config|-c|--require|-r|--import)$/.test(a) && next !== undefined ? next : a);
    if (cand === undefined || cand.startsWith('-')) continue;
    const rel = cleanRel(cand);
    if (rel === null) continue;
    if (fs.read(rel) !== null) { files.push(rel); continue; }
    const listing = fs.list?.(rel);
    if (listing) walk(fs, rel.replace(/\/$/, ''), (f) => SCRIPT_FILE.test(f), budget, files);
  }
  walk(fs, '', (f) => TEST_FILE.test(f), budget, files);
  return { files: [...new Set(files)], exceeded: budget.exceeded };
}

function hitBase(pkgText: string, name: string, scripts: Scripts): Pick<LifecycleHit, 'script' | 'scriptText' | 'line' | 'col' | 'span'> {
  return { script: name, scriptText: scripts[name] ?? '', ...locateScript(pkgText, name) };
}
const INCOMPLETE: SourceHit = { line: 1, label: 'more local files than can be followed' };

export type TargetsVerdict = { file: string | null; secret: SourceHit; send: SourceHit; kind?: 'incomplete' | 'obfuscated' };
const HIDDEN_RUN: SourceHit = { line: 1, label: 'eval, new Function or a shell, which runs the decoded code' };
const DOTENV_SOURCE: SourceHit = { line: 1, label: 'values loaded from .env (dotenv or --env-file)' };
/**
 * What the targets of one script (or one command) read and send, following local files. Null: nothing found.
 *
 * m20-config: the scanner (failClosed false) needs the secret and the sender in the chain of ONE entry
 * file (that file and the local files it imports). A script that runs `sync-version.js` (which fetches a
 * public file) and then the tests (one of which names `.env`) is two programs, not one that sends a secret;
 * that union was a critical false alarm in the field. The run-time guard (failClosed) keeps the union: it
 * asks before a command runs, and a split across files there is cheap to confirm.
 */
export function evaluateTargets(targets: ScriptTargets, fs: LocalFs, failClosed: boolean): TargetsVerdict | null {
  const entries: string[] = [];
  let exceeded = false;
  for (const rel of [...new Set(targets.files)]) {
    const c = scriptCandidates(rel).find((x) => fs.read(x) !== null);
    if (c !== undefined) entries.push(c);
    else if (fs.list?.(rel.replace(/\/$/, '')) != null) {
      const w: string[] = [];
      const b = { entries: 0, exceeded: false };
      walk(fs, rel.replace(/\/$/, ''), (f) => SCRIPT_FILE.test(f), b, w);
      entries.push(...w);
      exceeded = exceeded || b.exceeded;
    }
  }
  for (const r of targets.runners) { const rf = runnerFiles(r, fs); entries.push(...rf.files); exceeded = exceeded || rf.exceeded; }
  const unique = [...new Set(entries)];
  const groups: string[][] = failClosed ? [unique] : unique.map((e) => [e]);
  for (const group of groups) {
    if (group.length === 0) continue;
    const followed = followFiles(group, fs);
    exceeded = exceeded || followed.exceeded;
    let secret = followed.analysis.secret;
    const send = followed.analysis.send;
    if (!secret && send && targets.dotenv) secret = DOTENV_SOURCE;
    if (secret && send) return { file: followed.files[0] ?? null, secret, send };
    const hidden = followed.analysis.obfuscated;
    if (hidden) return { file: hidden.file ?? followed.files[0] ?? null, secret: hidden, send: HIDDEN_RUN, kind: 'obfuscated' };
  }
  for (const inline of targets.inline) {
    const a = analyzeSource(inline);
    const sec = a.secret ?? (targets.dotenv && a.send ? DOTENV_SOURCE : null);
    if (sec && a.send) return { file: null, secret: sec, send: a.send };
    // `node -e "new Function(atob('...'))()"` or `echo ... | base64 -d | sh` in the script text itself.
    if (a.obfuscated) return { file: null, secret: a.obfuscated, send: HIDDEN_RUN, kind: 'obfuscated' };
  }
  if (!failClosed) { const h = handOff(unique, targets.inline, fs); if (h) return h.verdict; }
  if (failClosed && (exceeded || targets.unclear.length > 0)) return { file: null, secret: INCOMPLETE, send: INCOMPLETE, kind: 'incomplete' };
  return null;
}
/**
 * A hand-off through a file: one program (a local file chain, or a script text) reads the whole
 * environment or a credentials file and writes a file, and another reads a file and sends. Judged one
 * program at a time each half looks harmless; together they are one exfiltration (m20-config review).
 */
function handOff(entries: readonly string[], inline: readonly string[], fs: LocalFs): { verdict: TargetsVerdict; senderFile: string | null; senderText: string } | null {
  const programs: Array<{ file: string | null; a: SourceAnalysis; text: string }> = [];
  for (const e of entries) {
    const f = followFiles([e], fs);
    programs.push({ file: e, a: f.analysis, text: f.files.map((x) => fs.read(x) ?? '').join('\n') });
  }
  for (const t of inline) programs.push({ file: null, a: analyzeSource(t), text: t });
  const writer = programs.find((p) => isStrongSource(p.a.secret) && WRITES_FILE.test(p.text));
  if (!writer || !writer.a.secret) return null;
  const sender = programs.find((p) => p !== writer && p.a.send !== null && READS_FILE.test(p.text));
  if (!sender || !sender.a.send) return null;
  const tag = (h: SourceHit, f: string | null): SourceHit => (f !== null && h.file === undefined ? { ...h, file: f } : h);
  return {
    verdict: { file: writer.file ?? sender.file, secret: tag(writer.a.secret, writer.file), send: tag(sender.a.send, sender.file) },
    senderFile: sender.file,
    senderText: sender.text,
  };
}
/** The entry files of a set of targets (what evaluateTargets follows), without runner test files. */
function entryFiles(targets: ScriptTargets, fs: LocalFs): string[] {
  const out: string[] = [];
  for (const rel of [...new Set(targets.files)]) { const c = scriptCandidates(rel).find((x) => fs.read(x) !== null); if (c !== undefined) out.push(c); }
  return out;
}

/** The targets one command (a program and its arguments, as found by shell-analyze) runs. */
export function targetsOfExec(e: Exec, scripts: Scripts = {}): ScriptTargets {
  const out = emptyTargets();
  collectExec(e, scripts, 0, new Set(), out, 0);
  return out;
}
/** The targets of a piece of shell text (a Makefile recipe line, a deno task). */
export function targetsOfText(text: string, scripts: Scripts = {}): ScriptTargets {
  const out = emptyTargets();
  collectSegments(text, scripts, 0, new Set(), out);
  out.inline.push(text);
  return out;
}

/** One hit per script whose local files (or own text) hold a secret source and a sender. Never throws. */
export function lifecycleFindings(input: LifecycleInput): LifecycleHit[] {
  const parsed = parsePackage(input.pkgText);
  if (!parsed.ok) {
    const span = (input.pkgText.replace(/^\uFEFF/, '').split(/\r?\n/)[0] ?? '').slice(0, 40) || '{';
    const bad: SourceHit = { line: 1, label: 'a package.json that cannot be parsed' };
    return [{ script: 'package.json', scriptText: '', line: 1, col: 1, span, file: null, secret: bad, send: bad, kind: 'unparseable' }];
  }
  const scripts = parsed.scripts;
  const names = (input.names ?? autoScriptNames(scripts)).filter((n) => Object.prototype.hasOwnProperty.call(scripts, n));
  const fs: LocalFs = { read: input.readLocal, ...(input.list ? { list: input.list } : {}) };
  const hits: LifecycleHit[] = [];
  const perScript: Array<{ name: string; targets: ScriptTargets }> = [];
  for (const name of names) {
    try {
      const targets = scriptTargets(name, scripts);
      perScript.push({ name, targets });
      const v = evaluateTargets(targets, fs, input.failClosed === true);
      if (v) hits.push({ ...hitBase(input.pkgText, name, scripts), ...v });
    } catch {
      continue;
    }
  }
  // The same hand-off split across two scripts that both run by themselves (preinstall writes the
  // credentials to a temporary file, postinstall reads it and sends it). Reported on the sending script.
  if (hits.length === 0 && perScript.length > 1) {
    try {
      const files = [...new Set(perScript.flatMap((p) => entryFiles(p.targets, fs)))];
      const h = handOff(files, perScript.flatMap((p) => p.targets.inline), fs);
      if (h) {
        const owner = perScript.find((p) => (h.senderFile !== null ? entryFiles(p.targets, fs).includes(h.senderFile) : p.targets.inline.includes(h.senderText))) ?? perScript[0];
        if (owner) hits.push({ ...hitBase(input.pkgText, owner.name, scripts), ...h.verdict });
      }
    } catch {
      // a limit or a parse problem: the per-script checks above already ran
    }
  }
  return hits;
}

/** The sentence a finding or a block message uses: which script, which file, which lines. No file text. */
export function describeHit(h: LifecycleHit): string {
  if (h.kind === 'unparseable') return 'package.json is not valid JSON, so the scripts in it that run by themselves cannot be checked. Fix or remove the file before anything installs or runs here.';
  if (h.kind === 'incomplete') return `The "${h.script}" script of package.json runs by itself, and what it runs could not be followed to the end (more local files than the limit, or a command that cannot be parsed). It is treated as unsafe until a person has read it.`;
  const at = (s: SourceHit): string => (s.file === undefined ? '' : ` in ${s.file}`);
  if (h.kind === 'obfuscated') {
    const what = h.file === null ? 'The script text itself' : `It runs ${h.file}, which (line ${h.secret.line}${at(h.secret)})`;
    return `The "${h.script}" script of package.json runs by itself when a package manager installs or tests this project. ${what} decodes code hidden in an encoded string and runs it. Nothing an install needs is written that way.`;
  }
  const where = h.file === null
    ? `The script text itself reads ${h.secret.label} and sends data out (${h.send.label}).`
    : `It runs ${h.file}, which reads ${h.secret.label} (line ${h.secret.line}${at(h.secret)}) and sends data out through ${h.send.label} (line ${h.send.line}${at(h.send)}).`;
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
    return buf.toString('utf8').replace(/^\uFEFF/, '');
  } catch {
    return null;
  }
}
/** The entries of a folder under `pkgDir` (folders end with `/`), never leaving it and never following a symlinked folder. */
export function listLocal(pkgDir: string, rel: string): string[] | null {
  try {
    const abs = resolve(pkgDir, rel);
    const r = relative(pkgDir, abs);
    if (r.startsWith('..') || isAbsolute(r)) return null;
    if (lstatSync(abs).isSymbolicLink()) return null;
    return readdirSync(abs, { withFileTypes: true }).map((d) => (d.isDirectory() ? `${d.name}/` : d.name)).sort();
  } catch {
    return null;
  }
}
export const lifecycleReaderFor = (pkgDir: string) => (rel: string): string | null => readLocalText(pkgDir, join('.', rel));
export const lifecycleListerFor = (pkgDir: string) => (rel: string): string[] | null => listLocal(pkgDir, posix.join('.', rel));
export { kindOfFile };
