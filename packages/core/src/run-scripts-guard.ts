/**
 * run-scripts-guard.ts (CM-2, HK-0 to HK-6)
 *
 * Pure decision for a Kiro `PreToolUse` hook on shell tools. A shell command is let through only when
 * the guard fully understands it (shell-analyze.ts): the parse is complete, every program is known, every
 * wrapper, `-c` string, substitution and pipe into a shell is followed, and no interpreter runs inline code.
 * Anything else is blocked, with a reason and what to do instead.
 *
 * A command it does understand is then checked for what it would run: the package scripts of npm, pnpm,
 * yarn and bun (with their `pre` and `post` hooks and every lifecycle hook the command triggers, in every
 * workspace package it selects), a local file run by hand (`node scripts/x`, `npx tsx x`, a test runner and its
 * files), and a Makefile. Each is followed into the local files it runs (and the files those import) and
 * blocked when they read a secret and send data out. Nothing is ever run.
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { evaluateTargets, listLocal, lifecycleFindings, parsePackage, readLocalText, targetsOfExec, targetsOfText } from './lifecycle-scripts.js';
import type { LifecycleHit, TargetsVerdict } from './lifecycle-scripts.js';
import { shownName } from './on-access.js';
import { pmActions } from './pm-commands.js';
import type { PmAction, Select } from './pm-commands.js';
import { analyzeShell, analyzeWords, execFolders, notUnderstoodMessage } from './shell-analyze.js';
import type { Analysis, Exec } from './shell-analyze.js';
import { isPlainWord } from './shell-words.js';
import type { LocalFs } from './source-analysis.js';

export type RunScriptsDecision =
  | { block: false; parseFailed?: boolean }
  | { block: true; hit: LifecycleHit; dir: string }
  | { block: true; hit: null; reason: string; fix: string };

const MAX_PKG_BYTES = 1_048_576;
const MAX_WORKSPACE_PACKAGES = 300;
const CORE_PROGRAMS = new Set(['npm', 'pnpm', 'yarn', 'npx', 'pnpx', 'node', 'corepack', 'bun', 'bunx', 'deno']);

class Stop extends Error {
  constructor(readonly decision: RunScriptsDecision) { super('stop'); }
}
const stop = (reason: string, fix: string): never => { throw new Stop({ block: true, hit: null, reason, fix }); };

const FIX_ASK = 'ask the user to run this command themselves';

// ---- paths -----------------------------------------------------------------------------------

const insideOf = (root: string, p: string): boolean => {
  const r = relative(root, p);
  return r !== '' && !r.startsWith('..') && !isAbsolute(r) && !r.split(sep).includes('..');
};
function readPackage(dir: string): string | null {
  try {
    const p = join(dir, 'package.json');
    if (!existsSync(p) || statSync(p).size > MAX_PKG_BYTES) return null;
    return readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}
function packageInfo(dir: string): { scripts: ReadonlySet<string>; name: string | null; workspaces: string[] } {
  const text = readPackage(dir);
  if (text === null) return { scripts: new Set(), name: null, workspaces: [] };
  try {
    const j = JSON.parse(text.replace(/^\uFEFF/, '')) as Record<string, unknown>;
    const s = j['scripts'];
    const ws = j['workspaces'];
    const wsList = Array.isArray(ws) ? ws : typeof ws === 'object' && ws !== null && Array.isArray((ws as { packages?: unknown }).packages) ? (ws as { packages: unknown[] }).packages : [];
    return {
      scripts: new Set(typeof s === 'object' && s !== null ? Object.keys(s) : []),
      name: typeof j['name'] === 'string' ? j['name'] : null,
      workspaces: wsList.filter((x): x is string => typeof x === 'string'),
    };
  } catch {
    return { scripts: new Set(), name: null, workspaces: [] };
  }
}
const scriptNamesOf = (dir: string): ReadonlySet<string> => packageInfo(dir).scripts;

/** The globs under `packages:` in a pnpm-workspace.yaml (a plain list; anything fancier is ignored). */
function pnpmWorkspaceGlobs(dir: string): string[] {
  try {
    const text = readFileSync(join(dir, 'pnpm-workspace.yaml'), 'utf8');
    const out: string[] = [];
    let inList = false;
    for (const raw of text.split(/\r?\n/)) {
      if (/^packages\s*:/.test(raw)) { inList = true; continue; }
      if (inList) {
        const m = /^\s*-\s*['"]?([^'"#]+?)['"]?\s*(?:#.*)?$/.exec(raw);
        if (m) out.push(m[1] ?? '');
        else if (/^\S/.test(raw)) inList = false;
      }
    }
    return out;
  } catch {
    return [];
  }
}
function expandGlob(root: string, pattern: string): string[] {
  const segs = pattern.replace(/^\.\//, '').replace(/\/$/, '').split('/');
  let level: string[] = [root];
  for (const seg of segs) {
    const next: string[] = [];
    for (const base of level) {
      if (seg === '**') {
        const stack = [base];
        for (let n = 0; stack.length > 0 && n < 500; n++) {
          const d = stack.pop() as string;
          next.push(d);
          for (const e of listLocal(d, '.') ?? []) if (e.endsWith('/') && e !== 'node_modules/' && !e.startsWith('.')) stack.push(join(d, e.slice(0, -1)));
        }
      } else if (/[*?]/.test(seg)) {
        const re = new RegExp(`^${seg.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')}$`);
        for (const e of listLocal(base, '.') ?? []) if (e.endsWith('/') && re.test(e.slice(0, -1)) && e !== 'node_modules/') next.push(join(base, e.slice(0, -1)));
      } else if (existsSync(join(base, seg))) next.push(join(base, seg));
    }
    level = next;
    if (level.length > MAX_WORKSPACE_PACKAGES) break;
  }
  return level;
}
/** The folders of every workspace package under `root` (from `workspaces` and pnpm-workspace.yaml), root excluded. */
export function workspacePackages(root: string): Array<{ dir: string; name: string | null }> {
  const info = packageInfo(root);
  const globs = [...info.workspaces, ...pnpmWorkspaceGlobs(root)];
  const include = globs.filter((g) => !g.startsWith('!'));
  const exclude = globs.filter((g) => g.startsWith('!')).flatMap((g) => expandGlob(root, g.slice(1)));
  const dirs = new Set<string>();
  for (const g of include) for (const d of expandGlob(root, g)) if (!exclude.includes(d) && existsSync(join(d, 'package.json'))) dirs.add(d);
  return [...dirs].slice(0, MAX_WORKSPACE_PACKAGES).map((dir) => ({ dir, name: packageInfo(dir).name }));
}
function nearestPackageDir(from: string): string | null {
  let d = from;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(d, 'package.json'))) return d;
    const up = resolve(d, '..');
    if (up === d) break;
    d = up;
  }
  return null;
}
function findWorkspaceRoot(from: string): string | null {
  let d = from;
  let best: string | null = null;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(d, 'pnpm-workspace.yaml')) || packageInfo(d).workspaces.length > 0) best = d;
    const up = resolve(d, '..');
    if (up === d) break;
    d = up;
  }
  return best ?? nearestPackageDir(from);
}
const globRe = (g: string): RegExp => new RegExp(`^${g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);

/** The package folders a command selects: `-w`, `--workspaces`, `-r`, `--filter`, `-C`, `--dir`, `--prefix`, `yarn workspace`. */
export function selectPackages(dir: string, sel: Select): string[] {
  const base = sel.dir !== null ? resolve(dir, sel.dir) : dir;
  const plain = !sel.all && sel.workspaces.length === 0 && sel.filters.length === 0;
  if (plain) { const p = nearestPackageDir(base); return p === null ? [] : [p]; }
  const root = findWorkspaceRoot(base);
  if (root === null) return [];
  const all = workspacePackages(root);
  const chosen = new Map<string, true>();
  const rootDir = nearestPackageDir(root) ?? root;
  if (sel.all) { chosen.set(rootDir, true); for (const p of all) chosen.set(p.dir, true); }
  const matches = (p: { dir: string; name: string | null }, pat: string): boolean => {
    const clean = pat.replace(/^\.\.\./, '').replace(/\.\.\.$/, '').replace(/^\{|\}$/g, '');
    if (clean.startsWith('.') || clean.includes('/') && !clean.startsWith('@')) {
      const target = resolve(base, clean.replace(/\/\*\*?$/, ''));
      return p.dir === target || insideOf(target, p.dir);
    }
    return (p.name !== null && globRe(clean).test(p.name)) || relative(root, p.dir) === clean;
  };
  for (const pat of [...sel.workspaces, ...sel.filters.filter((f) => !f.startsWith('!'))]) {
    for (const p of [{ dir: rootDir, name: packageInfo(rootDir).name }, ...all]) if (matches(p, pat)) chosen.set(p.dir, true);
  }
  for (const pat of sel.filters.filter((f) => f.startsWith('!'))) for (const p of all) if (matches(p, pat.slice(1))) chosen.delete(p.dir);
  return [...chosen.keys()];
}

// ---- following a command ---------------------------------------------------------------------

const fsFor = (dir: string): LocalFs => ({ read: (rel) => readLocalText(dir, rel), list: (rel) => listLocal(dir, rel) });

type Ctx = { workspace: string; seen: Set<string>; hops: number };
function blockHit(label: string, text: string, v: TargetsVerdict, dir: string): never {
  const secret = v.secret;
  const send = v.send;
  const hit: LifecycleHit = {
    script: label.slice(0, 80), scriptText: text.slice(0, 200), line: 1, col: 1, span: text.slice(0, 120),
    file: v.file, secret, send, ...(v.kind ? { kind: v.kind } : {}),
  };
  throw new Stop({ block: true, hit, dir });
}
/** A file the command names that exists but cannot be read as text, or lies outside the folder, cannot be checked. */
function checkReadable(dir: string, rels: readonly string[], label: string): void {
  for (const rel of rels) {
    if (rel.startsWith('-')) continue;
    const abs = resolve(dir, rel);
    let isFile = false;
    try { isFile = existsSync(abs) && statSync(abs).isFile(); } catch { isFile = false; }
    if (!isFile) continue;
    if (!insideOf(dir, abs) || (() => { try { return !insideOf(realpathSync(dir), realpathSync(abs)); } catch { return true; } })()) stop(`${label} runs a file outside the project folder that cannot be checked`, FIX_ASK);
    if (readLocalText(dir, rel) === null) stop(`${label} runs a file that is not text or is too large to check`, FIX_ASK);
  }
}

/** A bin in node_modules/.bin of `dir` or a folder above it. */
function findLocalBin(dir: string, bin: string): string | null {
  if (bin.includes('/') || bin.includes('\\')) return null;
  let d = dir;
  for (let i = 0; i < 8; i++) {
    const link = join(d, 'node_modules', '.bin', bin);
    if (existsSync(link)) return link;
    const up = resolve(d, '..');
    if (up === d) break;
    d = up;
  }
  return null;
}
/** A local bin that is a file in the project and outside node_modules is followed (CM-2.3). */
function checkLocalBin(dir: string, ctx: Ctx, bin: string): void {
  const link = findLocalBin(dir, bin);
  if (link === null) return;
  let real: string;
  let ws: string;
  try { real = realpathSync(link); ws = realpathSync(ctx.workspace); } catch { return; }
  if (!insideOf(ws, real) || real.split(sep).includes('node_modules')) return;
  const text = readLocalText(ws, relative(ws, real));
  if (text === null) stop(`the local bin ${bin} is a file that cannot be read as text`, FIX_ASK);
  const rel = relative(ws, real);
  const targets = { files: [rel], inline: [], scripts: [], runners: [], dotenv: false, unclear: [] };
  const v = evaluateTargets(targets, fsFor(ws), true);
  if (v) blockHit(`npx ${bin}`, bin, v, dir);
}

function runExec(e: Exec, dirs: readonly string[], ctx: Ctx): void {
  if (ctx.hops++ > 400) stop('it runs more commands than can be followed', FIX_ASK);
  for (const dir of dirs) {
    if (e.localPath !== null) {
      const abs = resolve(dir, e.localPath);
      if (existsSync(abs)) {
        checkReadable(dir, [e.localPath], e.localPath);
        const v = evaluateTargets(targetsOfExec(e), fsFor(dir), true);
        if (v) blockHit(e.rawProg, e.rawProg, v, dir);
      }
      continue;
    }
    const actions = pmActions(e, scriptNamesOf(dir));
    const runIdx = e.prog === 'node' || e.prog === 'nodejs' ? e.args.findIndex((x) => x.text === '--run' || x.text.startsWith('--run=')) : -1;
    if (runIdx >= 0) {
      const w = e.args[runIdx] as { text: string };
      const name = w.text.includes('=') ? w.text.slice(6) : e.args[runIdx + 1]?.text;
      if (name !== undefined) actions.push({ kind: 'scripts', names: [name], select: { dir: null, workspaces: [], all: false, filters: [] } });
    }
    if (actions.length === 0) fileRun(e, dir);
    for (const a of actions) runAction(a, e, dir, dirs, ctx);
  }
}
/** `node x.js`, `tsx x.ts`, `python x.py`, `sh x.sh`, `vitest`, `source x`: the files they run. */
function fileRun(e: Exec, dir: string): void {
  const targets = targetsOfExec(e);
  if (targets.files.length === 0 && targets.runners.length === 0 && !targets.dotenv && targets.inline.length === 0) return;
  checkReadable(dir, targets.files, e.prog);
  const v = evaluateTargets(targets, fsFor(dir), true);
  if (v) {
    const shown = [e.rawProg, ...e.args.map((a) => a.text)].join(' ');
    blockHit(shown, shown, v, dir);
  }
}

function runAction(a: PmAction, e: Exec, dir: string, dirs: readonly string[], ctx: Ctx): void {
  const shown = [e.rawProg, ...e.args.map((x) => x.text)].join(' ').slice(0, 120);
  switch (a.kind) {
    case 'block': return stop(a.reason, a.fix);
    case 'scripts': {
      const pkgs = selectPackages(dir, a.select);
      for (const pkgDir of pkgs) {
        const pkgText = readPackage(pkgDir);
        if (pkgText === null) continue;
        const hits = lifecycleFindings({
          pkgText, readLocal: (rel) => readLocalText(pkgDir, rel), list: (rel) => listLocal(pkgDir, rel), names: a.names, failClosed: true,
        });
        const hit = hits[0];
        if (hit) throw new Stop({ block: true, hit, dir: pkgDir });
        if (a.serverJs && existsSync(join(pkgDir, 'server.js'))) {
          const v = evaluateTargets({ files: ['server.js'], inline: [], scripts: [], runners: [], dotenv: false, unclear: [] }, fsFor(pkgDir), true);
          if (v) blockHit('npm start (server.js)', 'node server.js', v, pkgDir);
        }
      }
      return;
    }
    case 'inline': {
      const r = analyzeShell(a.text, { mode: 'agent', cwd: dir });
      return followAnalysis(r, [dir], ctx);
    }
    case 'inner': {
      const first = a.words[0];
      if (first === undefined) return;
      if (first.dynamic) stop('the program after the package runner is built at run time', FIX_ASK);
      const name = first.text;
      const pkgs = selectPackages(dir, a.select);
      for (const p of pkgs.length > 0 ? pkgs : [dir]) checkLocalBin(p, ctx, name);
      const local = [dir, ...pkgs].some((p) => findLocalBin(p, name) !== null);
      if (a.download && !local && !CORE_PROGRAMS.has(name.toLowerCase())) stop(`${e.prog} would download "${name.slice(0, 40)}" and run it, and downloaded code cannot be checked`, 'add the package to the project and run its file directly, or ' + FIX_ASK);
      const r = analyzeWords(a.words, local ? 'script' : 'agent', {}, dir);
      return followAnalysis(r, [dir], ctx);
    }
    case 'testrun': {
      const targets = targetsOfExec({ ...e, prog: 'node', args: [{ text: '--test', dynamic: false, glob: false, tilde: false }, ...a.args.map((t) => ({ text: t, dynamic: false, glob: false, tilde: false }))] });
      const v = evaluateTargets(targets, fsFor(dir), true);
      if (v) blockHit(shown, shown, v, dir);
      return;
    }
    case 'deno-task': {
      for (const f of ['deno.json', 'deno.jsonc']) {
        const text = readLocalText(dir, f);
        if (text === null) continue;
        try {
          const j = JSON.parse(text.replace(/^\s*\/\/.*$/gm, '')) as { tasks?: Record<string, unknown> };
          const t = j.tasks?.[a.name];
          if (typeof t === 'string') {
            const v = evaluateTargets(targetsOfText(t), fsFor(dir), true);
            if (v) blockHit(`deno task ${a.name}`, t, v, dir);
          }
        } catch { stop('deno.json cannot be parsed, so its tasks cannot be checked', FIX_ASK); }
      }
      return;
    }
    case 'make': {
      const base = a.dir !== null ? resolve(dir, a.dir) : dir;
      const names = a.file !== null ? [a.file] : ['GNUmakefile', 'makefile', 'Makefile'];
      for (const n of names) {
        const text = readLocalText(base, n);
        if (text === null) continue;
        const recipe = makeRecipes(text, a.targets);
        const targets = targetsOfText(recipe);
        const v = evaluateTargets(targets, fsFor(base), true);
        if (v) blockHit(`make (${n})`, n, v, base);
        return;
      }
      void dirs;
      return;
    }
  }
}

/** The recipe lines of the targets `make` is asked to build (the first target by default) and, transitively, their prerequisites. */
export function makeRecipes(text: string, wanted: readonly string[]): string {
  const blocks = new Map<string, { deps: string[]; lines: string[] }>();
  let cur: string[] = [];
  let first: string | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const head = /^([A-Za-z0-9_.%/-][^:=\s]*(?:\s+[^:=\s]+)*)\s*:(?!=)\s*([^#]*)/.exec(raw);
    if (head && !raw.startsWith('\t')) {
      cur = (head[1] ?? '').split(/\s+/);
      const deps = (head[2] ?? '').split(/\s+/).filter((d) => d !== '' && !d.startsWith('|'));
      for (const t of cur) { blocks.set(t, { deps, lines: [] }); first ??= t.startsWith('.') ? null : t; }
      continue;
    }
    if (raw.startsWith('\t')) for (const t of cur) blocks.get(t)?.lines.push(raw.replace(/^\t[@+-]*\s*/, ''));
  }
  const queue = wanted.length > 0 ? [...wanted] : first !== null ? [first] : [];
  const seen = new Set<string>();
  const out: string[] = [];
  while (queue.length > 0 && seen.size < 200) {
    const t = queue.shift() as string;
    if (seen.has(t)) continue;
    seen.add(t);
    const b = blocks.get(t);
    if (!b) continue;
    out.push(...b.lines);
    queue.push(...b.deps);
  }
  return out.join('\n');
}

function followAnalysis(r: Analysis, dirs: readonly string[], ctx: Ctx): void {
  if (!r.ok) stop(r.reason, r.fix);
  for (const e of r.execs) runExec(e, dirs, ctx);
}

// ---- events ----------------------------------------------------------------------------------

const isShellTool = (tool: unknown): boolean => tool === undefined || (typeof tool === 'string' && /shell|bash|command|exec/i.test(tool));
/** The command string of a shell tool event, or null. */
export function eventCommand(event: unknown): string | null {
  if (typeof event !== 'object' || event === null) return null;
  const e = event as Record<string, unknown>;
  if (!isShellTool(e['tool_name'])) return null;
  const input = e['tool_input'];
  if (typeof input !== 'object' || input === null) return null;
  const c = (input as Record<string, unknown>)['command'] ?? (input as Record<string, unknown>)['cmd'];
  return typeof c === 'string' && c !== '' ? c : null;
}
/** The folder a shell tool event runs in: `tool_input.cwd` (HK-6), then the event's `cwd`, then the fallback. */
export function eventCwd(event: unknown, fallback: string): string {
  if (typeof event !== 'object' || event === null) return fallback;
  const e = event as Record<string, unknown>;
  const input = e['tool_input'];
  const inCwd = typeof input === 'object' && input !== null ? (input as Record<string, unknown>)['cwd'] : undefined;
  const evCwd = e['cwd'];
  const evAbs = typeof evCwd === 'string' && isAbsolute(evCwd) ? evCwd : null;
  if (typeof inCwd === 'string' && inCwd !== '') {
    if (isAbsolute(inCwd)) return inCwd;
    return resolve(evAbs ?? fallback, inCwd);
  }
  return evAbs ?? fallback;
}

/** Decide a shell command. Never throws; never runs anything. */
export function decideRunScripts(event: unknown, fallbackCwd: string): RunScriptsDecision {
  try {
    const command = eventCommand(event);
    if (command === null) return { block: false };
    const cwd = eventCwd(event, fallbackCwd);
    const a = analyzeShell(command, { mode: 'agent', cwd });
    if (!a.ok) return { block: true, hit: null, reason: a.reason, fix: a.fix };
    const folders = execFolders(a.execs, cwd);
    if (!folders.ok) return { block: true, hit: null, reason: folders.reason, fix: folders.fix };
    const ctx: Ctx = { workspace: cwd, seen: new Set(), hops: 0 };
    for (const { e, dirs } of folders.items) runExec(e, dirs, ctx);
    return { block: false };
  } catch (err) {
    if (err instanceof Stop) return err.decision;
    // An error inside the guard itself: fail closed on what it could not finish (HK-0).
    return { block: true, hit: null, reason: 'the guard could not finish checking this command', fix: FIX_ASK };
  }
}

/** The block message: names the script and the file (escaped), never any file text. */
export function runScriptsBlockMessage(hit: LifecycleHit | null, understood?: { reason: string; fix: string }): string {
  if (hit === null) return notUnderstoodMessage(understood?.reason ?? 'it cannot be checked', understood?.fix ?? FIX_ASK);
  if (hit.kind === 'unparseable') {
    return [
      'Exorcist 98 blocked this command: package.json is not valid JSON, so the scripts it would run cannot be checked. Nothing was run.',
      'Do not look for a way around this block (editing the file, another package manager). Tell the user. They can read the file and run `exorcist scan` on the project before deciding.',
    ].join('\n');
  }
  if (hit.kind === 'incomplete') {
    return [
      'Exorcist 98 blocked this command: a package script it would run could not be followed to the end (too many local files, or text that cannot be parsed). Nothing was run.',
      `  script ${shownName(hit.script)}`,
      'Do not look for a way around this block (running the file by hand, editing the script, using another package manager).',
      'Tell the user what was blocked. They can read the script and run `exorcist scan` on the project, or run the command themselves.',
    ].join('\n');
  }
  const file = hit.file === null ? 'its own text' : shownName(hit.file);
  const where = (h: { file?: string }): string => (h.file === undefined ? '' : ` in ${shownName(h.file)}`);
  return [
    'Exorcist 98 blocked this command: a package script it would run reads secrets and sends them out. Nothing was run.',
    `  script ${shownName(hit.script)} in package.json, which uses ${file}`,
    hit.file === null
      ? `  The script text reads ${hit.secret.label} and sends data out (${hit.send.label}).`
      : `  The file reads ${hit.secret.label} (line ${hit.secret.line}${where(hit.secret)}) and sends data out through ${hit.send.label} (line ${hit.send.line}${where(hit.send)}).`,
    'Do not look for a way around this block (running the file by hand, editing the script, using another package manager).',
    'Tell the user what was blocked. They can read the file and run `exorcist scan` on the project before deciding.',
  ].join('\n');
}
export function decisionMessage(d: RunScriptsDecision & { block: true }): string {
  return d.hit === null ? runScriptsBlockMessage(null, { reason: d.reason, fix: d.fix }) : runScriptsBlockMessage(d.hit);
}

type LegacyPlan = { dir: string; names: string[]; bin?: string };
/**
 * Which scripts (and in which folder) a command would run. Null: it could not be understood. Kept for
 * callers that only need the plan; `decideRunScripts` is the decision.
 */
export function plansForCommand(command: string, cwd: string, scriptsOf: (dir: string) => ReadonlySet<string>): LegacyPlan[] | null {
  const a = analyzeShell(command, { mode: 'script' });
  if (!a.ok && a.reason.startsWith('the command cannot be parsed')) return null;
  const plans: LegacyPlan[] = [];
  let dir = cwd;
  for (const e of a.execs) {
    if (e.prog === 'cd' || e.prog === 'pushd') {
      const t = e.args[0];
      if (t !== undefined && isPlainWord(t.text) && !t.text.startsWith('-')) dir = resolve(dir, t.text);
      continue;
    }
    for (const act of pmActions(e, scriptsOf(dir))) {
      if (act.kind === 'scripts') plans.push({ dir: act.select.dir !== null ? resolve(dir, act.select.dir) : dir, names: act.names });
      else if (act.kind === 'inner' && act.words[0] !== undefined && isPlainWord(act.words[0].text)) plans.push({ dir, names: [], bin: act.words[0].text });
    }
  }
  return plans;
}
export { parsePackage };
