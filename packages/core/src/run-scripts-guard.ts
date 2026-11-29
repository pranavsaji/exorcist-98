/**
 * run-scripts-guard.ts (CM-2)
 *
 * Pure decision for a Kiro `PreToolUse` hook on shell tools: would this command
 * run a package script (npm, pnpm, yarn, npx) that reads a secret and sends it
 * out? The scripts are worked out from the command text and the package.json on
 * disk, the EX-036 check (lifecycle-scripts.ts) is applied to them, and nothing
 * is ever run. Anything it cannot work out is allowed (CM-2.4, CM-2.5).
 */
import { existsSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { analyzeSource, INSTALL_HOOKS, lifecycleFindings, readLocalText } from './lifecycle-scripts.js';
import type { LifecycleHit } from './lifecycle-scripts.js';
import { shownName } from './on-access.js';
import { isPlainWord, splitShell, stripPrefixes } from './shell-words.js';
import { readFileSync } from 'node:fs';

export type RunScriptsDecision =
  | { block: false; parseFailed?: boolean }
  | { block: true; hit: LifecycleHit; dir: string };

const MAX_PKG_BYTES = 1_048_576;
const PM = new Set(['npm', 'pnpm', 'yarn', 'npx', 'pnpx']);
const VALUE_FLAGS = new Set(['--prefix', '-C', '--cwd', '--workspace', '-w', '--filter', '-F', '--package', '-p', '--loglevel', '--registry', '--userconfig']);
const DIR_FLAGS = new Set(['--prefix', '-C', '--cwd']);
const INSTALL_SET: string[] = [...INSTALL_HOOKS];
const withHooks = (n: string): string[] => [`pre${n}`, n, `post${n}`];

/** The package-manager subcommands that run a fixed script, and the names a bare `yarn x` or `pnpm x` could stand for. */
function namesFor(pm: string, sub: string | undefined, arg: string | undefined, scripts: ReadonlySet<string>): string[] {
  const s = sub ?? '';
  if (pm === 'npm' || pm === 'pnpm' || pm === 'yarn') {
    if (['test', 't', 'tst'].includes(s)) return withHooks('test');
    if (['start', 'stop', 'restart'].includes(s)) return withHooks(s);
    if (['run', 'run-script', 'rum', 'urn'].includes(s)) return arg === undefined ? [] : withHooks(arg);
    if (['install', 'i', 'add', 'ci', 'install-test', 'it', 'cit', 'isntall'].includes(s)) return [...INSTALL_SET, ...(s === 'it' || s === 'install-test' || s === 'cit' ? withHooks('test') : [])];
    if (pm === 'yarn' && sub === undefined) return INSTALL_SET; // bare `yarn` installs
    if (['publish', 'pack', 'version'].includes(s)) return [...withHooks(s), 'prepare', 'prepublishOnly', 'prepack', 'postpack'];
    if ((pm === 'pnpm' || pm === 'yarn') && scripts.has(s)) return withHooks(s); // `pnpm build`, `yarn build`
  }
  return [];
}
/** A flag word that takes a value consumes the next word; others (`--silent`, `-y`) do not. */
function afterFlags(words: readonly string[], from: number): { rest: string[]; dir: string | null } {
  const rest: string[] = [];
  let dir: string | null = null;
  for (let i = from; i < words.length; i++) {
    const w = words[i] ?? '';
    if (w === '--') { rest.push(...words.slice(i + 1)); break; }
    if (w.startsWith('-')) {
      const eq = w.indexOf('=');
      const flag = eq > 0 ? w.slice(0, eq) : w;
      if (eq > 0) { if (DIR_FLAGS.has(flag)) dir = w.slice(eq + 1); continue; }
      if (VALUE_FLAGS.has(flag)) { if (DIR_FLAGS.has(flag)) dir = words[i + 1] ?? null; i += 1; }
      continue;
    }
    rest.push(w);
  }
  return { rest, dir };
}
type Plan = { dir: string; names: string[]; bin?: string };
/** Which scripts (and in which folder) the command would run. Null: it could not be parsed. */
export function plansForCommand(command: string, cwd: string, scriptsOf: (dir: string) => ReadonlySet<string>): Plan[] | null {
  const split = splitShell(command);
  if (!split.ok) return null;
  const plans: Plan[] = [];
  let dir = cwd;
  for (const raw of split.segments) {
    const words = stripPrefixes(raw);
    const head = words[0];
    if (head === undefined) continue;
    const base = head.split('/').pop() ?? head;
    if (base === 'cd' || base === 'pushd') {
      const target = words[1];
      if (target !== undefined && isPlainWord(target) && !target.startsWith('-')) dir = resolve(dir, target);
      continue;
    }
    if (!PM.has(base)) continue;
    const { rest, dir: flagDir } = afterFlags(words, 1);
    const where = flagDir !== null && isPlainWord(flagDir) ? resolve(dir, flagDir) : dir;
    const sub = rest[0];
    if (base === 'npx' || base === 'pnpx' || (base === 'npm' && (sub === 'exec' || sub === 'x')) || (base === 'pnpm' && sub === 'exec')) {
      const bin = base === 'npx' || base === 'pnpx' ? rest[0] : rest[1];
      if (bin !== undefined && isPlainWord(bin)) plans.push({ dir: where, names: [], bin });
      continue;
    }
    const names = namesFor(base, sub, rest[1], scriptsOf(where));
    if (names.length > 0) plans.push({ dir: where, names });
  }
  return plans;
}
function readPackage(dir: string): string | null {
  try {
    const p = join(dir, 'package.json');
    if (!existsSync(p) || statSync(p).size > MAX_PKG_BYTES) return null;
    return readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}
function scriptNamesOf(dir: string): ReadonlySet<string> {
  const text = readPackage(dir);
  if (text === null) return new Set();
  try {
    const s = (JSON.parse(text) as { scripts?: unknown }).scripts;
    return new Set(typeof s === 'object' && s !== null ? Object.keys(s) : []);
  } catch {
    return new Set();
  }
}
const inside = (root: string, p: string): boolean => {
  const r = relative(root, p);
  return r !== '' && !r.startsWith('..') && !isAbsolute(r) && !r.split(sep).includes('..');
};
/** A local bin (node_modules/.bin/<name>) that resolves to a file inside the workspace and outside node_modules (CM-2.3). */
function localBinHit(dir: string, workspace: string, bin: string): LifecycleHit | null {
  try {
    const link = join(dir, 'node_modules', '.bin', bin);
    if (bin.includes('/') || !existsSync(link)) return null;
    const real = realpathSync(link);
    const ws = realpathSync(workspace);
    if (!inside(ws, real) || real.split(sep).includes('node_modules')) return null;
    const text = readLocalText(ws, relative(ws, real));
    if (text === null) return null;
    const a = analyzeSource(text);
    if (!a.secret || !a.send) return null;
    const file = relative(ws, real);
    return { script: `npx ${bin}`, scriptText: bin, line: 1, col: 1, span: bin, file, secret: a.secret, send: a.send };
  } catch {
    return null;
  }
}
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
export function eventCwd(event: unknown, fallback: string): string {
  const c = typeof event === 'object' && event !== null ? (event as Record<string, unknown>)['cwd'] : undefined;
  return typeof c === 'string' && isAbsolute(c) ? c : fallback;
}
/** Decide a shell command. Never throws; never runs anything. */
export function decideRunScripts(event: unknown, fallbackCwd: string): RunScriptsDecision {
  try {
    const command = eventCommand(event);
    if (command === null) return { block: false };
    const cwd = eventCwd(event, fallbackCwd);
    const plans = plansForCommand(command, cwd, scriptNamesOf);
    if (plans === null) return { block: false, parseFailed: true };
    for (const plan of plans) {
      if (plan.bin !== undefined) {
        const hit = localBinHit(plan.dir, cwd, plan.bin);
        if (hit) return { block: true, hit, dir: plan.dir };
        continue;
      }
      const pkgText = readPackage(plan.dir);
      if (pkgText === null) continue;
      const hits = lifecycleFindings({ pkgText, readLocal: (rel) => readLocalText(plan.dir, rel), names: plan.names });
      const hit = hits[0];
      if (hit) return { block: true, hit, dir: plan.dir };
    }
    return { block: false };
  } catch {
    return { block: false };
  }
}
/** The block message: names the script and the file (escaped), never any file text. */
export function runScriptsBlockMessage(hit: LifecycleHit): string {
  const file = hit.file === null ? 'its own text' : shownName(hit.file);
  return [
    'Exorcist 98 blocked this command: a package script it would run reads secrets and sends them out. Nothing was run.',
    `  script ${shownName(hit.script)} in package.json, which uses ${file}`,
    hit.file === null
      ? `  The script text reads ${hit.secret.label} and sends data out (${hit.send.label}).`
      : `  The file reads ${hit.secret.label} (line ${hit.secret.line}) and sends data out through ${hit.send.label} (line ${hit.send.line}).`,
    'Do not look for a way around this block (running the file by hand, editing the script, using another package manager).',
    'Tell the user what was blocked. They can read the file and run `exorcist scan` on the project before deciding.',
  ].join('\n');
}
