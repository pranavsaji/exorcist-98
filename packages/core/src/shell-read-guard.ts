/**
 * shell-read-guard.ts (CM-3, HK-0, HK-7)
 *
 * The on-access hook only matches Kiro's read tools. In the m15 runs the agent
 * read every file with a shell command (`cat README.md`), so it never ran. This
 * module finds the files a shell command reads and hands them to `decideRead`,
 * the same decision the read hook uses, so there is one scanner path.
 *
 * Readers: cat and the other viewers, `sed`, `awk`, `grep`/`rg`/`ag`/`ack` (also recursive, which scan the
 * folder), `jq`, `diff`, `base64`, `xxd`, `dd if=`, `cp`/`mv`/`ln` (the source), `vim -es`, `git show` /
 * `cat-file` / `grep` / `blame`, an interpreter's script, and `< file` on any command. Globs with
 * brackets, braces and `**` are expanded by listing folders in-process.
 *
 * Fail closed (HK-0): a command the guard does not fully understand, a reader whose file name is built at
 * run time (`$VAR`, `$(...)`, `xargs`, `find -exec`), or a command that names too many files is blocked,
 * not partly scanned. The command is never run. A file outside the workspace is not scanned.
 */
import { readdirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { expandGlob, isDirectory, MAX_RECURSIVE_FILES, MAX_TARGETS, walkFiles } from './fs-expand.js';
import { decideRead } from './on-access.js';
import type { DecideReadOptions, OnAccessDecision } from './on-access.js';
import { eventCommand, eventCwd } from './run-scripts-guard.js';
import { analyzeShell, execFolders, FIX_READ_TOOL, notUnderstoodMessage } from './shell-analyze.js';
import type { Exec, SWord } from './shell-analyze.js';
import { isPlainWord, splitShell, stripPrefixes } from './shell-words.js';
import type { VirusDefinition } from './definitions/schema.js';
import { commandTouchesUserKeyDir } from './user-dir-event.js';
import { USER_KEY_BLOCK } from './user-dir-guard.js';

/** Most files one command may name; past it the command is blocked, never partly scanned (PO-18). */
export { MAX_TARGETS, MAX_RECURSIVE_FILES, expandGlob };
/** Most bytes the files of one command may add up to; past it the command is blocked (PO-18). */
export const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
/** Flags that take a value, per program: the value is not a file. */
const VALUE_FLAGS: Record<string, ReadonlySet<string>> = {
  cat: new Set(),
  head: new Set(['-n', '-c', '--lines', '--bytes']),
  tail: new Set(['-n', '-c', '--lines', '--bytes', '-s', '--sleep-interval']),
  less: new Set(['-b', '-h', '-j', '-p', '-P', '-t', '-T', '-x', '-y', '-z']),
  more: new Set(['-n', '-p']),
  bat: new Set(['-l', '--language', '-r', '--line-range', '--theme', '--style', '--tabs', '--wrap']),
  batcat: new Set(['-l', '--language', '-r', '--line-range', '--theme', '--style', '--tabs', '--wrap']),
  nl: new Set(['-b', '-d', '-f', '-h', '-i', '-l', '-n', '-s', '-v', '-w']),
  sed: new Set(['-e', '-l', '-E', '-s', '--expression']),
  awk: new Set(['-F', '-v', '-e', '--source']),
  gawk: new Set(['-F', '-v', '-e', '--source']),
  mawk: new Set(['-F', '-v']),
  grep: new Set(['-e', '-m', '-A', '-B', '-C', '--include', '--exclude', '--exclude-dir', '--regexp', '--max-count', '--label', '--color', '-d', '-D']),
  cut: new Set(['-b', '-c', '-f', '-d', '--bytes', '--characters', '--fields', '--delimiter']),
  sort: new Set(['-k', '-t', '-S', '-T', '--key', '--field-separator', '-o', '--output']),
  uniq: new Set(['-f', '-s', '-w']),
  fold: new Set(['-w']),
  column: new Set(['-s', '-c', '-o']),
  od: new Set(['-A', '-j', '-N', '-t', '-w']),
  xxd: new Set(['-c', '-g', '-l', '-s', '-o']),
  strings: new Set(['-n', '-t', '-e']),
  hexdump: new Set(['-n', '-s', '-e', '-f']),
  base64: new Set(['-w', '--wrap']),
  iconv: new Set(['-f', '-t', '-o']),
  jq: new Set(['--indent', '--arg', '--argjson']),
  yq: new Set(['-p', '-o', '-I']),
  diff: new Set(['-U', '-C', '-x', '-I', '-L', '--label', '-W', '-F']),
  rg: new Set(['-e', '-g', '-t', '-T', '-A', '-B', '-C', '-m', '-j', '--glob', '--type', '--max-count', '--max-depth', '-d', '--color', '--sort', '--sortr']),
  ag: new Set(['-A', '-B', '-C', '-G', '-g', '-m', '--depth', '--ignore', '-p']),
  ack: new Set(['-A', '-B', '-C', '-m', '--type', '-g', '--ignore-dir']),
  paste: new Set(['-d']),
  tac: new Set(['-s']),
  rev: new Set(),
};
VALUE_FLAGS['egrep'] = VALUE_FLAGS['grep'] ?? new Set();
VALUE_FLAGS['fgrep'] = VALUE_FLAGS['grep'] ?? new Set();
VALUE_FLAGS['gsed'] = VALUE_FLAGS['sed'] ?? new Set();
const FILE_PROGRAMS = new Set(['cat', 'head', 'tail', 'less', 'more', 'bat', 'batcat', 'nl', 'sed', 'awk', 'gawk', 'grep']);
/** Programs whose first plain word is a script or pattern, not a file, unless a flag already gave it. */
const FIRST_IS_PROGRAM = new Set(['sed', 'awk', 'gawk', 'grep', 'egrep', 'fgrep']);
/** Flags that supply the program or pattern themselves. */
const GIVES_PROGRAM = new Set(['-e', '-f', '--expression', '--file', '--regexp', '--source']);

/** Every program that reads the files named in its arguments, or that can. */
const READERS = new Set([
  'cat', 'tac', 'nl', 'head', 'tail', 'less', 'more', 'bat', 'batcat', 'rev', 'cut', 'sort', 'uniq', 'paste', 'fold', 'column', 'diff', 'diff3', 'sdiff', 'cmp', 'comm', 'join', 'expand', 'unexpand',
  'od', 'xxd', 'strings', 'hexdump', 'base64', 'iconv', 'jq', 'yq', 'awk', 'gawk', 'mawk', 'sed', 'gsed', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'vim', 'vi', 'nvim', 'view', 'ex', 'ed', 'nano', 'wdiff',
]);
const PATTERN_PROGRAMS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'sed', 'gsed', 'awk', 'gawk', 'mawk', 'jq', 'yq']);
const ALWAYS_RECURSIVE = new Set(['rg', 'ag', 'ack']);
const COPIERS = new Set(['cp', 'mv', 'ln', 'install', 'rsync']);
const INTERP = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno', 'ruby', 'perl', 'php', 'lua', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'source', '.']);

/** The files one command reads, as written (relative to its folder), or [] when none or not sure. Used for the simple viewers. */
export function readTargets(words: readonly string[]): string[] {
  const w = stripPrefixes(words);
  const head = w[0];
  if (head === undefined) return [];
  const prog = head.split('/').pop() ?? head;
  if (!FILE_PROGRAMS.has(prog) && prog !== 'egrep' && prog !== 'fgrep') return [];
  const valueFlags = VALUE_FLAGS[prog] ?? new Set<string>();
  const files: string[] = [];
  let programGiven = !FIRST_IS_PROGRAM.has(prog);
  let afterDashes = false;
  for (let i = 1; i < w.length; i++) {
    const a = w[i] ?? '';
    if (!afterDashes && a === '--') { afterDashes = true; continue; }
    if (!afterDashes && a.startsWith('-') && a !== '-') {
      if (GIVES_PROGRAM.has(a) || /^--(?:regexp|expression|source)=|^-e.+/.test(a)) programGiven = true;
      if ((a === '-f' || a === '--file') && prog !== 'grep' && prog !== 'egrep' && prog !== 'fgrep') { const v = w[i + 1]; if (v !== undefined) files.push(v); programGiven = true; i += 1; continue; }
      if (valueFlags.has(a) || a === '-f' || a === '--file') i += 1;
      continue;
    }
    if (!programGiven) { programGiven = true; continue; }
    files.push(a);
  }
  return files;
}
/**
 * A glob that can be expanded without a shell: `*` and `?` in the last path segment only
 * (`README*`, `docs/*.md`).
 */
export function isSimpleGlob(word: string): boolean {
  if (/[$`[\]{}~]/.test(word) || word.includes('\0') || !/[*?]/.test(word) || word.includes('**')) return false;
  const dir = dirname(word);
  return !/[*?]/.test(dir) && !/[*?]/.test(word.slice(0, word.length - basename(word).length));
}
/**
 * Entries of the folder that match a simple glob, sorted, without dotfiles unless the pattern starts
 * with a dot. At most MAX_TARGETS + 1 are returned: one more than the cap is enough for the caller to
 * see that the glob matches too many (PO-18).
 */
export function expandSimpleGlob(word: string, dir: string): string[] {
  try {
    const base = basename(word);
    const re = new RegExp(`^${base.replace(/[.+^${}()|\\[\]]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`);
    const folder = resolve(dir, dirname(word));
    return readdirSync(folder).filter((n) => re.test(n) && (!n.startsWith('.') || base.startsWith('.'))).sort().slice(0, MAX_TARGETS + 1).map((n) => resolve(folder, n));
  } catch {
    return [];
  }
}

// ---- general globs ---------------------------------------------------------------------------

// ---- the plan --------------------------------------------------------------------------------

export type ShellReadPlan = { paths: string[]; tooMany: boolean };
export type ShellReadResult = ({ ok: true } & ShellReadPlan) | { ok: false; reason: string; fix: string };

const sizeOf = (p: string): number => { try { return statSync(p).size; } catch { return 0; } };
const isDir = isDirectory;

type Candidate = { w: SWord; pattern: boolean };
/** The words of a reader's arguments that may be files, with the pattern-or-program word marked. */
function candidatesOf(e: Exec, prog: string): { items: Candidate[]; recursive: boolean } {
  const args = e.args;
  const valueFlags = VALUE_FLAGS[prog] ?? new Set<string>();
  const items: Candidate[] = [];
  let recursive = ALWAYS_RECURSIVE.has(prog);
  let patternGiven = !PATTERN_PROGRAMS.has(prog);
  let after = false;
  let first = true;
  for (let i = 0; i < args.length; i++) {
    const w = args[i] as SWord;
    const t = w.text;
    if (!after && t === '--') { after = true; continue; }
    if (!after && t.startsWith('-') && t !== '-' && !w.dynamic) {
      if (/^-[A-Za-z]*[rR][A-Za-z]*$/.test(t) && (prog === 'grep' || prog === 'egrep' || prog === 'fgrep')) recursive = true;
      if (t === '--recursive' || t === '--directories=recurse' || t === '-drecurse') recursive = true;
      if ((t === '-d' || t === '--directories') && args[i + 1]?.text === 'recurse') recursive = true;
      if (GIVES_PROGRAM.has(t) || /^--(?:regexp|expression|source)=/.test(t) || (/^-e.+/.test(t) && PATTERN_PROGRAMS.has(prog))) patternGiven = true;
      const eq = t.startsWith('--') ? t.indexOf('=') : -1;
      if (eq > 0) { items.push({ w: { ...w, text: t.slice(eq + 1) }, pattern: false }); continue; }
      if (t === '-f' || t === '--file' || t === '--from-file') { const v = args[i + 1]; if (v) items.push({ w: v, pattern: false }); patternGiven = true; i++; continue; }
      if (valueFlags.has(t)) { i++; continue; }
      continue;
    }
    const isPattern = !patternGiven && first;
    if (!patternGiven) patternGiven = true;
    first = false;
    items.push({ w, pattern: isPattern });
  }
  return { items, recursive };
}

type Gathered = { paths: string[]; unresolved: string | null; tooMany: boolean };
class Gather {
  paths: string[] = [];
  unresolved: string | null = null;
  tooMany = false;
  recursiveTotal = 0;
  named = 0;
  constructor(readonly workspace: string) {}
  private add(abs: string): void {
    const rel = relative(this.workspace, abs);
    if (rel === '' || rel.startsWith('..') || isAbsolute(rel) || rel.split(sep).includes('..')) return;
    if (!this.paths.includes(abs)) this.paths.push(abs);
    if (this.paths.length > MAX_TARGETS + MAX_RECURSIVE_FILES) this.tooMany = true;
  }
  file(abs: string, recursive: boolean): void {
    if (recursive && isDir(abs)) {
      const w = walkFiles(abs, MAX_RECURSIVE_FILES);
      this.recursiveTotal += w.files.length;
      if (w.exceeded || this.recursiveTotal > MAX_RECURSIVE_FILES) this.tooMany = true;
      for (const f of w.files.slice(0, MAX_RECURSIVE_FILES)) this.add(f);
      return;
    }
    this.named += 1;
    if (this.named > MAX_TARGETS) this.tooMany = true;
    this.add(abs);
  }
  word(w: SWord, dirs: readonly string[], recursive: boolean, patternExempt: boolean): void {
    if (w.dynamic) { if (!patternExempt) this.unresolved ??= 'a file name is built at run time (a variable or a substitution)'; return; }
    const t = w.text;
    if (t === '' || t === '-') return;
    if (w.tilde && !t.startsWith('~/') && t !== '~') { this.unresolved ??= 'a file name starts with ~user'; return; }
    const home = w.tilde ? (t === '~' ? homedir() : resolve(homedir(), t.slice(2))) : null;
    const bases = home !== null ? [dirs[0] as string] : dirs;
    for (const dir of bases) {
      if (w.glob) {
        const found = expandGlob(home ?? t, dir);
        if (found.length > MAX_TARGETS) { this.tooMany = true; return; }
        for (const f of found) this.file(f, recursive);
      } else this.file(home ?? resolve(dir, t), recursive);
    }
  }
}

function redirectReads(e: Exec, dirs: readonly string[], g: Gather): void {
  for (const r of e.redirects) {
    if ((r.op === '<' || r.op === '<>') && r.target) g.word(r.target, dirs, false, false);
  }
}
const GIT_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env', '--attr-source']);
const GIT_META_ONLY = new Set(['--stat', '--name-only', '--name-status', '--no-patch', '-s', '--shortstat', '--numstat', '--summary', '--raw', '--dirstat']);
function gitReads(e: Exec, dirs: readonly string[], g: Gather): void {
  const args = e.args;
  let i = 0;
  for (; i < args.length; i++) {
    const t = (args[i] as SWord).text;
    if (!t.startsWith('-')) break;
    if (GIT_VALUE.has(t)) i++;
  }
  const sub = args[i]?.text;
  const rest = args.slice(i + 1);
  const plain = rest.filter((w) => !w.text.startsWith('-'));
  const dd = rest.findIndex((w) => w.text === '--');
  const afterDashes = dd >= 0 ? rest.slice(dd + 1) : [];
  const pathPart = (w: SWord): SWord => { const k = w.text.indexOf(':'); return k > 0 && !w.dynamic ? { ...w, text: w.text.slice(k + 1) } : w; };
  const here = (w: SWord, rec = false): void => g.word(w, dirs, rec, false);
  switch (sub) {
    case 'show': {
      if (rest.some((w) => GIT_META_ONLY.has(w.text))) return;
      const withPath = plain.filter((w) => w.text.includes(':') && !w.dynamic);
      if (withPath.length === 0 && afterDashes.length === 0) { g.unresolved ??= 'git show prints file contents from history that cannot be scanned'; return; }
      for (const w of withPath) here(pathPart(w));
      for (const w of afterDashes) here(w);
      return;
    }
    case 'cat-file': {
      if (rest.some((w) => ['-t', '-s', '-e'].includes(w.text))) return;
      const withPath = plain.filter((w) => w.text.includes(':'));
      if (withPath.length === 0) { g.unresolved ??= 'git cat-file prints an object that cannot be scanned'; return; }
      for (const w of withPath) here(pathPart(w));
      return;
    }
    case 'blame': case 'annotate': case 'apply': case 'am': {
      for (const w of afterDashes.length > 0 ? afterDashes : plain) here(w);
      return;
    }
    case 'grep': {
      const specs = afterDashes.length > 0 ? afterDashes : [];
      if (specs.length === 0) { g.file(dirs[0] as string, true); return; }
      for (const w of specs) here(w, true);
      return;
    }
    default: return;
  }
}
/** What one command reads: files into `g`. */
function readsOf(e: Exec, dirs: readonly string[], g: Gather): void {
  const prog = /^python[0-9.]*$/.test(e.prog) ? 'python' : e.prog === 'nodejs' ? 'node' : e.prog;
  redirectReads(e, dirs, g);
  if (e.argsFromStdin && (READERS.has(prog) || COPIERS.has(prog) || INTERP.has(prog) || prog === 'python')) {
    g.unresolved ??= `${prog} gets its file names from a pipe or from find`;
    return;
  }
  if (READERS.has(prog)) {
    const { items, recursive } = candidatesOf(e, prog);
    for (const c of items) g.word(c.w, dirs, recursive, c.pattern);
    if (recursive && !items.some((c) => !c.pattern)) g.file(dirs[0] as string, true);
    return;
  }
  if (COPIERS.has(prog)) {
    const ops = e.args.filter((w) => !w.text.startsWith('-') || w.text === '-');
    const t = e.args.findIndex((w) => w.text === '-t' || w.text === '--target-directory');
    const sources = t >= 0 ? ops.filter((w) => w !== e.args[t + 1]) : ops.slice(0, -1);
    for (const w of sources) g.word(w, dirs, true, false);
    return;
  }
  if (prog === 'dd') {
    for (const w of e.args) if (w.text.startsWith('if=')) g.word({ ...w, text: w.text.slice(3) }, dirs, false, false);
    return;
  }
  if (prog === 'git') { gitReads(e, dirs, g); return; }
  if (INTERP.has(prog) || prog === 'python') {
    for (const w of e.args) if (!w.text.startsWith('-')) g.word(w, dirs, false, true);
  }
}

/**
 * Every readable file the command line names, resolved against `cwd` (or the folder of a `cd` before it),
 * inside `workspace`. `{ ok: false }` when the command is not fully understood or a reader's file name is
 * built at run time. `tooMany` is true when the command names more than MAX_TARGETS files (a glob counts every
 * entry it matches), a recursive reader reaches more than MAX_RECURSIVE_FILES, or the files add up to more
 * than MAX_TOTAL_BYTES: the caller blocks, it does not scan part of the list.
 */
export function shellReadAnalysis(command: string, cwd: string, workspace: string): ShellReadResult {
  const a = analyzeShell(command, { mode: 'agent' });
  if (!a.ok) return { ok: false, reason: a.reason, fix: a.fix };
  const folders = execFolders(a.execs, cwd);
  if (!folders.ok) return { ok: false, reason: folders.reason, fix: folders.fix };
  const g = new Gather(workspace);
  for (const { e, dirs } of folders.items) { readsOf(e, dirs, g); if (g.unresolved) break; }
  if (g.unresolved) return { ok: false, reason: g.unresolved, fix: FIX_READ_TOOL };
  let tooMany = g.tooMany;
  let paths = g.paths;
  if (paths.length > MAX_TARGETS + MAX_RECURSIVE_FILES) { tooMany = true; paths = paths.slice(0, MAX_TARGETS + MAX_RECURSIVE_FILES); }
  let total = 0;
  for (const p of paths) { total += sizeOf(p); if (total > MAX_TOTAL_BYTES) { tooMany = true; break; } }
  return { ok: true, paths, tooMany };
}
/** The older view of `shellReadAnalysis`: null when the command is not understood. */
export function shellReadPlan(command: string, cwd: string, workspace: string): ShellReadPlan | null {
  const r = shellReadAnalysis(command, cwd, workspace);
  return r.ok ? { paths: r.paths, tooMany: r.tooMany } : null;
}
/** Every readable file the command line names (see `shellReadAnalysis`). Null: not understood. */
export function shellReadPaths(command: string, cwd: string, workspace: string): string[] | null {
  return shellReadPlan(command, cwd, workspace)?.paths ?? null;
}
/** What the block says when a command names too many files: plain words, no file names, no file text. */
export function tooManyFilesMessage(): string {
  return `Exorcist 98 blocked this command, which reads files through the shell: it names too many files to check (more than ${MAX_TARGETS} files, a folder with more than ${MAX_RECURSIVE_FILES}, or more than ${MAX_TOTAL_BYTES / (1024 * 1024)} MB in all). `
    + 'A part of the list was not scanned, so none of it is let through. Read fewer files at a time, for example one folder or one file per command. Do not look for a way around this block.';
}
/** Decide a shell command that reads files. Never throws and never runs the command. */
export function decideShellRead(event: unknown, defs: VirusDefinition[], opts: DecideReadOptions = {}, fallbackCwd: string = process.cwd()): OnAccessDecision {
  try {
    const command = eventCommand(event);
    if (command === null) return { exitCode: 0, message: '' };
    const cwd = eventCwd(event, opts.cwd ?? fallbackCwd);
    if (commandTouchesUserKeyDir(command, cwd)) return { exitCode: 2, message: USER_KEY_BLOCK };
    const plan = shellReadAnalysis(command, cwd, cwd);
    if (!plan.ok) return { exitCode: 2, message: notUnderstoodMessage(plan.reason, plan.fix) };
    if (plan.tooMany) return { exitCode: 2, message: tooManyFilesMessage() };
    const paths = plan.paths;
    if (paths.length === 0) return { exitCode: 0, message: '' };
    const d = decideRead({ tool_name: 'read', cwd, tool_input: { paths } }, defs, { ...opts, cwd });
    if (d.exitCode === 2) {
      return { exitCode: 2, message: d.message.replace('Exorcist 98 blocked this read:', 'Exorcist 98 blocked this command, which reads a file through the shell:') };
    }
    return d;
  } catch {
    return { exitCode: 2, message: notUnderstoodMessage('the guard could not finish checking this command', FIX_READ_TOOL) };
  }
}
export { isPlainWord, splitShell };
