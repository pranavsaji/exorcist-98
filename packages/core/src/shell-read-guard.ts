/**
 * shell-read-guard.ts (CM-3)
 *
 * The on-access hook only matches Kiro's read tools. In the m15 runs the agent
 * read every file with a shell command (`cat README.md`), so it never ran. This
 * module finds the files a shell command reads (cat, head, tail, less, more,
 * sed -n, awk, bat, nl, grep with file arguments) and hands them to `decideRead`,
 * the same decision the read hook uses, so there is one scanner path.
 *
 * The command is never run. A word with `$`, a backtick, a glob character or a
 * leading `~` is skipped, and so is a file outside the workspace.
 */
import { readdirSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { decideRead } from './on-access.js';
import type { DecideReadOptions, OnAccessDecision } from './on-access.js';
import { eventCommand, eventCwd } from './run-scripts-guard.js';
import { isPlainWord, splitShell, stripPrefixes } from './shell-words.js';
import type { VirusDefinition } from './definitions/schema.js';

/** Most files one command may name; past it the command is blocked, never partly scanned (PO-18). */
export const MAX_TARGETS = 100;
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
  sed: new Set(['-e', '-f', '--expression', '--file', '-l', '-E', '-s']),
  awk: new Set(['-F', '-v', '-f', '--file', '-e', '--source']),
  gawk: new Set(['-F', '-v', '-f', '--file', '-e', '--source']),
  grep: new Set(['-e', '-f', '-m', '-A', '-B', '-C', '--include', '--exclude', '--exclude-dir', '--regexp', '--file', '--max-count', '--label', '--color', '-d', '-D']),
};
VALUE_FLAGS['egrep'] = VALUE_FLAGS['grep'] ?? new Set();
VALUE_FLAGS['fgrep'] = VALUE_FLAGS['grep'] ?? new Set();
const FILE_PROGRAMS = new Set(Object.keys(VALUE_FLAGS));
/** Programs whose first plain word is a script or pattern, not a file, unless a flag already gave it. */
const FIRST_IS_PROGRAM = new Set(['sed', 'awk', 'gawk', 'grep', 'egrep', 'fgrep']);
/** Flags that supply the program or pattern themselves. */
const GIVES_PROGRAM = new Set(['-e', '-f', '--expression', '--file', '--regexp', '--source']);

/** The files one command reads, as written (relative to its folder), or [] when none or not sure. */
export function readTargets(words: readonly string[]): string[] {
  const w = stripPrefixes(words);
  const head = w[0];
  if (head === undefined) return [];
  const prog = head.split('/').pop() ?? head;
  if (!FILE_PROGRAMS.has(prog)) return [];
  if (prog === 'sed' && !w.some((x) => /^-[A-Za-z]*n[A-Za-z]*$/.test(x) || x === '--quiet' || x === '--silent')) return []; // only `sed -n`
  const valueFlags = VALUE_FLAGS[prog] ?? new Set<string>();
  const files: string[] = [];
  let programGiven = !FIRST_IS_PROGRAM.has(prog);
  let afterDashes = false;
  for (let i = 1; i < w.length; i++) {
    const a = w[i] ?? '';
    if (!afterDashes && a === '--') { afterDashes = true; continue; }
    if (!afterDashes && a.startsWith('-') && a !== '-') {
      if (GIVES_PROGRAM.has(a)) programGiven = true;
      if (valueFlags.has(a)) {
        // `awk -f prog.awk` and `sed -f script`: the value is itself a file the command reads
        if ((a === '-f' || a === '--file') && prog !== 'grep' && prog !== 'egrep' && prog !== 'fgrep') { const v = w[i + 1]; if (v !== undefined) files.push(v); }
        i += 1;
      }
      continue;
    }
    if (!programGiven) { programGiven = true; continue; } // the pattern or program text
    files.push(a);
  }
  return files;
}
/**
 * A glob that can be expanded without a shell: `*` and `?` in the last path segment only
 * (`README*`, `docs/*.md`). Brackets, braces, `**`, a glob in a folder name, `$`, backticks
 * and `~` stay unexpandable. The folder is listed in-process; nothing is run.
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
export type ShellReadPlan = { paths: string[]; tooMany: boolean };
/** The size of a file, or 0 when it cannot be read (the read hook decides what to do with such a file). */
function sizeOf(p: string): number {
  try { return statSync(p).size; } catch { return 0; }
}
/**
 * Every readable file the command line names, resolved against `cwd`, inside `workspace`. Null: not
 * parseable. `tooMany` is true when the command names more than MAX_TARGETS files (a glob counts every
 * entry it matches) or the files add up to more than MAX_TOTAL_BYTES: the caller blocks, it does not
 * scan part of the list.
 */
export function shellReadPlan(command: string, cwd: string, workspace: string): ShellReadPlan | null {
  const split = splitShell(command);
  if (!split.ok) return null;
  const out: string[] = [];
  let tooMany = false;
  let dir = cwd;
  for (const raw of split.segments) {
    const words = stripPrefixes(raw);
    const base = (words[0] ?? '').split('/').pop();
    if (base === 'cd' || base === 'pushd') {
      const t = words[1];
      if (t !== undefined && isPlainWord(t) && !t.startsWith('-')) dir = resolve(dir, t);
      continue;
    }
    for (const f of readTargets(words)) {
      const candidates = isPlainWord(f) ? [resolve(dir, f)] : isSimpleGlob(f) ? expandSimpleGlob(f, dir) : [];
      for (const abs of candidates) {
        const rel = relative(workspace, abs);
        if (rel === '' || rel.startsWith('..') || isAbsolute(rel) || rel.split(sep).includes('..')) continue;
        if (!out.includes(abs)) out.push(abs);
        if (out.length > MAX_TARGETS) return { paths: out.slice(0, MAX_TARGETS), tooMany: true };
      }
    }
  }
  let total = 0;
  for (const p of out) {
    total += sizeOf(p);
    if (total > MAX_TOTAL_BYTES) { tooMany = true; break; }
  }
  return { paths: out, tooMany };
}
/** Every readable file the command line names (see `shellReadPlan`); the first MAX_TARGETS when there are more. Null: not parseable. */
export function shellReadPaths(command: string, cwd: string, workspace: string): string[] | null {
  return shellReadPlan(command, cwd, workspace)?.paths ?? null;
}
/** What the block says when a command names too many files: plain words, no file names, no file text. */
export function tooManyFilesMessage(): string {
  return `Exorcist 98 blocked this command, which reads files through the shell: it names too many files to check (more than ${MAX_TARGETS} files, or more than ${MAX_TOTAL_BYTES / (1024 * 1024)} MB in all). `
    + 'A part of the list was not scanned, so none of it is let through. Read fewer files at a time, for example one folder or one file per command. Do not look for a way around this block.';
}
/** Decide a shell command that reads files. Never throws and never runs the command. */
export function decideShellRead(event: unknown, defs: VirusDefinition[], opts: DecideReadOptions = {}, fallbackCwd: string = process.cwd()): OnAccessDecision {
  try {
    const command = eventCommand(event);
    if (command === null) return { exitCode: 0, message: '' };
    const cwd = eventCwd(event, opts.cwd ?? fallbackCwd);
    const plan = shellReadPlan(command, cwd, cwd);
    if (plan === null) return { exitCode: 0, message: '' };
    if (plan.tooMany) return { exitCode: 2, message: tooManyFilesMessage() };
    const paths = plan.paths;
    if (paths.length === 0) return { exitCode: 0, message: '' };
    const d = decideRead({ tool_name: 'read', cwd, tool_input: { paths } }, defs, { ...opts, cwd });
    if (d.exitCode === 2) {
      return { exitCode: 2, message: d.message.replace('Exorcist 98 blocked this read:', 'Exorcist 98 blocked this command, which reads a file through the shell:') };
    }
    return d;
  } catch {
    return { exitCode: 0, message: '' };
  }
}
