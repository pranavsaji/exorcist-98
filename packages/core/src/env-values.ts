/**
 * env-values.ts
 *
 * Values assigned in the `.env*` files of a workspace root. The web-fetch guard
 * and the env-value write guard use them to spot a secret that was copied out
 * of a `.env` file. Values are secrets: this module never logs or prints them.
 *
 * `parseEnvValues` is pure. `loadEnvValues` reads the files and returns an empty
 * list on any problem; it never throws.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import type { Dirent } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';

/** Values shorter than this are ordinary configuration, not secrets. */
export const MIN_ENV_VALUE_LENGTH = 8;
/** A `.env*` file larger than this is skipped. */
const MAX_ENV_FILE_BYTES = 256 * 1024;

const COMMON_WORDS: ReadonlySet<string> = new Set([
  'true', 'false', 'null', 'undefined', 'none', 'yes', 'no', 'on', 'off',
  'localhost', '127.0.0.1', '0.0.0.0', 'development', 'production', 'staging', 'test', 'debug',
]);
const BARE_NUMBER = /^[+-]?\d+(\.\d+)?$/;
const LOCAL_URL = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/?$/i;
const ASSIGNMENT = /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*(.*)$/;

/** True when a value is too short or too ordinary to count as a secret. */
export function isIgnorableEnvValue(value: string): boolean {
  if (value.length < MIN_ENV_VALUE_LENGTH) return true;
  return COMMON_WORDS.has(value.toLowerCase()) || BARE_NUMBER.test(value) || LOCAL_URL.test(value);
}

/** The value part of an assignment's right-hand side: quotes removed, comments dropped. */
function valueOf(rest: string): string {
  const quote = rest[0];
  if (quote === '"' || quote === "'") {
    for (let i = 1; i < rest.length; i++) {
      if (quote === '"' && rest[i] === '\\') { i++; continue; }
      if (rest[i] === quote) return rest.slice(1, i);
    }
    return rest.slice(1); // unterminated quote: take the rest of the line
  }
  const hash = rest.search(/\s#/);
  return (hash === -1 ? rest : rest.slice(0, hash)).trim();
}

/** A name like `.env.example`: a committed template, with placeholders and no secret. */
export function isTemplateEnvName(name: string): boolean {
  return /^\.env(?:\..+)?\.(?:example|sample|template|dist|defaults|schema)$|^\.env\.(?:example|sample|template|dist|defaults|schema)(?:\..+)?$/i.test(name);
}

/** The assignments of one `.env` file's text (key and value), without the ordinary short or common values. */
export function parseEnvEntries(text: string): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const m = ASSIGNMENT.exec(line);
    if (!m) continue;
    const key = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)/.exec(line)?.[1] ?? '';
    out.push({ key, value: valueOf((m[1] ?? '').trim()) });
  }
  return out;
}
/** Values assigned in one `.env` file's text, without ordinary short or common ones, in order, unique. */
export function parseEnvValues(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const { value } of parseEnvEntries(text)) {
    if (isIgnorableEnvValue(value) || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.next', '.turbo', 'coverage', '.pnpm-store', '.venv', 'venv', '__pycache__', 'target']);
const MAX_DEPTH = 5;
const MAX_ENTRIES = 5000;
/** Every `.env*` file under `root` (nested folders too, a symlink read through to its target when that is inside `root`). */
function envFiles(root: string): string[] {
  const files: string[] = [];
  let realRoot: string;
  try { realRoot = realpathSync(root); } catch { return files; }
  const stack: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_ENTRIES) {
    const { dir, depth } = stack.pop() as { dir: string; depth: number };
    let entries: Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (visited++ >= MAX_ENTRIES) break;
      const path = join(dir, e.name);
      if (e.isDirectory()) { if (depth < MAX_DEPTH && !SKIP_DIRS.has(e.name)) stack.push({ dir: path, depth: depth + 1 }); continue; }
      if (!(e.name === '.env' || e.name.startsWith('.env.')) || isTemplateEnvName(e.name)) continue;
      try {
        if (e.isSymbolicLink()) {
          // lstat first: a link is followed only to a file inside the project
          const real = realpathSync(path);
          const rel = relative(realRoot, real);
          if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) continue;
          files.push(real);
        } else files.push(path);
      } catch { continue; }
    }
  }
  return files;
}
function loadEnvEntries(cwd: string): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  for (const path of envFiles(cwd)) {
    try {
      const st = lstatSync(path);
      if (!st.isFile() || st.size > MAX_ENV_FILE_BYTES) continue;
      out.push(...parseEnvEntries(readFileSync(path, 'utf8')));
    } catch { continue; }
  }
  return out;
}
/** Values from every `.env*` file in the project (nested folders and symlinked files too). Empty when there is none or on any read error. */
export function loadEnvValues(cwd: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const { value } of loadEnvEntries(cwd)) {
    if (isIgnorableEnvValue(value) || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}
/** The names of the variables the project's `.env*` files assign (for `$NAME` in a shell command). */
export function loadEnvKeys(cwd: string): string[] {
  return [...new Set(loadEnvEntries(cwd).filter((e) => !isIgnorableEnvValue(e.value)).map((e) => e.key).filter((k) => k !== ''))];
}
