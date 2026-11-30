/**
 * user-dir-guard.ts (m18-fixup FX-2, m18-fixup4 FX4-3, FX4-4)
 *
 * The per-user key folder (`~/.config/exorcist-98`, or `EXORCIST_USER_DIR`) holds the key that signs pins,
 * policy and log anchors. It is outside every project, so a cloned repository cannot reach it. It is also
 * the one place the agent's own tools (read, search, shell, write) must never touch.
 *
 * What this does: the agent's guarded tools are refused any path that resolves into that folder, whether it
 * is named literally, through `~`, through a symlink, through a glob that could match inside it, or through
 * the variables that point at it. `keyPathReach` also tells a path that is an ancestor of the folder (`~`,
 * `~/.config`, `/`): the caller decides whether the command acts on the whole tree.
 * What it cannot do: stop a program that runs as the same user outside the agent's guarded tools.
 */
import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

/** The folders that hold the user key: the one the environment names and the default one. */
export function userKeyDirs(env: NodeJS.ProcessEnv = process.env): string[] {
  const out = new Set<string>();
  const o = env['EXORCIST_USER_DIR'];
  if (o && isAbsolute(o)) out.add(resolve(o));
  const xdg = env['XDG_CONFIG_HOME'];
  out.add(join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), '.config'), 'exorcist-98'));
  out.add(join(homedir(), '.config', 'exorcist-98'));
  return [...out];
}

/** File names are case-insensitive on macOS and Windows. */
const CASE_INSENSITIVE = process.platform === 'darwin' || process.platform === 'win32';
const norm = (p: string): string => (CASE_INSENSITIVE ? p.toLowerCase() : p);

/** The real path of the nearest existing ancestor, with the rest of the name put back. */
function deepReal(p: string): string {
  let cur = resolve(p);
  const rest: string[] = [];
  for (let i = 0; i < 64; i++) {
    try { return join(realpathSync.native(cur), ...rest.reverse()); } catch { /* go up */ }
    const up = dirname(cur);
    if (up === cur) break;
    rest.push(cur.slice(up.length).replace(/^[\\/]+/, ''));
    cur = up;
  }
  return resolve(p);
}

const inside = (child: string, dir: string): boolean => {
  const rel = relative(norm(dir), norm(child));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
};

/** `~`, `$HOME`, `${HOME}`, `$PWD` at the start, then resolved against `cwd`. */
export function expandKeyPath(raw: string, cwd: string): string {
  let s = raw.trim();
  if (s.startsWith('file://')) { try { s = decodeURIComponent(s.slice(7)); } catch { /* as is */ } }
  if (s === '~') s = homedir();
  else if (s.startsWith('~/') || s.startsWith('~\\')) s = join(homedir(), s.slice(2));
  s = s.replace(/^\$\{HOME\}|^\$HOME(?![A-Za-z0-9_])/, homedir());
  s = s.replace(/^\$\{PWD\}|^\$PWD(?![A-Za-z0-9_])/, cwd);
  return isAbsolute(s) ? resolve(s) : resolve(cwd, s);
}

/** Where a path stands against the key folder. */
export type KeyReach = 'inside' | 'ancestor' | null;

const GLOB_CHARS = /[*?[\]{}]/;
const segments = (p: string): string[] => p.split(/[\\/]+/).filter((x) => x !== '');

function segmentMatches(pattern: string, name: string): boolean {
  if (!GLOB_CHARS.test(pattern)) return norm(pattern) === norm(name);
  if (name.startsWith('.') && !pattern.startsWith('.')) return false;
  let r = '';
  let depth = 0;
  for (const ch of pattern) {
    if (ch === '*') r += '[^/]*';
    else if (ch === '?') r += '.';
    else if (ch === '[' || ch === ']') r += ch;
    else if (ch === '{') { r += '(?:'; depth++; }
    else if (ch === '}' && depth > 0) { r += ')'; depth--; }
    else if (ch === ',' && depth > 0) r += '|';
    else r += ch.replace(/[.+^$()|\\{}]/g, '\\$&');
  }
  try { return new RegExp(`^${r}$`, CASE_INSENSITIVE ? 'i' : '').test(name); } catch { return true; }
}

/** A glob pattern against the segments of the key folder: could it match the folder, inside it, or an ancestor of it? */
function globVs(pattern: readonly string[], key: readonly string[]): KeyReach {
  for (let i = 0; i < pattern.length; i++) {
    if (i >= key.length) return 'inside';
    const p = pattern[i] as string;
    if (p === '**') return 'inside';
    if (!segmentMatches(p, key[i] as string)) return null;
  }
  return pattern.length === key.length ? 'inside' : 'ancestor';
}

function globReach(abs: string, keys: readonly string[]): KeyReach {
  const segs = segments(abs);
  const first = segs.findIndex((s) => GLOB_CHARS.test(s));
  const prefix = first < 0 ? segs : segs.slice(0, first);
  const real = segments(deepReal(`/${prefix.join('/')}`)).concat(first < 0 ? [] : segs.slice(first));
  let best: KeyReach = null;
  for (const d of keys) {
    for (const k of [segments(d), segments(deepReal(d))]) {
      for (const p of [segs, real]) {
        const r = globVs(p, k);
        if (r === 'inside') return 'inside';
        if (r === 'ancestor') best = 'ancestor';
      }
    }
  }
  return best;
}

/** Does this path (as written, or by its real path) lie in, or above, the user key folder? Globs are expanded against the folder's name. */
export function keyPathReach(raw: string, cwd: string, env: NodeJS.ProcessEnv = process.env): KeyReach {
  if (raw === '' || raw.includes('\0')) return null;
  const abs = expandKeyPath(raw, cwd);
  const keys = userKeyDirs(env);
  if (GLOB_CHARS.test(abs)) return globReach(abs, keys);
  const real = deepReal(abs);
  let best: KeyReach = null;
  for (const d of keys) {
    const rd = deepReal(d);
    if (inside(abs, d) || inside(real, rd) || inside(abs, rd) || inside(real, d)) return 'inside';
    if (inside(d, abs) || inside(rd, real) || inside(d, real) || inside(rd, abs)) best = 'ancestor';
  }
  return best;
}

/** Does this path (as written, by its real path, or as a glob) lie in the user key folder? */
export function isUserKeyPath(raw: string, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  return keyPathReach(raw, cwd, env) === 'inside';
}

/** A word that names the folder through a variable or by its name (a path built at run time). */
export function mentionsUserKeyDir(text: string): boolean {
  return /EXORCIST_USER_DIR|XDG_CONFIG_HOME|(?:^|[\\/])exorcist-98(?:[\\/]|$)/i.test(text);
}

export const USER_KEY_BLOCK =
  'Exorcist 98 blocked this: it reaches the folder that holds your per-user Shield key (~/.config/exorcist-98), or a folder above it in a way that takes in everything below. '
  + 'That key signs pins, policy and log anchors, so the agent may not read it or change it. Do not look for a way around this block.';
