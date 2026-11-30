/**
 * user-dir-guard.ts (m18-fixup, FX-2)
 *
 * The per-user key folder (`~/.config/exorcist-98`, or `EXORCIST_USER_DIR`) holds the key that signs pins,
 * policy and log anchors. It is outside every project, so a cloned repository cannot reach it. It is also
 * the one place the agent's own tools (read, search, shell, write) must never touch.
 *
 * What this does: the agent's guarded tools are refused any path that resolves into that folder, whether it
 * is named literally, through `~`, through a symlink, or through the variables that point at it.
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

/** The real path of the nearest existing ancestor, with the rest of the name put back. */
function deepReal(p: string): string {
  let cur = resolve(p);
  const rest: string[] = [];
  for (let i = 0; i < 64; i++) {
    try { return join(realpathSync(cur), ...rest.reverse()); } catch { /* go up */ }
    const up = dirname(cur);
    if (up === cur) break;
    rest.push(cur.slice(up.length).replace(/^[\\/]+/, ''));
    cur = up;
  }
  return resolve(p);
}

const inside = (child: string, dir: string): boolean => {
  const rel = relative(dir, child);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
};

/** `~`, `$HOME` and `${HOME}` at the start, then resolved against `cwd`. */
function expandPath(raw: string, cwd: string): string {
  let s = raw.trim();
  if (s.startsWith('file://')) { try { s = decodeURIComponent(s.slice(7)); } catch { /* as is */ } }
  if (s === '~') s = homedir();
  else if (s.startsWith('~/') || s.startsWith('~\\')) s = join(homedir(), s.slice(2));
  s = s.replace(/^\$\{HOME\}|^\$HOME(?![A-Za-z0-9_])/, homedir());
  return isAbsolute(s) ? resolve(s) : resolve(cwd, s);
}

/** Does this path (as written, or by its real path) lie in the user key folder? */
export function isUserKeyPath(raw: string, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (raw === '' || raw.includes('\0')) return false;
  const abs = expandPath(raw, cwd);
  const real = deepReal(abs);
  for (const d of userKeyDirs(env)) {
    const rd = deepReal(d);
    if (inside(abs, d) || inside(real, rd) || inside(abs, rd) || inside(real, d)) return true;
  }
  return false;
}

/** A word that names the folder through a variable or by its name (a path built at run time). */
export function mentionsUserKeyDir(text: string): boolean {
  return /EXORCIST_USER_DIR|XDG_CONFIG_HOME|(?:^|[\\/])exorcist-98(?:[\\/]|$)/i.test(text);
}

export const USER_KEY_BLOCK =
  'Exorcist 98 blocked this: it reaches the folder that holds your per-user Shield key (~/.config/exorcist-98). '
  + 'That key signs pins, policy and log anchors, so the agent may not read it or change it. Do not look for a way around this block.';
