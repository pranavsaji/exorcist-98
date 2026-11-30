/**
 * fs-expand.ts (HK-7, HK-8): expand globs and walk folders in-process, so the hooks can tell which files a
 * shell command or a Kiro search tool would reach, without running anything.
 */
import { existsSync, lstatSync, readdirSync } from 'node:fs';
import type { Dirent } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

/** Most files one command may name; past it the command is blocked, never partly scanned (PO-18). */
export const MAX_TARGETS = 100;
/** Most files a recursive reader (`grep -r`, `rg`, a search tool) may reach in the folders it searches (HK-7). */
export const MAX_RECURSIVE_FILES = 500;

/** `{a,b}` and `{1..3}` brace alternatives, at most 64. */
export function braceExpand(word: string): string[] {
  const m = /\{([^{}]*)\}/.exec(word);
  if (!m) return [word];
  const inner = m[1] ?? '';
  let alts: string[];
  const range = /^(-?\d+)\.\.(-?\d+)$/.exec(inner);
  if (range) {
    const a = Number(range[1]);
    const b = Number(range[2]);
    alts = [];
    for (let i = a; a <= b ? i <= b : i >= b; i += a <= b ? 1 : -1) { alts.push(String(i)); if (alts.length > 64) break; }
  } else if (inner.includes(',')) alts = inner.split(',');
  else return [word];
  const out: string[] = [];
  for (const alt of alts) for (const rest of braceExpand(word.slice(0, m.index) + alt + word.slice(m.index + m[0].length))) { out.push(rest); if (out.length > 64) return out; }
  return out;
}
function segmentRe(seg: string): RegExp {
  let re = '';
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i] as string;
    if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (c === '[') {
      const e = seg.indexOf(']', i + 2);
      if (e < 0) { re += '\\['; continue; }
      const body = seg.slice(i + 1, e).replace(/^!/, '^').replace(/\\/g, '\\\\');
      re += `[${body}]`;
      i = e;
    } else re += c.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}
/** Files and folders a glob names, listed in-process. At most MAX_TARGETS + 1 results. Dotfiles only when the segment starts with a dot. */
export function expandGlob(word: string, dir: string): string[] {
  const out: string[] = [];
  const cap = MAX_TARGETS + 1;
  for (const alt of braceExpand(word)) {
    const abs = isAbsolute(alt);
    const segs = alt.split('/').filter((s, i) => s !== '' || i === 0);
    let level: string[] = [abs ? '/' : dir];
    for (const seg of segs) {
      if (seg === '') continue;
      const next: string[] = [];
      for (const base of level) {
        if (seg === '**') {
          const stack = [base];
          for (let n = 0; stack.length > 0 && n < 2000; n++) {
            const d = stack.pop() as string;
            next.push(d);
            try { for (const e of readdirSync(d, { withFileTypes: true })) if (e.isDirectory() && !e.name.startsWith('.') && e.name !== 'node_modules') stack.push(resolve(d, e.name)); } catch { /* unreadable */ }
          }
        } else if (/[*?[]/.test(seg)) {
          const re = segmentRe(seg);
          try { for (const n of readdirSync(base).sort()) if (re.test(n) && (!n.startsWith('.') || seg.startsWith('.'))) next.push(resolve(base, n)); } catch { /* unreadable */ }
        } else next.push(resolve(base, seg));
        if (next.length > 5000) break;
      }
      level = next;
    }
    for (const p of level) { if (!existsSync(p)) continue; out.push(p); if (out.length >= cap) return out; }
  }
  return out;
}

const SKIP_WALK = new Set(['.git', 'node_modules']);
/** Files under a folder, never following a symlinked folder, skipping `.git` and `node_modules`; `exceeded` when past `cap`. */
export function walkFiles(root: string, cap: number): { files: string[]; exceeded: boolean } {
  const files: string[] = [];
  const stack = [root];
  let visited = 0;
  while (stack.length > 0) {
    const d = stack.pop() as string;
    if (visited++ > 5000) return { files, exceeded: true };
    let entries: Dirent[];
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { continue; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? 1 : -1))) {
      if (e.isDirectory()) { if (!SKIP_WALK.has(e.name)) stack.push(resolve(d, e.name)); } else if (e.isFile() || e.isSymbolicLink()) {
        files.push(resolve(d, e.name));
        if (files.length > cap) return { files, exceeded: true };
      }
    }
  }
  return { files, exceeded: false };
}
export const isDirectory = (p: string): boolean => { try { return lstatSync(p).isDirectory(); } catch { return false; } };
