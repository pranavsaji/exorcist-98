/**
 * gitignore.ts (HK-10): would git ignore this path? A small reader of `.gitignore` files, without running
 * git (a scanned repository's config is attacker input). It follows the rules that matter for env files:
 * comments, `!` negation, a leading `/`, a trailing `/`, `*`, `?`, `[...]` and `**`, and a `.gitignore` in
 * each folder from the repository root down to the file. A file under an ignored folder is ignored.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

const MAX_IGNORE_BYTES = 256 * 1024;
type Rule = { negate: boolean; dirOnly: boolean; anchored: boolean; re: RegExp };

function globToRe(glob: string): string {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i] as string;
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') { re += '(?:.*/)?'; i += 2; } else { re += '.*'; i += 1; }
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else if (c === '[') {
      const e = glob.indexOf(']', i + 2);
      if (e < 0) { re += '\\['; continue; }
      re += `[${glob.slice(i + 1, e).replace(/^!/, '^').replace(/\\/g, '\\\\')}]`;
      i = e;
    } else if (c === '\\' && i + 1 < glob.length) { re += (glob[i + 1] as string).replace(/[.+^${}()|[\]\\*?]/g, '\\$&'); i++; } else re += c.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  return re;
}
/** The rules of one .gitignore text, in order. */
export function parseGitignore(text: string): Rule[] {
  const rules: Rule[] = [];
  for (const raw of text.split(/\r?\n/).slice(0, 5000)) {
    let line = raw.replace(/(?<!\\)\s+$/, '');
    if (line === '' || line.startsWith('#')) continue;
    let negate = false;
    if (line.startsWith('!')) { negate = true; line = line.slice(1); }
    if (line.startsWith('\\#') || line.startsWith('\\!')) line = line.slice(1);
    let dirOnly = false;
    if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
    if (line === '') continue;
    const anchored = line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    try { rules.push({ negate, dirOnly, anchored, re: new RegExp(`^${globToRe(line)}$`) }); } catch { continue; }
  }
  return rules;
}
function readIgnore(path: string): Rule[] {
  try {
    if (!existsSync(path) || statSync(path).size > MAX_IGNORE_BYTES) return [];
    return parseGitignore(readFileSync(path, 'utf8'));
  } catch {
    return [];
  }
}
/** The repository root above `from` (a folder with `.git`), or null when there is none. */
export function repoRootOf(from: string): string | null {
  let d = resolve(from);
  for (let i = 0; i < 40; i++) {
    if (existsSync(join(d, '.git'))) return d;
    const up = dirname(d);
    if (up === d) return null;
    d = up;
  }
  return null;
}
/**
 * True when git would ignore `abs` (a file path), false when it would not, null when there is no git
 * repository around it (nothing can be committed there).
 */
export function isGitIgnored(abs: string, from: string): boolean | null {
  const root = repoRootOf(from) ?? repoRootOf(dirname(abs));
  if (root === null) return null;
  const rel = relative(root, resolve(abs));
  if (rel === '' || rel.startsWith('..')) return null;
  const segs = rel.split(sep);
  let ignored = false;
  const sources: Array<{ base: string; rules: Rule[] }> = [{ base: root, rules: readIgnore(join(root, '.git', 'info', 'exclude')) }];
  let cur = root;
  for (let i = 0; i < segs.length; i++) {
    sources.push({ base: cur, rules: readIgnore(join(cur, '.gitignore')) });
    cur = join(cur, segs[i] as string);
  }
  for (let depth = 1; depth <= segs.length; depth++) {
    const isDir = depth < segs.length;
    const path = segs.slice(0, depth).join('/');
    let verdict: boolean | null = null;
    for (const s of sources) {
      const baseRel = relative(root, s.base).split(sep).join('/');
      if (baseRel !== '' && !(path + '/').startsWith(baseRel + '/')) continue;
      const sub = baseRel === '' ? path : path.slice(baseRel.length + 1);
      if (sub === '') continue;
      for (const r of s.rules) {
        if (r.dirOnly && !isDir) continue;
        const target = r.anchored ? sub : sub.split('/').pop() ?? sub;
        if (r.re.test(target)) verdict = !r.negate;
      }
    }
    if (verdict === true) { ignored = true; if (isDir) return true; } else if (verdict === false) ignored = false;
  }
  return ignored;
}
