#!/usr/bin/env node
// Offline link check for the files judges open. Usage: node scripts/check-links.mjs [--root <dir>] [files...]
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_FILES = ['README.md', 'docs/SUBMISSION.md', 'docs/JUDGES.md', 'docs/WORKFLOW.md', 'docs/HOW_KIRO.md'];
const GH = /^https:\/\/github\.com\/pranavsaji\/exorcist-98\/(?:blob|tree)\/[^/]+\/(.+)$/;

/** GitHub heading slug: lower case, spaces to '-', punctuation dropped. */
export function slug(heading) {
  return heading.trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
}

function headings(text) {
  const out = new Set();
  const seen = new Map();
  let fence = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { fence = !fence; continue; }
    if (fence) continue;
    for (const m of line.matchAll(/<a\s[^>]*?\b(?:id|name)="([^"]+)"/gi)) out.add(m[1].toLowerCase());
    const m = /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (!m) continue;
    const base = slug(m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[`*]/g, ''));
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.add(n === 0 ? base : `${base}-${n}`);
  }
  return out;
}

function inside(root, p) {
  const r = resolve(root);
  return p === r || p.startsWith(r + sep);
}

export function checkLinks(root, files) {
  const broken = [];
  for (const file of files) {
    const abs = join(root, file);
    if (!existsSync(abs)) { broken.push({ file, line: 0, target: file, reason: 'file to check not found' }); continue; }
    let fence = false;
    readFileSync(abs, 'utf8').split('\n').forEach((text, i) => {
      if (/^\s*(```|~~~)/.test(text)) { fence = !fence; return; }
      if (fence) return;
      for (const m of text.matchAll(/\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) {
        const target = m[1];
        const bad = (reason) => broken.push({ file, line: i + 1, target, reason });
        const gh = GH.exec(target);
        if (gh) {
          const path = decodeURIComponent(gh[1].split(/[?#]/)[0]);
          const p = resolve(root, path);
          if (!inside(root, p) || !existsSync(p)) bad('path not in the working tree');
          continue;
        }
        if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
        const [pathPart, anchor] = target.split('#');
        const dest = pathPart === '' ? abs : resolve(dirname(abs), decodeURIComponent(pathPart));
        if (!inside(root, dest) || !existsSync(dest)) { bad('file not found'); continue; }
        if (anchor) {
          if (!statSync(dest).isFile() || !dest.endsWith('.md')) continue;
          if (!headings(readFileSync(dest, 'utf8')).has(anchor.toLowerCase())) bad('anchor not found');
        }
      }
    });
  }
  return broken;
}

function main(argv) {
  let root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--root') root = resolve(argv[++i] ?? '.');
    else files.push(argv[i]);
  }
  const broken = checkLinks(root, files.length > 0 ? files : DEFAULT_FILES);
  for (const b of broken) console.log(`${b.file}:${b.line} ${b.target} ${b.reason}`);
  process.exit(broken.length > 0 ? 1 : 0);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
