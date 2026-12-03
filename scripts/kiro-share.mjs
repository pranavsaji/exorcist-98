#!/usr/bin/env node
// Measures, from git history, how many commits carry a Co-Authored-By line naming an AI that is not Kiro.
// Read-only: it runs `git log` and nothing else.
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const TRAILER = /^\s*co-authored-by:\s*(.*)$/i;
const AI_NAMES = /\b(claude|anthropic|gpt|chatgpt|openai|copilot|gemini|codex|cursor|devin|aider)\b/i;

const zero = () => ({ commits: 0, added: 0, removed: 0 });

function hasOutsideAiTrailer(message) {
  for (const line of message.split('\n')) {
    const m = TRAILER.exec(line);
    if (m && AI_NAMES.test(m[1] ?? '') && !/\bkiro\b/i.test(m[1] ?? '')) return true;
  }
  return false;
}

/** @param {string} logText output of git log --format='@@%H%n%B%n@@END' --numstat */
export function classify(logText) {
  const total = zero();
  const outsideAi = zero();
  const other = zero();
  const parts = logText.split(/^@@(?!END)/m).filter((p) => p.trim() !== '');
  for (const part of parts) {
    const end = part.indexOf('@@END');
    if (end < 0) continue;
    const message = part.slice(0, end);
    let added = 0;
    let removed = 0;
    for (const line of part.slice(end + 5).split('\n')) {
      const m = /^(\d+|-)\t(\d+|-)\t/.exec(line);
      if (!m) continue;
      added += m[1] === '-' ? 0 : Number(m[1]);
      removed += m[2] === '-' ? 0 : Number(m[2]);
    }
    const bucket = hasOutsideAiTrailer(message) ? outsideAi : other;
    for (const b of [total, bucket]) {
      b.commits += 1;
      b.added += added;
      b.removed += removed;
    }
  }
  return { total, outsideAi, other };
}

function row(name, b) {
  return `| ${name} | ${b.commits} | ${b.added} | ${b.removed} |`;
}

function main() {
  const text = execFileSync('git', ['log', 'main', '--no-merges', '--format=@@%H%n%B%n@@END', '--numstat'], {
    encoding: 'utf8', maxBuffer: 256 * 1024 * 1024,
  });
  const r = classify(text);
  console.log('| Group | Commits | Lines added | Lines removed |');
  console.log('|---|---|---|---|');
  console.log(row('Outside-AI co-author line', r.outsideAi));
  console.log(row('Other', r.other));
  console.log(row('Total', r.total));
  console.log('');
  console.log('"Other" means the commit has no outside-AI co-author line. It does not prove Kiro wrote it; docs/KIRO_LOG.md is the record of what Kiro did.');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
