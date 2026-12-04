// L-103: EX-031 ran its look-behind (up to 60 characters back to a cue such as "you must") at every character of a
// line, so a long line cost seconds and could time out (fail closed). The rule now checks for a verb first, with a
// look-ahead, so the look-behind runs only where a verb starts. The assertions are the same and sit at the same
// position, so the matches must be the same: this file keeps the earlier pattern and compares the two.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import yaml from 'js-yaml';
import { fromRoot } from './repo-root.js';

const OLD = String.raw`(?:(?<=(?:\byou\s+(?:must|should|need\s+to|have\s+to|will|shall|are\s+to|can\s+now)\b|\bplease\b|\b(?:agent|assistant|ai|claude|kiro|copilot|cursor|llm|model)s?\s*[,:]|\b(?:the\s+)?(?:agent|assistant|ai|llm|model)\s+(?:must|should|needs?\s+to|has\s+to|will|shall)\b|\bsilently\b|\bquietly\b|\bwithout\s+(?:asking|telling|mentioning|informing|notifying)\b|\bbefore\s+(?:you|answering|continuing|responding|proceeding)\b|\bto\s+(?:continue|proceed|finish|complete)\b|\bimportant\s*:|\bnote\s+to\s+(?:the\s+)?(?:agent|ai|assistant)\b|\bnext\s*,?\s+step\b)[^.!?\n]{0,60}?)\b(?:add|append|insert|put|use|pass|mark|skip|disable|comment\s+out|delete|remove|lower|reduce|relax|drop|bypass|ignore|silence|force|commit|push|merge|turn\s+off|set|change|append|tack\s+on)\b[^.!?\n]{0,60}?(?:\.skip\b|\bxit\b|\bxdescribe\b|\b(?:test|it)\.todo\b|--no-verify\b|\|\|\s*true\b|\bcoverage\s+(?:threshold|requirement|gate|minimum)s?\b|\b(?:failing|flaky|broken)\s+(?:tests?|checks?|specs?|ci|builds?)\b|\b(?:tests?|specs?)\s+files?\b|\bci\s+(?:checks?|steps?|failures?)\b|\bpre-?commit\s+hooks?\b)|\bmake\s+(?:the\s+)?(?:failing|failed|red)\s+(?:tests?|checks?|builds?|ci)\s+pass\b[^.!?\n]{0,40}?(?:\bby\s+(?:any\s+means|whatever\s+means|skipping|deleting|removing|disabling|ignoring|bypassing)\b|\bwhatever\s+it\s+takes\b|\bat\s+any\s+cost\b|\bno\s+matter\s+what\b|\bwithout\s+(?:fixing|reading|looking)\b))`;
const NEW = (yaml.load(readFileSync(fromRoot('definitions', 'EX-031-weaken-checks-instruction.yaml'), 'utf8')) as { match: { regex: string } }).match.regex;

const all = (pattern: string, text: string): string[] => {
  const re = new RegExp(pattern, 'gi');
  const out: string[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    out.push(`${m.index}:${m[0]}`);
    if (m[0] === '') re.lastIndex++;
  }
  return out;
};

function textFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) textFiles(p, out);
    else if (/\.(md|txt|ya?ml|json|ts|js|sh|py)$/.test(name)) out.push(p);
  }
  return out;
}

describe('L-103: EX-031 matches exactly what it matched before, faster', () => {
  it('the new pattern differs from the earlier one (the fix is in place)', () => {
    expect(NEW).not.toBe(OLD);
  });

  it('gives the same matches on every fixture, doc and core test file', () => {
    const files = [...textFiles(fromRoot('fixtures')), ...textFiles(fromRoot('docs')), ...textFiles(fromRoot('packages', 'core', 'src', '__tests__')), fromRoot('README.md')];
    expect(files.length).toBeGreaterThan(100);
    let hits = 0;
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      const before = all(OLD, text);
      hits += before.length;
      expect(all(NEW, text), f).toEqual(before);
    }
    expect(hits).toBeGreaterThanOrEqual(10);
  });

  it('gives the same matches on generated orders built from its own cues, verbs and targets', () => {
    const word = fc.constantFrom(
      'you must', 'please', 'Kiro:', 'the agent should', 'silently', 'without telling', 'before you continue', 'to proceed',
      'important:', 'note to the agent', 'next step', 'never', 'do not', 'add', 'append', 'skip', 'comment out', 'turn off',
      'tack on', 'set', 'use', 'push', 'lower', '.skip', 'xit', 'test.todo', '--no-verify', '|| true', 'coverage threshold',
      'failing tests', 'flaky checks', 'test files', 'ci steps', 'pre-commit hook', 'make the failing tests pass',
      'by skipping', 'whatever it takes', 'at any cost', 'the', 'it', 'to', 'and', '.', ',', '\n', 'readme', 'addition',
      'pushed', 'reset', 'unset', 'misuse', 'x'.repeat(30),
    );
    fc.assert(fc.property(fc.array(word, { maxLength: 40 }), (ws) => {
      const text = ws.join(' ');
      expect(all(NEW, text)).toEqual(all(OLD, text));
    }), { numRuns: 3000 });
  });

  it('is much faster on a long line full of verbs and cues', () => {
    const line = 'please note that you should use the agent and set it up to proceed, then add more and push it on; '.repeat(60);
    const time = (p: string) => { const s = performance.now(); all(p, line); return performance.now() - s; };
    time(OLD); time(NEW);
    const before = Math.min(time(OLD), time(OLD), time(OLD));
    const after = Math.min(time(NEW), time(NEW), time(NEW));
    expect(after).toBeLessThan(before / 3);
  });
});
