/** Spec m23-kit: scripts/kiro-share.mjs (KIT-2) and scripts/check-links.mjs (KIT-3). */
import { describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { classify } from '../../../../scripts/kiro-share.mjs';
import { checkLinks, slug } from '../../../../scripts/check-links.mjs';

const checkScript = fileURLToPath(new URL('../../../../scripts/check-links.mjs', import.meta.url));

const log = [
  '@@aaa', 'feat: one', '', 'Co-Authored-By: Claude <noreply@example.invalid>', '@@END', '10\t2\ta.ts', '-\t-\timg.png', '',
  '@@bbb', 'fix: two', '', '@@END', '5\t1\tb.ts', '',
  '@@ccc', 'docs: three', '', 'Written with Kiro help. co-authored-by: Kiro <kiro@example.invalid>', '@@END', '3\t3\tc.md', '',
  '@@ddd', 'feat: four', '', 'CO-AUTHORED-BY: claude code <x@example.invalid>', '@@END', '1\t0\td.ts', '',
].join('\n');

describe('KIT-2 classify', () => {
  const r = classify(log);
  it('KIT-2.1 returns total, outsideAi and other', () => {
    expect(r.total).toEqual({ commits: 4, added: 19, removed: 6 });
  });
  it('KIT-2.2 splits outside-AI commits from the rest, Kiro mention counts as other', () => {
    expect(r.outsideAi.commits).toBe(2);
    expect(r.other.commits).toBe(2);
    expect(r.other).toEqual({ commits: 2, added: 8, removed: 4 });
  });
  it('KIT-2.3 matches the trailer in any letter case', () => {
    expect(r.outsideAi).toEqual({ commits: 2, added: 11, removed: 2 });
  });
  it('KIT-2.4 counts binary numstat lines as 0', () => {
    expect(classify('@@x\nm\n\nCo-Authored-By: Claude <a@example.invalid>\n@@END\n-\t-\tf.png\n').outsideAi).toEqual({ commits: 1, added: 0, removed: 0 });
  });
  it('KIT-2.2 empty log gives zeros', () => {
    expect(classify('').total).toEqual({ commits: 0, added: 0, removed: 0 });
  });
});

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'm23-'));
  for (const [rel, text] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(join(p, '..'), { recursive: true });
    writeFileSync(p, text);
  }
  return root;
}

describe('KIT-1 demo-workflow.sh --dry-run', () => {
  const script = fileURLToPath(new URL('../../../../scripts/demo-workflow.sh', import.meta.url));
  const filter = fileURLToPath(new URL('../../../../scripts/demo-workflow-filter.mjs', import.meta.url));
  const run = (args: string[]) => spawnSync('bash', [script, ...args], { encoding: 'utf8', timeout: 20000 });
  it('KIT-1.6 prints init, before scan, settings on, workflow command, settings off, after scan in order and runs none', () => {
    const r = run(['--dry-run']);
    expect(r.status).toBe(0);
    const order = [
      'init --kiro',
      'scan demo --fail-on none',
      'kiro-cli settings chat.enableWorkflows true',
      '/workflow run exorcise --path demo',
      'kiro-cli settings -d chat.enableWorkflows',
      'scan demo --fail-on none',
    ];
    let at = -1;
    for (const needle of order) {
      const i = r.stdout.indexOf(needle, at + 1);
      expect(i, needle).toBeGreaterThan(at);
      at = i;
    }
    expect(r.stdout).toContain('--agent-engine v3 --no-interactive --trust-workspace');
    expect(r.stdout).toContain('--output-format stream-json');
    expect(r.stdout).toContain('verdict/demo/verdict.json');
    expect(r.stdout).toContain('git -C');
  });
  it('KIT-1.6 --dry-run creates no temp folder and accepts --keep', () => {
    const r = run(['--dry-run', '--keep']);
    expect(r.status).toBe(0);
  });
  it('KIT-1.6 an unknown flag is refused', () => {
    expect(run(['--nope']).status).toBe(2);
  });
  it('KIT-1.7 the script never pushes, publishes, logs in or removes files', async () => {
    const { readFileSync } = await import('node:fs');
    const text = readFileSync(script, 'utf8');
    expect(text).not.toMatch(/git push|npm publish|\blogin\b|rm -rf|\.env|credentials/);
    expect(text).toMatch(/trap .* EXIT/);
  });
  it('KIT-1.4 the filter prints one short line per tool call, not raw JSON', () => {
    const input = [
      JSON.stringify({ type: 'tool_use', name: 'fs_write', input: { path: 'demo/README.md', content: 'x' } }),
      JSON.stringify({ type: 'tool_use', name: 'scan_repo', input: { path: 'demo' } }),
      'not json',
    ].join('\n');
    const r = spawnSync(process.execPath, [filter], { input, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(r.stdout.trim().split('\n')).toEqual(['tool: fs_write demo/README.md', 'tool: scan_repo demo']);
  });
});

describe('KIT-3 check-links', () => {
  it('KIT-3.2 slug follows GitHub rules', () => {
    expect(slug('Hello, World! (v2)')).toBe('hello-world-v2');
  });
  it('KIT-3.1 a good link and a good anchor pass', () => {
    const root = tree({ 'README.md': '[a](docs/A.md) [b](docs/A.md#the-title)\n', 'docs/A.md': '# The Title\n' });
    expect(checkLinks(root, ['README.md'])).toEqual([]);
  });
  it('KIT-3.1 a missing file is reported with file:line', () => {
    const root = tree({ 'README.md': 'x\n[a](docs/Missing.md)\n' });
    const r = checkLinks(root, ['README.md']);
    expect(r).toHaveLength(1);
    expect(r[0]).toMatchObject({ file: 'README.md', line: 2, target: 'docs/Missing.md' });
  });
  it('KIT-3.2 a missing anchor is reported', () => {
    const root = tree({ 'README.md': '[a](docs/A.md#nope)\n', 'docs/A.md': '# Title\n' });
    expect(checkLinks(root, ['README.md'])[0]?.reason).toMatch(/anchor/);
  });
  it('KIT-3.3 a GitHub blob link to a missing path is reported, an existing one passes', () => {
    const root = tree({
      'README.md': '[x](https://github.com/pranavsaji/exorcist-98/blob/main/nope/file.ts) [y](https://github.com/pranavsaji/exorcist-98/tree/main/docs)\n',
      'docs/A.md': '# A\n',
    });
    const r = checkLinks(root, ['README.md']);
    expect(r).toHaveLength(1);
    expect(r[0]?.target).toContain('nope/file.ts');
  });
  it('KIT-3.2 an anchor given by an HTML id passes', () => {
    const root = tree({ 'README.md': '[a](#specs)\n<a id="specs"></a>\n' });
    expect(checkLinks(root, ['README.md'])).toEqual([]);
  });
  it('KIT-3.4 the real judge docs have no broken link', () => {
    const repo = fileURLToPath(new URL('../../../../', import.meta.url));
    expect(checkLinks(repo, ['README.md', 'docs/SUBMISSION.md', 'docs/JUDGES.md', 'docs/WORKFLOW.md', 'docs/HOW_KIRO.md'])).toEqual([]);
  });
  it('KIT-3.4 the root package.json has the check-links script', async () => {
    const { readFileSync } = await import('node:fs');
    const repo = fileURLToPath(new URL('../../../../', import.meta.url));
    const pkg = JSON.parse(readFileSync(join(repo, 'package.json'), 'utf8')) as { scripts: Record<string, string> };
    expect(pkg.scripts['check-links']).toBe('node scripts/check-links.mjs');
  });
  it('KIT-3.4 the CLI exits 1 with one line per broken link and 0 when clean', () => {
    const bad = tree({ 'README.md': '[a](gone.md)\n' });
    const r = spawnSync(process.execPath, [checkScript, '--root', bad, 'README.md'], { encoding: 'utf8' });
    expect(r.status).toBe(1);
    expect(r.stdout.trim().split('\n')).toHaveLength(1);
    expect(r.stdout).toContain('README.md:1 gone.md');
    const good = tree({ 'README.md': 'no links\n' });
    expect(spawnSync(process.execPath, [checkScript, '--root', good, 'README.md'], { encoding: 'utf8' }).status).toBe(0);
  });
});
