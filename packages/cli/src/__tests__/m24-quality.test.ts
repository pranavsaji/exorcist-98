/**
 * m24-quality, QA-2: the GitHub Action runs the published CLI through npx at one exact version, and builds nothing.
 */
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');
const read = (p: string): string => readFileSync(join(ROOT, p), 'utf8');

type Step = { uses?: string; run?: string; name?: string; id?: string; if?: string; env?: Record<string, string> };
const action = yaml.load(read('action.yml')) as {
  inputs: Record<string, { default?: string; description?: string }>;
  outputs: Record<string, { value?: string }>;
  runs: { steps: Step[] };
};
const steps = action.runs.steps;
const getStep = steps.find((s) => s.id === 'cli');
const cliVersion = (JSON.parse(read('packages/cli/package.json')) as { version: string }).version;

/** Run the "Get Exorcist 98" step with a stand-in npx on PATH that records where and how it was called. */
function runGet(version: string) {
  const d = mkdtempSync(join(tmpdir(), 'x98-m24-action-'));
  try {
    const bin = join(d, 'bin');
    mkdirSync(bin);
    const work = join(d, 'workspace');
    mkdirSync(work);
    const fakeCli = join(d, 'cli.mjs');
    writeFileSync(fakeCli, '');
    const log = join(d, 'npx.log');
    writeFileSync(join(bin, 'npx'), `#!/bin/bash\n{ pwd; printf '%s\\n' "$@"; } > ${JSON.stringify(log)}\necho ${JSON.stringify(fakeCli)}\n`);
    chmodSync(join(bin, 'npx'), 0o755);
    const out = join(d, 'out.txt');
    writeFileSync(out, '');
    const runner = join(d, 'runner');
    mkdirSync(runner);
    const r = spawnSync('bash', ['-eo', 'pipefail', '-c', getStep?.run ?? 'exit 99'], {
      cwd: work, encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env['PATH'] ?? ''}`, RUNNER_TEMP: runner, GITHUB_OUTPUT: out, CLI_VERSION: version },
    });
    return {
      code: r.status, out: r.stdout + r.stderr, runner, fakeCli,
      npx: existsSync(log) ? readFileSync(log, 'utf8').trimEnd().split('\n') : null,
      output: readFileSync(out, 'utf8'),
    };
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

describe('QA-2 the Action runs the published CLI', () => {
  it('QA-2.1 no step installs the workspace, installs pnpm or builds', () => {
    const text = read('action.yml');
    for (const s of steps) {
      const run = s.run ?? '';
      expect(run, s.name).not.toMatch(/\bpnpm\b/);
      expect(run, s.name).not.toMatch(/\bnpm (?:install|i|ci)\b/);
      expect(run, s.name).not.toMatch(/\bbuild\b/);
    }
    expect(text).not.toContain('packages/cli/dist');
    expect(text).not.toContain('github.action_path');
    expect(text).not.toContain('packageManager');
  });

  it('QA-2.1 the CLI comes from npx -y @exorcist-98/cli at the version input, through an env var', () => {
    expect(getStep?.name).toBe('Get Exorcist 98');
    expect(getStep?.env?.['CLI_VERSION']).toBe('${{ inputs.version }}');
    expect(getStep?.run).toContain('npx -y -p "@exorcist-98/cli@$CLI_VERSION"');
    // It comes right after Node is set up and before anything runs the CLI.
    expect(steps.map((s) => s.name ?? s.uses).slice(0, 3)).toEqual(['actions/setup-node@v7', 'Get Exorcist 98', 'Scan']);
  });

  it('QA-2.2 the version input default is the CLI version at this commit', () => {
    expect(action.inputs['version']?.default).toBe(cliVersion);
    expect(read('action.yml')).toContain(`default: "${cliVersion}"`);
  });

  it('QA-2.3 every step that runs the CLI gets it from the Get step', () => {
    const users = steps.filter((s) => /\$EXORCIST_CLI\b/.test(s.run ?? ''));
    expect(users.map((s) => s.name)).toEqual(['Scan', 'Check exorcist.lock', 'Fail on findings']);
    for (const s of users) expect(s.env?.['EXORCIST_CLI'], s.name).toBe('${{ steps.cli.outputs.path }}');
  });

  it('QA-2.3 the Get step runs npx from an empty folder outside the workspace and records the path', () => {
    const r = runGet(cliVersion);
    expect(r.code, r.out).toBe(0);
    expect(r.npx?.[0]).toBe(join(r.runner, 'exorcist-npx'));
    expect(r.npx?.slice(1)).toEqual(['-y', '-p', `@exorcist-98/cli@${cliVersion}`, '-c', 'command -v exorcist']);
    expect(r.output).toContain(`path=${r.fakeCli}`);
  });

  it('QA-2.3 a version that is not exact (a tag, a range, a path) is refused before npx runs', () => {
    for (const v of ['latest', '^0.3.0', 'file:../evil', '0.3', '', '1.2.3 --registry=https://registry.example.invalid']) {
      const r = runGet(v);
      expect(r.code, v).toBe(2);
      expect(r.out, v).toContain('::error');
      expect(r.npx, v).toBeNull();
    }
  });

  it('QA-2.4 every input and output is still there, untrusted input reaches no script directly', () => {
    for (const i of ['path', 'fail-on', 'ignore', 'baseline', 'comment', 'upload-sarif', 'lock-check', 'lock-config', 'version']) {
      expect(action.inputs[i], i).toBeDefined();
    }
    expect(action.outputs['sarif-file']?.value).toBe('${{ steps.report.outputs.sarif }}');
    for (const s of steps) expect(s.run ?? '', s.name).not.toMatch(/\$\{\{\s*inputs\./);
  });
});
