/**
 * m18-fixup5 through the shared guards the hooks call. The detailed cases are in
 * packages/core/src/__tests__/m18-fixup5.test.ts.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decideRunScripts, decideShellRead } from '@exorcist-98/core';

const dirs: string[] = [];
const saved = process.env['EXORCIST_USER_DIR'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved;
});
function setup(): { parent: string; project: string; keys: string } {
  const parent = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx5cli-')));
  dirs.push(parent);
  const keys = join(parent, '.config', 'exorcist-98');
  mkdirSync(keys, { recursive: true });
  writeFileSync(join(keys, 'shield.key'), 'ab'.repeat(32));
  const project = join(parent, 'project');
  mkdirSync(join(project, 'src'), { recursive: true });
  writeFileSync(join(project, 'README.md'), '# demo\n');
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'demo', scripts: { build: 'echo build', test: 'echo test' } }));
  writeFileSync(join(project, 'Makefile'), 'all:\n\techo ok\n');
  process.env['EXORCIST_USER_DIR'] = keys;
  return { parent, project, keys };
}
const shell = (cwd: string, command: string, toolCwd?: string) => ({
  hook_event_name: 'PreToolUse', cwd, tool_name: 'execute_bash', tool_input: toolCwd === undefined ? { command } : { command, cwd: toolCwd },
});

describe('m18-fixup5 benign commands stay allowed (FX5-4.1)', () => {
  it('the false-positive set passes the run guard and the shell read guard', () => {
    const { project } = setup();
    const benign = [
      'git status', 'npm run build', 'npm test', 'docker build .', 'docker ps', 'docker run --rm alpine echo hi', 'kubectl get pods', 'terraform fmt', 'brew install jq', 'cargo build', 'go test ./...',
      'cat README.md', 'grep -rn foo src', 'ls ~', 'ls ~/.config', 'pytest', 'make', 'gh pr list',
    ];
    for (const c of benign) {
      expect(decideRunScripts(shell(project, c), project).block, `run: ${c}`).toBe(false);
      expect(decideShellRead(shell(project, c), [], { cwd: project }, project).exitCode, `read: ${c}`).toBe(0);
    }
    // m18-fixup6 (FX6-5): aws left the table, so it is blocked with the known-programs.json hint
    const aws = decideRunScripts(shell(project, 'aws s3 ls'), project);
    expect(aws.block).toBe(true);
    expect(JSON.stringify(aws)).toContain('known-programs.json');
  });
});

describe('m18-fixup5 through the guards', () => {
  it('FX5-1: the run guard refuses forms that run project code or reach the host', () => {
    const { project } = setup();
    for (const c of ['docker volume create v', 'docker buildx bake', 'kubectl config set users.x.exec.command ./r', 'gh alias import f', 'terraform plan', 'docker run -v data:/d alpine ls']) {
      expect(decideRunScripts(shell(project, c), project).block, c).toBe(true);
    }
  });

  it('FX5-2: the event folder, not the process folder, decides what is inside the project', () => {
    const { project, parent } = setup();
    const elsewhere = join(parent, 'elsewhere');
    mkdirSync(elsewhere);
    const c = `export GIT_CONFIG_GLOBAL=${elsewhere}/k; git log`;
    expect(decideRunScripts(shell(project, c), project).block).toBe(false);
    expect(decideRunScripts(shell(project, c, elsewhere), project).block).toBe(true);
    expect(decideRunScripts(shell(elsewhere, c), project).block).toBe(true);
    expect(decideRunScripts(shell(project, 'export GIT_CONFIG_GLOBAL=./kc; git log'), project).block).toBe(true);
    // m18-fixup6 (FX6-4): a table tool's variable is blocked whatever its value
    expect(decideRunScripts(shell(project, `export KUBECONFIG=${elsewhere}/k; kubectl get pods`), project).block).toBe(true);
  });

  it('FX5-3: the shell read guard refuses globs that could match the key folder', () => {
    const { project, parent } = setup();
    for (const c of [`cat ${parent}/.config/{.,exorcist-98}/shield.key`, `cat ${parent}/.config/exorcist-9[0-9]/shield.key`, `ls ${parent}/.config/*/settings.json`, `cat ${parent}/.con{fig,x}/exo*/shield.key`]) {
      expect(decideShellRead(shell(project, c), [], { cwd: project }, project).exitCode, c).toBe(2);
    }
    expect(decideShellRead(shell(project, 'ls src/*.ts'), [], { cwd: project }, project).exitCode).toBe(0);
  });
});
