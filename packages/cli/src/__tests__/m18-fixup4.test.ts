/**
 * m18-fixup4, through the shared guards the hooks call: FX4-1/FX4-2 (shell analysis of developer tools) and
 * FX4-3 (the key folder and its ancestors). The detailed cases are in packages/core/src/__tests__/m18-fixup4.test.ts.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeShell, decideEnvWrite, decideShellRead } from '@exorcist-98/core';

const dirs: string[] = [];
const saved = process.env['EXORCIST_USER_DIR'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved;
});
function setup(): { parent: string; project: string } {
  const parent = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx4cli-')));
  dirs.push(parent);
  const keys = join(parent, 'keys');
  mkdirSync(keys);
  writeFileSync(join(keys, 'shield.key'), 'ab'.repeat(32));
  const project = join(parent, 'project');
  mkdirSync(project);
  process.env['EXORCIST_USER_DIR'] = keys;
  return { parent, project };
}
const shell = (cwd: string, command: string) => ({ hook_event_name: 'PreToolUse', cwd, tool_name: 'execute_bash', tool_input: { command } });

describe('m18-fixup4 through the guards', () => {
  it('FX4-1 and FX4-2: the shell analysis refuses host access and project-code tools, and allows the plain forms', () => {
    for (const c of ['docker run --privileged alpine ls', 'docker compose up', 'terraform plan', 'kubectl exec p -- ls', 'brew install ./x.rb', 'KUBECONFIG=./k kubectl get pods']) {
      expect(analyzeShell(c, { mode: 'agent' }).ok, c).toBe(false);
    }
    for (const c of ['docker build .', 'docker ps', 'docker run -v data:/d alpine ls', 'docker compose ps', 'terraform fmt', 'kubectl get pods', 'brew install jq']) {
      expect(analyzeShell(c, { mode: 'agent' }).ok, c).toBe(true);
    }
  });

  it('FX4-3: the shell read guard refuses a tree-wide command on a folder above the key folder, and allows ls of it', () => {
    const { parent, project } = setup();
    for (const c of [`grep -r . ${parent}`, `tar czf x.tgz ${parent}`, `find ${parent} -name x`, `cat ${parent}/ke*/shield.key`, 'rg secret ~']) {
      expect(decideShellRead(shell(project, c), [], { cwd: project }, project).exitCode, c).toBe(2);
    }
    for (const c of [`ls ${parent}`, 'ls ~', 'grep -r foo src', 'cat notes.txt']) {
      expect(decideShellRead(shell(project, c), [], { cwd: project }, project).exitCode, c).toBe(0);
    }
  });

  it('FX4-3: the write guard refuses moving or removing a folder above the key folder', () => {
    const { parent, project } = setup();
    for (const c of [`mv ${parent} x`, `rm -r ${parent}`, `cp -r ${parent} /tmp/x`]) {
      expect(decideEnvWrite(shell(project, c), [], { cwd: project }), c).toMatchObject({ block: true, why: 'user-dir' });
    }
    expect(decideEnvWrite(shell(project, 'echo x > out.txt'), [], { cwd: project })).toEqual({ block: false });
  });
});
