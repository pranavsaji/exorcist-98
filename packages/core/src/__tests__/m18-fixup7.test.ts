/**
 * m18-fixup7: FX7-1 repeated last-wins flags, FX7-2 a listed tool unlocks its family only for itself and keeps the value check.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeShell } from '../shell-analyze.js';

const dirs: string[] = [];
const saved = process.env['EXORCIST_USER_DIR'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved;
});
const PROJECT = '/work/project';
const ok = (c: string): boolean => analyzeShell(c, { mode: 'agent', cwd: PROJECT }).ok;
const blockedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(false); };
const allowedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(true); };
function listed(...programs: string[]): void {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx7-')));
  dirs.push(d);
  process.env['EXORCIST_USER_DIR'] = d;
  writeFileSync(join(d, 'known-programs.json'), JSON.stringify(programs));
}

describe('FX7-1 repeated output flags', () => {
  it('every -o or --output must be wide or name', () => {
    blockedAll([
      'kubectl get secret x -o wide -o yaml', 'kubectl get secret x -o yaml -o wide', 'kubectl get secret x -o name --output json', 'kubectl get secret x --output=wide --output=json',
      'kubectl get secret x -o wide -oyaml', 'kubectl get secret x -oyaml -o wide', 'kubectl get secret x -o=yaml', 'kubectl get secret x -o wide -o=yaml', 'kubectl get secret x -owide --output=json',
      'kubectl get secret x -oyaml', 'kubectl get secret x --output=json', 'kubectl get pods -o wide -o',
    ]);
  });
  it('wide and name stay allowed, repeated or alone', () => {
    allowedAll(['kubectl get pods -o wide', 'kubectl get pods -o name', 'kubectl get pods -owide', 'kubectl get pods -o wide -o name', 'kubectl get pods --output=wide -o name', 'kubectl get pods']);
  });
  it('the last --entrypoint is the command that is followed', () => {
    blockedAll(['docker run --entrypoint ls --entrypoint rogue-tool alpine', 'docker run --entrypoint=ls --entrypoint=rogue-tool alpine']);
    allowedAll(['docker run --entrypoint rogue-tool --entrypoint ls alpine', 'docker run --entrypoint ls alpine']);
  });
});

describe('FX7-2 a listed tool keeps the value check and unlocks only itself', () => {
  it('a listed kubectl with KUBECONFIG inside the project or built at run time is blocked', () => {
    listed('kubectl');
    blockedAll(['KUBECONFIG=./kc kubectl get pods', 'KUBECONFIG=kc kubectl get pods', 'KUBECONFIG=/work/project/kc kubectl get pods', 'KUBECONFIG=$X kubectl get pods', 'KUBECONFIG=$(pwd)/kc kubectl get pods',
      'export KUBECONFIG=./kc', 'export KUBECONFIG=/home/u/a:./kc']);
  });
  it('a listed kubectl with KUBECONFIG outside the project is allowed', () => {
    listed('kubectl');
    allowedAll(['KUBECONFIG=/home/u/.kube/config kubectl get pods', 'export KUBECONFIG=/home/u/.kube/config']);
    expect(ok('export KUBECONFIG=/home/u/.kube/config; kubectl get pods')).toBe(true);
  });
  it('a listed helm does not unlock KUBECONFIG for kubectl', () => {
    listed('helm');
    expect(ok('KUBECONFIG=/home/u/.kube/config kubectl get pods')).toBe(false);
    expect(ok('export KUBECONFIG=/home/u/.kube/config; kubectl get pods')).toBe(false);
    expect(ok('KUBECONFIG=/home/u/.kube/config helm list')).toBe(true);
  });
  it('HELM_PLUGINS stays always blocked', () => {
    listed('helm', 'kubectl');
    blockedAll(['export HELM_PLUGINS=/usr/local/share/helm/plugins', 'HELM_PLUGINS=/home/u/p helm list']);
  });
  it('config, endpoint and tool variables of other families are value checked', () => {
    listed('docker', 'helm', 'terraform', 'gh');
    blockedAll(['DOCKER_CONFIG=./dc docker ps', 'DOCKER_HOST=unix://./d.sock docker ps', 'DOCKER_HOST=$H docker ps', 'HELM_REGISTRY_CONFIG=./r helm list', 'HELM_DEBUG=$X helm list',
      'export TF_CLI_CONFIG_FILE=./tfrc', 'GH_CONFIG_DIR=./gh gh pr list', 'GH_TOKEN=$T gh pr list', 'GH_HOST=$H gh pr list']);
    allowedAll(['DOCKER_CONFIG=/home/u/.docker docker ps', 'DOCKER_HOST=tcp://h.example.invalid:2375 docker ps', 'HELM_DEBUG=1 helm list', 'GH_HOST=h.example.invalid gh pr list',
      'export TF_CLI_CONFIG_FILE=/home/u/tfrc']);
  });
  it('without a listing every variable of a family is still blocked', () => {
    listed();
    blockedAll(['KUBECONFIG=/home/u/.kube/config kubectl get pods', 'export HELM_DEBUG=1', 'DOCKER_HOST=tcp://h.example.invalid:2375 docker ps']);
  });
  it('a listed tool runs through a wrapper with its own variable', () => {
    listed('kubectl');
    expect(ok('env KUBECONFIG=./kc kubectl get pods')).toBe(false);
    expect(ok('env KUBECONFIG=/home/u/k kubectl get pods')).toBe(true);
  });
});

describe('benign table', () => {
  it('stays allowed', () => {
    listed();
    allowedAll([
      'git status', 'git diff', 'npm run build', 'npm test', 'pnpm -r typecheck', 'docker build .', 'docker ps', 'docker run --rm alpine echo hi', 'kubectl get pods', 'terraform fmt', 'brew install jq',
      'cargo build', 'go test ./...', 'cat README.md', 'grep -rn foo src', 'ls ~', 'ls ~/.config', 'pytest', 'make', 'gh pr list', 'ls src/*.ts', 'cd src && ls',
    ]);
  });
});
