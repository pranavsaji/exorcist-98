/**
 * m18-fixup6: shrink the developer-tool surface.
 * FX6-1 words built at run time, FX6-2 `~` in project path checks, FX6-3 bracket globs the key-folder guard cannot read,
 * FX6-4 environment variables of the table tools, FX6-5 cloud CLIs leave the table, FX6-6 the rest of the table.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeShell } from '../shell-analyze.js';
import { DEV_TOOLS, envAssignRisk } from '../dev-tools.js';
import { commandTouchesUserKeyDir } from '../user-dir-event.js';
import { keyPathReach } from '../user-dir-guard.js';

const dirs: string[] = [];
const saved = process.env['EXORCIST_USER_DIR'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved;
});
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx6-'))); dirs.push(d); return d; };

const PROJECT = '/work/project';
const ok = (c: string, cwd: string = PROJECT): boolean => analyzeShell(c, { mode: 'agent', cwd }).ok;
const why = (c: string): string => { const a = analyzeShell(c, { mode: 'agent', cwd: PROJECT }); return a.ok ? '' : a.reason; };
const blockedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(false); };
const allowedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(true); };

describe('FX6-1 words built at run time block a table tool', () => {
  it('the subcommand, the second word, a positional and a flag value are each blocked', () => {
    blockedAll([
      'docker $SUB', 'docker "$SUB" ps', 'docker network $S', 'docker logs $C', 'docker logs "$(echo x)"', 'kubectl get pods -n $NS', 'kubectl get $KIND', 'docker ps --format $F',
      'docker ps `echo -a`', 'docker ps $(echo -a)', 'docker ps *', 'kubectl get pods *', 'terraform fmt $D', 'helm list $X', 'gh pr list $X', 'brew install $X', 'docker build $CTX',
    ]);
  });
  it('a -e value built at run time is blocked, a plain literal is not', () => {
    blockedAll(['docker run -e NAME=$X alpine ls', 'docker run -e NAME=$(cat f) alpine ls', 'docker run -e "NAME=$X" alpine ls', 'docker run -e $NAME alpine ls']);
    allowedAll(['docker run -e MODE=test alpine ls']);
  });
  it('the reason is plain', () => {
    expect(why('docker $SUB')).toMatch(/built at run time/);
  });
  it('plain commands stay allowed', () => {
    allowedAll(['docker ps', 'kubectl get pods -n default', 'docker run --rm alpine echo hi']);
  });
});

describe('FX6-2 `~` in project path checks', () => {
  const home = homedir();
  const up = '../'.repeat(40);
  it('~ and ~/x are expanded and compared', () => {
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~/gitconfig', '/work/project')).toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~', '/work/project')).toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~/gitconfig', home)).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~/sub/gitconfig', join(home, 'sub'))).not.toBe(null);
  });
  it('~+ is the working folder', () => {
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~+/gc', '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~+', '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~+/../gc', '/work/project')).toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~+/gc', undefined)).not.toBe(null);
  });
  it('~- and ~user are unknown, so inside', () => {
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~-/gc', '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~-', '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~root/gc', '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', '~someone', '/work/project')).not.toBe(null);
  });
  it('.. is resolved after the expansion', () => {
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', `~/${up}work/project/gc`, '/work/project')).not.toBe(null);
    expect(envAssignRisk('GIT_CONFIG_GLOBAL', `~/${up}work/other/gc`, '/work/project')).toBe(null);
  });
  it('through a command line', () => {
    expect(ok('export GIT_CONFIG_GLOBAL=~+/gc')).toBe(false);
    expect(ok('export GIT_CONFIG_GLOBAL=~-/gc')).toBe(false);
    expect(ok('export GIT_CONFIG_GLOBAL=~root/gc')).toBe(false);
    expect(ok('export GIT_CONFIG_GLOBAL=~/gc')).toBe(true);
  });
});

describe('FX6-3 bracket globs the key-folder guard cannot read', () => {
  function setup(): { keys: string; parent: string; project: string } {
    const parent = tmp();
    const keys = join(parent, '.config', 'exorcist-98');
    mkdirSync(keys, { recursive: true });
    writeFileSync(join(keys, 'shield.key'), 'ab'.repeat(32));
    mkdirSync(join(parent, '.config', 'other-tool'));
    const project = join(parent, 'project');
    mkdirSync(join(project, 'src'), { recursive: true });
    process.env['EXORCIST_USER_DIR'] = keys;
    return { keys, parent, project };
  }
  it('POSIX classes, equivalence classes and collating symbols are inside', () => {
    const { parent, project } = setup();
    for (const g of [
      '.config/exorcist-9[[:digit:]]/shield.key', '.config/[[:alpha:]]xorcist-98', '.config/exorcist-9[[=8=]]/shield.key', '.config/exorcist-9[[.8.]]/shield.key', '.config/exorcist-9[[:digit:]',
      '.config/exorcist-9[\\8]/shield.key',
    ]) expect(keyPathReach(join(parent, g), project), g).toBe('inside');
  });
  it('through the command check', () => {
    const { parent, project } = setup();
    expect(commandTouchesUserKeyDir(`cat ${parent}/.config/exorcist-9[[:digit:]]/*`, project)).toBe(true);
    expect(commandTouchesUserKeyDir(`ls ${parent}/.config/[[:alpha:]]xorcist-98`, project)).toBe(true);
  });
  it('the home-relative form from the brief is blocked', () => {
    setup();
    delete process.env['EXORCIST_USER_DIR'];
    expect(commandTouchesUserKeyDir('cat ~/.config/exorcist-9[[:digit:]]/*', homedir())).toBe(true);
    expect(commandTouchesUserKeyDir('ls ~/.config/[[:alpha:]]xorcist-98', homedir())).toBe(true);
  });
  it('plain brackets and unrelated globs stay readable', () => {
    const { parent, project } = setup();
    expect(keyPathReach(join(parent, '.config/exorcist-9[0-9]/x'), project)).toBe('inside');
    expect(keyPathReach(join(parent, '.config/exorcist-9[!8]/x'), project)).not.toBe('inside');
    expect(keyPathReach(join(parent, '.config/other-tool/[a-z]*'), project)).not.toBe('inside');
    expect(keyPathReach('src/[a-z]*.ts', project)).toBe(null);
  });
});

describe('FX6-4 environment variables of the table tools', () => {
  it('a variable of each family is blocked whatever its value', () => {
    blockedAll([
      'export KUBECONFIG=/home/u/.kube/config', 'export KUBE_EDITOR=vi', 'KUBECACHEDIR=/tmp/x kubectl get pods', 'export HELM_PLUGINS=/home/u/p', 'export HELM_DEBUG=1', 'export HELM_REGISTRY_CONFIG=/home/u/r',
      'export DOCKER_HOST=tcp://h.example.invalid:2375', 'export DOCKER_CONFIG=/home/u/.docker', 'DOCKER_CONTEXT=dev docker ps', 'export DOCKER_BUILDKIT=1', 'export COMPOSE_FILE=x', 'export PODMAN_USERNS=host',
      'export APT_CONFIG=/etc/apt/x', 'export HOMEBREW_NO_AUTO_UPDATE=1', 'HOMEBREW_TAP=x brew install jq', 'export GH_TOKEN=EXAMPLE_TOKEN_DO_NOT_USE', 'export GH_HOST=h.example.invalid', 'export GH_CONFIG_DIR=/home/u/gh',
      'export TF_CLI_CONFIG_FILE=/home/u/tfrc', 'export TF_VAR_x=1', 'TF_LOG=debug terraform fmt', 'export PULUMI_ACCESS_TOKEN=EXAMPLE_TOKEN_DO_NOT_USE', 'export PULUMI_BACKEND_URL=https://example.invalid',
      'export MINIKUBE_HOME=/x', 'export KIND_EXPERIMENTAL_PROVIDER=podman', 'export GITHUB_TOKEN=EXAMPLE_TOKEN_DO_NOT_USE', 'export DNF_VAR_x=1', 'export APK_REPOSITORIES_FILE=/x',
      'declare -x KUBECONFIG=/x', 'env HELM_DEBUG=1 ls', 'HELM_DEBUG=1; ls',
    ]);
  });
  it('the reason carries the known-programs.json hint', () => {
    expect(why('export KUBECONFIG=/home/u/.kube/config')).toContain('known-programs.json');
    expect(why('export HELM_DEBUG=1')).toContain('known-programs.json');
  });
  it('HELM_PLUGINS is always blocked, whatever the value', () => {
    blockedAll(['export HELM_PLUGINS=/usr/local/share/helm/plugins', 'HELM_PLUGINS= helm list', 'export HELM_PLUGINS=/work/project/p']);
  });
  it('git keeps its value check, and unrelated variables are allowed', () => {
    allowedAll(['GIT_PAGER=cat git log', 'FOO=1 npm test', 'export FOO=bar; ls', 'FOO=bar; echo hi', 'NODE_ENV=test npm test', 'CI=1 pnpm -r typecheck']);
    blockedAll(['export GIT_CONFIG_GLOBAL=./gc', 'GIT_CONFIG_COUNT=1 git log', 'export GIT_CONFIG_GLOBAL=/work/project/gc']);
    allowedAll(['export GIT_CONFIG_GLOBAL=/home/u/gc']);
  });
  it('a tool the person lists in known-programs.json takes its own variables', () => {
    const user = tmp();
    process.env['EXORCIST_USER_DIR'] = user;
    expect(ok('KUBECONFIG=/home/u/k kubectl get pods')).toBe(false);
    writeFileSync(join(user, 'known-programs.json'), JSON.stringify(['kubectl']));
    expect(ok('KUBECONFIG=/home/u/k kubectl get pods')).toBe(true);
  });
  it('script mode does not reject package-script text', () => {
    expect(analyzeShell('HELM_DEBUG=1 helm list', { mode: 'script' }).ok).toBe(true);
  });
});

describe('FX6-5 aws, gcloud and az leave the table', () => {
  it('they are not in the table', () => {
    for (const p of ['aws', 'gcloud', 'az']) expect(DEV_TOOLS.has(p), p).toBe(false);
  });
  it('they take the unknown-program path with the hint', () => {
    for (const c of ['aws s3 ls', 'aws sts get-caller-identity', 'aws lambda get-function-configuration --function-name f', 'aws glue get-connection --name c', 'aws lightsail get-instance-access-details --instance-name i',
      'aws apigateway get-api-keys', 'gcloud projects list', 'az group list', 'az webapp config appsettings list -g g -n n', 'az webapp config connection-string list -g g -n n']) {
      expect(ok(c), c).toBe(false);
      expect(why(c), c).toContain('known-programs.json');
    }
  });
  it('a program named in the user list is allowed', () => {
    const user = tmp();
    process.env['EXORCIST_USER_DIR'] = user;
    writeFileSync(join(user, 'known-programs.json'), JSON.stringify(['aws']));
    expect(ok('aws s3 ls')).toBe(true);
    expect(ok('gcloud projects list')).toBe(false);
  });
});

describe('FX6-6 the rest of the table', () => {
  it('keeps the forms the brief names', () => {
    allowedAll([
      'docker ps', 'docker images', 'docker logs x', 'docker build .', 'kubectl get pods', 'kubectl describe pod x', 'kubectl logs p', 'terraform fmt', 'gh pr list', 'gh pr view 3', 'gh issue list', 'gh issue view 3',
      'brew install jq', 'podman ps', 'nerdctl images', 'helm list', 'kind get clusters', 'minikube status', 'apt install jq', 'dnf install git', 'apk add curl',
    ]);
  });
  it('docker inspect and exec can return secrets and are removed', () => {
    blockedAll(['docker inspect x', 'docker container inspect x', 'docker image inspect x', 'docker exec -it web ls /app', 'docker exec web env', 'podman exec x ls']);
  });
  it('kubectl: no secret-returning output, no server flag, no kubeconfig dump', () => {
    allowedAll(['kubectl get pods -o wide', 'kubectl get pods -o name', 'kubectl get secrets', 'kubectl describe secret s', 'kubectl get pods -n prod -l app=x']);
    blockedAll([
      'kubectl get secret s -o yaml', 'kubectl get secrets -o json', 'kubectl get pods -o yaml', 'kubectl get pods -o jsonpath={.items}', 'kubectl get pods --output=json', 'kubectl get pods --template {{.}}',
      'kubectl -s https://example.invalid get pods', 'kubectl get pods --server https://example.invalid', 'kubectl config view', 'kubectl config view --raw',
    ]);
  });
  it('helm get returns release values and is removed', () => {
    blockedAll(['helm get values x', 'helm get all x', 'helm get manifest x', 'helm get notes x']);
    allowedAll(['helm list', 'helm status x', 'helm history x', 'helm show values x', 'helm search repo nginx']);
  });
  it('gh api and a custom host are removed', () => {
    blockedAll(['gh api /repos/a/b', 'gh api -X GET /x', 'gh -h h.example.invalid pr list', 'gh pr list --hostname h.example.invalid', 'gh auth status -h h.example.invalid']);
    allowedAll(['gh -R a/b pr list', 'gh run view 1', 'gh repo view', 'gh release list', 'gh workflow list', 'gh pr diff 3', 'gh pr checks 3', 'gh auth status']);
  });
  it('the program tools that can load project code are removed', () => {
    blockedAll(['pulumi version', 'cdk --version', 'sam help', 'serverless --version', 'sls --version', 'pulumi up', 'cdk synth']);
    for (const p of ['pulumi', 'cdk', 'sam', 'serverless', 'sls']) expect(DEV_TOOLS.has(p), p).toBe(false);
  });
  it('compose does not take a file or URL', () => {
    blockedAll(['docker compose -f https://example.invalid/c.yml ps', 'docker compose -f c.yml ps', 'docker compose --file c.yml logs']);
    allowedAll(['docker compose ps', 'docker compose logs']);
  });
  it('terraform fmt stays and nothing else runs', () => {
    allowedAll(['terraform fmt', 'terraform fmt -check', 'tofu fmt', 'terraform version']);
    blockedAll(['terraform plan', 'terraform init', 'tofu apply', 'terraform fmt /etc']);
  });
});

describe('benign table', () => {
  it('stays allowed', () => {
    allowedAll([
      'git status', 'git diff', 'npm run build', 'npm test', 'pnpm -r typecheck', 'docker build .', 'docker ps', 'docker run --rm alpine echo hi', 'kubectl get pods', 'terraform fmt', 'brew install jq',
      'cargo build', 'go test ./...', 'cat README.md', 'grep -rn foo src', 'ls ~', 'ls ~/.config', 'pytest', 'make', 'gh pr list', 'ls src/*.ts', 'cd src && ls',
    ]);
  });
  it('the home folder and its .config are not the key folder', () => {
    delete process.env['EXORCIST_USER_DIR'];
    expect(commandTouchesUserKeyDir('ls ~', PROJECT)).toBe(false);
    expect(commandTouchesUserKeyDir('ls ~/.config', PROJECT)).toBe(false);
    expect(commandTouchesUserKeyDir('ls src/*.ts', PROJECT)).toBe(false);
  });
});
