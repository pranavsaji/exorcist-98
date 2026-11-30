/**
 * m18-fixup5: FX5-1 (allowlists per tool), FX5-2 (environment set earlier in the line, real folder) and
 * FX5-3 (key-folder glob matching fails closed).
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeShell } from '../shell-analyze.js';
import { commandTouchesUserKeyDir } from '../user-dir-event.js';
import { keyPathReach } from '../user-dir-guard.js';

const dirs: string[] = [];
const saved = process.env['EXORCIST_USER_DIR'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved;
});
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx5-'))); dirs.push(d); return d; };

const PROJECT = '/work/project';
const ok = (c: string, cwd: string = PROJECT): boolean => analyzeShell(c, { mode: 'agent', cwd }).ok;
const why = (c: string): string => { const a = analyzeShell(c, { mode: 'agent', cwd: PROJECT }); return a.ok ? '' : a.reason; };
const blockedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(false); };
const allowedAll = (list: string[]): void => { for (const c of list) expect(ok(c), c).toBe(true); };

describe('FX5-1.1 the default is block, with the hint', () => {
  it('an unknown subcommand, an unknown flag and an unknown global flag are blocked with the user-list hint', () => {
    blockedAll(['docker frobnicate', 'docker ps --made-up', 'docker --made-up ps', 'kubectl frobnicate', 'helm frobnicate', 'gh frobnicate', 'brew frobnicate']);
    for (const c of ['docker frobnicate', 'kubectl get pods --made-up', 'terraform plan']) expect(why(c), c).toContain('known-programs.json');
  });
});

describe('FX5-1.2 docker and podman', () => {
  it('allows the listed read and stop forms', () => {
    allowedAll([
      'docker ps', 'docker ps -a', 'docker images', 'docker image ls', 'docker logs x', 'docker logs -f --tail 20 x', 'docker inspect x', 'docker version', 'docker info', 'docker pull alpine',
      'docker stop x', 'docker rm x', 'docker rmi alpine', 'docker network ls', 'docker volume ls', 'docker system df', 'podman ps', 'podman images',
    ]);
  });
  it('blocks the other subcommands', () => {
    blockedAll([
      'docker volume create v', 'docker volume create --driver local --opt type=none --opt device=/ --opt o=bind v', 'docker buildx bake', 'docker plugin ls', 'docker context ls', 'docker --config ./c ps',
      'docker compose up', 'docker compose run web ls', 'docker-compose up', 'podman-compose up', 'docker network create n', 'docker system prune', 'docker commit x y', 'docker cp x:/a .',
    ]);
  });
  it('allows only the short run flag list and no mount', () => {
    allowedAll(['docker run --rm alpine echo hi', 'docker run --rm -it --name n -p 80:80 -w /app -e MODE=test alpine ls', 'docker run --entrypoint ls alpine -la', 'docker exec -it web ls /app', 'docker create --name n alpine ls']);
    blockedAll([
      'docker run -v data:/d alpine ls', 'docker run -v /etc:/x alpine ls', 'docker run --volume data:/d alpine ls', 'docker run --mount type=volume,source=data,target=/x alpine ls',
      'docker run --mount type=volume,source=d,target=/x,volume-opt=type=none,volume-opt=o=bind alpine ls', 'docker run --privileged alpine ls', 'docker run --network bridge alpine ls',
      'docker run --env-file vars alpine ls', 'docker run -e API_TOKEN=abc alpine ls', 'docker run -e X=$(cat f) alpine ls', 'docker run --entrypoint "$X" alpine', 'docker run --user root alpine ls',
    ]);
  });
  it('follows the inner command strictly', () => {
    expect(ok('docker run --rm alpine sh -c "echo hi"')).toBe(true);
    expect(ok('docker run --rm alpine some-unknown-tool')).toBe(false);
    expect(ok('docker run --rm alpine sh -c "$(echo hi)"')).toBe(false);
  });
  it('build: no secret, ssh or extra context, and files only inside the project', () => {
    allowedAll(['docker build .', 'docker build -t app .', 'docker build -f Dockerfile.dev .', 'docker buildx build -t app .', 'podman build -t x .']);
    blockedAll([
      'docker build --secret id=x,src=.env .', 'docker build --ssh default .', 'docker build --build-context o=./docs .', 'docker build -f /etc/Dockerfile .', 'docker build -f ../Dockerfile .',
      'docker build /etc', 'docker build ..', 'docker build https://example.invalid/x.git', 'docker build --build-arg API_TOKEN=abc .',
    ]);
  });
});

describe('FX5-1.3 kubectl', () => {
  it('allows the listed forms, with value flags modelled', () => {
    allowedAll([
      'kubectl get pods', 'kubectl describe pod x', 'kubectl logs p', 'kubectl version', 'kubectl api-resources', 'kubectl api-versions', 'kubectl explain pod', 'kubectl top pods',
      'kubectl config view', 'kubectl config get-contexts', 'kubectl config current-context', 'kubectl config use-context dev', 'kubectl -n exec get pods', 'kubectl --context dev get pods -o wide',
    ]);
  });
  it('blocks the other forms', () => {
    blockedAll([
      'kubectl --kubeconfig ./k get pods', 'kubectl get pods --kubeconfig=./k', 'kubectl config set users.x.exec.command ./run', 'kubectl config set-credentials u', 'kubectl apply -f x.yaml', 'kubectl apply -k .',
      'kubectl create ns x', 'kubectl exec p -- ls', 'kubectl -n prod exec p -- ls', 'kubectl debug p', 'kubectl cp p:/a .', 'kubectl port-forward p 80:80', 'kubectl kustomize .',
      'kubectl kustomize . --enable-alpha-plugins', 'kubectl plugin list', 'kubectl get pods -k .', 'kubectl delete pod x', 'kubectl edit x',
    ]);
  });
});

describe('FX5-1.4 helm', () => {
  it('allows the listed forms', () => {
    allowedAll(['helm list', 'helm -n prod list', 'helm status x', 'helm history x', 'helm version', 'helm repo list', 'helm search repo nginx', 'helm show values x', 'helm get values x']);
  });
  it('blocks the rest', () => {
    blockedAll(['helm template x ./c --post-renderer ./r', 'helm install x ./c', 'helm upgrade x ./c --post-renderer=./r', 'helm plugin list', 'helm repo update', 'helm --kubeconfig ./k list', 'helm list --post-renderer ./r']);
  });
});

describe('FX5-1.5 terraform, tofu and the program tools', () => {
  it('only fmt, version and help for terraform and tofu', () => {
    for (const t of ['terraform', 'tofu']) {
      allowedAll([`${t} fmt`, `${t} fmt -check`, `${t} version`, `${t} -help`]);
      blockedAll([`${t} plan`, `${t} providers lock -platform=linux_amd64`, `${t} show plan.out`, `${t} init`, `${t} validate`, `${t} fmt /etc`]);
    }
  });
  it('only version and help for pulumi, cdk, sam, serverless', () => {
    allowedAll(['pulumi version', 'cdk --version', 'sam help', 'serverless --version']);
    blockedAll(['pulumi up', 'cdk synth', 'sam build', 'serverless deploy', 'sls invoke local']);
  });
});

describe('FX5-1.6 aws, gcloud, az', () => {
  it('allows read-only forms', () => {
    allowedAll([
      'aws s3 ls', 'aws sts get-caller-identity', 'aws configure list', 'aws ec2 describe-instances', 'aws --profile dev s3 ls', 'aws iam list-users --output json',
      'gcloud projects list', 'gcloud compute instances list', 'gcloud --project p compute instances describe vm', 'az group list', 'az account show', 'az --subscription s vm list',
    ]);
  });
  it('blocks the rest', () => {
    blockedAll([
      'aws ssm start-session --target i-1', 'aws ecs execute-command --cluster c --task t --command ls', 'aws s3 cp a b', 'aws secretsmanager get-secret-value --secret-id x', 'aws ec2 describe-instances --cli-input-json file://x',
      'aws ec2 describe-instances --filters file://f', 'aws s3 ls --endpoint-url https://example.invalid', 'aws lambda invoke out.json',
      'gcloud compute ssh vm', 'gcloud cloud-shell ssh', 'gcloud auth print-access-token', 'gcloud compute instances delete vm', 'gcloud projects list --flags-file=x',
      'az vm run-command invoke', 'az extension add -n x', 'az login', 'az group delete -n x',
    ]);
  });
  it('blocks a config-file variable that points into the project', () => {
    blockedAll(['AWS_CONFIG_FILE=./cfg aws s3 ls', 'CLOUDSDK_CONFIG=./g gcloud projects list', 'AZURE_CONFIG_DIR=./a az group list']);
  });
});

describe('FX5-1.7 gh', () => {
  it('allows the listed read forms and models -R and -h as value flags', () => {
    allowedAll([
      'gh pr list', 'gh pr view 3', 'gh issue status', 'gh run view 1', 'gh repo view', 'gh release list', 'gh workflow list', 'gh pr diff 3', 'gh pr checks 3', 'gh auth status', 'gh api /repos/a/b',
      'gh -R a/b pr list', 'gh --repo a/b pr list', 'gh -R exec pr list', 'gh -h h.example.invalid pr list', 'gh auth status -h h.example.invalid', 'gh api -X GET /x', 'gh api --hostname h.example.invalid /x',
    ]);
  });
  it('blocks the rest', () => {
    blockedAll([
      'gh alias import f', 'gh alias list', 'gh alias set co "pr checkout"', 'gh extension list', 'gh extension install a/b', 'gh codespace ssh', 'gh ssh-key add k', 'gh pr merge 3', 'gh pr create',
      'gh api /x --input body.json', 'gh api -X POST /x', 'gh api -f a=b /x', 'gh pr list --web', 'gh --made-up pr list', 'gh auth token', 'gh auth status --show-token',
    ]);
  });
});

describe('FX5-1.8 brew and the system package managers', () => {
  it('plain names only', () => {
    allowedAll(['brew install jq', 'brew upgrade jq', 'brew uninstall jq', 'brew info jq', 'brew list', 'brew search jq', 'brew update', 'brew outdated', 'apt install jq', 'apt-get update', 'dnf install git', 'yum install httpd', 'apk add curl', 'apt search jq', 'apt show jq', 'apt list', 'apt remove jq']);
    blockedAll([
      'brew bundle', 'brew tap user/repo', 'brew install ./x.rb', 'brew install https://example.invalid/x.rb', 'brew install foo.rb', 'brew install user/tap/foo', 'brew install /tmp/x', 'brew install $X',
      'apt install ./x.deb', 'apt-get install /tmp/x.deb', 'dnf install x.rpm', 'apk add ./x.apk', 'yum install https://example.invalid/x.rpm', 'apt install -o APT::Update::Pre-Invoke::=x jq', 'apt purge jq', 'dnf install --setopt=x=y git',
    ]);
  });
});

describe('FX5-1.1 a table entry without an allowlist is not plain, a user-listed tool is', () => {
  it('kind and minikube have small lists', () => {
    allowedAll(['kind get clusters', 'kind version', 'minikube status']);
    blockedAll(['kind create cluster', 'minikube ssh', 'minikube mount a:b', 'minikube start']);
  });
  it('a program in the user list is plain', () => {
    const user = tmp();
    process.env['EXORCIST_USER_DIR'] = user;
    expect(ok('docker volume create v')).toBe(false);
    writeFileSync(join(user, 'known-programs.json'), JSON.stringify(['docker']));
    expect(ok('docker volume create v')).toBe(true);
  });
});

describe('FX5-2 environment set earlier in the line, and the real folder', () => {
  it('an export or assignment of a config variable into the project is blocked', () => {
    blockedAll([
      'export KUBECONFIG=./kc; kubectl get pods', 'export KUBECONFIG=./kc && kubectl get pods', 'KUBECONFIG=./kc; kubectl get pods', 'export HELM_PLUGINS=./p; helm list', 'export HELM_REGISTRY_CONFIG=./r',
      'export AWS_CONFIG_FILE=./c', 'export AWS_SHARED_CREDENTIALS_FILE=./c', 'export AWS_WEB_IDENTITY_TOKEN_FILE=./t', 'export CLOUDSDK_CONFIG=./g', 'export AZURE_CONFIG_DIR=./a', 'export DOCKER_CONFIG=./d',
      'export DOCKER_HOST=ssh://h.example.invalid', 'export GIT_CONFIG_GLOBAL=./gc', 'export GIT_CONFIG_COUNT=1', 'export KUBECONFIG="$X/k"', 'export KUBECONFIG=$(pwd)/k', 'export KUBECONFIG=/work/project/kc',
      'KUBECONFIG=./kc kubectl get pods',
    ]);
  });
  it('a value outside the project stays allowed, and so does an unrelated export', () => {
    allowedAll(['export KUBECONFIG=/home/u/.kube/config; kubectl get pods', 'export FOO=bar; ls', 'FOO=bar; echo hi', 'export AWS_CONFIG_FILE=/home/u/.aws/config; aws s3 ls', 'export KUBECONFIG=~/.kube/config']);
  });
  it('the folder of the event decides what is inside, not the process folder', () => {
    expect(ok('export KUBECONFIG=/other/k', '/work/project')).toBe(true);
    expect(ok('export KUBECONFIG=/other/k', '/other')).toBe(false);
    expect(ok('KUBECONFIG=/other/k kubectl get pods', '/other')).toBe(false);
    expect(ok('KUBECONFIG=/other/k kubectl get pods', '/work/project')).toBe(true);
  });
  it('a line with no folder treats a path that could be in the project as inside', () => {
    expect(analyzeShell('export KUBECONFIG=/other/k', { mode: 'agent' }).ok).toBe(false);
    expect(analyzeShell('export KUBECONFIG=~/k', { mode: 'agent' }).ok).toBe(true);
  });
  it('script mode does not reject package-script text', () => {
    expect(analyzeShell('export KUBECONFIG=./kc; kubectl get pods', { mode: 'script' }).ok).toBe(true);
  });
});

describe('FX5-3 key-folder glob matching fails closed', () => {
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
  it('brace, bracket and negated-bracket forms that can match the key folder are inside', () => {
    const { parent, project } = setup();
    for (const g of [
      '.config/{.,exorcist-98}/shield.key', '.config/{exorcist-98,x}/shield.key', '.config/exorcist-9[0-9]/shield.key', '.config/exorcist-9[!x]/shield.key', '.config/exorcist-9[^x]/shield.key',
      '.con{fig,x}/exo*/shield.key', '.config/{.,exorcist-98}', '.config/*/shield.key', '{.config,x}/exorcist-98/shield.key', '.config/{a,b/../exorcist-98}/shield.key', '.config/exorcist-{97,98}/shield.key', '.config/exorcist-@(98|99)/shield.key', '.config/exorcist-[9/shield.key',
    ]) {
      expect(keyPathReach(join(parent, g), project), g).toBe('inside');
    }
  });
  it('a glob that cannot match stays allowed', () => {
    const { parent, project } = setup();
    for (const g of ['.config/other-*/x', '.config/exorcist-9[!8]/x', '.config/{a,b}/x', '.conf{x,y}/x']) expect(keyPathReach(join(parent, g), project), g).not.toBe('inside');
    expect(keyPathReach('src/*.ts', project)).toBe(null);
  });
  it('through the command check', () => {
    const { parent, project } = setup();
    expect(commandTouchesUserKeyDir(`ls ${parent}/.config/*/settings.json`, project)).toBe(true);
    expect(commandTouchesUserKeyDir(`cat ${parent}/.config/{.,exorcist-98}/shield.key`, project)).toBe(true);
    expect(commandTouchesUserKeyDir('ls src/*.ts', project)).toBe(false);
  });
  it('too many alternatives fail closed', () => {
    const { parent, project } = setup();
    const many = `{${Array.from({ length: 40 }, (_, i) => `a${i}`).join(',')}}`;
    expect(keyPathReach(join(parent, `.config/${many}${many}/x`), project)).toBe('inside');
  });
});
