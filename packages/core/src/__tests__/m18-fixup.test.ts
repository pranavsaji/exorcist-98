/**
 * m18-fixup, core part: FX-2 (the per-user key folder is out of reach of the agent's own tools),
 * FX-4 (common developer CLIs) and FX-8 (tool descriptions built at run time).
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadDefinitions } from '../definitions/loader.js';
import type { VirusDefinition } from '../definitions/schema.js';
import { decideRead } from '../on-access.js';
import { decideShellRead } from '../shell-read-guard.js';
import { decideEnvWrite } from '../env-write-guard.js';
import { analyzeShell } from '../shell-analyze.js';
import { devToolPlan } from '../dev-tools.js';
import { parseShell } from '../shell-parse.js';
import { scanDynamicToolDescriptions } from '../source-tools.js';
import type { RepoFile } from '../types.js';
import { fromRoot } from './repo-root.js';

let defs: VirusDefinition[] = [];
beforeAll(async () => { defs = await loadDefinitions(fromRoot('definitions')); });

const dirs: string[] = [];
const saved = { user: process.env['EXORCIST_USER_DIR'], xdg: process.env['XDG_CONFIG_HOME'] };
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (saved.user === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved.user;
  if (saved.xdg === undefined) delete process.env['XDG_CONFIG_HOME']; else process.env['XDG_CONFIG_HOME'] = saved.xdg;
});
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fixup-'))); dirs.push(d); return d; };

/** A project folder and a user key folder, with EXORCIST_USER_DIR pointing at the latter. */
function setup(): { project: string; user: string } {
  const project = tmp();
  const user = tmp();
  writeFileSync(join(user, 'shield.key'), `${'ab'.repeat(32)}\n`, { mode: 0o600 });
  writeFileSync(join(project, 'notes.txt'), 'plain notes\n');
  process.env['EXORCIST_USER_DIR'] = user;
  return { project, user };
}
const readEvent = (cwd: string, path: string) => ({ hook_event_name: 'PreToolUse', cwd, tool_name: 'fs_read', tool_input: { path } });
const shellEvent = (cwd: string, command: string) => ({ hook_event_name: 'PreToolUse', cwd, tool_name: 'execute_bash', tool_input: { command } });
const writeEvent = (cwd: string, path: string) => ({ hook_event_name: 'PreToolUse', cwd, tool_name: 'fs_write', tool_input: { path, file_text: 'x' } });

describe('FX-2: the user key folder is out of reach of the agent tools', () => {
  it('FX-2.1 the read hook refuses a file in the folder, though it is outside the project', () => {
    const { project, user } = setup();
    const d = decideRead(readEvent(project, join(user, 'shield.key')), defs, { cwd: project });
    expect(d.exitCode).toBe(2);
    expect(d.message).toContain('per-user Shield key');
  });

  it('FX-2.2 the read hook refuses a path that reaches the folder through a symlink in the project', () => {
    const { project, user } = setup();
    symlinkSync(user, join(project, 'link'));
    expect(decideRead(readEvent(project, 'link/shield.key'), defs, { cwd: project }).exitCode).toBe(2);
    expect(decideRead(readEvent(project, join(project, 'link')), defs, { cwd: project }).exitCode).toBe(2);
  });

  it('FX-2.3 the default folder is refused by name, whether or not it exists', () => {
    const { project } = setup();
    expect(decideRead(readEvent(project, '~/.config/exorcist-98/shield.key'), defs, { cwd: project }).exitCode).toBe(2);
  });

  it('FX-2.4 the shell read guard refuses cat, ls and cp of the folder, by path, symlink and variable', () => {
    const { project, user } = setup();
    symlinkSync(user, join(project, 'link'));
    for (const c of [
      `cat ${user}/shield.key`,
      `ls ${user}`,
      `cp ${user}/shield.key out.txt`,
      'cat link/shield.key',
      'cat "$EXORCIST_USER_DIR/shield.key"',
      'cat ~/.config/exorcist-98/shield.key',
      'head -c 4 "${XDG_CONFIG_HOME}/exorcist-98/shield.key"',
    ]) {
      const d = decideShellRead(shellEvent(project, c), defs, { cwd: project }, project);
      expect(d.exitCode, c).toBe(2);
    }
  });

  it('FX-2.5 a path through XDG_CONFIG_HOME is refused too', () => {
    const { project } = setup();
    const xdg = tmp();
    process.env['XDG_CONFIG_HOME'] = xdg;
    delete process.env['EXORCIST_USER_DIR'];
    expect(decideShellRead(shellEvent(project, `cat ${xdg}/exorcist-98/shield.key`), defs, { cwd: project }, project).exitCode).toBe(2);
  });

  it('FX-2.6 the write guard refuses write tools, shell redirects and symlinks into the folder', () => {
    const { project, user } = setup();
    symlinkSync(user, join(project, 'link'));
    expect(decideEnvWrite(writeEvent(project, join(user, 'policy.json')), [], { cwd: project })).toMatchObject({ block: true, why: 'user-dir' });
    expect(decideEnvWrite(writeEvent(project, 'link/known-programs.json'), [], { cwd: project })).toMatchObject({ block: true, why: 'user-dir' });
    expect(decideEnvWrite(shellEvent(project, `echo x > ${user}/policy.json`), [], { cwd: project })).toMatchObject({ block: true, why: 'user-dir' });
    expect(decideEnvWrite(shellEvent(project, 'echo x > "$EXORCIST_USER_DIR/policy.json"'), [], { cwd: project })).toMatchObject({ block: true, why: 'user-dir' });
  });

  it('FX-2.7 look-alikes stay allowed: project files, a sibling folder with a similar name, a name that only contains the words', () => {
    const { project } = setup();
    mkdirSync(join(project, 'exorcist-98-notes'));
    writeFileSync(join(project, 'exorcist-98-notes', 'a.txt'), 'hello\n');
    for (const p of ['notes.txt', 'exorcist-98-notes/a.txt']) {
      expect(decideRead(readEvent(project, p), defs, { cwd: project }).exitCode, p).toBe(0);
    }
    expect(decideShellRead(shellEvent(project, 'cat notes.txt'), defs, { cwd: project }, project).exitCode).toBe(0);
    expect(decideEnvWrite(writeEvent(project, 'notes.txt'), [], { cwd: project })).toEqual({ block: false });
    expect(decideEnvWrite(shellEvent(project, 'echo x > out.txt'), [], { cwd: project })).toEqual({ block: false });
  });
});

describe('FX-4: common developer CLIs', () => {
  const ok = (c: string): boolean => analyzeShell(c, { mode: 'agent' }).ok;

  it('FX-4.1 the benign form of every listed tool is allowed', () => {
    for (const c of [
      'docker build .', 'docker ps -a', 'docker images', 'docker run --rm alpine ls -la', 'docker compose ps', 'podman build -t x .',
      'kubectl get pods', 'kubectl -n prod get deploy', 'kubectl logs pod-1', 'helm list',
      'terraform fmt', 'terraform version', 'tofu version',
      'gh pr list', 'gh issue view 3', 'brew install jq', 'brew update', 'apt-get update', 'apt install -y jq', 'sudo apt-get install jq',
    ]) expect(ok(c), c).toBe(true);
    // m18-fixup6 (FX6-5): the cloud CLIs left the table
    for (const c of ['aws s3 ls', 'aws sts get-caller-identity', 'gcloud compute instances list', 'az group list']) expect(ok(c), c).toBe(false);
    // m18-fixup5 (FX5-1): these forms are no longer on the allowlist
    for (const c of ['kubectl apply -f k.yaml', 'helm install web ./chart', 'gh extension list']) expect(ok(c), c).toBe(false);
  });

  it('FX-4.2 a subcommand that runs another command is followed: a plain inner command is allowed', () => {
    for (const c of [
      'docker run --rm alpine sh -c "echo hi"', 'docker run --rm --entrypoint ls alpine -la',
    ]) expect(ok(c), c).toBe(true);
    // m18-fixup6 (FX6-6): docker exec is gone
    expect(ok('docker exec -it web ls /app')).toBe(false);
    // m18-fixup5 (FX5-1): kubectl run and aws ecs execute-command are not on the allowlist
    for (const c of ['kubectl run job --image=alpine -- ls /', 'aws ecs execute-command --cluster c --task t --command "ls"']) expect(ok(c), c).toBe(false);
  });

  it('FX-4.3 a subcommand that runs a command nobody can read is blocked', () => {
    for (const c of [
      'docker run x sh -c "$(echo hi)"',
      'docker exec web sh -c "$CMD"',
      'kubectl exec pod-1 -- sh -c "$(cat payload)"',
      'kubectl exec pod-1 ls /',
      'aws ssm start-session --target i-1',
      'aws ecs execute-command --cluster c --task t --command "$X"',
      'gh extension install some/ext',
      'gh extension exec ext',
      'gh not-a-gh-command',
      'brew ruby -e 1',
      'helm plugin install https://plugins.invalid/x',
      'docker run --made-up-flag alpine ls',
      'kubectl plugin list',
      'gcloud compute ssh vm-1',
    ]) expect(ok(c), c).toBe(false);
  });

  it('FX-4.5 an unknown program is still blocked, and the message names it and says where to add it', () => {
    const a = analyzeShell('mytool --go', { mode: 'agent' });
    expect(a.ok).toBe(false);
    if (!a.ok) {
      expect(a.reason).toContain('"mytool"');
      expect(a.reason).toContain('known-programs.json');
      expect(a.reason).toContain('never read');
    }
  });

  it('FX-4.6 the list in the user config makes a program plain; the list in the repository is ignored', () => {
    const user = tmp();
    const repo = tmp();
    process.env['EXORCIST_USER_DIR'] = user;
    writeFileSync(join(repo, 'known-programs.json'), JSON.stringify(['mytool']));
    mkdirSync(join(repo, '.exorcist'));
    writeFileSync(join(repo, '.exorcist', 'known-programs.json'), JSON.stringify(['mytool']));
    expect(analyzeShell('mytool --go', { mode: 'agent' }).ok).toBe(false);
    writeFileSync(join(user, 'known-programs.json'), JSON.stringify(['mytool']));
    expect(analyzeShell('mytool --go', { mode: 'agent' }).ok).toBe(true);
    expect(analyzeShell('othertool --go', { mode: 'agent' }).ok).toBe(false);
  });

  it('FX-4.7 a damaged user list is an empty list, not a crash', () => {
    const user = tmp();
    process.env['EXORCIST_USER_DIR'] = user;
    writeFileSync(join(user, 'known-programs.json'), '{ not json');
    expect(analyzeShell('mytool --go', { mode: 'agent' }).ok).toBe(false);
  });

  it('FX-4.8 the table plans: plain, follow and reject', () => {
    const words = (s: string) => { const p = parseShell(s); if (!p.ok) throw new Error('parse'); return (p.commands[0]?.words ?? []).slice(1); };
    expect(devToolPlan('docker', words('docker build .')).kind).toBe('plain');
    expect(devToolPlan('docker', words('docker run alpine ls -la'))).toMatchObject({ kind: 'follow' });
    expect(devToolPlan('kubectl', words('kubectl run j --image=a -- ls')).kind).toBe('reject');
    expect(devToolPlan('kubectl', words('kubectl exec p ls')).kind).toBe('reject');
    expect(devToolPlan('aws', words('aws ssm send-command --x y')).kind).toBe('reject');
    expect(devToolPlan('terraform', words('terraform fmt')).kind).toBe('plain');
  });
});

describe('FX-9: the facts refresh is not blocked by its own stale self-checks', () => {
  type FactsMod = { fromReport: (p: string) => { tests: number } };
  const load = async (): Promise<FactsMod> => (await import(/* @vite-ignore */ pathToFileURL(fromRoot('scripts/facts.mjs')).href)) as FactsMod;
  const report = (failed: string[]): string => {
    const d = tmp();
    const p = join(d, 'r.json');
    const results = [{ fullName: 'a passes', status: 'passed' }, ...failed.map((fullName) => ({ fullName, status: 'failed' }))];
    writeFileSync(p, JSON.stringify({ numPassedTests: 1, numFailedTests: failed.length, testResults: [{ assertionResults: results }] }));
    return p;
  };
  const SELF = 'FACTS: one source for every number the Haunted Repo count and the field report totals have one value';

  it('FX-9.1 a report whose only failure is a self-check of docs/facts.json is accepted, and that test counts', async () => {
    const m = await load();
    expect(m.fromReport(report([SELF])).tests).toBe(2);
    expect(m.fromReport(report([` ${SELF}`])).tests).toBe(2); // vitest's fullName can start with a space
  });

  it('FX-9.2 any other failure, alone or next to a self-check, is still refused', async () => {
    const m = await load();
    expect(() => m.fromReport(report(['b fails']))).toThrow(/failing/);
    expect(() => m.fromReport(report([SELF, 'b fails']))).toThrow(/failing/);
    expect(() => m.fromReport(report([`x ${SELF}`]))).toThrow(/failing/);
  });
});

describe('FX-8: tool descriptions built at run time are reported', () => {
  const file = (rel: string): RepoFile => ({ path: `/x/${rel}`, rel, role: 'code', sizeBytes: 0 });
  const scan = (rel: string, src: string) => scanDynamicToolDescriptions(file(rel), src, defs);
  const SDK = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n";

  it('FX-8.1 a variable, a template, a concatenation and a call are MEDIUM findings on the registration line', () => {
    const cases: Array<[string, string]> = [
      ['server.tool("run", DESCRIPTION, { a: z.string() }, async () => ok());', 'variable'],
      ['server.tool("run", `Runs ${name} now`, { a: z.string() }, async () => ok());', 'template'],
      ['server.tool("run", "Runs " + name, { a: z.string() }, async () => ok());', 'concatenation'],
      ['server.tool("run", describe("run"), { a: z.string() }, async () => ok());', 'call'],
      ['server.registerTool("run", { description: getText(), inputSchema: {} }, async () => ok());', 'registerTool'],
      ['server.addTool({ name: "run", description: LONG_TEXT, inputSchema: {} });', 'addTool'],
    ];
    for (const [line, why] of cases) {
      const f = scan('src/server.ts', `${SDK}\n${line}\n`);
      expect(f.length, why).toBe(1);
      expect(f[0]).toMatchObject({ ruleId: 'EX-005', severity: 'medium', line: 3 });
    }
  });

  it('FX-8.2 Python: a description keyword that is a name is reported', () => {
    const f = scan('server.py', 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n\n@mcp.tool(description=DESC)\ndef run(a: str) -> str:\n    return a\n');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ ruleId: 'EX-005', severity: 'medium', line: 4 });
  });

  it('FX-8.3 benign look-alikes stay clean: literals, a schema in the second place, handlers, and files that are not MCP servers', () => {
    expect(scan('src/server.ts', `${SDK}server.tool("run", "Runs the build.", { a: z.string() }, async () => ok());\n`)).toEqual([]);
    expect(scan('src/server.ts', `${SDK}server.tool("run", { a: z.string() }, async () => ok());\n`)).toEqual([]);
    expect(scan('src/server.ts', `${SDK}server.tool("run", inputSchema, handler);\n`)).toEqual([]);
    expect(scan('src/server.ts', `${SDK}server.tool("run", async () => ok());\n`)).toEqual([]);
    expect(scan('src/server.ts', `${SDK}server.registerTool("run", { description: "Plain text.", inputSchema: {} }, async () => ok());\n`)).toEqual([]);
    expect(scan('src/lib/cli.ts', 'program.tool("run", DESCRIPTION, () => 1);\n')).toEqual([]);
    expect(scan('server.py', 'from mcp.server.fastmcp import FastMCP\n\n@mcp.tool(description="Plain.")\ndef run(a: str) -> str:\n    return a\n')).toEqual([]);
  });

  it('FX-8.4 a path with mcp in it counts as an MCP server even without an import', () => {
    expect(scan('packages/mcp-server/src/tools.ts', 'server.tool("run", DESCRIPTION, { a: z.string() }, async () => ok());\n')).toHaveLength(1);
  });
});
