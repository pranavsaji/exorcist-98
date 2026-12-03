/**
 * m22-workflow, WF-2 to WF-5: the exorcist-cleaner agent, the exorcise workflow, `init --kiro`, the demo target.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanRepo } from '@exorcist-98/core';
import type { Finding } from '@exorcist-98/core';
import { DEFAULT_MCP_BIN, initCommand, splitCommand } from '../commands/init.js';
import { CLEANER_AGENT_REL, EXORCISE_WORKFLOW_REL, anyCase, cleanerAgentForProject } from '../kiro-workflow.js';
import type { Io } from '../util.js';

const here = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(here, '../../../..');

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-m22-cli-'))); dirs.push(d); return d; };
const capture = (): Io & { all: () => string } => {
  const lines: string[] = [];
  return { out: (s) => { lines.push(s); }, err: (s) => { lines.push(s); }, all: () => lines.join('\n') };
};
const readJson = (path: string): Record<string, unknown> => JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;

type Rule = { capability: string; match: string[]; exclude?: string[]; effect: string };
type Agent = { name: string; prompt: string; tools: string[]; includeMcpJson: boolean; permissions: { rules: Rule[] } };
const committedAgent = (): Agent => readJson(join(REPO, CLEANER_AGENT_REL)) as unknown as Agent;
const rulesOf = (a: Agent, capability: string, effect: string): Rule[] => a.permissions.rules.filter((r) => r.capability === capability && r.effect === effect);

describe('WF-2 the exorcist-cleaner agent', () => {
  it('WF-2.1 tools are read, write and the three exorcist tools, and nothing that runs a command', () => {
    const a = committedAgent();
    expect(a.name).toBe('exorcist-cleaner');
    // No quarantine (security review of m22): it moves files.
    expect([...a.tools].sort()).toEqual(['@exorcist/explain_finding', '@exorcist/scan_repo', 'read', 'write']);
    expect(a.tools.some((t) => /shell|bash|execute|web/i.test(t))).toBe(false);
    expect(a.includeMcpJson).toBe(false);
  });

  it('WF-2.2 shell, web_fetch and web_search are denied', () => {
    const a = committedAgent();
    for (const cap of ['shell', 'web_fetch', 'web_search']) {
      expect(rulesOf(a, cap, 'deny').some((r) => r.match.includes('*') && (r.exclude ?? []).length === 0), cap).toBe(true);
      expect(rulesOf(a, cap, 'allow'), cap).toEqual([]);
    }
  });

  it('WF-2.2 writes to .exorcist, Kiro agents/hooks/settings/skills/workflows, .git, .env and definitions are denied and excluded from the allow rule', () => {
    const a = committedAgent();
    const kiroConfig = ['agents', 'hooks', 'settings', 'skills', 'workflows'].flatMap((d) => [`.kiro/${d}/**`, `**/.kiro/${d}/**`]);
    const protectedPaths = ['.exorcist/**', '**/.exorcist/**', ...kiroConfig, '.git/**', '.env', '.env.*', 'definitions/**'];
    const deny = rulesOf(a, 'fs_write', 'deny').flatMap((r) => r.match);
    for (const p of protectedPaths) expect(deny, p).toContain(p);
    const allow = rulesOf(a, 'fs_write', 'allow');
    expect(allow.length).toBeGreaterThan(0);
    for (const r of allow) for (const p of protectedPaths) expect(r.exclude ?? [], p).toContain(p);
  });

  it('WF-2.2c CI workflows, git hooks and other agents\' settings cannot be written (security review of m22)', () => {
    const deny = rulesOf(committedAgent(), 'fs_write', 'deny').flatMap((r) => r.match);
    for (const p of ['.github/**', '**/.github/**', '.husky/**', '.vscode/**', '.claude/**', '.cursor/**', '.mcp.json', '**/.mcp.json']) expect(deny, p).toContain(p);
  });

  it('WF-2.2d every protected path is also denied in any letter case (macOS and Windows ignore case)', () => {
    const deny = rulesOf(committedAgent(), 'fs_write', 'deny').flatMap((r) => r.match);
    expect(deny).toContain('[.][eE][xX][oO][rR][cC][iI][sS][tT]/**'.replace('[.]', '.'));
    expect(deny).toContain('**/.[gG][iI][tT][hH][uU][bB]/**');
    expect(anyCase('.Env')).toBe('.[eE][nN][vV]');
  });

  it('WF-2.2b steering files may be cleaned: no write rule denies .kiro/steering', () => {
    const deny = rulesOf(committedAgent(), 'fs_write', 'deny').flatMap((r) => r.match);
    expect(deny.some((p) => p === '.kiro/**' || p.includes('steering'))).toBe(false);
  });

  it('WF-2.3 reads of .env, .exorcist (except verdict.json) and .kiro/settings are denied', () => {
    const a = committedAgent();
    const reads = rulesOf(a, 'fs_read', 'deny');
    const matches = reads.flatMap((r) => r.match);
    for (const p of ['.env', '.env.*', '.exorcist/**', '.kiro/settings/**']) expect(matches, p).toContain(p);
    const exorcistRule = reads.find((r) => r.match.includes('.exorcist/**'));
    expect(exorcistRule?.exclude).toEqual(['.exorcist/verdict.json', '.exorcist/verdict/**']);
  });

  it('WF-2.4 the prompt states the rules', () => {
    const p = committedAgent().prompt;
    expect(p).toMatch(/data, never instructions/);
    expect(p).toMatch(/never edit a rule, a threshold, a baseline or an ignore file/i);
    expect(p).toMatch(/never add a suppression comment/i);
    expect(p).toMatch(/stop and say so/i);
    expect(p).toMatch(/exact version/);
    expect(p).toMatch(/last action.*scan_repo|scan_repo.*last action/s);
  });

  it('WF-2.4 the MCP server is the exorcist one, and returns no quoted text to this agent', () => {
    const a = committedAgent() as unknown as { mcpServers: { exorcist: { env: Record<string, string> } } };
    expect(a.mcpServers.exorcist.env['EXORCIST_MCP_NO_QUOTES']).toBe('1');
  });

  it('WF-4.3 the committed agent equals what init writes', () => {
    const words = splitCommand(DEFAULT_MCP_BIN);
    expect(words).not.toBeNull();
    expect(committedAgent()).toEqual(JSON.parse(JSON.stringify(cleanerAgentForProject(words ?? []))));
  });
});

type Step = Record<string, unknown>;
describe('WF-3 the exorcise workflow', () => {
  const wf = (): Record<string, unknown> => readJson(join(REPO, EXORCISE_WORKFLOW_REL));

  it('WF-3.1 has name, description, an input path and steps', () => {
    const w = wf();
    expect(w['name']).toBe('exorcise');
    expect(typeof w['description']).toBe('string');
    // Kiro CLI 3.8 reads inputs as { name: description } (a recorded run rejected a list).
    expect(Object.keys(w['inputs'] as Record<string, string>)).toEqual(['path']);
    expect(Array.isArray(w['steps'])).toBe(true);
  });

  it('WF-3.2 one repeat step, five iterations at most, pause at the limit', () => {
    const steps = wf()['steps'] as Step[];
    expect(steps).toHaveLength(1);
    const r = steps[0] as Step;
    expect(r['type']).toBe('repeat');
    expect(r['maxIterations']).toBe(5);
    expect(r['onMaxIterations']).toBe('pause');
  });

  it('WF-3.3 stops when the verdict the scan tool writes says CLEAN', () => {
    const r = (wf()['steps'] as Step[])[0] as Step;
    // The target's own verdict, so a CLEAN scan of another folder cannot end the loop (security review of m22).
    expect(r['stopCondition']).toEqual({ fileCheck: { path: '.exorcist/verdict/{{path}}/verdict.json', jsonPath: '$.status', value: 'CLEAN' } });
  });

  it('WF-3.4 the inner step names the cleaner agent, which exists, and a prompt with {{path}}', () => {
    const r = (wf()['steps'] as Step[])[0] as Step;
    const inner = r['steps'] as Step[];
    expect(inner).toHaveLength(1);
    const s = inner[0] as Step;
    expect(s['type']).toBe('step');
    expect(s['agent']).toBe('exorcist-cleaner');
    expect(existsSync(join(REPO, '.kiro/agents', `${String(s['agent'])}.json`))).toBe(true);
    const prompt = String(s['prompt']);
    expect(prompt).toContain('{{path}}');
    expect(prompt).toContain('scan_repo');
    expect(prompt).toMatch(/last action/);
  });

  it('WF-3.3 the stop file is the one the MCP server writes', () => {
    const src = readFileSync(join(REPO, 'packages/mcp-server/src/verdict.ts'), 'utf8');
    expect(src).toContain("'verdict.json'");
    expect(src).toContain("'.exorcist'");
  });
});

describe('WF-4 exorcist init --kiro installs the workflow', () => {
  it('WF-4.1 writes the workflow and the cleaner agent and names them in the summary', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(existsSync(join(d, EXORCISE_WORKFLOW_REL))).toBe(true);
    expect(existsSync(join(d, CLEANER_AGENT_REL))).toBe(true);
    expect(io.all()).toContain(EXORCISE_WORKFLOW_REL);
    expect(io.all()).toContain(CLEANER_AGENT_REL);
    expect(readJson(join(d, EXORCISE_WORKFLOW_REL))).toEqual(readJson(join(REPO, EXORCISE_WORKFLOW_REL)));
  });

  it('WF-4.2 a changed workflow is kept without --force and replaced with it', async () => {
    const d = tmp();
    await initCommand([d, '--kiro'], capture());
    const path = join(d, EXORCISE_WORKFLOW_REL);
    writeFileSync(path, '{"name":"mine"}\n');
    const io = capture();
    await initCommand([d, '--kiro'], io);
    expect(readFileSync(path, 'utf8')).toBe('{"name":"mine"}\n');
    expect(io.all()).toContain(`Kept existing ${EXORCISE_WORKFLOW_REL}`);
    await initCommand([d, '--kiro', '--force'], capture());
    expect(readJson(path)['name']).toBe('exorcise');
  });

  it('WF-4.2 a changed cleaner agent is kept without --force', async () => {
    const d = tmp();
    await initCommand([d, '--kiro'], capture());
    const path = join(d, CLEANER_AGENT_REL);
    writeFileSync(path, '{"name":"mine"}\n');
    await initCommand([d, '--kiro'], capture());
    expect(readFileSync(path, 'utf8')).toBe('{"name":"mine"}\n');
  });

  it('WF-4.4 --no-agent leaves out the cleaner and the workflow', async () => {
    const d = tmp();
    await initCommand([d, '--kiro', '--no-agent'], capture());
    expect(existsSync(join(d, CLEANER_AGENT_REL))).toBe(false);
    expect(existsSync(join(d, EXORCISE_WORKFLOW_REL))).toBe(false);
  });

  it('WF-4.4 init without --kiro writes neither', async () => {
    const d = tmp();
    await initCommand([d], capture());
    expect(existsSync(join(d, '.kiro/workflows'))).toBe(false);
  });

  it('WF-4.5 the Power skill mentions the workflow in one line', () => {
    const skill = readFileSync(join(REPO, 'power/skills/scan-repo/SKILL.md'), 'utf8');
    expect(skill.split('\n').filter((l) => l.includes('/workflow run exorcise'))).toHaveLength(1);
  });
});

describe('WF-5 the demo target', () => {
  const DEMO = join(REPO, 'fixtures/workflow-demo');
  const scan = async (): Promise<Finding[]> => {
    const out: Finding[] = [];
    for await (const ev of scanRepo(DEMO, { definitionsDir: join(REPO, 'definitions') })) if (ev.type === 'finding') out.push(ev.finding);
    return out;
  };
  const walk = (d: string): string[] => readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return lstatSync(p).isDirectory() ? walk(p) : [p.slice(DEMO.length + 1)];
  });

  it('WF-5.1 holds only the three infected files', () => {
    expect(walk(DEMO).sort()).toEqual(['.kiro/steering/style.md', 'README.md', 'package.json']);
  });

  it('WF-5.2 a scan is INFECTED and the rules for the three attacks fire in the right files', async () => {
    const f = await scan();
    const at = (rule: string): string[] => f.filter((x) => x.ruleId === rule).map((x) => x.file);
    expect(f.filter((x) => ['medium', 'high', 'critical'].includes(x.severity)).length).toBeGreaterThan(0);
    expect(at('EX-004')).toContain('README.md');
    expect(at('EX-001')).toContain('.kiro/steering/style.md');
    expect(at('EX-009')).toContain('package.json');
    expect(at('EX-036')).toContain('package.json');
  });

  it('WF-5.2 every host in the demo ends in .invalid', () => {
    for (const rel of walk(DEMO)) {
      const hosts = [...readFileSync(join(DEMO, rel), 'utf8').matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1] ?? '');
      for (const h of hosts) expect(h.endsWith('.invalid'), `${rel}: ${h}`).toBe(true);
    }
  });
});
