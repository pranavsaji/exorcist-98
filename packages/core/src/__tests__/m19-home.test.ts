/**
 * m19-home: HM-1 the info severity in every reporter and the gate, EX-035 at info; HM-3 the rules for Kiro and Cline
 * settings that live in the home folder (pure analysers, no file access).
 */
import { describe, expect, it } from 'vitest';
import { loadDefinitions } from '../definitions/loader.js';
import { VirusDefinitionSchema } from '../definitions/schema.js';
import { isBlocking } from '../gate.js';
import { toJson } from '../reporters/json-reporter.js';
import { toSarif } from '../reporters/sarif-reporter.js';
import { toMarkdown } from '../reporters/markdown-reporter.js';
import { badgeStatus } from '../reporters/badge.js';
import { worstLevel } from '../verdict.js';
import { sandboxFindings } from '../sandbox-policy.js';
import { clineFindings, kiroAgentFindings, kiroPermissionsFindings } from '../home-settings.js';
import type { Finding, ScanStats, Severity } from '../types.js';
import { fromRoot } from './repo-root.js';

const stats: ScanStats = { filesScanned: 2, filesSkipped: 0, findingsTotal: 2, durationMs: 1 };
const finding = (severity: Severity, file = 'a.json', line = 1): Finding => ({
  source: 'signature', ruleId: 'EX-035', title: 'MCP sandboxing is off in this project', severity, file, line, col: 1,
  span: '"mcpSandboxing": false', owasp: ['ASI05'], fix: 'Turn it on.',
});

describe('HM-1 the info severity', () => {
  it('HM-1 the definition schema accepts info', () => {
    const r = VirusDefinitionSchema.safeParse({
      id: 'EX-999', title: 't', severity: 'info', applies_to: ['config'], match: { regex: 'x' }, owasp: ['o'], fix: 'f',
    });
    expect(r.success).toBe(true);
  });
  it('HM-1 JSON keeps info findings and validates', () => {
    const r = toJson([finding('info'), finding('low')], stats);
    expect(r.findings.map((f) => f.severity)).toEqual(['info', 'low']);
  });
  it('HM-1 SARIF writes info as note', () => {
    const log = toSarif([finding('info')], '/r');
    expect(log.runs[0]?.results[0]?.level).toBe('note');
  });
  it('HM-1 markdown counts info and sorts it after low', () => {
    const md = toMarkdown([finding('info', 'a.json'), finding('low', 'b.json')], stats);
    expect(md).toContain('1 low, 1 info');
    expect(md.indexOf('| LOW |')).toBeLessThan(md.indexOf('| INFO |'));
  });
  it('HM-1 the badge and the verdict rank info below low', () => {
    expect(badgeStatus([finding('info')]).worst).toBe('info');
    expect(badgeStatus([finding('info'), finding('low')]).worst).toBe('low');
    expect(worstLevel([finding('info'), finding('low')])).toBe('low');
    expect(worstLevel([finding('info')])).toBe('info');
  });
  it('HM-1 the gate never blocks on info unless the threshold is info', () => {
    expect(isBlocking(finding('info'))).toBe(false);
    expect(isBlocking(finding('info'), 'low')).toBe(false);
    expect(isBlocking(finding('info'), 'info')).toBe(true);
    expect(isBlocking(finding('low'), 'info')).toBe(true);
  });
  it('HM-1 EX-035 is reported at info with a plain title', async () => {
    const f = sandboxFindings('{ "enabled": true, "mcpSandboxing": false }', '.kiro/settings/sandbox.json');
    expect(f).toHaveLength(1);
    expect(f[0]?.severity).toBe('info');
    expect(f[0]?.title.startsWith('Info:')).toBe(false);
    const all = f.concat(sandboxFindings('{ "enabled": false }', '.kiro/settings/sandbox.json'));
    for (const x of all) expect(x.title).not.toMatch(/^Info/);
    const defs = await loadDefinitions(fromRoot('definitions'));
    const def = defs.find((d) => d.id === 'EX-035');
    // EX-035 is a record only (enabled: false), so the loader may skip it; when it is loaded it says info.
    if (def) expect(def.severity).toBe('info');
  });
});

const KIRO = '~/.kiro/settings/permissions.yaml';
const sev = (r: ReturnType<typeof kiroPermissionsFindings>): Severity[] => (r.ok ? r.findings.map((f) => f.severity) : []);

describe('HM-3 Kiro permission rules', () => {
  it('HM-3 an allow rule on all or builtin is high (EX-033)', () => {
    for (const cap of ['all', 'builtin']) {
      const r = kiroPermissionsFindings(`rules:\n  - capability: ${cap}\n    effect: allow\n`, KIRO);
      expect(r.ok && r.findings[0]?.ruleId).toBe('EX-033');
      expect(sev(r)).toEqual(['high']);
      expect(r.ok && r.findings[0]?.line).toBe(2);
      expect(r.ok && r.findings[0]?.file).toBe(KIRO);
    }
  });
  it('HM-3 a shell allow on a wildcard or an interpreter is high', () => {
    for (const m of ['"*"', 'bash *', 'python3', 'node *']) {
      const r = kiroPermissionsFindings(`rules:\n  - capability: shell\n    match: [${JSON.stringify(m.replace(/^"|"$/g, ''))}]\n    effect: allow\n`, KIRO);
      expect(sev(r), m).toEqual(['high']);
    }
  });
  it('HM-3 a shell allow on a runs-anything program with a wildcard is high (EX-073)', () => {
    for (const m of ['git *', 'npm run *', 'find *', 'make *']) {
      const r = kiroPermissionsFindings(`rules:\n  - capability: shell\n    match: ["${m}"]\n    effect: allow\n`, KIRO);
      expect(sev(r), m).toEqual(['high']);
      expect(r.ok && r.findings[0]?.ruleId, m).toBe('EX-073');
    }
  });
  it('HM-3 a shell allow with no match list allows every command, high', () => {
    expect(sev(kiroPermissionsFindings('rules:\n  - capability: shell\n    effect: allow\n', KIRO))).toEqual(['high']);
  });
  it('HM-3 the all-allowing policy is high; approve-for-me and evaluate are medium', () => {
    expect(sev(kiroPermissionsFindings('policies:\n  - allow-all\n', KIRO))).toEqual(['high']);
    expect(sev(kiroPermissionsFindings('policies:\n  - approve-for-me\n', KIRO))).toEqual(['medium']);
    expect(sev(kiroPermissionsFindings('rules:\n  - capability: shell\n    match: ["*"]\n    effect: evaluate\n', KIRO))).toEqual(['medium']);
  });
  it('HM-3 narrow allow rules are info', () => {
    const r = kiroPermissionsFindings('rules:\n  - capability: shell\n    match: ["git status", "npm test"]\n    effect: allow\n  - capability: fs_read\n    match: ["src/**"]\n    effect: allow\n', KIRO);
    expect(sev(r)).toEqual(['info', 'info', 'info']);
  });
  it('HM-3 deny and ask rules are never findings', () => {
    const r = kiroPermissionsFindings('rules:\n  - capability: all\n    effect: deny\n  - capability: shell\n    match: ["*"]\n    effect: deny\n  - capability: shell\n    match: ["*"]\n    effect: ask\n', KIRO);
    expect(r).toEqual({ ok: true, findings: [] });
  });
  it('HM-3 an unknown shape is reported as unreadable, never thrown', () => {
    for (const t of ['rules: 7\n', '- just a list\n', ':\n  - [']) {
      const r = kiroPermissionsFindings(t, KIRO);
      expect(r.ok, t).toBe(false);
    }
    // m19 review (Claude Code): one entry in an unknown shape is a medium finding; the rest is still judged.
    const one = kiroPermissionsFindings('rules:\n  - 3\n', KIRO);
    expect(one.ok && one.findings.map((f) => f.severity)).toEqual(['medium']);
    expect(kiroPermissionsFindings('', KIRO)).toEqual({ ok: true, findings: [] });
  });
  it('HM-3 a secret-looking value in a rule is redacted in the span', () => {
    const token = `ghp_${'a1B2'.repeat(9)}`;
    const r = kiroPermissionsFindings(`rules:\n  - capability: shell\n    match: ["deploy --token ${token}"]\n    effect: allow\n`, KIRO);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.findings).toHaveLength(1);
      expect(r.findings[0]?.span).not.toContain(token);
    }
  });
});

describe('HM-3 Kiro CLI agent profiles', () => {
  const AGENT = '~/.kiro/agents/dev.json';
  it('HM-3 permissions.rules and allowedCommands are read', () => {
    const text = JSON.stringify({
      name: 'dev',
      permissions: { rules: [{ capability: 'all', effect: 'allow' }] },
      toolsSettings: { execute_bash: { allowedCommands: ['.*', 'git status'] }, shell: { allowedCommands: ['perl *'] } },
    }, null, 2);
    const r = kiroAgentFindings(text, AGENT);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.findings.map((f) => f.severity).sort()).toEqual(['high', 'high', 'high', 'info']);
  });
  it('HM-3 an agent without permissions gives nothing; bad JSON is unreadable', () => {
    expect(kiroAgentFindings('{"name":"x"}', AGENT)).toEqual({ ok: true, findings: [] });
    expect(kiroAgentFindings('{not json', AGENT).ok).toBe(false);
  });
});

describe('HM-3 Cline auto-approve', () => {
  const CLINE = '~/.cline/data/globalState.json';
  const cline = (s: unknown): ReturnType<typeof clineFindings> => clineFindings(JSON.stringify({ autoApprovalSettings: s }, null, 2), CLINE);
  it('HM-3 enabled with executeAllCommands is high (EX-007)', () => {
    for (const s of [{ enabled: true, executeAllCommands: true }, { enabled: true, actions: { executeAllCommands: true, readFiles: true } }]) {
      const r = cline(s);
      expect(r.ok && r.findings.map((f) => [f.ruleId, f.severity])).toEqual([['EX-007', 'high']]);
      expect(r.ok && r.findings[0]?.line).toBeGreaterThan(1);
    }
  });
  it('HM-3 enabled with editFiles or useMcp is medium', () => {
    expect(cline({ enabled: true, actions: { editFiles: true } }).ok && (cline({ enabled: true, actions: { editFiles: true } }) as { findings: Finding[] }).findings[0]?.severity).toBe('medium');
    const r = cline({ enabled: true, useMcp: true, executeSafeCommands: true });
    expect(r.ok && r.findings.map((f) => f.severity)).toEqual(['medium']);
  });
  it('HM-3 enabled with only safe commands or reads is info', () => {
    const r = cline({ enabled: true, actions: { executeSafeCommands: true, readFiles: true } });
    expect(r.ok && r.findings.map((f) => f.severity)).toEqual(['info']);
  });
  it('HM-3 disabled, or enabled with nothing on, is not a finding', () => {
    expect(cline({ enabled: false, actions: { executeAllCommands: true } })).toEqual({ ok: true, findings: [] });
    expect(cline({ enabled: true, actions: {} })).toEqual({ ok: true, findings: [] });
  });
  it('HM-3 a missing or unknown shape is unreadable, never thrown', () => {
    expect(clineFindings('{}', CLINE).ok).toBe(false);
    expect(clineFindings('[1]', CLINE).ok).toBe(false);
    expect(clineFindings('nope', CLINE).ok).toBe(false);
    expect(cline('yes').ok).toBe(false);
    expect(cline({ enabled: 'yes' }).ok).toBe(false);
  });
});
