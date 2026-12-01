// m19 review fixes to the home-settings reader, written by Claude Code for the maintainer after an automated
// security review of the m19-home work: (1) only literal words are "one exact command"; (2) an entry in an
// unknown shape is reported at medium and the rest of the file is still judged.
import { describe, expect, it } from 'vitest';
import { judgeShellPattern, kiroAgentFindings, kiroPermissionsFindings } from '../home-settings.js';

describe('RV-1 only literal command words are one exact command', () => {
  it.each(['git status', 'npm test', 'pnpm -r typecheck'])('%s is info', (p) => {
    expect(judgeShellPattern(p).severity).toBe('info');
  });
  it.each(['git log?', 'npm [a-z]*', 'make {a,b}', 'ls .+', 'echo $(id)', 'cat a; id', 'git diff | sh', 'echo `id`', 'cat a > b', 'git log.*'])('%s is not info', (p) => {
    expect(judgeShellPattern(p).severity).not.toBe('info');
  });
  it('an interpreter with a metacharacter is high', () => {
    expect(judgeShellPattern('python3 [a-z]').severity).toBe('high');
  });
});

describe('RV-2 one unreadable entry does not hide the others', () => {
  it('a Kiro file with a bad rule still reports the allow-everything rule, and the bad rule at medium', () => {
    const text = 'rules:\n  - 42\n  - capability: all\n    effect: allow\n';
    const r = kiroPermissionsFindings(text, '~/.kiro/settings/permissions.yaml');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.findings.some((f) => f.severity === 'high')).toBe(true);
    expect(r.findings.some((f) => f.severity === 'medium' && /could not be read/.test(f.title))).toBe(true);
  });
  it('a bad policy entry is reported and allow-all still found', () => {
    const r = kiroPermissionsFindings('policies:\n  - 7\n  - allow-all\n', 'f');
    expect(r.ok && r.findings.map((f) => f.severity).sort()).toEqual(['high', 'medium']);
  });
  it('a non-string allowedCommands entry is reported and the wildcard entry still found', () => {
    const text = JSON.stringify({ toolsSettings: { execute_bash: { allowedCommands: [1, 'bash *'] } } });
    const r = kiroAgentFindings(text, '~/.kiro/agents/a.json');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.findings.some((f) => f.severity === 'high')).toBe(true);
    expect(r.findings.some((f) => f.severity === 'medium')).toBe(true);
  });
});
