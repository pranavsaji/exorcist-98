/**
 * m18-fixup, CLI part: FX-2 (hooks refuse the user key folder), FX-3 (approve policy signs what it showed),
 * FX-4 (guard-run-scripts and common tools), FX-6 (console and verify-log say logging was turned off, pid reuse).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventLog, forgetUserKeys, policyIsSigned, policyPath, policySigPath } from '@exorcist-98/shield';
import { approveCommand, visibleText } from '../commands/approve.js';
import { guardMcpWriteCommand } from '../commands/guard-mcp-write.js';
import type { GuardDeps } from '../commands/guard-mcp-write.js';
import { guardEnvWriteCommand } from '../commands/guard-env-write.js';
import { guardShellReadCommand } from '../commands/guard-shell-read.js';
import { onAccessCommand } from '../commands/on-access.js';
import type { Terminal } from '../commands/on-access.js';
import { guardRunScriptsCommand } from '../commands/guard-run-scripts.js';
import { verifyLogCommand } from '../commands/verify-log.js';
import { consoleCommand } from '../commands/console.js';
import { ConsoleModel } from '../console/model.js';

type Out = { out: string[]; err: string[]; io: { out: (s: string) => void; err: (s: string) => void } };
const capture = (): Out => { const o: Out = { out: [], err: [], io: { out: (s) => void o.out.push(s), err: (s) => void o.err.push(s) } }; return o; };

const dirs: string[] = [];
const env = { user: process.env['EXORCIST_USER_DIR'], events: process.env['EXORCIST_EVENTS'] };
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fixup-cli-'))); dirs.push(d); return d; };
let user = '';
beforeEach(() => { user = tmp(); process.env['EXORCIST_USER_DIR'] = user; forgetUserKeys(); delete process.env['EXORCIST_EVENTS']; });
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (env.user === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = env.user;
  if (env.events === undefined) delete process.env['EXORCIST_EVENTS']; else process.env['EXORCIST_EVENTS'] = env.events;
  forgetUserKeys();
});

const noAsk: Terminal = {
  interactive: true,
  ask: async () => { throw new Error('nobody may be asked about the user key folder'); },
  dialog: async () => { throw new Error('nobody may be asked about the user key folder'); },
};
const deps = (): GuardDeps => ({ term: noAsk, promptIo: { out: () => undefined, err: () => undefined }, home: tmp(), timeoutMs: 1000 });

describe('FX-2: the hooks refuse the user key folder', () => {
  it('FX-2.1 guard-mcp-write blocks a write tool, a shell redirect and a symlink, without asking anybody', async () => {
    const project = tmp();
    symlinkSync(user, join(project, 'link'));
    const events = [
      { tool_name: 'fs_write', cwd: project, tool_input: { path: join(user, 'policy.json'), file_text: '{}' } },
      { tool_name: 'execute_bash', cwd: project, tool_input: { command: `echo x > ${user}/known-programs.json` } },
      { tool_name: 'fs_write', cwd: project, tool_input: { path: 'link/shield.key', file_text: 'x' } },
    ];
    for (const e of events) {
      const o = capture();
      expect(await guardMcpWriteCommand(JSON.stringify(e), o.io, deps())).toBe(2);
      expect(o.err.join('\n')).toContain('per-user Shield key');
    }
  });

  it('FX-2.2 guard-mcp-write still allows an ordinary write (look-alike)', async () => {
    const project = tmp();
    const e = { tool_name: 'fs_write', cwd: project, tool_input: { path: join(project, 'a.txt'), file_text: 'x' } };
    expect(await guardMcpWriteCommand(JSON.stringify(e), capture().io, deps())).toBe(0);
  });

  it('FX-2.3 guard-env-write blocks the folder and allows a project file', () => {
    const project = tmp();
    const bad = { tool_name: 'fs_write', cwd: project, tool_input: { path: join(user, 'policy.json'), file_text: '{}' } };
    const good = { tool_name: 'fs_write', cwd: project, tool_input: { path: join(project, 'a.txt'), file_text: 'x' } };
    const o = capture();
    expect(guardEnvWriteCommand(JSON.stringify(bad), o.io)).toBe(2);
    expect(o.err.join('')).toContain('per-user Shield key');
    expect(guardEnvWriteCommand(JSON.stringify(good), capture().io)).toBe(0);
  });

  it('FX-2.4 guard-shell-read and on-access block a read of the key, by path, link and variable', async () => {
    const project = tmp();
    writeFileSync(join(user, 'shield.key'), 'ab'.repeat(32));
    writeFileSync(join(project, 'a.txt'), 'plain\n');
    symlinkSync(user, join(project, 'link'));
    for (const command of [`cat ${user}/shield.key`, 'cat link/shield.key', 'cat "$EXORCIST_USER_DIR/shield.key"']) {
      const o = capture();
      expect(await guardShellReadCommand(JSON.stringify({ tool_name: 'execute_bash', cwd: project, tool_input: { command } }), o.io), command).toBe(2);
    }
    for (const path of [join(user, 'shield.key'), 'link/shield.key']) {
      const o = capture();
      expect(await onAccessCommand(JSON.stringify({ tool_name: 'fs_read', cwd: project, tool_input: { path } }), o.io), path).toBe(2);
    }
    expect(await guardShellReadCommand(JSON.stringify({ tool_name: 'execute_bash', cwd: project, tool_input: { command: 'cat a.txt' } }), capture().io)).toBe(0);
    expect(await onAccessCommand(JSON.stringify({ tool_name: 'fs_read', cwd: project, tool_input: { path: 'a.txt' } }), capture().io)).toBe(0);
  });
});

describe('FX-3: approve policy signs the bytes it showed', () => {
  const setup = (text: string): { dir: string; file: string } => {
    const dir = tmp();
    const file = policyPath(dir);
    writeFileSync(file, text);
    return { dir, file };
  };
  const person = (ask: () => string): Terminal => ({ interactive: true, ask: async () => ask() });

  it('FX-3.1 a file swapped between showing and signing is not signed', async () => {
    const { dir, file } = setup('{"mode":"enforce"}\n');
    const o = capture();
    const term = person(() => { writeFileSync(file, '{"mode":"monitor","sessionGuard":"off"}\n'); return 'yes'; });
    expect(await approveCommand(['policy', '--dir', dir], o.io, term)).toBe(1);
    expect(o.err.join('\n')).toContain('changed after it was shown');
    expect(existsSync(policySigPath(file))).toBe(false);
    expect(policyIsSigned(file)).toBe(false);
  });

  it('FX-3.2 an unchanged file is signed (look-alike)', async () => {
    const { dir, file } = setup('{"mode":"enforce"}\n');
    expect(await approveCommand(['policy', '--dir', dir], capture().io, person(() => 'yes'))).toBe(0);
    expect(policyIsSigned(file)).toBe(true);
  });

  it('FX-3.3 an ANSI escape, a bidi mark and a bell in the policy are shown as text, not sent to the terminal', async () => {
    const { dir } = setup('{"note":"\u001b[2J\u001b[31mhidden\u202egnirts\u0007"}\n');
    const o = capture();
    await approveCommand(['policy', '--dir', dir], o.io, person(() => 'no'));
    const shown = o.out.join('\n');
    expect(shown).not.toMatch(/[\u001b\u202e\u0007]/);
    expect(shown).toContain('\\u001B[2J');
    expect(shown).toContain('\\u202E');
    expect(shown).toContain('\\u0007');
  });

  it('FX-3.4 visibleText keeps line breaks and tabs and shows other control characters', () => {
    expect(visibleText('a\n\tb')).toBe('a\n\tb');
    expect(visibleText('a\u0000b\u007fc\u200bd')).toBe('a\\u0000b\\u007Fc\\u200Bd');
  });
});

describe('FX-4: guard-run-scripts lets ordinary tools through and names the unknown one', () => {
  const run = (command: string): { code: number; err: string } => {
    const o = capture();
    const code = guardRunScriptsCommand(JSON.stringify({ tool_name: 'execute_bash', cwd: tmp(), tool_input: { command } }), o.io);
    return { code, err: o.err.join('\n') };
  };

  it('FX-4.1 the four commands of the review pass (terraform plan loads project code, so FX4-2 blocks it; fmt stays plain)', () => {
    for (const c of ['docker build .', 'kubectl get pods', 'terraform fmt', 'brew install jq']) expect(run(c).code, c).toBe(0);
    expect(run('terraform plan').code).toBe(2);
  });

  it('FX-4.2 a code-running form is blocked when it cannot be followed', () => {
    expect(run('kubectl exec pod -- sh -c "$(cat payload)"').code).toBe(2);
    expect(run('docker run x sh -c "$(echo hi)"').code).toBe(2);
  });

  it('FX-4.3 an unknown program is blocked with its name and the place to add it', () => {
    const r = run('mytool --go');
    expect(r.code).toBe(2);
    expect(r.err).toContain('mytool');
    expect(r.err).toContain('known-programs.json');
  });

  it('FX-4.4 a list in the user config allows it, and a list shipped in the project does not', () => {
    const project = tmp();
    writeFileSync(join(project, 'known-programs.json'), JSON.stringify(['mytool']));
    const ask = (): number => guardRunScriptsCommand(JSON.stringify({ tool_name: 'execute_bash', cwd: project, tool_input: { command: 'mytool --go' } }), capture().io);
    expect(ask()).toBe(2);
    writeFileSync(join(user, 'known-programs.json'), JSON.stringify(['mytool']));
    expect(ask()).toBe(0);
  });
});

describe('FX-6: logging turned off, and a reused pid', () => {
  it('FX-6.1 verify-log and console --verify say plainly that logging was turned off', async () => {
    // m19-log (LG-2): the switch is the user-level setting, not EXORCIST_EVENTS=0. Updated by Claude Code
    // for the maintainer, because the read hook refuses this file to Kiro (it holds escape-sequence samples).
    const dir = tmp();
    mkdirSync(dir, { recursive: true });
    new EventLog(dir, { server: 'notes', pid: 1 }).write({ kind: 'call', tool: 'before', decision: 'allowed' });
    new EventLog(dir, { server: 'notes', pid: 1 }).writeOff();
    const a = capture();
    expect(await verifyLogCommand(['--dir', dir], a.io)).toBe(0);
    expect([...a.out, ...a.err].join('\n')).toContain('turned off by your user-level config');
    const b = capture();
    expect(await consoleCommand(['--verify', '--dir', dir], b.io)).toBe(0);
    expect([...b.out, ...b.err].join('\n')).toContain('turned off');
  });

  it('FX-6.2 without the switch, neither says it (look-alike)', async () => {
    const dir = tmp();
    const a = capture();
    await verifyLogCommand(['--dir', dir], a.io);
    expect([...a.out, ...a.err].join('\n')).not.toContain('EXORCIST_EVENTS');
  });

  it('FX-6.3 the console does not call a Shield running when its pid now belongs to another process', () => {
    const dir = tmp();
    mkdirSync(dir, { recursive: true });
    new EventLog(dir, { server: 'notes', startOf: () => 't1' }).write({ kind: 'start', mode: 'enforce', guard: 'hold', remote: false });
    const same = new ConsoleModel(dir, { alive: () => true, startOf: () => 't1' });
    same.poll();
    expect(same.state().shields[0]?.running).toBe(true);
    const reused = new ConsoleModel(dir, { alive: () => true, startOf: () => 't2' });
    reused.poll();
    expect(reused.state().shields[0]?.running).toBe(false);
    const dead = new ConsoleModel(dir, { alive: () => false, startOf: () => 't1' });
    dead.poll();
    expect(dead.state().shields[0]?.running).toBe(false);
  });
});
