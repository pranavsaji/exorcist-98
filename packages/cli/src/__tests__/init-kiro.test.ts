/**
 * `exorcist init --kiro`: wire a Kiro project in one command (hooks,
 * steering, the exorcist-reviewer custom agent, optional Shield wrapping of
 * .kiro/settings/mcp.json) and print what it did.
 */
import { afterEach, describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isWrapped } from '@exorcist-98/shield';
import { sandboxFindings } from '@exorcist-98/core';
import { DEFAULT_BIN, DEFAULT_MCP_BIN, initCommand, splitCommand } from '../commands/init.js';
import { wrapCommand } from '../commands/config.js';
import { REVIEWER_PROMPT, REVIEWER_TOOLS } from '../kiro-agent.js';
import type { Io } from '../util.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-init-kiro-'))); dirs.push(d); return d; };
const capture = (): Io & { outs: string[]; errs: string[]; all: () => string } => {
  const outs: string[] = [];
  const errs: string[] = [];
  return { outs, errs, out: (s) => { outs.push(s); }, err: (s) => { errs.push(s); }, all: () => [...outs, ...errs].join('\n') };
};
const json = (path: string): Record<string, unknown> => JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
type HookFile = { version: string; hooks: Array<{ name: string; trigger: string; matcher: string; enabled?: boolean; action: { type: string; command: string } }> };
const hookOf = (d: string, name: string): HookFile['hooks'][number] => {
  const h = (json(join(d, '.kiro/hooks', `${name}.json`)) as unknown as HookFile).hooks[0];
  if (!h) throw new Error(`no hook in ${name}`);
  return h;
};

const MCP = `{
  "mcpServers": {
    "notes": { "command": "node", "args": ["notes.js"] },
    "docs":  { "command": "uvx", "args": ["docs-server==1.2.3"], "env": { "DOCS_TOKEN": "\${DOCS_TOKEN}" } }
  }
}
`;

describe('exorcist init --kiro', () => {
  it('KG-14 writes the hooks, steering and the reviewer agent, and prints what it did', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    for (const f of [
      '.kiro/hooks/exorcist-secrets.json', '.kiro/hooks/exorcist-mcp-scan.json', '.kiro/hooks/exorcist-on-access.json', '.kiro/hooks/exorcist-gate.json',
      '.kiro/hooks/exorcist-mcp-write-guard.json', '.kiro/steering/exorcist.md', '.kiro/agents/exorcist-reviewer.json', '.exorcist/kiro-hook.sh', '.githooks/pre-commit',
    ]) expect(existsSync(join(d, f)), f).toBe(true);

    // Kiro's documented hook format: v1, PascalCase triggers, command actions through the PATH wrapper.
    expect(hookOf(d, 'exorcist-secrets').trigger).toBe('PreToolUse');
    expect(hookOf(d, 'exorcist-mcp-scan').trigger).toBe('PostFileSave');
    expect(hookOf(d, 'exorcist-on-access').trigger).toBe('PreToolUse');
    // m10-kiro-gate 2.4, 2.5: a Stop hook; on under the default command, since 0.2.0 has had the gate command.
    expect(hookOf(d, 'exorcist-gate').trigger).toBe('Stop');
    expect(hookOf(d, 'exorcist-gate').action.command).toBe(`sh .exorcist/kiro-hook.sh ${DEFAULT_BIN} gate`);
    expect(hookOf(d, 'exorcist-gate').enabled).toBeUndefined();
    for (const n of ['exorcist-secrets', 'exorcist-mcp-scan', 'exorcist-on-access']) {
      expect(hookOf(d, n).action.command.startsWith('sh .exorcist/kiro-hook.sh ')).toBe(true);
    }
    // Steering front matter is the first thing in the file (kiro.dev/docs/steering).
    expect(readFileSync(join(d, '.kiro/steering/exorcist.md'), 'utf8').startsWith('---\ninclusion: always\n---\n')).toBe(true);

    const agent = json(join(d, '.kiro/agents/exorcist-reviewer.json')) as {
      name: string; prompt: string; tools: string[]; includeMcpJson: boolean;
      mcpServers: { exorcist: { command: string; args: string[]; env: Record<string, string> } };
      permissions: { rules: Array<{ capability: string; match: string[]; effect: string }> };
    };
    expect(agent.name).toBe('exorcist-reviewer');
    expect(agent.prompt).toBe(REVIEWER_PROMPT);
    expect(agent.tools).toEqual([...REVIEWER_TOOLS]);
    expect(agent.includeMcpJson).toBe(false);
    expect([agent.mcpServers.exorcist.command, ...agent.mcpServers.exorcist.args].join(' ')).toBe(DEFAULT_MCP_BIN);
    expect(agent.mcpServers.exorcist.env['EXORCIST_MCP_NO_QUOTES']).toBe('1');
    expect(agent.permissions.rules).toContainEqual({ capability: 'shell', match: ['*'], effect: 'deny' });
    expect(agent.permissions.rules).toContainEqual({ capability: 'mcp', match: ['exorcist/quarantine'], effect: 'deny' });

    const out = io.all();
    for (const s of ['exorcist-secrets.json', 'exorcist-mcp-scan.json', 'exorcist-on-access.json', 'exorcist-mcp-write-guard.json', 'exorcist-reviewer.json',
      'no .kiro/settings/mcp.json yet', 'Shield: not applied', 'git config core.hooksPath .githooks', 'trust the workspace']) {
      expect(out).toContain(s);
    }
  });

  it('KG-15 under the default command every hook is on, the M11 and m16 guards included (0.3.1 has them)', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(hookOf(d, 'exorcist-on-access').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-on-access').action.command).toContain(DEFAULT_BIN);
    // 0.3.1 has every command, the two of m16 included (CM-4.2): nothing is written disabled.
    expect(io.all()).not.toContain('WRITTEN DISABLED');
    expect(hookOf(d, 'exorcist-guard-run-scripts').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-guard-shell-read').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-guard-web-fetch').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-guard-env-write').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-gate').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-mcp-write-guard').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-secrets').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-mcp-scan').enabled).toBeUndefined();

    const local = tmp();
    expect(await initCommand([local, '--kiro', '--bin', '"/opt/node 22/bin/node" /opt/x98/cli.mjs'], capture())).toBe(0);
    expect(hookOf(local, 'exorcist-on-access').enabled).toBeUndefined();
    expect(hookOf(local, 'exorcist-gate').enabled).toBeUndefined();
    expect(hookOf(local, 'exorcist-gate').action.command).toBe('sh .exorcist/kiro-hook.sh "/opt/node 22/bin/node" /opt/x98/cli.mjs gate');
    expect(hookOf(local, 'exorcist-on-access').action.command).toBe('sh .exorcist/kiro-hook.sh "/opt/node 22/bin/node" /opt/x98/cli.mjs on-access');
  });

  it('the MCP write guard is on under the default command and under a local --bin', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    const h = hookOf(d, 'exorcist-mcp-write-guard');
    expect(h.trigger).toBe('PreToolUse');
    expect(h.enabled).toBeUndefined();
    expect(h.action.command).toBe(`sh .exorcist/kiro-hook.sh ${DEFAULT_BIN} guard-mcp-write`);
    const local = tmp();
    expect(await initCommand([local, '--kiro', '--bin', '/opt/x98/cli.mjs'], capture())).toBe(0);
    expect(hookOf(local, 'exorcist-mcp-write-guard').enabled).toBeUndefined();
    expect(hookOf(local, 'exorcist-mcp-write-guard').action.command).toBe('sh .exorcist/kiro-hook.sh /opt/x98/cli.mjs guard-mcp-write');
  });
  it('--no-agent leaves the agent out; --no-agent alone and a bad --bin are usage errors', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro', '--no-agent'], io)).toBe(0);
    expect(existsSync(join(d, '.kiro/agents'))).toBe(false);
    expect(io.all()).toContain('not installed (--no-agent)');
    expect(await initCommand([tmp(), '--no-agent'], capture())).toBe(2);
    expect(await initCommand([tmp(), '--bin', '"unclosed'], capture())).toBe(2);
    expect(await initCommand([tmp(), '--kiro', '--mcp-bin', '   '], capture())).toBe(2);
    expect(await initCommand([tmp(), tmp()], capture())).toBe(2);
  });

  it('plain init (no --kiro) is unchanged: no agent, no summary, never touches mcp.json', async () => {
    const d = tmp();
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(join(d, '.kiro/settings/mcp.json'), MCP);
    const io = capture();
    expect(await initCommand([d], io)).toBe(0);
    expect(existsSync(join(d, '.kiro/agents/exorcist-reviewer.json'))).toBe(false);
    expect(readFileSync(join(d, '.kiro/settings/mcp.json'), 'utf8')).toBe(MCP);
    expect(io.all()).not.toContain('Exorcist 98 for Kiro');
  });

  it('--kiro without --shield reports the MCP config but leaves it alone', async () => {
    const d = tmp();
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(join(d, '.kiro/settings/mcp.json'), MCP);
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(readFileSync(join(d, '.kiro/settings/mcp.json'), 'utf8')).toBe(MCP);
    expect(io.all()).toContain('.kiro/settings/mcp.json: 2 servers, 0 behind the Shield');
  });

  it('--shield puts every server behind the Shield with the --bin command, and unwrap restores the file byte for byte', async () => {
    const d = tmp();
    const cfg = join(d, '.kiro/settings/mcp.json');
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(cfg, MCP);
    const io = capture();
    expect(await initCommand([d, '--shield', '--bin', '"/opt/node 22/bin/node" /opt/x98/cli.mjs'], io)).toBe(0);
    const wrapped = json(cfg) as { mcpServers: Record<string, { command: string; args: string[] }> };
    for (const name of ['notes', 'docs']) {
      const e = wrapped.mcpServers[name];
      expect(e && isWrapped(e), name).toBe(true);
      expect(e?.command).toBe('/opt/node 22/bin/node');
      expect(e?.args.slice(0, 4)).toEqual(['/opt/x98/cli.mjs', 'shield', '--server', name]);
      expect(e?.args).toContain(join(d, '.exorcist'));
    }
    expect(io.all()).toContain('Wrapped: notes, docs.');
    expect(io.all()).toContain('Undo: exorcist unwrap .kiro/settings/mcp.json');
    expect(io.all()).toContain('2 servers, 2 behind the Shield');
    // --shield implies --kiro.
    expect(existsSync(join(d, '.kiro/agents/exorcist-reviewer.json'))).toBe(true);

    // Reversible: unwrap (from any folder) finds the backup through --dir and restores the exact bytes.
    const un = capture();
    expect(await wrapCommand([cfg], un, 'unwrap')).toBe(0);
    expect(readFileSync(cfg, 'utf8')).toBe(MCP);
    expect(un.all()).toContain('byte for byte');
  });

  it('--shield running twice wraps nothing new; without an MCP config it writes the rest and exits 1', async () => {
    const d = tmp();
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(join(d, '.kiro/settings/mcp.json'), MCP);
    expect(await initCommand([d, '--shield'], capture())).toBe(0);
    const once = readFileSync(join(d, '.kiro/settings/mcp.json'), 'utf8');
    const again = capture();
    expect(await initCommand([d, '--shield'], again)).toBe(0);
    expect(readFileSync(join(d, '.kiro/settings/mcp.json'), 'utf8')).toBe(once);
    expect(again.all()).toContain('Nothing to wrap.');
    expect(again.all()).toContain('Kept existing .kiro/agents/exorcist-reviewer.json');

    const empty = tmp();
    const io = capture();
    expect(await initCommand([empty, '--shield'], io)).toBe(1);
    expect(io.all()).toContain('there is no .kiro/settings/mcp.json to wrap');
    expect(existsSync(join(empty, '.kiro/hooks/exorcist-secrets.json'))).toBe(true);
    expect(existsSync(join(empty, '.kiro/settings/mcp.json'))).toBe(false);
  });

  it('never overwrites without --force, and --force replaces', async () => {
    const d = tmp();
    expect(await initCommand([d, '--kiro'], capture())).toBe(0);
    writeFileSync(join(d, '.kiro/agents/exorcist-reviewer.json'), '{"name":"mine"}\n');
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(1);
    expect(readFileSync(join(d, '.kiro/agents/exorcist-reviewer.json'), 'utf8')).toBe('{"name":"mine"}\n');
    expect(io.all()).toContain('kept  .kiro/agents/exorcist-reviewer.json');
    expect(await initCommand([d, '--kiro', '--force'], capture())).toBe(0);
    expect((json(join(d, '.kiro/agents/exorcist-reviewer.json')) as { name: string }).name).toBe('exorcist-reviewer');
  });
});

describe('init --kiro summary (m9 6.3, 6.4)', () => {
  const FILES = [
    '.kiro/hooks/exorcist-secrets.json', '.kiro/hooks/exorcist-mcp-scan.json', '.kiro/hooks/exorcist-on-access.json',
    '.kiro/steering/exorcist.md', '.kiro/agents/exorcist-reviewer.json', '.exorcist/kiro-hook.sh', '.exorcist/.gitignore', '.githooks/pre-commit',
  ];
  const withMcp = (d: string, servers: object): void => {
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(join(d, '.kiro/settings/mcp.json'), JSON.stringify({ mcpServers: servers }));
  };
  const entryLines = (out: string, rel: string): string[] => out.split('\n').filter((l) => /^ {2}(wrote|kept ) /.test(l) && l.endsWith(rel));
  it('lists every written file exactly once on stdout', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    const out = io.outs.join('\n');
    for (const f of FILES) {
      expect(entryLines(out, f), f).toHaveLength(1);
      expect(out.split('\n').filter((l) => l.startsWith('Wrote ') && l.endsWith(f)), f).toHaveLength(0);
    }
  });
  it('warns, naming the server, when autoApprove has "*"; also with --shield', async () => {
    for (const flag of ['--kiro', '--shield']) {
      const d = tmp();
      withMcp(d, { risky: { command: 'node', args: ['a.js'], autoApprove: ['*'] }, fine: { command: 'node', args: ['b.js'], autoApprove: ['read'] } });
      const io = capture();
      expect(await initCommand([d, flag], io)).toBe(0);
      const out = io.outs.join('\n');
      expect(out).toContain('WARNING: server "risky" has autoApprove "*"');
      expect(out).not.toContain('server "fine"');
      expect(out).toContain('2 servers');
    }
  });
  it('does not warn for a specific tool list or without autoApprove', async () => {
    const d = tmp();
    withMcp(d, { a: { command: 'node', autoApprove: ['read', 'list'] }, b: { command: 'node' } });
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(io.all()).not.toContain('WARNING');
  });
  it('prints a server name with an escape sequence escaped and caps its length', async () => {
    const d = tmp();
    withMcp(d, { ['x\u001b[31mred' + 'y'.repeat(200)]: { command: 'node', autoApprove: ['*'] } });
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    const out = io.outs.join('\n');
    expect(out).not.toContain('\u001b');
    expect(out).toContain('x[U+001B][31mred');
    expect(out).toContain('...');
    expect(out).not.toContain('y'.repeat(100));
  });
});
describe('splitCommand (how --bin and --mcp-bin become a command and its arguments)', () => {
  it('splits on whitespace and groups quotes', () => {
    expect(splitCommand(DEFAULT_BIN)).toEqual(['npx', '-y', '@exorcist-98/cli@0.3.10']);
    expect(splitCommand(`"/a b/node" '/c d/cli.mjs'  x`)).toEqual(['/a b/node', '/c d/cli.mjs', 'x']);
    expect(splitCommand('""')).toEqual(['']);
    expect(splitCommand('  ')).toBeNull();
    expect(splitCommand('"open')).toBeNull();
  });

  it('PBT-INIT-01: any list of words, each double-quoted and joined by spaces, splits back to the same list', () => {
    const word = fc.string({ minLength: 0, maxLength: 12 }).filter((w) => !w.includes('"'));
    fc.assert(fc.property(fc.array(word, { minLength: 1, maxLength: 6 }), (words) => {
      expect(splitCommand(words.map((w) => `"${w}"`).join(' '))).toEqual(words);
    }));
  });
});

describe('init --kiro: web-fetch and env-write guards (CT-15)', () => {
  const WF = '.kiro/hooks/exorcist-guard-web-fetch.json';
  const EW = '.kiro/hooks/exorcist-guard-env-write.json';
  it('CT-15: --kiro writes both hooks through the runner with the right triggers and matchers', async () => {
    const d = tmp();
    expect(await initCommand([d, '--kiro', '--bin', '/opt/x98/cli.mjs'], capture())).toBe(0);
    const wf = hookOf(d, 'exorcist-guard-web-fetch');
    const ew = hookOf(d, 'exorcist-guard-env-write');
    expect(existsSync(join(d, WF)) && existsSync(join(d, EW))).toBe(true);
    expect([wf.trigger, ew.trigger]).toEqual(['PreToolUse', 'PreToolUse']);
    expect(wf.matcher).toBe('web_fetch|webFetch|remote_web_search|web_search|webSearch|shell|execute_bash|executeBash|run_command|bash'); // m18 HK-12: searches and shell network tools
    expect(ew.matcher).toBe('write|fs_write|str_replace|shell|execute_bash|executeBash|run_command|bash'); // m18 HK-11: shell writes
    expect(wf.action.command).toBe('sh .exorcist/kiro-hook.sh /opt/x98/cli.mjs guard-web-fetch');
    expect(ew.action.command).toBe('sh .exorcist/kiro-hook.sh /opt/x98/cli.mjs guard-env-write');
    expect(wf.enabled).toBeUndefined();
    expect(ew.enabled).toBeUndefined();
  });
  it('CT-15: both are on under the default command, since the pinned 0.3.1 has both commands', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(hookOf(d, 'exorcist-guard-web-fetch').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-guard-env-write').enabled).toBeUndefined();
    expect(hookOf(d, 'exorcist-guard-web-fetch').action.command).toContain(DEFAULT_BIN);
    const out = io.all();
    expect(out).not.toContain('has no guard-web-fetch command');
    expect(out).not.toContain('has no guard-env-write command');
  });
  it('CT-15: both are listed in the help text and in the --kiro summary', async () => {
    const h = capture();
    expect(await initCommand(['--help'], h)).toBe(0);
    const d = tmp();
    const io = capture();
    await initCommand([d, '--kiro'], io);
    for (const text of [h.all(), io.all()]) {
      expect(text).toContain('exorcist-guard-web-fetch.json');
      expect(text).toContain('exorcist-guard-env-write.json');
    }
  });
  it('CT-15: an existing hook file is kept without --force and replaced with it', async () => {
    const d = tmp();
    mkdirSync(join(d, '.kiro/hooks'), { recursive: true });
    writeFileSync(join(d, WF), '{"mine":true}\n');
    const io = capture();
    expect(await initCommand([d, '--kiro'], io)).toBe(0);
    expect(readFileSync(join(d, WF), 'utf8')).toBe('{"mine":true}\n');
    expect(io.all()).toContain(`kept  ${WF}`);
    expect(await initCommand([d, '--kiro', '--force'], capture())).toBe(0);
    expect(hookOf(d, 'exorcist-guard-web-fetch').name).toBe('exorcist-guard-web-fetch');
  });
});

describe('init --kiro --sandbox (CT-16, CT-17)', () => {
  const SB = '.kiro/settings/sandbox.json';
  it('CT-16: the first run writes the documented fields and prints what it wrote and how to undo it', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--kiro', '--sandbox'], io)).toBe(0);
    expect(json(join(d, SB))).toEqual({ enabled: true, networkAccess: 'DEFAULT_BLOCKED', mcpSandboxing: true });
    expect(io.all()).toContain(`Wrote ${SB}`);
    expect(io.all()).toContain(`Undo: delete ${SB}`);
  });
  it('CT-16: the written file passes a check built from the documented fields and gives no EX-035 finding', async () => {
    const d = tmp();
    await initCommand([d, '--kiro', '--sandbox'], capture());
    const text = readFileSync(join(d, SB), 'utf8');
    const o = JSON.parse(text) as Record<string, unknown>;
    expect(Object.keys(o).sort()).toEqual(['enabled', 'mcpSandboxing', 'networkAccess']);
    expect(typeof o['enabled']).toBe('boolean');
    expect(['DEFAULT_BLOCKED', 'COMMON_DEPENDENCIES', 'DEFAULT_ALLOWED']).toContain(o['networkAccess']);
    expect(typeof o['mcpSandboxing']).toBe('boolean');
    expect(sandboxFindings(text, SB)).toEqual([]);
  });
  it('CT-16: a second run leaves the file unchanged and says so (idempotent)', async () => {
    const d = tmp();
    await initCommand([d, '--kiro', '--sandbox'], capture());
    const once = readFileSync(join(d, SB), 'utf8');
    const io = capture();
    await initCommand([d, '--kiro', '--sandbox'], io);
    expect(readFileSync(join(d, SB), 'utf8')).toBe(once);
    expect(io.all()).toContain(`Left ${SB} unchanged`);
    expect(io.all()).not.toContain(`Wrote ${SB}`);
  });
  it('CT-16: an existing file is kept, even with --force', async () => {
    const d = tmp();
    mkdirSync(join(d, '.kiro/settings'), { recursive: true });
    writeFileSync(join(d, SB), '{"enabled":false}\n');
    const io = capture();
    await initCommand([d, '--kiro', '--sandbox', '--force'], io);
    expect(readFileSync(join(d, SB), 'utf8')).toBe('{"enabled":false}\n');
    expect(io.all()).toContain(`Left ${SB} unchanged`);
  });
  it('CT-16: --sandbox without --kiro is refused and writes nothing; --shield implies --kiro', async () => {
    const d = tmp();
    const io = capture();
    expect(await initCommand([d, '--sandbox'], io)).toBe(2);
    expect(io.all()).toContain('--sandbox only makes sense with --kiro');
    expect(existsSync(join(d, SB))).toBe(false);
    expect(existsSync(join(d, '.kiro/hooks'))).toBe(false);
  });
  it('CT-17: init and init --kiro without --sandbox never create or change the file, and mention the option', async () => {
    const d = tmp();
    const plain = capture();
    expect(await initCommand([d], plain)).toBe(0);
    expect(existsSync(join(d, SB))).toBe(false);
    const kiro = capture();
    expect(await initCommand([d, '--kiro'], kiro)).toBe(0);
    expect(existsSync(join(d, SB))).toBe(false);
    expect(kiro.all()).toContain('exorcist init --kiro --sandbox');
    const e = tmp();
    mkdirSync(join(e, '.kiro/settings'), { recursive: true });
    writeFileSync(join(e, SB), '{"enabled":false}\n');
    await initCommand([e, '--kiro', '--force'], capture());
    expect(readFileSync(join(e, SB), 'utf8')).toBe('{"enabled":false}\n');
  });
  it('CT-17: the help text documents --sandbox', async () => {
    const h = capture();
    expect(await initCommand(['--help'], h)).toBe(0);
    expect(h.all()).toContain('--sandbox');
    expect(h.all()).toContain('Undo: delete the file');
  });
});
