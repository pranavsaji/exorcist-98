// m6-os-release REQ-09 described `exorcist approve session` under OS release. m18-shield (MS-8) removed that
// command: a release belongs to one call, so it is now `exorcist approve call`, with a one-time code.
// This file keeps the guarantees that still hold: nothing is written, no dialog opens, the OS is not asked,
// and the help says what a person has to do. Only fakes: no prompt or dialog can open.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FileSessionStore } from '@exorcist-98/shield';
import type { OsAuth, OsVerdict } from '@exorcist-98/shield';
import { APPROVE_HELP, approveCommand } from '../commands/approve.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

const KEY = 'p5151-abcd1234';

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'exorcist-m6-approve-'));
  dirs.push(root);
  const dir = join(root, '.exorcist');
  const now = new Date().toISOString();
  new FileSessionStore(dir, KEY).write({
    version: 1, writer: '5151', updated: now,
    facts: [{ kind: 'untrusted', server: 'web', tool: 'fetch_url', ruleId: 'CAP-010', time: now }], grants: [],
  });
  const out: string[] = [];
  const io = { out: (x: string) => void out.push(x), err: (x: string) => void out.push(x) };
  return { dir, io, out };
}

const fakeAuth = (available: boolean) => {
  const verify = vi.fn(async (_reason: string): Promise<OsVerdict> => 'ok');
  const auth: OsAuth = { available: async () => available, verify };
  return Object.assign(auth, { verify });
};

function term(interactive: boolean) {
  const dialog = vi.fn(async () => 'allow' as const);
  const ask = vi.fn(async () => '');
  return { t: { interactive, dialog, ask, nonce: () => 'c0ffee' }, dialog, ask };
}

describe('m6 approve session, replaced by approve call in m18-shield (MS-8)', () => {
  it.each([true, false])('approve session (interactive: %s) is removed: it exits 2, writes nothing, asks nothing, never opens a dialog or the OS', async (interactive) => {
    const { dir, io, out } = setup();
    const { t, dialog, ask } = term(interactive);
    const auth = fakeAuth(true);
    const before = readdirSync(join(dir, 'sessions', KEY)).sort();

    expect(await approveCommand(['session', KEY, '--dir', dir], io, t, auth)).toBe(2);

    expect(out.join('\n')).toContain('approve call');
    expect(readdirSync(join(dir, 'sessions', KEY)).sort()).toEqual(before);
    expect(existsSync(join(dir, 'sessions', KEY, 'cli.json'))).toBe(false);
    expect(dialog).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
    expect(auth.verify).not.toHaveBeenCalled();
  });

  it('approve call refuses a run with no terminal before it asks anything', async () => {
    const { dir, io, out } = setup();
    const { t, dialog, ask } = term(false);
    expect(await approveCommand(['call', 'a'.repeat(12), '--dir', dir], io, t, fakeAuth(true))).toBe(1);
    expect(out.join('\n')).toContain('only runs in an interactive terminal');
    expect(dialog).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  it('APPROVE_HELP describes the system prompt, the one-time code and the removal of session release', () => {
    expect(APPROVE_HELP).toMatch(/system prompt/u);
    expect(APPROVE_HELP).toMatch(/Touch ID/u);
    expect(APPROVE_HELP).toMatch(/one-time code/u);
    expect(APPROVE_HELP).toMatch(/exactly that call/u);
    expect(APPROVE_HELP).toMatch(/approve session.*removed/u);
  });
});
