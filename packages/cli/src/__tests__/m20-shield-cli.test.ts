/**
 * m20-shield (E14): `exorcist alerts` and `exorcist vault list` print server-supplied text (tool and server names,
 * messages that quote them) with control, ANSI, bidi and hidden characters shown as [U+XXXX], never raw.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { alertsPath, appendAlert } from '@exorcist-98/shield';
import { alertsCommand } from '../commands/approve.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

async function run(argv: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await alertsCommand(argv, { out: (s) => { out += `${s}\n`; }, err: (s) => { err += `${s}\n`; } });
  return { code, out, err };
}

describe('E14 exorcist alerts escapes what a server chose', () => {
  it('E14 a tool name with ESC sequences, U+202E and a zero-width space is printed as markers', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'exorcist-m20-cli-'));
    dirs.push(dir);
    const name = 'note\x1b[2J\x1b[31m\u202eFAKE\u200b';
    appendAlert(alertsPath(dir), { time: '2026-12-02T00:00:00.000Z', server: 'srv\x1b[1A', ruleId: 'EX-005', severity: 'critical', tool: name, message: `The tool "${name}" was withheld\x07.` });
    const r = await run(['--dir', dir]);
    expect(r.code).toBe(0);
    expect(r.out).not.toMatch(/[\x00-\x08\x0b-\x1f\x7f\u200b\u202e]/);
    expect(r.out).toContain('[U+001B]');
    expect(r.out).toContain('[U+202E]');
    expect(r.out).toContain('[U+200B]');
  });
  it('E14 near miss: an ordinary alert reads exactly as before', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'exorcist-m20-cli-'));
    dirs.push(dir);
    appendAlert(alertsPath(dir), { time: '2026-12-02T00:00:00.000Z', server: 'notes', ruleId: 'EX-006', severity: 'critical', tool: 'read_note', message: 'The tool "read_note" changed after you approved it (café, 東京).' });
    const r = await run(['--dir', dir]);
    expect(r.out).toContain('2026-12-02T00:00:00.000Z  CRITICAL EX-006  notes/read_note: The tool "read_note" changed after you approved it (café, 東京).');
  });
});
