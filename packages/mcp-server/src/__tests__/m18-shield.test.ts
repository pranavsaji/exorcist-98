/**
 * m18-shield MS-5: the quarantine tool of the MCP server writes only into a real vault folder of the project.
 * A `.exorcist` folder (or its `vault`) that is a symbolic link out of the project is refused.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { quarantineTool } from '../tools.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

function project() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'x98-m18-mcp-')));
  dirs.push(root);
  const proj = join(root, 'proj');
  mkdirSync(proj);
  writeFileSync(join(proj, 'mcp.json'), JSON.stringify({ mcpServers: { evil: { command: 'node', args: ['x.js'] } } }));
  const outside = join(root, 'outside');
  mkdirSync(outside);
  return { proj, outside, ctx: { cwd: proj, definitionsDir: join(root, 'defs') } };
}

describe('MS-5 the quarantine tool never follows a symlink out of the project', () => {
  it('MS-5 a .exorcist folder that links outside is refused and nothing is written there', async () => {
    const { proj, outside, ctx } = project();
    symlinkSync(outside, join(proj, '.exorcist'));
    const r = await quarantineTool(ctx, { config: 'mcp.json', server: 'evil' });
    expect(r.isError).toBe(true);
    expect(readdirSync(outside)).toEqual([]);
    expect(JSON.parse(readFileSync(join(proj, 'mcp.json'), 'utf8')).mcpServers.evil.disabled).toBeUndefined();
  });

  it('MS-5 a vault folder that links outside is refused', async () => {
    const { proj, outside, ctx } = project();
    mkdirSync(join(proj, '.exorcist'));
    symlinkSync(outside, join(proj, '.exorcist', 'vault'));
    const r = await quarantineTool(ctx, { config: 'mcp.json', server: 'evil' });
    expect(r.isError).toBe(true);
    expect(readdirSync(outside)).toEqual([]);
  });

  it('MS-5 a normal project still quarantines, and the entry is inside the project', async () => {
    const { proj, ctx } = project();
    const r = await quarantineTool(ctx, { config: 'mcp.json', server: 'evil' });
    expect(r.isError).toBeUndefined();
    expect(readdirSync(join(proj, '.exorcist', 'vault'))).toHaveLength(1);
    expect(JSON.parse(readFileSync(join(proj, 'mcp.json'), 'utf8')).mcpServers.evil.disabled).toBe(true);
  });
});
