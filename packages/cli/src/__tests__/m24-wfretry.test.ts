/**
 * m24-wfretry: the exorcise workflow must not fail on a cold start.
 * WR-1: cleaner retries when scanner unavailable
 * WR-2: MCP server supports --version flag
 * WR-3: init prints cache warm-up command
 * WR-4: demo workflow runs warm-up
 */
import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { DEFAULT_MCP_BIN, initCommand } from '../commands/init.js';
import { CLEANER_PROMPT, EXORCISE_STEP_PROMPT } from '../kiro-workflow.js';
import type { Io } from '../util.js';

const here = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(here, '../../../..');

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-m24-'))); dirs.push(d); return d; };
const capture = (): Io & { all: () => string } => {
  const lines: string[] = [];
  return { out: (s) => { lines.push(s); }, err: (s) => { lines.push(s); }, all: () => lines.join('\n') };
};

describe('WR-1: cleaner retries when scanner unavailable', () => {
  it('WR-1.1: CLEANER_PROMPT contains retry instructions', () => {
    expect(CLEANER_PROMPT).toContain('unavailable');
    expect(CLEANER_PROMPT).toContain('error');
    expect(CLEANER_PROMPT).toMatch(/three attempts|3 attempts/i);
    expect(CLEANER_PROMPT).toContain('SCANNER UNAVAILABLE');
  });

  it('WR-1.2: CLEANER_PROMPT says not to treat unavailability as CLEAN', () => {
    expect(CLEANER_PROMPT).toMatch(/never.*unavailable.*clean|unavailable.*never.*clean/is);
    expect(CLEANER_PROMPT).toMatch(/only.*scan_repo.*clean|scan_repo.*only.*clean/is);
  });

  it('WR-1.3: CLEANER_PROMPT says not to edit files when scanner unavailable', () => {
    expect(CLEANER_PROMPT).toMatch(/unavailable.*do not edit|unavailable.*not edit/i);
  });

  it('WR-1.4: EXORCISE_STEP_PROMPT contains retry instructions', () => {
    expect(EXORCISE_STEP_PROMPT).toContain('unavailable');
    expect(EXORCISE_STEP_PROMPT).toMatch(/three attempts|3 attempts/i);
    expect(EXORCISE_STEP_PROMPT).toContain('SCANNER UNAVAILABLE');
  });

  it('WR-1.5: EXORCISE_STEP_PROMPT says not to treat unavailability as CLEAN', () => {
    expect(EXORCISE_STEP_PROMPT).toMatch(/never.*unavailable.*clean|unavailable.*never.*clean/is);
  });

  it('WR-1.6: EXORCISE_STEP_PROMPT says not to edit files when scanner unavailable', () => {
    expect(EXORCISE_STEP_PROMPT).toMatch(/unavailable.*do not edit|unavailable.*not edit|unavailable.*nothing else/i);
  });

  it('WR-1.7: EXORCISE_STEP_PROMPT mentions waiting between attempts', () => {
    expect(EXORCISE_STEP_PROMPT).toMatch(/wait|try again/i);
  });
});

describe('WR-2: MCP server supports --version flag', () => {
  it('WR-2.1: --version exits 0 and prints the version', async () => {
    const mcpServer = join(REPO, 'packages/mcp-server/dist/index.mjs');
    const result = await new Promise<{ code: number; output: string }>((resolve) => {
      const proc = spawn(process.execPath, [mcpServer, '--version'], { timeout: 2000 });
      const chunks: Buffer[] = [];
      proc.stdout.on('data', (d) => chunks.push(d as Buffer));
      proc.stderr.on('data', (d) => chunks.push(d as Buffer));
      proc.on('close', (code) => resolve({ code: code ?? -1, output: Buffer.concat(chunks).toString('utf8') }));
      proc.on('error', () => resolve({ code: -1, output: '' }));
    });

    expect(result.code).toBe(0);
    expect(result.output).toMatch(/^\d+\.\d+\.\d+\n?$/);
  }, 5000);

  it('WR-2.2: --version completes quickly (does not hang reading stdin)', async () => {
    const mcpServer = join(REPO, 'packages/mcp-server/dist/index.mjs');
    const start = Date.now();
    await new Promise<void>((resolve) => {
      const proc = spawn(process.execPath, [mcpServer, '--version'], { timeout: 2000 });
      proc.on('close', () => resolve());
      proc.on('error', () => resolve());
    });
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(2000); // Should complete in well under 2s if not hanging
  }, 5000);

  it('WR-2.3: the version in the code matches DEFAULT_MCP_BIN', () => {
    const indexSource = readFileSync(join(REPO, 'packages/mcp-server/src/index.ts'), 'utf8');
    const versionMatch = indexSource.match(/const VERSION = ['"]([^'"]+)['"]/);
    expect(versionMatch).not.toBeNull();
    const version = versionMatch?.[1];
    expect(DEFAULT_MCP_BIN).toContain(`@${version ?? ''}`);
  });
});

describe('WR-3: init prints cache warm-up command', () => {
  it('WR-3.1: init --kiro output contains warm-up instruction', async () => {
    const d = tmp();
    const io = capture();
    await initCommand([d, '--kiro'], io);
    const output = io.all();
    expect(output).toContain('cache');
    expect(output).toContain('--version');
    expect(output).toContain('@exorcist-98/mcp-server');
  });

  it('WR-3.2: the printed command matches DEFAULT_MCP_BIN with --version', async () => {
    const d = tmp();
    const io = capture();
    await initCommand([d, '--kiro'], io);
    const output = io.all();
    expect(output).toContain(DEFAULT_MCP_BIN);
    expect(output).toContain('--version');
  });

  it('WR-3.3: the warm-up line appears after workflow installation (when agent=true)', async () => {
    const d = tmp();
    const io = capture();
    await initCommand([d, '--kiro'], io);
    const output = io.all();
    const workflowIndex = output.indexOf('Workflow');
    const warmupIndex = output.indexOf('cache');
    expect(workflowIndex).toBeGreaterThan(0);
    expect(warmupIndex).toBeGreaterThan(workflowIndex);
  });

  it('WR-3.4: init --kiro --no-agent does not print the warm-up line', async () => {
    const d = tmp();
    const io = capture();
    await initCommand([d, '--kiro', '--no-agent'], io);
    const output = io.all();
    // Should not mention caching the MCP server since no agent/workflow was installed
    const lines = output.split('\n');
    const cacheLine = lines.find((l) => l.includes('cache') && l.includes('MCP server'));
    expect(cacheLine).toBeUndefined();
  });
});

describe('WR-4: demo workflow runs warm-up', () => {
  it('WR-4.1: demo-workflow.sh --dry-run lists the warm-up command', () => {
    const script = readFileSync(join(REPO, 'scripts/demo-workflow.sh'), 'utf8');
    const lines = script.split('\n');
    
    // Find the cache header and the npx command
    const cacheHeaderIndex = lines.findIndex((l) => l.includes('Cache the MCP server'));
    expect(cacheHeaderIndex, 'Cache header not found').toBeGreaterThan(0);
    
    // Look for the step command after the header (within next 5 lines)
    const nextLines = lines.slice(cacheHeaderIndex, cacheHeaderIndex + 5);
    const hasWarmup = nextLines.some((l) => 
      l.includes('npx') && 
      l.includes('@exorcist-98/mcp-server') && 
      l.includes('--version')
    );
    expect(hasWarmup, 'Warmup command not found after cache header').toBe(true);
  });

  it('WR-4.2: warm-up appears before the workflow run', () => {
    const script = readFileSync(join(REPO, 'scripts/demo-workflow.sh'), 'utf8');
    const cacheIndex = script.indexOf('Cache the MCP server');
    const workflowIndex = script.indexOf('Run the exorcise workflow');
    expect(cacheIndex).toBeGreaterThan(0);
    expect(workflowIndex).toBeGreaterThan(cacheIndex);
  });

  it('WR-4.3: the warm-up uses the MCP server version of this repository, read from its package.json', () => {
    const script = readFileSync(join(REPO, 'scripts/demo-workflow.sh'), 'utf8');
    expect(script).toContain("packages/mcp-server/package.json').version");
    expect(script).toContain('npx -y "@exorcist-98/mcp-server@$MCP_VERSION" --version');
    expect(script).not.toMatch(/mcp-server@\d+\.\d+\.\d+ --version/);
  });
});
