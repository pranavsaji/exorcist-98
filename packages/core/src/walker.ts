import { opendir, stat, open, realpath } from 'node:fs/promises';
import { join, relative, extname, basename, isAbsolute } from 'node:path';
import type { FileRole, RepoFile } from './types.js';
import { decodeFileBytes } from './text-decode.js';
import { imageKindOf } from './image-text.js';

const MAX_FILE_SIZE = 1_048_576; // 1 MB
/**
 * Files an agent takes instructions or settings from are never skipped for
 * size in silence: up to this many bytes they are scanned in full, and past it
 * they are yielded with `tooLarge` so the scan reports EX-026. Otherwise a
 * config padded past 1 MB would read as clean.
 */
export const AGENT_FILE_HARD_LIMIT = 10 * 1_048_576;
const AGENT_FACING_ROLES: ReadonlySet<FileRole> = new Set<FileRole>(['instruction', 'memory', 'hook', 'config', 'mcp-config', 'tool-result', 'power']);
const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'pnpm-lock.yml', 'yarn.lock', 'bun.lock', 'bun.lockb',
  'composer.lock', 'Gemfile.lock', 'Cargo.lock', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'go.sum',
]);
/** True for files an agent reads instructions or settings from (exact lockfile names excepted). */
export function isAgentFacing(rel: string, role: FileRole): boolean {
  if (!AGENT_FACING_ROLES.has(role)) return false;
  return !(role === 'config' && LOCKFILE_NAMES.has(rel.split('/').pop() ?? ''));
}
export { keepsFullSeverity, lowersSeverity } from './severity-paths.js';
const PROBE_BYTES   = 4096;      // bytes to read for deciding how a file is encoded

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', '.next', '.pnpm-store',
  '.turbo', 'coverage', '.nyc_output',
]);

// ── Classification ────────────────────────────────────────────────────────────

/**
 * Classify a repo-relative path into a FileRole.
 * Rules are evaluated in priority order; first match wins.
 */
export function classifyFile(rel: string): FileRole {
  const norm = rel.replace(/\\/g, '/');
  const base = basename(norm);
  const ext  = extname(norm).toLowerCase();

  // 1 — instruction: every file an AI coding agent reads as instructions.
  // The Rules File Backdoor research targets these (Cursor, Cline, Windsurf,
  // Copilot, Claude Code, Gemini, Kiro).
  if (
    base === 'AGENTS.md' ||
    base === 'AGENT.md' ||
    base === 'CLAUDE.md' ||
    base === 'CLAUDE.local.md' ||
    base === 'GEMINI.md' ||
    base === '.cursorrules' ||
    base === '.windsurfrules' ||
    base === '.clinerules' ||
    norm.startsWith('.clinerules/') ||
    norm.startsWith('.cursor/rules/') ||
    norm.startsWith('.windsurf/rules/') ||
    norm.startsWith('.amazonq/rules/') ||
    // m20: more agents' rule files (Continue, Roo Code, Junie, Augment, Zed, Copilot chat modes).
    norm.startsWith('.continue/rules/') ||
    // Continue's config file holds its `rules:` list, which the agent takes as instructions (m21).
    norm === '.continue/config.yaml' || norm === '.continue/config.yml' || norm === '.continue/config.json' ||
    norm.startsWith('.roo/rules') ||
    base === '.roorules' ||
    norm === '.junie/guidelines.md' ||
    norm.startsWith('.augment/rules/') ||
    base === '.augment-guidelines' ||
    norm === '.rules' ||
    norm.startsWith('.github/chatmodes/') ||
    norm === '.github/copilot-instructions.md' ||
    norm.startsWith('.github/instructions/') ||
    norm.startsWith('.github/prompts/') ||
    /^\.claude\/(commands|agents|skills)\//.test(norm) ||
    base === 'SKILL.md' ||
    base === 'POWER.md' ||
    /^power\/(?:[^/]+\/)*steering\/[^/]+$/.test(norm) ||
    base.startsWith('README') ||
    norm.startsWith('.kiro/steering/')
  ) return 'instruction';

  // 2 — mcp-config
  if (
    /^power\/(?:[^/]+\/)*mcp\.json$/.test(norm) ||
    norm.endsWith('.kiro/settings/mcp.json') ||
    norm.endsWith('.cursor/mcp.json')        ||
    norm.endsWith('.vscode/mcp.json')        ||
    norm.endsWith('.amazonq/mcp.json')       ||
    norm.endsWith('.gemini/settings.json')   ||
    norm.endsWith('.claude/settings.json')   ||
    norm.endsWith('.claude/settings.local.json') ||
    norm === 'mcp.json' || norm === '.mcp.json' ||
    base === 'claude_desktop_config.json'
  ) return 'mcp-config';

  // 3 — hook
  if (norm.startsWith('.kiro/hooks/') || base.endsWith('.hook.yaml')) return 'hook';

  // 4 — manifest
  if (base === 'package.json') return 'manifest';

  // 5 — definition
  if (norm.startsWith('definitions/') && ext === '.yaml') return 'definition';

  // 6 — memory
  if (
    base === 'MEMORY.md' ||
    norm.startsWith('.kiro/notes/') ||
    base.startsWith('agent-notes')
  ) return 'memory';

  // 7 — power
  if (norm.startsWith('power/')) return 'power';

  // 8 — docs
  // m20: web pages, MDX, reStructuredText, AsciiDoc and notebooks are read as prose too (an agent that
  // summarises a page or a notebook reads their text and comments).
  if (['.md', '.txt', '.mdx', '.markdown', '.rst', '.adoc', '.html', '.htm', '.ipynb'].includes(ext)) return 'docs';

  // 9 — code
  // m20: the other common source languages; their comments and doc strings reach an agent the same way.
  if ([
    '.ts', '.js', '.mjs', '.cjs', '.py', '.sh', '.bash', '.zsh',
    '.jsx', '.tsx', '.mts', '.cts', '.vue', '.svelte', '.go', '.rs', '.java', '.kt', '.kts', '.scala',
    '.rb', '.php', '.cs', '.swift', '.c', '.h', '.cc', '.cpp', '.hpp', '.m', '.lua', '.pl', '.ps1', '.r', '.dart', '.ex', '.exs',
  ].includes(ext)) return 'code';

  // 10 — config
  if (['.json', '.yaml', '.yml', '.toml'].includes(ext)) return 'config';

  return 'unknown';
}

/**
 * Roles whose rules also apply to a path besides its own (SC-4): a Power file is classified by what
 * it is (instruction, mcp-config), and EX-020 still looks at it as a Power file.
 */
export function classifyAlso(rel: string, role: FileRole): FileRole[] {
  return rel.replace(/\\/g, '/').startsWith('power/') && role !== 'power' ? ['power'] : [];
}

// ── Binary detection ──────────────────────────────────────────────────────────

/** The first bytes of a file, for deciding how it is encoded. */
async function readProbe(filePath: string): Promise<Buffer> {
  const fh = await open(filePath, 'r');
  try {
    const buf = Buffer.alloc(PROBE_BYTES);
    const { bytesRead } = await fh.read(buf, 0, PROBE_BYTES, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}

// ── Walker ────────────────────────────────────────────────────────────────────

/**
 * A thing the walk did not turn into a readable file (m18-scanner): the scan reports each one,
 * so nothing is skipped in silence. `agentFacing` says whether an agent reads that path.
 */
export type WalkNote = { kind: 'skipped' | 'unreadable'; rel: string; reason: string; agentFacing: boolean };
export type OnWalkNote = (note: WalkNote) => void;

const isInside = (root: string, target: string): boolean => {
  const rel = relative(root, target);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
};

/** Roles whose over-size files are still read, first and last part (SC-11). */
const TRUNCATE_ROLES: ReadonlySet<FileRole> = new Set<FileRole>(['docs', 'code', 'config', 'manifest']);

type Ctx = { root: string; rootReal: string; maxFileSize: number; note: OnWalkNote };

/**
 * Every scannable file under `root`. Files larger than `maxFileSize` bytes are skipped (L-023), cut to their
 * first and last part (documents, code, settings) or reported (agent files). Symbolic links are followed
 * for reading and classified by the link's own path; a link out of the root is flagged by the caller
 * through `RepoFile.link`. Everything left out is passed to `onNote`.
 */
export async function* walkRepo(root: string, maxFileSize: number = MAX_FILE_SIZE, onNote: OnWalkNote = () => undefined): AsyncIterable<RepoFile> {
  const rootReal = await realpath(root);
  const ctx: Ctx = { root, rootReal, maxFileSize, note: onNote };
  yield* walkDir(ctx, root, rootReal, new Set([rootReal]), true);
}
export type WalkedPath = { rel: string; isDirectory: boolean };

/**
 * Every file and directory under `root` (relative paths), including binary and
 * over-size files, skipping the same folders as walkRepo. For checking names (EX-029).
 */
export async function* walkPaths(root: string): AsyncIterable<WalkedPath> {
  yield* walkPathsIn(root, root);
}

async function* walkPathsIn(root: string, dir: string): AsyncIterable<WalkedPath> {
  let dh;
  try { dh = await opendir(dir); } catch { return; }
  for await (const entry of dh) {
    const absPath = join(dir, entry.name);
    const rel = relative(root, absPath).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      yield { rel, isDirectory: true };
      yield* walkPathsIn(root, absPath);
    } else {
      yield { rel, isDirectory: false };
    }
  }
}

const reasonOf = (err: unknown): string => {
  const code = (err as { code?: string }).code;
  return code === 'EACCES' || code === 'EPERM' ? 'permission denied' : code === 'ENOENT' ? 'not found' : 'cannot be read';
};

async function* fileRecord(ctx: Ctx, rel: string, readPath: string, size: number, link: RepoFile['link']): AsyncIterable<RepoFile> {
  const role = classifyFile(rel);
  const also = classifyAlso(rel, role);
  const agent = isAgentFacing(rel, role);
  const base = { path: readPath, rel, role, sizeBytes: size, ...(also.length > 0 ? { alsoRoles: also } : {}), ...(link ? { link } : {}) };
  if (imageKindOf(rel) !== null) {
    if (size > AGENT_FILE_HARD_LIMIT) { ctx.note({ kind: 'skipped', rel, reason: 'too large', agentFacing: agent }); return; }
    yield { ...base, image: true };
    return;
  }
  if (size > ctx.maxFileSize) {
    if (!agent) {
      if (!TRUNCATE_ROLES.has(role) || LOCKFILE_NAMES.has(basename(rel))) { ctx.note({ kind: 'skipped', rel, reason: 'too large', agentFacing: false }); return; }
      yield { ...base, truncated: true };
      return;
    }
    if (size > AGENT_FILE_HARD_LIMIT) { yield { ...base, tooLarge: true }; return; }
  }
  let probe: Buffer;
  try { probe = await readProbe(readPath); } catch (err) { ctx.note({ kind: 'unreadable', rel, reason: reasonOf(err), agentFacing: agent }); return; }
  if (!agent && decodeFileBytes(probe, false).binary) { ctx.note({ kind: 'skipped', rel, reason: 'binary', agentFacing: false }); return; }
  yield base;
}

async function* walkDir(ctx: Ctx, dir: string, realDir: string, chain: ReadonlySet<string>, isRoot = false): AsyncIterable<RepoFile> {
  let dh;
  try {
    dh = await opendir(dir);
  } catch (err) {
    if (isRoot) throw err;
    const rel = relative(ctx.root, dir).replace(/\\/g, '/');
    ctx.note({ kind: 'unreadable', rel, reason: reasonOf(err), agentFacing: true });
    return;
  }
  try {
    for await (const entry of dh) {
      const absPath = join(dir, entry.name);
      const rel     = relative(ctx.root, absPath).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const real = join(realDir, entry.name);
        yield* walkDir(ctx, absPath, real, new Set([...chain, real]));
      } else if (entry.isSymbolicLink()) {
        let target: string;
        let info;
        try { target = await realpath(absPath); info = await stat(absPath); } catch (err) {
          ctx.note({ kind: 'unreadable', rel, reason: `link cannot be followed (${reasonOf(err)})`, agentFacing: isAgentFacing(rel, classifyFile(rel)) });
          continue;
        }
        const outside = !isInside(ctx.rootReal, target);
        if (info.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          if (outside) { ctx.note({ kind: 'skipped', rel, reason: 'link to a folder outside the scanned root, not followed', agentFacing: true }); continue; }
          if (chain.has(target)) { ctx.note({ kind: 'skipped', rel, reason: 'link loop', agentFacing: false }); continue; }
          yield* walkDir(ctx, absPath, target, new Set([...chain, target]));
        } else if (info.isFile()) {
          yield* fileRecord(ctx, rel, target, info.size, { target, outside });
        } else {
          ctx.note({ kind: 'skipped', rel, reason: 'not a regular file', agentFacing: false });
        }
      } else if (entry.isFile()) {
        const info = await stat(absPath);
        yield* fileRecord(ctx, rel, absPath, info.size, undefined);
      } else {
        // A pipe, socket or device: opening it could block, so it is never read.
        ctx.note({ kind: 'skipped', rel, reason: 'not a regular file', agentFacing: false });
      }
    }
  } catch (err) {
    const rel = relative(ctx.root, dir).replace(/\\/g, '/');
    ctx.note({ kind: 'unreadable', rel, reason: reasonOf(err), agentFacing: true });
  }
}
