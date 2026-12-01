/**
 * `exorcist scan --home` (m19-home, HM-2): read a fixed list of agent settings files in the home folder. Nothing
 * else in the home folder is opened. Each file is read only when it is a regular file that is not a symbolic link
 * (checked with lstat, opened with O_NOFOLLOW where the platform has it), and only up to 1 MiB. Findings and notes
 * name files with `~` written out, never the expanded home path. The rules are in core `home-settings.ts`.
 *
 * Never used by the MCP server: an agent cannot ask for the home folder to be read.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { clineFindings, displayFileName, kiroAgentFindings, kiroPermissionsFindings } from '@exorcist-98/core';
import type { HomeResult, SignatureFinding } from '@exorcist-98/core';

export const HOME_MAX_BYTES = 1_048_576;
const MAX_ENTRIES = 200;
const CLINE_KEY = 'saoudrizwan.claude-dev';

type Statement = { get(...args: unknown[]): unknown; run(...args: unknown[]): unknown };
type Database = { prepare(sql: string): Statement; exec(sql: string): void; close(): void };
export type SqliteModule = { DatabaseSync: new (path: string, options?: { readOnly?: boolean }) => Database };
/** Loads `node:sqlite`, or gives null when this Node.js does not have it. Injected in tests. */
export type SqliteLoader = () => Promise<SqliteModule | null>;

/** Dynamic import, so the CLI still loads on Node 20, which has no `node:sqlite`. */
export const loadNodeSqlite: SqliteLoader = async () => {
  const spec = 'node:sqlite';
  try {
    const mod: unknown = await import(spec);
    const ctor = typeof mod === 'object' && mod !== null ? (mod as { DatabaseSync?: unknown }).DatabaseSync : undefined;
    return typeof ctor === 'function' ? (mod as SqliteModule) : null;
  } catch {
    return null;
  }
};

/** The home folder: EXORCIST_HOME (for tests only), else os.homedir(). */
export function homeFolder(env: NodeJS.ProcessEnv = process.env): string {
  const forced = env['EXORCIST_HOME'];
  return forced !== undefined && forced !== '' ? forced : homedir();
}

export type HomeScanOptions = {
  home: string;
  platform?: NodeJS.Platform;
  /** Windows only: the %APPDATA% folder (default: the environment's, or <home>/AppData/Roaming). */
  appData?: string;
  loadSqlite?: SqliteLoader;
};
export type HomeScanResult = {
  findings: SignatureFinding[];
  /** Plain lines for the user (stderr): files not read, and why. */
  notes: string[];
  /** The files whose contents were read, as shown (`~/...`). */
  read: string[];
};

type Read =
  | { kind: 'ok'; text: string }
  | { kind: 'missing' }
  | { kind: 'link' }
  | { kind: 'not-file' }
  | { kind: 'too-large'; size: number }
  | { kind: 'error'; code: string };

/** Read a file without following a symbolic link, at most HOME_MAX_BYTES. */
export function readNoFollow(abs: string): Read {
  let st;
  try { st = lstatSync(abs); } catch { return { kind: 'missing' }; }
  if (st.isSymbolicLink()) return { kind: 'link' };
  if (!st.isFile()) return { kind: 'not-file' };
  if (st.size > HOME_MAX_BYTES) return { kind: 'too-large', size: st.size };
  let fd: number;
  try {
    fd = openSync(abs, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? 'error';
    return code === 'ELOOP' ? { kind: 'link' } : { kind: 'error', code };
  }
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) return { kind: 'not-file' };
    if (fst.size > HOME_MAX_BYTES) return { kind: 'too-large', size: fst.size };
    const buf = Buffer.alloc(HOME_MAX_BYTES + 1);
    let got = 0;
    for (;;) {
      const n = readSync(fd, buf, got, buf.length - got, null);
      if (n === 0) break;
      got += n;
      if (got > HOME_MAX_BYTES) return { kind: 'too-large', size: got };
    }
    return { kind: 'ok', text: buf.subarray(0, got).toString('utf8') };
  } catch (e) {
    return { kind: 'error', code: (e as NodeJS.ErrnoException).code ?? 'error' };
  } finally {
    closeSync(fd);
  }
}

/** A settings file in a shape the reader does not know: reported at medium, so a scan can fail on it (m19 review). */
function unreadable(file: string, kind: Kind): SignatureFinding {
  return {
    source: 'signature', ruleId: kind === 'cline' ? 'EX-007' : 'EX-033', title: 'Home settings file in an unknown format, not checked', severity: 'medium', file, line: 1, col: 1,
    span: 'unknown format, not checked',
    owasp: ['ASI02 Inadequate Human-in-the-Loop Controls', 'LLM06:2025 Excessive Agency'],
    fix: 'exorcist scan --home could not read this agent settings file, so its approval rules were not checked. Open it and check what it allows without asking.',
  };
}

function tooLarge(file: string, size: number): SignatureFinding {
  return {
    source: 'signature', ruleId: 'EX-026', title: 'Home settings file too large to check', severity: 'medium', file, line: 1, col: 1,
    span: `${(size / HOME_MAX_BYTES).toFixed(1)} MiB, not checked`,
    owasp: ['LLM01:2025 Prompt Injection', 'ASI03 Prompt Injection via External Content'],
    fix: 'This agent settings file is over 1 MiB, so exorcist scan --home did not read it. Settings files are far smaller: open it and check what it holds.',
  };
}

type Kind = 'kiro' | 'agent' | 'cline';
const ANALYSE: Record<Kind, (text: string, file: string) => HomeResult> = { kiro: kiroPermissionsFindings, agent: kiroAgentFindings, cline: clineFindings };
const UNREADABLE: Record<Kind, string> = { kiro: "Kiro's permissions", agent: 'the Kiro agent profile', cline: "Cline's settings" };

/** Names under a folder, as entries that are not followed. Missing or unreadable: []. */
function entries(dir: string): Array<{ name: string; dir: boolean; file: boolean; link: boolean }> {
  try {
    return readdirSync(dir, { withFileTypes: true }).slice(0, MAX_ENTRIES)
      .map((d) => ({ name: d.name, dir: d.isDirectory(), file: d.isFile(), link: d.isSymbolicLink() }))
      .sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

/** The VS Code global storage database for the platform: real path and how it is shown. */
function vscdbPath(o: HomeScanOptions): { abs: string; shown: string } {
  const tail = ['Code', 'User', 'globalStorage', 'state.vscdb'];
  const platform = o.platform ?? process.platform;
  if (platform === 'darwin') return { abs: join(o.home, 'Library', 'Application Support', ...tail), shown: `~/Library/Application Support/${tail.join('/')}` };
  if (platform === 'win32') {
    const appData = o.appData ?? process.env['APPDATA'] ?? join(o.home, 'AppData', 'Roaming');
    return { abs: join(appData, ...tail), shown: `%APPDATA%/${tail.join('/')}` };
  }
  return { abs: join(o.home, '.config', ...tail), shown: `~/.config/${tail.join('/')}` };
}

/** Read every file on the fixed list that exists, and judge it. Never throws. */
export async function scanHome(o: HomeScanOptions): Promise<HomeScanResult> {
  const out: HomeScanResult = { findings: [], notes: [], read: [] };
  const shown = (s: string): string => displayFileName(s);
  const take = (abs: string, file: string, kind: Kind): void => {
    const r = readNoFollow(abs);
    if (r.kind === 'missing' || r.kind === 'not-file') return;
    if (r.kind === 'link') { out.notes.push(`${shown(file)} was not read: it is a symbolic link, and --home does not follow links.`); return; }
    if (r.kind === 'too-large') { out.notes.push(`${shown(file)} was not read: it is larger than 1 MiB.`); out.findings.push(tooLarge(file, r.size)); return; }
    if (r.kind === 'error') { out.notes.push(`Could not read ${shown(file)} (${r.code}).`); return; }
    out.read.push(file);
    judge(r.text, file, kind);
  };
  const judge = (text: string, file: string, kind: Kind): void => {
    const res = ANALYSE[kind](text, file);
    if (res.ok) out.findings.push(...res.findings);
    else {
      out.notes.push(`Could not read ${UNREADABLE[kind]} (${res.reason}): ${shown(file)}.`);
      out.findings.push(unreadable(file, kind));
    }
  };

  // 1. Kiro user permissions: this exact file only; nothing else in ~/.kiro/settings is opened.
  take(join(o.home, '.kiro', 'settings', 'permissions.yaml'), '~/.kiro/settings/permissions.yaml', 'kiro');
  // 2. Kiro workspace permissions: one folder level.
  for (const e of entries(join(o.home, '.kiro', 'workspace-roots'))) {
    const file = `~/.kiro/workspace-roots/${e.name}/permissions.yaml`;
    if (e.link) out.notes.push(`${shown(`~/.kiro/workspace-roots/${e.name}`)} was not read: it is a symbolic link, and --home does not follow links.`);
    else if (e.dir) take(join(o.home, '.kiro', 'workspace-roots', e.name, 'permissions.yaml'), file, 'kiro');
  }
  // 3. Kiro CLI agent profiles.
  for (const e of entries(join(o.home, '.kiro', 'agents'))) {
    if (!e.name.endsWith('.json')) continue;
    const file = `~/.kiro/agents/${e.name}`;
    if (e.link) out.notes.push(`${shown(file)} was not read: it is a symbolic link, and --home does not follow links.`);
    else if (e.file) take(join(o.home, '.kiro', 'agents', e.name), file, 'agent');
  }
  // 4. Cline CLI. secrets.json next to it is never opened.
  take(join(o.home, '.cline', 'data', 'globalState.json'), '~/.cline/data/globalState.json', 'cline');
  // 5. Cline in VS Code: one row of the global storage database, read-only.
  await readVscdb(o, out, judge);
  return out;
}

async function readVscdb(o: HomeScanOptions, out: HomeScanResult, judge: (text: string, file: string, kind: Kind) => void): Promise<void> {
  const { abs, shown } = vscdbPath(o);
  let st;
  try { st = lstatSync(abs); } catch { return; }
  if (st.isSymbolicLink()) { out.notes.push(`${shown} was not read: it is a symbolic link, and --home does not follow links.`); return; }
  if (!st.isFile()) return;
  const mod = await (o.loadSqlite ?? loadNodeSqlite)();
  if (!mod) { out.notes.push(`Could not read ${shown}: this Node.js has no node:sqlite (Node 22.5 or later has it).`); return; }
  let value: unknown;
  try {
    const db = new mod.DatabaseSync(abs, { readOnly: true });
    try {
      const row = db.prepare('SELECT value FROM ItemTable WHERE key = ?').get(CLINE_KEY);
      value = typeof row === 'object' && row !== null ? (row as { value?: unknown }).value : undefined;
    } finally {
      db.close();
    }
  } catch {
    out.notes.push(`Could not read ${shown}: it is not a readable SQLite database.`);
    return;
  }
  if (value === undefined || value === null) return; // Cline is not installed in VS Code
  const text = typeof value === 'string' ? value : value instanceof Uint8Array ? Buffer.from(value).toString('utf8') : null;
  if (text === null) { out.notes.push(`Could not read Cline's settings (unknown format): ${shown}.`); return; }
  if (Buffer.byteLength(text, 'utf8') > HOME_MAX_BYTES) {
    out.notes.push(`${shown} was not read: Cline's settings in it are larger than 1 MiB.`);
    out.findings.push(tooLarge(shown, Buffer.byteLength(text, 'utf8')));
    return;
  }
  out.read.push(shown);
  judge(text, shown, 'cline');
}
