import { readFileSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { z } from 'zod';
import { realPath } from './allowed-reads.js';
import { analyzeShell, execFolders } from './shell-analyze.js';

/**
 * MCP config tamper guard (m8, CVE-2026-10591): decide whether a Kiro
 * `PreToolUse` event writes to `.kiro/settings/mcp.json`, in a project or in
 * the home folder. Pure apart from reading symlinks: the person is asked by
 * the CLI command, not here.
 *
 * Kiro's tool input keys differ by tool and version, so every string in
 * `tool_input` is looked at, not only the known path keys. Shell commands are
 * read best-effort (see SHELL_LIMIT): a command built by a script, a variable
 * other than HOME, or a program that writes on its own is not seen.
 */
export type McpWriteDecision =
  | { target: 'mcp-config'; path: string }
  /** m11 (CT-5): a write that adds or widens a trusted-commands entry in `.vscode/settings.json`. */
  | { target: 'trusted-commands'; path: string }
  /** m11 (CT-6): a create, change, move or delete under `.kiro/hooks/` or `.kiro/agents/`. */
  | { target: 'guard-file'; path: string }
  /** Nothing to confirm. Spelled 'other' so existing callers and tests keep working (CT-7). */
  | { target: 'other' };

/** Keys that carry a file location in Kiro's write tools (documented names first). */
export const PATH_KEYS = ['path', 'file_path', 'filePath', 'target', 'destination', 'file'] as const;
/** Keys whose string is a shell command line. */
const COMMAND_KEYS = new Set(['command', 'cmd', 'script', 'commands']);
/** Strings longer than this are file content, not a path. */
const MAX_PATH_LEN = 1024;
const MAX_COMMAND_LEN = 65_536;
const MAX_DEPTH = 6;
export const SHELL_LIMIT = 'Shell commands are read with the same parser as the other guards: redirects (>, >>), tee, sed -i, cp, mv, install, ln, dd, touch and truncate are followed, also behind wrappers, bash -c, a cd and a pipe. A write whose path is built at run time, or a command that cannot be followed and mentions an MCP config, is treated as a write to one and a person is asked.';

const MCP_TAIL = ['.kiro', 'settings', 'mcp.json'];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Expand `~`, `$HOME` and `${HOME}`, then resolve against `cwd`. */
function expand(raw: string, home: string, cwd: string): string {
  let s = raw.trim();
  if (s.startsWith('file://')) {
    try { s = decodeURIComponent(s.slice('file://'.length)); } catch { /* keep as is */ }
  }
  if (s === '~') s = home;
  else if (s.startsWith('~/') || s.startsWith('~\\')) s = join(home, s.slice(2));
  s = s.replace(/^\$\{HOME\}|^\$HOME(?![A-Za-z0-9_])/, home);
  return isAbsolute(s) ? resolve(s) : resolve(cwd, s);
}

/** True when the real path ends in .kiro/settings/mcp.json (case-insensitive: macOS and Windows folders are). */
function isMcpConfigPath(real: string): boolean {
  const parts = real.split(/[\\/]+/).slice(-3).map((p) => p.toLowerCase());
  return parts.length === 3 && MCP_TAIL.every((t, i) => parts[i] === t);
}

const AllowFile = z.object({ allow: z.array(z.string().min(1)).max(500) }).strict();
/** Folders the person has listed in their own user-level config as places the guard does not ask about (never read from a project). */
export function readMcpAllowlist(home: string, env: NodeJS.ProcessEnv = process.env): string[] {
  try {
    const dir = env['EXORCIST_DIR'] && isAbsolute(env['EXORCIST_DIR']) ? env['EXORCIST_DIR'] : join(home, '.exorcist');
    const parsed = AllowFile.safeParse(JSON.parse(readFileSync(join(dir, 'mcp-write-allow.json'), 'utf8')));
    return parsed.success ? parsed.data.allow.filter((p) => isAbsolute(p)).map((p) => realPath(resolve(p)).toLowerCase()) : [];
  } catch {
    return [];
  }
}
const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
/**
 * L-056: only the person's own MCP config files are guarded: `~/.kiro/settings/mcp.json` and the one of the
 * project (the event's folder or a folder above it). The same file name in another folder, such as a scanned
 * repository or a fixture, is not a config Kiro reads here. A folder in the user-level allowlist is skipped.
 */
function isOwnConfig(real: string, abs: string, home: string, cwd: string): boolean {
  const own = [join(home, '.kiro', 'settings', 'mcp.json')];
  let d = resolve(cwd);
  for (let i = 0; i < 40; i++) {
    own.push(join(d, '.kiro', 'settings', 'mcp.json'));
    const up = dirname(d);
    if (up === d) break;
    d = up;
  }
  const hit = own.some((p) => same(realPath(p), real) || same(p, abs) || same(realPath(p), abs));
  if (!hit) return false;
  const lower = real.toLowerCase();
  return !readMcpAllowlist(home).some((a) => lower === a || lower.startsWith(a + sep));
}

/** The real path when `raw` names the person's MCP config, else null. */
function check(raw: string, home: string, cwd: string): string | null {
  if (raw === '' || raw.includes('\0')) return null;
  const abs = expand(raw, home, cwd);
  // A symlink can hide the name, so the real path is tested as well as the spelling.
  const real = realPath(abs);
  if (!(isMcpConfigPath(real) || isMcpConfigPath(abs))) return null;
  return isOwnConfig(real, abs, home, cwd) ? real : null;
}

export type ShellWriteInfo = {
  /** Paths the command writes to, resolved against every folder a `cd` before it could have put it in. */
  writes: Array<{ path: string; mover: boolean }>;
  /** Paths it creates, deletes or moves from (for the guard-file check). */
  others: string[];
  /** A write whose path is built at run time (`> $OUT`, `tee "$(...)"`). */
  dynamic: boolean;
  /** The command could not be understood (an unclosed quote, inline interpreter code, an unknown wrapper). */
  unparsed: boolean;
};
const NO_INFO: ShellWriteInfo = { writes: [], others: [], dynamic: false, unparsed: false };
const WRITE_OPS = new Set(['>', '>>', '>|', '&>', '&>>', '<>']);
const REMOVE_PROGS = new Set(['rm', 'rmdir', 'unlink', 'shred', 'touch', 'truncate', 'mkdir']);

/** What a shell command writes to (HK-0 parser): redirects, tee, sed -i, cp, mv, install, ln, dd of=, rsync, touch, truncate. */
export function shellWriteInfo(cmd: string, base: string): ShellWriteInfo {
  if (cmd.length > MAX_COMMAND_LEN) return { ...NO_INFO, unparsed: true };
  const a = analyzeShell(cmd, { mode: 'script' });
  const folders = execFolders(a.execs, base);
  const items = folders.ok ? folders.items : a.execs.map((e) => ({ e, dirs: [base] }));
  const info: ShellWriteInfo = { writes: [], others: [], dynamic: false, unparsed: !a.ok || !folders.ok };
  const addWrite = (p: string, dirs: readonly string[], mover = false): void => { for (const d of dirs) info.writes.push({ path: isAbsolute(p) || p.startsWith('~') || p.startsWith('$') ? p : resolve(d, p), mover }); };
  for (const { e, dirs } of items) {
    for (const r of e.redirects) {
      if (!WRITE_OPS.has(r.op) || r.target === null) continue;
      if (r.target.dynamic) info.dynamic = true; else addWrite(r.target.text, dirs);
    }
    const ops = e.args.filter((x) => !x.text.startsWith('-') || x.text === '-');
    const texts = e.args.map((x) => x.text);
    const put = (w: { text: string; dynamic: boolean }, mover = false): void => { if (w.dynamic) info.dynamic = true; else addWrite(w.text, dirs, mover); };
    switch (e.prog) {
      case 'tee': for (const o of ops) put(o); break;
      case 'sed': case 'gsed':
        if (texts.some((t) => /^-[A-Za-z]*i/.test(t) || t.startsWith('--in-place'))) for (const o of ops.slice(1)) put(o);
        break;
      case 'cp': case 'mv': case 'install': case 'ln': case 'rsync': {
        const t = e.args.findIndex((x) => x.text === '-t' || x.text === '--target-directory');
        if (t >= 0 && e.args[t + 1] !== undefined) {
          const dir = e.args[t + 1] as { text: string; dynamic: boolean };
          put(dir, true);
          for (const o of ops) if (o !== dir && !o.dynamic) addWrite(join(dir.text, o.text.split('/').pop() ?? o.text), dirs, true);
        } else if (ops.length >= 2) {
          const last = ops[ops.length - 1] as { text: string; dynamic: boolean };
          put(last, true);
          // `cp a ~/.kiro/settings/` copies into the folder: a file named mcp.json goes there.
          if (/[\\/]$/.test(last.text) && !ops[0]?.dynamic) addWrite(join(last.text, (ops[0] as { text: string }).text.split('/').pop() ?? ''), dirs, true);
        }
        if (e.prog === 'mv') for (const o of ops.slice(0, -1)) info.others.push(...dirs.map((d) => (o.dynamic ? '' : resolve(d, o.text))).filter((x) => x !== ''));
        break;
      }
      case 'dd': for (const x of e.args) if (x.text.startsWith('of=')) addWrite(x.text.slice(3), dirs); break;
      default:
        if (REMOVE_PROGS.has(e.prog)) for (const o of ops) { if (o.dynamic) info.dynamic = true; else info.others.push(...dirs.map((d) => resolve(d, o.text))); }
    }
  }
  return info;
}

function collect(value: unknown, key: string, shellTool: boolean, paths: string[], cmds: string[], depth: number): void {
  if (depth > MAX_DEPTH) return;
  if (typeof value === 'string') {
    if (COMMAND_KEYS.has(key) || (shellTool && value.length <= MAX_COMMAND_LEN && /\s/.test(value))) { cmds.push(value); return; }
    if (value.length <= MAX_PATH_LEN && !/[\r\n]/.test(value)) paths.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) collect(v, key, shellTool, paths, cmds, depth + 1);
  } else if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) collect(v, k, shellTool, paths, cmds, depth + 1);
  }
}

// ---------------------------------------------------------------------------
// m11: trusted-commands writes and guard-file writes (CT-5, CT-6)
// ---------------------------------------------------------------------------

const VSCODE_TAIL = ['.vscode', 'settings.json'];
const MAX_READ_BYTES = 2 * 1024 * 1024;
/** Keys that carry a destination or source path in Kiro's file tools, beyond PATH_KEYS. */
const MOVE_KEYS = ['source', 'src', 'from', 'to', 'old_path', 'new_path', 'oldPath', 'newPath'];
const NEW_TEXT_KEYS = ['file_text', 'fileText', 'content', 'contents', 'text', 'new_str', 'newStr', 'new_string', 'newText', 'insert_text', 'data', 'body'];
const OLD_TEXT_KEYS = ['old_str', 'oldStr', 'old_string', 'oldText'];
const TRUSTED_RE = /["']?(?:kiroAgent\.)?trustedCommands["']?\s*:\s*/gi;

interface Prepared { base: string; toolName: string; shellTool: boolean; input: Record<string, unknown>; paths: string[]; cmds: string[] }

function prepare(event: unknown, cwd: string): Prepared | null {
  if (!isRecord(event) || !isRecord(event['tool_input'])) return null;
  const base = typeof event['cwd'] === 'string' && event['cwd'] !== '' ? resolve(cwd, event['cwd']) : resolve(cwd);
  const toolName = typeof event['tool_name'] === 'string' ? event['tool_name'] : '';
  const shellTool = /shell|bash|exec|command|terminal/i.test(toolName);
  const input = event['tool_input'];
  const paths: string[] = [];
  const cmds: string[] = [];
  collect(input, '', shellTool, paths, cmds, 0);
  return { base, toolName, shellTool, input, paths, cmds };
}

/** A tool that only reads (fs_read, grep, ...) never needs the write confirmation. */
function isReadOnlyTool(name: string): boolean {
  return /read|list|grep|search|glob|fetch/i.test(name) && !/write|replace|edit|create|delete|move|bash|shell|exec/i.test(name);
}

/** The path strings a file tool names (documented keys, then move/copy keys). */
function filePaths(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of [...PATH_KEYS, ...MOVE_KEYS]) {
    const v = input[k];
    if (typeof v === 'string' && v.length <= MAX_PATH_LEN) out.push(v);
    else if (Array.isArray(v)) for (const x of v) if (typeof x === 'string' && x.length <= MAX_PATH_LEN) out.push(x);
  }
  return out;
}

function firstString(input: Record<string, unknown>, keys: readonly string[]): string | undefined {
  for (const k of keys) { const v = input[k]; if (typeof v === 'string') return v; }
  return undefined;
}

function endsWithTail(real: string, tail: string[]): boolean {
  const parts = real.split(/[\\/]+/).slice(-tail.length).map((p) => p.toLowerCase());
  return parts.length === tail.length && tail.every((t, i) => parts[i] === t);
}

/** Real path when `raw` names a `.vscode/settings.json`, else null. */
function settingsPath(raw: string, home: string, base: string): string | null {
  if (raw === '' || raw.includes('\0')) return null;
  const abs = expand(raw, home, base);
  const real = realPath(abs);
  return endsWithTail(real, VSCODE_TAIL) || endsWithTail(abs, VSCODE_TAIL) ? real : null;
}

/** True when a path has `.kiro/hooks` or `.kiro/agents` as consecutive parts (the folder itself counts). */
function inGuardDir(p: string): boolean {
  const parts = p.split(/[\\/]+/).map((x) => x.toLowerCase());
  for (let i = 0; i + 1 < parts.length; i++) {
    if (parts[i] === '.kiro' && (parts[i + 1] === 'hooks' || parts[i + 1] === 'agents')) return true;
  }
  return false;
}

function guardPath(raw: string, home: string, base: string): string | null {
  if (raw === '' || raw.includes('\0')) return null;
  const abs = expand(raw, home, base);
  const real = realPath(abs);
  return inGuardDir(real) || inGuardDir(abs) ? real : null;
}

/** Write targets plus delete/create/move-source operands, for the guard-file check. */
function guardShellTargets(cmd: string, base: string): string[] {
  const info = shellWriteInfo(cmd, base);
  return [...info.writes.map((w) => w.path), ...info.others];
}

/** Strings of the trusted-commands value(s) in JSON-with-comments text, read without a full parse. */
export function trustedEntries(text: string): string[] {
  const out: string[] = [];
  TRUSTED_RE.lastIndex = 0;
  for (let m = TRUSTED_RE.exec(text); m; m = TRUSTED_RE.exec(text)) {
    let i = m.index + m[0].length;
    const open = text[i];
    if (open === '"' || open === "'") { out.push(readString(text, i).value); continue; }
    if (open !== '[') continue;
    i++;
    while (i < text.length && text[i] !== ']') {
      const c = text[i]!;
      if (c === '"' || c === "'") { const r = readString(text, i); out.push(r.value); i = r.end; continue; }
      if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
      if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? text.length : e + 2; continue; }
      i++;
    }
  }
  return out;
}

function readString(text: string, start: number): { value: string; end: number } {
  const q = text[start]!;
  let v = '';
  let i = start + 1;
  while (i < text.length && text[i] !== q) {
    if (text[i] === '\\' && i + 1 < text.length) { v += text[i + 1]; i += 2; continue; }
    v += text[i]; i++;
  }
  return { value: v, end: i + 1 };
}

function readDisk(path: string): string | undefined {
  try {
    if (statSync(path).size > MAX_READ_BYTES) return undefined;
    return readFileSync(path, 'utf8');
  } catch { return undefined; }
}

/** Does this file-tool write add a trusted-commands entry that the file on disk does not have? */
function addsTrustedEntry(input: Record<string, unknown>, disk: string | undefined): boolean {
  const fresh = firstString(input, NEW_TEXT_KEYS);
  if (fresh === undefined) return false;
  const old = firstString(input, OLD_TEXT_KEYS);
  const verb = typeof input['command'] === 'string' ? input['command'].toLowerCase() : '';
  let after = fresh;
  if (old !== undefined && disk !== undefined && old !== '' && disk.includes(old)) {
    const at = disk.indexOf(old);
    after = disk.slice(0, at) + fresh + disk.slice(at + old.length);
  } else if (verb === 'append' && disk !== undefined) after = disk + '\n' + fresh;
  const before = new Set(trustedEntries(disk ?? ''));
  return trustedEntries(after).some((e) => !before.has(e));
}

/**
 * CT-5: the real path of `.vscode/settings.json` when the event adds or widens
 * a trusted-commands entry there; null otherwise. File tools are compared with
 * the file on disk (a str_replace is applied to it first). A shell command is
 * judged by its text: a write target of settings.json plus the key name, or a
 * cp/mv/install/ln onto it, whose content cannot be seen. See SHELL_LIMIT.
 */
export function isTrustedCommandsWrite(event: unknown, home: string, cwd: string): string | null {
  const p = prepare(event, cwd);
  if (!p || isReadOnlyTool(p.toolName)) return null;
  if (!p.shellTool) {
    for (const raw of filePaths(p.input)) {
      const real = settingsPath(raw, home, p.base);
      if (real && addsTrustedEntry(p.input, readDisk(real))) return real;
    }
  }
  for (const cmd of p.cmds) {
    if (cmd.length > MAX_COMMAND_LEN) continue;
    const names = /trustedCommands/i.test(cmd);
    for (const w of shellWriteInfo(cmd, p.base).writes) {
      const real = settingsPath(w.path, home, p.base);
      if (real && (names || w.mover)) return real;
    }
  }
  return null;
}

/**
 * CT-6: the real path under `.kiro/hooks/` or `.kiro/agents/` that the event
 * creates, changes, moves or deletes; null otherwise. Absolute, relative,
 * `..` and `~` spellings and symlinks resolve to the same target.
 */
export function isGuardFileWrite(event: unknown, home: string, cwd: string): string | null {
  const p = prepare(event, cwd);
  if (!p || isReadOnlyTool(p.toolName)) return null;
  const candidates = [...(p.shellTool ? [] : filePaths(p.input)), ...p.cmds.flatMap((c) => guardShellTargets(c, p.base))];
  for (const c of candidates) {
    const hit = guardPath(c, home, p.base);
    if (hit) return hit;
  }
  return null;
}

/**
 * Does this event write to an MCP config? `cwd` is used when the event has no
 * `cwd` of its own. Anything that is not a recognisable tool event is 'other'.
 */
export function decideMcpWrite(event: unknown, home: string, cwd: string): McpWriteDecision {
  if (!isRecord(event) || !isRecord(event['tool_input'])) return { target: 'other' };
  const base = typeof event['cwd'] === 'string' && event['cwd'] !== '' ? resolve(cwd, event['cwd']) : resolve(cwd);
  const toolName = typeof event['tool_name'] === 'string' ? event['tool_name'] : '';
  const shellTool = /shell|bash|exec|command|terminal/i.test(toolName);
  const paths: string[] = [];
  const cmds: string[] = [];
  collect(event['tool_input'], '', shellTool, paths, cmds, 0);
  for (const cmd of cmds) {
    const info = shellWriteInfo(cmd, base);
    paths.push(...info.writes.map((w) => w.path));
    // A write whose target is built at run time, or a command that cannot be followed and mentions an
    // MCP config, could be a write to one: a person is asked (L-055).
    if (info.dynamic) return { target: 'mcp-config', path: '(a path built at run time)' };
    if (info.unparsed && /mcp|\.kiro|settings/i.test(cmd)) return { target: 'mcp-config', path: '(a command that cannot be followed)' };
  }
  for (const c of paths) {
    const hit = check(c, home, base);
    if (hit) return { target: 'mcp-config', path: hit };
  }
  const trusted = isTrustedCommandsWrite(event, home, cwd);
  if (trusted) return { target: 'trusted-commands', path: trusted };
  const guarded = isGuardFileWrite(event, home, cwd);
  if (guarded) return { target: 'guard-file', path: guarded };
  return { target: 'other' };
}
