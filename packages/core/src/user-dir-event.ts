/**
 * user-dir-event.ts (m18-fixup FX-2, m18-fixup4 FX4-3, FX4-4)
 *
 * Does a Kiro tool event (read, search, shell or write tool) reach the per-user key folder? Used by the
 * on-access, shell-read, env-write and mcp-write guards. Only the places a path or a command can be are
 * looked at (path keys and command keys), never file content the tool writes.
 *
 * A path inside the folder always counts. A path that is an ancestor of the folder (`~`, `~/.config`, `/`) counts
 * when the command acts on the whole tree below it (a recursive reader or search, `find`, `tar`, `zip`,
 * `rsync`, `mv`, `cp -r`, `rm -r`) or when a search tool uses it as its root. A plain `ls ~` does not.
 */
import { isAbsolute, resolve } from 'node:path';
import { analyzeShell, execFolders } from './shell-analyze.js';
import type { Exec, SWord } from './shell-analyze.js';
import { expandKeyPath, isUserKeyPath, keyPathReach, mentionsUserKeyDir, userKeyDirs } from './user-dir-guard.js';
import type { KeyReach } from './user-dir-guard.js';

const PATH_LIKE_KEYS = new Set([
  'path', 'file_path', 'filePath', 'paths', 'uri', 'directory', 'dir', 'root', 'search_path', 'searchPath', 'folder', 'target', 'destination', 'file',
  'source', 'src', 'from', 'to', 'old_path', 'new_path', 'oldPath', 'newPath', 'cwd_override', 'working_directory', 'workdir',
]);
const COMMAND_KEYS = new Set(['command', 'cmd', 'script', 'commands']);
const MAX_DEPTH = 6;
const MAX_COMMAND = 65_536;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function gather(value: unknown, key: string, paths: string[], cmds: string[], depth: number): void {
  if (depth > MAX_DEPTH) return;
  if (typeof value === 'string') {
    if (COMMAND_KEYS.has(key)) cmds.push(value.slice(0, MAX_COMMAND));
    else if (PATH_LIKE_KEYS.has(key) && value.length <= 1024) paths.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) gather(v, key, paths, cmds, depth + 1);
  } else if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) gather(v, k, paths, cmds, depth + 1);
  }
}

// ---- which commands act on a whole tree -------------------------------------------------------------

const ALWAYS_TREE = new Set(['find', 'rg', 'ag', 'ack', 'fd', 'tree', 'tar', 'zip', 'rsync', 'mv', 'cpio', 'ditto', 'rclone', '7z', '7za']);
const RECURSIVE_FLAGS: Record<string, { short: string; long: readonly string[] }> = {
  grep: { short: 'rR', long: ['--recursive', '--dereference-recursive'] },
  egrep: { short: 'rR', long: ['--recursive', '--dereference-recursive'] },
  fgrep: { short: 'rR', long: ['--recursive', '--dereference-recursive'] },
  cp: { short: 'rRa', long: ['--recursive', '--archive'] },
  rm: { short: 'rR', long: ['--recursive'] },
  scp: { short: 'r', long: [] },
  chmod: { short: 'R', long: ['--recursive'] },
  chown: { short: 'R', long: ['--recursive'] },
  chgrp: { short: 'R', long: ['--recursive'] },
  ls: { short: 'R', long: ['--recursive'] },
  gzip: { short: 'r', long: ['--recursive'] },
  bzip2: { short: 'r', long: ['--recursive'] },
  xz: { short: 'r', long: ['--recursive'] },
};
const GREPS = new Set(['grep', 'egrep', 'fgrep']);

function hasFlag(args: readonly SWord[], short: string, long: readonly string[]): boolean {
  for (const w of args) {
    const a = w.text;
    if (a === '--') break;
    if (a.startsWith('--')) { if (long.includes(a.split('=')[0] as string)) return true; continue; }
    if (/^-[A-Za-z]+$/.test(a) && [...a.slice(1)].some((ch) => short.includes(ch))) return true;
  }
  return false;
}

/** Does this command act on everything below the folders it names? */
function treeActing(e: Exec): boolean {
  if (ALWAYS_TREE.has(e.prog)) return true;
  const f = RECURSIVE_FLAGS[e.prog];
  if (f === undefined) return false;
  if (hasFlag(e.args, f.short, f.long)) return true;
  if (GREPS.has(e.prog)) return e.args.some((w, i) => w.text === '--directories=recurse' || (w.text === '-d' && e.args[i + 1]?.text === 'recurse'));
  return false;
}

const positional = (e: Exec): SWord[] => e.args.filter((w) => !w.text.startsWith('-'));
const PATTERN_PROGS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack']);
/** A search that names no folder searches the working folder. */
function searchesWorkingFolder(e: Exec): boolean {
  const first = e.args[0]?.text;
  if (e.prog === 'find') return first === undefined || first.startsWith('-') || first === '(' || first === '!';
  if (e.prog === 'tree') return positional(e).length === 0;
  if (PATTERN_PROGS.has(e.prog) || e.prog === 'fd') return positional(e).length <= 1 && (e.prog !== 'grep' && e.prog !== 'egrep' && e.prog !== 'fgrep' ? true : treeActing(e));
  return false;
}

/** The words that carry a path: the word, and the parts of `a:b`, `a=b` and `a,b`. */
function parts(text: string): string[] {
  const out = [text];
  if (/[:=,]/.test(text)) for (const p of text.split(/[:=,]/)) if (p !== '' && p !== text) out.push(p);
  return out;
}

const BASE_FLAGS = new Set(['-C', '--directory', '--cwd', '--chdir']);
/** The folders the other words of a command may be relative to: the working folders, and each -C style value. */
function basesOf(e: Exec, dirs: readonly string[]): string[] {
  const out = new Set(dirs);
  for (let i = 0; i < e.args.length; i++) {
    const a = e.args[i] as SWord;
    let v: string | undefined;
    const eq = a.text.indexOf('=');
    if (a.text.startsWith('--') && eq > 0 && BASE_FLAGS.has(a.text.slice(0, eq))) v = a.text.slice(eq + 1);
    else if (BASE_FLAGS.has(a.text)) { const n = e.args[i + 1]; if (n && !n.dynamic) v = n.text; }
    else if (a.text.length > 2 && a.text.startsWith('-C') && !a.text.startsWith('--')) v = a.text.slice(2);
    if (v !== undefined && v !== '') for (const d of dirs) out.add(expandKeyPath(v, d));
  }
  return [...out];
}

/** Does a shell command name the folder: literally, through `~`, a symlink, a glob, a variable that points at it, or a path built at run time? */
export function commandTouchesUserKeyDir(command: string, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (userKeyDirs(env).some((d) => command.includes(d))) return true;
  // A variable that points at the folder, anywhere in the command (the word may be built at run time).
  if (/\$\{?(?:EXORCIST_USER_DIR|XDG_CONFIG_HOME)\b/.test(command)) return true;
  const a = analyzeShell(command, { mode: 'script' });
  const folders = execFolders(a.execs, cwd);
  const items = folders.ok ? folders.items : a.execs.map((e) => ({ e, dirs: [cwd] }));
  for (const { e, dirs } of items) {
    const tree = treeActing(e);
    const bases = basesOf(e, dirs);
    const reaches = (text: string): KeyReach => {
      let best: KeyReach = null;
      for (const d of bases) {
        const r = keyPathReach(text, d, env);
        if (r === 'inside') return 'inside';
        if (r === 'ancestor') best = 'ancestor';
      }
      return best;
    };
    let skipPattern = PATTERN_PROGS.has(e.prog) && !e.args.some((w) => w.text === '-e' || w.text === '-f' || w.text === '--files' || w.text.startsWith('--regexp'));
    for (let i = 0; i < e.args.length; i++) {
      const w = e.args[i] as SWord;
      if (w.text.startsWith('-') && !w.text.includes('=') && w.text.length > 1) continue;
      if (skipPattern && !w.text.startsWith('-')) { skipPattern = false; continue; }
      if (mentionsUserKeyDir(w.text) && w.dynamic) return true;
      for (const p of parts(w.text)) {
        if (p.startsWith('-')) continue;
        const r = reaches(p);
        if (r === 'inside' || (r === 'ancestor' && tree)) return true;
      }
    }
    for (const r of e.redirects) if (r.target && reaches(r.target.text) === 'inside') return true;
    // `NAME=value` in an env prefix
    for (const v of Object.values(e.env)) if (isUserKeyPath(v, dirs[0] ?? cwd, env)) return true;
    // A search with no folder named searches the working folder.
    if (tree && searchesWorkingFolder(e)) for (const d of dirs) if (keyPathReach(d, d, env) !== null) return true;
  }
  // A command that could not be followed and names the folder or its variables is refused.
  return !a.ok && mentionsUserKeyDir(command);
}

// ---- Kiro's own search tools ------------------------------------------------------------------------

const SEARCH_TOOLS = new Set(['grep_search', 'file_search', 'glob', 'grep', 'search', 'find_files', 'ripgrep', 'code_search', 'semantic_search', 'fs_search']);
const LIST_TOOLS = new Set(['list_directory', 'ls', 'list_dir', 'directory']);
const PATTERN_PATH_TOOLS = new Set(['glob', 'file_search', 'find_files']);

const num = (v: unknown): number => (typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : 0);
/** Does this tool call search or list a whole tree? */
function searchLike(tool: string, input: Record<string, unknown>): boolean {
  const name = tool.toLowerCase();
  if (SEARCH_TOOLS.has(name)) return true;
  if (LIST_TOOLS.has(name)) {
    return ['recursive', 'include_content', 'with_content', 'content', 'includeContent'].some((k) => input[k] === true) || num(input['depth']) > 1;
  }
  if (name === 'fs_read' || name === 'read') {
    const mode = String(input['mode'] ?? input['operation'] ?? '').toLowerCase();
    return mode === 'search' || mode === 'grep' || (mode === 'directory' && num(input['depth']) >= 1);
  }
  return false;
}

/** Does this event's tool input reach the user key folder? */
export function eventTouchesUserKeyDir(event: unknown, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (!isRecord(event) || !isRecord(event['tool_input'])) return false;
  const base = typeof event['cwd'] === 'string' && event['cwd'] !== '' && isAbsolute(event['cwd']) ? event['cwd'] : resolve(cwd);
  const input = event['tool_input'];
  const tool = typeof event['tool_name'] === 'string' ? event['tool_name'] : '';
  const paths: string[] = [];
  const cmds: string[] = [];
  gather(input, '', paths, cmds, 0);
  const search = searchLike(tool, input);
  if (PATTERN_PATH_TOOLS.has(tool.toLowerCase()) && typeof input['pattern'] === 'string' && input['pattern'].length <= 1024) paths.push(input['pattern']);
  for (const p of paths) {
    const r = keyPathReach(p, base, env);
    if (r === 'inside' || (r === 'ancestor' && search)) return true;
  }
  if (search && paths.length === 0 && keyPathReach(base, base, env) !== null) return true;
  for (const c of cmds) if (commandTouchesUserKeyDir(c, base, env)) return true;
  return false;
}
