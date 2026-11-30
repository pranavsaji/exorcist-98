/**
 * user-dir-event.ts (m18-fixup, FX-2)
 *
 * Does a Kiro tool event (read, search, shell or write tool) reach the per-user key folder? Used by the
 * on-access, shell-read, env-write and mcp-write guards. Only the places a path or a command can be are
 * looked at (path keys and command keys), never file content the tool writes.
 */
import { isAbsolute, resolve } from 'node:path';
import { analyzeShell, execFolders } from './shell-analyze.js';
import { isUserKeyPath, mentionsUserKeyDir, userKeyDirs } from './user-dir-guard.js';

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

/** Does a shell command name the folder: literally, through `~`, a symlink, a variable that points at it, or a path built at run time? */
export function commandTouchesUserKeyDir(command: string, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (userKeyDirs(env).some((d) => command.includes(d))) return true;
  // A variable that points at the folder, anywhere in the command (the word may be built at run time).
  if (/\$\{?(?:EXORCIST_USER_DIR|XDG_CONFIG_HOME)\b/.test(command)) return true;
  const a = analyzeShell(command, { mode: 'script' });
  const folders = execFolders(a.execs, cwd);
  const items = folders.ok ? folders.items : a.execs.map((e) => ({ e, dirs: [cwd] }));
  for (const { e, dirs } of items) {
    const words = [...e.args, ...e.redirects.flatMap((r) => (r.target ? [r.target] : []))];
    for (const w of words) {
      if (w.dynamic) { if (mentionsUserKeyDir(w.text)) return true; continue; }
      for (const d of dirs) if (isUserKeyPath(w.text, d, env)) return true;
      // `NAME=value` and `if=path` forms (dd, env assignments) carry a path after the =.
      const eq = w.text.indexOf('=');
      if (eq > 0 && !w.text.startsWith('-')) for (const d of dirs) if (isUserKeyPath(w.text.slice(eq + 1), d, env)) return true;
      if (w.text.startsWith('--') && eq > 0) for (const d of dirs) if (isUserKeyPath(w.text.slice(eq + 1), d, env)) return true;
    }
    for (const v of Object.values(e.env)) if (isUserKeyPath(v, dirs[0] ?? cwd, env)) return true;
  }
  // A command that could not be followed and names the folder or its variables is refused.
  return !a.ok && mentionsUserKeyDir(command);
}

/** Does this event's tool input reach the user key folder? */
export function eventTouchesUserKeyDir(event: unknown, cwd: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (!isRecord(event) || !isRecord(event['tool_input'])) return false;
  const base = typeof event['cwd'] === 'string' && event['cwd'] !== '' && isAbsolute(event['cwd']) ? event['cwd'] : resolve(cwd);
  const paths: string[] = [];
  const cmds: string[] = [];
  gather(event['tool_input'], '', paths, cmds, 0);
  for (const p of paths) if (isUserKeyPath(p, base, env)) return true;
  for (const c of cmds) if (commandTouchesUserKeyDir(c, base, env)) return true;
  return false;
}
