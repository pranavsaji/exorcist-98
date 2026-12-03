/**
 * The scan verdict files (m22-workflow, WF-1). Only `scan_repo` writes them, so an agent cannot declare a folder
 * clean. CLEAN means no finding at medium severity or above (the default gate).
 *
 * - `.exorcist/verdict.json`: the last scan, whatever it was (for a person).
 * - `.exorcist/verdict/<folder>/verdict.json`: the last scan of that folder (`.` for the project root). The
 *   `exorcise` workflow stops on this file for its own target, so a CLEAN verdict of another folder, or of one
 *   file, can never end it (security review of m22). It is deleted before every scan of the folder, so a scan that
 *   fails leaves no CLEAN behind.
 * - When the server starts, every per-folder verdict is deleted (`clearAllFolderVerdicts`). A workflow step runs in a
 *   new agent session with its own server, so a CLEAN from an earlier run cannot end a new one (security review).
 */
import { closeSync, constants, lstatSync, mkdirSync, openSync, rmSync, unlinkSync, writeSync } from 'node:fs';
import { join, sep } from 'node:path';

export type Verdict = {
  status: 'CLEAN' | 'INFECTED';
  path: string;
  findings: number;
  high: number;
  scannedAt: string;
  version: string;
};

/** Pure: the verdict for a list of findings. */
export function buildVerdict(findings: readonly { severity: string }[], path: string, version: string, now: Date): Verdict {
  const high = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const count = high + findings.filter((f) => f.severity === 'medium').length;
  return { status: count === 0 ? 'CLEAN' : 'INFECTED', path, findings: count, high, scannedAt: now.toISOString(), version };
}

/**
 * Write the verdict. Refuses a symlinked or non-folder `.exorcist`, and never follows a symlink at the file
 * (O_NOFOLLOW, as `writeLocationPointer` does). Returns a problem in words, or null.
 */
/** The parts of a folder's relative path ('.' or '' is the project root: no parts). */
function partsOf(rel: string): string[] {
  return rel.split(/[\\/]+/).filter((p) => p !== '' && p !== '.');
}

/** Make (or check) each folder from `root` down through `parts`, refusing a symlink or a non-folder. */
function safeDirs(root: string, parts: readonly string[]): string | null {
  let cur = root;
  for (const p of parts) {
    if (p === '..') return 'the folder is outside the project';
    cur = join(cur, p);
    let st: ReturnType<typeof lstatSync> | null = null;
    try { st = lstatSync(cur); } catch { st = null; }
    if (st === null) mkdirSync(cur, { mode: 0o700 });
    else if (st.isSymbolicLink()) return `${cur.slice(root.length + 1).split(sep).join('/')} is a symbolic link`;
    else if (!st.isDirectory()) return `${cur.slice(root.length + 1).split(sep).join('/')} is not a folder`;
  }
  return null;
}

function writeNoFollow(path: string, text: string): void {
  let fd: number | null = null;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
    writeSync(fd, text);
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
  }
}

/** The per-folder verdict file of a folder, relative to the project root. */
export function folderVerdictRel(rel: string): string {
  return ['.exorcist', 'verdict', ...partsOf(rel), 'verdict.json'].join('/');
}

/**
 * Delete the per-folder verdict of `rel` before a scan, so a scan that fails cannot leave an old CLEAN behind.
 * Never follows a symlink (a symlinked folder on the way is left alone and reported by the write afterwards).
 */
export function clearFolderVerdict(root: string, rel: string): void {
  let cur = root;
  for (const p of ['.exorcist', 'verdict', ...partsOf(rel)]) {
    cur = join(cur, p);
    try { if (lstatSync(cur).isSymbolicLink()) return; } catch { return; }
  }
  try { unlinkSync(join(cur, 'verdict.json')); } catch { /* not there */ }
}

/**
 * Write the verdict: always `.exorcist/verdict.json`, and for a folder scan also its per-folder file. Refuses a
 * symlinked or non-folder `.exorcist` (or any folder on the way), and never follows a symlink at a file
 * (O_NOFOLLOW, as `writeLocationPointer` does). Returns a problem in words, or null.
 */
export function writeVerdict(root: string, v: Verdict, o: { folder?: boolean } = {}): string | null {
  const text = `${JSON.stringify(v, null, 2)}\n`;
  try {
    const bad = safeDirs(root, ['.exorcist']);
    if (bad !== null) return bad;
    writeNoFollow(join(root, '.exorcist', 'verdict.json'), text);
    if (o.folder === true) {
      const parts = ['.exorcist', 'verdict', ...partsOf(v.path)];
      const bad2 = safeDirs(root, parts);
      if (bad2 !== null) return bad2;
      writeNoFollow(join(root, ...parts, 'verdict.json'), text);
    }
    return null;
  } catch (e) {
    return `verdict.json could not be written (${(e as { code?: unknown }).code ?? 'error'})`;
  }
}

/** Delete `.exorcist/verdict/` (every per-folder verdict) unless `.exorcist` or `verdict` is a symlink. Never throws. */
export function clearAllFolderVerdicts(root: string): void {
  try {
    if (lstatSync(join(root, '.exorcist')).isSymbolicLink()) return;
    const dir = join(root, '.exorcist', 'verdict');
    if (lstatSync(dir).isSymbolicLink()) return;
    rmSync(dir, { recursive: true, force: true });
  } catch { /* nothing there */ }
}
