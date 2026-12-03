/**
 * The scan verdict file (m22-workflow, WF-1): `.exorcist/verdict.json` in the project root.
 * Only `scan_repo` writes it, so an agent cannot declare a folder clean. CLEAN means no finding
 * at medium severity or above (the default gate).
 */
import { closeSync, constants, lstatSync, mkdirSync, openSync, writeSync } from 'node:fs';
import { join } from 'node:path';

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
export function writeVerdict(root: string, v: Verdict): string | null {
  const dir = join(root, '.exorcist');
  const path = join(dir, 'verdict.json');
  let fd: number | null = null;
  try {
    let st: ReturnType<typeof lstatSync> | null = null;
    try { st = lstatSync(dir); } catch { st = null; }
    if (st === null) mkdirSync(dir, { mode: 0o700 });
    else if (st.isSymbolicLink()) return '.exorcist is a symbolic link';
    else if (!st.isDirectory()) return '.exorcist is not a folder';
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
    writeSync(fd, `${JSON.stringify(v, null, 2)}\n`);
    return null;
  } catch (e) {
    return `verdict.json could not be written (${(e as { code?: unknown }).code ?? 'error'})`;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* nothing to do */ } }
  }
}
