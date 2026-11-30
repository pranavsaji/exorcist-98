/**
 * Process start time (m18-fixup, FX-6). A pid alone does not say which process it is: the system reuses
 * pids. A holder is alive only when its pid is alive AND it started at the time that was recorded with it.
 *
 * Linux reads /proc/<pid>/stat; macOS and other Unix systems ask `ps -o lstart=`. Windows has no call that
 * Node offers without a shell: there the start time is unknown (null), and callers fall back to the pid check
 * plus the age of the record. Nothing here throws.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

/** A string that is the same for one process for its whole life and differs for a process that reuses the pid; null when unknown. */
export function processStart(pid: number, platform: NodeJS.Platform = process.platform): string | null {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    if (platform === 'linux') {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      // The name (field 2) is in parentheses and may hold spaces: split after the last ")".
      const rest = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
      const ticks = rest[19]; // field 22, starttime
      return ticks !== undefined && /^\d+$/.test(ticks) ? `t${ticks}` : null;
    }
    if (platform === 'win32') return null;
    const out = execFileSync('/bin/ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'], env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } as unknown as NodeJS.ProcessEnv }).trim();
    return out === '' ? null : `s${out.replace(/\s+/g, ' ')}`;
  } catch {
    return null;
  }
}

export type Aliveness = (pid: number) => boolean;

const startCache = new Map<number, { v: string | null; t: number }>();
/** `processStart`, remembered for one second per pid: a lock under contention is checked many times, and `ps` is not cheap. */
function processStartCached(pid: number): string | null {
  const now = Date.now();
  const hit = startCache.get(pid);
  if (hit && now - hit.t < 1000) return hit.v;
  const v = processStart(pid);
  if (startCache.size > 256) startCache.clear();
  startCache.set(pid, { v, t: now });
  return v;
}

export const pidIsAlive: Aliveness = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as { code?: string }).code === 'EPERM';
  }
};

/**
 * Is the process that recorded (`pid`, `start`) still running? The pid must be alive and, when a start time
 * was recorded and can be read now, must match it. A record with no start time falls back to the pid check.
 */
export function holderAlive(pid: number, start: string | undefined, o: { alive?: Aliveness; startOf?: (pid: number) => string | null } = {}): boolean {
  if (!(o.alive ?? pidIsAlive)(pid)) return false;
  if (start === undefined || start === '' || start === '-') return true;
  const now = (o.startOf ?? processStartCached)(pid);
  return now === null ? true : now === start;
}
