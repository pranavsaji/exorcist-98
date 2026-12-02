import { describe, it, expect, beforeEach } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { clearFsKindCache, isNetworkFs, isUncPath } from '../fs-kind.js';
import { resolveLogLocation, setLogLocationDeps } from '../log-location.js';

// m21: the real probes, with nothing injected: statfs on Linux, `df -l` on macOS, PowerShell's Get-PSDrive on
// Windows. CI runs this file in the cross-os job, so the
// per-OS branches of S-028 are exercised on each system rather than only through simulated answers. CI runs it on
// ubuntu-latest and windows-latest; macOS runs it on the maintainer's machine.
describe(`fs-kind on a real ${process.platform} machine`, () => {
  beforeEach(() => { clearFsKindCache(); setLogLocationDeps(null); });

  it('the temp folder is reported as a local file system (not unknown)', () => {
    expect(isNetworkFs(tmpdir())).toBe(false);
  });

  it('the home folder is reported as local', () => {
    expect(isNetworkFs(homedir())).toBe(false);
  });

  it('a local state folder keeps its event log in place', () => {
    const state = mkdtempSync(join(tmpdir(), 'x98-fskind-'));
    const loc = resolveLogLocation(state, { create: true });
    expect(loc.ok).toBe(true);
    if (loc.ok) expect(loc.moved).toBe(false);
  });

  it.runIf(process.platform === 'win32')('a UNC path is a network path', () => {
    expect(isUncPath('\\\\fileserver\\share\\project')).toBe(true);
    expect(isNetworkFs('\\\\fileserver\\share\\project')).toBe(true);
  });
});
