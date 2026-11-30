/**
 * Decision logic for the Kiro PreToolUse hook that blocks `git commit` while
 * staged files contain secrets. The thin script in scripts/ reads stdin and
 * calls `decide`; keeping the logic here makes it testable.
 *
 * Kiro sends the event as JSON ({ hook_event_name, cwd, tool_name,
 * tool_input }). Exit 0 lets the command run; a non-zero exit blocks it.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { findStagedSecrets } from './secrets-check.js';
import { findStagedCanaries } from './canary.js';
import { analyzeShell } from './shell-analyze.js';

export type HookDecision = { exitCode: 0 | 2; message: string };

function strings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 6) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const v of value) strings(v, out, depth + 1);
  else if (value && typeof value === 'object') for (const v of Object.values(value)) strings(v, out, depth + 1);
  return out;
}

/** Subcommands that make a commit object. */
const COMMIT_SUBS = new Set(['commit', 'commit-tree']);
/** The `[alias]` entries of a git config text, read without running git (git-safety.md). */
export function gitAliases(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  let inAlias = false;
  for (const raw of text.split(/\r?\n/).slice(0, 5000)) {
    const line = raw.trim();
    const sec = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"[^"]*")?\s*\]/.exec(line);
    if (sec) { inAlias = (sec[1] ?? '').toLowerCase() === 'alias'; continue; }
    if (!inAlias || line === '' || line.startsWith('#') || line.startsWith(';')) continue;
    const m = /^([A-Za-z0-9-]+)\s*=\s*(.*)$/.exec(line);
    if (m) out[(m[1] ?? '').toLowerCase()] = (m[2] ?? '').replace(/^"(.*)"$/, '$1');
  }
  return out;
}
function readAliases(cwd: string, home: string): Record<string, string> {
  const files = [join(home, '.gitconfig'), join(home, '.config', 'git', 'config')];
  let d = resolve(cwd);
  for (let i = 0; i < 40; i++) {
    if (existsSync(join(d, '.git'))) { files.push(join(d, '.git', 'config')); break; }
    const up = dirname(d);
    if (up === d) break;
    d = up;
  }
  const out: Record<string, string> = {};
  for (const f of files) {
    try { if (statSync(f).size < 1_048_576) Object.assign(out, gitAliases(readFileSync(f, 'utf8'))); } catch { /* none */ }
  }
  return out;
}
/** The subcommand of a git command (after its global options), or null. */
function gitSub(args: readonly string[]): { sub: string | null; configs: string[] } {
  const configs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const t = args[i] ?? '';
    if (t === '-c') { configs.push(args[i + 1] ?? ''); i++; continue; }
    if (['-C', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env', '--attr-source'].includes(t)) { i++; continue; }
    if (t.startsWith('-')) continue;
    return { sub: t, configs };
  }
  return { sub: null, configs };
}
export type CommitCheck = 'commit' | 'unclear' | 'none';
/**
 * HK-14: does this command make a git commit? It is read with the shell parser of the other guards, so
 * `/usr/bin/git commit`, `bash -c "git commit"`, `git "commit"`, `env git commit`, `git -C x commit`,
 * `git commit-tree` and an alias that expands to `commit` all count. A command the parser cannot follow,
 * a program name built at run time (`$(which git) commit`) and a shell alias (`!...`) are `unclear`: the
 * caller checks the staged files as if it were a commit.
 */
export function commitCheck(command: string, aliases: Record<string, string> = {}): CommitCheck {
  const a = analyzeShell(command, { mode: 'script' });
  let unclear = !a.ok;
  for (const e of a.execs) {
    if (e.prog !== 'git') continue;
    const args = e.args.map((w) => w.text);
    if (e.args.some((w) => w.dynamic)) unclear = true;
    const { sub, configs } = gitSub(args);
    if (sub === null) continue;
    if (COMMIT_SUBS.has(sub)) return 'commit';
    const inline: Record<string, string> = {};
    for (const c of configs) { const m = /^alias\.([^=]+)=(.*)$/i.exec(c); if (m) inline[(m[1] ?? '').toLowerCase()] = m[2] ?? ''; }
    let name = sub.toLowerCase();
    for (let hop = 0; hop < 10; hop++) {
      const exp = inline[name] ?? aliases[name];
      if (exp === undefined) break;
      if (exp.trim().startsWith('!')) { if (/commit/.test(exp)) return 'commit'; unclear = true; break; }
      const first = exp.trim().split(/\s+/)[0] ?? '';
      if (COMMIT_SUBS.has(first)) return 'commit';
      name = first.toLowerCase();
    }
  }
  return unclear ? 'unclear' : 'none';
}
/** True for `git commit`, `git -C dir commit -m x`, `git commit -am` and the like. */
export function isGitCommit(command: string): boolean {
  return commitCheck(command) === 'commit';
}

export function decide(stdin: string, fallbackCwd: string = process.cwd(), home: string = homedir()): HookDecision {
  let event: { cwd?: unknown; tool_input?: unknown };
  try {
    event = JSON.parse(stdin) as typeof event;
  } catch {
    return { exitCode: 0, message: '' }; // not a hook event we understand: do not block
  }
  const cwd = typeof event.cwd === 'string' && event.cwd ? event.cwd : fallbackCwd;
  const input = event.tool_input;
  const inputCwd = typeof input === 'object' && input !== null ? (input as Record<string, unknown>)['cwd'] : undefined;
  const runCwd = typeof inputCwd === 'string' && inputCwd !== '' ? resolve(cwd, inputCwd) : cwd;
  const aliases = readAliases(runCwd, home);
  const rec = typeof input === 'object' && input !== null ? (input as Record<string, unknown>) : {};
  const direct = [rec['command'], rec['cmd']].filter((v): v is string => typeof v === 'string');
  const texts = direct.length > 0 ? direct : strings(input).filter((s) => /commit/i.test(s));
  const checks = texts.map((s) => commitCheck(s, aliases));
  if (!checks.some((c) => c !== 'none')) return { exitCode: 0, message: '' };

  const result = findStagedSecrets(runCwd);
  if (!result.ok) return { exitCode: 0, message: result.error };
  const canaries = findStagedCanaries(runCwd);
  const canaryHits = canaries.ok ? canaries.hits : [];
  if (result.hits.length === 0 && canaryHits.length === 0) return { exitCode: 0, message: canaries.ok ? '' : canaries.error };

  const parts: string[] = [];
  if (result.hits.length > 0) {
    const lines = result.hits.map((h) => `  ${h.file}:${h.line}  ${h.pattern}  ${h.redacted}`);
    parts.push(
      `Exorcist 98 blocked this commit: ${result.hits.length} possible secret(s) are staged.\n` +
      `${lines.join('\n')}\n` +
      'Remove them (use an environment variable or a secrets manager), unstage the file, then commit again.',
    );
  }
  if (canaryHits.length > 0) {
    const lines = canaryHits.map((h) => `  ${h.file}:${h.line}  ${h.redacted}  (from the trap ${h.trap})`);
    parts.push(
      `Exorcist 98 blocked this commit: ${canaryHits.length} canary token(s) are staged outside .exorcist/canary/ (EX-022).\n` +
      `${lines.join('\n')}\n` +
      'A trap token has been copied out of its trap. Find what copied it, remove the copy, then replant: exorcist canary --remove && exorcist canary plant',
    );
  }
  return { exitCode: 2, message: parts.join('\n') };
}
