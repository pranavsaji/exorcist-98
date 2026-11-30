/**
 * shell-words.ts (CM-2, CM-3, HK-1): split one shell command line into segments of words, without
 * running anything. A thin view over the complete parser in shell-parse.ts: quotes, backslashes,
 * comments (a `#` at the start of a word), substitutions and here-documents are followed there; here
 * a command is its `VAR=value` words, then its words. A redirection and its target are dropped.
 * A word that holds `$`, a backtick, a glob character or a leading `~` cannot be expanded safely
 * without a shell, so `isPlainWord` says no to it.
 *
 * A line that cannot be parsed to the end (an unclosed quote, a trailing backslash, an unbalanced
 * substitution, over the size cap) is `{ ok: false }`. Never throws.
 */
import { MAX_COMMAND_CHARS, parseShell } from './shell-parse.js';

export type ShellSplit = { ok: true; segments: string[][] } | { ok: false; reason?: string };
export { MAX_COMMAND_CHARS };

export function splitShell(command: string): ShellSplit {
  const p = parseShell(command);
  if (!p.ok) return { ok: false, reason: p.reason };
  const segments = p.commands
    .filter((c) => !c.sub)
    .map((c) => [...c.assigns.map((a) => `${a.name}=${a.value.text}`), ...c.words.map((w) => w.text)])
    .filter((s) => s.length > 0);
  return { ok: true, segments };
}
/** A word that is a literal path or name: no variable, command substitution, glob or home shortcut. */
export function isPlainWord(word: string): boolean {
  return word !== '' && !/[$`*?[\]{}]/.test(word) && !word.startsWith('~') && !word.includes('\0');
}
/** Drop leading `VAR=value` words and the `env`, `sudo`, `time`, `nohup`, `command` and `exec` wrappers. */
export function stripPrefixes(words: readonly string[]): string[] {
  let i = 0;
  for (;;) {
    const w = words[i];
    if (w === undefined) break;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) { i += 1; continue; }
    if (w === 'env' || w === 'sudo' || w === 'time' || w === 'nohup' || w === 'command' || w === 'exec') { i += 1; continue; }
    if (w === 'cross-env') { i += 1; continue; }
    break;
  }
  return words.slice(i);
}
