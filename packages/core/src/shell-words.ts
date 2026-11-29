/**
 * shell-words.ts (CM-2, CM-3): split one shell command line into segments of
 * words, without running anything. Quotes and backslashes are honoured;
 * `;`, `&&`, `||`, `|`, `&`, parentheses and newlines end a segment; a
 * redirection (`> file`, `2>&1`, `< file`) is dropped. A word that holds `$`,
 * a backtick, a glob character or a leading `~` cannot be expanded safely
 * without a shell, so `isPlainWord` says no to it.
 *
 * An unclosed quote or a trailing backslash is `{ ok: false }`. Never throws.
 */
export type ShellSplit = { ok: true; segments: string[][] } | { ok: false };
const MAX_COMMAND_CHARS = 65_536;
const REDIRECT = /^\d*[<>]+&?\d*-?$/;
const REDIRECT_WITH_TARGET = /^\d*[<>]+&?[^\s<>]/;
export function splitShell(command: string): ShellSplit {
  if (command.length > MAX_COMMAND_CHARS) return { ok: false };
  const segments: string[][] = [];
  let words: string[] = [];
  let cur = '';
  let started = false;
  let quote: '"' | "'" | null = null;
  const endWord = (): void => {
    if (started) words.push(cur);
    cur = '';
    started = false;
  };
  const endSegment = (): void => {
    endWord();
    const kept: string[] = [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i] ?? '';
      if (REDIRECT.test(w)) { i += 1; continue; } // `>` then its target
      if (REDIRECT_WITH_TARGET.test(w)) continue; // `2>/dev/null`, `>out`
      kept.push(w);
    }
    if (kept.length > 0) segments.push(kept);
    words = [];
  };
  for (let i = 0; i < command.length; i++) {
    const c = command[i] ?? '';
    if (quote === "'") {
      if (c === "'") quote = null;
      else cur += c;
      continue;
    }
    if (quote === '"') {
      if (c === '"') quote = null;
      else if (c === '\\' && i + 1 < command.length && /["\\$`]/.test(command[i + 1] ?? '')) { cur += command[i + 1] ?? ''; i += 1; } else cur += c;
      continue;
    }
    if (c === '\\') {
      if (i + 1 >= command.length) return { ok: false };
      cur += command[i + 1] ?? '';
      started = true;
      i += 1;
    } else if (c === "'" || c === '"') {
      quote = c;
      started = true;
    } else if (c === ' ' || c === '\t') {
      endWord();
    } else if (c === ';' || c === '\n' || c === '|' || c === '&' || c === '(' || c === ')') {
      // `2>&1` and `&>`: an ampersand next to a redirection stays part of the word
      if (c === '&' && (/[<>]$/.test(cur) || command[i + 1] === '>')) { cur += c; started = true; continue; }
      endSegment();
    } else {
      cur += c;
      started = true;
    }
  }
  if (quote !== null) return { ok: false };
  endSegment();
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
