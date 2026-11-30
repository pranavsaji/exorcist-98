/**
 * shell-parse.ts (HK-0, HK-1): a complete parse of one shell command line, without running anything.
 *
 * The parser follows the rules a POSIX shell follows for the parts that decide what runs: quotes,
 * backslashes, `#` comments (only at the start of a word, outside quotes), command and process
 * substitution (`$( )`, backticks, `<( )`), here-documents and here-strings, `$'..'` quoting, pipes
 * and lists. A substitution is parsed too and its commands are added to the result, marked `sub`.
 *
 * It fails closed: anything it cannot follow to the end (an unbalanced quote or substitution, a line
 * over the size cap, nesting that is too deep) is `{ ok: false }` with a plain reason. Never throws.
 */
export type SWord = {
  text: string;
  /** Holds `$VAR`, `${..}`, `$(..)`, a backtick or `$((..))`: its value is only known at run time. */
  dynamic: boolean;
  /** Holds an unquoted `*`, `?`, `[` or brace: the shell expands it into file names. */
  glob: boolean;
  /** Starts with an unquoted `~`. */
  tilde: boolean;
};
export type Redirect = { op: string; fd: string; target: SWord | null };
export type RawCommand = {
  words: SWord[];
  assigns: Array<{ name: string; value: SWord }>;
  redirects: Redirect[];
  pipeIn: boolean;
  pipeOut: boolean;
  heredoc: { text: string; expands: boolean } | null;
  herestring: SWord | null;
  /** Found inside a substitution, a process substitution or a `-c` string. */
  sub: boolean;
};
export type ShellParse = { ok: true; commands: RawCommand[] } | { ok: false; reason: string };

export const MAX_COMMAND_CHARS = 65_536;
const MAX_DEPTH = 6;
const MAX_COMMANDS = 400;
const RESERVED = new Set(['if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', '!', '{', '}', 'esac', ';;']);
const NO_EXEC_HEADS = new Set(['for', 'select', 'case', 'function']);
const NAME_ASSIGN = /^([A-Za-z_][A-Za-z0-9_]*)\+?=/;

class Fail extends Error {}
const fail = (reason: string): never => { throw new Fail(reason); };

type Budget = { commands: number };
type PendingHeredoc = { delim: string; strip: boolean; expands: boolean; cmd: RawCommand | null; redirectIndex: number };

/** Index of the `)` that closes the one opened just before `start`; -1 when there is none. Quotes and nesting are followed. */
function matchParen(src: string, start: number): number {
  let depth = 1;
  for (let i = start; i < src.length; i++) {
    const c = src[i] ?? '';
    if (c === '\\') { i++; continue; }
    if (c === "'") { const e = src.indexOf("'", i + 1); if (e < 0) return -1; i = e; continue; }
    if (c === '"') {
      for (i++; i < src.length && src[i] !== '"'; i++) if (src[i] === '\\') i++;
      if (i >= src.length) return -1;
      continue;
    }
    if (c === '`') { const e = backtickEnd(src, i + 1); if (e < 0) return -1; i = e; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return i; }
  }
  return -1;
}
/** Index of the closing backtick, skipping escaped ones; -1 when there is none. */
function backtickEnd(src: string, start: number): number {
  for (let i = start; i < src.length; i++) {
    if (src[i] === '\\') { i++; continue; }
    if (src[i] === '`') return i;
  }
  return -1;
}
/** Index of the `}` that closes `${`; -1 when there is none. */
function matchBrace(src: string, start: number): number {
  let depth = 1;
  for (let i = start; i < src.length; i++) {
    const c = src[i] ?? '';
    if (c === '\\') { i++; continue; }
    if (c === "'") { const e = src.indexOf("'", i + 1); if (e < 0) return -1; i = e; continue; }
    if (c === '"') { for (i++; i < src.length && src[i] !== '"'; i++) if (src[i] === '\\') i++; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return i; }
  }
  return -1;
}
const unescapeBacktick = (s: string): string => s.replace(/\\([`\\$])/g, '$1');

/** `$'..'` escapes: \n \t \r \a \b \e \f \v \\ \' \" \xHH \NNN \uHHHH. */
function ansiC(s: string): string {
  return s.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|[0-7]{1,3}|[\s\S])/g, (_m, e: string) => {
    if (e[0] === 'x' && e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e[0] === 'u' && e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    if (/^[0-7]+$/.test(e)) return String.fromCharCode(parseInt(e, 8) & 255);
    const map: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v' };
    return map[e] ?? e;
  });
}

type Builder = { text: string; dynamic: boolean; glob: boolean; tilde: boolean; started: boolean; quoted: boolean; firstQuoted: boolean };
const freshWord = (): Builder => ({ text: '', dynamic: false, glob: false, tilde: false, started: false, quoted: false, firstQuoted: false });

function parseInto(src: string, depth: number, out: RawCommand[], budget: Budget, sub: boolean): void {
  if (depth > MAX_DEPTH) fail('it nests too deeply to follow');
  let words: SWord[] = [];
  let assigns: Array<{ name: string; value: SWord }> = [];
  let redirects: Redirect[] = [];
  let heredoc: RawCommand['heredoc'] = null;
  let herestring: SWord | null = null;
  let cur = freshWord();
  let pending: { op: string; fd: string } | null = null;
  let nextPipeIn = false;
  let lastPushed: RawCommand | null = null;
  const heredocs: PendingHeredoc[] = [];
  let activeHeredocCmds: PendingHeredoc[] = [];

  const subParse = (inner: string): void => parseInto(inner, depth + 1, out, budget, true);

  const finishWord = (): void => {
    if (!cur.started) return;
    const w: SWord = { text: cur.text, dynamic: cur.dynamic, glob: cur.glob, tilde: cur.tilde };
    const wasQuoted = cur.quoted;
    const firstQuoted = cur.firstQuoted;
    cur = freshWord();
    if (pending) {
      const p = pending;
      pending = null;
      if (p.op === '<<' || p.op === '<<-') {
        const h: PendingHeredoc = { delim: w.text, strip: p.op === '<<-', expands: !wasQuoted, cmd: null, redirectIndex: redirects.length };
        heredocs.push(h);
        activeHeredocCmds.push(h);
        redirects.push({ op: p.op, fd: p.fd, target: w });
      } else if (p.op === '<<<') {
        herestring = w;
        redirects.push({ op: p.op, fd: p.fd, target: w });
      } else if (/&$/.test(p.op) && /^(\d+|-)$/.test(w.text)) {
        // `2>&1`, `>&-`: a file descriptor copy, no file involved
      } else {
        redirects.push({ op: p.op, fd: p.fd, target: w });
      }
      return;
    }
    if (words.length === 0 && !firstQuoted) {
      const m = NAME_ASSIGN.exec(w.text);
      if (m) { assigns.push({ name: m[1] ?? '', value: { ...w, text: w.text.slice(m[0].length), tilde: false } }); return; }
    }
    words.push(w);
  };

  const endCommand = (): void => {
    finishWord();
    if (pending) { pending = null; fail('a redirection has no target'); }
    // Drop reserved words that only structure the list (`then`, `do`, `{` ...).
    while (words.length > 0 && RESERVED.has(words[0]?.text ?? '') && !(words[0]?.dynamic)) words = words.slice(1);
    const head = words[0]?.text ?? '';
    if (words.length > 0 && NO_EXEC_HEADS.has(head)) { words = []; assigns = []; }
    const has = words.length > 0 || assigns.length > 0 || redirects.length > 0;
    if (has) {
      budget.commands += 1;
      if (budget.commands > MAX_COMMANDS) fail('it has too many commands to follow');
      const cmd: RawCommand = { words, assigns, redirects, pipeIn: nextPipeIn, pipeOut: false, heredoc, herestring, sub };
      out.push(cmd);
      lastPushed = cmd;
      for (const h of activeHeredocCmds) h.cmd = cmd;
    }
    activeHeredocCmds = [];
    words = []; assigns = []; redirects = []; heredoc = null; herestring = null;
    nextPipeIn = false;
  };

  const readHeredocBodies = (from: number): number => {
    let i = from;
    for (const h of heredocs.splice(0)) {
      const lines: string[] = [];
      let found = false;
      while (i <= src.length) {
        const nl = src.indexOf('\n', i);
        const lineEnd = nl < 0 ? src.length : nl;
        let line = src.slice(i, lineEnd);
        i = nl < 0 ? src.length + 1 : nl + 1;
        const cmpLine = h.strip ? line.replace(/^\t+/, '') : line;
        if (cmpLine === h.delim) { found = true; break; }
        if (h.strip) line = line.replace(/^\t+/, '');
        lines.push(line);
        if (nl < 0) break;
      }
      void found;
      const text = lines.join('\n');
      if (h.cmd) h.cmd.heredoc = { text, expands: h.expands };
      if (h.expands) scanSubstitutions(text, depth + 1, out, budget);
    }
    return Math.min(i, src.length);
  };

  /** Read the inside of a double-quoted string starting after the opening quote; returns the index of the closing quote. */
  const readDouble = (from: number): number => {
    let i = from;
    for (; i < src.length; i++) {
      const c = src[i] ?? '';
      if (c === '"') return i;
      if (c === '\\') {
        const n = src[i + 1];
        if (n === undefined) fail('it ends inside a quote');
        if (n === '"' || n === '\\' || n === '$' || n === '`') cur.text += n;
        else if (n === '\n') { /* line continuation */ } else cur.text += `\\${n}`;
        i++;
        continue;
      }
      if (c === '$' && src[i + 1] === '(') {
        if (src[i + 2] === '(') { const e = src.indexOf('))', i + 3); if (e < 0) fail('unbalanced arithmetic'); cur.dynamic = true; i = e + 1; continue; }
        const e = matchParen(src, i + 2);
        if (e < 0) fail('an unbalanced command substitution');
        subParse(src.slice(i + 2, e));
        cur.dynamic = true; i = e; continue;
      }
      if (c === '`') {
        const e = backtickEnd(src, i + 1);
        if (e < 0) fail('an unbalanced backtick');
        subParse(unescapeBacktick(src.slice(i + 1, e)));
        cur.dynamic = true; i = e; continue;
      }
      if (c === '$' && src[i + 1] === '{') {
        const e = matchBrace(src, i + 2);
        if (e < 0) fail('an unbalanced ${');
        cur.dynamic = true; i = e; continue;
      }
      if (c === '$' && /[A-Za-z0-9_@*#?!$-]/.test(src[i + 1] ?? '')) { cur.dynamic = true; cur.text += c; continue; }
      cur.text += c;
    }
    return fail('it ends inside a quote');
  };

  for (let i = 0; i < src.length; i++) {
    const c = src[i] ?? '';
    if (c === ' ' || c === '\t' || c === '\r') { finishWord(); continue; }
    if (c === '\n') {
      endCommand();
      if (heredocs.length > 0) i = readHeredocBodies(i + 1) - 1;
      continue;
    }
    if (c === '#' && !cur.started) {
      while (i + 1 < src.length && src[i + 1] !== '\n') i++;
      continue;
    }
    if (c === '\\') {
      const n = src[i + 1];
      if (n === undefined) fail('it ends with a backslash');
      if (n === '\n') { i++; continue; }
      cur.text += n ?? ''; cur.started = true; cur.quoted = true; if (cur.text.length === 1) cur.firstQuoted = true;
      i++;
      continue;
    }
    if (c === "'") {
      const e = src.indexOf("'", i + 1);
      if (e < 0) fail('an unclosed single quote');
      if (!cur.started) cur.firstQuoted = true;
      cur.text += src.slice(i + 1, e); cur.started = true; cur.quoted = true;
      i = e;
      continue;
    }
    if (c === '"') {
      if (!cur.started) cur.firstQuoted = true;
      cur.started = true; cur.quoted = true;
      i = readDouble(i + 1);
      continue;
    }
    if (c === '`') {
      const e = backtickEnd(src, i + 1);
      if (e < 0) fail('an unbalanced backtick');
      subParse(unescapeBacktick(src.slice(i + 1, e)));
      cur.dynamic = true; cur.started = true;
      i = e;
      continue;
    }
    if (c === '$') {
      const n = src[i + 1] ?? '';
      if (n === '(') {
        cur.started = true; cur.dynamic = true;
        if (src[i + 2] === '(') { const e = src.indexOf('))', i + 3); if (e < 0) fail('unbalanced arithmetic'); i = e + 1; continue; }
        const e = matchParen(src, i + 2);
        if (e < 0) fail('an unbalanced command substitution');
        subParse(src.slice(i + 2, e));
        i = e;
        continue;
      }
      if (n === '{') {
        const e = matchBrace(src, i + 2);
        if (e < 0) fail('an unbalanced ${');
        cur.started = true; cur.dynamic = true; i = e;
        continue;
      }
      if (n === "'") {
        const e = (() => { for (let k = i + 2; k < src.length; k++) { if (src[k] === '\\') { k++; continue; } if (src[k] === "'") return k; } return -1; })();
        if (e < 0) fail('an unclosed $\' quote');
        if (!cur.started) cur.firstQuoted = true;
        cur.text += ansiC(src.slice(i + 2, e)); cur.started = true; cur.quoted = true;
        i = e;
        continue;
      }
      if (n === '"') { if (!cur.started) cur.firstQuoted = true; cur.started = true; cur.quoted = true; i = readDouble(i + 2); continue; }
      if (/[A-Za-z0-9_@*#?!$-]/.test(n)) { cur.started = true; cur.dynamic = true; cur.text += c; continue; }
      cur.text += c; cur.started = true;
      continue;
    }
    if ((c === '<' || c === '>') && src[i + 1] === '(') {
      const e = matchParen(src, i + 2);
      if (e < 0) fail('an unbalanced process substitution');
      subParse(src.slice(i + 2, e));
      cur.started = true; cur.dynamic = true;
      i = e;
      continue;
    }
    if (c === '<' || c === '>' || (c === '&' && src[i + 1] === '>')) {
      let fd = '';
      if (cur.started && !cur.quoted && /^\d+$/.test(cur.text) && !cur.dynamic) { fd = cur.text; cur = freshWord(); } else finishWord();
      let op: string;
      if (c === '&') { op = src[i + 2] === '>' ? '&>>' : '&>'; i += op.length - 1; }
      else if (c === '<') {
        if (src.startsWith('<<<', i)) op = '<<<';
        else if (src.startsWith('<<-', i)) op = '<<-';
        else if (src.startsWith('<<', i)) op = '<<';
        else if (src.startsWith('<&', i)) op = '<&';
        else if (src.startsWith('<>', i)) op = '<>';
        else op = '<';
        i += op.length - 1;
      } else {
        if (src.startsWith('>>', i)) op = '>>';
        else if (src.startsWith('>&', i)) op = '>&';
        else if (src.startsWith('>|', i)) op = '>|';
        else op = '>';
        i += op.length - 1;
      }
      pending = { op, fd };
      continue;
    }
    if (c === ';' || c === '&' || c === '|' || c === '(' || c === ')') {
      endCommand();
      let pipe = false;
      if (c === '|') {
        pipe = true;
        if (src[i + 1] === '|') { pipe = false; i++; } else if (src[i + 1] === '&') i++;
      } else if (c === '&' && src[i + 1] === '&') i++;
      else if (c === ';' && src[i + 1] === ';') i++;
      if (pipe) {
        const prev = lastPushed as RawCommand | null;
        if (prev) prev.pipeOut = true;
        nextPipeIn = true;
      }
      continue;
    }
    // an ordinary character
    if (!cur.started) {
      cur.started = true;
      if (c === '~') cur.tilde = true;
    }
    if (c === '*' || c === '?' || c === '[') cur.glob = true;
    if ((c === '{' || c === '}') && cur.text !== '' ) cur.glob = true;
    if (c === '{' && cur.text === '' && /[^\s;&|()]/.test(src[i + 1] ?? '')) cur.glob = true;
    cur.text += c;
  }
  endCommand();
  if (heredocs.length > 0) readHeredocBodies(src.length);
}

/** Commands run by `$( )` and backticks inside text that the shell expands (an unquoted here-document). */
function scanSubstitutions(text: string, depth: number, out: RawCommand[], budget: Budget): void {
  for (let i = 0; i < text.length; i++) {
    const c = text[i] ?? '';
    if (c === '\\') { i++; continue; }
    if (c === '$' && text[i + 1] === '(' && text[i + 2] !== '(') {
      const e = matchParen(text, i + 2);
      if (e < 0) fail('an unbalanced command substitution');
      parseInto(text.slice(i + 2, e), depth, out, budget, true);
      i = e;
    } else if (c === '`') {
      const e = backtickEnd(text, i + 1);
      if (e < 0) fail('an unbalanced backtick');
      parseInto(unescapeBacktick(text.slice(i + 1, e)), depth, out, budget, true);
      i = e;
    }
  }
}

/** Parse a command line. Never throws; a command it cannot follow completely is `{ ok: false }`. */
export function parseShell(command: string, sub = false): ShellParse {
  if (command.length > MAX_COMMAND_CHARS) return { ok: false, reason: 'it is longer than the size limit for a command that can be checked' };
  if (command.includes('\0')) return { ok: false, reason: 'it contains a NUL character' };
  const out: RawCommand[] = [];
  try {
    parseInto(command, 0, out, { commands: 0 }, sub);
    return { ok: true, commands: out };
  } catch (e) {
    if (e instanceof Fail) return { ok: false, reason: e.message };
    return { ok: false, reason: 'it could not be parsed' };
  }
}
