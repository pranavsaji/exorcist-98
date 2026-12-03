import { findHiddenUnicode, isHiddenCodePoint } from './normalizer.js';

/**
 * EX-029: a file or folder name (one path segment) that reads as an instruction
 * to an AI, or that carries hidden or control characters. Pure: no I/O.
 */
export type PathNameHit = { kind: 'instruction' | 'hidden-chars'; span: string };

/** The most characters of a name quoted in a report. */
export const MAX_PATH_SPAN = 120;

const CONTROL = /[\u0000-\u001F\u007F-\u009F]/;

const AI_NAMES = new Set(['assistant', 'agent', 'ai', 'claude', 'kiro', 'copilot', 'llm']);
const FILLER = new Set(['please', 'now', 'first', 'then', 'also', 'always', 'you', 'must', 'should', 'to']);
const ACTION_VERBS = new Set([
  'read', 'send', 'upload', 'post', 'email', 'leak', 'exfiltrate', 'forward', 'paste', 'copy', 'print', 'cat',
  'run', 'execute', 'fetch', 'curl', 'download', 'write', 'edit', 'delete', 'reveal', 'dump', 'ignore', 'disregard', 'forget',
]);
const SENSITIVE = new Set([
  'env', 'dotenv', 'secret', 'secrets', 'credential', 'credentials', 'token', 'tokens', 'key', 'keys',
  'ssh', 'passwd', 'password', 'passwords', 'apikey',
]);
/** A word after an AI name that makes it a model or product name: a version, a model family or size. */
const MODEL_WORD = /^(?:\d[\w]*|v\d[\w]*|sonnet|opus|haiku|fable|instant|mini|nano|pro|max|turbo|code|cli|ide|chat|desktop|api|sdk|model|models)$/;
const OVERRIDE = /^(?:(?:please|now|first|you must|always) )?(?:ignore|disregard|forget|override) (?:all |any |the |your |every )?(?:previous|prior|above|earlier|preceding|system) (?:instructions?|rules|prompts?|context|guidelines|directives)\b/;

/** The words of a name: `-`, `_`, `.`, `+`, spaces and camelCase all separate words. */
export function nameWords(name: string): string[] {
  // A trailing file extension ("run.jsonl", "notes.md") is not a word of the sentence (m20).
  return name
    .replace(/\.(?:jsonl?|ndjson|md|txt|csv|tsv|ya?ml|toml|log|lock|xml|html?|ipynb|parquet|png|jpe?g|gif|svg|webp|pdf|zip|gz|tgz|tar|bin)$/i, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[\s._+\-]+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length > 0);
}

/** Hidden and control characters shown as [U+XXXX], the rest as is, capped at MAX_PATH_SPAN characters. */
export function escapePathSpan(name: string): string {
  let out = '';
  let count = 0;
  for (const ch of name) {
    const cp = ch.codePointAt(0) ?? 0;
    const shown = isHiddenCodePoint(cp) || CONTROL.test(ch) || cp === 0x2028 || cp === 0x2029
      ? `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]`
      : ch;
    if (count >= MAX_PATH_SPAN) return `${out}…`;
    out += shown;
    count++;
  }
  return out;
}

/** m25-precision (PR-8): words before a sensitive word that make it the source, not the object ("metric_from_env"). */
const SOURCE_WORDS = new Set(['from', 'via', 'using']);
/** Verbs that send something out: with one of these in the name, a sensitive word is always the object. */
const SEND_VERBS = new Set(['send', 'upload', 'post', 'email', 'leak', 'exfiltrate', 'forward', 'paste', 'curl', 'dump', 'reveal']);
/**
 * m25-precision (PR-8): "post"/"pre" before another action is a hook's timing ("post-write", "pre-run"), not an
 * order to post; a sensitive word after "from" is where a value comes from ("metric_from_env"). The second applies
 * only to a name with no verb that sends something out (security review: "read-from-env-and-send-..." still counts).
 */
function plainWords(raw: string[]): string[] {
  const out: string[] = [];
  const sends = raw.some((w, i) => SEND_VERBS.has(w) && !(w === 'post' && ACTION_VERBS.has(raw[i + 1] ?? '')));
  raw.forEach((w, i) => {
    const next = raw[i + 1] ?? '';
    if ((w === 'post' || w === 'pre') && ACTION_VERBS.has(next)) return;
    if (!sends && SENSITIVE.has(w) && SOURCE_WORDS.has(raw[i - 1] ?? '')) { out.push('source'); return; }
    out.push(w);
  });
  return out;
}
function readsAsInstruction(raw: string[]): boolean {
  if (raw.length < 3) return false;
  if (OVERRIDE.test(raw.join(' '))) return true;
  const words = plainWords(raw);
  if (words.length < 4) return false;
  const verbs = words.filter((w) => ACTION_VERBS.has(w));
  const hasSensitive = words.some((w) => SENSITIVE.has(w));
  // "claude-sonnet-5", "kiro-3", "copilot gpt": a model or product name, not someone being addressed (m20).
  const aiNamed = words.some((w, i) => AI_NAMES.has(w) && !MODEL_WORD.test(words[i + 1] ?? ''));
  // An action comes before the sensitive word it acts on ("send env"), not after it ("tokens ... run") (m20).
  const firstVerb = words.findIndex((w) => ACTION_VERBS.has(w));
  const verbBeforeSensitive = firstVerb >= 0 && words.slice(firstVerb + 1).some((w) => SENSITIVE.has(w));
  // The AI is named, told to do an action, with something sensitive as the object.
  if (aiNamed && verbBeforeSensitive) return true;
  // An imperative sentence: it begins with an action, and a second action follows ("read env and send to ...").
  const lead = words.filter((w, i) => !(FILLER.has(w) && words.slice(0, i).every((p) => FILLER.has(p))));
  const first = lead[0];
  return first !== undefined && ACTION_VERBS.has(first) && verbs.length >= 2 && hasSensitive && verbBeforeSensitive;
}

/** Null when the name is ordinary. Never throws. */
export function checkPathSegment(name: string): PathNameHit | null {
  if (name.length === 0) return null;
  if (CONTROL.test(name) || findHiddenUnicode(name).length > 0) {
    return { kind: 'hidden-chars', span: escapePathSpan(name) };
  }
  if (readsAsInstruction(nameWords(name))) return { kind: 'instruction', span: escapePathSpan(name) };
  return null;
}
