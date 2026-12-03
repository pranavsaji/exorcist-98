/**
 * Phrase lists (m24-rules). A definition may name lists of regular-expression
 * fragments under `phrases:` and refer to them as `{{name}}` in a match
 * pattern. Before the pattern is compiled, each reference becomes the
 * non-capturing alternation `(?:a|b|c)` of the list, in list order. A fragment
 * may refer to other lists. Everything fails closed: the result is a typed
 * value, never an exception across the module boundary.
 */

export type ExpandResult = { ok: true; doc: unknown } | { ok: false; error: string };
export type PatternResult = { ok: true; pattern: string } | { ok: false; error: string };

/** The `match` fields that hold a regular expression and may use references. */
export const PATTERN_FIELDS = [
  'regex', 'value_regex', 'exclude_regex', 'file_regex', 'quoted_example_cues',
  'negated_cues', 'decoded_flag_regex', 'order_regex',
] as const;

const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const REF_AT = /^\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}/;

class PhraseError extends Error {}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

type Ctx = { id: string; lists: Map<string, string[]>; memo: Map<string, string>; used: Set<string>; stack: string[] };

/** Replace every reference in `text`. `where` names the place for error messages. */
function expandText(text: string, ctx: Ctx, where: string): string {
  let out = '';
  let inClass = false;
  for (let i = 0; i < text.length; ) {
    const c = text[i] as string;
    if (c === '\\') {
      out += text.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      else if (c === '{' && REF_AT.test(text.slice(i))) {
        throw new PhraseError(`${ctx.id}: a {{...}} reference inside a character class in ${where} is not allowed`);
      }
      out += c;
      i += 1;
      continue;
    }
    if (c === '[') {
      inClass = true;
      out += c;
      i += 1;
      continue;
    }
    if (c === '{') {
      const m = REF_AT.exec(text.slice(i));
      if (m) {
        out += expandList(m[1] as string, ctx, where);
        i += m[0].length;
        continue;
      }
    }
    out += c;
    i += 1;
  }
  return out;
}

function expandList(name: string, ctx: Ctx, where: string): string {
  const items = ctx.lists.get(name);
  if (!items) throw new PhraseError(`${ctx.id}: ${where} refers to the unknown phrase list "${name}"`);
  if (ctx.stack.includes(name)) throw new PhraseError(`${ctx.id}: the phrase list "${name}" refers to itself (${[...ctx.stack, name].join(' -> ')})`);
  ctx.used.add(name);
  const done = ctx.memo.get(name);
  if (done !== undefined) return done;
  ctx.stack.push(name);
  const parts = items.map((item) => expandText(item, ctx, `the phrase list "${name}"`));
  ctx.stack.pop();
  const result = `(?:${parts.join('|')})`;
  ctx.memo.set(name, result);
  return result;
}

function readLists(id: string, raw: unknown): Map<string, string[]> {
  const lists = new Map<string, string[]>();
  if (raw === undefined) return lists;
  if (!isRecord(raw)) throw new PhraseError(`${id}: phrases must be a map from a list name to a list of strings`);
  for (const [name, items] of Object.entries(raw)) {
    if (!NAME_RE.test(name)) throw new PhraseError(`${id}: the phrase list name "${name}" is not valid (letters, digits and _, not starting with a digit)`);
    if (!Array.isArray(items) || items.length === 0) throw new PhraseError(`${id}: the phrase list "${name}" must be a non-empty list of strings`);
    if (!items.every((x): x is string => typeof x === 'string' && x.length > 0)) {
      throw new PhraseError(`${id}: the phrase list "${name}" holds a fragment that is not a non-empty string`);
    }
    lists.set(name, items);
  }
  return lists;
}

function run(doc: unknown): unknown {
  if (!isRecord(doc)) return doc;
  const id = typeof doc['id'] === 'string' ? doc['id'] : '(no id)';
  const lists = readLists(id, doc['phrases']);
  const match = doc['match'];
  const ctx: Ctx = { id, lists, memo: new Map(), used: new Set(), stack: [] };
  let nextMatch: unknown = match;
  if (isRecord(match)) {
    const copy: Record<string, unknown> = { ...match };
    for (const key of PATTERN_FIELDS) {
      const v = copy[key];
      if (typeof v === 'string') copy[key] = expandText(v, ctx, `match.${key}`);
    }
    nextMatch = copy;
  }
  for (const name of lists.keys()) {
    if (!ctx.used.has(name)) throw new PhraseError(`${id}: the phrase list "${name}" is not used by any pattern`);
  }
  return { ...doc, match: nextMatch };
}

/** Expand the phrase references of one parsed definition (before schema validation). */
export function expandDefinition(doc: unknown): ExpandResult {
  try {
    return { ok: true, doc: run(doc) };
  } catch (e) {
    if (e instanceof PhraseError) return { ok: false, error: e.message };
    throw e;
  }
}

/** The expansion of one named list, for tests and for reviewers. */
export function expandPhraseList(doc: unknown, name: string): PatternResult {
  try {
    if (!isRecord(doc)) return { ok: false, error: 'not a definition' };
    const id = typeof doc['id'] === 'string' ? doc['id'] : '(no id)';
    const ctx: Ctx = { id, lists: readLists(id, doc['phrases']), memo: new Map(), used: new Set(), stack: [] };
    return { ok: true, pattern: expandList(name, ctx, 'the request') };
  } catch (e) {
    if (e instanceof PhraseError) return { ok: false, error: e.message };
    throw e;
  }
}
