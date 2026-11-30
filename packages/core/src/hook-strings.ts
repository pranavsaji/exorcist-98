/**
 * The strings of a Kiro hook file that an agent receives (m18-scanner SC-3). A hook file is JSON
 * (`.kiro.hook`): the `askAgent` prompt is text the agent follows, and so is any other long string
 * in it. Every string value of at least MIN_HOOK_STRING characters is returned with the line and
 * column where it sits in the file. Null when the file is not JSON (a YAML hook is scanned as text).
 */
import { parseJsonLoose } from './json-loose.js';

export type HookString = { value: string; line: number; col: number };
export const MIN_HOOK_STRING = 12;

function* strings(v: unknown, depth = 0): Generator<string> {
  if (depth > 12) return;
  if (typeof v === 'string') { if (v.length >= MIN_HOOK_STRING) yield v; return; }
  if (Array.isArray(v)) { for (const x of v) yield* strings(x, depth + 1); return; }
  if (typeof v === 'object' && v !== null) for (const x of Object.values(v)) yield* strings(x, depth + 1);
}

export function hookStrings(text: string): HookString[] | null {
  const json = parseJsonLoose(text);
  if (typeof json !== 'object' || json === null) return null;
  const starts: number[] = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const used = new Map<string, number>();
  const out: HookString[] = [];
  for (const value of strings(json)) {
    const encoded = JSON.stringify(value);
    const n = used.get(encoded) ?? 0;
    used.set(encoded, n + 1);
    let idx = text.indexOf(encoded);
    for (let k = 0; k < n && idx !== -1; k++) idx = text.indexOf(encoded, idx + encoded.length);
    let line = 1;
    let col = 1;
    if (idx !== -1) {
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) { const mid = (lo + hi + 1) >> 1; if ((starts[mid] ?? 0) <= idx) lo = mid; else hi = mid - 1; }
      line = lo + 1;
      col = idx - (starts[lo] ?? 0) + 1;
    }
    out.push({ value, line, col });
  }
  return out;
}
