import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical.js';

export { canonicalJson };

/** A tool as a server lists it. Unknown fields are kept: they count in the fingerprint and the scan (MS-3). */
export type ToolDef = {
  name: string;
  description?: string;
  inputSchema?: unknown;
  title?: unknown;
  annotations?: unknown;
  outputSchema?: unknown;
  _meta?: unknown;
  icons?: unknown;
  [field: string]: unknown;
};

/** SHA-256 over every field of the tool object, canonicalised (sorted keys), so any change at all is a rug pull. */
export function toolFingerprint(tool: ToolDef): string {
  return createHash('sha256').update(canonicalJson(tool)).digest('hex');
}

/** The trust hints a tool claims (annotations), kept with the pin so a later gain of trust can be named. */
export type TrustHints = { readOnlyHint?: boolean; destructiveHint?: boolean };

export function trustHints(tool: ToolDef): TrustHints | undefined {
  const a = tool.annotations;
  if (a === null || typeof a !== 'object' || Array.isArray(a)) return undefined;
  const r = a as Record<string, unknown>;
  const out: TrustHints = {};
  if (typeof r['readOnlyHint'] === 'boolean') out.readOnlyHint = r['readOnlyHint'];
  if (typeof r['destructiveHint'] === 'boolean') out.destructiveHint = r['destructiveHint'];
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Words for a change that grants more trust: a read-only hint turned on, or a
 * destructive hint turned off. Null when nothing like that changed. A missing
 * hint counts as the cautious default (not read-only, destructive).
 */
export function trustGain(before: TrustHints | undefined, after: TrustHints | undefined): string | null {
  const gains: string[] = [];
  if ((before?.readOnlyHint ?? false) === false && after?.readOnlyHint === true) gains.push('it now claims to be read-only');
  if ((before?.destructiveHint ?? true) === true && after?.destructiveHint === false) gains.push('it now claims not to be destructive');
  return gains.length > 0 ? gains.join(' and ') : null;
}

/**
 * A reason a listed tool is not well formed (wrong type in a field the Shield
 * reads), or null. Such a tool is dropped, never passed on unchecked (MS-6).
 */
export function toolShapeProblem(raw: unknown): string | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return 'it is not an object';
  const t = raw as Record<string, unknown>;
  if (typeof t['name'] !== 'string' || t['name'] === '' || t['name'] === '__proto__') return 'its name is not usable';
  if (t['description'] !== undefined && typeof t['description'] !== 'string') return 'its description is not a text';
  if (t['title'] !== undefined && typeof t['title'] !== 'string') return 'its title is not a text';
  for (const f of ['inputSchema', 'outputSchema', 'annotations', '_meta']) {
    const v = t[f];
    if (v !== undefined && (v === null || typeof v !== 'object' || Array.isArray(v))) return `its ${f} is not an object`;
  }
  if (t['icons'] !== undefined && !Array.isArray(t['icons'])) return 'its icons is not a list';
  return null;
}
