/**
 * The desktop clips its overflow instead of hiding it. `overflow: hidden` still lets focus() and scrollIntoView()
 * scroll the desktop sideways; on a 390px screen the production run left it scrolled 56px, so the results window
 * sat off the left edge. `overflow: clip` cannot be scrolled at all. (Found by Claude Code in the 0.3.3 browser run.)
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const src = readFileSync(join(__dirname, '../components/Desktop.tsx'), 'utf8');

describe('desktop overflow', () => {
  it('the desktop <main> uses overflow-clip, never overflow-hidden', () => {
    const main = /<main\s+className="([^"]+)"/u.exec(src)?.[1] ?? '';
    expect(main.split(/\s+/u)).toContain('overflow-clip');
    expect(main.split(/\s+/u)).not.toContain('overflow-hidden');
  });
});
