import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ResultsWindow, ROW_HEIGHT } from '@/components/ResultsWindow';
import { VIRTUAL_THRESHOLD, nextRowIndex, rowWindow, scrollTopFor } from '@/lib/virtual';
import type { FindingEntry } from '@/lib/scan-state';

function entries(n: number): FindingEntry[] {
  return Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    finding: {
      source: 'signature' as const,
      ruleId: i % 2 ? 'EX-001' : 'EX-021',
      title: 'Example finding',
      severity: 'high' as const,
      file: `docs/file-${i}.md`,
      line: i + 1,
      col: 1,
      span: 'example',
      owasp: [],
      fix: 'Remove it.',
    },
    snippet: { lines: [] },
  }));
}

function render(n: number): string {
  return renderToStaticMarkup(
    createElement(ResultsWindow, { findings: entries(n), selectedId: null, onSelect: () => undefined, scanDone: true }),
  );
}
const count = (html: string, needle: string): number => html.split(needle).length - 1;

describe('FX2-1 the threat list draws every row up to 300 findings', () => {
  it('FX2-1 threshold is 300', () => {
    expect(VIRTUAL_THRESHOLD).toBe(300);
  });
  it('FX2-1 300 findings draw 300 rows, with no virtual window', () => {
    const html = render(300);
    expect(count(html, '<li')).toBe(300);
    expect(html).not.toContain('aria-setsize');
  });
  it('FX2-1 a benign look-alike: 301 findings are virtualised', () => {
    expect(count(render(301), '<li')).toBeLessThan(301);
  });
  it('FX2-1 5,000 findings draw a window of rows carrying the ARIA counts', () => {
    const html = render(5000);
    const rows = count(html, '<li');
    expect(rows).toBeGreaterThan(0);
    expect(rows).toBeLessThan(200);
    expect(count(html, 'aria-setsize="5000"')).toBe(rows);
    expect(html).toContain('aria-posinset="1"');
    expect(html).toContain(`aria-posinset="${rows}"`);
    expect(html).not.toContain(`aria-posinset="${rows + 1}"`);
  });
  it('FX2-1 W-009: no cap, the heading still counts every finding', () => {
    expect(render(5000)).toContain('5000 threats found');
  });
});

describe('FX2-1 rowWindow and keyboard movement', () => {
  it('FX2-1 rowWindow draws all rows at or under the threshold', () => {
    expect(rowWindow(300, 320, ROW_HEIGHT, 0)).toEqual({ start: 0, end: 300, virtual: false });
  });
  it('FX2-1 rowWindow slices above the threshold', () => {
    const w = rowWindow(5000, 320, ROW_HEIGHT, ROW_HEIGHT * 1000);
    expect(w.virtual).toBe(true);
    expect(w.start).toBeGreaterThan(900);
    expect(w.end).toBeLessThan(1100);
  });
  it('FX2-1 nextRowIndex moves and clamps', () => {
    expect(nextRowIndex('ArrowDown', 0, 10, 5)).toBe(1);
    expect(nextRowIndex('ArrowUp', 0, 10, 5)).toBe(0);
    expect(nextRowIndex('ArrowDown', 9, 10, 5)).toBe(9);
    expect(nextRowIndex('End', 2, 10, 5)).toBe(9);
    expect(nextRowIndex('Home', 7, 10, 5)).toBe(0);
    expect(nextRowIndex('PageDown', 2, 10, 5)).toBe(7);
    expect(nextRowIndex('PageUp', 2, 10, 5)).toBe(0);
    expect(nextRowIndex('a', 2, 10, 5)).toBeNull();
  });
  it('FX2-1 scrollTopFor brings a far row into the view', () => {
    // Row 4000 is far below the first screen, so the list must scroll to it.
    const top = scrollTopFor(4000, 0, 320, ROW_HEIGHT);
    expect(top).toBeGreaterThan(0);
    expect(top).toBeLessThanOrEqual(4000 * ROW_HEIGHT);
    expect(top + 320).toBeGreaterThanOrEqual((4000 + 1) * ROW_HEIGHT);
    // A row already in view leaves the scroll position alone.
    expect(scrollTopFor(1, 0, 320, ROW_HEIGHT)).toBe(0);
  });
});

const css = readFileSync(fileURLToPath(new URL('../app/globals.css', import.meta.url)), 'utf8');
function block(media: string): string {
  const at = css.indexOf(media);
  expect(at).toBeGreaterThanOrEqual(0);
  // Find the matching close brace of the @media block.
  let depth = 0;
  for (let i = css.indexOf('{', at); i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}' && --depth === 0) return css.slice(at, i + 1);
  }
  return css.slice(at);
}

describe('FX2-2 forced colours and more contrast', () => {
  const forced = block('@media (forced-colors: active)');
  it('FX2-2 the scan log and its classes use system colours', () => {
    expect(forced).toMatch(/\.log,[\s\S]*?background: Canvas;\s*color: CanvasText;/);
    for (const cls of ['.log .threat', '.log .error', '.log .info']) expect(forced).toContain(cls);
    expect(forced).toContain('LinkText');
  });
  it('FX2-2 every severity class and own-colour element has a system colour', () => {
    for (const cls of ['.sev-critical', '.sev-high', '.sev-medium', '.sev-low', '.sev-clean', '.summary-threat', '.titlebar', '.field-stat', '.lab-quote']) {
      expect(forced).toContain(cls);
    }
    expect(forced).toContain('Highlight');
  });
  it('FX2-2 no fixed hex colour inside the forced-colors block', () => {
    expect(forced).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });
  it('FX2-2 more contrast gives the log light text on its dark background', () => {
    const more = block('@media (prefers-contrast: more)');
    expect(more).toMatch(/\.log,\s*\.log \.info\s*{\s*color: #ffffff;/);
  });
});
