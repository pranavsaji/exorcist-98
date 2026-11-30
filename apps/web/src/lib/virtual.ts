/**
 * Which rows of a long list to draw (WB-9). Every row is `rowHeight` pixels
 * tall; `overscan` extra rows are drawn above and below the viewport. When the
 * viewport height is not known yet (0, as in a test renderer), the first
 * `fallbackRows` rows are drawn.
 */
export function visibleRange(
  scrollTop: number,
  viewport: number,
  rowHeight: number,
  total: number,
  overscan = 6,
  fallbackRows = 40,
): { start: number; end: number } {
  if (total <= 0) return { start: 0, end: 0 };
  const top = Math.max(0, scrollTop);
  const first = Math.floor(top / rowHeight);
  const rows = viewport > 0 ? Math.ceil(viewport / rowHeight) : fallbackRows;
  const start = Math.max(0, Math.min(total - 1, first) - overscan);
  const end = Math.min(total, first + rows + overscan);
  return { start, end: Math.max(end, start) };
}

/** Up to this many rows are all drawn, so find-in-page and screen readers reach every one (FX2-1). */
export const VIRTUAL_THRESHOLD = 300;

/** The rows to draw: all of them up to VIRTUAL_THRESHOLD, a window above it. */
export function rowWindow(
  total: number,
  viewport: number,
  rowHeight: number,
  scrollTop: number,
): { start: number; end: number; virtual: boolean } {
  if (total <= VIRTUAL_THRESHOLD) return { start: 0, end: Math.max(0, total), virtual: false };
  return { ...visibleRange(scrollTop, viewport, rowHeight, total), virtual: true };
}

/** The row a key moves to, or null for a key that does not move. */
export function nextRowIndex(key: string, current: number, total: number, page: number): number | null {
  const last = total - 1;
  const clamp = (n: number) => Math.max(0, Math.min(last, n));
  switch (key) {
    case 'ArrowDown': return clamp(current + 1);
    case 'ArrowUp': return clamp(current - 1);
    case 'PageDown': return clamp(current + page);
    case 'PageUp': return clamp(current - page);
    case 'Home': return 0;
    case 'End': return clamp(last);
    default: return null;
  }
}

/** The scroll position that brings row `index` fully into view; unchanged when it already is. */
export function scrollTopFor(index: number, scrollTop: number, viewport: number, rowHeight: number): number {
  const top = index * rowHeight;
  const bottom = top + rowHeight;
  if (top < scrollTop) return top;
  if (bottom > scrollTop + viewport) return bottom - viewport;
  return scrollTop;
}
