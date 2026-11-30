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
