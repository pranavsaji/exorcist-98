/**
 * Line and column lookup with a line-start index and a binary search
 * (m18-scanner SC-10). Building the index is linear; each lookup is O(log n).
 */
export type LineIndex = { starts: number[] };

/** The offset where each line starts. Line 1 starts at 0. */
export function buildLineIndex(text: string): LineIndex {
  const starts = [0];
  let i = text.indexOf('\n');
  while (i !== -1) {
    starts.push(i + 1);
    i = text.indexOf('\n', i + 1);
  }
  return { starts };
}

/** 1-based line and column of `offset`. A newline belongs to the line it ends. */
export function positionAt(index: LineIndex, offset: number): { line: number; col: number } {
  const { starts } = index;
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid; else hi = mid - 1;
  }
  const start = starts[lo] ?? 0;
  // Offsets right at a line start count the column from the previous newline, as before: col = offset - lastNl.
  return { line: lo + 1, col: offset - start + 1 };
}
