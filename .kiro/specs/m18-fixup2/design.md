# Design Document
## Overview
Two small changes in `apps/web`.
## Design
- `lib/virtual.ts` gains `VIRTUAL_THRESHOLD` (300), `rowWindow` (all rows at or under the threshold, else the existing `visibleRange` window), `nextRowIndex` (key to row index) and `scrollTopFor` (scroll position that shows a row). All are pure.
- `ResultsWindow.tsx` uses `rowWindow`. Windowed rows get `aria-setsize` and `aria-posinset`. A key handler on the list moves focus; in a windowed list it sets the scroll position first and an effect focuses the row once drawn.
- `globals.css`: the forced-colors block gives the log, its classes, severity classes and other own-colour elements system colours. The more-contrast block lightens the log text.
- `scripts/e2e-chrome.mjs` axe media step: reset `forcedColors`, `contrast` and `reducedMotion` before each label, and throw on any violation.
## Testing
Unit tests render the list on the server and check row counts and ARIA values, and read the CSS for the forced-colors rules.
