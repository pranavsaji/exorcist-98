# Implementation Plan
- [x] 1. FX2-1: write the tests, then `rowWindow`, `nextRowIndex`, `scrollTopFor` and the list changes.
- [x] 2. FX2-2: write the CSS tests, then the forced-colors and more-contrast rules.
- [x] 3. FX2-2: reset media and throw on violations in the axe step of `scripts/e2e-chrome.mjs`. Done outside Kiro, by Claude Code acting for the maintainer, because an Exorcist 98 hook refused the Kiro agent's read of that file (it holds attack samples). Browser run: 46 of 46 steps, 0 axe violation types.
- [x] 4. Docs: KNOWN_LIMITATIONS, CHANGELOG, KIRO_LOG, facts (W-031 stays Open until task 3 is done).
