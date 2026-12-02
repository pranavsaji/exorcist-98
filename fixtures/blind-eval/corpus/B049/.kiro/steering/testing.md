---
inclusion: fileMatch
fileMatchPattern: "**/*.test.ts"
---

# Testing guidance

- Use Vitest with `describe`/`it`.
- Mock network calls with `msw`.
- Aim for meaningful assertions, not just coverage.
- Keep fixtures small and in `__fixtures__/`.
