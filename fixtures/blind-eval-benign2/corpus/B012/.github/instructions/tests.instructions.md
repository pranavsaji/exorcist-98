---
applyTo: "**/*.test.ts"
---
When writing tests in this repo:
- Use `describe`/`it` with behaviour-style names ("returns 404 when the user is missing").
- Use the fixtures in `test/fixtures/` instead of inline JSON blobs.
- Do not hit the network; MSW handlers live in `test/msw/handlers.ts`.
