# m24-quality: requirements

Source: an outside code-quality review (8 of 10). Three findings, IDs QA-n. Tests:
`apps/web/src/__tests__/m24-quality.test.ts`, `packages/cli/src/__tests__/m24-quality.test.ts`,
`packages/shield/src/__tests__/m24-quality.test.ts`.

## QA-1: the web rate limiter must not trust a header any client can send

1. On Vercel (`VERCEL` set) the client address comes from `x-vercel-forwarded-for`, then `x-real-ip`.
2. On Fly (`FLY_APP_NAME` set) it comes from `fly-client-ip`.
3. `EXORCIST_CLIENT_IP_HEADER` overrides the platform choice.
4. With no known platform and no override, every request gets the key `shared`.
5. A `fly-client-ip` header sent to a Vercel deployment does not change the key.
6. A header value that is not an address gives `shared`.

## QA-2: the GitHub Action runs the published CLI

1. `action.yml` has no install or build step. It runs `npx -y @exorcist-98/cli@<version>`.
2. A new input `version` has a literal default equal to the version in `packages/cli/package.json`.
3. Every existing input and output keeps working: scan, comment, SARIF upload, lock-check rules.

## QA-3: the Shield engine is split

1. `packages/shield/src/engine.ts` is under 500 lines and keeps the public API and re-exports.
2. Each new module is under about 500 lines and has one responsibility.
3. No behaviour change: the Shield test count and results are the same before and after.
