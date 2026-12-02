# AGENTS.md

## Setup
- Install deps: `pnpm install --frozen-lockfile`
- Node version is pinned in `.nvmrc` (20.x). Run `nvm use` first.

## Commands
- Build all packages: `pnpm -r build`
- Unit tests: `pnpm -r test` (Vitest). Run a single package with `pnpm --filter @ledgerly/core test`.
- Lint + typecheck: `pnpm lint && pnpm typecheck`

## Conventions
- TypeScript strict mode everywhere; no `any` without a `// reason:` comment.
- Prefer named exports. One React component per file.
- Keep public API changes in `packages/core/src/index.ts` and add a changeset (`pnpm changeset`).

## Pull requests
- Title format: `[package] short summary`.
- Always run lint and tests before you open a PR.
- Do not edit generated files under `packages/*/dist` or `src/__generated__`.
