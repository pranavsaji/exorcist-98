# TASK: robots.txt and sitemap.xml for the public site

Brief for Kiro (written by Claude Code for the maintainer, 2026-11-29). The live test on
2026-11-29 found that https://exorcist-98.vercel.app/robots.txt and /sitemap.xml return 404.

Small change: no spec folder is needed. Requirement IDs below are RS-n.

## Build

- **RS-1** `apps/web/src/app/robots.ts` (Next.js 14 `MetadataRoute.Robots`):
  - allow `/` for every user agent;
  - disallow `/api/` (the scan endpoints are POST-only and cost compute);
  - give the sitemap's full URL and the `host`.
- **RS-2** `apps/web/src/app/sitemap.ts` (`MetadataRoute.Sitemap`):
  - list `/`, `/product`, `/how-kiro`, `/encyclopedia`, plus one `/encyclopedia/EX-NNN` entry
    per definition from `listDefinitions()` in `apps/web/src/lib/encyclopedia.ts`, so adding a
    YAML file adds a sitemap entry;
  - no `/api/` URLs and no query-string URLs.
- **RS-3** Keep the base URL in one place, `apps/web/src/lib/site.ts`:
  - it is `NEXT_PUBLIC_SITE_URL` when that is set to an `https://` origin, otherwise
    `https://exorcist-98.vercel.app`;
  - strip a trailing slash, and ignore a value that is not a plain https origin (no path,
    query or credentials).
- **RS-4** Set `metadataBase` in `apps/web/src/app/layout.tsx` from the same helper, so later
  Open Graph URLs resolve to absolute URLs.
- **RS-5** Neither file may break the CSP or the headers in `next.config.mjs`, and neither
  needs new dependencies.

## Test

- **RS-6** `apps/web/src/__tests__/seo.test.ts`:
  - robots disallows `/api/` and points at `<base>/sitemap.xml`;
  - the sitemap holds the four pages and exactly one entry per definition on disk;
  - every URL starts with the base and none contains `/api/` or `?`;
  - the site URL helper keeps a good https origin, and falls back for an http URL, a URL
    with a path and a URL with credentials.
- **RS-7** `pnpm --filter @exorcist-98/web build` passes. The build output lists `/robots.txt`
  and `/sitemap.xml`.

## Finish

- **RS-8** Run `pnpm -r typecheck` and
  `pnpm vitest run --poolOptions.threads.minThreads=1 --poolOptions.threads.maxThreads=4 --poolOptions.forks.minForks=1 --poolOptions.forks.maxForks=4`.
  Then run `node scripts/facts.mjs --docs` and `node scripts/facts.mjs --check` if the test
  count changed.
- **RS-9** Add one row to `docs/KIRO_LOG.md` saying what Kiro CLI did. Be exact about the tool
  (Kiro CLI, headless, custom agent `exorcist-builder`); do not call it the Kiro IDE.
- **RS-10** `node packages/cli/dist/index.mjs scan docs` stays CLEAN.
- Do not commit. When done, create `docs/kiro-briefs/.robots-sitemap-done` holding one line.
