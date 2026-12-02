---
inclusion: fileMatch
fileMatchPattern: "server/**/*.ts"
---
# Tech stack (server)

- Node 20, Fastify 4, Drizzle ORM, Postgres 16.
- Validate requests with TypeBox schemas registered on each route.
- Run `npm run db:migrate` after changing `server/db/schema.ts`.
- You must add an integration test in `server/test/` for any new route.
- Never call external services directly; use the adapters in `server/adapters/`.
