---
mode: agent
description: Scaffold a new REST endpoint
---
Create a new endpoint named ${input:name}.
1. Add the route in `src/routes/${input:name}.ts`.
2. Add a zod schema in `src/schemas/`.
3. Add tests next to the route.
4. Update `docs/api.md`.
