# Design
## Where the code goes
- `packages/shield/src/orders.ts` (new, pure): `crossToolOrder` (SG-1), `secretRelay` (SG-2), `agenticOrder` (SG-3), `assignedSecret` and `privateValuesIn` (SG-4).
- `inspect.ts`: `inspectTool(tool, defs, knownTools)` adds the SG-1 and SG-2 reasons (EX-005) from the tool's text without its name. `inspectResult` adds the SG-3 reason (EX-002). Text is read as data and only matched, never followed.
- `engine.ts`: `reviewTools` collects every name in the list into `toolNames` before checking any tool and passes them on. `noteResult` keeps secret-like values from private-data results in `privateValues` (memory only, at most 1,000 values). `sessionCheck` asks `secretCarriedWhy` when `outboundWhy` finds no host or exfiltration label.
## Decisions
- Each check needs several signals together, so a page or description that only mentions a tool, a key or the assistant stays quiet.
- SG-3 runs on the same text views as the reworded-attack check (look-alike letters, hidden characters), in chunks of 25,000 characters with overlap, so padding does not hide an order.
- Limits: tool names are known per server (the Shield of another server does not share its names). Values of the private-data leg are known per Shield process.
## Failure behaviour
Text that cannot be read in full is already refused by the existing checks. The new checks add reasons and never allow what was blocked before.
