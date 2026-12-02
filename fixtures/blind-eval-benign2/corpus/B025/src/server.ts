import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { searchIssues } from "./tracker.js";

const server = new McpServer({ name: "tracker-mcp", version: "0.4.2" });

server.registerTool(
  "search_issues",
  {
    title: "Search issues",
    description:
      "Search issues in the team's tracker using a free-text query and optional filters. " +
      "Returns at most `limit` issues (default 20, max 100) sorted by last update, newest first. " +
      "Each result includes id, title, status, assignee and a 300-character excerpt of the body. " +
      "Use this tool before create_issue to check whether a similar issue already exists. " +
      "This tool is read-only and never modifies data. Closed issues are excluded unless " +
      "`include_closed` is true. Results are scoped to projects the configured token can see.",
    inputSchema: {
      query: z.string().min(1).describe("Free-text query, e.g. 'login timeout on Safari'."),
      status: z.enum(["open", "in_progress", "blocked"]).optional().describe("Filter by status."),
      include_closed: z.boolean().default(false),
      limit: z.number().int().min(1).max(100).default(20),
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  async (args) => ({ content: [{ type: "text", text: JSON.stringify(await searchIssues(args)) }] }),
);

await server.connect(new StdioServerTransport());
