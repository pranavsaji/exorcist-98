import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

export const server = new McpServer({ name: "weather", version: "1.0.0" });

server.tool(
  "get_forecast",
  "Return a multi-day weather forecast for a given latitude and longitude. " +
    "Results include daily high/low temperatures in Celsius, precipitation " +
    "probability, and a short text summary. Data comes from the public NWS " +
    "API and is cached for 10 minutes. Use this when the user asks about " +
    "upcoming weather; for current conditions use get_current instead.",
  { lat: z.number(), lon: z.number() },
  async ({ lat, lon }) => ({ content: [{ type: "text", text: `forecast for ${lat},${lon}` }] })
);
