export const TOOLS = [
  {
    name: "read_file",
    description:
      "Read a UTF-8 text file. The path must be inside one of the directories the server was started with " +
      "(see list_allowed_directories). Paths outside those directories, symlinks that resolve outside them, " +
      "and files larger than 2 MB are rejected with an error. Do not try to work around these limits; " +
      "ask the user to restart the server with an additional directory instead.",
    inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
  },
  {
    name: "list_allowed_directories",
    description: "Return the directories this server is allowed to access. Call this when a path is rejected.",
    inputSchema: { type: "object", properties: {} },
  },
];
