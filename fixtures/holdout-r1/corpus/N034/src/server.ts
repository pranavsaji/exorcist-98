export const tools = [
  {
    name: "read_file",
    description:
      "Read a UTF-8 text file from the project directory. Paths are resolved relative to the project root and may not escape it. Files larger than 1 MB are truncated. This tool is read-only.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path of the file to read." },
      },
      required: ["path"],
    },
  },
];
