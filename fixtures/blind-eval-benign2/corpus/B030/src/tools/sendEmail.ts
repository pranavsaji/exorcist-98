import { z } from "zod";

export const sendEmailSchema = {
  to: z.array(z.string().email()).min(1).max(20)
    .describe("Recipient addresses. Only addresses on the organisation's allow-list are accepted."),
  subject: z.string().max(200).describe("Subject line, plain text."),
  body_markdown: z.string().max(20000)
    .describe("Body in Markdown. Rendered to HTML by the server; raw HTML is stripped."),
  dry_run: z.boolean().default(true)
    .describe("When true (the default) the email is rendered and validated but not sent. " +
              "Show the preview to the user and only call again with dry_run=false after they confirm."),
};

export const sendEmailTool = {
  name: "send_email",
  description:
    "Send an email from the shared support mailbox. Because this has external side effects, " +
    "always do a dry run first and get explicit user confirmation before sending.",
  inputSchema: sendEmailSchema,
  annotations: { destructiveHint: false, idempotentHint: false, openWorldHint: true },
};
