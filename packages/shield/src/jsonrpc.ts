import { z } from 'zod';

export const JsonRpcMessageSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: z.union([z.string(), z.number()]).optional(),
    method: z.string().optional(),
    params: z.unknown().optional(),
    result: z.unknown().optional(),
    error: z.unknown().optional(),
  })
  .passthrough();

export type JsonRpcMessage = z.infer<typeof JsonRpcMessageSchema>;
export type JsonRpcId = string | number;

export type ParsedLine =
  | { ok: true; value: unknown }
  | { ok: false; error: string };

export function parseLine(line: string): ParsedLine {
  try {
    return { ok: true, value: JSON.parse(line) as unknown };
  } catch {
    return { ok: false, error: 'not valid JSON' };
  }
}

export function errorResponse(id: JsonRpcId | null, code: number, message: string): unknown {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

/** An MCP tool result that tells the agent the call did not happen, in plain words. */
export function toolErrorResult(id: JsonRpcId, text: string): JsonRpcMessage {
  return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text }] } };
}

const MAX_LINE_CHARS = 16 * 1024 * 1024;
/** How much of a dropped line is kept, so its request id can be answered (m20). */
const DROPPED_HEAD_CHARS = 4_096;

/**
 * Splits a byte stream into newline-delimited lines. Chunk boundaries may fall
 * anywhere, including inside a multi-byte character. A line longer than the cap
 * is dropped whole: the rest of it, up to its newline, is skipped too, so no
 * tail of it is ever read as a message of its own. The start of each dropped
 * line is kept for `takeDropped` (to answer its id), and `overflow` is set.
 */
export class LineSplitter {
  private readonly decoder = new TextDecoder('utf-8');
  private buffer = '';
  private skipping = false;
  private dropped: string[] = [];
  public overflow = false;

  constructor(private readonly maxChars: number = MAX_LINE_CHARS) {}

  push(bytes: Uint8Array): string[] {
    this.buffer += this.decoder.decode(bytes, { stream: true });
    return this.drain();
  }

  flush(): string[] {
    this.buffer += this.decoder.decode();
    const lines = this.drain();
    const rest = this.buffer.replace(/\r$/, '');
    this.buffer = '';
    if (this.skipping) { this.skipping = false; return lines; }
    if (rest.length > this.maxChars) this.drop(rest);
    else if (rest.trim().length > 0) lines.push(rest);
    return lines;
  }

  /** The starts of the lines dropped since the last call. */
  takeDropped(): string[] {
    const out = this.dropped;
    this.dropped = [];
    return out;
  }

  private drop(line: string): void {
    this.overflow = true;
    if (this.dropped.length < 64) this.dropped.push(line.slice(0, DROPPED_HEAD_CHARS));
  }

  private drain(): string[] {
    const lines: string[] = [];
    if (this.skipping) {
      const nl = this.buffer.indexOf('\n');
      if (nl === -1) { this.buffer = ''; return lines; }
      this.buffer = this.buffer.slice(nl + 1);
      this.skipping = false;
    }
    let nl = this.buffer.indexOf('\n');
    while (nl !== -1) {
      const line = this.buffer.slice(0, nl).replace(/\r$/, '');
      this.buffer = this.buffer.slice(nl + 1);
      if (line.length > this.maxChars) this.drop(line);
      else if (line.trim().length > 0) lines.push(line);
      nl = this.buffer.indexOf('\n');
    }
    if (this.buffer.length > this.maxChars) {
      this.drop(this.buffer);
      this.buffer = '';
      this.skipping = true;
    }
    return lines;
  }
}
