#!/usr/bin/env node
// Reads Kiro stream-json on stdin and prints one short line per tool call: "tool: <name> <target>".
// Lines that are not JSON, and JSON that is not a tool call, are skipped. Nothing else is printed.
import { createInterface } from 'node:readline';

const TARGET_KEYS = ['path', 'file_path', 'filePath', 'file', 'target', 'folder'];
const NAME_KEYS = ['toolName', 'tool_name', 'name'];
const MAX = 120;

const clean = (s) => String(s).replace(/[^\x20-\x7e]/g, '?').slice(0, MAX);

function targetOf(input) {
  if (!input || typeof input !== 'object') return '';
  for (const k of TARGET_KEYS) if (typeof input[k] === 'string') return input[k];
  for (const v of Object.values(input)) {
    if (Array.isArray(v) && v[0] && typeof v[0] === 'object') {
      const t = targetOf(v[0]);
      if (t) return t;
    }
  }
  return '';
}

/** Returns {name, target} for an object that looks like a tool call, else null. */
export function toolCall(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const type = typeof obj.type === 'string' ? obj.type : '';
  if (/tool/i.test(type) && !/result/i.test(type)) {
    for (const k of NAME_KEYS) {
      if (typeof obj[k] === 'string') return { name: obj[k], target: targetOf(obj.input ?? obj.arguments ?? obj.params) };
    }
  }
  for (const v of Object.values(obj)) {
    const found = Array.isArray(v) ? v.map(toolCall).find(Boolean) : toolCall(v);
    if (found) return found;
  }
  return null;
}

const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  let obj;
  try { obj = JSON.parse(line); } catch { return; }
  const c = toolCall(obj);
  if (c) console.log(`tool: ${clean(c.name)}${c.target ? ` ${clean(c.target)}` : ''}`);
});
