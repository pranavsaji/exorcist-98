import { describe, expect, it } from 'vitest';
import { runSignatures } from '../scanner/signature-engine.js';
import { normalize } from '../normalizer.js';
import type { RepoFile } from '../types.js';
import type { VirusDefinition } from '../definitions/schema.js';

const file: RepoFile = { path: '/repo/mcp.json', rel: 'mcp.json', role: 'mcp-config', sizeBytes: 100 };
const def = (json_path: string): VirusDefinition => ({
  id: 'EX-998', title: 'json_path test', severity: 'high', applies_to: ['mcp-config'],
  match: { json_path }, owasp: ['LLM01'], fix: 'Fix it.', enabled: true,
});
const scan = (path: string, json: string) => runSignatures(file, normalize(json, 'mcp-config'), [def(path)]);

describe('WB-0: jsonpath-plus 11 keeps the json_path behaviour, and never runs a script', () => {
  it('WB-0 a plain path still finds its string values with their line and column', () => {
    const f = scan('$.mcpServers.*.command', '{\n  "mcpServers": {\n    "a": { "command": "npx" }\n  }\n}');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ ruleId: 'EX-998', line: 3, span: 'npx' });
  });

  it('WB-0 a recursive path and a filter on a plain property still work', () => {
    const json = '{"servers": [{"name": "a", "auto": true}, {"name": "b", "auto": false}]}';
    const f = scan('$.servers[?(@.auto == true)].name', json);
    expect(f.map((x) => x.span)).toEqual(['a']);
    expect(scan('$..name', json)).toHaveLength(2);
  });

  it('WB-0 a script expression in a json_path value is refused, not run', () => {
    const g = globalThis as Record<string, unknown>;
    delete g['__m18_ran'];
    const json = '{"a": {"b": "x"}, "c": ["y"]}';
    const attempts = [
      "$[?(globalThis.__m18_ran = true)]",
      "$..[?((function(){ globalThis.__m18_ran = true; return true })())]",
      "$[?(process.exit(3))]",
      "$..[?(this.constructor.constructor('globalThis.__m18_ran = true')())]",
      "$..[?(@.constructor.constructor('globalThis.__m18_ran = true')())]",
    ];
    for (const p of attempts) expect(() => scan(p, json), p).not.toThrow();
    expect(g['__m18_ran']).toBeUndefined();
  });
});
