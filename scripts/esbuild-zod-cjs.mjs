// An esbuild plugin for the CLI and MCP server bundles: take zod's CommonJS build.
//
// zod 4's ES-module build, once bundled next to the MCP SDK, can be used by the SDK before
// esbuild has run zod's lazy initialiser: the bundle then dies at start-up with
// "Class2 is not a constructor". zod's CommonJS build is loaded on the first require, in order.
import { createRequire } from 'node:module';
import { join } from 'node:path';

export function zodAsCommonJs() {
  return {
    name: 'zod-as-commonjs',
    setup(b) {
      b.onResolve({ filter: /^zod(\/.*)?$/ }, (a) => ({ path: createRequire(join(a.resolveDir, 'x.js')).resolve(a.path) }));
    },
  };
}
