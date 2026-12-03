import { configDefaults, defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

export default defineConfig({
  esbuild: { jsx: 'automatic' },
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  // No registry lookups for the exorcism patch's EX-010 pins in tests.
  // FLY_APP_NAME: the existing route tests send `fly-client-ip` to tell visitors apart, so they run as on Fly (m24 QA-1).
  test: { exclude: [...configDefaults.exclude, '**/.next/**'], globals: false, environment: 'node', env: { EXORCIST_OFFLINE: '1', FLY_APP_NAME: 'exorcist-test' } },
});
