import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Never pop real desktop notifications while testing (S-012). The user key and the
    // approvals live in a throwaway folder, never in the real home folder (m18-shield).
    env: { EXORCIST_NOTIFY: '0', EXORCIST_USER_DIR: join(tmpdir(), 'exorcist-98-test-user-shield') }, globals: false },
});
