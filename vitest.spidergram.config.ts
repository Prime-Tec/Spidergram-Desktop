import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { tsconfigPaths: true },
  test: {
    environment: 'node',
    setupFiles: ['src/spidergram/testSetup.ts'],
    testTimeout: 60_000,
    include: ['src/spidergram/**/*.test.ts'],
  },
});
