import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    setupFiles: ['src/spidergram/testSetup.ts'],
    include: ['src/spidergram/**/*.test.ts'],
  },
});
