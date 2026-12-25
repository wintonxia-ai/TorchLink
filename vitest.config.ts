import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  plugins: [react()],
  define: {
    __TORCHLINK_DATA_MODE__: JSON.stringify('mock'),
    __TORCHLINK_MOCK_ENABLED__: 'true',
  },
  resolve: {
    alias: [
      {
        find: '@torchlink/core-sdk/provider-capability',
        replacement: path.resolve(__dirname, 'packages/core-sdk/src/provider-capability.ts'),
      },
      {
        find: '@torchlink/core-sdk',
        replacement: path.resolve(__dirname, 'packages/core-sdk/src/index.ts'),
      },
      {
        find: '@torchlink/mock-adapter',
        replacement: path.resolve(__dirname, 'packages/mock-adapter/src/index.ts'),
      },
      {
        find: '@torchlink/http-adapter',
        replacement: path.resolve(__dirname, 'packages/http-adapter/src/index.ts'),
      },
      {
        find: '@torchlink/views/styles/torchlink-theme.css',
        replacement: path.resolve(__dirname, 'packages/views/src/styles/torchlink-theme.css'),
      },
      {
        find: '@torchlink/views',
        replacement: path.resolve(__dirname, 'packages/views/src/index.ts'),
      },
      {
        find: '@torchlink/torchling-mount',
        replacement: path.resolve(__dirname, 'packages/torchling-mount/src/index.ts'),
      },
    ],
  },
  test: {
    environment: 'jsdom',
    environmentMatchGlobs: [['tools/**', 'node']],
    setupFiles: ['./vitest.setup.ts'],
    globals: true,
    include: [
      'tests/**/*.test.{ts,tsx}',
      'packages/**/*.test.{ts,tsx}',
      'apps/**/*.test.{ts,tsx}',
      'tools/**/*.test.{ts,tsx}',
    ],
  },
});
