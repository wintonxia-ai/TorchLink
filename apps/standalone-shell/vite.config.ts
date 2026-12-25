import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig(({ mode }) => {
  const isProdHttp = mode === 'production';
  return {
    plugins: [react()],
    define: {
      __TORCHLINK_DATA_MODE__: JSON.stringify(isProdHttp ? 'http' : 'mock'),
      __TORCHLINK_MOCK_ENABLED__: isProdHttp ? 'false' : 'true',
    },
    resolve: {
      alias: {
        '@torchlink/views/styles/torchlink-theme.css': path.resolve(
          __dirname,
          '../../packages/views/src/styles/torchlink-theme.css',
        ),
        '@torchlink/core-sdk': path.resolve(__dirname, '../../packages/core-sdk/src/index.ts'),
        '@torchlink/mock-adapter': path.resolve(__dirname, '../../packages/mock-adapter/src/index.ts'),
        '@torchlink/http-adapter': path.resolve(__dirname, '../../packages/http-adapter/src/index.ts'),
        '@torchlink/views': path.resolve(__dirname, '../../packages/views/src/index.ts'),
        '@torchlink/torchling-mount': path.resolve(
          __dirname,
          '../../packages/torchling-mount/src/index.ts',
        ),
      },
    },
    server: {
      port: 5173,
      strictPort: false,
    },
  };
});
