import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  plugins: [react()],
  define: {
    __TORCHLINK_DATA_MODE__: JSON.stringify('http'),
    __TORCHLINK_MOCK_ENABLED__: 'false',
  },
  resolve: {
    alias: {
      '@torchlink/views/styles/torchlink-theme.css': path.resolve(
        __dirname,
        '../views/src/styles/torchlink-theme.css',
      ),
      '@torchlink/core-sdk': path.resolve(__dirname, '../core-sdk/src/index.ts'),
      '@torchlink/http-adapter': path.resolve(__dirname, '../http-adapter/src/index.ts'),
      '@torchlink/views': path.resolve(__dirname, '../views/src/index.ts'),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    cssCodeSplit: false,
    lib: {
      entry: path.resolve(__dirname, 'src/entry.ts'),
      formats: ['es'],
      fileName: () => 'index.js',
      cssFileName: 'style',
    },
    rollupOptions: {
      external: (id) =>
        id === 'react' ||
        id.startsWith('react/') ||
        id === 'react-dom' ||
        id.startsWith('react-dom/') ||
        id === '@tanstack/react-query' ||
        id.startsWith('@tanstack/react-query/'),
    },
  },
});
