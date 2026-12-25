/// <reference types="vite/client" />
declare const __TORCHLINK_DATA_MODE__: 'mock' | 'http';
declare const __TORCHLINK_MOCK_ENABLED__: boolean;

interface ImportMetaEnv {
  readonly VITE_BFF_BASE_URL?: string;
  readonly VITE_TORCHLINK_GITHUB_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
