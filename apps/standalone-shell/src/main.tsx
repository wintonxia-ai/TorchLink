import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { DataAdapter } from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import './styles/standalone-theme.css';
import '@torchlink/views/styles/torchlink-theme.css';
import { StandaloneShellApp } from './App';
import { initTorchlinkThemeFromStorage } from './theme';
import './index.css';

// 启动前尽早应用已保存主题偏好，避免首屏闪烁
initTorchlinkThemeFromStorage();

const queryClient = new QueryClient();

async function createRuntimeAdapter(): Promise<DataAdapter> {
  // 生产构建（--mode production）物理剔除 mock-adapter 依赖，仅保留真实 HttpDataAdapter
  if (__TORCHLINK_DATA_MODE__ === 'http') {
    return new HttpDataAdapter({
      baseUrl: import.meta.env.VITE_BFF_BASE_URL || '/api/v1',
    });
  }
  const { MockDataAdapter } = await import('@torchlink/mock-adapter');
  return new MockDataAdapter('normal_daily');
}

void createRuntimeAdapter().then((adapter) => {
  const rootEl = document.getElementById('root');
  if (!rootEl) return;
  createRoot(rootEl).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <StandaloneShellApp adapter={adapter} />
      </QueryClientProvider>
    </StrictMode>,
  );
});
