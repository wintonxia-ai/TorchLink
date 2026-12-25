import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import {
  HttpDataAdapter,
  isAuthSessionController,
  TORCHLINK_STANDALONE_CLIENT_HEADER,
} from '@torchlink/http-adapter';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('独立版 HTTP 模式登录/登出闭环与内存态 CSRF 透传', () => {
  it('isAuthSessionController 仅对实现认证控制器的适配器返回 true，向后兼容 MockDataAdapter', () => {
    const httpAdapter = new HttpDataAdapter({ fetchImpl: vi.fn() });
    const mockAdapter = new MockDataAdapter('normal_daily');

    expect(isAuthSessionController(httpAdapter)).toBe(true);
    expect(isAuthSessionController(mockAdapter)).toBe(false);
  });

  it('HttpDataAdapter.login() 仅在内存缓存 csrfToken 并在后续写请求透传，logout() 清空且零 Storage/Cookie 写入', async () => {
    const getItemSpy = vi.spyOn(Storage.prototype, 'getItem');
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    const mockSource = new MockDataAdapter('normal_daily');
    const sessionUser = await mockSource.getSessionMe();
    const threads = await mockSource.listMailThreads();
    const issuedCsrfToken = 'csrf-memory-only-token-9f8e7d6c';

    const recordedCalls: Array<{
      url: string;
      method: string;
      credentials?: RequestCredentials;
      headers: Record<string, string>;
      body?: string;
    }> = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = { ...((init?.headers as Record<string, string> | undefined) ?? {}) };
      recordedCalls.push({
        url,
        method,
        credentials: init?.credentials,
        headers,
        body: typeof init?.body === 'string' ? init.body : undefined,
      });

      if (url.endsWith('/auth/login') && method === 'POST') {
        return new Response(
          JSON.stringify({
            authenticated: true,
            csrfToken: issuedCsrfToken,
            user: sessionUser,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/auth/logout') && method === 'POST') {
        return new Response(JSON.stringify({ authenticated: false, message: '已安全退出登录' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(JSON.stringify(sessionUser), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/threads') && method === 'PATCH') {
        return new Response(JSON.stringify(threads), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts') && method === 'POST') {
        return new Response(
          JSON.stringify({
            id: 'drf_1',
            mode: 'new',
            senderMode: 'human',
            to: 'sales@starlight.example',
            subject: '测试草稿',
            body: '正文',
            attachments: [],
            updatedAt: '2026-12-23 10:00',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/mail/drafts/') && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });

    // 1. login() 成功返回 SessionUser，并仅在私有内存字段保存 csrfToken
    const loggedInUser = await adapter.login({ username: 'buyer_u1', password: 'pw-value-1' });
    expect(loggedInUser.userId).toBe(sessionUser.userId);
    expect(JSON.stringify(adapter)).not.toContain(issuedCsrfToken);
    expect(document.cookie).not.toContain(issuedCsrfToken);

    const loginCall = recordedCalls[0];
    expect(loginCall.url).toBe('/api/v1/auth/login');
    expect(loginCall.method).toBe('POST');
    expect(loginCall.credentials).toBe('include');
    expect(loginCall.headers['Content-Type']).toBe('application/json');
    expect(loginCall.headers['X-TorchLink-Client']).toBe(TORCHLINK_STANDALONE_CLIENT_HEADER);
    expect(loginCall.headers['X-CSRF-Token']).toBeUndefined();

    // 2. GET 请求携带客户端头，不携带 X-CSRF-Token 与 Content-Type
    await adapter.getSessionMe();
    const getCall = recordedCalls[1];
    expect(getCall.method).toBe('GET');
    expect(getCall.headers['X-TorchLink-Client']).toBe(TORCHLINK_STANDALONE_CLIENT_HEADER);
    expect(getCall.headers['X-CSRF-Token']).toBeUndefined();
    expect(getCall.headers['Content-Type']).toBeUndefined();

    // 3. 后续写请求（PATCH / POST / DELETE）均透传内存态 X-CSRF-Token + X-TorchLink-Client
    await adapter.updateMailThreads(['t1'], { unread: false });
    await adapter.saveDraft({
      id: 'drf_1',
      mode: 'new',
      senderMode: 'human',
      to: 'sales@starlight.example',
      subject: '测试草稿',
      body: '正文',
      attachments: [],
    });
    await adapter.deleteDraft('drf_1');

    for (const writeCall of recordedCalls.slice(2, 5)) {
      expect(writeCall.credentials).toBe('include');
      expect(writeCall.headers['X-TorchLink-Client']).toBe(TORCHLINK_STANDALONE_CLIENT_HEADER);
      expect(writeCall.headers['X-CSRF-Token']).toBe(issuedCsrfToken);
    }

    // 4. logout() 携带当前内存态 X-CSRF-Token 并在 finally 清空
    await adapter.logout();
    const logoutCall = recordedCalls[5];
    expect(logoutCall.url).toBe('/api/v1/auth/logout');
    expect(logoutCall.method).toBe('POST');
    expect(logoutCall.credentials).toBe('include');
    expect(logoutCall.headers['X-TorchLink-Client']).toBe(TORCHLINK_STANDALONE_CLIENT_HEADER);
    expect(logoutCall.headers['X-CSRF-Token']).toBe(issuedCsrfToken);

    // 5. logout() 之后的写请求不再携带已清空的 X-CSRF-Token
    await adapter.deleteDraft('drf_2');
    const postLogoutWriteCall = recordedCalls[6];
    expect(postLogoutWriteCall.headers['X-TorchLink-Client']).toBe(
      TORCHLINK_STANDALONE_CLIENT_HEADER,
    );
    expect(postLogoutWriteCall.headers['X-CSRF-Token']).toBeUndefined();

    // 6. 即使 logout() 远端报错，finally 仍必须清空内存态 csrfToken
    await adapter.login({ username: 'buyer_u1', password: 'pw-value-1' });
    mockFetch.mockImplementationOnce(
      async () => new Response(JSON.stringify({ message: '服务暂不可用' }), { status: 500 }),
    );
    await expect(adapter.logout()).rejects.toThrow(/服务暂不可用/);

    await adapter.deleteDraft('drf_3');
    const afterFailedLogoutWrite = recordedCalls[recordedCalls.length - 1];
    expect(afterFailedLogoutWrite.headers['X-CSRF-Token']).toBeUndefined();

    // 7. 严格零 localStorage / sessionStorage 读写
    expect(getItemSpy).not.toHaveBeenCalled();
    expect(setItemSpy).not.toHaveBeenCalled();

    getItemSpy.mockRestore();
    setItemSpy.mockRestore();
  });

  it('StandaloneShellApp 401 渲染登录表单，错误凭据展示提示，正确凭据自动进入工作区，退出登录返回登录表单且零 Storage 写入', async () => {
    const getItemSpy = vi.spyOn(Storage.prototype, 'getItem');
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    const user = userEvent.setup();
    const mockSource = new MockDataAdapter('normal_daily');

    let authenticated = false;
    let logoutCsrfSeen: string | undefined;
    let logoutClientSeen: string | undefined;
    let releaseSlowLogin: (() => void) | null = null;
    let loginAttemptCount = 0;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = (init?.headers as Record<string, string> | undefined) ?? {};

      if (url.endsWith('/auth/login') && method === 'POST') {
        loginAttemptCount += 1;
        const parsed = JSON.parse(String(init?.body ?? '{}')) as {
          username?: string;
          password?: string;
        };
        if (parsed.username !== 'alice.ops' || parsed.password !== 'Correct#Pass1') {
          return new Response(
            JSON.stringify({ code: '401_UNAUTHENTICATED', message: '用户名或密码错误' }),
            { status: 401, headers: { 'Content-Type': 'application/json' } },
          );
        }
        // 等待测试断言提交按钮禁用态后再放行
        await new Promise<void>((resolve) => {
          releaseSlowLogin = resolve;
        });
        authenticated = true;
        return new Response(
          JSON.stringify({
            authenticated: true,
            csrfToken: 'csrf-ui-session-token-01',
            user: await mockSource.getSessionMe(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (url.endsWith('/auth/logout') && method === 'POST') {
        logoutCsrfSeen = headers['X-CSRF-Token'];
        logoutClientSeen = headers['X-TorchLink-Client'];
        authenticated = false;
        return new Response(JSON.stringify({ authenticated: false, message: '已安全退出登录' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (!authenticated) {
        return new Response(
          JSON.stringify({
            code: '401_UNAUTHENTICATED',
            message: '未登录或 HttpOnly 会话 Cookie 缺失，请先登录',
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }

      let body: unknown = {};
      if (url.endsWith('/session/me')) body = await mockSource.getSessionMe();
      else if (url.endsWith('/health/control-plane'))
        body = await mockSource.getControlPlaneHealth();
      else if (url.includes('/sync-health'))
        body = await mockSource.getMailboxSyncHealth('mbx_procurement');
      else if (url.includes('/mail/threads')) body = await mockSource.listMailThreads();
      else if (url.includes('/mail/drafts')) body = await mockSource.listDrafts();
      else if (url.endsWith('/bots')) body = await mockSource.listBots();

      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const httpAdapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });
    render(<StandaloneShellApp adapter={httpAdapter} />);

    // 1. 收到 401_UNAUTHENTICATED 后渲染干净登录表单（输入框默认为空、无硬编码凭据）
    expect(
      await screen.findByRole('heading', { name: '登录 TorchLink 炬联工作区' }),
    ).toBeInTheDocument();
    const usernameInput = screen.getByLabelText('用户名') as HTMLInputElement;
    const passwordInput = screen.getByLabelText('密码') as HTMLInputElement;
    expect(usernameInput.value).toBe('');
    expect(passwordInput.value).toBe('');
    expect(passwordInput.type).toBe('password');
    expect(passwordInput.autocomplete).toBe('current-password');

    // 2. 提交错误凭据 -> 原样展示后端错误文案
    await user.type(usernameInput, 'alice.ops');
    await user.type(passwordInput, 'WrongPass');
    await user.click(screen.getByRole('button', { name: '登录' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('用户名或密码错误');

    // 3. 提交正确凭据 -> 提交中禁用按钮防重，成功后自动进入工作区
    await user.clear(passwordInput);
    await user.type(passwordInput, 'Correct#Pass1');
    const submitPromise = user.click(screen.getByRole('button', { name: '登录' }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: '登录中...' })).toBeDisabled();
    });
    expect(loginAttemptCount).toBe(2);

    releaseSlowLogin?.();
    await submitPromise;

    await waitFor(() => {
      expect(screen.getByText('TorchLink 炬联')).toBeInTheDocument();
    });
    expect(
      screen.queryByRole('heading', { name: '登录 TorchLink 炬联工作区' }),
    ).not.toBeInTheDocument();

    // 4. 右上角账号弹出菜单点击“退出登录” -> 携带 CSRF 调 logout 并回到登录表单
    await user.click(screen.getByRole('button', { name: '当前账号菜单' }));
    await user.click(await screen.findByRole('button', { name: '退出登录' }));

    expect(
      await screen.findByRole('heading', { name: '登录 TorchLink 炬联工作区' }),
    ).toBeInTheDocument();
    expect(logoutCsrfSeen).toBe('csrf-ui-session-token-01');
    expect(logoutClientSeen).toBe(TORCHLINK_STANDALONE_CLIENT_HEADER);

    // 5. 严格零 localStorage / sessionStorage 写入
    expect(getItemSpy).not.toHaveBeenCalled();
    expect(setItemSpy).not.toHaveBeenCalled();

    getItemSpy.mockRestore();
    setItemSpy.mockRestore();
  });

  it('StandaloneShellApp 遇到 403_FORBIDDEN 时保留隔离提示并提供“退出当前账号”切换入口', async () => {
    const user = userEvent.setup();
    let logoutCalled = false;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/auth/logout') && method === 'POST') {
        logoutCalled = true;
        return new Response(JSON.stringify({ authenticated: false }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          code: '403_FORBIDDEN',
          message: '当前账号无权访问目标项目隔离区',
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const httpAdapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });
    render(<StandaloneShellApp adapter={httpAdapter} />);

    expect(await screen.findByText('权限隔离提示（403）')).toBeInTheDocument();
    expect(screen.getByText('当前账号无权访问目标项目隔离区')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '重试连接' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '退出当前账号' }));

    expect(logoutCalled).toBe(true);
    expect(
      await screen.findByRole('heading', { name: '登录 TorchLink 炬联工作区' }),
    ).toBeInTheDocument();
  });

  it('MockDataAdapter 模式下右上角账号弹出菜单不显示“退出登录”按钮', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    await user.click(await screen.findByRole('button', { name: '当前账号菜单' }));
    expect(screen.queryByRole('button', { name: '退出登录' })).not.toBeInTheDocument();
  });
});
