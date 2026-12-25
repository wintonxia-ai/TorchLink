import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  GATEWAY_FORBIDDEN_FALLBACK_MESSAGE,
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';

async function buildSeedPayload() {
  const mock = new MockDataAdapter('normal_daily');
  const session = await mock.getSessionMe();
  const health = await mock.getControlPlaneHealth();
  const syncHealth = await mock.getMailboxSyncHealth(session.mailboxId);
  const threads = await mock.listMailThreads();
  const drafts = await mock.listDrafts();
  const bots = await mock.listBots();
  const templates = await mock.listMailTemplates();
  return { session, health, syncHealth, threads, drafts, bots, templates };
}

describe('V2.12 嵌入态单子接口 403 防整页降级（WAF HTML 403 / 局部 403 保留写信与收件箱）', () => {
  it('POST /api/v1/mail/drafts 返回上游 WAF 非 JSON text/html 403 时，绝不触发整页无权限锁死，保留草稿表单与收件箱并展示局部中文提示', async () => {
    const user = userEvent.setup();
    const seed = await buildSeedPayload();
    let draftPostCalls = 0;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(JSON.stringify({ ...seed.session, csrfToken: 'csrf_v212_01' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/health/control-plane') && method === 'GET') {
        return new Response(JSON.stringify(seed.health), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/sync-health') && method === 'GET') {
        return new Response(JSON.stringify(seed.syncHealth), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/mail/threads') && method === 'GET') {
        return new Response(JSON.stringify(seed.threads), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts') && method === 'GET') {
        return new Response(JSON.stringify(seed.drafts), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts') && method === 'POST') {
        draftPostCalls += 1;
        return new Response(
          '<!doctype html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden - Blocked by Upstream WAF</h1></body></html>',
          {
            status: 403,
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
          },
        );
      }
      if (url.endsWith('/mail/actions/pre-send-check') && method === 'POST') {
        return new Response(
          JSON.stringify({
            canSendImmediately: true,
            isCrossVendorRfq: false,
            isolatedPreviews: [],
          }),
          {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          },
        );
      }
      if (url.endsWith('/bots') && method === 'GET') {
        return new Response(JSON.stringify(seed.bots), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/templates') && method === 'GET') {
        return new Response(JSON.stringify(seed.templates), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    // 1. Inbox loads cleanly inside embedded workspace
    await screen.findByTestId('torchling-embedded-workspace-bar');
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });

    // 2. Open compose dialog and fill draft fields
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');
    const toInput = within(dialog).getByLabelText(/收件人/) as HTMLInputElement;
    const subjectInput = within(dialog).getByLabelText('主题') as HTMLInputElement;
    const bodyInput = within(dialog).getByLabelText('正文') as HTMLTextAreaElement;

    await user.type(toInput, 'sales@starlight.example');
    await user.type(subjectInput, 'V2.12 草稿防丢验证');
    await user.type(bodyInput, '请查收最新参数，若 WAF 拦截 403 不可清空本页。');

    // 3. Click "存草稿" -> hits WAF text/html 403
    await user.click(within(dialog).getByRole('button', { name: '存草稿' }));

    await waitFor(() => {
      expect(draftPostCalls).toBeGreaterThanOrEqual(1);
    });

    // 4. Local friendly gateway error appears inside ComposeDialog; draft inputs & inbox are preserved!
    expect(
      await within(dialog).findByText(new RegExp(GATEWAY_FORBIDDEN_FALLBACK_MESSAGE)),
    ).toBeInTheDocument();
    expect(toInput.value).toBe('sales@starlight.example');
    expect(subjectInput.value).toBe('V2.12 草稿防丢验证');
    expect(bodyInput.value).toBe('请查收最新参数，若 WAF 拦截 403 不可清空本页。');

    // 5. Page NEVER degraded to full-page forbidden lockout!
    expect(screen.queryByText(/暂无访问权限/)).not.toBeInTheDocument();
    expect(screen.queryByText(/权限隔离提示/)).not.toBeInTheDocument();
    expect(screen.getByTestId('torchling-embedded-workspace-bar')).toBeInTheDocument();
  });

  it('单次操作 JSON 403（如 pre-send-check 或 sync-health 刷新被网关 HTML 403 拦截）均不触发整页无权限降级', async () => {
    const user = userEvent.setup();
    const seed = await buildSeedPayload();
    let syncCalls = 0;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(JSON.stringify({ ...seed.session, csrfToken: 'csrf_v212_02' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/health/control-plane') && method === 'GET') {
        return new Response(JSON.stringify(seed.health), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/sync-health') && method === 'GET') {
        syncCalls += 1;
        if (syncCalls === 1) {
          return new Response(JSON.stringify(seed.syncHealth), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        // Subsequent refresh intercepted by WAF HTML 403
        return new Response('<html><body>403 WAF</body></html>', {
          status: 403,
          headers: { 'Content-Type': 'text/html' },
        });
      }
      if (url.includes('/mail/threads') && method === 'GET') {
        return new Response(JSON.stringify(seed.threads), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts') && method === 'GET') {
        return new Response(JSON.stringify(seed.drafts), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/bots') && method === 'GET') {
        return new Response(JSON.stringify(seed.bots), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/templates') && method === 'GET') {
        return new Response(JSON.stringify(seed.templates), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/actions/pre-send-check') && method === 'POST') {
        return new Response(
          JSON.stringify({
            code: '403_FORBIDDEN',
            message: '当前角色无此单次发信操作权限',
          }),
          {
            status: 403,
            headers: { 'Content-Type': 'application/json' },
          },
        );
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    await screen.findByTestId('torchling-embedded-workspace-bar');
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });

    // Open compose and trigger pre-send-check JSON 403
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/收件人/), 'sales@starlight.example');

    expect(await within(dialog).findByText('当前角色无此单次发信操作权限')).toBeInTheDocument();
    expect(screen.queryByText(/暂无访问权限/)).not.toBeInTheDocument();
    expect(screen.getByTestId('torchling-embedded-workspace-bar')).toBeInTheDocument();

    // Unit-check the scoping predicate directly across all 403 shapes
    const wafDraftErr = new TorchLinkHttpError('403_FORBIDDEN', GATEWAY_FORBIDDEN_FALLBACK_MESSAGE, 403, {
      path: '/mail/drafts',
      method: 'POST',
      contentType: 'text/html',
      isStructuredJson: false,
      isGatewayBlock: true,
      isHtmlResponse: true,
    });
    expect(shouldTriggerWorkspaceForbiddenLockout(wafDraftErr, { source: 'sub_api' })).toBe(false);

    const localWriteErr = new TorchLinkHttpError('403_FORBIDDEN', '单次写操作无权', 403, {
      path: '/mail/actions/pre-send-check',
      method: 'POST',
      contentType: 'application/json',
      isStructuredJson: true,
      isGatewayBlock: false,
      serverCode: '403_FORBIDDEN',
    });
    expect(shouldTriggerWorkspaceForbiddenLockout(localWriteErr, { source: 'sub_api' })).toBe(false);

    const workspaceRevokedErr = new TorchLinkHttpError('403_FORBIDDEN', '主体已停用', 403, {
      path: '/health/control-plane',
      method: 'GET',
      contentType: 'application/json',
      isStructuredJson: true,
      isGatewayBlock: false,
      serverCode: '403_FORBIDDEN',
      reason: 'principal_disabled',
    });
    expect(shouldTriggerWorkspaceForbiddenLockout(workspaceRevokedErr, { source: 'sub_api' })).toBe(true);
  });

  it('[P2-2] 非 JSON text/plain 或空响应体 403 统一返回 GATEWAY_FORBIDDEN_FALLBACK_MESSAGE 且不触发整页无权限锁死', async () => {
    const plainTextAdapter = new HttpDataAdapter({
      baseUrl: '/api/v1/torchlink',
      fetchImpl: vi.fn(
        async () =>
          new Response('403 Forbidden by gateway', {
            status: 403,
            headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          }),
      ),
    });

    let caughtPlain: unknown;
    try {
      await plainTextAdapter.saveDraft({
        id: 'draft_plain_403',
        mode: 'new',
        senderMode: 'human',
        to: 'sales@starlight.example',
        subject: '测试',
        body: '正文',
        attachments: [],
      });
    } catch (err) {
      caughtPlain = err;
    }
    expect(caughtPlain).toBeInstanceOf(TorchLinkHttpError);
    expect((caughtPlain as TorchLinkHttpError).code).toBe('403_FORBIDDEN');
    expect((caughtPlain as TorchLinkHttpError).message).toBe(GATEWAY_FORBIDDEN_FALLBACK_MESSAGE);
    expect(shouldTriggerWorkspaceForbiddenLockout(caughtPlain, { source: 'sub_api' })).toBe(false);

    const emptyBodyAdapter = new HttpDataAdapter({
      baseUrl: '/api/v1/torchlink',
      fetchImpl: vi.fn(async () => new Response('', { status: 403 })),
    });
    await expect(emptyBodyAdapter.listBots()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      message: GATEWAY_FORBIDDEN_FALLBACK_MESSAGE,
    });
  });

  it('防回归：当会话接口 GET /session/me 本身返回 403 时，嵌入态仍正确展示整页无权限态', async () => {
    const mockFetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          code: '403_FORBIDDEN',
          reason: 'workspace_forbidden',
          message: '当前空间未开通邮箱访问权限',
        }),
        {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        },
      );
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    expect(await screen.findByText('暂无访问权限（403）')).toBeInTheDocument();
    expect(screen.getByText('当前空间未开通邮箱访问权限')).toBeInTheDocument();
    expect(screen.queryByTestId('torchling-embedded-workspace-bar')).not.toBeInTheDocument();
  });
});
