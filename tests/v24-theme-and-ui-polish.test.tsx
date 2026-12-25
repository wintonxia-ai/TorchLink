import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';
import {
  initTorchlinkThemeFromStorage,
  UI_APPEARANCE_STORAGE_KEY,
} from '../apps/standalone-shell/src/theme';

describe('TorchLink V2.4：炬灵一致双主题体系 + 红蓝队四页 UI 全量打磨回归测试', () => {
  afterEach(() => {
    window.localStorage.removeItem(UI_APPEARANCE_STORAGE_KEY);
    document.documentElement.dataset.torchlingTheme = 'v3';
    document.documentElement.dataset.theme = 'light';
    document.documentElement.style.colorScheme = 'light';
  });

  it('独立壳双主题切换更新 dataset.torchlingTheme="v3"、dataset.theme 与 localStorage["rakazo.uiAppearance"]，嵌入壳继承宿主主题', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const { unmount } = render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    const toggleBtn = await screen.findByTestId('theme-toggle-btn');
    expect(document.documentElement.dataset.torchlingTheme).toBe('v3');
    expect(document.documentElement.dataset.theme).toBe('light');

    // Switch light -> dark
    await user.click(toggleBtn);
    expect(document.documentElement.dataset.torchlingTheme).toBe('v3');
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.documentElement.style.colorScheme).toBe('dark');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('dark');

    // Switch dark -> light
    await user.click(toggleBtn);
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(document.documentElement.style.colorScheme).toBe('light');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('light');
    unmount();

    // Bootstrap helper restores saved dark preference cleanly
    window.localStorage.setItem(UI_APPEARANCE_STORAGE_KEY, 'dark');
    expect(initTorchlinkThemeFromStorage()).toBe('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');

    // Embedded TorchlingMount inherits host data-theme without overwriting documentElement.dataset.theme
    const { container, unmount: unmountMount } = render(
      <TorchlingMount adapter={adapter} activeApp="mail" onNavigateApp={() => {}} />,
    );
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    expect(document.documentElement.dataset.theme).toBe('dark');
    const themedRoot = container.querySelector('[data-torchling-theme="v3"]');
    expect(themedRoot).toHaveAttribute('data-theme', 'dark');
    unmountMount();
  });

  it('日历页已彻底移除「我的行程管家 Bot」委派卡片、无裸英文 imip_partstat、且顶部错误横幅支持关闭', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');

    // 1. Trigger a controlled loadCalendar failure on first load to verify friendly banner & close button
    const weekSpy = vi
      .spyOn(adapter, 'getCalendarWeek')
      .mockRejectedValueOnce(new Error('当前账号无此操作权限'));

    render(<StandaloneShellApp adapter={adapter} initialApp="calendar" />);

    const errBanner = await screen.findByTestId('calendar-banner');
    expect(errBanner).toHaveTextContent('当前账号无此操作权限');
    expect(screen.queryByText('我的行程管家 Bot')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('我的行程管家 Bot')).not.toBeInTheDocument();
    expect(screen.queryByText('你的行程管家')).not.toBeInTheDocument();

    // Close banner via × button
    await user.click(within(errBanner).getByRole('button', { name: '关闭提示' }));
    expect(screen.queryByTestId('calendar-banner')).not.toBeInTheDocument();
    weekSpy.mockRestore();

    // 2. Navigate next/today to load events cleanly -> verify Chinese partstat mapping (no raw TENTATIVE / NEEDS-ACTION)
    await user.click(screen.getByRole('button', { name: '下一周期' }));
    await user.click(screen.getByRole('button', { name: '今天' }));

    const detail = await screen.findByTestId('calendar-event-detail');
    expect(detail.textContent).not.toMatch(/NEEDS-ACTION|TENTATIVE|ACCEPTED|DECLINED|CANCELLED/);
    expect(detail.textContent).toMatch(/邀请应答：/);
  });

  it('联系人页顶部主操作仅 2 列（写邮件 / 查看往来），「+ 添加邮箱」位于邮箱卡片头且带 whitespace-nowrap', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="contacts" />);

    const primaryActions = await screen.findByTestId('contact-primary-actions');
    const primaryButtons = within(primaryActions).getAllByRole('button');
    expect(primaryButtons.map((b) => b.textContent?.trim())).toEqual(['写邮件', '查看往来']);
    for (const btn of primaryButtons) {
      expect(btn.className).toContain('whitespace-nowrap');
    }

    const emailCard = screen.getByTestId('contact-email-card');
    const addEmailBtn = within(emailCard).getByRole('button', { name: /添加邮箱/ });
    expect(addEmailBtn).toBeInTheDocument();
    expect(addEmailBtn.className).toContain('whitespace-nowrap');

    // Internal engineering slogan removed from list header
    expect(screen.queryByText(/同名不自动合并 · 换邮箱保留历史往来/)).not.toBeInTheDocument();
  });

  it('写信弹窗底部操作栏独立固定于滚动区外，确保小屏不滚动遮挡「发送邮件」按钮', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');
    const scrollBody = within(dialog).getByTestId('compose-dialog-scroll-body');
    const footer = within(dialog).getByTestId('compose-dialog-footer');

    expect(scrollBody.contains(footer)).toBe(false);
    expect(within(footer).getByRole('button', { name: '存草稿' })).toBeInTheDocument();
    expect(within(footer).getByRole('button', { name: '发送邮件' })).toBeInTheDocument();
  });

  it('我的 Bot 页默认隐藏 X.509 证书明细、展开「高级安全与核验设置」后完整可用，且页面无 L2a 内部代号', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    await screen.findByLabelText('电子名片与签名档');

    // Default collapsed: X.509 certificate section is hidden, and ZERO "L2a" text anywhere on page
    expect(screen.queryByLabelText('加密证书与密钥握手')).not.toBeInTheDocument();
    expect(screen.queryByText(/L2a/)).not.toBeInTheDocument();
    expect(
      within(screen.getByLabelText('电子名片与签名档')).queryByText(/国标 9 级 AIC 预留位/),
    ).not.toBeInTheDocument();

    // Expand "高级安全与核验设置" -> X.509 certificate & handshake work cleanly
    const toggle = screen.getByTestId('advanced-security-toggle');
    expect(toggle).toHaveTextContent('高级安全与核验设置');
    await user.click(toggle);

    const certSection = await screen.findByLabelText('加密证书与密钥握手');
    expect(within(certSection).getByRole('button', { name: /下载公钥证书/ })).toBeInTheDocument();
    await user.click(within(certSection).getByRole('button', { name: '一键密钥握手验证' }));
    const receipt = await within(certSection).findByTestId('cert-handshake-receipt');
    expect(receipt).toHaveTextContent('密钥握手验证通过');
  });

  it('HttpDataAdapter 403/401 展示友好中文兜底文案，且 getSessionMe() 自动回填内存态 CSRF 令牌防 F5 刷新后 403', async () => {
    const mockSource = new MockDataAdapter('normal_daily');
    const sessionUser = await mockSource.getSessionMe();
    let seenCsrfOnWrite: string | undefined;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = (init?.headers as Record<string, string> | undefined) ?? {};

      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(
          JSON.stringify({ ...sessionUser, csrfToken: 'csrf-refreshed-after-f5-001' }),
          {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': 'csrf-refreshed-after-f5-001',
            },
          },
        );
      }
      if (url.includes('/mail/drafts/') && method === 'DELETE') {
        seenCsrfOnWrite = headers['X-CSRF-Token'];
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/bots') && method === 'GET') {
        // 403 without JSON body -> MUST NOT fall back to "请求失败 (403)"!
        return new Response('Forbidden', { status: 403 });
      }
      if (url.endsWith('/mail/templates') && method === 'GET') {
        // 401 without JSON body -> MUST show friendly Chinese
        return new Response('', { status: 401 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });

    // Simulate post-F5 reload: getSessionMe() hydrates #csrfToken -> subsequent write sends X-CSRF-Token!
    const me = await adapter.getSessionMe();
    expect(me.userId).toBe(sessionUser.userId);
    await adapter.deleteDraft('draft_f5_test');
    expect(seenCsrfOnWrite).toBe('csrf-refreshed-after-f5-001');

    // Friendly 403 & 401 fallback copy (never raw "请求失败 (403)")
    await expect(adapter.listBots()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      message: '请求被网关拦截或暂无此操作权限，请稍后重试或联系管理员',
    });
    await expect(adapter.listMailTemplates()).rejects.toMatchObject({
      code: '401_UNAUTHENTICATED',
      message: '登录状态已失效，请重新登录',
    });

    await waitFor(() => expect(mockFetch).toHaveBeenCalledTimes(4));
  });
});
