import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  resolveTorchlinkPublicGithubUrl,
  StandaloneShellApp,
} from '../apps/standalone-shell/src/App';
import { UI_APPEARANCE_STORAGE_KEY } from '../apps/standalone-shell/src/theme';

function createUnauthenticatedHttpAdapter(options?: {
  onLogin?: (payload: { username?: string; password?: string }) => Promise<Response> | Response;
}) {
  const mockSource = new MockDataAdapter('normal_daily');
  let authenticated = false;

  const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? 'GET').toUpperCase();

    if (url.endsWith('/auth/login') && method === 'POST') {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as {
        username?: string;
        password?: string;
      };
      if (options?.onLogin) {
        const customRes = await options.onLogin(parsed);
        if (customRes.ok) authenticated = true;
        return customRes;
      }
      if (parsed.username === 'alice.ops' && parsed.password === 'Correct#Pass1') {
        authenticated = true;
        return new Response(
          JSON.stringify({
            authenticated: true,
            csrfToken: 'csrf-v218-login-test',
            user: await mockSource.getSessionMe(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({ code: '401_UNAUTHENTICATED', message: '用户名或密码错误' }),
        { status: 401, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (!authenticated) {
      return new Response(
        JSON.stringify({
          code: '401_UNAUTHENTICATED',
          message: '未登录或会话已过期，请先登录',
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

  return new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });
}

describe('TorchLink V2.18：独立版登录页「静水双岸」亮/暗双图与左文右卡双栏升级', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    window.localStorage.removeItem(UI_APPEARANCE_STORAGE_KEY);
    document.documentElement.dataset.torchlingTheme = 'v3';
    document.documentElement.dataset.theme = 'light';
    document.documentElement.style.colorScheme = 'light';
  });

  it('resolveTorchlinkPublicGithubUrl 严格仅放行合法 https://github.com/<owner>/<repo>，非法协议与域名一律 fail-closed 返回 null', () => {
    expect(resolveTorchlinkPublicGithubUrl(undefined)).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('   ')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('javascript:alert(1)')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('http://evil.com')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('http://github.com/wintonxia-ai/TorchLink')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('https://evil.com/wintonxia-ai/TorchLink')).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://github.com.evil.com/wintonxia-ai/TorchLink'),
    ).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://user:pass@github.com/wintonxia-ai/TorchLink'),
    ).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://github.com:8443/wintonxia-ai/TorchLink'),
    ).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('https://github.com/')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/..')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('//github.com/wintonxia-ai/TorchLink')).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('https://git\thub.com/wintonxia-ai/TorchLink')).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/TorchLink\u0000'),
    ).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/TorchLink/..'),
    ).toBeNull();
    expect(
      resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/TorchLink/sub/..'),
    ).toBeNull();
    expect(resolveTorchlinkPublicGithubUrl('data:text/html,<script>alert(1)</script>')).toBeNull();

    expect(resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/TorchLink')).toBe(
      'https://github.com/wintonxia-ai/TorchLink',
    );
    expect(
      resolveTorchlinkPublicGithubUrl('  https://github.com/wintonxia-ai/TorchLink/releases  '),
    ).toBe('https://github.com/wintonxia-ai/TorchLink/releases');

    vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', 'https://github.com/wintonxia-ai/TorchLink');
    expect(resolveTorchlinkPublicGithubUrl()).toBe('https://github.com/wintonxia-ai/TorchLink');
  });

  it('亮/暗主题背景图自动在 login-bg-light.webp 与 login-bg-dark.webp 间切换，并保持非交互护眼遮罩与右上角固定切换钮', async () => {
    const user = userEvent.setup();
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    const page = await screen.findByTestId('standalone-login-page');
    const scrim = screen.getByTestId('login-bg-scrim');
    const toggleBtn = screen.getByTestId('theme-toggle-btn');

    // 默认浅色模式：加载 login-bg-light.webp，遮罩 pointer-events-none，按钮 fixed top-4 right-4 z-20
    expect(page).toHaveAttribute('data-theme-mode', 'light');
    expect(page.style.backgroundImage).toContain('/login-bg-light.webp');
    expect(page.style.backgroundSize).toBe('cover');
    expect(page.style.backgroundPosition).toBe('center');
    expect(page.style.backgroundRepeat).toBe('no-repeat');
    expect(scrim.className).toContain('pointer-events-none');
    expect(toggleBtn.className).toContain('fixed');
    expect(toggleBtn.className).toContain('top-4');
    expect(toggleBtn.className).toContain('right-4');
    expect(toggleBtn.className).toContain('z-20');
    expect(toggleBtn).toHaveAttribute('aria-label', '切换为深色主题');

    // 点击切换至深色模式 -> 背景切换为 login-bg-dark.webp 并持久化 localStorage
    await user.click(toggleBtn);
    expect(page).toHaveAttribute('data-theme-mode', 'dark');
    expect(page.style.backgroundImage).toContain('/login-bg-dark.webp');
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('dark');
    expect(toggleBtn).toHaveAttribute('aria-label', '切换为浅色主题');

    // 再次点击切回浅色模式 -> 背景切回 login-bg-light.webp
    await user.click(toggleBtn);
    expect(page).toHaveAttribute('data-theme-mode', 'light');
    expect(page.style.backgroundImage).toContain('/login-bg-light.webp');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('light');
  });

  it('渲染主人定稿全部中文文案、双栏结构、三页平等互链组及开源状态区，默认状态 A 零 github.com 死链', async () => {
    const adapter = createUnauthenticatedHttpAdapter();
    const { container } = render(<StandaloneShellApp adapter={adapter} />);

    // 品牌定位与 3 条核心说明
    expect(await screen.findByText('开源项目 · 企业内部私有化部署')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: 'TorchLink 炬联' })).toBeInTheDocument();
    expect(screen.getByText('开源的企业 Bot 身份与邮件平台')).toBeInTheDocument();

    expect(screen.getByText('人机同域企业邮箱与日历')).toBeInTheDocument();
    expect(
      screen.getByText(
        '员工与名下多个 AI Bot 共用企业自有域名，统一收发企业邮件并管理分层会议日历。',
      ),
    ).toBeInTheDocument();

    expect(screen.getByText('Bot 独立身份与受控 MCP 网关')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Bot 严禁接触明文邮局密码或直连 IMAP/SMTP，统一经最小权限受控网关收发；停用即秒级断连，高危承诺与资金类外发自动转草稿待人工确认。',
      ),
    ).toBeInTheDocument();

    expect(screen.getByText('企业内部私有化自部署')).toBeInTheDocument();
    expect(
      screen.getByText(
        '支持开源下载并在企业内网独立部署运行，亦可原生嵌入 Torchling 炬灵工作台。',
      ),
    ).toBeInTheDocument();

    // 卡片头部与底部纯文本提示
    expect(
      screen.getByRole('heading', { level: 2, name: '登录 TorchLink 炬联工作区' }),
    ).toBeInTheDocument();
    expect(screen.getByText('请使用企业账号凭据登录私有部署工作区')).toBeInTheDocument();

    // 单一表单无重复 DOM
    expect(container.querySelectorAll('form')).toHaveLength(1);

    // 三页平等互链组（炬灵主页 / 进入炬灵 / 进入炬联当前态 / 了解炬灵 / 产品文档）
    const mutualNav = screen.getByTestId('login-mutual-nav');
    expect(mutualNav.className).toContain('flex-wrap');

    const homepageLink = within(mutualNav).getByRole('link', { name: '炬灵主页' });
    expect(homepageLink).toHaveAttribute('href', 'https://www.torchling.com/');
    expect(homepageLink).toHaveAttribute('target', '_blank');
    expect(homepageLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(homepageLink.className).toContain('whitespace-nowrap');
    expect(homepageLink.className).toContain('shrink-0');

    const signInLink = within(mutualNav).getByRole('link', { name: '进入炬灵' });
    expect(signInLink).toHaveAttribute('href', 'https://torchling.com/sign-in');
    expect(signInLink).toHaveAttribute('target', '_blank');
    expect(signInLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(signInLink.className).toContain('whitespace-nowrap');
    expect(signInLink.className).toContain('shrink-0');

    const currentTorchlinkPill = within(mutualNav).getByTestId('current-page-torchlink-pill');
    expect(currentTorchlinkPill.tagName).toBe('SPAN');
    expect(currentTorchlinkPill.closest('a')).toBeNull();
    expect(currentTorchlinkPill).toHaveAttribute('aria-current', 'page');
    expect(currentTorchlinkPill).toHaveTextContent('进入炬联');

    const exploreLink = within(mutualNav).getByRole('link', { name: '了解炬灵' });
    expect(exploreLink).toHaveAttribute('href', 'https://www.torchling.com/explore/');
    expect(exploreLink).toHaveAttribute('target', '_blank');
    expect(exploreLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(exploreLink.className).toContain('whitespace-nowrap');
    expect(exploreLink.className).toContain('shrink-0');

    const docsLink = within(mutualNav).getByRole('link', { name: '产品文档' });
    expect(docsLink).toHaveAttribute('href', 'https://www.torchling.com/docs/torchlink.html');
    expect(docsLink).toHaveAttribute('target', '_blank');
    expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(docsLink.className).toContain('whitespace-nowrap');
    expect(docsLink.className).toContain('shrink-0');

    // 开源状态区：状态 A（默认零 404 死链）
    const openSourceBar = screen.getByTestId('login-opensource-bar');
    expect(openSourceBar.className).toContain('flex-wrap');
    const openSourcePill = within(openSourceBar).getByTestId('github-open-source-pill');
    expect(openSourcePill.tagName).toBe('SPAN');
    expect(openSourcePill.closest('a')).toBeNull();
    expect(openSourcePill).toHaveTextContent('GitHub 开源仓：wintonxia-ai/TorchLink（开源整理中）');
    expect(screen.queryByTestId('github-open-source-link')).not.toBeInTheDocument();

    expect(within(openSourceBar).getByTestId('license-badge')).toHaveTextContent('Apache-2.0');

    // 状态 A 全页严格 0 个 github.com 超链接，卡片底部无死链
    const allAnchors = Array.from(container.querySelectorAll('a'));
    const githubAnchors = allAnchors.filter((a) =>
      (a.getAttribute('href') ?? '').toLowerCase().includes('github.com'),
    );
    expect(githubAnchors).toHaveLength(0);

    const cardFooter = screen.getByTestId('login-card-footer');
    expect(cardFooter).toHaveTextContent('面向企业内部私有化使用 · 支持开源下载与独立部署');
    expect(within(cardFooter).queryByRole('link')).not.toBeInTheDocument();
  });

  it('状态 B：配置合法 VITE_TORCHLINK_GITHUB_URL 后点亮 GitHub 开源下载按钮（含 SVG 图标）及卡片底部直链', async () => {
    vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', 'https://github.com/wintonxia-ai/TorchLink');
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    const githubBtn = await screen.findByTestId('github-open-source-link');
    expect(githubBtn.tagName).toBe('A');
    expect(githubBtn).toHaveTextContent('GitHub 开源下载');
    expect(githubBtn).toHaveAttribute('href', 'https://github.com/wintonxia-ai/TorchLink');
    expect(githubBtn).toHaveAttribute('target', '_blank');
    expect(githubBtn).toHaveAttribute('rel', 'noopener noreferrer');
    expect(githubBtn.querySelector('svg')).not.toBeNull();
    expect(screen.queryByTestId('github-open-source-pill')).not.toBeInTheDocument();

    // 保留 Apache-2.0 与完整三页平等直链组
    expect(screen.getByTestId('license-badge')).toHaveTextContent('Apache-2.0');
    expect(screen.getByRole('link', { name: '炬灵主页' })).toHaveAttribute(
      'href',
      'https://www.torchling.com/',
    );
    expect(screen.getByRole('link', { name: '进入炬灵' })).toHaveAttribute(
      'href',
      'https://torchling.com/sign-in',
    );
    expect(screen.getByTestId('current-page-torchlink-pill')).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(screen.getByRole('link', { name: '了解炬灵' })).toHaveAttribute(
      'href',
      'https://www.torchling.com/explore/',
    );
    expect(screen.getByRole('link', { name: '产品文档' })).toHaveAttribute(
      'href',
      'https://www.torchling.com/docs/torchlink.html',
    );

    // 卡片底部「开源下载」同步点亮直链
    const footerLink = screen.getByTestId('login-card-footer-github-link');
    expect(footerLink).toHaveTextContent('开源下载');
    expect(footerLink).toHaveAttribute('href', 'https://github.com/wintonxia-ai/TorchLink');
    expect(footerLink).toHaveAttribute('target', '_blank');
    expect(footerLink).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('安全 fail-closed：非法环境变量（javascript:alert(1) / http://evil.com）严格退回状态 A，不渲染任何危险链接', async () => {
    for (const maliciousUrl of ['javascript:alert(1)', 'http://evil.com']) {
      vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', maliciousUrl);
      const adapter = createUnauthenticatedHttpAdapter();
      const { container, unmount } = render(<StandaloneShellApp adapter={adapter} />);

      const pill = await screen.findByTestId('github-open-source-pill');
      expect(pill.tagName).toBe('SPAN');
      expect(screen.queryByTestId('github-open-source-link')).not.toBeInTheDocument();
      expect(screen.queryByTestId('login-card-footer-github-link')).not.toBeInTheDocument();

      const allHrefs = Array.from(container.querySelectorAll('a')).map(
        (a) => a.getAttribute('href') ?? '',
      );
      expect(allHrefs).toEqual([
        'https://www.torchling.com/',
        'https://torchling.com/sign-in',
        'https://www.torchling.com/explore/',
        'https://www.torchling.com/docs/torchlink.html',
      ]);

      unmount();
      vi.unstubAllEnvs();
    }
  });

  it('登录表单空提交校验、后端错误反馈与正确凭据登录进入工作区全链路无回归', async () => {
    const user = userEvent.setup();
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    await screen.findByRole('heading', { name: '登录 TorchLink 炬联工作区' });

    // 1. 空凭据校验
    await user.click(screen.getByRole('button', { name: '登录' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('请输入用户名与密码');

    // 2. 错误凭据展示后端提示
    const usernameInput = screen.getByLabelText('用户名');
    const passwordInput = screen.getByLabelText('密码');
    await user.type(usernameInput, 'alice.ops');
    await user.type(passwordInput, 'WrongPass');
    await user.click(screen.getByRole('button', { name: '登录' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('用户名或密码错误');

    // 3. 正确凭据成功进入工作区并退出登录页
    await user.clear(passwordInput);
    await user.type(passwordInput, 'Correct#Pass1');
    await user.click(screen.getByRole('button', { name: '登录' }));

    await waitFor(() => {
      expect(
        screen.queryByRole('heading', { name: '登录 TorchLink 炬联工作区' }),
      ).not.toBeInTheDocument();
    });
    expect(await screen.findByRole('button', { name: '当前账号菜单' })).toBeInTheDocument();
  });
});
