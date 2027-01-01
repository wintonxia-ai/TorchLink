import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  isSafeTorchLinkGitHubUrl,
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
            csrfToken: 'csrf-v219-login-test',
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

describe('TorchLink V2.19：独立版登录页像素级视觉统一改版（对齐炬灵双主题、全出血零白边与 4 键 Dock）', () => {
  beforeEach(() => {
    vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', '');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    window.localStorage.removeItem(UI_APPEARANCE_STORAGE_KEY);
    document.documentElement.dataset.torchlingTheme = 'v3';
    document.documentElement.dataset.theme = 'light';
    document.documentElement.style.colorScheme = 'light';
  });

  it('resolveTorchlinkPublicGithubUrl / isSafeTorchLinkGitHubUrl 严格仅放行合法 https://github.com/<owner>/<repo>，非法协议与域名一律 fail-closed', () => {
    const invalidCases: Array<string | undefined> = [
      undefined,
      '',
      '   ',
      'javascript:alert(1)',
      'http://evil.com',
      'http://github.com/wintonxia-ai/TorchLink',
      'https://evil.com/wintonxia-ai/TorchLink',
      'https://github.com.evil.com/wintonxia-ai/TorchLink',
      'https://user:pass@github.com/wintonxia-ai/TorchLink',
      'https://github.com:8443/wintonxia-ai/TorchLink',
      'https://github.com/',
      'https://github.com/wintonxia-ai',
      'https://github.com/wintonxia-ai/..',
      '//github.com/wintonxia-ai/TorchLink',
      'https://git\thub.com/wintonxia-ai/TorchLink',
      'https://github.com/wintonxia-ai/TorchLink\u0000',
      'https://github.com/wintonxia-ai/TorchLink/..',
      'https://github.com/wintonxia-ai/TorchLink/sub/..',
      'data:text/html,<script>alert(1)</script>',
    ];

    for (const candidate of invalidCases) {
      expect(resolveTorchlinkPublicGithubUrl(candidate)).toBeNull();
      expect(isSafeTorchLinkGitHubUrl(candidate)).toBe(false);
    }

    expect(resolveTorchlinkPublicGithubUrl('https://github.com/wintonxia-ai/TorchLink')).toBe(
      'https://github.com/wintonxia-ai/TorchLink',
    );
    expect(isSafeTorchLinkGitHubUrl('https://github.com/wintonxia-ai/TorchLink')).toBe(true);
    expect(
      resolveTorchlinkPublicGithubUrl('  https://github.com/wintonxia-ai/TorchLink/releases  '),
    ).toBe('https://github.com/wintonxia-ai/TorchLink/releases');

    vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', 'https://github.com/wintonxia-ai/TorchLink');
    expect(resolveTorchlinkPublicGithubUrl()).toBe('https://github.com/wintonxia-ai/TorchLink');
  });

  it('全出血固定背景图在亮/暗主题间切换、局部柔光遮罩边缘透明，且右上角 36×36 圆形日夜切换钮持久化 localStorage', async () => {
    const user = userEvent.setup();
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    const page = await screen.findByTestId('standalone-login-page');
    const bgLayer = screen.getByTestId('login-bg-layer');
    const scrim = screen.getByTestId('login-bg-scrim');
    const toggleBtn = screen.getByTestId('theme-toggle-btn');
    const submitBtn = screen.getByTestId('login-submit-btn');

    // 默认浅色模式：固定全出血背景 login-bg-light.webp，边缘无发白遮罩，圆形切换钮固定 top-[20px] right-[20px]
    expect(page).toHaveAttribute('data-theme-mode', 'light');
    expect(bgLayer.className).toContain('torchlink-login-bg');
    expect(bgLayer.style.backgroundImage).toContain('/login-bg-light.webp');
    expect(bgLayer.style.backgroundSize).toBe('cover');
    expect(bgLayer.style.backgroundPosition).toBe('center');
    expect(bgLayer.style.backgroundRepeat).toBe('no-repeat');
    expect(scrim.className).toContain('pointer-events-none');
    expect(scrim.style.background).toContain('0)');

    expect(toggleBtn.className).toContain('fixed');
    expect(toggleBtn.className).toContain('top-[20px]');
    expect(toggleBtn.className).toContain('right-[20px]');
    expect(toggleBtn.className).toContain('h-[36px]');
    expect(toggleBtn.className).toContain('w-[36px]');
    expect(toggleBtn.className).toContain('rounded-full');
    expect(toggleBtn).toHaveAttribute('aria-label', '切换为深色主题');
    expect(submitBtn.className).toContain('bg-[#D95B16]');
    expect(submitBtn.className).toContain('hover:bg-[#BE4B0F]');

    // 切换至深色模式 -> 背景切至 login-bg-dark.webp、主按钮切至 #EA7317、持久化 localStorage
    await user.click(toggleBtn);
    expect(page).toHaveAttribute('data-theme-mode', 'dark');
    expect(bgLayer.style.backgroundImage).toContain('/login-bg-dark.webp');
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('dark');
    expect(toggleBtn).toHaveAttribute('aria-label', '切换为浅色主题');
    expect(submitBtn.className).toContain('bg-[#EA7317]');
    expect(submitBtn.className).toContain('hover:bg-[#F58529]');

    // 切回浅色模式
    await user.click(toggleBtn);
    expect(page).toHaveAttribute('data-theme-mode', 'light');
    expect(bgLayer.style.backgroundImage).toContain('/login-bg-light.webp');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY)).toBe('light');
  });

  it('严格渲染新版 3D 透明小火苗（无白底框无橙色信封微标）、左侧 3 条紧凑简短介绍、移除冗余旧胶囊，且底部居中悬浮 Dock 严格仅 4 颗按钮', async () => {
    const adapter = createUnauthenticatedHttpAdapter();
    const { container } = render(<StandaloneShellApp adapter={adapter} />);

    // 品牌标识（新版 3D 透明小火苗，无白底圆角框，无旧版橙色信封微标）、主标、主口号与副标
    expect(await screen.findByRole('heading', { level: 1, name: 'TorchLink 炬联' })).toBeInTheDocument();
    const heroLogo = screen.getByTestId('hero-brand-logo') as HTMLImageElement;
    const cardLogo = screen.getByTestId('card-brand-logo') as HTMLImageElement;
    expect(heroLogo.tagName).toBe('IMG');
    expect(heroLogo.getAttribute('src')).toBe('/torchling-icon-3d-512.png');
    expect(heroLogo.getAttribute('alt')).toBe('TorchLink 炬联');
    expect(heroLogo.className).not.toMatch(/\b(bg-white|bg-\[#|ring-|border-|rounded-)/);

    expect(cardLogo.tagName).toBe('IMG');
    expect(cardLogo.getAttribute('src')).toBe('/torchling-icon-3d-512.png');
    expect(cardLogo).toHaveAttribute('aria-hidden', 'true');
    expect(cardLogo.className).not.toMatch(/\b(bg-white|bg-\[#|ring-|border-|rounded-)/);

    expect(screen.queryByTestId('hero-brand-envelope-badge')).not.toBeInTheDocument();
    expect(screen.queryByTestId('card-brand-envelope-badge')).not.toBeInTheDocument();
    expect(screen.getByText('人机同域的开源企业邮件与身份平台')).toBeInTheDocument();
    expect(screen.getByText('与炬灵原生协同 · 支持企业内网独立私有化部署')).toBeInTheDocument();

    // 彻底移除旧版顶部胶囊与左下角 7 颗旧胶囊
    expect(screen.queryByText('开源项目 · 企业内部私有化部署')).not.toBeInTheDocument();
    expect(screen.queryByText('了解炬灵')).not.toBeInTheDocument();
    expect(screen.queryByTestId('login-opensource-bar')).not.toBeInTheDocument();
    expect(screen.queryByTestId('license-badge')).not.toBeInTheDocument();
    expect(screen.queryByTestId('github-open-source-pill')).not.toBeInTheDocument();
    expect(screen.queryByTestId('github-open-source-link')).not.toBeInTheDocument();

    // 3 条紧凑简短介绍逐字精确匹配
    const featureList = screen.getByRole('list', { name: '核心能力' });
    const featureItems = within(featureList).getAllByRole('listitem');
    expect(featureItems).toHaveLength(3);

    expect(within(featureItems[0]).getByText('人机同域企业邮箱与日历')).toBeInTheDocument();
    expect(
      within(featureItems[0]).getByText('员工与名下多个 AI Bot 共用企业自有域名。'),
    ).toBeInTheDocument();

    expect(within(featureItems[1]).getByText('Bot 独立身份与受控网关')).toBeInTheDocument();
    expect(
      within(featureItems[1]).getByText('严禁明文密码，停用秒断，高危外发转人工确认。'),
    ).toBeInTheDocument();

    expect(within(featureItems[2]).getByText('独立私有部署、原生协同')).toBeInTheDocument();
    expect(
      within(featureItems[2]).getByText('Apache-2.0 开源，可独立运行或原生嵌入炬灵工作台。'),
    ).toBeInTheDocument();

    // 右侧登录卡头部与单一表单
    expect(screen.getByRole('heading', { level: 2, name: '登录 TorchLink 炬联' })).toBeInTheDocument();
    expect(screen.getByText('请使用企业账号凭据登录私有部署工作区')).toBeInTheDocument();
    expect(container.querySelectorAll('form')).toHaveLength(1);

    // 底部居中悬浮导航栏严格仅 4 颗按钮（3 个安全外链 + 1 个当前页高亮 span）
    const dock = screen.getByTestId('login-bottom-dock');
    expect(dock.className).toContain('torchlink-login-dock');
    expect(dock.children).toHaveLength(4);

    const homepageLink = within(dock).getByRole('link', { name: '炬灵主页' });
    expect(homepageLink).toHaveAttribute('href', 'https://www.torchling.com/');
    expect(homepageLink).toHaveAttribute('target', '_blank');
    expect(homepageLink).toHaveAttribute('rel', 'noopener noreferrer');

    const signInLink = within(dock).getByRole('link', { name: '进入炬灵' });
    expect(signInLink).toHaveAttribute('href', 'https://torchling.com/sign-in');
    expect(signInLink).toHaveAttribute('target', '_blank');
    expect(signInLink).toHaveAttribute('rel', 'noopener noreferrer');

    const currentTorchlinkPill = within(dock).getByTestId('current-page-torchlink-pill');
    expect(currentTorchlinkPill.tagName).toBe('SPAN');
    expect(currentTorchlinkPill.closest('a')).toBeNull();
    expect(currentTorchlinkPill).toHaveAttribute('aria-current', 'page');
    expect(currentTorchlinkPill).toHaveTextContent('进入炬联');

    const docsLink = within(dock).getByRole('link', { name: '产品文档' });
    expect(docsLink).toHaveAttribute('href', 'https://www.torchling.com/docs/');
    expect(docsLink).toHaveAttribute('target', '_blank');
    expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');

    // 状态 A（未配置 VITE_TORCHLINK_GITHUB_URL）：卡片底部仅渲染安静纯文本，全页 0 个 github.com 死链
    const cardFooter = screen.getByTestId('login-card-footer');
    expect(cardFooter).toHaveTextContent('企业私有化自部署 · Apache-2.0 开源');
    expect(cardFooter).not.toHaveTextContent('GitHub');
    expect(within(cardFooter).queryByRole('link')).not.toBeInTheDocument();

    const allHrefs = Array.from(container.querySelectorAll('a')).map(
      (a) => a.getAttribute('href') ?? '',
    );
    expect(allHrefs).toEqual([
      'https://www.torchling.com/',
      'https://torchling.com/sign-in',
      'https://www.torchling.com/docs/',
    ]);
  });

  it('状态 B：配置合法 VITE_TORCHLINK_GITHUB_URL 后在卡片底部安静小字点亮「GitHub 源码 ↗」安全外链', async () => {
    vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', 'https://github.com/wintonxia-ai/TorchLink');
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    const cardFooter = await screen.findByTestId('login-card-footer');
    expect(cardFooter).toHaveTextContent('企业私有化自部署 · Apache-2.0 开源 · GitHub 源码 ↗');

    const footerLink = screen.getByTestId('login-card-footer-github-link');
    expect(footerLink.tagName).toBe('A');
    expect(footerLink).toHaveTextContent('GitHub 源码 ↗');
    expect(footerLink).toHaveAttribute('href', 'https://github.com/wintonxia-ai/TorchLink');
    expect(footerLink).toHaveAttribute('target', '_blank');
    expect(footerLink).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('安全 fail-closed：非法环境变量（javascript:alert(1) / http://evil.com）严格退回状态 A，不渲染任何危险链接', async () => {
    for (const maliciousUrl of ['javascript:alert(1)', 'http://evil.com']) {
      vi.stubEnv('VITE_TORCHLINK_GITHUB_URL', maliciousUrl);
      const adapter = createUnauthenticatedHttpAdapter();
      const { container, unmount } = render(<StandaloneShellApp adapter={adapter} />);

      const cardFooter = await screen.findByTestId('login-card-footer');
      expect(cardFooter).toHaveTextContent('企业私有化自部署 · Apache-2.0 开源');
      expect(screen.queryByTestId('login-card-footer-github-link')).not.toBeInTheDocument();

      const allHrefs = Array.from(container.querySelectorAll('a')).map(
        (a) => a.getAttribute('href') ?? '',
      );
      expect(allHrefs).toEqual([
        'https://www.torchling.com/',
        'https://torchling.com/sign-in',
        'https://www.torchling.com/docs/',
      ]);

      unmount();
      vi.unstubAllEnvs();
    }
  });

  it('密码显隐「小眼睛」切换按钮在 password 与 text 间切换，具备清晰 aria-label 与 aria-pressed 且不触发误提交', async () => {
    const user = userEvent.setup();
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    const passwordInput = (await screen.findByLabelText('密码')) as HTMLInputElement;
    const eyeToggle = screen.getByTestId('password-visibility-toggle');

    expect(passwordInput.type).toBe('password');
    expect(eyeToggle).toHaveAttribute('type', 'button');
    expect(eyeToggle).toHaveAttribute('aria-label', '显示密码');
    expect(eyeToggle).toHaveAttribute('aria-pressed', 'false');

    await user.type(passwordInput, 'Secret#2026');
    await user.click(eyeToggle);

    expect(passwordInput.type).toBe('text');
    expect(passwordInput.value).toBe('Secret#2026');
    expect(eyeToggle).toHaveAttribute('aria-label', '隐藏密码');
    expect(eyeToggle).toHaveAttribute('aria-pressed', 'true');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    await user.click(eyeToggle);
    expect(passwordInput.type).toBe('password');
    expect(eyeToggle).toHaveAttribute('aria-label', '显示密码');
    expect(eyeToggle).toHaveAttribute('aria-pressed', 'false');
  });

  it('登录表单空提交校验、后端错误反馈与正确凭据登录进入工作区全链路无回归', async () => {
    const user = userEvent.setup();
    const adapter = createUnauthenticatedHttpAdapter();

    render(<StandaloneShellApp adapter={adapter} />);

    await screen.findByRole('heading', { name: '登录 TorchLink 炬联' });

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
        screen.queryByRole('heading', { name: '登录 TorchLink 炬联' }),
      ).not.toBeInTheDocument();
    });
    expect(await screen.findByRole('button', { name: '当前账号菜单' })).toBeInTheDocument();
  });

  it('index.html 接入全套新版 3D 小火苗 Favicon 与 Apple Touch Icon，且清理旧版 favicon.png / torchlink-logo.png 引用', () => {
    const indexHtml = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/standalone-shell/index.html'),
      'utf8',
    );
    expect(indexHtml).toContain('href="/favicon.ico?v=20270101"');
    expect(indexHtml).toContain('href="/favicon-64.png?v=20270101"');
    expect(indexHtml).toContain('href="/apple-touch-icon.png?v=20270101"');
    expect(indexHtml).not.toContain('/favicon.png');
    expect(indexHtml).not.toContain('/torchlink-logo.png');
  });
});
