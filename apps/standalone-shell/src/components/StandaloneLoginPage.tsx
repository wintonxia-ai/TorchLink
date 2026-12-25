import type { FormEvent } from 'react';
import { ArrowUpRight, Mail, Moon, Server, ShieldCheck, Sun } from 'lucide-react';
import type { ResolvedThemeMode } from '../theme';

export const TORCHLING_HOMEPAGE_URL = 'https://www.torchling.com/';
export const TORCHLING_SIGN_IN_URL = 'https://torchling.com/sign-in';
export const TORCHLING_EXPLORE_URL = 'https://www.torchling.com/explore/';
export const TORCHLINK_DOCS_URL = 'https://www.torchling.com/docs/torchlink.html';

const CORE_FEATURES = [
  {
    id: 'shared-domain-mail-calendar',
    icon: Mail,
    title: '人机同域企业邮箱与日历',
    description: '员工与名下多个 AI Bot 共用企业自有域名，统一收发企业邮件并管理分层会议日历。',
    lightIconClass: 'bg-amber-600/10 text-amber-800 border-amber-700/20',
    darkIconClass: 'bg-amber-400/15 text-amber-300 border-amber-400/25',
  },
  {
    id: 'bot-identity-controlled-mcp',
    icon: ShieldCheck,
    title: 'Bot 独立身份与受控 MCP 网关',
    description:
      'Bot 严禁接触明文邮局密码或直连 IMAP/SMTP，统一经最小权限受控网关收发；停用即秒级断连，高危承诺与资金类外发自动转草稿待人工确认。',
    lightIconClass: 'bg-emerald-700/10 text-emerald-800 border-emerald-700/20',
    darkIconClass: 'bg-emerald-400/15 text-emerald-300 border-emerald-400/25',
  },
  {
    id: 'enterprise-self-hosted',
    icon: Server,
    title: '企业内部私有化自部署',
    description: '支持开源下载并在企业内网独立部署运行，亦可原生嵌入 Torchling 炬灵工作台。',
    lightIconClass: 'bg-sky-700/10 text-sky-800 border-sky-700/20',
    darkIconClass: 'bg-sky-400/15 text-sky-300 border-sky-400/25',
  },
] as const;

/**
 * 严格校验公开 GitHub 仓库地址（fail-closed）：
 * - 不传参数时读取 `import.meta.env.VITE_TORCHLINK_GITHUB_URL`；
 * - 仅放行标准 `https://github.com/<owner>/<repo>[/...]` URL；
 * - 拒绝 `javascript:`、`http:`、`data:`、非 `github.com` 域名、含凭据或端口、或缺失仓库路径的地址。
 */
export function resolveTorchlinkPublicGithubUrl(raw?: string): string | null {
  const candidate = arguments.length === 0 ? import.meta.env.VITE_TORCHLINK_GITHUB_URL : raw;
  if (typeof candidate !== 'string') return null;

  const trimmed = candidate.trim();
  if (!trimmed) return null;
  if (/[\s\u0000-\u001f\u007f\\]/.test(trimmed)) return null;

  const pathStart = trimmed.indexOf('/', 'https://'.length);
  if (pathStart !== -1) {
    const rawPath = trimmed.slice(pathStart);
    if (/(?:^|\/)\.\.?(?:\/|[?#]|$)/.test(rawPath)) return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.hostname.toLowerCase() !== 'github.com') return null;
  if (parsed.username || parsed.password || parsed.port) return null;

  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.length < 2) return null;
  if (segments.some((seg) => seg === '.' || seg === '..')) return null;

  return parsed.toString();
}

function GitHubMarkIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="h-3.5 w-3.5 shrink-0 fill-current"
      focusable="false"
    >
      <path d="M12 1.5C6.2 1.5 1.5 6.2 1.5 12c0 4.64 3.01 8.58 7.18 9.97.53.1.72-.23.72-.5 0-.25-.01-1.08-.01-1.95-2.92.64-3.54-1.24-3.54-1.24-.48-1.22-1.17-1.54-1.17-1.54-.95-.65.07-.64.07-.64 1.05.07 1.61 1.08 1.61 1.08.94 1.6 2.46 1.14 3.06.87.09-.68.37-1.14.67-1.4-2.33-.26-4.78-1.17-4.78-5.19 0-1.15.41-2.08 1.08-2.82-.11-.26-.47-1.33.1-2.78 0 0 .88-.28 2.89 1.08a10.02 10.02 0 0 1 5.26 0c2.01-1.36 2.89-1.08 2.89-1.08.57 1.45.21 2.52.1 2.78.67.74 1.08 1.67 1.08 2.82 0 4.03-2.46 4.92-4.8 5.18.38.33.71.97.71 1.95 0 1.41-.01 2.55-.01 2.9 0 .28.19.61.73.5A10.51 10.51 0 0 0 22.5 12C22.5 6.2 17.8 1.5 12 1.5Z" />
    </svg>
  );
}

export interface StandaloneLoginPageProps {
  themeMode: ResolvedThemeMode;
  onToggleTheme: () => void;
  username: string;
  password: string;
  submitting: boolean;
  error: string | null;
  onUsernameChange: (value: string) => void;
  onPasswordChange: (value: string) => void;
  onSubmit: (e: FormEvent<HTMLFormElement>) => void;
  /** 可选覆盖公开 GitHub 仓配置（未传时默认读取 import.meta.env.VITE_TORCHLINK_GITHUB_URL） */
  publicGithubUrlRaw?: string;
}

export function StandaloneLoginPage({
  themeMode,
  onToggleTheme,
  username,
  password,
  submitting,
  error,
  onUsernameChange,
  onPasswordChange,
  onSubmit,
  publicGithubUrlRaw,
}: StandaloneLoginPageProps) {
  const isDark = themeMode === 'dark';
  const backgroundUrl = isDark ? '/login-bg-dark.webp' : '/login-bg-light.webp';
  const publicGithubUrl =
    publicGithubUrlRaw !== undefined
      ? resolveTorchlinkPublicGithubUrl(publicGithubUrlRaw)
      : resolveTorchlinkPublicGithubUrl();

  const mutualLinkClass = `inline-flex items-center gap-1 rounded-full border px-3 py-1.5 text-xs font-medium backdrop-blur-sm whitespace-nowrap shrink-0 ${
    isDark
      ? 'border-white/20 bg-[#0b131b]/75 text-[#f8fafc] hover:bg-[#14202c]/95 hover:border-amber-400/45'
      : 'border-slate-900/15 bg-white/90 text-[#18181b] hover:bg-white hover:border-amber-700/40'
  }`;

  return (
    <div
      data-testid="standalone-login-page"
      data-theme-mode={themeMode}
      className="relative min-h-screen w-full overflow-x-hidden bg-[var(--canvas)] text-[var(--foreground)] flex items-center justify-center px-4 py-14 sm:px-6 sm:py-16 lg:px-10 lg:py-12"
      style={{
        backgroundImage: `url(${backgroundUrl})`,
        backgroundSize: 'cover',
        backgroundPosition: 'center',
        backgroundRepeat: 'no-repeat',
      }}
    >
      {/* 非交互护眼遮罩层：保障全视口文字对比度 ≥ 4.5:1，同时保留「静水双岸」画面呼吸感 */}
      <div
        aria-hidden="true"
        data-testid="login-bg-scrim"
        className="pointer-events-none absolute inset-0"
        style={{
          background: isDark
            ? 'radial-gradient(ellipse 84% 90% at 24% 48%, rgba(7, 18, 25, 0.62) 0%, rgba(7, 18, 25, 0.38) 54%, rgba(7, 18, 25, 0.18) 100%)'
            : 'radial-gradient(ellipse 84% 90% at 24% 48%, rgba(250, 249, 247, 0.52) 0%, rgba(250, 249, 247, 0.30) 54%, rgba(250, 249, 247, 0.12) 100%)',
        }}
      />

      {/* 右上角固定深浅色切换按钮（36×36px，清晰微边框，对比度 ≥ 3:1） */}
      <button
        type="button"
        data-testid="theme-toggle-btn"
        aria-label={isDark ? '切换为浅色主题' : '切换为深色主题'}
        title={isDark ? '切换为浅色主题' : '切换为深色主题'}
        onClick={onToggleTheme}
        className={`fixed top-4 right-4 z-20 inline-flex h-9 w-9 items-center justify-center rounded-[10px] border backdrop-blur-md whitespace-nowrap shrink-0 ${
          isDark
            ? 'border-white/20 bg-[#11161f]/80 text-[#f3f4f6] hover:bg-[#1b2230]/95 hover:border-white/30 shadow-md'
            : 'border-slate-900/15 bg-white/85 text-[#18181b] hover:bg-white hover:border-slate-900/25 shadow-sm'
        }`}
      >
        {isDark ? <Sun className="w-4 h-4 shrink-0" /> : <Moon className="w-4 h-4 shrink-0" />}
      </button>

      {/* 响应式左文右卡双栏容器：桌面 lg 左右双栏；移动/平板单列竖排「品牌主标 -> 登录卡 -> 核心要点与开源入口」 */}
      <main className="relative z-10 max-w-5xl w-full mx-auto grid grid-cols-1 gap-7 lg:grid lg:grid-cols-[minmax(0,1.15fr)_minmax(360px,400px)] lg:gap-12 lg:gap-y-6 items-center">
        {/* 区块 1：品牌主标与核心定位（桌面左上 / 移动顶部） */}
        <header className="order-1 min-w-0 lg:col-start-1 lg:row-start-1 lg:self-end space-y-3.5 text-center lg:text-left">
          <div className="flex justify-center lg:justify-start">
            <span
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold tracking-wide backdrop-blur-sm ${
                isDark
                  ? 'border-amber-300/30 bg-[#0b131b]/70 text-amber-200'
                  : 'border-amber-800/20 bg-white/85 text-amber-900 shadow-sm'
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                  isDark ? 'bg-amber-400' : 'bg-amber-600'
                }`}
              />
              <span>开源项目 · 企业内部私有化部署</span>
            </span>
          </div>

          <div className="flex items-center justify-center lg:justify-start gap-3.5">
            <img
              src="/torchlink-logo.png"
              alt="TorchLink 炬联"
              className="h-12 w-12 sm:h-14 sm:w-14 rounded-2xl object-contain shadow-md shrink-0"
            />
            <h1
              className={`text-2xl sm:text-3xl lg:text-[34px] font-bold tracking-tight leading-tight ${
                isDark ? 'text-[#f8fafc]' : 'text-[#18181b]'
              }`}
            >
              TorchLink 炬联
            </h1>
          </div>

          <p
            className={`text-base sm:text-lg font-semibold leading-relaxed ${
              isDark ? 'text-[#e2e8f0]' : 'text-[#27272a]'
            }`}
          >
            开源的企业 Bot 身份与邮件平台
          </p>
        </header>

        {/* 区块 2：右侧登录卡片（桌面右栏跨两行居中 / 移动中部优先展示，零重复表单 DOM） */}
        <section
          aria-label="登录工作区"
          className="order-2 min-w-0 w-full max-w-md mx-auto lg:max-w-none lg:col-start-2 lg:row-start-1 lg:row-span-2 lg:self-center"
        >
          <div
            className={`w-full rounded-[16px] border p-6 sm:p-7 backdrop-blur-md space-y-5 ${
              isDark
                ? 'border-white/15 bg-[#1b1f27]/95 shadow-[0_24px_60px_-12px_rgba(0,0,0,0.65),0_0_0_1px_rgba(255,255,255,0.04)]'
                : 'border-slate-900/10 bg-white/95 shadow-[0_20px_50px_-12px_rgba(15,23,42,0.16),0_4px_12px_rgba(15,23,42,0.06)]'
            }`}
          >
            <div className="flex flex-col items-center text-center space-y-2">
              <img
                src="/torchlink-logo.png"
                alt=""
                aria-hidden="true"
                className="h-11 w-11 rounded-xl object-contain shadow-sm"
              />
              <h2 className="text-base font-bold text-[var(--foreground)]">
                登录 TorchLink 炬联工作区
              </h2>
              <p className="text-xs text-[var(--muted-foreground)]">
                请使用企业账号凭据登录私有部署工作区
              </p>
            </div>

            <form onSubmit={onSubmit} className="space-y-4">
              {error && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2.5 text-xs text-[var(--destructive-fg)]"
                >
                  {error}
                </div>
              )}

              <div className="space-y-1.5">
                <label
                  htmlFor="torchlink-login-username"
                  className="block text-xs font-semibold text-[var(--muted-foreground)]"
                >
                  用户名
                </label>
                <input
                  id="torchlink-login-username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => onUsernameChange(e.target.value)}
                  disabled={submitting}
                  placeholder="请输入用户名"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3.5 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none focus:ring-2 focus:ring-[var(--ring)]/20 disabled:opacity-60"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="torchlink-login-password"
                  className="block text-xs font-semibold text-[var(--muted-foreground)]"
                >
                  密码
                </label>
                <input
                  id="torchlink-login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => onPasswordChange(e.target.value)}
                  disabled={submitting}
                  placeholder="请输入密码"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3.5 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none focus:ring-2 focus:ring-[var(--ring)]/20 disabled:opacity-60"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-[10px] bg-[var(--primary)] px-4 py-2.5 text-sm font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-60 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
              >
                {submitting ? '登录中...' : '登录'}
              </button>
            </form>

            <p
              data-testid="login-card-footer"
              className="pt-3 border-t border-[var(--border)] text-center text-[11.5px] leading-relaxed text-[var(--muted-foreground)]"
            >
              {publicGithubUrl ? (
                <>
                  面向企业内部私有化使用 · 支持
                  <a
                    data-testid="login-card-footer-github-link"
                    href={publicGithubUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-[var(--link)] underline underline-offset-2 hover:opacity-85 mx-0.5"
                  >
                    开源下载
                  </a>
                  与独立部署
                </>
              ) : (
                '面向企业内部私有化使用 · 支持开源下载与独立部署'
              )}
            </p>
          </div>
        </section>

        {/* 区块 3：三项核心说明与开源/文档入口条（桌面左下 / 移动底部） */}
        <div className="order-3 min-w-0 lg:col-start-1 lg:row-start-2 lg:self-start space-y-5">
          <ul aria-label="核心能力" className="space-y-3">
            {CORE_FEATURES.map((item) => {
              const Icon = item.icon;
              return (
                <li
                  key={item.id}
                  className={`flex items-start gap-3 rounded-xl border px-4 py-3 backdrop-blur-sm ${
                    isDark
                      ? 'border-white/10 bg-[#0b131b]/60'
                      : 'border-slate-900/10 bg-white/80 shadow-[0_1px_2px_rgba(15,23,42,0.04)]'
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`mt-0.5 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
                      isDark ? item.darkIconClass : item.lightIconClass
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                  </span>
                  <div className="min-w-0 space-y-1">
                    <div
                      className={`text-[13.5px] font-semibold leading-snug ${
                        isDark ? 'text-[#f8fafc]' : 'text-[#18181b]'
                      }`}
                    >
                      {item.title}
                    </div>
                    <p
                      className={`text-[12.5px] leading-relaxed break-words ${
                        isDark ? 'text-[#cbd5e1]' : 'text-[#3f3f46]'
                      }`}
                    >
                      {item.description}
                    </p>
                  </div>
                </li>
              );
            })}
          </ul>

          <div className="space-y-3 pt-1">
            {/* 三页平等互链组（全站对称直链 + 当前页高亮非链式胶囊） */}
            <nav
              aria-label="炬灵与炬联生态导航"
              data-testid="login-mutual-nav"
              className="flex flex-wrap items-center justify-center lg:justify-start gap-2"
            >
              <a
                href={TORCHLING_HOMEPAGE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className={mutualLinkClass}
              >
                <span>炬灵主页</span>
                <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
              </a>

              <a
                href={TORCHLING_SIGN_IN_URL}
                target="_blank"
                rel="noopener noreferrer"
                className={mutualLinkClass}
              >
                <span>进入炬灵</span>
                <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
              </a>

              <span
                aria-current="page"
                data-testid="current-page-torchlink-pill"
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold backdrop-blur-sm whitespace-nowrap shrink-0 ${
                  isDark
                    ? 'border-amber-400/50 bg-[#2a1f10]/85 text-amber-100 shadow-sm'
                    : 'border-amber-700/40 bg-amber-50/95 text-amber-950 shadow-sm'
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                    isDark ? 'bg-amber-300' : 'bg-amber-700'
                  }`}
                />
                <span>进入炬联</span>
              </span>

              <a
                href={TORCHLING_EXPLORE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className={mutualLinkClass}
              >
                <span>了解炬灵</span>
                <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
              </a>

              <a
                href={TORCHLINK_DOCS_URL}
                target="_blank"
                rel="noopener noreferrer"
                className={mutualLinkClass}
              >
                <span>产品文档</span>
                <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
              </a>
            </nav>

            {/* 开源状态区（防 404 双状态切换） */}
            <div
              data-testid="login-opensource-bar"
              className="flex flex-wrap items-center justify-center lg:justify-start gap-2"
            >
              <span
                data-testid="license-badge"
                className={`inline-flex items-center rounded-full border px-2.5 py-1.5 text-xs font-semibold tracking-tight backdrop-blur-sm whitespace-nowrap shrink-0 ${
                  isDark
                    ? 'border-emerald-400/35 bg-[#0a231c]/80 text-emerald-200'
                    : 'border-emerald-700/25 bg-emerald-50/90 text-emerald-950'
                }`}
              >
                Apache-2.0
              </span>

              {publicGithubUrl ? (
                <a
                  data-testid="github-open-source-link"
                  href={publicGithubUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold shadow-sm whitespace-nowrap shrink-0 ${
                    isDark
                      ? 'bg-[#f8fafc] text-[#0f172a] hover:bg-white'
                      : 'bg-[#18181b] text-white hover:bg-[#27272a]'
                  }`}
                >
                  <GitHubMarkIcon />
                  <span>GitHub 开源下载</span>
                </a>
              ) : (
                <span
                  data-testid="github-open-source-pill"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium backdrop-blur-sm max-w-full ${
                    isDark
                      ? 'border-white/15 bg-[#0b131b]/75 text-[#e2e8f0]'
                      : 'border-slate-900/15 bg-white/85 text-[#27272a]'
                  }`}
                >
                  <GitHubMarkIcon />
                  <span className="break-words">
                    GitHub 开源仓：wintonxia-ai/TorchLink（开源整理中）
                  </span>
                </span>
              )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
