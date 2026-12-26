import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Mail, Moon, Server, ShieldCheck, Sun } from 'lucide-react';
import type { ResolvedThemeMode } from '../theme';

export const TORCHLING_HOMEPAGE_URL = 'https://www.torchling.com/';
export const TORCHLING_SIGN_IN_URL = 'https://torchling.com/sign-in';
export const TORCHLINK_DOCS_URL = 'https://www.torchling.com/docs/';

const CORE_FEATURES = [
  {
    id: 'shared-domain-mail-calendar',
    icon: Mail,
    title: '人机同域企业邮箱与日历',
    description: '员工与名下多个 AI Bot 共用企业自有域名。',
    lightIconClass: 'bg-[#D95B16]/10 text-[#C24E10] border-[#D95B16]/20',
    darkIconClass: 'bg-[#EA7317]/[0.18] text-[#FDBA74] border-[#EA7317]/30',
  },
  {
    id: 'bot-identity-controlled-mcp',
    icon: ShieldCheck,
    title: 'Bot 独立身份与受控网关',
    description: '严禁明文密码，停用秒断，高危外发转人工确认。',
    lightIconClass: 'bg-emerald-700/10 text-emerald-800 border-emerald-700/20',
    darkIconClass: 'bg-emerald-400/15 text-emerald-300 border-emerald-400/25',
  },
  {
    id: 'enterprise-self-hosted',
    icon: Server,
    title: '独立私有部署、原生协同',
    description: 'Apache-2.0 开源，可独立运行或原生嵌入炬灵工作台。',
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

export function isSafeTorchLinkGitHubUrl(raw?: string): boolean {
  return resolveTorchlinkPublicGithubUrl(raw) !== null;
}

function TorchLinkBrandMark({
  size,
  isDark,
  decorative = false,
}: {
  size: 'lg' | 'sm';
  isDark: boolean;
  decorative?: boolean;
}) {
  const isLarge = size === 'lg';
  return (
    <span
      className={`relative inline-flex shrink-0 items-center justify-center ${
        isLarge
          ? 'h-[56px] w-[56px] rounded-[16px] p-1.5'
          : 'h-[40px] w-[40px] rounded-[12px] p-1'
      } ${
        isDark
          ? 'bg-[#20242E]/90 ring-1 ring-white/[0.12] shadow-[0_10px_26px_rgba(0,0,0,0.45)]'
          : 'bg-white/95 ring-1 ring-[#17191C]/[0.08] shadow-[0_8px_20px_rgba(217,91,22,0.16)]'
      }`}
    >
      <img
        src="/torchlink-logo.png"
        alt={decorative ? '' : 'TorchLink 炬联'}
        aria-hidden={decorative ? 'true' : undefined}
        className="h-full w-full object-contain"
      />
      <span
        aria-hidden="true"
        data-testid={decorative ? 'card-brand-envelope-badge' : 'hero-brand-envelope-badge'}
        className={`absolute -bottom-1 -right-1 inline-flex items-center justify-center ring-2 ${
          isLarge
            ? 'h-[20px] w-[20px] rounded-[6px]'
            : 'h-[16px] w-[16px] rounded-[5px]'
        } ${
          isDark
            ? 'bg-[#EA7317] text-white ring-[#181B22]'
            : 'bg-[#D95B16] text-white ring-white'
        }`}
      >
        <svg
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
          focusable="false"
          className={isLarge ? 'h-[12px] w-[12px]' : 'h-[10px] w-[10px]'}
        >
          <rect
            x="1.75"
            y="3.25"
            width="12.5"
            height="9.5"
            rx="1.75"
            stroke="currentColor"
            strokeWidth="1.5"
          />
          <path
            d="M2.5 4.5L8 8.75L13.5 4.5"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </span>
    </span>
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
  const [showPassword, setShowPassword] = useState(false);

  const isDark = themeMode === 'dark';
  const backgroundUrl = isDark ? '/login-bg-dark.webp' : '/login-bg-light.webp';
  const publicGithubUrl =
    publicGithubUrlRaw !== undefined
      ? resolveTorchlinkPublicGithubUrl(publicGithubUrlRaw)
      : resolveTorchlinkPublicGithubUrl();

  const dockLinkClass = `inline-flex items-center rounded-full px-3 py-1.5 text-[12.5px] font-medium whitespace-nowrap shrink-0 transition-colors ${
    isDark
      ? 'text-[#A7B0BC] hover:bg-white/10 hover:text-[#F4F6F9]'
      : 'text-[#525B65] hover:bg-[#17191C]/[0.06] hover:text-[#17191C]'
  }`;

  const inputClass = `w-full h-[44px] rounded-[10px] border text-[14px] focus:outline-none focus:ring-2 disabled:opacity-60 transition-colors ${
    isDark
      ? 'border-white/[0.12] bg-[#11141B]/80 text-[#F4F6F9] placeholder:text-[#7F8896] focus:border-[#EA7317] focus:ring-[#EA7317]/25'
      : 'border-[#17191C]/15 bg-white/95 text-[#17191C] placeholder:text-[#8A939E] focus:border-[#D95B16] focus:ring-[#D95B16]/20'
  }`;

  return (
    <div
      data-testid="standalone-login-page"
      data-theme-mode={themeMode}
      className="relative min-h-[100dvh] w-full overflow-x-hidden"
    >
      {/* 固定全出血山水画卷背景：四边零留白，不裁剪不缩放 */}
      <div
        aria-hidden="true"
        data-testid="login-bg-layer"
        className="torchlink-login-bg"
        style={{
          backgroundImage: `url(${backgroundUrl})`,
          backgroundSize: 'cover',
          backgroundPosition: 'center',
          backgroundRepeat: 'no-repeat',
        }}
      />

      {/* 克制局部可读性柔光托底：四周边缘完全透明（0% 遮挡），不发白洗边 */}
      <div
        aria-hidden="true"
        data-testid="login-bg-scrim"
        className="pointer-events-none fixed inset-0 z-[1]"
        style={{
          background: isDark
            ? 'radial-gradient(ellipse 58% 64% at 28% 48%, rgba(8, 12, 20, 0.44) 0%, rgba(8, 12, 20, 0.18) 54%, rgba(8, 12, 20, 0) 84%)'
            : 'radial-gradient(ellipse 56% 62% at 28% 48%, rgba(255, 252, 247, 0.36) 0%, rgba(255, 252, 247, 0.14) 52%, rgba(255, 252, 247, 0) 82%)',
        }}
      />

      {/* 右上角固定 36×36px 圆形日/夜主题切换按钮（top: 20px; right: 20px） */}
      <button
        type="button"
        data-testid="theme-toggle-btn"
        aria-label={isDark ? '切换为浅色主题' : '切换为深色主题'}
        title={isDark ? '切换为浅色主题' : '切换为深色主题'}
        onClick={onToggleTheme}
        className={`fixed top-[20px] right-[20px] z-30 inline-flex h-[36px] w-[36px] items-center justify-center rounded-full border backdrop-blur-md whitespace-nowrap shrink-0 ${
          isDark
            ? 'border-white/15 bg-[rgba(24,27,34,0.82)] text-[#F4F6F9] hover:bg-[rgba(36,41,52,0.94)] hover:border-white/25 shadow-[0_6px_18px_rgba(0,0,0,0.42)]'
            : 'border-[#17191C]/[0.12] bg-[rgba(255,255,255,0.88)] text-[#17191C] hover:bg-white hover:border-[#17191C]/25 shadow-[0_4px_14px_rgba(15,23,42,0.12)]'
        }`}
      >
        {isDark ? <Sun className="h-4 w-4 shrink-0" /> : <Moon className="h-4 w-4 shrink-0" />}
      </button>

      {/* 主舞台：桌面居中黄金双栏，底部预留悬浮导航安全净空；矮屏/移动端无缝转为流式居中 */}
      <div className="torchlink-login-stage">
        <main className="w-full max-w-[1120px] mx-auto flex flex-col md:flex-row items-center justify-center gap-7 md:gap-[36px] lg:gap-[56px]">
          {/* 左栏：品牌标识与 3 条紧凑轻透简短介绍（flex: 1.15; max-width: 520px） */}
          <section
            aria-label="产品介绍"
            data-testid="login-intro-column"
            className="w-full md:flex-[1.15] max-w-[520px] min-w-0 space-y-5"
          >
            <header
              className="space-y-2.5 text-center md:text-left"
              style={{
                textShadow: isDark
                  ? '0 2px 12px rgba(0, 0, 0, 0.48)'
                  : '0 1px 10px rgba(255, 252, 247, 0.72)',
              }}
            >
              <div className="flex items-center justify-center md:justify-start gap-3.5">
                <TorchLinkBrandMark size="lg" isDark={isDark} />
                <h1
                  className={`text-[32px] sm:text-[36px] font-bold tracking-tight leading-[1.15] ${
                    isDark ? 'text-[#F4F6F9]' : 'text-[#17191C]'
                  }`}
                >
                  TorchLink 炬联
                </h1>
              </div>

              <p
                className={`text-[20px] font-medium leading-snug ${
                  isDark ? 'text-[#F4F6F9]' : 'text-[#17191C]'
                }`}
              >
                人机同域的开源企业邮件与身份平台
              </p>

              <p
                className={`text-[14px] font-medium leading-relaxed ${
                  isDark ? 'text-[#C2CAD4]' : 'text-[#39414A]'
                }`}
              >
                与炬灵原生协同 · 支持企业内网独立私有化部署
              </p>
            </header>

            <ul aria-label="核心能力" className="space-y-[12px]">
              {CORE_FEATURES.map((item) => {
                const Icon = item.icon;
                return (
                  <li
                    key={item.id}
                    className={`flex items-start gap-3 rounded-[14px] border px-4 py-3 backdrop-blur-[12px] ${
                      isDark
                        ? 'border-white/10 bg-[rgba(18,22,30,0.58)] shadow-[0_6px_18px_rgba(0,0,0,0.22)]'
                        : 'border-[#17191C]/[0.08] bg-[rgba(255,255,255,0.72)] shadow-[0_4px_14px_rgba(15,23,42,0.05)]'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`mt-0.5 inline-flex h-[28px] w-[28px] shrink-0 items-center justify-center rounded-[8px] border ${
                        isDark ? item.darkIconClass : item.lightIconClass
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" />
                    </span>
                    <div className="min-w-0">
                      <div
                        className={`text-[14px] font-semibold leading-snug ${
                          isDark ? 'text-[#F4F6F9]' : 'text-[#17191C]'
                        }`}
                      >
                        {item.title}
                      </div>
                      <p
                        className={`mt-0.5 text-[12.5px] leading-snug break-words ${
                          isDark ? 'text-[#A7B0BC]' : 'text-[#525B65]'
                        }`}
                      >
                        {item.description}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>

          {/* 右栏：毛玻璃登录卡片（桌面 416px，移动 100%，radius 20px，padding 32px 30px） */}
          <section
            aria-label="登录工作区"
            data-testid="login-card-column"
            className="w-full max-w-[416px] md:w-[376px] lg:w-[416px] shrink-0"
          >
            <div
              data-testid="login-card"
              className={`w-full rounded-[20px] px-[30px] py-[32px] space-y-5 ${
                isDark
                  ? 'border border-white/10 bg-[rgba(24,27,34,0.86)] backdrop-blur-[18px] text-[#F4F6F9] shadow-[0_24px_60px_-12px_rgba(0,0,0,0.62)]'
                  : 'border border-[#17191C]/[0.08] bg-[rgba(255,255,255,0.92)] backdrop-blur-[16px] text-[#17191C] shadow-[0_20px_54px_-12px_rgba(15,23,42,0.16),0_4px_14px_rgba(15,23,42,0.06)]'
              }`}
            >
              <div className="flex flex-col items-center text-center">
                <TorchLinkBrandMark size="sm" isDark={isDark} decorative />
                <h2
                  className={`mt-3 text-[20px] font-semibold tracking-tight leading-snug ${
                    isDark ? 'text-[#F4F6F9]' : 'text-[#17191C]'
                  }`}
                >
                  登录 TorchLink 炬联
                </h2>
                <p
                  className={`mt-1.5 text-[13px] leading-relaxed ${
                    isDark ? 'text-[#A7B0BC]' : 'text-[#525B65]'
                  }`}
                >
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
                    className={`block text-[13px] font-medium ${
                      isDark ? 'text-[#A7B0BC]' : 'text-[#525B65]'
                    }`}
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
                    className={`${inputClass} px-3.5`}
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="torchlink-login-password"
                    className={`block text-[13px] font-medium ${
                      isDark ? 'text-[#A7B0BC]' : 'text-[#525B65]'
                    }`}
                  >
                    密码
                  </label>
                  <div className="relative">
                    <input
                      id="torchlink-login-password"
                      name="password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => onPasswordChange(e.target.value)}
                      disabled={submitting}
                      placeholder="请输入密码"
                      className={`${inputClass} pl-3.5 pr-11`}
                    />
                    <button
                      type="button"
                      data-testid="password-visibility-toggle"
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                      aria-pressed={showPassword}
                      title={showPassword ? '隐藏密码' : '显示密码'}
                      onClick={() => setShowPassword((prev) => !prev)}
                      disabled={submitting}
                      className={`absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-8 w-8 items-center justify-center rounded-lg focus:outline-none focus:ring-2 disabled:opacity-50 ${
                        isDark
                          ? 'text-[#A7B0BC] hover:bg-white/10 hover:text-[#F4F6F9] focus:ring-[#EA7317]/40'
                          : 'text-[#525B65] hover:bg-[#17191C]/[0.06] hover:text-[#17191C] focus:ring-[#D95B16]/35'
                      }`}
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4 shrink-0" aria-hidden="true" />
                      ) : (
                        <Eye className="h-4 w-4 shrink-0" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  data-testid="login-submit-btn"
                  disabled={submitting}
                  className={`w-full h-[44px] rounded-[10px] px-4 text-[14.5px] font-semibold text-white shadow-sm disabled:opacity-60 disabled:cursor-not-allowed whitespace-nowrap shrink-0 ${
                    isDark
                      ? 'bg-[#EA7317] hover:bg-[#F58529]'
                      : 'bg-[#D95B16] hover:bg-[#BE4B0F]'
                  }`}
                >
                  {submitting ? '登录中...' : '登录'}
                </button>
              </form>

              <p
                data-testid="login-card-footer"
                className={`pt-3.5 border-t text-center text-[12px] leading-relaxed ${
                  isDark
                    ? 'border-white/10 text-[#A7B0BC]'
                    : 'border-[#17191C]/[0.08] text-[#525B65]'
                }`}
              >
                {publicGithubUrl ? (
                  <>
                    企业私有化自部署 · Apache-2.0 开源 ·{' '}
                    <a
                      data-testid="login-card-footer-github-link"
                      href={publicGithubUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className={`font-medium underline-offset-2 hover:underline ${
                        isDark ? 'text-[#F58529]' : 'text-[#D95B16]'
                      }`}
                    >
                      GitHub 源码 ↗
                    </a>
                  </>
                ) : (
                  '企业私有化自部署 · Apache-2.0 开源'
                )}
              </p>
            </div>
          </section>
        </main>

        {/* 底部居中唯一单排毛玻璃悬浮导航栏（严格 4 颗按钮） */}
        <nav
          aria-label="炬灵与炬联生态导航"
          data-testid="login-bottom-dock"
          className={`torchlink-login-dock inline-flex max-w-[calc(100vw-24px)] flex-wrap sm:flex-nowrap items-center justify-center gap-1 rounded-full border p-1.5 backdrop-blur-[16px] ${
            isDark
              ? 'border-white/[0.12] bg-[rgba(24,27,34,0.82)] shadow-[0_12px_32px_rgba(0,0,0,0.45)]'
              : 'border-[#17191C]/10 bg-[rgba(255,255,255,0.86)] shadow-[0_10px_28px_rgba(15,23,42,0.12)]'
          }`}
        >
          <a
            href={TORCHLING_HOMEPAGE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className={dockLinkClass}
          >
            炬灵主页
          </a>

          <a
            href={TORCHLING_SIGN_IN_URL}
            target="_blank"
            rel="noopener noreferrer"
            className={dockLinkClass}
          >
            进入炬灵
          </a>

          <span
            aria-current="page"
            data-testid="current-page-torchlink-pill"
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-[12.5px] font-semibold whitespace-nowrap shrink-0 ${
              isDark
                ? 'bg-[#EA7317]/20 text-[#FDBA74] ring-1 ring-[#EA7317]/40'
                : 'bg-[#D95B16]/[0.12] text-[#B8470C] ring-1 ring-[#D95B16]/25'
            }`}
          >
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                isDark ? 'bg-[#EA7317]' : 'bg-[#D95B16]'
              }`}
            />
            <span>进入炬联</span>
          </span>

          <a
            href={TORCHLINK_DOCS_URL}
            target="_blank"
            rel="noopener noreferrer"
            className={dockLinkClass}
          >
            产品文档
          </a>
        </nav>
      </div>
    </div>
  );
}
