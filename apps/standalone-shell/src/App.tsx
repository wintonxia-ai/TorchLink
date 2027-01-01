import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import * as Popover from '@radix-ui/react-popover';
import {
  createControlPlaneHeartbeat,
  FALLBACK_ESCAPE_CARD,
  HostContext,
  isMockScenarioController,
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
  type AppRouteId,
  type ComposeRequestPreset,
  type ControlPlaneHealth,
  type DataAdapter,
  type HostNavigationParams,
  type MailboxSyncHealth,
  type MockScenarioId,
  type SessionUser,
} from '@torchlink/core-sdk';
import { isAuthSessionController } from '@torchlink/http-adapter';
import {
  BotIdentityApp,
  CalendarApp,
  ComposeDialog,
  ContactsApp,
  ControlPlaneOfflineBar,
  formatHumanDisplayName,
  MailApp,
} from '@torchlink/views';
import {
  Calendar,
  ChevronDown,
  IdCard,
  LogOut,
  Mail,
  Moon,
  Search,
  SlidersHorizontal,
  Sun,
  Users,
  X,
} from 'lucide-react';
import {
  applyTorchlinkTheme,
  persistTorchlinkTheme,
  type ResolvedThemeMode,
} from './theme';
import {
  isSafeTorchLinkGitHubUrl,
  resolveTorchlinkPublicGithubUrl,
  StandaloneLoginPage,
} from './components/StandaloneLoginPage';
import './styles/standalone-theme.css';

export { isSafeTorchLinkGitHubUrl, resolveTorchlinkPublicGithubUrl };

export interface StandaloneShellAppProps {
  adapter: DataAdapter;
  initialApp?: AppRouteId;
  /** 可选覆盖登录页公开 GitHub 仓地址（默认读取 import.meta.env.VITE_TORCHLINK_GITHUB_URL） */
  publicGithubUrlRaw?: string;
}

const RAIL_ITEMS: { id: AppRouteId; label: string; icon: typeof Mail }[] = [
  { id: 'mail', label: '邮件', icon: Mail },
  { id: 'calendar', label: '日历', icon: Calendar },
  { id: 'contacts', label: '联系人', icon: Users },
  { id: 'bots', label: '我的 Bot', icon: IdCard },
];

const SEARCH_PLACEHOLDERS: Record<AppRouteId, string> = {
  mail: '搜索邮件主题、发件人或标签...',
  calendar: '搜索日程或受邀人...',
  contacts: '搜索联系人姓名、企业或邮箱...',
  bots: '搜索我的 Bot 名称或邮箱...',
};

function readInitialDomTheme(): ResolvedThemeMode {
  if (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark') {
    return 'dark';
  }
  return 'light';
}

export function StandaloneShellApp({
  adapter,
  initialApp = 'mail',
  publicGithubUrlRaw,
}: StandaloneShellAppProps) {
  const [activeApp, setActiveApp] = useState<AppRouteId>(initialApp);
  const [themeMode, setThemeMode] = useState<ResolvedThemeMode>(readInitialDomTheme);
  const [globalSearch, setGlobalSearch] = useState('');
  const [navParams, setNavParams] = useState<HostNavigationParams | undefined>(undefined);

  const [session, setSession] = useState<SessionUser | null>(null);
  const [health, setHealth] = useState<ControlPlaneHealth | null>(null);
  const [syncHealth, setSyncHealth] = useState<MailboxSyncHealth | null>(null);
  const [bootError, setBootError] = useState<{ code: string; message: string } | null>(null);

  const [composeOpen, setComposeOpen] = useState(false);
  const [composePreset, setComposePreset] = useState<ComposeRequestPreset | null>(null);
  const [scenarioMenuOpen, setScenarioMenuOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const sessionLoadedRef = useRef(false);
  const shellHealthSeqRef = useRef(0);

  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginSubmitting, setLoginSubmitting] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);

  // 同步 Torchling V3 双主题 DOM 属性（不触碰认证 Storage）
  useEffect(() => {
    applyTorchlinkTheme(themeMode);
  }, [themeMode]);

  const handleToggleTheme = useCallback(() => {
    setThemeMode((prev) => {
      const next: ResolvedThemeMode = prev === 'dark' ? 'light' : 'dark';
      persistTorchlinkTheme(next);
      return next;
    });
  }, []);

  const authController = useMemo(
    () => (isAuthSessionController(adapter) ? adapter : null),
    [adapter],
  );

  // P0-3：编译期裁剪！生产 build:prod 下 __TORCHLINK_MOCK_ENABLED__ === false，彻底消除 mockController 分支
  const mockController =
    __TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter) ? adapter : null;
  const [currentScenario, setCurrentScenario] = useState<MockScenarioId | null>(() =>
    __TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter)
      ? adapter.getCurrentScenario()
      : null,
  );

  const onWorkspaceForbidden = useCallback((err: TorchLinkHttpError) => {
    if (
      err.code === '401_UNAUTHENTICATED' ||
      shouldTriggerWorkspaceForbiddenLockout(err, {
        source: 'sub_api',
        sessionLoaded: sessionLoadedRef.current,
      })
    ) {
      sessionLoadedRef.current = false;
      setSession(null);
      setHealth(null);
      setSyncHealth(null);
      setBootError({ code: err.code, message: err.message });
    }
  }, []);

  const refreshShellHealth = useCallback(async () => {
    const seq = ++shellHealthSeqRef.current;
    if (!sessionLoadedRef.current) {
      setBootError(null);
    }
    let me: SessionUser;
    try {
      me = await adapter.getSessionMe();
    } catch (err) {
      if (seq !== shellHealthSeqRef.current) return;
      if (
        err instanceof TorchLinkHttpError &&
        (err.code === '401_UNAUTHENTICATED' ||
          shouldTriggerWorkspaceForbiddenLockout(err, {
            source: 'session',
            sessionLoaded: sessionLoadedRef.current,
          }))
      ) {
        sessionLoadedRef.current = false;
        setSession(null);
        setHealth(null);
        setSyncHealth(null);
        setBootError({ code: err.code, message: err.message });
        return;
      }
      if (err instanceof TorchLinkHttpError && err.code === '403_FORBIDDEN' && sessionLoadedRef.current) {
        return;
      }
      setHealth((prev) => ({
        status: 'offline',
        lastHeartbeatAt: prev?.lastHeartbeatAt || '冷启动未连通',
        offlineMessage: '连接已中断 · 界面离线不代表 Bot 已停发',
        escapeCard: prev?.escapeCard || FALLBACK_ESCAPE_CARD,
      }));
      return;
    }

    if (seq !== shellHealthSeqRef.current) return;
    sessionLoadedRef.current = true;
    setBootError(null);
    setSession(me);

    const [cpResult, shResult] = await Promise.allSettled([
      adapter.getControlPlaneHealth(),
      adapter.getMailboxSyncHealth(me.mailboxId),
    ]);

    if (seq !== shellHealthSeqRef.current) return;

    for (const res of [cpResult, shResult]) {
      if (res.status === 'rejected') {
        const err = res.reason;
        if (
          err instanceof TorchLinkHttpError &&
          (err.code === '401_UNAUTHENTICATED' ||
            shouldTriggerWorkspaceForbiddenLockout(err, {
              source: 'sub_api',
              sessionLoaded: sessionLoadedRef.current,
            }))
        ) {
          sessionLoadedRef.current = false;
          setSession(null);
          setHealth(null);
          setSyncHealth(null);
          setBootError({ code: err.code, message: err.message });
          return;
        }
      }
    }

    if (cpResult.status === 'fulfilled') {
      setHealth(cpResult.value);
    } else {
      setHealth((prev) => ({
        status: 'offline',
        lastHeartbeatAt: prev?.lastHeartbeatAt || '冷启动未连通',
        offlineMessage: '连接已中断 · 界面离线不代表 Bot 已停发',
        escapeCard: prev?.escapeCard || FALLBACK_ESCAPE_CARD,
      }));
    }

    if (shResult.status === 'fulfilled') {
      setSyncHealth(shResult.value);
    } else {
      setSyncHealth(
        (prev) =>
          prev ?? {
            mailboxId: me.mailboxId,
            mailboxAddress: me.mailboxAddress,
            overallState: 'error',
            summaryText: '邮箱同步状态暂不可用',
            lastSyncedAt: '未同步',
            directories: [],
          },
      );
    }
  }, [adapter]);

  useEffect(() => {
    void refreshShellHealth();
  }, [refreshShellHealth, refreshSignal]);

  // 控制面心跳守护
  useEffect(() => {
    if (!health || !session) return;
    const monitor = createControlPlaneHeartbeat(adapter, health, {
      intervalMs: 20000,
      onHealthUpdate: (next) => setHealth(next),
    });
    monitor.start();
    return () => monitor.stop();
  }, [adapter, Boolean(health), Boolean(session)]);

  const navigateToApp = useCallback((app: AppRouteId, params?: HostNavigationParams) => {
    setNavParams(params);
    setActiveApp(app);
  }, []);

  const openCompose = useCallback((preset?: ComposeRequestPreset) => {
    setComposePreset(preset ?? { mode: 'new', senderMode: 'human' });
    setComposeOpen(true);
  }, []);

  const handleLoginSubmit = useCallback(
    async (e: FormEvent<HTMLFormElement>) => {
      e.preventDefault();
      if (!authController || loginSubmitting) return;
      const username = loginUsername.trim();
      if (!username || !loginPassword) {
        setLoginError('请输入用户名与密码');
        return;
      }
      setLoginSubmitting(true);
      setLoginError(null);
      try {
        await authController.login({ username, password: loginPassword });
        setLoginPassword('');
        setLoginError(null);
        await refreshShellHealth();
      } catch (err) {
        setLoginError(err instanceof Error ? err.message : '登录失败，请稍后重试');
      } finally {
        setLoginSubmitting(false);
      }
    },
    [authController, loginSubmitting, loginUsername, loginPassword, refreshShellHealth],
  );

  const handleLogout = useCallback(async () => {
    if (!authController || loggingOut) return;
    setLoggingOut(true);
    try {
      await authController.logout();
    } catch {
      // 即使远端会话已过期或网络异常，仍清空本地状态并回到登录页
    } finally {
      setLoggingOut(false);
      setAccountMenuOpen(false);
      setComposeOpen(false);
      setGlobalSearch('');
      setNavParams(undefined);
      setSession(null);
      sessionLoadedRef.current = false;
      setHealth(null);
      setSyncHealth(null);
      setLoginUsername('');
      setLoginPassword('');
      setLoginError(null);
      setBootError({
        code: '401_UNAUTHENTICATED',
        message: '已安全退出登录，请重新登录',
      });
    }
  }, [authController, loggingOut]);

  const hostValue = useMemo(() => {
    if (!session || !health || !syncHealth) return null;
    return {
      adapter,
      dataMode: adapter.mode,
      runtimeMode: adapter.mode,
      milestoneMode: 'standalone_local' as const,
      hostKind: 'standalone' as const,
      resolvedTheme: themeMode,
      hostTokensInherited: true,
      session,
      controlPlaneHealth: health,
      syncHealth,
      activeApp,
      globalSearch,
      setGlobalSearch,
      navigateToApp,
      navigationParams: navParams,
      clearNavigationParams: () => setNavParams(undefined),
      openCompose,
      composeOpen,
      refreshShellHealth,
      onWorkspaceForbidden,
    };
  }, [
    adapter,
    themeMode,
    session,
    health,
    syncHealth,
    activeApp,
    globalSearch,
    navigateToApp,
    navParams,
    openCompose,
    composeOpen,
    refreshShellHealth,
    onWorkspaceForbidden,
  ]);

  if (bootError) {
    if (bootError.code === '401_UNAUTHENTICATED' && authController) {
      return (
        <StandaloneLoginPage
          themeMode={themeMode}
          onToggleTheme={handleToggleTheme}
          username={loginUsername}
          password={loginPassword}
          submitting={loginSubmitting}
          error={loginError}
          onUsernameChange={setLoginUsername}
          onPasswordChange={setLoginPassword}
          onSubmit={(e) => void handleLoginSubmit(e)}
          publicGithubUrlRaw={publicGithubUrlRaw}
        />
      );
    }

    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--canvas)] text-[var(--foreground)] p-6">
        <div
          role="alert"
          className="max-w-md w-full rounded-[14px] border border-[var(--warning-border)] bg-[var(--card)] p-6 shadow-[var(--shadow-card)] text-center space-y-3"
        >
          <div className="text-base font-bold text-[var(--foreground)]">
            {bootError.code === '403_FORBIDDEN'
              ? '权限隔离提示（403）'
              : '登录会话已失效（401）'}
          </div>
          <p className="text-xs text-[var(--muted-foreground)]">{bootError.message}</p>
          <div className="flex items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => void refreshShellHealth()}
              className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
            >
              重试连接
            </button>
            {bootError.code === '403_FORBIDDEN' && authController && (
              <button
                type="button"
                disabled={loggingOut}
                onClick={() => void handleLogout()}
                className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-4 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                {loggingOut ? '正在退出...' : '退出当前账号'}
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  if (!hostValue || !session || !health) {
    if (health?.status === 'offline') {
      return (
        <div className="min-h-screen flex flex-col bg-[var(--canvas)] text-[var(--foreground)]">
          <ControlPlaneOfflineBar
            health={health}
            onRetry={() => void refreshShellHealth()}
            defaultOpenEscapeCard
          />
          <div className="flex-1 flex items-center justify-center p-6 text-sm text-[var(--muted-foreground)]">
            当前无法连接控制面，已展示预缓存服务商后台逃生指引（写操作已暂停）。
          </div>
        </div>
      );
    }
    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--canvas)] text-sm text-[var(--muted-foreground)]">
        正在启动 TorchLink 炬联工作区...
      </div>
    );
  }

  return (
    <HostContext.Provider value={hostValue}>
      <div className="min-h-screen md:h-screen md:overflow-hidden flex flex-col bg-[var(--canvas)] text-[var(--foreground)]">
        {/* 共享控制面失联诚实红条 + 零明文逃生卡（P0-4） */}
        <ControlPlaneOfflineBar health={health} onRetry={() => void refreshShellHealth()} />

        {/* 顶部栏（对齐炬灵 V3：统一 52px 高度、无冗余副标题、动态搜索提示） */}
        <header className="min-h-[52px] md:h-[52px] shrink-0 flex flex-wrap md:flex-nowrap items-center justify-between gap-2.5 px-3.5 py-1.5 bg-[var(--dialog)] border-b border-[var(--border)]">
          <div className="flex items-center gap-2.5 shrink-0">
            <img
              src="/torchling-icon-3d-512.png"
              alt="TorchLink 炬联"
              data-testid="workspace-brand-logo"
              draggable={false}
              className="h-8 w-8 object-contain select-none shrink-0"
            />
            <div className="text-[15px] font-bold text-[var(--foreground)] leading-tight whitespace-nowrap">
              TorchLink 炬联
            </div>
          </div>

          <div className="flex-1 min-w-[200px] max-w-xl">
            <label className="flex items-center gap-2 rounded-full bg-[var(--muted)] px-3.5 py-1.5 border border-[var(--border)] focus-within:bg-[var(--card)] focus-within:border-[var(--ring)] focus-within:shadow-sm">
              <Search className="w-4 h-4 text-[var(--faint-foreground)] shrink-0" />
              <input
                type="search"
                aria-label="全局搜索"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder={SEARCH_PLACEHOLDERS[activeApp]}
                className="w-full min-w-0 bg-transparent text-[13px] text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:outline-none"
              />
              {globalSearch && (
                <button
                  type="button"
                  aria-label="清空搜索"
                  onClick={() => setGlobalSearch('')}
                  className="text-[var(--faint-foreground)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                >
                  <X className="w-3.5 h-3.5 shrink-0" />
                </button>
              )}
            </label>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* P0-3：编译期裁剪！生产 build:prod 下物理移除演练场景菜单与所有相关字符串 */}
            {__TORCHLINK_MOCK_ENABLED__ && mockController && (
              <Popover.Root open={scenarioMenuOpen} onOpenChange={setScenarioMenuOpen}>
                <Popover.Trigger asChild>
                  <button
                    type="button"
                    aria-label="切换演练场景"
                    className="inline-flex items-center gap-1.5 rounded-full border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-medium text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                  >
                    <SlidersHorizontal className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                    <span>演练场景</span>
                    <ChevronDown className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                  </button>
                </Popover.Trigger>
                <Popover.Portal>
                  <Popover.Content
                    align="end"
                    sideOffset={8}
                    className="z-50 w-80 rounded-[14px] border border-[var(--border)] bg-[var(--popover)] p-2 shadow-[var(--shadow-popover)] text-[var(--foreground)]"
                  >
                    <div className="px-2.5 py-1.5 text-[11px] font-bold text-[var(--muted-foreground)]">
                      原型演练场景（仅 Mock 模式可见）
                    </div>
                    <div className="space-y-1">
                      {mockController.getAvailableScenarios().map((sc) => {
                        const active = sc.id === currentScenario;
                        return (
                          <button
                            key={sc.id}
                            type="button"
                            onClick={() => {
                              mockController.setScenario(sc.id);
                              setCurrentScenario(sc.id);
                              setScenarioMenuOpen(false);
                              setGlobalSearch('');
                              setNavParams(undefined);
                              setRefreshSignal((n) => n + 1);
                            }}
                            className={`w-full rounded-[10px] px-3 py-2 text-left border ${
                              active
                                ? 'bg-[var(--sidebar-accent)] text-[var(--sidebar-accent-foreground)] border-[var(--jade-border)]'
                                : 'hover:bg-[var(--muted)] text-[var(--foreground)] border-transparent'
                            }`}
                          >
                            <div className="text-xs font-bold">{sc.title}</div>
                            <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                              {sc.subtitle}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </Popover.Content>
                </Popover.Portal>
              </Popover.Root>
            )}

            <Popover.Root open={accountMenuOpen} onOpenChange={setAccountMenuOpen}>
              <Popover.Trigger asChild>
                <button
                  type="button"
                  aria-label="当前账号菜单"
                  className="inline-flex items-center gap-2 rounded-full border border-[var(--input)] bg-[var(--card)] py-1 pl-1.5 pr-3 hover:bg-[var(--muted)] text-left whitespace-nowrap shrink-0"
                >
                  <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--primary)] text-xs font-bold text-[var(--primary-foreground)]">
                    {session.avatarText}
                  </span>
                  <div className="leading-tight hidden sm:block">
                    <div className="text-xs font-semibold text-[var(--foreground)]">
                      {formatHumanDisplayName(session.name, session.userId)} · {session.title}
                    </div>
                    <div className="text-[10.5px] text-[var(--muted-foreground)]">
                      {session.mailboxAddress}
                    </div>
                  </div>
                  <ChevronDown className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                </button>
              </Popover.Trigger>
              <Popover.Portal>
                <Popover.Content
                  align="end"
                  sideOffset={8}
                  className="z-50 w-64 rounded-[14px] border border-[var(--border)] bg-[var(--popover)] p-3 shadow-[var(--shadow-popover)] text-[var(--foreground)] space-y-2.5"
                >
                  <div className="flex items-center gap-2.5 pb-2 border-b border-[var(--border)]">
                    <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[var(--primary)] text-sm font-bold text-[var(--primary-foreground)]">
                      {session.avatarText}
                    </span>
                    <div className="min-w-0">
                      <div className="text-xs font-bold text-[var(--foreground)] truncate">
                        {formatHumanDisplayName(session.name, session.userId)} · {session.title}
                      </div>
                      <div className="text-[11px] text-[var(--muted-foreground)] truncate">
                        {session.mailboxAddress}
                      </div>
                      <div className="text-[10.5px] text-[var(--faint-foreground)] truncate mt-0.5">
                        {session.orgName}
                      </div>
                    </div>
                  </div>
                  {authController && (
                    <button
                      type="button"
                      disabled={loggingOut}
                      onClick={() => void handleLogout()}
                      className="w-full inline-flex items-center justify-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--destructive-bg)] hover:text-[var(--destructive-fg)] hover:border-[var(--destructive-border)] disabled:opacity-60 whitespace-nowrap shrink-0"
                    >
                      <LogOut className="w-3.5 h-3.5 shrink-0" />
                      <span>{loggingOut ? '正在退出...' : '退出登录'}</span>
                    </button>
                  )}
                </Popover.Content>
              </Popover.Portal>
            </Popover.Root>
          </div>
        </header>

        {/* 主体工作区：左侧 68px 炬灵风导轨 + 右侧主内容容器（桌面端视口锁定，内部各列独立滚动） */}
        <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-[68px_1fr]">
          <aside className="flex md:flex-col items-center justify-between gap-2 py-2 px-1 bg-[var(--sidebar)] border-b md:border-b-0 md:border-r border-[var(--sidebar-border)] shrink-0">
            <nav
              aria-label="主应用导航"
              className="flex md:flex-col items-center justify-around md:justify-start gap-1.5 flex-1 md:flex-initial w-full md:w-auto"
            >
              {RAIL_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeApp === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => setActiveApp(item.id)}
                    className={`relative flex flex-col items-center justify-center gap-1 w-[60px] py-2 rounded-[10px] text-[11px] font-semibold whitespace-nowrap shrink-0 ${
                      isActive
                        ? 'bg-[var(--primary-soft)] text-[var(--gold-fg)]'
                        : 'text-[var(--sidebar-foreground)]/75 hover:bg-[var(--sidebar-accent)] hover:text-[var(--sidebar-foreground)]'
                    }`}
                  >
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="hidden md:block absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-[var(--primary)]"
                      />
                    )}
                    <Icon className="w-[18px] h-[18px] shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            <div className="md:mt-auto md:pt-2 md:border-t md:border-[var(--sidebar-border)] flex items-center justify-center shrink-0">
              <button
                type="button"
                data-testid="theme-toggle-btn"
                aria-label={themeMode === 'dark' ? '切换为浅色主题' : '切换为深色主题'}
                title={themeMode === 'dark' ? '切换为浅色主题' : '切换为深色主题'}
                onClick={handleToggleTheme}
                className="inline-flex h-10 w-10 items-center justify-center rounded-[10px] border border-[var(--sidebar-border)] bg-[var(--card)]/70 text-[var(--sidebar-foreground)]/80 hover:bg-[var(--sidebar-accent)] hover:text-[var(--sidebar-accent-foreground)] whitespace-nowrap shrink-0"
              >
                {themeMode === 'dark' ? (
                  <Sun className="w-[18px] h-[18px] shrink-0" />
                ) : (
                  <Moon className="w-[18px] h-[18px] shrink-0" />
                )}
              </button>
            </div>
          </aside>

          <main className="min-w-0 min-h-0 h-full overflow-hidden bg-[var(--background)]">
            {activeApp === 'mail' && <MailApp refreshSignal={refreshSignal} />}
            {activeApp === 'calendar' && <CalendarApp refreshSignal={refreshSignal} />}
            {activeApp === 'contacts' && <ContactsApp refreshSignal={refreshSignal} />}
            {activeApp === 'bots' && <BotIdentityApp refreshSignal={refreshSignal} />}
          </main>
        </div>

        <ComposeDialog
          open={composeOpen}
          preset={composePreset}
          onOpenChange={setComposeOpen}
          onSentOrSaved={() => setRefreshSignal((n) => n + 1)}
          theme={themeMode}
          hostTokensInherited
        />
      </div>
    </HostContext.Provider>
  );
}
