import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  computeDeterministicDigest,
  createControlPlaneHeartbeat,
  extractTorchLinkHttpErrorDetails,
  FALLBACK_ESCAPE_CARD,
  HostContext,
  isRevocationUnconfirmed,
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
  type AppRouteId,
  type BotIdentityRecord,
  type ComposeRequestPreset,
  type ControlPlaneHealth,
  type DataAdapter,
  type HostNavigationParams,
  type MailboxSyncHealth,
  type MailMessage,
  type MailThread,
  type ReadOnlyDeadline,
  type SessionUser,
  type TorchlingHostActionRequest,
  type TorchlingHostActionResult,
  type TorchlingHostActionType,
  type TorchlingHostCapabilities,
  type TorchlingMountHandle,
  type TorchlingOpenDraftPreset,
  type TorchlingPickMailOptions,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  BotIdentityApp,
  CalendarApp,
  ComposeDialog,
  ContactsApp,
  ControlPlaneOfflineBar,
  MailApp,
  MailTemplateStudioDialog,
} from '@torchlink/views';
import { ArrowUpRight, FileText, IdCard, Mail, Search, Users, X } from 'lucide-react';
import { useResolvedHostTheme, type ResolvedTheme } from './theme-utils';

export type TorchlingHostMode = 'standalone' | 'torchling-embedded';

type EmbeddedSubTab = 'mail' | 'contacts' | 'ledger';

export interface TorchlingMountProps {
  /** 由炬灵宿主注入的数据适配器；缺省时自动按 apiBaseUrl 创建 HttpDataAdapter */
  adapter?: DataAdapter;
  /** 嵌入态默认指向同源代理 /api/v1/torchlink（未显式传入 adapter 时生效） */
  apiBaseUrl?: string;
  /** 挂载模式：standalone（默认兼容）或 torchling-embedded（收敛为 /w/mail，零重叠组件） */
  hostMode?: TorchlingHostMode;
  /** 由炬灵主导航控制当前显示的应用（嵌入模式默认 mail） */
  activeApp?: AppRouteId;
  /** 回调通知炬灵宿主切换导航 */
  onNavigateApp?: (app: AppRouteId) => void;
  /** 嵌入模式下触发 Bot 管理/旧路径时，回跳炬灵组织管理 */
  onNavigateToHostOrgBot?: (botId?: string) => void;
  /** 由炬灵任务系统注入的只读截止标尺（绝不可在日历中被修改） */
  readOnlyDeadlines?: ReadOnlyDeadline[];
  /** 外部只读任务源断连时展示轻标提醒 */
  milestoneSourceDisconnected?: boolean;
  /** 可选由炬灵顶栏传入的全局搜索词 */
  globalSearch?: string;
  onGlobalSearchChange?: (q: string) => void;
  /** 可选显式传入宿主主题；缺省时自动被动跟随宿主 document.documentElement.dataset.theme */
  theme?: ResolvedTheme;
  /** V2.15: 宿主声明的协同能力开关（未开启时不渲染任何额外动作按钮，100% 向后兼容） */
  hostCapabilities?: TorchlingHostCapabilities;
  /** V2.15: Keep-Alive 可见性门控（默认 true；为 false 时立即停轮询并中止在途心跳与静默拉信） */
  visible?: boolean;
  /** V2.15: 统一版本化宿主动作回调（严禁携带 JWT、Cookie、完整 HTML 正文或文件字节） */
  onHostAction?: (
    request: TorchlingHostActionRequest,
  ) => Promise<TorchlingHostActionResult | void> | TorchlingHostActionResult | void;
}

function createBridgeId(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID()}`;
  }
  return `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

function buildTruncatedPlainSnippet(bodyText?: string, bodyHtml?: string, maxLen = 280): string {
  const source =
    bodyText && bodyText.trim().length > 0
      ? bodyText
      : (bodyHtml ?? '')
          .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
          .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');
  const cleaned = source
    .replace(/<[^>]+>/g, ' ')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1))}…`;
}

function buildAdvertisedHostActions(capabilities?: TorchlingHostCapabilities): TorchlingHostActionType[] {
  const actions: TorchlingHostActionType[] = ['mail.ready', 'mail.sessionInvalid', 'mail.draftSaved'];
  if (capabilities?.toTask) actions.push('mail.toTask');
  if (capabilities?.toSchedule) actions.push('mail.toSchedule');
  if (capabilities?.saveAttachment) actions.push('mail.saveAttachment');
  if (capabilities?.pickMail) actions.push('mail.referenceSelected');
  if (capabilities?.calendarInvite) actions.push('mail.inviteStatus');
  return actions;
}

interface PendingPickMailState {
  requestId: string;
  title: string;
  initialQuery: string;
  resolve: (result: TorchlingHostActionResult) => void;
}

/**
 * 嵌入模式次级抽屉视图：企业名片与交接记录（严禁包含任何新建/审批/停用 Bot 表单）
 */
function EmbeddedBusinessCardRecords({
  adapter,
  onNavigateToHostOrgBot,
}: {
  adapter: DataAdapter;
  onNavigateToHostOrgBot?: (botId?: string) => void;
}) {
  const [bots, setBots] = useState<BotIdentityRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    adapter
      .listBots()
      .then((list) => {
        if (!cancelled) {
          setBots(list);
          setError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : '加载企业名片与交接记录失败');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [adapter]);

  return (
    <div
      data-testid="embedded-verification-ledger"
      className="h-full overflow-y-auto bg-[var(--background)] p-5 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-bold text-[var(--foreground)]">
            企业名片与交接记录
          </h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            成员邮箱的创建、审批与停用由组织管理统一维护；此处可查看对外名片状态与历史交接记录。
          </p>
        </div>
        {onNavigateToHostOrgBot && (
          <button
            type="button"
            onClick={() => onNavigateToHostOrgBot()}
            className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
          >
            前往组织管理
            <ArrowUpRight className="w-3.5 h-3.5 shrink-0" />
          </button>
        )}
      </div>

      {loading ? (
        <div className="p-6 text-center text-xs text-[var(--muted-foreground)]">
          正在加载名片与交接记录…
        </div>
      ) : error ? (
        <div
          role="alert"
          className="rounded-[12px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] p-4 text-xs text-[var(--destructive-fg)]"
        >
          {error}
        </div>
      ) : bots.length === 0 ? (
        <div className="rounded-[14px] bg-[var(--card)] p-6 text-center text-xs text-[var(--muted-foreground)] shadow-[var(--shadow-card)]">
          当前空间暂无已开通对外邮箱的成员记录。
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          {bots.map((bot) => {
            const unconfirmed = (bot.handover?.revocations ?? []).filter((r) =>
              isRevocationUnconfirmed(r.state),
            ).length;
            return (
              <div
                key={bot.id}
                className="rounded-[14px] bg-[var(--card)] p-4 shadow-[var(--shadow-card)] space-y-2 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-bold text-[var(--foreground)] truncate">{bot.name}</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)] truncate">
                      {bot.mailbox}
                    </div>
                  </div>
                  {onNavigateToHostOrgBot && (
                    <button
                      type="button"
                      onClick={() => onNavigateToHostOrgBot(bot.id)}
                      className="inline-flex items-center gap-1 rounded-[8px] bg-[var(--secondary)] px-2.5 py-1 text-[11px] font-semibold text-[var(--secondary-foreground)] hover:opacity-90 whitespace-nowrap shrink-0"
                    >
                      查看成员详情
                      <ArrowUpRight className="w-3 h-3 shrink-0" />
                    </button>
                  )}
                </div>
                <div className="text-[11px] text-[var(--muted-foreground)]">
                  对外名片说明：{bot.e2PublicCard.selfAssertedNote}
                </div>
                <div className="text-[11px] text-[var(--faint-foreground)] truncate">
                  安全证书：
                  {bot.certificate
                    ? `${bot.certificate.status === 'active' ? '有效' : '已吊销'} · ${bot.certificate.sha256Fingerprint.slice(0, 23)}…`
                    : '未签发'}
                </div>
                <div className="text-[11px] text-[var(--faint-foreground)]">
                  历史交接记录：
                  {bot.handover
                    ? `${bot.handover.stoppedAt} 已停用交接（待核通道 ${unconfirmed} 项）`
                    : '运行中，暂无停用交接记录'}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/**
 * 嵌入炬灵工作台的预构建挂载壳（V2.15 宿主协同桥接 2.6.0 版）：
 * - 严格作用域化于 `.torchlink-mount-root`，零全局 `:root` 或通配符污染；
 * - 绝不覆盖宿主 `document.documentElement.dataset.theme`，自动被动继承宿主方案 A Tokens；
 * - 支持 Keep-Alive `visible` 后台停轮询、心跳撤权透传 `mail.sessionInvalid`、`mail.ready`、
 *   命令式 `TorchlingMountHandle`（`openDraft`/`pickMail`/`focusThread`/`refresh`）与能力门控宿主协作动作；
 * - 当 `hostMode === 'torchling-embedded'` 时：
 *   - 彻底隐藏独立的「我的 Bot」建审名录与新建/审批/停用表单，收到旧路径自动回跳 `onNavigateToHostOrgBot`；
 *   - 收敛为 `/w/mail` 清爽工作区（邮件收发 + 外部联系人 + 品牌邮件模板工作室 + 对外核验/交接只读台账），
 *     不绘制第二套顶栏或 68px 导轨；
 *   - ComposeDialog 与轻量选邮浮层置于带 `data-theme={resolvedTheme}` 的 `.torchlink-mount-root` 内确保受控 `theme` 生效。
 */
export const TorchlingMount = forwardRef<TorchlingMountHandle, TorchlingMountProps>(
  function TorchlingMount(
    {
      adapter: injectedAdapter,
      apiBaseUrl = '/api/v1/torchlink',
      hostMode = 'standalone',
      activeApp = 'mail',
      onNavigateApp,
      onNavigateToHostOrgBot,
      readOnlyDeadlines,
      milestoneSourceDisconnected = false,
      globalSearch: controlledSearch,
      onGlobalSearchChange,
      theme: controlledTheme,
      hostCapabilities,
      visible = true,
      onHostAction,
    }: TorchlingMountProps,
    ref,
  ) {
    const defaultHttpAdapter = useMemo(
      () => (injectedAdapter ? null : new HttpDataAdapter({ baseUrl: apiBaseUrl })),
      [injectedAdapter, apiBaseUrl],
    );
    const adapter = injectedAdapter ?? defaultHttpAdapter!;

    const isEmbedded = hostMode === 'torchling-embedded';
    const { resolvedTheme, hostTokensInherited } = useResolvedHostTheme(controlledTheme);

    const [session, setSession] = useState<SessionUser | null>(null);
    const [health, setHealth] = useState<ControlPlaneHealth | null>(null);
    const [syncHealth, setSyncHealth] = useState<MailboxSyncHealth | null>(null);
    const [bootError, setBootError] = useState<{ code: string; message: string } | null>(null);
    const [internalSearch, setInternalSearch] = useState('');
    const [navParams, setNavParams] = useState<HostNavigationParams | undefined>(undefined);
    const [composeOpen, setComposeOpen] = useState(false);
    const [composePreset, setComposePreset] = useState<ComposeRequestPreset | null>(null);
    const [templateStudioOpen, setTemplateStudioOpen] = useState(false);
    const [embeddedTab, setEmbeddedTab] = useState<EmbeddedSubTab>(
      activeApp === 'contacts' ? 'contacts' : 'mail',
    );
    const [refreshSignal, setRefreshSignal] = useState(0);

    // Lightweight pickMail modal state
    const [pickMailState, setPickMailState] = useState<PendingPickMailState | null>(null);
    const [pickMailQuery, setPickMailQuery] = useState('');
    const [pickMailThreads, setPickMailThreads] = useState<MailThread[]>([]);
    const [pickMailLoading, setPickMailLoading] = useState(false);
    const [pickMailError, setPickMailError] = useState<string | null>(null);

    const sessionLoadedRef = useRef(false);
    const shellHealthSeqRef = useRef(0);
    const sessionEpochRef = useRef(0);
    const lastReadyEpochRef = useRef<number | null>(null);
    const lastInvalidEpochRef = useRef<number | null>(null);
    const lastMailboxIdRef = useRef<string | undefined>(undefined);
    const prevVisibleForHeartbeatRef = useRef<boolean>(visible);
    const onHostActionRef = useRef(onHostAction);
    onHostActionRef.current = onHostAction;
    const hostCapabilitiesRef = useRef(hostCapabilities);
    hostCapabilitiesRef.current = hostCapabilities;
    const pendingPickMailRef = useRef<PendingPickMailState | null>(null);

    const emitHostActionSafe = useCallback(
      async (request: TorchlingHostActionRequest): Promise<TorchlingHostActionResult | void> => {
        const handler = onHostActionRef.current;
        if (!handler) return undefined;
        try {
          return await handler(request);
        } catch {
          return undefined;
        }
      },
      [],
    );

    const emitSessionInvalidOnce = useCallback(
      (err: TorchLinkHttpError) => {
        const epoch = sessionEpochRef.current;
        if (lastInvalidEpochRef.current === epoch) return;
        lastInvalidEpochRef.current = epoch;
        const details = extractTorchLinkHttpErrorDetails(err);
        const statusCode =
          err.status ?? (err.code === '401_UNAUTHENTICATED' ? 401 : 403);
        void emitHostActionSafe({
          v: 1,
          type: 'mail.sessionInvalid',
          requestId: createBridgeId('req'),
          nonce: createBridgeId('nonce'),
          issuedAt: new Date().toISOString(),
          ...(lastMailboxIdRef.current ? { mailboxId: lastMailboxIdRef.current } : {}),
          payload: {
            reason: details?.reason ?? err.code,
            statusCode,
            authState: 'invalid',
            sessionEpoch: epoch,
          },
        });
      },
      [emitHostActionSafe],
    );

    const settlePickMailCancelled = useCallback(() => {
      const pending = pendingPickMailRef.current;
      if (!pending) return;
      pendingPickMailRef.current = null;
      setPickMailState(null);
      pending.resolve({
        v: 1,
        type: 'host.action.result',
        requestId: pending.requestId,
        status: 'cancelled',
      });
    }, []);

    const triggerSessionInvalidLockout = useCallback(
      (err: TorchLinkHttpError) => {
        // V2.15 P2-5: Settle any open pickMail Promise immediately on auth lockout so it never hangs
        settlePickMailCancelled();
        sessionLoadedRef.current = false;
        setSession(null);
        setBootError({ code: err.code, message: err.message });
        emitSessionInvalidOnce(err);
      },
      [emitSessionInvalidOnce, settlePickMailCancelled],
    );

    // Ensure any pending pickMail Promise settles with 'cancelled' on unmount (NEVER leaks/hangs)
    useEffect(() => {
      return () => {
        const pending = pendingPickMailRef.current;
        if (pending) {
          pendingPickMailRef.current = null;
          pending.resolve({
            v: 1,
            type: 'host.action.result',
            requestId: pending.requestId,
            status: 'cancelled',
          });
        }
      };
    }, []);

    // If embedded host passes activeApp='bots', notify host org-bot route rather than rendering Bot creation/approval forms
    useEffect(() => {
      if (!isEmbedded) return;
      if (activeApp === 'bots') {
        onNavigateToHostOrgBot?.();
      } else if (activeApp === 'contacts') {
        setEmbeddedTab('contacts');
      } else if (activeApp === 'mail') {
        setEmbeddedTab('mail');
      }
    }, [isEmbedded, activeApp, onNavigateToHostOrgBot]);

    const globalSearch = controlledSearch ?? internalSearch;
    const setGlobalSearch = onGlobalSearchChange ?? setInternalSearch;

    const onWorkspaceForbidden = useCallback(
      (err: TorchLinkHttpError) => {
        if (
          err.code === '401_UNAUTHENTICATED' ||
          shouldTriggerWorkspaceForbiddenLockout(err, {
            source: 'sub_api',
            sessionLoaded: sessionLoadedRef.current,
          })
        ) {
          triggerSessionInvalidLockout(err);
        }
      },
      [triggerSessionInvalidLockout],
    );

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
          triggerSessionInvalidLockout(err);
          return;
        }
        // After a valid session is already loaded, ignore transient non-revocation 403s without
        // flashing full-page lockout or switching the active workspace offline.
        if (
          err instanceof TorchLinkHttpError &&
          err.code === '403_FORBIDDEN' &&
          sessionLoadedRef.current
        ) {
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
      const wasLoaded = sessionLoadedRef.current;
      sessionLoadedRef.current = true;
      lastMailboxIdRef.current = me.mailboxId;
      if (!wasLoaded) {
        sessionEpochRef.current += 1;
      }
      const currentEpoch = sessionEpochRef.current;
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
            triggerSessionInvalidLockout(err);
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

      if (lastReadyEpochRef.current !== currentEpoch) {
        lastReadyEpochRef.current = currentEpoch;
        void emitHostActionSafe({
          v: 1,
          type: 'mail.ready',
          requestId: createBridgeId('req'),
          nonce: createBridgeId('nonce'),
          issuedAt: new Date().toISOString(),
          mailboxId: me.mailboxId,
          payload: {
            protocolVersion: 1,
            actions: buildAdvertisedHostActions(hostCapabilitiesRef.current),
            authState: 'authenticated',
            sessionEpoch: currentEpoch,
          },
        });
      }
    }, [adapter, emitHostActionSafe, triggerSessionInvalidLockout]);

    useEffect(() => {
      void refreshShellHealth();
    }, [refreshShellHealth]);

    // V2.15: 20s control-plane heartbeat gated by `visible` + auth revocation passthrough
    useEffect(() => {
      const wasVisible = prevVisibleForHeartbeatRef.current;
      prevVisibleForHeartbeatRef.current = visible;

      if (!visible || !health || !session) return;
      const monitor = createControlPlaneHeartbeat(adapter, health, {
        intervalMs: 20000,
        onHealthUpdate: (next) => setHealth(next),
        onAuthError: (err) => triggerSessionInvalidLockout(err),
      });
      monitor.start();
      if (!wasVisible) {
        void monitor.probe();
      }
      return () => monitor.stop();
    }, [adapter, Boolean(health), Boolean(session), visible, triggerSessionInvalidLockout]);

    const navigateToApp = useCallback(
      (app: AppRouteId, params?: HostNavigationParams) => {
        if (isEmbedded && app === 'bots') {
          onNavigateToHostOrgBot?.(params?.botId);
          return;
        }
        setNavParams(params);
        if (isEmbedded) {
          if (app === 'contacts') setEmbeddedTab('contacts');
          if (app === 'mail') setEmbeddedTab('mail');
        }
        onNavigateApp?.(app);
      },
      [isEmbedded, onNavigateApp, onNavigateToHostOrgBot],
    );

    const openCompose = useCallback((preset?: ComposeRequestPreset) => {
      setComposePreset(preset ?? { mode: 'new', senderMode: 'human' });
      setComposeOpen(true);
    }, []);

    // Load authorized mail list whenever pickMail modal is open or query changes
    useEffect(() => {
      if (!pickMailState) return;
      const controller = new AbortController();
      setPickMailLoading(true);
      setPickMailError(null);
      adapter
        .listMailThreads(
          pickMailQuery.trim() ? { search: pickMailQuery.trim() } : undefined,
          { signal: controller.signal },
        )
        .then((list) => {
          if (!controller.signal.aborted) {
            setPickMailThreads(list);
          }
        })
        .catch((err) => {
          if (controller.signal.aborted) return;
          if (err instanceof TorchLinkHttpError) {
            onWorkspaceForbidden(err);
          }
          setPickMailError(err instanceof Error ? err.message : '加载邮件列表失败');
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setPickMailLoading(false);
          }
        });
      return () => controller.abort();
    }, [adapter, pickMailState, pickMailQuery, onWorkspaceForbidden]);

    const handlePickMailSelect = useCallback(
      async (thread: MailThread, message: MailMessage) => {
        const pending = pendingPickMailRef.current;
        if (!pending) return;
        pendingPickMailRef.current = null;
        setPickMailState(null);

        const mailboxId = session?.mailboxId ?? lastMailboxIdRef.current;
        const snippet = buildTruncatedPlainSnippet(message.bodyText, message.bodyHtml, 280);
        const contentDigest = computeDeterministicDigest({
          threadId: thread.id,
          messageId: message.id,
          subject: thread.subject,
          senderEmail: message.senderEmail,
          sentAtIso: message.sentAtIso,
          snippet,
        });
        const revision =
          thread.revision ??
          computeDeterministicDigest({
            threadId: thread.id,
            messageId: message.id,
            updatedAt: thread.updatedAt ?? message.sentAtIso,
          }).slice(0, 16);
        const defaultResourceRef = `torchlink:mail:${mailboxId ?? 'default'}:${thread.id}:${message.id}`;

        const hostResult = await emitHostActionSafe({
          v: 1,
          type: 'mail.referenceSelected',
          requestId: pending.requestId,
          nonce: createBridgeId('nonce'),
          issuedAt: new Date().toISOString(),
          ...(mailboxId ? { mailboxId } : {}),
          threadId: thread.id,
          messageId: message.id,
          revision,
          payload: {
            subject: thread.subject,
            senderEmail: message.senderEmail,
            senderDisplay: message.senderDisplay,
            sentAtIso: message.sentAtIso,
            snippet,
            contentDigest,
            attachmentsMeta: message.attachments.map((a) => ({
              id: a.id,
              name: a.name,
              contentType: a.contentType,
              sizeLabel: a.sizeLabel,
              ...(typeof a.sizeBytes === 'number' ? { byteLength: a.sizeBytes } : {}),
              sha256: a.sha256,
            })),
          },
        });

        pending.resolve({
          v: 1,
          type: 'host.action.result',
          requestId: pending.requestId,
          status: hostResult?.status ?? 'created',
          resourceRef: hostResult?.resourceRef ?? defaultResourceRef,
          ...(hostResult?.errorCode ? { errorCode: hostResult.errorCode } : {}),
          ...(hostResult?.message ? { message: hostResult.message } : {}),
        });
      },
      [emitHostActionSafe, session?.mailboxId],
    );

    // Handle Escape key while pickMail modal is open
    useEffect(() => {
      if (!pickMailState) return;
      const onKeyDown = (ev: KeyboardEvent) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          settlePickMailCancelled();
        }
      };
      window.addEventListener('keydown', onKeyDown);
      return () => window.removeEventListener('keydown', onKeyDown);
    }, [pickMailState, settlePickMailCancelled]);

    useImperativeHandle(
      ref,
      () => ({
        openDraft(preset?: TorchlingOpenDraftPreset) {
          // Safe prefill only: NEVER auto-sends mail
          openCompose({
            mode: preset?.mode ?? 'new',
            draftId: preset?.id,
            threadId: preset?.threadId,
            senderMode: preset?.senderMode ?? 'human',
            to: Array.isArray(preset?.to) ? preset.to.join(', ') : '',
            cc: Array.isArray(preset?.cc) ? preset.cc.join(', ') : '',
            subject: preset?.subject ?? '',
            body: preset?.body ?? '',
          });
        },
        pickMail(options?: TorchlingPickMailOptions): Promise<TorchlingHostActionResult> {
          // Concurrent invocation: immediately settle previous pending pickMail with 'cancelled'
          if (pendingPickMailRef.current) {
            const prev = pendingPickMailRef.current;
            pendingPickMailRef.current = null;
            prev.resolve({
              v: 1,
              type: 'host.action.result',
              requestId: prev.requestId,
              status: 'cancelled',
            });
          }

          const requestId = options?.requestId?.trim() || createBridgeId('pick');
          const initialQuery = options?.query ?? '';
          const title = options?.title?.trim() || '选择要引用的邮件';

          return new Promise<TorchlingHostActionResult>((resolve) => {
            const nextState: PendingPickMailState = {
              requestId,
              title,
              initialQuery,
              resolve,
            };
            pendingPickMailRef.current = nextState;
            setPickMailQuery(initialQuery);
            setPickMailState(nextState);
          });
        },
        focusThread(threadId: string, messageId?: string) {
          if (isEmbedded) {
            setEmbeddedTab('mail');
          }
          onNavigateApp?.('mail');
          setNavParams({ threadId, ...(messageId ? { messageId } : {}) });
        },
        async refresh() {
          await refreshShellHealth();
          setRefreshSignal((n) => n + 1);
        },
      }),
      [isEmbedded, onNavigateApp, openCompose, refreshShellHealth],
    );

    const hostValue = useMemo(() => {
      if (!session || !health || !syncHealth) return null;
      return {
        adapter,
        dataMode: adapter.mode,
        runtimeMode: adapter.mode,
        milestoneMode: 'torchling_injected' as const,
        milestoneSourceDisconnected,
        hostKind: 'torchling' as const,
        hostMode,
        hostVisible: visible,
        hostCapabilities,
        onHostAction,
        resolvedTheme,
        hostTokensInherited,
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
        externalReadOnlyDeadlines: readOnlyDeadlines,
        refreshShellHealth,
        onWorkspaceForbidden,
      };
    }, [
      adapter,
      session,
      health,
      syncHealth,
      activeApp,
      hostMode,
      visible,
      hostCapabilities,
      onHostAction,
      resolvedTheme,
      hostTokensInherited,
      globalSearch,
      setGlobalSearch,
      navigateToApp,
      navParams,
      openCompose,
      composeOpen,
      readOnlyDeadlines,
      milestoneSourceDisconnected,
      refreshShellHealth,
      onWorkspaceForbidden,
    ]);

  const rootDataAttrs = {
    'data-torchling-theme': 'v3',
    'data-theme': resolvedTheme,
    'data-host-mode': hostMode,
    'data-host-tokens': hostTokensInherited ? 'inherited' : 'fallback',
  } as const;

  if (bootError) {
    return (
      <div
        {...rootDataAttrs}
        role="alert"
        className="torchlink-mount-root rounded-[14px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-6 text-center text-sm text-[var(--warning-fg)] space-y-2"
      >
        <div className="font-bold">
          {bootError.code === '403_FORBIDDEN'
            ? isEmbedded
              ? '暂无访问权限（403）'
              : '权限隔离提示（403）'
            : '登录状态已失效（401）'}
        </div>
        <p className="text-xs">{bootError.message}</p>
        <button
          type="button"
          onClick={() => void refreshShellHealth()}
          className="rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
        >
          {isEmbedded ? '重新加载' : '重试连接'}
        </button>
      </div>
    );
  }

  if (!hostValue) {
    if (health?.status === 'offline') {
      return (
        <div
          {...rootDataAttrs}
          className="torchlink-mount-root rounded-[14px] bg-[var(--card)] text-[var(--foreground)] shadow-[var(--shadow-card)] overflow-hidden"
        >
          <ControlPlaneOfflineBar
            health={health}
            onRetry={() => void refreshShellHealth()}
            defaultOpenEscapeCard
          />
          <div className="p-8 text-center text-xs text-[var(--muted-foreground)]">
            {isEmbedded
              ? '当前邮件服务暂不可用，已切换为离线查看模式。'
              : '冷启动未能连接控制面，已进入离线逃生模式（写操作已暂停）。'}
          </div>
        </div>
      );
    }
    return (
      <div
        {...rootDataAttrs}
        className="torchlink-mount-root p-8 text-center text-sm text-[var(--faint-foreground)]"
      >
        {isEmbedded ? (
          <div className="mx-auto max-w-md space-y-2.5 py-6">
            <div className="h-3 w-36 mx-auto rounded-full bg-[var(--muted)] animate-pulse" />
            <div className="text-xs text-[var(--faint-foreground)]">正在加载邮件…</div>
          </div>
        ) : (
          '正在加载邮件…'
        )}
      </div>
    );
  }

  return (
    <HostContext.Provider value={hostValue}>
      <div
        {...rootDataAttrs}
        className="torchlink-mount-root h-full bg-[var(--background)] text-[var(--foreground)] overflow-hidden flex flex-col"
      >
        <ControlPlaneOfflineBar health={health!} onRetry={() => void refreshShellHealth()} />

        {isEmbedded ? (
          <>
            {/* 嵌入模式原生极简切换条（企微邮箱风格：邮件 / 联系人 / 邮件模板；严禁渲染独立 Bot 建审名录） */}
            <div
              data-testid="torchling-embedded-workspace-bar"
              className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 bg-[var(--sidebar)] border-b border-[var(--border)] shrink-0"
            >
              <div className="flex items-center gap-1" role="tablist" aria-label="邮箱视图">
                <button
                  type="button"
                  role="tab"
                  aria-selected={embeddedTab === 'mail'}
                  onClick={() => setEmbeddedTab('mail')}
                  className={`inline-flex items-center gap-1.5 rounded-[10px] px-3 py-1.5 text-xs font-semibold whitespace-nowrap shrink-0 ${
                    embeddedTab === 'mail'
                      ? 'bg-[var(--primary-soft)] text-[var(--gold-fg)]'
                      : 'text-[var(--muted-foreground)] hover:bg-[var(--secondary)] hover:text-[var(--foreground)]'
                  }`}
                >
                  <Mail className="w-3.5 h-3.5 shrink-0" />
                  邮件
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={embeddedTab === 'contacts'}
                  onClick={() => setEmbeddedTab('contacts')}
                  className={`inline-flex items-center gap-1.5 rounded-[10px] px-3 py-1.5 text-xs font-semibold whitespace-nowrap shrink-0 ${
                    embeddedTab === 'contacts'
                      ? 'bg-[var(--primary-soft)] text-[var(--gold-fg)]'
                      : 'text-[var(--muted-foreground)] hover:bg-[var(--secondary)] hover:text-[var(--foreground)]'
                  }`}
                >
                  <Users className="w-3.5 h-3.5 shrink-0" />
                  联系人
                </button>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => setTemplateStudioOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-[10px] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] shadow-[var(--shadow-card)] hover:bg-[var(--secondary)] whitespace-nowrap shrink-0"
                >
                  <FileText className="w-3.5 h-3.5 text-[var(--tone-gold)] shrink-0" />
                  邮件模板
                </button>
                <button
                  type="button"
                  aria-pressed={embeddedTab === 'ledger'}
                  onClick={() =>
                    setEmbeddedTab((prev) => (prev === 'ledger' ? 'mail' : 'ledger'))
                  }
                  className={`inline-flex items-center gap-1 rounded-[10px] px-2.5 py-1.5 text-[11.5px] font-medium whitespace-nowrap shrink-0 ${
                    embeddedTab === 'ledger'
                      ? 'bg-[var(--primary-soft)] text-[var(--gold-fg)]'
                      : 'text-[var(--muted-foreground)] hover:bg-[var(--secondary)] hover:text-[var(--foreground)]'
                  }`}
                >
                  <IdCard className="w-3.5 h-3.5 shrink-0" />
                  企业名片与记录
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0">
              {embeddedTab === 'mail' && <MailApp refreshSignal={refreshSignal} />}
              {embeddedTab === 'contacts' && <ContactsApp refreshSignal={refreshSignal} />}
              {embeddedTab === 'ledger' && (
                <EmbeddedBusinessCardRecords
                  adapter={adapter}
                  onNavigateToHostOrgBot={onNavigateToHostOrgBot}
                />
              )}
            </div>

            <MailTemplateStudioDialog
              open={templateStudioOpen}
              onOpenChange={setTemplateStudioOpen}
              onSaved={() => setRefreshSignal((n) => n + 1)}
              theme={resolvedTheme}
              hostTokensInherited={hostTokensInherited}
            />
          </>
        ) : (
          <div className="flex-1 min-h-0">
            {activeApp === 'mail' && <MailApp refreshSignal={refreshSignal} />}
            {activeApp === 'calendar' && <CalendarApp refreshSignal={refreshSignal} />}
            {activeApp === 'contacts' && <ContactsApp refreshSignal={refreshSignal} />}
            {activeApp === 'bots' && <BotIdentityApp refreshSignal={refreshSignal} />}
          </div>
        )}

        {/* ComposeDialog 挂载于 document.body 的全视口居中舞台并携带受控 theme */}
        <ComposeDialog
          open={composeOpen}
          preset={composePreset}
          onOpenChange={setComposeOpen}
          onSentOrSaved={(info) => {
            setRefreshSignal((n) => n + 1);
            if (info?.savedDraftId && isEmbedded && onHostActionRef.current) {
              void emitHostActionSafe({
                v: 1,
                type: 'mail.draftSaved',
                requestId: createBridgeId('req'),
                nonce: createBridgeId('nonce'),
                issuedAt: new Date().toISOString(),
                mailboxId: hostValue.session.mailboxId,
                ...(info.threadId ? { threadId: info.threadId } : {}),
                ...(info.revision ? { revision: info.revision } : {}),
                payload: {
                  draftId: info.savedDraftId,
                  ...(info.threadId ? { threadId: info.threadId } : {}),
                  ...(info.revision ? { revision: info.revision } : {}),
                },
              });
            }
          }}
          theme={resolvedTheme}
          hostTokensInherited={hostTokensInherited}
        />

        {/* V2.15: Lightweight pickMail selector overlay (strictly scoped inside .torchlink-mount-root) */}
        {pickMailState && (
          <div
            {...rootDataAttrs}
            data-testid="torchling-pick-mail-backdrop"
            style={{
              position: 'fixed',
              inset: 0,
              zIndex: 120,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              backgroundColor: 'rgba(15, 17, 21, 0.55)',
              padding: '16px',
            }}
            onClick={(e) => {
              if (e.target === e.currentTarget) settlePickMailCancelled();
            }}
          >
            <div
              role="dialog"
              aria-modal="true"
              aria-label={pickMailState.title}
              data-testid="torchling-pick-mail-dialog"
              className="torchlink-mount-root w-full max-w-xl max-h-[80vh] rounded-[16px] border border-[var(--border)] bg-[var(--card)] text-[var(--foreground)] shadow-2xl flex flex-col overflow-hidden"
            >
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3 shrink-0">
                <h3 className="text-sm font-bold text-[var(--foreground)] truncate">
                  {pickMailState.title}
                </h3>
                <button
                  type="button"
                  aria-label="取消选邮"
                  onClick={settlePickMailCancelled}
                  className="rounded-[8px] p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)]"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </div>
              <div className="border-b border-[var(--border)] px-4 py-2.5 shrink-0">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[var(--faint-foreground)] absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    aria-label="检索邮件"
                    value={pickMailQuery}
                    onChange={(e) => setPickMailQuery(e.target.value)}
                    placeholder="按主题、发件人或关键词检索当前受权邮件…"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] pl-8 pr-3 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
              </div>
              <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[var(--border)]">
                {pickMailLoading ? (
                  <div className="p-6 text-center text-xs text-[var(--muted-foreground)]">
                    正在加载受权邮件列表…
                  </div>
                ) : pickMailError ? (
                  <div
                    role="alert"
                    className="m-4 rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] p-3 text-xs text-[var(--destructive-fg)]"
                  >
                    {pickMailError}
                  </div>
                ) : pickMailThreads.length === 0 ? (
                  <div className="p-6 text-center text-xs text-[var(--muted-foreground)]">
                    未找到匹配的受权邮件
                  </div>
                ) : (
                  pickMailThreads.flatMap((thread) => {
                    const msgs = thread.messages.length > 0 ? thread.messages : [];
                    return msgs.map((msg) => (
                      <button
                        key={`${thread.id}:${msg.id}`}
                        type="button"
                        data-testid={`pick-mail-option-${thread.id}-${msg.id}`}
                        onClick={() => void handlePickMailSelect(thread, msg)}
                        className="w-full text-left px-4 py-3 hover:bg-[var(--muted)]/70 transition-colors space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold text-[var(--foreground)] truncate">
                            {thread.subject}
                          </span>
                          <span className="text-[11px] text-[var(--faint-foreground)] shrink-0 tabular-nums">
                            {msg.timeLabel}
                          </span>
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] truncate">
                          {msg.senderDisplay} &lt;{msg.senderEmail}&gt;
                        </div>
                        <div className="text-xs text-[var(--muted-foreground)] line-clamp-2">
                          {buildTruncatedPlainSnippet(msg.bodyText, msg.bodyHtml, 120)}
                        </div>
                      </button>
                    ));
                  })
                )}
              </div>
              <div className="flex items-center justify-end gap-2 border-t border-[var(--border)] px-4 py-2.5 shrink-0">
                <button
                  type="button"
                  onClick={settlePickMailCancelled}
                  className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)]"
                >
                  取消
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </HostContext.Provider>
  );
});
