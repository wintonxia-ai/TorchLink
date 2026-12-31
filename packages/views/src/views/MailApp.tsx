import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  computeDeterministicDigest,
  formatActionErrorMessage,
  IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
  isThirdPartyVerified,
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
  useHost,
  type BotIdentityRecord,
  type ComposeDraft,
  type MailAttachment,
  type MailFolderId,
  type MailMessage,
  type MailThread,
  type TorchlingHostActionRequest,
  type TorchlingHostActionType,
} from '@torchlink/core-sdk';
import {
  Archive,
  ArrowLeft,
  Bot,
  CalendarPlus,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  FileEdit,
  FileText,
  FolderUp,
  Forward,
  Inbox,
  ListTodo,
  MailOpen,
  Menu,
  Paperclip,
  Pencil,
  RefreshCw,
  Reply,
  ReplyAll,
  Send,
  ShieldCheck,
  ShieldQuestion,
  Star,
  Tag,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react';
import { MailTemplateStudioDialog } from '../components/MailTemplateStudioDialog';
import { SyncHealthPopover } from '../components/SyncHealthPopover';
import {
  formatHumanDisplayName,
  isTechnicalUserId,
  sanitizeSenderDisplayName,
} from '../utils/display-name';

function getMailboxLocalPart(mailbox: string): string {
  const local = mailbox.split('@')[0]?.trim();
  return local || mailbox;
}

function formatBotScopeLabel(bot: BotIdentityRecord): string {
  const local = getMailboxLocalPart(bot.mailbox);
  const shortName = bot.name.includes('｜')
    ? bot.name.split('｜').pop()?.trim() || bot.name.trim()
    : bot.name.trim();
  return `${shortName} · ${local}`;
}

/**
 * E-P1-4：强化外部 HTML 邮件沙箱清理
 * - 剥离 <meta> / <base> / <script> / <iframe> / <object> / <embed> / <form>（防 meta refresh 跳转）
 * - 默认阻断外部远程图片
 * - CSP 增加 base-uri 'none'; form-action 'none';
 */
export function buildBlockedHtmlSrcDoc(rawHtml: string): string {
  const strippedDangerous = rawHtml
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .replace(/<object\b[^>]*>[\s\S]*?<\/object>/gi, '')
    .replace(/<embed\b[^>]*\/?>/gi, '')
    .replace(/<meta\b[^>]*\/?>/gi, '')
    .replace(/<base\b[^>]*\/?>/gi, '')
    .replace(/<\/?form\b[^>]*>/gi, '')
    .replace(
      /<img\b[^>]*>/gi,
      '<span style="display:inline-block;padding:2px 8px;border-radius:6px;background:#eef2ee;color:#425f59;font-size:11px;border:1px solid #d5e0db;">[已默认隐藏外部远程图片]</span>',
    );
  return `<!doctype html><html><head><meta charset="utf-8" /><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none';" /></head><body style="margin:0;padding:8px 10px;background:#fcfbf7;font-family:'PingFang SC','Hiragino Sans GB','Noto Sans SC','Microsoft YaHei',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;font-size:13.5px;color:#0e2b27;line-height:1.65;">${strippedDangerous}</body></html>`;
}

function SandboxedMailBody({ message }: { message: MailMessage }) {
  if (!message.bodyHtml) {
    return (
      <div className="whitespace-pre-wrap text-[13.5px] text-[var(--foreground)] leading-relaxed">
        {message.bodyText}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {message.hasRemoteImages && (
        <div className="inline-flex items-center gap-1.5 rounded-[8px] bg-[var(--muted)] border border-[var(--border)] px-2.5 py-1 text-[11px] text-[var(--muted-foreground)]">
          已默认隐藏外部远程图片，防止发件方追踪阅读记录
        </div>
      )}
      <iframe
        title={`邮件正文-${message.id}`}
        sandbox=""
        referrerPolicy="no-referrer"
        srcDoc={buildBlockedHtmlSrcDoc(message.bodyHtml)}
        className="w-full min-h-[120px] rounded-[10px] border border-[var(--border)] bg-[#fcfbf7]"
      />
    </div>
  );
}

interface RowPill {
  key: string;
  label: string;
  cls: string;
}

function createClientNonce(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID()}`;
  }
  return `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

function computeClientMessageRevision(thread: MailThread, msg: MailMessage): string {
  if (thread.revision) return thread.revision;
  return computeDeterministicDigest({
    threadId: thread.id,
    messageId: msg.id,
    updatedAt: thread.updatedAt ?? msg.sentAtIso,
    subject: thread.subject,
    senderEmail: msg.senderEmail,
    sentAtIso: msg.sentAtIso,
  }).slice(0, 16);
}

export interface MailAppProps {
  refreshSignal?: number;
}

export function MailApp({ refreshSignal = 0 }: MailAppProps) {
  const {
    adapter,
    session,
    controlPlaneHealth,
    syncHealth,
    globalSearch,
    openCompose,
    composeOpen,
    navigateToApp,
    navigationParams,
    clearNavigationParams,
    refreshShellHealth,
    onWorkspaceForbidden,
    hostMode,
    hostVisible,
    hostCapabilities,
    onHostAction,
    resolvedTheme: hostTheme,
    hostTokensInherited: ctxHostTokensInherited,
  } = useHost();

  const isHostVisible = hostVisible !== false;
  const canEmitHostActions =
    hostMode === 'torchling-embedded' && typeof onHostAction === 'function';

  const effectiveTheme =
    hostTheme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');
  const effectiveHostTokensInherited = ctxHostTokensInherited ?? false;
  const isOffline = controlPlaneHealth.status === 'offline';

  const [folder, setFolder] = useState<MailFolderId>('inbox');
  const [sidebarOpenMobile, setSidebarOpenMobile] = useState(false);
  const [allThreadsRaw, setAllThreadsRaw] = useState<MailThread[]>([]);
  const [threads, setThreads] = useState<MailThread[]>([]);
  const [allLabels, setAllLabels] = useState<{ id: string; name: string; color: string }[]>([]);
  const [allBots, setAllBots] = useState<BotIdentityRecord[]>([]);
  const [activeBots, setActiveBots] = useState<BotIdentityRecord[]>([]);
  const [botMailboxFilter, setBotMailboxFilter] = useState<'all' | 'human' | string>('all');
  const [drafts, setDrafts] = useState<ComposeDraft[]>([]);

  // V2.2 Branded Visual Mail Template Studio Dialog
  const [templatesOpen, setTemplatesOpen] = useState(false);

  // V2.2 Internal Bot Forward Dialog (isolated new internal thread, max 3 hops)
  const [internalForwardOpen, setInternalForwardOpen] = useState(false);
  const [internalForwardBotId, setInternalForwardBotId] = useState('');
  const [internalForwardNote, setInternalForwardNote] = useState('');
  const [internalForwardError, setInternalForwardError] = useState<string | null>(null);
  const [internalForwardSubmitting, setInternalForwardSubmitting] = useState(false);
  const [selectedThreadId, setSelectedThreadId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [undoBanner, setUndoBanner] = useState<{
    message: string;
    undo: () => Promise<void>;
  } | null>(null);

  const [expandedSecurity, setExpandedSecurity] = useState<Record<string, boolean>>({});
  const [showHighRiskQuote, setShowHighRiskQuote] = useState<Record<string, boolean>>({});
  const [reconcileOpenId, setReconcileOpenId] = useState<string | null>(null);
  const [reconcileNote, setReconcileNote] = useState('');
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const selectedThreadIdRef = useRef<string | null>(null);
  selectedThreadIdRef.current = selectedThreadId;
  const inFlightRefreshRef = useRef(false);
  const loadSeqRef = useRef(0);
  const activeLoadControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      loadSeqRef.current += 1;
      activeLoadControllerRef.current?.abort();
      activeLoadControllerRef.current = null;
    };
  }, []);

  const contactFilter = navigationParams?.confirmedEmailsOnly?.length
    ? navigationParams.confirmedEmailsOnly
    : navigationParams?.contactEmail
      ? [navigationParams.contactEmail]
      : undefined;

  const isAbortRejection = (err: unknown): boolean =>
    err instanceof Error && err.name === 'AbortError';

  const loadData = useCallback(
    async (options?: { refreshActiveDetail?: boolean }) => {
      const seq = ++loadSeqRef.current;
      activeLoadControllerRef.current?.abort();
      const controller = new AbortController();
      activeLoadControllerRef.current = controller;
      const isStale = () => seq !== loadSeqRef.current || controller.signal.aborted;

      const folderQuery = {
        folder: contactFilter ? undefined : folder === 'drafts' ? undefined : folder,
        search: globalSearch,
        confirmedEmailsOnly: contactFilter,
      };

      const escalateIfWorkspaceRevoked = (err: unknown): boolean => {
        if (isAbortRejection(err)) return false;
        if (
          err instanceof TorchLinkHttpError &&
          (err.code === '401_UNAUTHENTICATED' ||
            shouldTriggerWorkspaceForbiddenLockout(err, {
              source: 'sub_api',
              sessionLoaded: true,
            }))
        ) {
          onWorkspaceForbidden?.(err);
          return true;
        }
        return false;
      };

      // P2-1: Fire folder list & background metadata/count refreshes concurrently.
      // When switching to `sent`, render the primary `sent` list immediately on resolution
      // without waiting for full-folder counts (`listMailThreads()`), drafts, or bots!
      const visiblePromise = adapter.listMailThreads(folderQuery, { signal: controller.signal });
      const bgCountsPromise = Promise.allSettled([
        adapter.listMailThreads(undefined, { signal: controller.signal }),
        adapter.listDrafts({ signal: controller.signal }),
        adapter.listBots(undefined, { signal: controller.signal }),
      ]);

      let primarySucceeded = false;
      let primaryError: string | null = null;

      try {
        let visible = await visiblePromise;
        if (isStale()) return;

        const currentSelected = selectedThreadIdRef.current;
        if (
          options?.refreshActiveDetail &&
          folder !== 'drafts' &&
          currentSelected &&
          visible.some((t) => t.id === currentSelected)
        ) {
          try {
            const freshDetail = await adapter.getMailThread(currentSelected, {
              signal: controller.signal,
            });
            if (isStale()) return;
            if (freshDetail) {
              visible = visible.map((t) => (t.id === freshDetail.id ? freshDetail : t));
            }
          } catch {
            // Keep existing thread detail if single refresh fails
          }
        }

        if (isStale()) return;
        primarySucceeded = true;
        setThreads(visible);
        setSelectedThreadId((prev) => {
          if (folder === 'drafts') return null;
          if (visible.length === 0) return null;
          if (navigationParams?.threadId && visible.some((t) => t.id === navigationParams.threadId)) {
            return navigationParams.threadId;
          }
          if (prev && visible.some((t) => t.id === prev)) return prev;
          return visible[0].id;
        });
        if (folder !== 'drafts') {
          setLocalError(null);
        }
      } catch (err) {
        if (isStale() || isAbortRejection(err)) return;
        if (escalateIfWorkspaceRevoked(err)) return;
        primaryError = formatActionErrorMessage(err, '刷新邮件目录失败，请稍后重试');
      }

      const applyBackgroundResults = async () => {
        const [allThreadsRes, draftListRes, botsListRes] = await bgCountsPromise;
        if (isStale()) return;

        for (const res of [allThreadsRes, draftListRes, botsListRes]) {
          if (res.status === 'rejected' && escalateIfWorkspaceRevoked(res.reason)) {
            return;
          }
        }

        let bgError: string | null = primaryError;
        if (allThreadsRes.status === 'fulfilled') {
          const allThreads = allThreadsRes.value;
          setAllThreadsRaw(allThreads);
          // E-P1-5：动态提取真实业务标签，消除硬编码
          const labelMap = new Map<string, { id: string; name: string; color: string }>();
          for (const t of allThreads) {
            for (const l of t.labels) {
              if (!labelMap.has(l.id)) labelMap.set(l.id, l);
            }
          }
          setAllLabels(Array.from(labelMap.values()));
        } else if (!bgError && !isAbortRejection(allThreadsRes.reason)) {
          bgError = formatActionErrorMessage(allThreadsRes.reason, '加载邮件列表失败，请稍后重试');
        }

        if (draftListRes.status === 'fulfilled') {
          setDrafts(draftListRes.value);
        } else if (!bgError && !isAbortRejection(draftListRes.reason)) {
          bgError = formatActionErrorMessage(draftListRes.reason, '加载草稿列表失败，请稍后重试');
        }

        if (botsListRes.status === 'fulfilled') {
          const botsList = botsListRes.value;
          setAllBots(botsList);
          setActiveBots(botsList.filter((b) => b.status === 'active'));
        } else if (!bgError && !isAbortRejection(botsListRes.reason)) {
          bgError = formatActionErrorMessage(botsListRes.reason, '加载协作 Bot 列表失败，请稍后重试');
        }

        if (isStale()) return;
        // When the primary folder list succeeded cleanly, avoid flashing transient secondary errors
        setLocalError(primarySucceeded && folder !== 'drafts' ? null : bgError);
      };

      // Non-blocking background count refresh for `sent` so initial paint is never delayed
      if (folder === 'sent' && !contactFilter) {
        void applyBackgroundResults();
      } else {
        await applyBackgroundResults();
      }
    },
    [
      adapter,
      folder,
      globalSearch,
      contactFilter?.join(','),
      navigationParams?.threadId,
      onWorkspaceForbidden,
    ],
  );

  const runInboxRefresh = useCallback(
    async (options: { manual: boolean }) => {
      if (inFlightRefreshRef.current) return;
      inFlightRefreshRef.current = true;
      if (options.manual) setRefreshing(true);
      try {
        await loadData({ refreshActiveDetail: true });
      } catch {
        // Silent background or transient refresh failure: keep existing inbox state intact
      } finally {
        inFlightRefreshRef.current = false;
        if (options.manual) setRefreshing(false);
      }
    },
    [loadData],
  );

  useEffect(() => {
    void loadData();
  }, [loadData, refreshSignal]);

  const prevHostVisibleRef = useRef<boolean>(isHostVisible);

  // V2.15: Focus requested threadId (switching folder if needed so focusThread works across inbox/sent/archived)
  useEffect(() => {
    const targetId = navigationParams?.threadId;
    if (!targetId) return;
    if (folder === 'drafts') {
      setFolder('inbox');
    }
    const matched =
      threads.find((t) => t.id === targetId) ?? allThreadsRaw.find((t) => t.id === targetId);
    if (matched) {
      if (folder !== matched.folder && folder !== 'pending' && folder !== 'starred') {
        setFolder(matched.folder);
      }
      setSelectedThreadId(matched.id);
    }
  }, [navigationParams?.threadId, threads, allThreadsRaw, folder]);

  // 25s silent background inbox polling while mounted, host-visible, tab-visible, online, and not composing
  useEffect(() => {
    const wasVisible = prevHostVisibleRef.current;
    prevHostVisibleRef.current = isHostVisible;

    if (!isHostVisible) {
      // Immediately cancel any in-flight silent polling load when host hides the Keep-Alive tab
      activeLoadControllerRef.current?.abort();
      activeLoadControllerRef.current = null;
      return;
    }

    if (isOffline || composeOpen) return;

    const POLL_INTERVAL_MS = 25_000;
    const isTabVisible = () =>
      typeof document === 'undefined' || document.visibilityState === 'visible';

    const triggerSilentPoll = () => {
      if (!isHostVisible || !isTabVisible()) return;
      void runInboxRefresh({ manual: false });
    };

    // false -> true transition: immediately perform one silent refresh
    if (!wasVisible && isTabVisible()) {
      void runInboxRefresh({ manual: false });
    }

    const intervalId = window.setInterval(triggerSilentPoll, POLL_INTERVAL_MS);
    const handleVisibilityChange = () => {
      if (isHostVisible && document.visibilityState === 'visible') {
        triggerSilentPoll();
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [isHostVisible, isOffline, composeOpen, runInboxRefresh]);

  const resolveThreadBot = useCallback(
    (t: MailThread): BotIdentityRecord | undefined => {
      if (t.botId) {
        const direct = allBots.find((b) => b.id === t.botId);
        if (direct) return direct;
      }
      const msgBotId = t.messages.find((m) => Boolean(m.senderBotId))?.senderBotId;
      if (msgBotId) {
        const byMsg = allBots.find((b) => b.id === msgBotId);
        if (byMsg) return byMsg;
      }
      const pSet = new Set(t.participants.map((p) => p.toLowerCase()));
      return allBots.find((b) => pSet.has(b.mailbox.toLowerCase()));
    },
    [allBots],
  );

  const matchesMailboxScope = useCallback(
    (t: MailThread): boolean => {
      if (botMailboxFilter === 'all') return true;
      if (botMailboxFilter === 'human') {
        return !resolveThreadBot(t);
      }
      const targetBot = allBots.find((b) => b.id === botMailboxFilter);
      const targetMailboxLower = targetBot?.mailbox.toLowerCase();
      return (
        t.botId === botMailboxFilter ||
        t.messages.some((m) => m.senderBotId === botMailboxFilter) ||
        (targetMailboxLower
          ? t.participants.some((p) => p.toLowerCase() === targetMailboxLower)
          : false)
      );
    },
    [botMailboxFilter, allBots, resolveThreadBot],
  );

  const filteredThreads = useMemo(
    () => threads.filter(matchesMailboxScope),
    [threads, matchesMailboxScope],
  );

  const filteredDrafts = useMemo(() => {
    if (botMailboxFilter === 'all') return drafts;
    if (botMailboxFilter === 'human') {
      return drafts.filter((d) => d.senderMode !== 'bot' && !d.botId);
    }
    return drafts.filter((d) => d.botId === botMailboxFilter);
  }, [drafts, botMailboxFilter]);

  const scopedCounts = useMemo(() => {
    const scopedAll = allThreadsRaw.filter(matchesMailboxScope);
    return {
      inbox: scopedAll.filter((t) => t.folder === 'inbox').length,
      pending: scopedAll.filter((t) => t.pending).length,
      starred: scopedAll.filter((t) => t.starred).length,
      sent: scopedAll.filter((t) => t.folder === 'sent').length,
      drafts: filteredDrafts.length,
      archived: scopedAll.filter((t) => t.folder === 'archived').length,
    };
  }, [allThreadsRaw, matchesMailboxScope, filteredDrafts.length]);

  const humanMailboxLocalPart = useMemo(() => {
    const local = getMailboxLocalPart(session.mailboxAddress);
    return isTechnicalUserId(local, session.userId) ? '本人' : local;
  }, [session.mailboxAddress, session.userId]);

  useEffect(() => {
    if (folder === 'drafts') return;
    setSelectedThreadId((prev) => {
      if (filteredThreads.length === 0) return null;
      if (prev && filteredThreads.some((t) => t.id === prev)) return prev;
      return filteredThreads[0].id;
    });
  }, [filteredThreads, folder]);

  const activeThread = useMemo(
    () => filteredThreads.find((t) => t.id === selectedThreadId) ?? null,
    [filteredThreads, selectedThreadId],
  );

  const openTemplatesDialog = () => {
    setTemplatesOpen(true);
  };

  const openInternalForwardDialog = () => {
    if (!activeThread || isOffline) return;
    setInternalForwardBotId(activeBots[0]?.id ?? '');
    setInternalForwardNote('');
    setInternalForwardError(null);
    setInternalForwardOpen(true);
  };

  const handleSubmitInternalForward = async () => {
    if (!activeThread || isOffline || internalForwardSubmitting) return;
    if (!internalForwardBotId) {
      setInternalForwardError('请选择一个运行中的本企业内部 Bot');
      return;
    }
    setInternalForwardSubmitting(true);
    setInternalForwardError(null);
    try {
      const res = await adapter.internalForwardToBot({
        sourceThreadId: activeThread.id,
        targetBotId: internalForwardBotId,
        internalNote: internalForwardNote,
      });
      setInternalForwardOpen(false);
      setActionMessage(res.message);
      await loadData();
      setSelectedThreadId(res.thread.id);
    } catch (err) {
      setInternalForwardError(err instanceof Error ? err.message : '内部转发失败');
    } finally {
      setInternalForwardSubmitting(false);
    }
  };

  const toggleSelectRow = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleBatchUpdate = async (
    label: string,
    patch: {
      unread?: boolean;
      folder?: 'inbox' | 'archived';
      addLabel?: { id: string; name: string; color: string };
    },
    undoPatch: { unread?: boolean; folder?: 'inbox' | 'archived' },
  ) => {
    if (selectedIds.length === 0 || isOffline) return;
    const targets = [...selectedIds];
    try {
      setLocalError(null);
      await adapter.updateMailThreads(targets, patch);
      setSelectedIds([]);
      await loadData();
      setUndoBanner({
        message: `已对 ${targets.length} 封邮件执行“${label}”`,
        undo: async () => {
          try {
            await adapter.updateMailThreads(targets, undoPatch);
            setUndoBanner(null);
            await loadData();
          } catch (err) {
            setLocalError(formatActionErrorMessage(err, '撤销操作失败，请稍后重试'));
          }
        },
      });
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, `${label}操作失败，请稍后重试`));
    }
  };

  const handleToggleStar = async (thread: MailThread) => {
    if (isOffline) return;
    try {
      setLocalError(null);
      await adapter.updateMailThreads([thread.id], { starred: !thread.starred });
      await loadData();
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, '更新星标状态失败，请稍后重试'));
    }
  };

  const handleTakeover = async (thread: MailThread) => {
    if (isOffline) return;
    try {
      setLocalError(null);
      await adapter.takeoverMailThread(thread.id);
      setActionMessage('已由你接手该会话，已立即停止该会话的 Bot 排队与自动回复。');
      await loadData();
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, '人工接管失败，请稍后重试'));
    }
  };

  const handleManualReconcile = async (
    actionId: string,
    finding: 'confirmed_in_sent' | 'confirmed_not_sent',
  ) => {
    if (isOffline) return;
    try {
      setLocalError(null);
      const res = await adapter.manualReconcileMailAction(actionId, {
        finding,
        checkedBy: formatHumanDisplayName(session.name, session.userId),
        note:
          reconcileNote.trim() ||
          (finding === 'confirmed_in_sent' ? '已发箱可见' : '已发箱确认无此邮件'),
      });
      setReconcileOpenId(null);
      setReconcileNote('');
      setActionMessage(res.message);
      await loadData();
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, '登记人工核验结果失败，请稍后重试'));
    }
  };

  const handleOpenReply = (thread: MailThread, mode: 'reply' | 'reply_all' | 'forward') => {
    const lastMsg = thread.messages[thread.messages.length - 1];
    const quoted = lastMsg
      ? `${sanitizeSenderDisplayName(lastMsg.senderDisplay, lastMsg.senderEmail)} 于 ${lastMsg.timeLabel} 写道：\n${lastMsg.bodyText}`
      : '';
    const allExternal = thread.participants.filter(
      (p) => p.toLowerCase() !== session.mailboxAddress.toLowerCase(),
    );

    openCompose({
      mode,
      threadId: thread.id,
      senderMode: 'human',
      to: mode === 'forward' ? '' : thread.fromEmail,
      cc: mode === 'reply_all' && allExternal.length > 1 ? allExternal.slice(1).join(', ') : '',
      subject:
        mode === 'forward'
          ? `Fwd: ${thread.subject}`
          : thread.subject.startsWith('Re:')
            ? thread.subject
            : `Re: ${thread.subject}`,
      body: '',
      quotedText: quoted,
      attachments: mode === 'forward' ? lastMsg?.attachments || [] : [],
    });
  };

  const [downloadingAttachmentKey, setDownloadingAttachmentKey] = useState<string | null>(null);

  const handleDownloadAttachment = async (
    thread: MailThread,
    msg: MailMessage,
    att: MailAttachment,
  ) => {
    const key = `${msg.id}::${att.id}`;
    if (downloadingAttachmentKey === key) return;
    setLocalError(null);
    setDownloadingAttachmentKey(key);
    try {
      if (typeof adapter.fetchAttachmentContentStream === 'function') {
        const res = await adapter.fetchAttachmentContentStream(thread.id, msg.id, att.id);
        const chunks: ArrayBuffer[] = [];
        if (res.stream) {
          const reader = res.stream.getReader();
          try {
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength > 0) {
                const copy = new Uint8Array(value.byteLength);
                copy.set(value);
                chunks.push(copy.buffer);
              }
            }
          } finally {
            reader.releaseLock();
          }
        }
        const blob = new Blob(chunks, {
          type: res.contentType || 'application/octet-stream',
        });
        const objectUrl = URL.createObjectURL(blob);
        try {
          const anchor = document.createElement('a');
          anchor.href = objectUrl;
          anchor.download = att.name || 'attachment';
          anchor.rel = 'noopener noreferrer';
          document.body.appendChild(anchor);
          anchor.click();
          anchor.remove();
        } finally {
          setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
        }
      } else if (typeof adapter.getMailAttachmentContentUrl === 'function') {
        const url = adapter.getMailAttachmentContentUrl(thread.id, msg.id, att.id);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = att.name || 'attachment';
        anchor.rel = 'noopener noreferrer';
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
      }
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, `下载附件「${att.name}」失败`));
    } finally {
      setDownloadingAttachmentKey((prev) => (prev === key ? null : prev));
    }
  };

  const handleHostMailAction = async (
    type: Extract<TorchlingHostActionType, 'mail.toTask' | 'mail.toSchedule' | 'mail.saveAttachment'>,
    thread: MailThread,
    msg: MailMessage,
    attachment?: MailAttachment,
  ) => {
    if (!canEmitHostActions || !onHostAction) return;
    setLocalError(null);
    const senderDisplay = sanitizeSenderDisplayName(msg.senderDisplay, msg.senderEmail);
    const revision = computeClientMessageRevision(thread, msg);
    const payload: Record<string, unknown> =
      type === 'mail.saveAttachment' && attachment
        ? {
            attachmentId: attachment.id,
            name: attachment.name,
            contentType: attachment.contentType,
            ...(typeof attachment.sizeBytes === 'number'
              ? { byteLength: attachment.sizeBytes }
              : {}),
            sha256: attachment.sha256,
          }
        : type === 'mail.toSchedule'
          ? {
              subject: thread.subject,
              senderEmail: msg.senderEmail,
              senderDisplay,
              sentAtIso: msg.sentAtIso,
              timeZone:
                (typeof Intl !== 'undefined' &&
                  Intl.DateTimeFormat().resolvedOptions().timeZone) ||
                'Asia/Shanghai',
            }
          : {
              subject: thread.subject,
              senderEmail: msg.senderEmail,
              senderDisplay,
              sentAtIso: msg.sentAtIso,
            };

    const envelope: TorchlingHostActionRequest = {
      v: 1,
      type,
      requestId: createClientNonce('req'),
      nonce: createClientNonce('nonce'),
      issuedAt: new Date().toISOString(),
      mailboxId: session.mailboxId,
      threadId: thread.id,
      messageId: msg.id,
      revision,
      payload,
    };

    const actionTitle =
      type === 'mail.toTask' ? '转为任务' : type === 'mail.toSchedule' ? '转为日程' : '存微盘';

    try {
      const result = await onHostAction(envelope);
      if (!result) return;
      if (result.status === 'denied' || result.status === 'conflict') {
        setLocalError(
          result.message ||
            (result.status === 'denied'
              ? `「${actionTitle}」未获宿主授权，请联系空间管理员`
              : `「${actionTitle}」存在内容冲突，请刷新后重试`),
        );
        return;
      }
      if (result.status === 'cancelled') {
        setActionMessage(result.message || `已取消「${actionTitle}」`);
        return;
      }
      setActionMessage(
        result.message ||
          (result.status === 'created'
            ? `已完成「${actionTitle}」`
            : result.status === 'pending'
              ? `已提交「${actionTitle}」，正在处理中`
              : `已打开「${actionTitle}」预览`),
      );
    } catch (err) {
      setLocalError(formatActionErrorMessage(err, `「${actionTitle}」执行失败，请稍后重试`));
    }
  };

  const dynamicFolderTitle = useMemo(() => {
    const base: Record<string, string> = {
      inbox: '收件箱',
      pending: '待我处理',
      starred: '星标邮件',
      sent: '已发送',
      drafts: '草稿箱',
      archived: '已归档',
    };
    if (base[folder]) return base[folder];
    const matched = allLabels.find((l) => l.id === folder);
    return matched ? `# ${matched.name}` : '邮件';
  }, [folder, allLabels]);

  const primaryLabel = allLabels[0] ?? null;

  const buildThreadPills = (t: MailThread): RowPill[] => {
    const pills: RowPill[] = [];
    if (t.pendingSendAction?.state === 'in_flight_unknown') {
      pills.push({
        key: 'in_flight',
        label: '正在核对，请勿重发',
        cls: 'bg-[var(--warning-bg)] border border-[var(--warning-border)] text-[var(--warning-fg)] font-semibold',
      });
    }
    if (t.highRiskPause) {
      pills.push({
        key: 'high_risk',
        label: '已暂停自动回复',
        cls: 'bg-[var(--warning-bg)] border border-[var(--warning-border)] text-[var(--warning-fg)] font-medium',
      });
    }
    if (t.internalForwardMeta?.isInternalOnly) {
      pills.push({
        key: 'internal_fwd',
        label: '内部转发',
        cls: 'bg-[var(--info-bg)] border border-[var(--info-border)] text-[var(--info-fg)] font-semibold',
      });
    }
    if (botMailboxFilter === 'all') {
      const matchedBot = resolveThreadBot(t);
      if (matchedBot) {
        pills.push({
          key: 'bot_scope',
          label: `Bot · ${getMailboxLocalPart(matchedBot.mailbox)}`,
          cls: 'bg-[var(--violet-bg)] border border-[var(--violet-border)] text-[var(--violet-fg)] font-mono font-semibold',
        });
      }
    }
    if (!t.highRiskPause && t.humanTakenOver) {
      pills.push({
        key: 'taken_over',
        label: '已由你接手',
        cls: 'bg-[var(--jade-bg)] border border-[var(--jade-border)] text-[var(--jade-fg)] font-medium',
      });
    } else if (!t.highRiskPause && !t.humanTakenOver && t.botHandling) {
      pills.push({
        key: 'bot_handling',
        label: `${t.botName || '采购助手 Bot'} 跟进中`,
        cls: 'bg-[var(--info-bg)] border border-[var(--info-border)] text-[var(--info-fg)] font-medium',
      });
    }
    if (t.labels.length > 0) {
      const firstLbl = t.labels[0];
      const isInternalLbl = firstLbl.id === 'tag-internal';
      pills.push({
        key: `lbl_${firstLbl.id}`,
        label: firstLbl.name,
        cls: isInternalLbl
          ? 'bg-[var(--info-bg)] border border-[var(--info-border)] text-[var(--info-fg)] font-medium'
          : 'bg-[var(--muted)] border border-[var(--border)] text-[var(--muted-foreground)] font-medium',
      });
    }
    return pills.slice(0, 2);
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-[300px_1fr] lg:grid-cols-[232px_300px_1fr] xl:grid-cols-[232px_320px_1fr] min-h-0 h-full relative bg-[var(--background)] text-[var(--foreground)]">
      {/* 左侧目录栏：统一全站 232px 宽度、lg 断点展开 */}
      <nav
        aria-label="邮件目录"
        className={`${
          sidebarOpenMobile
            ? 'fixed inset-y-0 left-0 z-40 w-60 shadow-2xl flex'
            : 'hidden lg:flex'
        } border-r border-[var(--sidebar-border)] bg-[var(--sidebar)] p-3.5 flex-col overflow-y-auto`}
      >
        <div className="flex items-center justify-between lg:hidden mb-2.5 px-1">
          <span className="text-xs font-bold text-[var(--sidebar-foreground)]">邮件目录</span>
          <button
            type="button"
            onClick={() => setSidebarOpenMobile(false)}
            className="rounded-[10px] px-2 py-1 text-xs text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
          >
            收起
          </button>
        </div>

        <button
          type="button"
          onClick={() => {
            setSidebarOpenMobile(false);
            openCompose({ mode: 'new' });
          }}
          className="mb-3.5 flex h-10 w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--primary)] px-4 text-[13.5px] font-semibold text-[var(--primary-foreground)] shadow-sm hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
        >
          <Pencil className="w-4 h-4 shrink-0" />
          写邮件
        </button>

        {/* 唯一邮箱视角选择器：统管当前整页文件夹列表与计数 */}
        <div className="mb-3.5 pb-3.5 border-b border-[var(--sidebar-border)] space-y-1.5">
          <label
            htmlFor="mail-bot-filter-select"
            className="block px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]"
          >
            当前邮箱视角
          </label>
          <select
            id="mail-bot-filter-select"
            data-testid="mail-bot-filter-select"
            aria-label="按 Bot 邮箱筛选"
            value={botMailboxFilter}
            onChange={(e) => setBotMailboxFilter(e.target.value)}
            className="h-9 w-full min-w-0 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 text-[12.5px] font-medium text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
          >
            <option value="all">全部邮箱（汇总）</option>
            <option value="human">个人主邮箱 · {humanMailboxLocalPart}</option>
            {allBots
              .filter((b) => b.status === 'active' || b.status === 'pending_approval')
              .map((bot) => (
                <option key={bot.id} value={bot.id}>
                  {formatBotScopeLabel(bot)}
                </option>
              ))}
          </select>
        </div>

        <div className="space-y-0.5">
          {[
            { id: 'inbox' as const, label: '收件箱', count: scopedCounts.inbox, icon: Inbox },
            { id: 'pending' as const, label: '待我处理', count: scopedCounts.pending, icon: Clock },
            { id: 'starred' as const, label: '星标邮件', count: scopedCounts.starred, icon: Star },
            { id: 'sent' as const, label: '已发送', count: scopedCounts.sent, icon: Send },
            { id: 'drafts' as const, label: '草稿箱', count: scopedCounts.drafts, icon: FileEdit },
            {
              id: 'archived' as const,
              label: '已归档',
              count: scopedCounts.archived > 0 ? scopedCounts.archived : undefined,
              icon: Archive,
            },
          ].map((item) => {
            const Icon = item.icon;
            const isActive = folder === item.id && !contactFilter;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => {
                  clearNavigationParams();
                  setFolder(item.id);
                  setSelectedIds([]);
                  setSidebarOpenMobile(false);
                }}
                className={`flex h-9 w-full items-center justify-between gap-2 rounded-[10px] px-2.5 text-[13px] whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'bg-[var(--sidebar-accent)] font-bold text-[var(--sidebar-accent-foreground)]'
                    : 'font-medium text-[var(--sidebar-foreground)]/85 hover:bg-[var(--muted)]'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      isActive
                        ? 'text-[var(--sidebar-accent-foreground)]'
                        : 'text-[var(--faint-foreground)]'
                    }`}
                  />
                  <span className="truncate">{item.label}</span>
                </span>
                {typeof item.count === 'number' && (
                  <span
                    className={`text-[11.5px] font-semibold tabular-nums shrink-0 ${
                      isActive
                        ? 'text-[var(--sidebar-accent-foreground)]'
                        : 'text-[var(--faint-foreground)]'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {allLabels.length > 0 && (
          <div className="mt-4 pt-3.5 border-t border-[var(--sidebar-border)]">
            <div className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
              业务标签
            </div>
            <div className="space-y-0.5">
              {allLabels.map((lbl) => {
                const isLabelActive = folder === lbl.id && !contactFilter;
                return (
                  <button
                    key={lbl.id}
                    type="button"
                    aria-current={isLabelActive ? 'page' : undefined}
                    onClick={() => {
                      clearNavigationParams();
                      setFolder(lbl.id as MailFolderId);
                      setSidebarOpenMobile(false);
                    }}
                    className={`flex h-9 w-full items-center gap-2.5 rounded-[10px] px-2.5 text-[13px] whitespace-nowrap shrink-0 ${
                      isLabelActive
                        ? 'bg-[var(--sidebar-accent)] font-bold text-[var(--sidebar-accent-foreground)]'
                        : 'font-medium text-[var(--sidebar-foreground)]/85 hover:bg-[var(--muted)]'
                    }`}
                  >
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: lbl.color }}
                    />
                    <span className="truncate">{lbl.name}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        <div className="mt-auto pt-3.5 border-t border-[var(--sidebar-border)]">
          <button
            type="button"
            data-testid="mail-templates-btn"
            onClick={() => {
              setSidebarOpenMobile(false);
              openTemplatesDialog();
            }}
            className="flex h-9 w-full items-center gap-2.5 rounded-[10px] px-2.5 text-[13px] font-medium text-[var(--sidebar-foreground)]/85 hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
          >
            <FileText className="w-4 h-4 shrink-0 text-[var(--faint-foreground)]" />
            <span className="truncate">邮件模板</span>
          </button>
        </div>
      </nav>

      {/* 中间列表栏 */}
      <div className="border-r border-[var(--border)] bg-[var(--background)] flex flex-col min-w-0 min-h-0">
        <div className="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-[var(--border)] px-4">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              aria-label="展开邮件目录"
              onClick={() => setSidebarOpenMobile((v) => !v)}
              className="lg:hidden rounded-[10px] p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
            >
              <Menu className="w-4 h-4 shrink-0" />
            </button>
            <span className="text-[13.5px] font-semibold text-[var(--foreground)] truncate">
              {contactFilter ? '联系人历史往来' : dynamicFolderTitle}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              data-testid="mail-refresh-btn"
              disabled={isOffline || refreshing}
              onClick={() => void runInboxRefresh({ manual: true })}
              title="刷新收信"
              className="inline-flex h-7 items-center gap-1 whitespace-nowrap shrink-0 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2 text-[11px] font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50"
            >
              <RefreshCw
                className={`w-3 h-3 text-[var(--muted-foreground)] shrink-0 ${refreshing ? 'animate-spin' : ''}`}
              />
              {refreshing ? '刷新中' : '刷新收信'}
            </button>
            <button
              type="button"
              onClick={() => openCompose({ mode: 'new' })}
              className="lg:hidden inline-flex h-7 items-center gap-1 whitespace-nowrap shrink-0 rounded-[10px] bg-[var(--primary)] px-2 text-[11px] font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)]"
            >
              <Pencil className="w-3 h-3 shrink-0" />
              写信
            </button>
            <SyncHealthPopover
              syncHealth={syncHealth}
              onRefresh={() => void refreshShellHealth()}
              compact
              theme={effectiveTheme}
              hostTokensInherited={effectiveHostTokensInherited}
            />
          </div>
        </div>

        {contactFilter && (
          <div className="flex items-center justify-between gap-2 border-b border-[var(--info-border)] bg-[var(--info-bg)] px-3.5 py-2 text-xs text-[var(--info-fg)] shrink-0">
            <span className="truncate">仅按已确认地址筛选：{contactFilter.join(', ')}</span>
            <button
              type="button"
              onClick={() => {
                const backId = navigationParams?.returnToContactId;
                clearNavigationParams();
                navigateToApp('contacts', backId ? { returnToContactId: backId } : undefined);
              }}
              className="inline-flex items-center gap-1 font-semibold text-[var(--link)] hover:underline whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="w-3.5 h-3.5 shrink-0" />
              返回联系人
            </button>
          </div>
        )}

        {selectedIds.length > 0 && folder !== 'drafts' && (
          <div className="flex flex-wrap items-center gap-1.5 border-b border-[var(--border)] bg-[var(--accent)] px-3 py-2 text-xs shrink-0">
            <span className="font-semibold text-[var(--accent-foreground)] mr-1">
              已选 {selectedIds.length} 封
            </span>
            <button
              type="button"
              disabled={isOffline}
              onClick={() => void handleBatchUpdate('标为已读', { unread: false }, { unread: true })}
              className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <MailOpen className="w-3 h-3 shrink-0" /> 已读
            </button>
            <button
              type="button"
              disabled={isOffline}
              onClick={() => void handleBatchUpdate('标为未读', { unread: true }, { unread: false })}
              className="rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              未读
            </button>
            <button
              type="button"
              disabled={isOffline}
              onClick={() =>
                void handleBatchUpdate('归档', { folder: 'archived' }, { folder: 'inbox' })
              }
              className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Archive className="w-3 h-3 shrink-0" /> 归档
            </button>
            {primaryLabel && (
              <button
                type="button"
                disabled={isOffline}
                onClick={() => void handleBatchUpdate('添加标签', { addLabel: primaryLabel }, {})}
                className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Tag className="w-3 h-3 shrink-0" /> 标签
              </button>
            )}
          </div>
        )}

        {localError && (
          <div
            role="alert"
            data-testid="mail-local-error-banner"
            className="flex items-center justify-between gap-2 border-b border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2 text-xs text-[var(--destructive-fg)] shrink-0"
          >
            <span className="min-w-0 break-words">{localError}</span>
            <button
              type="button"
              aria-label="关闭错误提示"
              onClick={() => setLocalError(null)}
              className="rounded p-0.5 text-[var(--destructive-fg)] hover:opacity-80 whitespace-nowrap shrink-0"
            >
              <X className="w-3.5 h-3.5 shrink-0" />
            </button>
          </div>
        )}

        {undoBanner && (
          <div className="flex items-center justify-between bg-[var(--foreground)] px-3.5 py-2 text-xs text-[var(--background)] shrink-0">
            <span className="truncate">{undoBanner.message}</span>
            <button
              type="button"
              onClick={() => void undoBanner.undo()}
              className="font-semibold text-[var(--background)] underline hover:opacity-90 whitespace-nowrap shrink-0 ml-2"
            >
              撤销
            </button>
          </div>
        )}

        {folder === 'drafts' ? (
          <div className="divide-y divide-[var(--border)] overflow-y-auto flex-1 min-h-0">
            {filteredDrafts.length === 0 ? (
              <div className="p-8 text-center text-xs text-[var(--faint-foreground)]">
                草稿箱为空
              </div>
            ) : (
              filteredDrafts.map((d) => (
                <div key={d.id} className="p-3.5 hover:bg-[var(--muted)]/60 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[var(--foreground)] truncate">
                      {d.to || '（未填收件人）'}
                    </span>
                    <span className="text-[11px] text-[var(--faint-foreground)] shrink-0">
                      {d.updatedAt}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-[var(--foreground)] truncate">
                    {d.subject || '（无主题）'}
                  </div>
                  <div className="text-xs text-[var(--muted-foreground)] line-clamp-2">
                    {d.body || '（空白正文）'}
                  </div>
                  <div className="flex items-center justify-between pt-1 gap-2">
                    {d.botOriginated ? (
                      <span className="rounded-full bg-[var(--info-bg)] border border-[var(--info-border)] px-2 py-0.5 text-[11px] font-medium text-[var(--info-fg)]">
                        由助手起草，等你确认
                      </span>
                    ) : d.perVendorOverrides && Object.keys(d.perVendorOverrides).length >= 2 ? (
                      <span className="rounded-full bg-[var(--jade-bg)] border border-[var(--jade-border)] px-2 py-0.5 text-[11px] font-medium text-[var(--jade-fg)]">
                        分家独立草稿（{Object.keys(d.perVendorOverrides).length} 封）
                      </span>
                    ) : (
                      <span className="text-[11px] text-[var(--faint-foreground)]">本人草稿</span>
                    )}
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() =>
                          openCompose({
                            mode: d.mode,
                            draftId: d.id,
                            threadId: d.threadId,
                            senderMode: d.senderMode,
                            botId: d.botId,
                            to: d.to,
                            cc: d.cc,
                            subject: d.subject,
                            body: d.body,
                            quotedText: d.quotedText,
                            attachments: d.attachments,
                            botOriginated: d.botOriginated,
                            perVendorOverrides: d.perVendorOverrides,
                          })
                        }
                        className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        继续编辑
                      </button>
                      <button
                        type="button"
                        aria-label="丢弃草稿"
                        onClick={async () => {
                          try {
                            setLocalError(null);
                            await adapter.deleteDraft(d.id);
                            await loadData();
                          } catch (err) {
                            setLocalError(formatActionErrorMessage(err, '删除草稿失败，请稍后重试'));
                          }
                        }}
                        className="rounded-[10px] p-1 text-[var(--faint-foreground)] hover:bg-[var(--destructive-bg)] hover:text-[var(--destructive)] whitespace-nowrap shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5 shrink-0" />
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)] overflow-y-auto flex-1 min-h-0">
            {filteredThreads.length === 0 ? (
              <div className="p-8 text-center text-xs text-[var(--faint-foreground)]">
                当前分类或搜索条件下暂无邮件
              </div>
            ) : (
              filteredThreads.map((t) => {
                const isActive = t.id === selectedThreadId;
                const rowPills = buildThreadPills(t);
                return (
                  <div
                    key={t.id}
                    className={`flex items-start gap-2 px-3 py-3 cursor-pointer ${
                      isActive
                        ? 'bg-[var(--accent)] border-l-[3px] border-l-[var(--primary)] pl-[9px]'
                        : 'hover:bg-[var(--muted)]/60'
                    }`}
                  >
                    <input
                      type="checkbox"
                      aria-label={`选择邮件 ${t.subject}`}
                      checked={selectedIds.includes(t.id)}
                      onChange={() => toggleSelectRow(t.id)}
                      className="mt-1 shrink-0"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedThreadId(t.id);
                        setActionMessage(null);
                      }}
                      className="flex-1 min-w-0 text-left"
                    >
                      <div className="flex items-center justify-between gap-2 mb-0.5">
                        <span
                          className={`text-[13px] truncate ${
                            t.unread
                              ? 'font-bold text-[var(--foreground)]'
                              : 'font-medium text-[var(--muted-foreground)]'
                          }`}
                        >
                          {t.starred ? '★ ' : ''}
                          {sanitizeSenderDisplayName(t.fromName, t.fromEmail)}
                        </span>
                        <span className="text-[11px] text-[var(--faint-foreground)] shrink-0 tabular-nums">
                          {t.timeLabel}
                        </span>
                      </div>
                      <div className="text-xs font-semibold text-[var(--foreground)] truncate">
                        {t.subject}
                      </div>
                      <div className="text-xs text-[var(--muted-foreground)] truncate mt-0.5">
                        {t.snippet}
                      </div>
                      {rowPills.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-1.5">
                          {rowPills.map((pill) => (
                            <span
                              key={pill.key}
                              className={`rounded-full px-2 py-0.5 text-[10px] truncate max-w-[160px] ${pill.cls}`}
                            >
                              {pill.label}
                            </span>
                          ))}
                        </div>
                      )}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>

      {/* 右侧阅读区 */}
      <div
        className="bg-[var(--background)] p-5 overflow-y-auto min-w-0 min-h-0"
        aria-label="邮件阅读区"
      >
        {folder === 'drafts' ? (
          <div className="flex h-full items-center justify-center text-sm text-[var(--faint-foreground)]">
            请从左侧草稿箱选择一封草稿继续编辑，或点击“写邮件”起草新邮件。
          </div>
        ) : !activeThread ? (
          <div className="flex h-full flex-col items-center justify-center text-center text-[var(--faint-foreground)] py-16">
            <div className="text-sm font-medium text-[var(--muted-foreground)]">
              当前无可展示的邮件
            </div>
            <p className="mt-1 text-xs">尝试切换其他目录或更换搜索词。</p>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <div className="flex items-start justify-between gap-2">
                <h2 className="text-lg font-bold text-[var(--foreground)] leading-snug min-w-0 break-words">
                  {activeThread.subject}
                </h2>
                <button
                  type="button"
                  disabled={isOffline}
                  aria-label={activeThread.starred ? '取消星标' : '星标'}
                  title={activeThread.starred ? '取消星标' : '星标'}
                  onClick={() => void handleToggleStar(activeThread)}
                  className="inline-flex h-8 w-8 items-center justify-center rounded-[10px] border border-[var(--input)] bg-[var(--card)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Star
                    className={`w-4 h-4 shrink-0 ${
                      activeThread.starred
                        ? 'fill-[var(--tone-gold)] text-[var(--tone-gold)]'
                        : 'text-[var(--faint-foreground)]'
                    }`}
                  />
                </button>
              </div>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
                <div className="flex flex-wrap items-center gap-1.5">
                  {activeThread.labels.map((l) => (
                    <span
                      key={l.id}
                      className="rounded-full bg-[var(--muted)] border border-[var(--border)] px-2.5 py-0.5 text-xs font-medium text-[var(--muted-foreground)]"
                    >
                      # {l.name}
                    </span>
                  ))}
                  {(() => {
                    const isInternalBotVerified = activeThread.verifyLabel === '本企业内部 Bot';
                    const isInternalMemberVerified = activeThread.verifyLabel === '本企业成员';
                    const isInternalVerified = isInternalMemberVerified || isInternalBotVerified;
                    const thirdParty = isThirdPartyVerified(activeThread.verificationLevel);
                    return (
                      <span
                        data-testid="mail-verify-badge"
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                          thirdParty
                            ? 'bg-[var(--success-bg)] border-[var(--success-border)] text-[var(--success-fg)]'
                            : isInternalVerified
                              ? 'bg-[var(--info-bg)] border-[var(--info-border)] text-[var(--info-fg)]'
                              : 'bg-[var(--muted)] border-[var(--border)] text-[var(--muted-foreground)]'
                        }`}
                      >
                        {thirdParty ? (
                          <ShieldCheck className="w-3.5 h-3.5 text-[var(--success)] shrink-0" />
                        ) : isInternalBotVerified ? (
                          <Bot className="w-3.5 h-3.5 text-[var(--info-fg)] shrink-0" />
                        ) : isInternalMemberVerified ? (
                          <UserCheck className="w-3.5 h-3.5 text-[var(--info-fg)] shrink-0" />
                        ) : (
                          <ShieldQuestion className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                        )}
                        {activeThread.verifyLabel}
                      </span>
                    );
                  })()}
                  {activeThread.humanTakenOver && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-[var(--success-bg)] border border-[var(--success-border)] px-2.5 py-0.5 text-xs font-semibold text-[var(--success-fg)]">
                      <UserCheck className="w-3.5 h-3.5 shrink-0" />
                      已由你接手（Bot 自动回复已立停）
                    </span>
                  )}
                  {!activeThread.humanTakenOver && activeThread.botHandling && (
                    <span className="rounded-full bg-[var(--info-bg)] border border-[var(--info-border)] px-2.5 py-0.5 text-xs font-medium text-[var(--info-fg)]">
                      {activeThread.botName || '采购助手 Bot'} 协作中
                      {activeThread.botQueuedAutoReplies > 0
                        ? ` · 待自动处理 ${activeThread.botQueuedAutoReplies} 项`
                        : ''}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {!activeThread.humanTakenOver && activeThread.botHandling && (
                    <button
                      type="button"
                      disabled={isOffline}
                      onClick={() => void handleTakeover(activeThread)}
                      className="rounded-[10px] border border-[var(--jade-border)] bg-[var(--jade-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--jade-fg)] hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                    >
                      人工接管
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleOpenReply(activeThread, 'reply')}
                    className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                  >
                    <Reply className="w-3.5 h-3.5 shrink-0" />
                    回复
                  </button>
                  <button
                    type="button"
                    onClick={() => handleOpenReply(activeThread, 'reply_all')}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <ReplyAll className="w-3.5 h-3.5 shrink-0" />
                    全部回复
                  </button>
                  <button
                    type="button"
                    onClick={() => handleOpenReply(activeThread, 'forward')}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <Forward className="w-3.5 h-3.5 shrink-0" />
                    转发
                  </button>
                  <button
                    type="button"
                    disabled={isOffline || activeBots.length === 0}
                    onClick={openInternalForwardDialog}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-2.5 py-1.5 text-xs font-semibold text-[var(--info-fg)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Bot className="w-3.5 h-3.5 shrink-0" />
                    内部转发给 Bot
                  </button>
                </div>
              </div>
            </div>

            {actionMessage && (
              <div
                role="status"
                className="rounded-[14px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3.5 py-2.5 text-xs text-[var(--info-fg)]"
              >
                {actionMessage}
              </div>
            )}

            {activeThread.botDraftReady &&
              !activeThread.humanTakenOver &&
              !activeThread.highRiskPause && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-[14px] border border-[var(--jade-border)] bg-[var(--jade-bg)] px-4 py-3 text-xs text-[var(--jade-fg)]">
                  <div>
                    <span className="font-bold">由助手起草，等你确认</span>
                    <span className="ml-1.5 opacity-90">
                      （起草不等于获准发送，在您审阅并点击发送前不会发出任何邮件）
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      openCompose({
                        mode: 'reply',
                        threadId: activeThread.id,
                        draftId: activeThread.botDraftReady!.draftId,
                        senderMode: 'bot',
                        botId: activeThread.botId,
                        to: activeThread.botDraftReady!.to,
                        subject: activeThread.botDraftReady!.subject,
                        body: activeThread.botDraftReady!.body,
                        botOriginated: true,
                      })
                    }
                    className="rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                  >
                    查看草稿并确认
                  </button>
                </div>
              )}

            {activeThread.highRiskPause && (
              <div className="rounded-[14px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-3.5 text-xs text-[var(--warning-fg)] space-y-2 min-w-0">
                <div className="flex flex-wrap items-start justify-between gap-2 min-w-0">
                  <div className="min-w-0 flex-1 break-words leading-relaxed">
                    <span className="font-semibold">
                      {activeThread.highRiskPause.friendlyNotice}
                    </span>
                    <span className="ml-2 opacity-90 break-words">
                      · 已同步交 {activeThread.highRiskPause.routedTo.join(' 与 ')} 核认（切换发件人或超时均不自动放行）
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        setShowHighRiskQuote((prev) => ({
                          ...prev,
                          [activeThread.id]: !prev[activeThread.id],
                        }))
                      }
                      className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)] px-2.5 py-1 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      {showHighRiskQuote[activeThread.id] ? '收起原话' : '查看原话'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleOpenReply(activeThread, 'reply')}
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      人工拟稿
                    </button>
                  </div>
                </div>
                {showHighRiskQuote[activeThread.id] && (
                  <div className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)] px-3 py-2 text-[var(--foreground)]">
                    原话摘录：{activeThread.highRiskPause.originalQuote}
                  </div>
                )}
              </div>
            )}

            {activeThread.pendingSendAction && (
              <div
                className={`rounded-[14px] border p-3.5 text-xs space-y-2.5 ${
                  activeThread.pendingSendAction.state === 'in_flight_unknown'
                    ? 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                    : activeThread.pendingSendAction.state === 'reconciled_not_sent'
                      ? 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]'
                      : 'border-[var(--success-border)] bg-[var(--success-bg)] text-[var(--success-fg)]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-bold">
                      {activeThread.pendingSendAction.state === 'in_flight_unknown'
                        ? '正在核对，请勿重发'
                        : activeThread.pendingSendAction.state === 'reconciled_not_sent'
                          ? '已核对未发出（旧令牌已作废，须新建审批）'
                          : '已确认服务商已受理'}
                    </div>
                    <p className="mt-0.5 opacity-90">
                      {activeThread.pendingSendAction.state === 'in_flight_unknown'
                        ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE
                        : activeThread.pendingSendAction.statusDetail}
                    </p>
                  </div>
                  {activeThread.pendingSendAction.state === 'in_flight_unknown' && (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled
                        className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)]/70 px-2.5 py-1 text-xs font-medium text-[var(--warning-fg)] cursor-not-allowed whitespace-nowrap shrink-0"
                      >
                        重发已锁定
                      </button>
                      <button
                        type="button"
                        disabled={isOffline}
                        onClick={() =>
                          setReconcileOpenId((prev) =>
                            prev === activeThread.pendingSendAction!.actionId
                              ? null
                              : activeThread.pendingSendAction!.actionId,
                          )
                        }
                        className="rounded-[10px] bg-[var(--primary)] px-3 py-1 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                      >
                        人工已发箱核验登记
                      </button>
                    </div>
                  )}
                </div>

                {reconcileOpenId === activeThread.pendingSendAction.actionId && (
                  <div className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)] p-3 space-y-2 text-[var(--foreground)]">
                    <div className="font-semibold">
                      受控人工已发箱核验登记（请先登录邮箱服务商已发箱核对）
                    </div>
                    <input
                      type="text"
                      value={reconcileNote}
                      onChange={(e) => setReconcileNote(e.target.value)}
                      placeholder="填写核验备注（例如：16:56 查腾讯企业邮已发箱无此邮件）"
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={isOffline}
                        onClick={() =>
                          void handleManualReconcile(
                            activeThread.pendingSendAction!.actionId,
                            'confirmed_in_sent',
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--success-border)] bg-[var(--success-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--success-fg)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        已发箱可见（确认已发）
                      </button>
                      <button
                        type="button"
                        disabled={isOffline}
                        onClick={() =>
                          void handleManualReconcile(
                            activeThread.pendingSendAction!.actionId,
                            'confirmed_not_sent',
                          )
                        }
                        className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--info-fg)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                      >
                        确认未发（作废旧令牌）
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="space-y-3">
              {activeThread.messages.map((msg) => (
                <article
                  key={msg.id}
                  data-message-id={msg.id}
                  data-focused-message={navigationParams?.messageId === msg.id ? 'true' : undefined}
                  className={`rounded-[14px] border p-4 shadow-[var(--shadow-card)] ${
                    navigationParams?.messageId === msg.id
                      ? 'border-[var(--primary)] bg-[var(--accent)]/40'
                      : msg.outgoing
                        ? 'border-[var(--jade-border)] bg-[var(--dialog)]'
                        : 'border-[var(--border)] bg-[var(--card)]'
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2 mb-2.5 min-w-0">
                    <div className="text-[13px] font-bold text-[var(--foreground)] min-w-0 break-words">
                      {sanitizeSenderDisplayName(msg.senderDisplay, msg.senderEmail)}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {canEmitHostActions && hostCapabilities?.toTask === true && (
                        <button
                          type="button"
                          data-testid={`mail-action-to-task-${msg.id}`}
                          onClick={() =>
                            void handleHostMailAction('mail.toTask', activeThread, msg)
                          }
                          className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-0.5 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                        >
                          <ListTodo className="w-3 h-3 text-[var(--tone-gold)] shrink-0" />
                          转为任务
                        </button>
                      )}
                      {canEmitHostActions && hostCapabilities?.toSchedule === true && (
                        <button
                          type="button"
                          data-testid={`mail-action-to-schedule-${msg.id}`}
                          onClick={() =>
                            void handleHostMailAction('mail.toSchedule', activeThread, msg)
                          }
                          className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-0.5 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                        >
                          <CalendarPlus className="w-3 h-3 text-[var(--tone-gold)] shrink-0" />
                          转为日程
                        </button>
                      )}
                      <span className="text-xs text-[var(--faint-foreground)] shrink-0 whitespace-nowrap tabular-nums">
                        {msg.timeLabel}
                      </span>
                    </div>
                  </div>
                  <SandboxedMailBody message={msg} />
                  {msg.attachments.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-2">
                      {msg.attachments.map((att) => {
                        const canDownloadAttachment =
                          adapter.mode === 'http' &&
                          typeof adapter.getMailAttachmentContentUrl === 'function' &&
                          att.source !== 'sample' &&
                          (typeof att.downloadable === 'boolean'
                            ? att.downloadable
                            : Boolean(att.blobId) ||
                              (att.source === 'resend' && Boolean(att.resendEmailId)));
                        const downloadKey = `${msg.id}::${att.id}`;
                        return (
                          <span
                            key={att.id}
                            className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--border)] bg-[var(--muted)] px-2.5 py-1 text-xs font-medium text-[var(--foreground)]"
                          >
                            <Paperclip className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                            <span>
                              {att.name} ({att.sizeLabel})
                            </span>
                            {canDownloadAttachment && (
                              <button
                                type="button"
                                disabled={downloadingAttachmentKey === downloadKey}
                                data-testid={`mail-action-download-attachment-${att.id}`}
                                onClick={() => void handleDownloadAttachment(activeThread, msg, att)}
                                className="ml-1 inline-flex items-center gap-1 rounded-[6px] border border-[var(--input)] bg-[var(--card)] px-1.5 py-0.5 text-[11px] font-semibold text-[var(--foreground)] hover:bg-[var(--secondary)] disabled:opacity-50 whitespace-nowrap shrink-0"
                              >
                                <Download className="w-3 h-3 text-[var(--primary)] shrink-0" />
                                {downloadingAttachmentKey === downloadKey ? '下载中…' : '下载'}
                              </button>
                            )}
                            {canEmitHostActions && hostCapabilities?.saveAttachment === true && (
                              <button
                                type="button"
                                data-testid={`mail-action-save-attachment-${att.id}`}
                                onClick={() =>
                                  void handleHostMailAction(
                                    'mail.saveAttachment',
                                    activeThread,
                                    msg,
                                    att,
                                  )
                                }
                                className="ml-1 inline-flex items-center gap-1 rounded-[6px] border border-[var(--input)] bg-[var(--card)] px-1.5 py-0.5 text-[11px] font-semibold text-[var(--foreground)] hover:bg-[var(--secondary)] whitespace-nowrap shrink-0"
                              >
                                <FolderUp className="w-3 h-3 text-[var(--tone-gold)] shrink-0" />
                                存微盘
                              </button>
                            )}
                          </span>
                        );
                      })}
                    </div>
                  )}
                </article>
              ))}
            </div>

            <div className="border-t border-dashed border-[var(--border)] pt-3">
              <button
                type="button"
                aria-expanded={Boolean(expandedSecurity[activeThread.id])}
                onClick={() =>
                  setExpandedSecurity((prev) => ({
                    ...prev,
                    [activeThread.id]: !prev[activeThread.id],
                  }))
                }
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--muted-foreground)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
              >
                <span>发件身份与安全核验详情</span>
                {expandedSecurity[activeThread.id] ? (
                  <ChevronUp className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                )}
              </button>

              {expandedSecurity[activeThread.id] && (
                <div className="mt-2.5 rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] p-3.5 text-xs space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                    <div className="rounded-[10px] bg-[var(--card)] border border-[var(--border)] p-2.5">
                      <div className="font-semibold text-[var(--foreground)] mb-1">发信时状态</div>
                      <p className="text-[var(--muted-foreground)] leading-relaxed">
                        {activeThread.securityDetails.atSendTime}
                      </p>
                    </div>
                    <div className="rounded-[10px] bg-[var(--card)] border border-[var(--border)] p-2.5">
                      <div className="font-semibold text-[var(--foreground)] mb-1">当前状态</div>
                      <p className="text-[var(--muted-foreground)] leading-relaxed">
                        {activeThread.securityDetails.currentStatus}
                      </p>
                    </div>
                    <div className="rounded-[10px] bg-[var(--card)] border border-[var(--border)] p-2.5">
                      <div className="font-semibold text-[var(--foreground)] mb-1">覆盖缺口</div>
                      <p className="text-[var(--muted-foreground)] leading-relaxed">
                        {activeThread.securityDetails.coverageGap}
                      </p>
                    </div>
                  </div>

                  <div className="rounded-[10px] bg-[var(--card)] border border-[var(--border)] p-2.5">
                    <div className="font-semibold text-[var(--foreground)] mb-1">入站域检依据</div>
                    <div className="flex flex-wrap gap-2 text-[11px] text-[var(--muted-foreground)] mb-1">
                      <span>SPF: {activeThread.securityDetails.inboundDomainCheck.spf}</span>
                      <span>DKIM: {activeThread.securityDetails.inboundDomainCheck.dkim}</span>
                      <span>DMARC: {activeThread.securityDetails.inboundDomainCheck.dmarc}</span>
                      <span>核验状态：{activeThread.verifyLabel}</span>
                    </div>
                    <p className="text-[var(--muted-foreground)]">
                      {activeThread.securityDetails.inboundDomainCheck.summary}
                    </p>
                  </div>

                  {activeThread.messages.some((m) => m.attachments.length > 0) && (
                    <div className="rounded-[10px] bg-[var(--card)] border border-[var(--border)] p-2.5">
                      <div className="font-semibold text-[var(--foreground)] mb-1">
                        附件 SHA-256 完整性指纹
                      </div>
                      <div className="space-y-1">
                        {activeThread.messages
                          .flatMap((m) => m.attachments)
                          .map((att) => (
                            <div
                              key={att.id}
                              className="font-mono text-[11px] text-[var(--muted-foreground)] break-all"
                            >
                              <span className="font-sans font-medium text-[var(--foreground)]">
                                {att.name}：
                              </span>
                              {att.sha256}
                            </div>
                          ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* V2.2 品牌化 HTML 邮件模板工作室 */}
      <MailTemplateStudioDialog
        open={templatesOpen}
        onOpenChange={setTemplatesOpen}
        onSaved={(msg) => setActionMessage(msg)}
      />

      {/* V2.2 企业内部 Bot 断外链防呆转发弹窗 */}
      <Dialog.Root open={internalForwardOpen} onOpenChange={setInternalForwardOpen}>
        <Dialog.Portal>
          <div
            className="torchlink-mount-root"
            data-torchling-theme="v3"
            data-theme={effectiveTheme}
            data-host-tokens={effectiveHostTokensInherited ? 'inherited' : 'fallback'}
          >
            <Dialog.Overlay
              className="fixed inset-0 z-[100] bg-[var(--overlay)] backdrop-blur-[1px]"
              style={{ position: 'fixed', inset: 0, zIndex: 100 }}
            />
            <div
              data-testid="torchlink-dialog-stage"
              className="fixed inset-0 z-[110] flex items-center justify-center p-4 pointer-events-none"
              style={{
                position: 'fixed',
                inset: 0,
                zIndex: 110,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: '16px',
                pointerEvents: 'none',
              }}
            >
              <Dialog.Content
                aria-describedby={undefined}
                className="relative pointer-events-auto w-[94vw] max-w-md max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
              <Dialog.Title className="inline-flex items-center gap-2 text-sm font-bold text-[var(--foreground)]">
                <Bot className="w-4 h-4 text-[var(--tone-jade)] shrink-0" />
                内部转发给本企业 Bot
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭内部转发弹窗"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            <div className="p-5 space-y-3 text-xs">
              <div className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3.5 py-2.5 text-[var(--info-fg)] leading-relaxed">
                纯内部新线程，已自动隔离外部收件人，内置 ≤3 跳防循环保护（绝不向外部供应商泄露内部批注）。
              </div>
              {internalForwardError && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-[var(--destructive-fg)]"
                >
                  {internalForwardError}
                </div>
              )}
              <div>
                <label
                  htmlFor="internal-forward-bot"
                  className="block font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  选择本企业运行中的内部 Bot
                </label>
                <select
                  id="internal-forward-bot"
                  value={internalForwardBotId}
                  onChange={(e) => setInternalForwardBotId(e.target.value)}
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                >
                  {activeBots.map((bot) => (
                    <option key={bot.id} value={bot.id}>
                      {bot.name}（{bot.mailbox}）
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="internal-forward-note"
                  className="block font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  内部批注（仅本企业内部可见）
                </label>
                <textarea
                  id="internal-forward-note"
                  rows={3}
                  value={internalForwardNote}
                  onChange={(e) => setInternalForwardNote(e.target.value)}
                  placeholder="例如：请核对报价单中的 24 个月质保条款与交付周期，整理内部对比摘要。"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] leading-relaxed focus:border-[var(--ring)] focus:outline-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <Dialog.Close asChild>
                  <button
                    type="button"
                    className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    取消
                  </button>
                </Dialog.Close>
                <button
                  type="button"
                  disabled={isOffline || internalForwardSubmitting}
                  onClick={() => void handleSubmitInternalForward()}
                  className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {internalForwardSubmitting ? '转发中...' : '确认内部转发'}
                </button>
              </div>
            </div>
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
