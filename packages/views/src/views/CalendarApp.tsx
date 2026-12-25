import { useCallback, useEffect, useMemo, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  isPrivateFreeBusyBlock,
  useHost,
  validateSingleAttendeeEmail,
  type BotIdentityRecord,
  type CalendarEvent,
  type CalendarRangeData,
  type ContactRecord,
  type ExternalAvailabilityPreview,
  type ImipPartstat,
  type WorkCalendarEvent,
} from '@torchlink/core-sdk';
import {
  AlertTriangle,
  Calendar as CalendarIcon,
  ChevronLeft,
  ChevronRight,
  Eye,
  Lock,
  Plus,
  X,
} from 'lucide-react';

function getTodayIsoGmt8(): string {
  const nowGmt8 = new Date(Date.now() + 8 * 60 * 60 * 1000);
  return nowGmt8.toISOString().slice(0, 10);
}

function getMondayOfIsoDate(isoDate: string): string {
  const d = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return isoDate;
  const day = d.getUTCDay(); // 0=Sun..6=Sat
  const diffToMonday = day === 0 ? -6 : 1 - day;
  d.setUTCDate(d.getUTCDate() + diffToMonday);
  return d.toISOString().slice(0, 10);
}

function addDaysIso(isoDate: string, days: number): string {
  const d = new Date(`${isoDate}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function buildMonthCells(anchorIso: string): Array<{ date: string; dayNum: number }> {
  const [yStr, mStr] = anchorIso.split('-');
  const year = Number.parseInt(yStr || '2026', 10);
  const month = Number.parseInt(mStr || '12', 10);
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const ym = `${year}-${String(month).padStart(2, '0')}`;
  return Array.from({ length: daysInMonth }, (_, i) => ({
    date: `${ym}-${String(i + 1).padStart(2, '0')}`,
    dayNum: i + 1,
  }));
}

const WEEKDAY_NAMES = ['周一', '周二', '周三', '周四', '周五', '周六', '周日'];

const BOT_CALENDAR_COLORS = [
  {
    dot: 'var(--tone-gold)',
    pill: 'bg-[var(--gold-bg)] border-l-[var(--tone-gold)] text-[var(--gold-fg)]',
  },
  {
    dot: 'var(--tone-jade)',
    pill: 'bg-[var(--jade-bg)] border-l-[var(--tone-jade)] text-[var(--jade-fg)]',
  },
  {
    dot: 'var(--tone-violet)',
    pill: 'bg-[var(--violet-bg)] border-l-[var(--tone-violet)] text-[var(--violet-fg)]',
  },
  {
    dot: 'var(--tone-sky)',
    pill: 'bg-[var(--info-bg)] border-l-[var(--tone-sky)] text-[var(--info-fg)]',
  },
];

const TIME_SLOTS = [
  { label: '10:00', startHour: 9, endHour: 12, defaultStart: '10:00', defaultEnd: '10:45' },
  { label: '14:00', startHour: 12, endHour: 16, defaultStart: '14:00', defaultEnd: '14:45' },
  { label: '16:00', startHour: 16, endHour: 20, defaultStart: '16:00', defaultEnd: '16:45' },
];

const IMIP_PARTSTAT_LABELS: Record<ImipPartstat, string> = {
  'NEEDS-ACTION': '待对方应答',
  ACCEPTED: '已接受',
  DECLINED: '已拒绝',
  TENTATIVE: '暂定',
  CANCELLED: '已取消',
};

function eventHour(hhmm: string): number {
  const h = Number.parseInt(hhmm.split(':')[0] || '10', 10);
  return Number.isNaN(h) ? 10 : h;
}

function eventPillClass(ev: CalendarEvent, botColorIdxById: Map<string, number>): string {
  if (isPrivateFreeBusyBlock(ev)) {
    return 'bg-[var(--muted)] border-l-[var(--faint-foreground)] text-[var(--muted-foreground)]';
  }
  if (ev.status === 'cancelled') {
    return 'bg-[var(--muted)] border-l-[var(--faint-foreground)] text-[var(--faint-foreground)]';
  }
  if (ev.status === 'declined') {
    return 'bg-[var(--destructive-bg)] border-l-[var(--destructive)] text-[var(--destructive-fg)]';
  }
  if (ev.ownerType === 'bot' || ev.layer === 'bot') {
    const idx = ev.ownerBotId ? (botColorIdxById.get(ev.ownerBotId) ?? 0) : 0;
    return BOT_CALENDAR_COLORS[idx % BOT_CALENDAR_COLORS.length].pill;
  }
  return 'bg-[var(--info-bg)] border-l-[var(--tone-sky)] text-[var(--info-fg)]';
}

function displayEventTitle(ev: CalendarEvent): string {
  return isPrivateFreeBusyBlock(ev) ? '忙碌（私人日历）' : ev.title;
}

function displayEventStatusLabel(ev: CalendarEvent): string {
  if (isPrivateFreeBusyBlock(ev)) {
    return ev.busyStatus === 'OOO'
      ? '对外仅显不可用（外出）'
      : ev.busyStatus === 'TENTATIVE'
        ? '对外仅显不可用（暂定）'
        : '对外仅显不可用';
  }
  return ev.statusLabel;
}

export interface CalendarAppProps {
  refreshSignal?: number;
}

export function CalendarApp({ refreshSignal = 0 }: CalendarAppProps) {
  const {
    adapter,
    controlPlaneHealth,
    externalReadOnlyDeadlines,
    milestoneSourceDisconnected,
    resolvedTheme: hostTheme,
    hostTokensInherited: ctxHostTokensInherited,
  } = useHost();
  const effectiveTheme =
    hostTheme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');
  const effectiveHostTokensInherited = ctxHostTokensInherited ?? false;
  const isOffline = controlPlaneHealth.status === 'offline';

  const todayIso = useMemo(() => getTodayIsoGmt8(), []);
  const todayMonday = useMemo(() => getMondayOfIsoDate(todayIso), [todayIso]);

  const [data, setData] = useState<CalendarRangeData | null>(null);
  const [contacts, setContacts] = useState<ContactRecord[]>([]);
  const [activeBots, setActiveBots] = useState<BotIdentityRecord[]>([]);
  const [viewMode, setViewMode] = useState<'week' | 'month'>('week');
  const [weekOffset, setWeekOffset] = useState(0);
  const [anchorBaseWeekStart, setAnchorBaseWeekStart] = useState<string>(todayMonday);

  // Human + multi-Bot visibility state
  const [showHumanWork, setShowHumanWork] = useState(true);
  const [showPrivate, setShowPrivate] = useState(true);
  const [visibleBotIds, setVisibleBotIds] = useState<Record<string, boolean>>({});
  const [selectedEventId, setSelectedEventId] = useState<string | null>('ev1');
  const [banner, setBanner] = useState<{ tone: 'info' | 'warn'; text: string } | null>(null);

  // Proposal / New Event Dialog state
  const [proposalOpen, setProposalOpen] = useState(false);
  const [proposalMode, setProposalMode] = useState<'create' | 'reschedule' | 'counter'>('create');
  const [proposalEventId, setProposalEventId] = useState<string | undefined>(undefined);
  const [formTitle, setFormTitle] = useState('');
  const [formAttendee, setFormAttendee] = useState('');
  const [formDate, setFormDate] = useState(todayIso);
  const [formStart, setFormStart] = useState('16:00');
  const [formEnd, setFormEnd] = useState('16:45');
  const [formTimezone, setFormTimezone] = useState('GMT+8');
  const [formNote, setFormNote] = useState('');
  const [formOwnerKey, setFormOwnerKey] = useState<string>('human');
  const [formError, setFormError] = useState<string | null>(null);

  // External availability preview modal (dynamic from listContacts)
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewContactId, setPreviewContactId] = useState<string>('');
  const [previewData, setPreviewData] = useState<ExternalAvailabilityPreview | null>(null);

  const requestedWeekStart = useMemo(() => {
    if (adapter.mode === 'http') {
      return addDaysIso(todayMonday, weekOffset * 7);
    }
    return weekOffset === 0 ? undefined : addDaysIso(anchorBaseWeekStart, weekOffset * 7);
  }, [adapter.mode, todayMonday, anchorBaseWeekStart, weekOffset]);

  const currentWeekStart = useMemo(
    () => requestedWeekStart ?? data?.weekStart ?? todayMonday,
    [requestedWeekStart, data?.weekStart, todayMonday],
  );

  const weekDays = useMemo(
    () =>
      WEEKDAY_NAMES.map((weekday, idx) => {
        const date = addDaysIso(currentWeekStart, idx);
        return { date, weekday, dayNum: date.slice(8, 10) };
      }),
    [currentWeekStart],
  );

  const monthDates = useMemo(() => buildMonthCells(currentWeekStart), [currentWeekStart]);
  const displayedYearMonthLabel = useMemo(() => {
    const [y, m] = currentWeekStart.split('-');
    return `${y}年 ${Number.parseInt(m || '1', 10)}月`;
  }, [currentWeekStart]);

  const botColorIdxById = useMemo(
    () => new Map(activeBots.map((b, idx) => [b.id, idx])),
    [activeBots],
  );

  const loadCalendar = useCallback(async () => {
    try {
      const [calRes, contactList, botsList] = await Promise.all([
        adapter.getCalendarWeek(requestedWeekStart),
        adapter.listContacts({ group: 'all' }),
        adapter.listBots().catch(() => [] as BotIdentityRecord[]),
      ]);
      setData(calRes);
      if (weekOffset === 0 && calRes.weekStart) {
        setAnchorBaseWeekStart(calRes.weekStart);
      }
      const externalContacts = contactList.filter((c) => c.group !== 'internal_bot');
      setContacts(externalContacts);
      const activeBotList = botsList.filter((b) => b.status === 'active');
      setActiveBots(activeBotList);
      setVisibleBotIds((prev) => {
        const next = { ...prev };
        for (const b of activeBotList) {
          if (!(b.id in next)) next[b.id] = true;
        }
        return next;
      });
      setPreviewContactId((prev) =>
        prev && externalContacts.some((c) => c.id === prev)
          ? prev
          : externalContacts[0]?.id ?? '',
      );
      setSelectedEventId((prev) =>
        prev && calRes.events.some((e) => e.id === prev) ? prev : calRes.events[0]?.id ?? null,
      );
    } catch (err) {
      setBanner({
        tone: 'warn',
        text: err instanceof Error ? err.message : '加载日历数据失败，请稍后重试',
      });
    }
  }, [adapter, requestedWeekStart, weekOffset]);

  useEffect(() => {
    void loadCalendar();
  }, [loadCalendar, refreshSignal]);

  const loadExternalPreview = useCallback(
    async (contactId: string) => {
      if (!contactId) return;
      try {
        const contact = contacts.find((c) => c.id === contactId);
        const primaryEmail = contact?.identifiers.find(
          (i) => i.status === 'primary' && i.verifiedByReview,
        )?.email;
        const res = await adapter.getExternalAvailabilityPreview({
          contactId,
          inviteeEmail: primaryEmail,
          weekStart: currentWeekStart,
        });
        setPreviewData(res);
      } catch (err) {
        setBanner({
          tone: 'warn',
          text: err instanceof Error ? err.message : '加载外部忙闲预览失败，请稍后重试',
        });
      }
    },
    [adapter, contacts, currentWeekStart],
  );

  useEffect(() => {
    if (previewOpen && previewContactId) {
      void loadExternalPreview(previewContactId);
    }
  }, [previewOpen, previewContactId, loadExternalPreview, data?.privateAuthState]);

  const deadlines = useMemo(
    () => externalReadOnlyDeadlines ?? data?.readOnlyDeadlines ?? [],
    [externalReadOnlyDeadlines, data?.readOnlyDeadlines],
  );

  const visibleEvents = useMemo(() => {
    if (!data) return [];
    return data.events.filter((ev) => {
      if (isPrivateFreeBusyBlock(ev)) return showPrivate;
      const isBotEvent = ev.ownerType === 'bot' || ev.layer === 'bot';
      if (!isBotEvent) return showHumanWork;
      if (ev.ownerBotId && ev.ownerBotId in visibleBotIds) {
        return visibleBotIds[ev.ownerBotId];
      }
      return Object.values(visibleBotIds).length === 0 || Object.values(visibleBotIds).some(Boolean);
    });
  }, [data, showHumanWork, showPrivate, visibleBotIds]);

  const selectedEvent = useMemo(
    () => data?.events.find((e) => e.id === selectedEventId) ?? null,
    [data, selectedEventId],
  );

  const attendeeValidation = useMemo(
    () => validateSingleAttendeeEmail(formAttendee),
    [formAttendee],
  );

  const openCreateDialog = (date = currentWeekStart, startTime = '10:00', endTime = '10:45') => {
    if (isOffline) return;
    setProposalMode('create');
    setProposalEventId(undefined);
    setFormTitle('');
    setFormAttendee('');
    setFormDate(date);
    setFormStart(startTime);
    setFormEnd(endTime);
    setFormTimezone('GMT+8');
    setFormNote('');
    setFormOwnerKey('human');
    setFormError(null);
    setProposalOpen(true);
  };

  const openRescheduleDialog = (ev: WorkCalendarEvent, mode: 'reschedule' | 'counter') => {
    if (isOffline) return;
    setProposalMode(mode);
    setProposalEventId(ev.id);
    setFormTitle(ev.title);
    setFormAttendee(ev.attendeeEmail || '');
    setFormDate(ev.date);
    setFormStart('16:00');
    setFormEnd('16:45');
    setFormTimezone(ev.timezone || 'GMT+8');
    setFormNote('');
    setFormError(null);
    setProposalOpen(true);
  };

  const handleSubmitProposal = async () => {
    if (isOffline) return;
    setFormError(null);
    if (!formTitle.trim()) {
      setFormError('请填写日程标题');
      return;
    }
    // P0-2：前端表单层严格拦截多邮箱
    const check = validateSingleAttendeeEmail(formAttendee);
    if (!check.valid) {
      setFormError(check.error || '单家隔离邀约每次仅可填写 1 个受邀邮箱');
      return;
    }

    try {
      const isBotOwner = proposalMode === 'create' && formOwnerKey !== 'human';
      const res = await adapter.validateAndSendCalendarProposal({
        mode: proposalMode,
        eventId: proposalEventId,
        title: formTitle.trim(),
        attendeeEmail: check.email,
        date: formDate,
        startTime: formStart,
        endTime: formEnd,
        timezone: formTimezone,
        note: formNote.trim() || undefined,
        ownerType: isBotOwner ? 'bot' : 'human',
        ownerBotId: isBotOwner ? formOwnerKey : undefined,
        externalDeadlines: externalReadOnlyDeadlines,
      });
      setProposalOpen(false);
      await loadCalendar();

      if (res.deadlineConflictWarning) {
        setBanner({ tone: 'warn', text: res.deadlineConflictWarning });
      } else if (res.emailNotification) {
        setBanner({
          tone: 'info',
          text: `已发送单家隔离邮件通知至 ${res.emailNotification.to}：${res.emailNotification.subject}`,
        });
      } else {
        setBanner({ tone: 'info', text: '日程已保存并更新至周/月视图。' });
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : '保存日程失败');
    }
  };

  const handleQuickRespond = async (ev: WorkCalendarEvent, mode: 'decline' | 'cancel') => {
    if (isOffline) return;
    try {
      const res = await adapter.validateAndSendCalendarProposal({
        mode,
        eventId: ev.id,
        title: ev.title,
        attendeeEmail: ev.attendeeEmail,
        date: ev.date,
        startTime: ev.startTime,
        endTime: ev.endTime,
        timezone: ev.timezone,
        externalDeadlines: externalReadOnlyDeadlines,
      });
      await loadCalendar();
      setBanner({
        tone: 'info',
        text: res.emailNotification
          ? `${mode === 'decline' ? '已拒绝该时段（未接受）' : '已取消该日程'}，并发送通知至 ${res.emailNotification.to}：${res.emailNotification.timeSummary}`
          : mode === 'decline'
            ? '已拒绝该时段（未接受）'
            : '已取消该日程',
      });
    } catch (err) {
      setBanner({
        tone: 'warn',
        text: err instanceof Error ? err.message : '操作未能完成',
      });
    }
  };

  const rangeLabel =
    viewMode === 'month'
      ? displayedYearMonthLabel
      : `${weekDays[0].date} – ${weekDays[weekDays.length - 1].date}`;

  const miniCalendarDays = useMemo(() => {
    const start = addDaysIso(currentWeekStart, -7);
    return Array.from({ length: 14 }, (_, idx) => {
      const iso = addDaysIso(start, idx);
      return { iso, dayNum: Number.parseInt(iso.slice(8, 10), 10) };
    });
  }, [currentWeekStart]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[232px_1fr] min-h-0 h-full bg-[var(--background)] text-[var(--foreground)]">
      {/* 左侧边栏：统一 232px 宽度、主按钮、迷你月历、我的日程与我名下 Bot 日历 */}
      <aside className="border-r border-[var(--sidebar-border)] bg-[var(--sidebar)] p-3.5 flex flex-col gap-4 overflow-y-auto">
        <button
          type="button"
          disabled={isOffline}
          onClick={() =>
            openCreateDialog(
              todayIso >= weekDays[0].date && todayIso <= weekDays[6].date
                ? todayIso
                : currentWeekStart,
              '10:00',
              '10:45',
            )
          }
          className="flex h-10 w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--primary)] px-4 text-[13.5px] font-semibold text-[var(--primary-foreground)] shadow-sm hover:bg-[var(--primary-hover)] disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4 shrink-0" />
          新建日程
        </button>

        {/* 动态迷你月历（高亮今天与当前周） */}
        <div>
          <div className="flex items-center justify-between px-1 text-xs font-bold text-[var(--sidebar-foreground)] mb-2">
            <span>{displayedYearMonthLabel}</span>
            <span className="text-[var(--faint-foreground)] font-medium">GMT+8</span>
          </div>
          <div className="grid grid-cols-7 gap-0.5 text-center text-[11px] font-semibold text-[var(--faint-foreground)] mb-1">
            {['一', '二', '三', '四', '五', '六', '日'].map((d) => (
              <span key={d}>{d}</span>
            ))}
          </div>
          <div className="grid grid-cols-7 gap-0.5 text-center text-[11px]">
            {miniCalendarDays.map((cell) => {
              const isToday = cell.iso === todayIso;
              const isInDisplayedWeek =
                cell.iso >= weekDays[0].date && cell.iso <= weekDays[weekDays.length - 1].date;
              return (
                <span
                  key={cell.iso}
                  className={`rounded-full py-1 tabular-nums ${
                    isToday
                      ? 'bg-[var(--primary)] font-bold text-[var(--primary-foreground)]'
                      : isInDisplayedWeek
                        ? 'bg-[var(--sidebar-accent)] font-semibold text-[var(--sidebar-accent-foreground)]'
                        : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  {cell.dayNum}
                </span>
              );
            })}
          </div>
        </div>

        {/* 区块 1：我的日程 */}
        <div className="pt-3.5 border-t border-[var(--sidebar-border)] space-y-2">
          <div className="px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
            我的日程
          </div>
          <div className="space-y-2 px-1 text-xs text-[var(--sidebar-foreground)]">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={showHumanWork}
                onChange={(e) => setShowHumanWork(e.target.checked)}
                className="shrink-0"
              />
              <span
                className="w-2.5 h-2.5 rounded-full shrink-0"
                style={{ backgroundColor: 'var(--tone-sky)' }}
              />
              <span className="truncate">我的工作日程</span>
            </label>
            <label
              className="flex items-start gap-2 cursor-pointer"
              title="私人日历仅同步忙闲状态，Bot 仅可见忙闲"
            >
              <input
                type="checkbox"
                checked={showPrivate}
                onChange={(e) => setShowPrivate(e.target.checked)}
                className="shrink-0 mt-0.5"
              />
              <span
                className="w-2.5 h-2.5 rounded-full shrink-0 mt-1"
                style={{ backgroundColor: 'var(--faint-foreground)' }}
              />
              <span className="min-w-0 leading-snug">
                <span className="block truncate">我的私人日程</span>
                <span className="block text-[10.5px] text-[var(--faint-foreground)]">
                  Bot 仅可见忙闲
                </span>
              </span>
            </label>
          </div>
        </div>

        {/* 区块 2：我名下 Bot 的日历（独立颜色多选叠加/单看） */}
        <div className="pt-3.5 border-t border-[var(--sidebar-border)] space-y-2">
          <div className="px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
            我名下 Bot 的日历
          </div>
          <p className="px-2.5 text-[11px] text-[var(--faint-foreground)] leading-relaxed">
            已授权的 Bot 可协作管理日程
          </p>
          {activeBots.length === 0 ? (
            <div className="px-2.5 text-[11px] text-[var(--faint-foreground)]">
              暂无运行中的 Bot 日历
            </div>
          ) : (
            <div className="space-y-1.5 px-1 text-xs text-[var(--sidebar-foreground)]">
              {activeBots.map((bot, idx) => {
                const color = BOT_CALENDAR_COLORS[idx % BOT_CALENDAR_COLORS.length];
                return (
                  <label key={bot.id} className="flex items-center gap-2 cursor-pointer min-w-0">
                    <input
                      type="checkbox"
                      checked={visibleBotIds[bot.id] ?? true}
                      onChange={(e) =>
                        setVisibleBotIds((prev) => ({ ...prev, [bot.id]: e.target.checked }))
                      }
                      className="shrink-0"
                    />
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: color.dot }}
                    />
                    <span className="truncate">{bot.name}</span>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      </aside>

      {/* 主日历区 */}
      <div className="flex flex-col min-w-0 min-h-0 bg-[var(--background)] overflow-y-auto">
        <div className="min-h-12 px-4 py-2 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setWeekOffset(0)}
              className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
            >
              今天
            </button>
            <div className="inline-flex items-center rounded-[10px] border border-[var(--input)] bg-[var(--card)] overflow-hidden shrink-0">
              <button
                type="button"
                aria-label="上一周期"
                onClick={() => setWeekOffset((v) => v - 1)}
                className="p-1.5 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
              >
                <ChevronLeft className="w-4 h-4 shrink-0" />
              </button>
              <button
                type="button"
                aria-label="下一周期"
                onClick={() => setWeekOffset((v) => v + 1)}
                className="p-1.5 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
              >
                <ChevronRight className="w-4 h-4 shrink-0" />
              </button>
            </div>
            <h2 className="text-[13.5px] font-semibold text-[var(--foreground)]">{rangeLabel}</h2>
            <span className="text-xs text-[var(--faint-foreground)]">北京时间 (GMT+8)</span>
            {milestoneSourceDisconnected && (
              <span className="rounded-full border border-[var(--border)] bg-[var(--muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--muted-foreground)]">
                任务源暂未连通
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-[10px] border border-[var(--border)] bg-[var(--muted)] p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setViewMode('week')}
                className={`rounded-[8px] px-2.5 py-1 font-semibold whitespace-nowrap shrink-0 ${
                  viewMode === 'week'
                    ? 'bg-[var(--card)] text-[var(--foreground)] shadow-sm'
                    : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                周视图
              </button>
              <button
                type="button"
                onClick={() => setViewMode('month')}
                className={`rounded-[8px] px-2.5 py-1 font-semibold whitespace-nowrap shrink-0 ${
                  viewMode === 'month'
                    ? 'bg-[var(--card)] text-[var(--foreground)] shadow-sm'
                    : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                月视图
              </button>
            </div>
            <button
              type="button"
              onClick={() => setPreviewOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--jade-border)] bg-[var(--jade-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--jade-fg)] hover:opacity-90 whitespace-nowrap shrink-0"
            >
              <Eye className="w-3.5 h-3.5 shrink-0" />
              查看外部看到的忙闲
            </button>
          </div>
        </div>

        <div className="p-4 flex flex-col gap-3 flex-1 min-h-0">
          {data?.privateAuthState === 'revoked' && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-[14px] border border-[var(--warning-border)] bg-[var(--warning-bg)] px-3.5 py-2 text-xs text-[var(--warning-fg)]"
            >
              <AlertTriangle className="w-4 h-4 text-[var(--warning)] shrink-0" />
              <span>
                私人日历读取授权已撤销：未排程时段当前为 <strong>可用性未知</strong>
                ，系统绝不会对外推荐为空闲。
              </span>
            </div>
          )}

          {banner && (
            <div
              role="status"
              data-testid="calendar-banner"
              className={`flex items-start justify-between gap-2 rounded-[14px] border px-3.5 py-2.5 text-xs ${
                banner.tone === 'warn'
                  ? 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                  : 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]'
              }`}
            >
              <span className="min-w-0 leading-relaxed">{banner.text}</span>
              <button
                type="button"
                aria-label="关闭提示"
                onClick={() => setBanner(null)}
                className="rounded-md p-0.5 opacity-75 hover:opacity-100 whitespace-nowrap shrink-0"
              >
                <X className="w-3.5 h-3.5 shrink-0" />
              </button>
            </div>
          )}

          {/* 周视图 / 月视图（7天完整当前周周一至周日） */}
          {viewMode === 'week' ? (
            <div className="grid grid-cols-[54px_repeat(7,minmax(0,1fr))] rounded-[14px] border border-[var(--border)] bg-[var(--card)] overflow-hidden flex-1">
              <div className="flex items-center justify-center border-b border-r border-[var(--border)] bg-[var(--dialog)] text-[11px] text-[var(--faint-foreground)]">
                时间
              </div>
              {weekDays.map((d) => {
                const dayDeadline = deadlines.find((dl) => dl.date === d.date);
                const isToday = d.date === todayIso;
                return (
                  <div
                    key={d.date}
                    className={`min-w-0 border-b border-r border-[var(--border)] px-1.5 py-2.5 text-center ${
                      isToday ? 'bg-[var(--primary-soft)]' : 'bg-[var(--dialog)]'
                    }`}
                  >
                    <div
                      className={`text-[11px] truncate ${
                        isToday
                          ? 'font-bold text-[var(--gold-fg)]'
                          : 'text-[var(--muted-foreground)]'
                      }`}
                    >
                      {d.weekday}
                      {isToday ? ' · 今天' : ''}
                    </div>
                    <div
                      className={`text-base font-bold tabular-nums ${
                        isToday ? 'text-[var(--gold-fg)]' : 'text-[var(--foreground)]'
                      }`}
                    >
                      {d.dayNum}
                    </div>
                    {dayDeadline && (
                      <div
                        data-testid="readonly-deadline-marker"
                        title={dayDeadline.title}
                        className="mt-1 inline-flex max-w-full flex-col items-center gap-0.5 rounded-[8px] border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2 py-0.5 text-[10px] font-semibold text-[var(--warning-fg)] overflow-hidden"
                      >
                        <span className="inline-flex max-w-full items-center gap-1 truncate">
                          <Lock className="w-2.5 h-2.5 shrink-0" />
                          <span className="truncate">{dayDeadline.time} 截标截止</span>
                        </span>
                        {dayDeadline.title && !dayDeadline.title.includes('截标截止') && (
                          <span className="text-[9.5px] font-normal opacity-90 truncate max-w-full">
                            {dayDeadline.title}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}

              {TIME_SLOTS.map((slot) => (
                <div key={slot.label} className="contents">
                  <div className="border-b border-r border-[var(--border)] bg-[var(--dialog)]/50 px-2 py-3 text-right text-[11px] text-[var(--faint-foreground)] tabular-nums">
                    {slot.label}
                  </div>
                  {weekDays.map((d) => {
                    const cellEvents = visibleEvents.filter((ev) => {
                      if (ev.date !== d.date) return false;
                      const h = eventHour(ev.startTime);
                      return h >= slot.startHour && h < slot.endHour;
                    });
                    return (
                      <div
                        key={`${d.date}-${slot.label}`}
                        role="button"
                        tabIndex={0}
                        aria-label={`空白时段 ${d.date} ${slot.defaultStart}`}
                        onClick={(e) => {
                          if (e.target === e.currentTarget && !isOffline) {
                            openCreateDialog(d.date, slot.defaultStart, slot.defaultEnd);
                          }
                        }}
                        onKeyDown={(e) => {
                          if (
                            (e.key === 'Enter' || e.key === ' ') &&
                            e.target === e.currentTarget &&
                            !isOffline
                          ) {
                            e.preventDefault();
                            openCreateDialog(d.date, slot.defaultStart, slot.defaultEnd);
                          }
                        }}
                        className="min-w-0 min-h-[96px] border-b border-r border-[var(--border)] p-1.5 hover:bg-[var(--muted)]/60 space-y-1.5 overflow-hidden"
                      >
                        {cellEvents.map((ev) => {
                          const isCancelled =
                            !isPrivateFreeBusyBlock(ev) && ev.status === 'cancelled';
                          const timeStatusText = `${ev.startTime}–${ev.endTime} · ${displayEventStatusLabel(ev)}`;
                          return (
                            <button
                              key={ev.id}
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedEventId(ev.id);
                              }}
                              className={`block w-full min-w-0 text-left rounded-[8px] border-l-[3px] px-2 py-1.5 text-xs overflow-hidden ${eventPillClass(
                                ev,
                                botColorIdxById,
                              )} ${selectedEventId === ev.id ? 'ring-2 ring-[var(--ring)]' : ''}`}
                            >
                              <div
                                title={displayEventTitle(ev)}
                                className={`font-bold truncate ${isCancelled ? 'line-through' : ''}`}
                              >
                                {isCancelled ? '[已取消] ' : ''}
                                {displayEventTitle(ev)}
                              </div>
                              <div
                                title={timeStatusText}
                                className="text-[10.5px] opacity-85 truncate"
                              >
                                {timeStatusText}
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-7 rounded-[14px] border border-[var(--border)] bg-[var(--card)] overflow-hidden flex-1">
              {['周一', '周二', '周三', '周四', '周五', '周六', '周日'].map((wd) => (
                <div
                  key={wd}
                  className="border-b border-r border-[var(--border)] bg-[var(--dialog)] py-2 text-center text-xs font-semibold text-[var(--muted-foreground)]"
                >
                  {wd}
                </div>
              ))}
              {monthDates.map((cell) => {
                const dayEvents = visibleEvents.filter((e) => e.date === cell.date);
                const dl = deadlines.find((d) => d.date === cell.date);
                return (
                  <div
                    key={cell.date}
                    className="min-w-0 min-h-[82px] border-b border-r border-[var(--border)] p-1.5 text-xs space-y-1 overflow-hidden"
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-semibold text-[var(--foreground)] tabular-nums">
                        {cell.dayNum}
                      </span>
                      {dl && (
                        <span className="rounded bg-[var(--warning-bg)] px-1 text-[10px] font-semibold text-[var(--warning-fg)] truncate max-w-full">
                          {dl.time} 截止
                        </span>
                      )}
                    </div>
                    {dayEvents.map((ev) => {
                      const isCancelled = !isPrivateFreeBusyBlock(ev) && ev.status === 'cancelled';
                      return (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => setSelectedEventId(ev.id)}
                          className={`block w-full truncate rounded px-1.5 py-0.5 text-left text-[11px] border-l-2 ${eventPillClass(
                            ev,
                            botColorIdxById,
                          )} ${isCancelled ? 'line-through' : ''}`}
                        >
                          {isCancelled ? '[已取消] ' : ''}
                          {ev.startTime} {displayEventTitle(ev)}
                        </button>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          )}

          {/* 日程详情卡（P0-6：私人忙闲块类型层零 title/canSendEmail，无任何外发入口） */}
          {selectedEvent && (
            <div
              data-testid="calendar-event-detail"
              className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 shadow-[var(--shadow-card)] flex flex-wrap items-start justify-between gap-4"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <CalendarIcon className="w-4 h-4 text-[var(--primary)] shrink-0" />
                  <span className="text-sm font-bold text-[var(--foreground)]">
                    {displayEventTitle(selectedEvent)}
                  </span>
                  <span className="rounded-full bg-[var(--muted)] px-2.5 py-0.5 text-xs font-medium text-[var(--muted-foreground)]">
                    {displayEventStatusLabel(selectedEvent)}
                  </span>
                </div>
                <div className="text-xs text-[var(--muted-foreground)]">
                  时间：{selectedEvent.date} {selectedEvent.startTime}–{selectedEvent.endTime} (
                  {selectedEvent.timezone})
                  {!isPrivateFreeBusyBlock(selectedEvent) && selectedEvent.attendeeEmail
                    ? ` ｜ 受邀方：${selectedEvent.attendeeEmail}`
                    : ''}
                </div>
                {isPrivateFreeBusyBlock(selectedEvent) ? (
                  <p className="text-xs text-[var(--muted-foreground)]">
                    来源：本人私人日历（仅同步忙闲状态，绝不记录或展示具体事项名称，且无外发邮件入口）。
                  </p>
                ) : (
                  <>
                    <p className="text-xs text-[var(--muted-foreground)]">{selectedEvent.detail}</p>
                    <div className="text-[11px] text-[var(--faint-foreground)]">
                      邀请应答：{IMIP_PARTSTAT_LABELS[selectedEvent.imip_partstat]} ｜ 会期状态：
                      {selectedEvent.confirmed_status === 'confirmed'
                        ? '已确认'
                        : selectedEvent.confirmed_status === 'declined'
                          ? '已拒绝'
                          : selectedEvent.confirmed_status === 'cancelled'
                            ? '已取消'
                            : '待确认'}
                    </div>
                    {selectedEvent.lastEmailNotification && (
                      <div className="mt-1.5 rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-2.5 py-1.5 text-[11.5px] text-[var(--info-fg)]">
                        已发通知至 {selectedEvent.lastEmailNotification.to}：
                        {selectedEvent.lastEmailNotification.subject}（
                        {selectedEvent.lastEmailNotification.timeSummary}）
                      </div>
                    )}
                  </>
                )}
              </div>

              {!isPrivateFreeBusyBlock(selectedEvent) && selectedEvent.canSendEmail ? (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => openRescheduleDialog(selectedEvent, 'reschedule')}
                    className="rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    改期
                  </button>
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => openRescheduleDialog(selectedEvent, 'counter')}
                    className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    另提时段
                  </button>
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => void handleQuickRespond(selectedEvent, 'decline')}
                    className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--warning-fg)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    拒绝
                  </button>
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => void handleQuickRespond(selectedEvent, 'cancel')}
                    className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--destructive-fg)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    取消日程
                  </button>
                </div>
              ) : (
                <div className="rounded-[10px] bg-[var(--muted)] px-3 py-1.5 text-xs text-[var(--muted-foreground)] shrink-0">
                  私人只读忙闲块 · 无外发邮件入口
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* 新建/改期/另提日程弹窗 */}
      <Dialog.Root open={proposalOpen} onOpenChange={setProposalOpen}>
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
                className="relative pointer-events-auto w-[92vw] max-w-md max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
              <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                {proposalMode === 'create'
                  ? '新建日程'
                  : proposalMode === 'reschedule'
                    ? '改期提议（保留原时段）'
                    : '另提可选时段'}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭日程窗口"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            <div className="p-5 space-y-3">
              {proposalMode === 'create' && (
                <div>
                  <label
                    htmlFor="cal-owner"
                    className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    归属主体
                  </label>
                  <select
                    id="cal-owner"
                    aria-label="日程归属主体"
                    value={formOwnerKey}
                    onChange={(e) => setFormOwnerKey(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  >
                    <option value="human">我自己（个人工作日程）</option>
                    {activeBots.map((bot) => (
                      <option key={bot.id} value={bot.id}>
                        名下 Bot：{bot.name}（{bot.mailbox}）
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div>
                <label
                  htmlFor="cal-title"
                  className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  日程标题
                </label>
                <input
                  id="cal-title"
                  type="text"
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  placeholder="例如：北辰能源 · 技术方案初聊"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="cal-attendee"
                  className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  外部受邀邮箱（单家隔离邀约，每次仅填 1 个邮箱）
                </label>
                <input
                  id="cal-attendee"
                  type="text"
                  value={formAttendee}
                  onChange={(e) => {
                    setFormAttendee(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="例如：quote@beichen.example"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
                {!attendeeValidation.valid && (
                  <div role="alert" className="mt-1 text-xs text-[var(--destructive)] font-medium">
                    {attendeeValidation.error}
                  </div>
                )}
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label
                    htmlFor="cal-date"
                    className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    日期
                  </label>
                  <input
                    id="cal-date"
                    type="date"
                    value={formDate}
                    onChange={(e) => setFormDate(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="cal-tz"
                    className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    时区
                  </label>
                  <select
                    id="cal-tz"
                    value={formTimezone}
                    onChange={(e) => setFormTimezone(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  >
                    <option value="GMT+8">北京时间 (GMT+8)</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label
                    htmlFor="cal-start"
                    className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    开始时间
                  </label>
                  <input
                    id="cal-start"
                    type="time"
                    value={formStart}
                    onChange={(e) => setFormStart(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="cal-end"
                    className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    结束时间
                  </label>
                  <input
                    id="cal-end"
                    type="time"
                    value={formEnd}
                    onChange={(e) => setFormEnd(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label
                  htmlFor="cal-note"
                  className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  备注说明（可选）
                </label>
                <input
                  id="cal-note"
                  type="text"
                  value={formNote}
                  onChange={(e) => setFormNote(e.target.value)}
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
              </div>
              {formError && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-xs text-[var(--destructive-fg)]"
                >
                  {formError}
                </div>
              )}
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
                  disabled={isOffline || !attendeeValidation.valid}
                  onClick={() => void handleSubmitProposal()}
                  className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                >
                  {proposalMode === 'create' ? '创建并发送邀请' : '提交新时段并通知'}
                </button>
              </div>
            </div>
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      {/* 按联系人实时生成零泄密外部忙闲预览（E-P1-5：动态读取 listContacts） */}
      <Dialog.Root open={previewOpen} onOpenChange={setPreviewOpen}>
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
                className="relative pointer-events-auto w-[92vw] max-w-lg max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
              <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                外部受邀人看到的忙闲视图（按受邀人隔离预览）
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭忙闲预览"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            <div className="p-5 space-y-3.5">
              <div>
                <label
                  htmlFor="preview-invitee-select"
                  className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  选择受邀对象（按受邀人隔离生成，互不见其他参会方）
                </label>
                <select
                  id="preview-invitee-select"
                  value={previewContactId}
                  onChange={(e) => setPreviewContactId(e.target.value)}
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                >
                  {contacts.map((c) => {
                    const primary = c.identifiers.find(
                      (i) => i.status === 'primary' && i.verifiedByReview,
                    );
                    return (
                      <option key={c.id} value={c.id}>
                        {c.name} · {primary?.email || c.identifiers[0]?.email}
                      </option>
                    );
                  })}
                </select>
              </div>

              {previewData && (
                <div data-testid="external-preview-output" className="space-y-3">
                  <div className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3.5 py-2.5 text-xs text-[var(--info-fg)]">
                    {previewData.privacySummary}
                  </div>
                  <div className="space-y-2">
                    {previewData.slots.map((slot) => (
                      <div
                        key={`${slot.date}-${slot.startTime}`}
                        className="flex items-center justify-between gap-2 rounded-[10px] border border-[var(--border)] bg-[var(--background)] px-3.5 py-2.5 text-xs"
                      >
                        <span className="font-medium text-[var(--foreground)]">
                          {slot.dayLabel} {slot.startTime}–{slot.endTime}
                        </span>
                        <span
                          className={`rounded-full px-2.5 py-0.5 font-semibold shrink-0 ${
                            slot.availability === 'available'
                              ? 'bg-[var(--success-bg)] text-[var(--success-fg)]'
                              : slot.availability === 'proposed'
                                ? 'bg-[var(--info-bg)] text-[var(--info-fg)]'
                                : slot.availability === 'unknown'
                                  ? 'bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                                  : 'bg-[var(--muted)] text-[var(--muted-foreground)]'
                          }`}
                        >
                          {slot.displayText}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
