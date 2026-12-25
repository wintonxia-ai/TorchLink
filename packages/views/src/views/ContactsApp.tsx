import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  isThirdPartyVerified,
  useHost,
  type ContactGroup,
  type ContactRecord,
} from '@torchlink/core-sdk';
import {
  Bot,
  Building2,
  Check,
  ChevronDown,
  ChevronUp,
  Globe,
  History,
  Mail,
  Phone,
  PhoneCall,
  Plus,
  ShieldCheck,
  ShieldQuestion,
  Unlink,
  User,
  Users,
} from 'lucide-react';

function kindBadge(kind: ContactRecord['kind']) {
  switch (kind) {
    case 'internal_bot':
      return {
        label: '内部 Bot',
        icon: <Bot className="w-3.5 h-3.5 text-[var(--jade-fg)] shrink-0" />,
        cls: 'bg-[var(--jade-bg)] border-[var(--jade-border)] text-[var(--jade-fg)]',
      };
    case 'external_bot':
      return {
        label: '外部 Bot',
        icon: <Bot className="w-3.5 h-3.5 text-[var(--tone-sky)] shrink-0" />,
        cls: 'bg-[var(--info-bg)] border-[var(--info-border)] text-[var(--info-fg)]',
      };
    case 'organization':
      return {
        label: '企业邮箱',
        icon: <Building2 className="w-3.5 h-3.5 text-[var(--muted-foreground)] shrink-0" />,
        cls: 'bg-[var(--muted)] border-[var(--border)] text-[var(--muted-foreground)]',
      };
    case 'person':
      return {
        label: '个人',
        icon: <User className="w-3.5 h-3.5 text-[var(--muted-foreground)] shrink-0" />,
        cls: 'bg-[var(--muted)] border-[var(--border)] text-[var(--muted-foreground)]',
      };
  }
}

export interface ContactsAppProps {
  refreshSignal?: number;
}

export function ContactsApp({ refreshSignal = 0 }: ContactsAppProps) {
  const {
    adapter,
    controlPlaneHealth,
    globalSearch,
    setGlobalSearch,
    openCompose,
    navigateToApp,
    navigationParams,
    clearNavigationParams,
  } = useHost();
  const isOffline = controlPlaneHealth.status === 'offline';

  const [group, setGroup] = useState<ContactGroup>('all');
  const [contacts, setContacts] = useState<ContactRecord[]>([]);
  const [counts, setCounts] = useState({ all: 0, vendor: 0, internal_bot: 0, bot: 0 });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showEvidence, setShowEvidence] = useState(false);

  const [addingEmail, setAddingEmail] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newEffectiveFrom, setNewEffectiveFrom] = useState('2026-12-18');
  const [newEmailNote, setNewEmailNote] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadContacts = useCallback(async () => {
    const [allList, filteredList] = await Promise.all([
      adapter.listContacts({ group: 'all' }),
      adapter.listContacts({ group, search: globalSearch }),
    ]);

    setCounts({
      all: allList.length,
      vendor: allList.filter((c) => c.group === 'vendor').length,
      internal_bot: allList.filter((c) => c.group === 'internal_bot').length,
      bot: allList.filter((c) => c.group === 'bot').length,
    });
    setContacts(filteredList);

    setSelectedId((prev) => {
      if (filteredList.length === 0) return null;
      if (
        navigationParams?.returnToContactId &&
        filteredList.some((c) => c.id === navigationParams.returnToContactId)
      ) {
        return navigationParams.returnToContactId;
      }
      if (prev && filteredList.some((c) => c.id === prev)) return prev;
      return filteredList[0].id;
    });
  }, [adapter, group, globalSearch, navigationParams?.returnToContactId]);

  useEffect(() => {
    void loadContacts();
  }, [loadContacts, refreshSignal]);

  const activeContact = useMemo(
    () => contacts.find((c) => c.id === selectedId) ?? null,
    [contacts, selectedId],
  );

  // E-P1-3：主投递地址严禁回退到未复核的 pending_review！
  const primaryIdentifier = useMemo(() => {
    if (!activeContact) return null;
    return (
      activeContact.identifiers.find((i) => i.status === 'primary' && i.verifiedByReview) ??
      activeContact.identifiers.find((i) => i.verifiedByReview) ??
      null
    );
  }, [activeContact]);

  const verifiedCount = useMemo(
    () => activeContact?.identifiers.filter((i) => i.verifiedByReview).length ?? 0,
    [activeContact],
  );

  const handleAddEmail = async () => {
    if (!activeContact || !newEmail.trim() || isOffline) return;
    try {
      await adapter.addContactIdentifier(activeContact.id, {
        email: newEmail.trim(),
        effectiveFrom: newEffectiveFrom,
        note: newEmailNote.trim() || undefined,
      });
      setAddingEmail(false);
      setNewEmail('');
      setNewEmailNote('');
      setFeedback('已登记新邮箱（状态：待复核）。未完成复核前，系统不会自动改投至新地址。');
      await loadContacts();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加失败');
    }
  };

  const handleReviewEmail = async (
    identifierId: string,
    decision: 'approve_primary' | 'unlink',
  ) => {
    if (!activeContact || isOffline) return;
    try {
      await adapter.reviewContactIdentifier(activeContact.id, identifierId, decision);
      setFeedback(
        decision === 'approve_primary'
          ? '已完成独立复核：新邮箱已设为当前投递地址，原邮箱保留为历史记录。'
          : '已解除该邮箱关联。',
      );
      await loadContacts();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '操作失败');
    }
  };

  const trimmedSearch = globalSearch.trim();
  const hasSearchQuery = trimmedSearch.length > 0;
  const isAllEmpty = counts.all === 0 && contacts.length === 0 && !hasSearchQuery;
  const isGroupEmpty = counts.all > 0 && contacts.length === 0 && !hasSearchQuery;
  const hideDetailPane = isAllEmpty || isGroupEmpty;

  const groupLabels: Record<ContactGroup, string> = {
    all: '全部联系人',
    vendor: '外部联系人',
    internal_bot: '内部 Bot（本企业）',
    bot: '外部 Bot',
  };

  return (
    <div
      className={`grid grid-cols-1 ${
        hideDetailPane ? 'lg:grid-cols-[232px_1fr]' : 'lg:grid-cols-[232px_1fr_360px]'
      } min-h-0 h-full bg-[var(--background)] text-[var(--foreground)]`}
    >
      {/* 分组边栏（全站统一 232px 宽度） */}
      <nav
        aria-label="联系人分组"
        className="border-r border-[var(--sidebar-border)] bg-[var(--sidebar)] p-3.5 flex flex-col overflow-y-auto"
      >
        <div className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
          通讯录分组
        </div>
        <div className="space-y-0.5">
          {[
            { id: 'all' as const, label: '全部联系人', count: counts.all, icon: Users },
            { id: 'vendor' as const, label: '外部联系人', count: counts.vendor, icon: Building2 },
            {
              id: 'internal_bot' as const,
              label: '内部 Bot（本企业）',
              count: counts.internal_bot,
              icon: Bot,
            },
            { id: 'bot' as const, label: '外部 Bot', count: counts.bot, icon: Globe },
          ].map((g) => {
            const Icon = g.icon;
            const isActive = group === g.id;
            return (
              <button
                key={g.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => {
                  clearNavigationParams();
                  setGroup(g.id);
                  setFeedback(null);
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
                  <span className="truncate">{g.label}</span>
                </span>
                <span
                  className={`text-[11.5px] font-semibold tabular-nums shrink-0 ${
                    isActive
                      ? 'text-[var(--sidebar-accent-foreground)]'
                      : 'text-[var(--faint-foreground)]'
                  }`}
                >
                  {g.count}
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      {/* 联系人列表 */}
      <div
        className={`${
          hideDetailPane ? '' : 'border-r border-[var(--border)]'
        } bg-[var(--background)] flex flex-col min-w-0 min-h-0`}
      >
        <div className="flex h-12 shrink-0 items-center justify-between border-b border-[var(--border)] px-4">
          <strong className="text-[13.5px] font-semibold text-[var(--foreground)]">
            联系人列表
          </strong>
          <span className="text-xs text-[var(--muted-foreground)] tabular-nums">
            共 {contacts.length} 位联系人
          </span>
        </div>

        <div className="divide-y divide-[var(--border)] overflow-y-auto flex-1 min-h-0 flex flex-col">
          {contacts.length === 0 ? (
            isAllEmpty ? (
              <div
                data-testid="contacts-empty-state"
                className="flex flex-1 items-center justify-center p-8"
              >
                <div className="w-full max-w-md rounded-2xl border border-[var(--border)] bg-[var(--card)] px-6 py-8 text-center shadow-[var(--shadow-card)] space-y-3">
                  <div className="mx-auto inline-flex h-11 w-11 items-center justify-center rounded-full bg-[var(--muted)] text-[var(--muted-foreground)]">
                    <Users className="w-5 h-5" />
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-sm font-semibold text-[var(--foreground)]">暂无联系人</div>
                    <p className="text-xs leading-relaxed text-[var(--muted-foreground)]">
                      收发外部往来邮件，或开通对外企业邮箱的协作 Bot 将自动汇入此处。
                    </p>
                  </div>
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={() => openCompose({ mode: 'new', senderMode: 'human' })}
                      className="inline-flex items-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-3.5 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                    >
                      <Mail className="w-3.5 h-3.5 shrink-0" />
                      写一封邮件
                    </button>
                  </div>
                </div>
              </div>
            ) : isGroupEmpty ? (
              <div
                data-testid="contacts-group-empty-state"
                className="flex flex-1 items-center justify-center p-8"
              >
                <div className="w-full max-w-md rounded-2xl border border-[var(--border)] bg-[var(--card)] px-6 py-8 text-center shadow-[var(--shadow-card)] space-y-3">
                  <div className="mx-auto inline-flex h-11 w-11 items-center justify-center rounded-full bg-[var(--muted)] text-[var(--muted-foreground)]">
                    <Users className="w-5 h-5" />
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-sm font-semibold text-[var(--foreground)]">
                      「{groupLabels[group]}」暂无联系人
                    </div>
                    <p className="text-xs leading-relaxed text-[var(--muted-foreground)]">
                      当前分组下暂无联系人记录，可切换至全部联系人查看已有通讯录。
                    </p>
                  </div>
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        clearNavigationParams();
                        setGroup('all');
                        setFeedback(null);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-3.5 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                    >
                      查看全部联系人
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div
                data-testid="contacts-search-empty-state"
                className="flex flex-1 flex-col items-center justify-center p-8 text-center space-y-3"
              >
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-[var(--foreground)]">
                    未找到匹配的联系人
                  </div>
                  <p className="text-xs text-[var(--muted-foreground)]">
                    搜索词「{trimmedSearch}」下暂无匹配结果，请调整搜索条件或清除搜索。
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setGlobalSearch('')}
                  className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  清除搜索
                </button>
              </div>
            )
          ) : (
            contacts.map((c) => {
              const isActive = c.id === selectedId;
              const primary =
                c.identifiers.find((i) => i.status === 'primary' && i.verifiedByReview) ??
                c.identifiers.find((i) => i.verifiedByReview);
              const hasPendingChange = c.identifiers.some((i) => i.status === 'pending_review');
              const kb = kindBadge(c.kind);
              return (
                <button
                  key={c.id}
                  type="button"
                  aria-label={`${c.name}（${c.org}）`}
                  onClick={() => {
                    setSelectedId(c.id);
                    setShowEvidence(false);
                    setAddingEmail(false);
                    setFeedback(null);
                  }}
                  className={`flex w-full items-center justify-between gap-3 px-4 py-3 text-left ${
                    isActive
                      ? 'bg-[var(--accent)] border-l-[3px] border-l-[var(--primary)] pl-[13px]'
                      : 'bg-transparent hover:bg-[var(--muted)]/60'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span
                      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-sm font-bold text-[var(--primary-foreground)]"
                      style={{
                        backgroundColor:
                          c.kind === 'internal_bot'
                            ? 'var(--tone-jade)'
                            : c.kind === 'external_bot'
                              ? 'var(--tone-sky)'
                              : 'var(--primary)',
                      }}
                    >
                      {c.name[0]}
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[13.5px] font-bold text-[var(--foreground)] truncate">
                          {c.name}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] font-medium whitespace-nowrap shrink-0 ${kb.cls}`}
                        >
                          {kb.icon}
                          {kb.label}
                        </span>
                        {c.sameNamePeerIds && c.sameNamePeerIds.length > 0 && (
                          <span className="rounded-full bg-[var(--warning-bg)] border border-[var(--warning-border)] px-2 py-0.5 text-[10px] font-medium text-[var(--warning-fg)] whitespace-nowrap shrink-0">
                            同名独立主体
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--muted-foreground)] truncate mt-0.5">
                        {c.org} · {primary?.email || '无已复核地址'}
                      </div>
                      {hasPendingChange && (
                        <div className="text-[11px] font-medium text-[var(--warning)] mt-0.5 truncate">
                          存在待复核新邮箱（未复核前不自动改投）
                        </div>
                      )}
                    </div>
                  </div>
                  <span
                    title={c.verifyLabel}
                    className="shrink-0 max-w-[140px] truncate rounded-full border border-[var(--border)] bg-[var(--muted)] px-2.5 py-0.5 text-[11px] text-[var(--muted-foreground)]"
                  >
                    {c.verifyLabel}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* 右侧名片详情（拓宽至 360px；0 联系人或空分组时隐藏，杜绝双空态） */}
      {!hideDetailPane && (
        <div
          className="bg-[var(--dialog)] p-5 overflow-y-auto min-h-0"
          aria-label="联系人详情"
        >
          {!activeContact ? (
            <div className="flex h-full flex-col items-center justify-center text-center text-[var(--faint-foreground)] py-16">
              <div className="text-sm font-medium text-[var(--muted-foreground)]">未选中联系人</div>
              <p className="mt-1 text-xs">
                {hasSearchQuery
                  ? '当前搜索条件下暂无匹配联系人，请调整或清除搜索词。'
                  : '请选择左侧联系人查看详情。'}
              </p>
            </div>
          ) : (
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <span
                className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full text-base font-bold text-[var(--primary-foreground)]"
                style={{
                  backgroundColor:
                    activeContact.kind === 'internal_bot'
                      ? 'var(--tone-jade)'
                      : activeContact.kind === 'external_bot'
                        ? 'var(--tone-sky)'
                        : 'var(--primary)',
                }}
              >
                {activeContact.name[0]}
              </span>
              <div className="min-w-0">
                <div className="text-base font-bold text-[var(--foreground)] truncate">
                  {activeContact.name}
                </div>
                <div className="text-xs text-[var(--muted-foreground)] truncate">
                  {activeContact.org}
                  {activeContact.roleLabel ? ` · ${activeContact.roleLabel}` : ''}
                </div>
              </div>
            </div>

            {feedback && (
              <div
                role="status"
                className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3 py-2 text-xs text-[var(--info-fg)]"
              >
                {feedback}
              </div>
            )}

            {/* 主操作区：固定 2 列（写邮件 / 查看往来），永不折行 */}
            <div data-testid="contact-primary-actions" className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={!primaryIdentifier}
                onClick={() => {
                  if (!primaryIdentifier) return;
                  openCompose({
                    mode: 'new',
                    senderMode: 'human',
                    to: primaryIdentifier.email,
                    subject: '',
                    body: '',
                  });
                }}
                className="inline-flex items-center justify-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-3 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Mail className="w-3.5 h-3.5 shrink-0" />
                写邮件
              </button>
              <button
                type="button"
                onClick={() => {
                  const confirmedEmails = activeContact.identifiers
                    .filter((i) => i.verifiedByReview)
                    .map((i) => i.email);
                  navigateToApp('mail', {
                    confirmedEmailsOnly: confirmedEmails,
                    returnToContactId: activeContact.id,
                  });
                }}
                className="inline-flex items-center justify-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
              >
                <History className="w-3.5 h-3.5 shrink-0" />
                查看往来
              </button>
            </div>

            {/* 邮箱卡片（+ 添加邮箱位于标题栏右侧） */}
            <div
              data-testid="contact-email-card"
              className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-3.5 shadow-[var(--shadow-card)] space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  title="换址保留历史往来记录，新邮箱须经独立复核后启用"
                  className="text-xs font-bold text-[var(--foreground)] min-w-0 truncate"
                >
                  邮箱
                </span>
                {activeContact.kind !== 'internal_bot' && (
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => setAddingEmail((v) => !v)}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-[11.5px] font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5 shrink-0" />
                    添加邮箱
                  </button>
                )}
              </div>

              <div className="space-y-2">
                {activeContact.identifiers.map((ident) => {
                  // E-P1-3：如果是最后一个已复核有效邮箱，禁止解除关联
                  const isLastVerified = ident.verifiedByReview && verifiedCount <= 1;
                  return (
                    <div
                      key={ident.id}
                      className={`rounded-[10px] border p-2.5 text-xs ${
                        ident.status === 'pending_review'
                          ? 'border-[var(--warning-border)] bg-[var(--warning-bg)]'
                          : ident.status === 'historical'
                            ? 'border-[var(--border)] bg-[var(--muted)]'
                            : 'border-[var(--jade-border)] bg-[var(--jade-bg)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-[var(--foreground)] break-all">
                          {ident.email}
                        </span>
                        <span
                          className={`shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[10.5px] font-semibold ${
                            ident.status === 'primary'
                              ? 'bg-[var(--card)] text-[var(--jade-fg)] border border-[var(--jade-border)]'
                              : ident.status === 'historical'
                                ? 'bg-[var(--card)] text-[var(--muted-foreground)] border border-[var(--border)]'
                                : 'bg-[var(--card)] text-[var(--warning-fg)] border border-[var(--warning-border)]'
                          }`}
                        >
                          {ident.status === 'primary'
                            ? '当前投递'
                            : ident.status === 'historical'
                              ? '历史旧邮箱'
                              : '待复核（不自动改投）'}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">
                        生效时间：{ident.effectiveFrom}
                        {ident.effectiveUntil ? ` 至 ${ident.effectiveUntil}` : ' 起'}
                      </div>
                      {ident.note && (
                        <div className="mt-0.5 text-[11px] text-[var(--muted-foreground)]">
                          {ident.note}
                        </div>
                      )}
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {ident.status === 'pending_review' && (
                          <button
                            type="button"
                            disabled={isOffline}
                            onClick={() => void handleReviewEmail(ident.id, 'approve_primary')}
                            className="inline-flex items-center gap-1 rounded-[8px] bg-[var(--primary)] px-2.5 py-1 text-[11px] font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                          >
                            <Check className="w-3 h-3 shrink-0" />
                            复核通过并启用
                          </button>
                        )}
                        {!isLastVerified && (
                          <button
                            type="button"
                            disabled={isOffline}
                            onClick={() => void handleReviewEmail(ident.id, 'unlink')}
                            className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                          >
                            <Unlink className="w-3 h-3 shrink-0" />
                            解除关联
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {addingEmail && activeContact.kind !== 'internal_bot' && (
                <div className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] p-3 space-y-2">
                  <div className="text-xs font-semibold text-[var(--info-fg)]">
                    登记新邮箱（待复核，不会立即改投）
                  </div>
                  <input
                    type="email"
                    aria-label="新邮箱地址"
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="例如：sales-v2@starlight.example"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <input
                    type="date"
                    aria-label="新邮箱生效日期"
                    value={newEffectiveFrom}
                    onChange={(e) => setNewEffectiveFrom(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <input
                    type="text"
                    aria-label="换址备注"
                    value={newEmailNote}
                    onChange={(e) => setNewEmailNote(e.target.value)}
                    placeholder="备注来源（如：对方在邮件中告知换址）"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setAddingEmail(false)}
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      disabled={isOffline}
                      onClick={() => void handleAddEmail()}
                      className="rounded-[10px] bg-[var(--primary)] px-3 py-1 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      提交待复核
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* 物理分离的电话区：核验电话 */}
            <div
              title="独立复核电话，用于高风险或换址核验"
              className="rounded-[14px] border border-[var(--success-border)] bg-[var(--success-bg)] p-3.5 text-xs space-y-1"
            >
              <div className="flex items-center gap-1.5 font-bold text-[var(--success-fg)]">
                <PhoneCall className="w-3.5 h-3.5 shrink-0" />
                <span>核验电话</span>
              </div>
              {activeContact.independentVerificationPhone ? (
                <>
                  <div className="font-mono text-sm font-bold text-[var(--foreground)]">
                    {activeContact.independentVerificationPhone.number}
                  </div>
                  <div className="text-[11px] text-[var(--success-fg)] opacity-90">
                    来源：{activeContact.independentVerificationPhone.source}
                  </div>
                </>
              ) : (
                <div className="text-[var(--muted-foreground)]">
                  尚未登记独立复核渠道（请通过官网总机或合同备案电话核实）
                </div>
              )}
            </div>

            {/* 普通联系电话 */}
            <div
              title="普通来信号码，仅供参考，不可替代独立复核"
              className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-3.5 shadow-[var(--shadow-card)] text-xs space-y-1"
            >
              <div className="flex items-center gap-1.5 font-bold text-[var(--foreground)]">
                <Phone className="w-3.5 h-3.5 text-[var(--faint-foreground)] shrink-0" />
                <span>联系电话</span>
              </div>
              {activeContact.regularPhones.length > 0 ? (
                activeContact.regularPhones.map((p) => (
                  <div key={p} className="text-[var(--muted-foreground)]">
                    {p}
                  </div>
                ))
              ) : (
                <div className="text-[var(--faint-foreground)]">暂无记录</div>
              )}
            </div>

            {/* 身份核验状态与按需展开依据 */}
            <div className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-3.5 shadow-[var(--shadow-card)] text-xs space-y-2">
              <div className="text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
                身份核验
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--foreground)] min-w-0">
                  {isThirdPartyVerified(activeContact.verificationLevel) ? (
                    <ShieldCheck className="w-4 h-4 text-[var(--success)] shrink-0" />
                  ) : (
                    <ShieldQuestion className="w-4 h-4 text-[var(--faint-foreground)] shrink-0" />
                  )}
                  <span className="truncate" title={activeContact.verifyLabel}>
                    {activeContact.verifyLabel}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => setShowEvidence((v) => !v)}
                  className="inline-flex items-center gap-1 text-[var(--link)] font-medium hover:underline whitespace-nowrap shrink-0"
                >
                  核验依据
                  {showEvidence ? (
                    <ChevronUp className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                  )}
                </button>
              </div>
              {showEvidence && (
                <ul className="list-disc pl-4 space-y-1 text-[var(--muted-foreground)] pt-2 border-t border-[var(--border)]">
                  {activeContact.verifyEvidence.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              )}
              <div className="pt-1 text-[var(--muted-foreground)]">备注：{activeContact.note}</div>
            </div>
          </div>
        )}
        </div>
      )}
    </div>
  );
}
