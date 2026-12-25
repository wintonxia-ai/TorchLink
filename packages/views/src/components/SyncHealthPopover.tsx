import * as Popover from '@radix-ui/react-popover';
import type { DirectorySyncState, MailboxSyncHealth } from '@torchlink/core-sdk';
import { AlertTriangle, CheckCircle2, Clock, RefreshCw } from 'lucide-react';

function stateBadge(state: DirectorySyncState) {
  switch (state) {
    case 'synced':
      return {
        text: '已同步',
        cls: 'bg-[var(--success-bg)] text-[var(--success-fg)] border-[var(--success-border)]',
        icon: <CheckCircle2 className="w-3.5 h-3.5 text-[var(--success)] shrink-0" />,
      };
    case 'syncing':
      return {
        text: '同步中',
        cls: 'bg-[var(--info-bg)] text-[var(--info-fg)] border-[var(--info-border)]',
        icon: <RefreshCw className="w-3.5 h-3.5 text-[var(--tone-sky)] animate-spin shrink-0" />,
      };
    case 'lagging':
      return {
        text: '存在滞后',
        cls: 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)]',
        icon: <Clock className="w-3.5 h-3.5 text-[var(--warning)] shrink-0" />,
      };
    case 'stale':
      return {
        text: '较长时间未更新',
        cls: 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)]',
        icon: <Clock className="w-3.5 h-3.5 text-[var(--warning)] shrink-0" />,
      };
    case 'error':
      return {
        text: '同步异常',
        cls: 'bg-[var(--destructive-bg)] text-[var(--destructive-fg)] border-[var(--destructive-border)]',
        icon: <AlertTriangle className="w-3.5 h-3.5 text-[var(--destructive)] shrink-0" />,
      };
  }
}

export const UNPROVISIONED_MAILBOX_SHORT_LABEL = '邮箱未开通';
export const UNPROVISIONED_MAILBOX_FULL_GUIDE =
  '当前登录邮箱尚未开通企业邮局，未同步收发目录；可切换名下已开通的协作 Bot 邮箱使用，或联系管理员开通';

function isUnprovisionedMailboxHealth(syncHealth: MailboxSyncHealth): boolean {
  return (
    syncHealth.overallState === 'error' &&
    (syncHealth.summaryText.includes('尚未开通企业邮局') ||
      syncHealth.directories.some((d) => d.detail.includes('尚未开通企业邮局')))
  );
}

export interface SyncHealthPopoverProps {
  syncHealth: MailboxSyncHealth;
  onRefresh?: () => void;
  /** Compact mode keeps a tight icon/pill footprint so it never overflows 300-320px list headers */
  compact?: boolean;
  theme?: 'light' | 'dark';
  hostTokensInherited?: boolean;
}

export function SyncHealthPopover({
  syncHealth,
  onRefresh,
  compact = false,
  theme,
  hostTokensInherited = false,
}: SyncHealthPopoverProps) {
  const isLagging = syncHealth.overallState !== 'synced';
  const isError = syncHealth.overallState === 'error';
  const isUnprovisioned = isUnprovisionedMailboxHealth(syncHealth);

  const effectiveTheme =
    theme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');

  const triggerLabel = isUnprovisioned
    ? UNPROVISIONED_MAILBOX_SHORT_LABEL
    : compact
      ? isError
        ? '连接异常'
        : isLagging
          ? '同步滞后'
          : syncHealth.summaryText
      : syncHealth.summaryText;

  const fullTooltipText = isUnprovisioned
    ? UNPROVISIONED_MAILBOX_FULL_GUIDE
    : `邮箱同步状态：${syncHealth.summaryText}`;

  const triggerAriaLabel = isUnprovisioned
    ? `${UNPROVISIONED_MAILBOX_SHORT_LABEL}：${UNPROVISIONED_MAILBOX_FULL_GUIDE}`
    : '邮箱同步状态';

  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        {compact && !isLagging ? (
          <button
            type="button"
            data-testid="sync-health-trigger"
            title={`邮箱同步状态：${syncHealth.summaryText}`}
            aria-label="邮箱同步状态"
            className="inline-flex h-7 w-7 items-center justify-center rounded-[10px] border border-[var(--input)] bg-[var(--card)] text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
          >
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{ backgroundColor: 'var(--working-dot)' }}
            />
            <span className="sr-only">{syncHealth.summaryText}</span>
          </button>
        ) : (
          <button
            type="button"
            data-testid="sync-health-trigger"
            title={fullTooltipText}
            aria-label={triggerAriaLabel}
            className={`inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-full px-2.5 py-1 text-[11px] font-medium border ${
              compact ? 'h-7' : ''
            } ${
              isUnprovisioned
                ? 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)] hover:opacity-90'
                : isError
                  ? 'bg-[var(--destructive-bg)] text-[var(--destructive-fg)] border-[var(--destructive-border)] hover:opacity-90'
                  : isLagging
                    ? 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)] hover:opacity-90'
                    : 'bg-[var(--muted)] text-[var(--muted-foreground)] border-[var(--border)] hover:bg-[var(--secondary)]'
            }`}
          >
            {isUnprovisioned ? (
              <AlertTriangle
                className="w-3.5 h-3.5 shrink-0 text-[var(--warning)]"
                aria-hidden="true"
              />
            ) : (
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{
                  backgroundColor: isError
                    ? 'var(--destructive)'
                    : isLagging
                      ? 'var(--warning)'
                      : 'var(--working-dot)',
                }}
              />
            )}
            <span className="whitespace-nowrap">{triggerLabel}</span>
          </button>
        )}
      </Popover.Trigger>
      <Popover.Portal>
        <div
          className="torchlink-mount-root"
          data-torchling-theme="v3"
          data-theme={effectiveTheme}
          data-host-tokens={hostTokensInherited ? 'inherited' : 'fallback'}
        >
          <Popover.Content
            align="end"
            sideOffset={8}
            data-testid="sync-health-popover-panel"
            style={{ boxShadow: 'var(--shadow-popover)' }}
            className="z-50 w-80 rounded-[14px] border border-[var(--border)] bg-[var(--popover)] p-4 text-[var(--foreground)]"
          >
            <div className="flex items-center justify-between gap-2 mb-3">
              <div className="min-w-0">
                <div className="text-sm font-semibold text-[var(--foreground)]">邮箱目录同步状态</div>
                <div className="text-xs text-[var(--muted-foreground)] truncate">
                  {syncHealth.mailboxAddress}
                </div>
              </div>
              {onRefresh && (
                <button
                  type="button"
                  onClick={onRefresh}
                  className="text-xs px-2.5 py-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  刷新
                </button>
              )}
            </div>
            {isUnprovisioned ? (
              <div
                data-testid="sync-health-unprovisioned-guide"
                className="mb-3 rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-2.5 text-[12px] leading-relaxed text-[var(--warning-fg)]"
              >
                {UNPROVISIONED_MAILBOX_FULL_GUIDE}
              </div>
            ) : isLagging ? (
              <div
                className={`mb-3 rounded-[10px] border p-2.5 text-[12px] leading-relaxed ${
                  isError
                    ? 'border-[var(--destructive-border)] bg-[var(--destructive-bg)] text-[var(--destructive-fg)]'
                    : 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                }`}
              >
                {syncHealth.summaryText}
              </div>
            ) : null}
            <div className="space-y-2">
              {syncHealth.directories.map((dir) => {
                const badge =
                  isUnprovisioned && dir.state === 'error'
                    ? {
                        text: '未开通',
                        cls: 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)]',
                        icon: <AlertTriangle className="w-3.5 h-3.5 text-[var(--warning)] shrink-0" />,
                      }
                    : stateBadge(dir.state);
                return (
                  <div
                    key={dir.directory}
                    className="rounded-[10px] border border-[var(--border)] bg-[var(--muted)] p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[var(--foreground)] truncate">
                        {dir.label}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap shrink-0 ${badge.cls}`}
                      >
                        {badge.icon}
                        {badge.text} · {dir.lastSyncedAt}
                      </span>
                    </div>
                    <p className="mt-1 text-[11.5px] text-[var(--muted-foreground)] leading-relaxed">
                      {dir.detail}
                    </p>
                  </div>
                );
              })}
            </div>
            <Popover.Arrow className="fill-[var(--popover)]" />
          </Popover.Content>
        </div>
      </Popover.Portal>
    </Popover.Root>
  );
}
