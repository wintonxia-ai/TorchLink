import { useState } from 'react';
import type { ControlPlaneHealth } from '@torchlink/core-sdk';
import { AlertOctagon, ExternalLink, X } from 'lucide-react';

export interface ControlPlaneOfflineBarProps {
  health: ControlPlaneHealth;
  onRetry?: () => void;
  defaultOpenEscapeCard?: boolean;
}

/**
 * 共享控制面失联诚实红条与预缓存零明文逃生卡（P0-4）：
 * 同时服务于 StandaloneShellApp 与阶段二 TorchlingMount，确保任何外壳在断联或冷启动超时时
 * 均提供诚实提示、禁用写操作说明及无凭据明文的服务商后台入口。
 */
export function ControlPlaneOfflineBar({
  health,
  onRetry,
  defaultOpenEscapeCard = false,
}: ControlPlaneOfflineBarProps) {
  const [escapeCardOpen, setEscapeCardOpen] = useState(defaultOpenEscapeCard);

  if (health.status !== 'offline') return null;

  return (
    <>
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-3 bg-[var(--destructive-fill)] px-4 py-2 text-xs text-[var(--destructive-foreground)] shrink-0"
      >
        <div className="flex items-center gap-2 font-semibold min-w-0">
          <AlertOctagon className="w-4 h-4 shrink-0" />
          <span>{health.offlineMessage || '连接已中断 · 界面离线不代表 Bot 已停发'}</span>
          <span className="font-normal opacity-90">（上次心跳：{health.lastHeartbeatAt}）</span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setEscapeCardOpen(true)}
            className="rounded-[10px] bg-[var(--card)] px-3 py-1 text-xs font-bold text-[var(--destructive)] hover:opacity-90 whitespace-nowrap shrink-0"
          >
            打开服务商后台逃生卡
          </button>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="rounded-[10px] border border-white/40 px-2.5 py-1 text-xs font-medium text-[var(--destructive-foreground)] hover:bg-black/15 whitespace-nowrap shrink-0"
            >
              重试连接
            </button>
          )}
        </div>
      </div>

      {escapeCardOpen && (
        <div
          className="fixed inset-0 z-[110] flex items-center justify-center bg-[var(--overlay)] p-4"
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 110,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '16px',
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="服务商后台应急逃生卡"
            className="w-full max-w-lg rounded-[14px] border border-[var(--border)] bg-[var(--card)] text-[var(--foreground)] shadow-2xl overflow-hidden"
          >
            <div className="flex items-center justify-between border-b border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-5 py-3.5">
              <div className="flex items-center gap-2 text-sm font-bold text-[var(--destructive-fg)]">
                <AlertOctagon className="w-4 h-4 text-[var(--destructive)] shrink-0" />
                服务商后台应急逃生卡（预缓存 · 零明文凭据）
              </div>
              <button
                type="button"
                aria-label="关闭逃生卡"
                onClick={() => setEscapeCardOpen(false)}
                className="rounded-lg p-1 text-[var(--destructive-fg)] hover:opacity-80 whitespace-nowrap shrink-0"
              >
                <X className="w-4 h-4 shrink-0" />
              </button>
            </div>
            <div className="p-5 space-y-3.5 text-xs text-[var(--muted-foreground)]">
              <div className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] px-3.5 py-2.5 text-[var(--warning-fg)] font-medium">
                连接已中断 · 界面离线不代表 Bot 已停发。离线期间当前界面写操作已暂停，请直接登录服务商后台核对已发箱或撤销客户端授权。
              </div>
              <div className="space-y-1">
                <div className="font-bold text-[var(--foreground)]">
                  {health.escapeCard.providerName}
                </div>
                <div className="text-[var(--faint-foreground)]">
                  预缓存时间：{health.escapeCard.cachedAt} · {health.escapeCard.note}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <a
                  href={health.escapeCard.webmailUrl}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-3.5 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                  前往服务商网页邮箱
                </a>
                <a
                  href={health.escapeCard.adminConsoleUrl}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                  前往企业邮管理后台
                </a>
              </div>
              <ol className="list-decimal pl-4 space-y-1.5 text-[var(--muted-foreground)]">
                {health.escapeCard.emergencySteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
