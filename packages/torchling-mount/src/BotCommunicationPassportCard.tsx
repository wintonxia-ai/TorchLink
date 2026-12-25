import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  buildBusinessCardCanvasPreset,
  buildDefaultBotSignature,
  isRevocationUnconfirmed,
  type BotIdentityRecord,
  type BotPublicCardPreview,
  type BusinessCardCanvas,
  type DataAdapter,
  type RevocationChannelItem,
} from '@torchlink/core-sdk';
import { BusinessCardStudioDialog } from '@torchlink/views';
import {
  CheckCircle2,
  ExternalLink,
  FileSignature,
  IdCard,
  Mail,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { useResolvedHostTheme, type ResolvedTheme } from './theme-utils';

export type TorchLinkDataAdapter = DataAdapter;

export interface BotCommunicationPassportCardProps {
  /** 炬灵宿主 Bot CUID（externalBotId）或 TorchLink 侧的 Bot 标识（bot.id / bot.internalId） */
  botId: string;
  /** 由宿主注入的数据适配器 */
  adapter: TorchLinkDataAdapter;
  /** 是否有权编辑对外电子名片与邮件签名档（仅 true 时展示单一编辑入口） */
  canEdit?: boolean;
  /** 可选：点击打开该 Bot 对应的 /w/mail 邮箱视图 */
  onOpenMail?: (mailboxAddress: string) => void;
  /** 可选显式传入主题；缺省时被动跟随宿主 document.documentElement.dataset.theme */
  theme?: ResolvedTheme;
  className?: string;
}

function getLifecycleBadge(status: BotIdentityRecord['status']): { label: string; cls: string } {
  switch (status) {
    case 'active':
      return {
        label: '运行中',
        cls: 'bg-[var(--success-bg)] border-[var(--success-border)] text-[var(--success-fg)]',
      };
    case 'pending_approval':
      return {
        label: '待审批开通',
        cls: 'bg-[var(--warning-bg)] border-[var(--warning-border)] text-[var(--warning-fg)]',
      };
    case 'revoking':
      return {
        label: '停用处理中',
        cls: 'bg-[var(--warning-bg)] border-[var(--warning-border)] text-[var(--warning-fg)]',
      };
    case 'revoked':
      return {
        label: '已停用归档',
        cls: 'bg-[var(--muted)] border-[var(--border)] text-[var(--muted-foreground)]',
      };
  }
}

/**
 * 专为炬灵 Bot 详情弹窗第 7 项「协作名片 → 对外通信护照」槽位设计的紧凑护照卡：
 * - 展示独立邮箱开通状态、生命周期同步态、X.509 加密证书状态/指纹、电子真名片与签名档实时预览、
 *   对外核验页链接与交接记录摘要；
 * - 仅对 `canEdit` 有权者展示单一「编辑对外名片与签名档」入口，点击弹出可复用 BusinessCardStudioDialog，
 *   保存后原地刷新并返回宿主 Bot 详情，不增第 9 项、不破坏弹窗层级。
 */
export function BotCommunicationPassportCard({
  botId,
  adapter,
  canEdit = false,
  onOpenMail,
  theme: controlledTheme,
  className = '',
}: BotCommunicationPassportCardProps) {
  const { resolvedTheme, hostTokensInherited } = useResolvedHostTheme(controlledTheme);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [bot, setBot] = useState<BotIdentityRecord | null>(null);
  const [publicPreview, setPublicPreview] = useState<BotPublicCardPreview | null>(null);
  const [revocations, setRevocations] = useState<RevocationChannelItem[]>([]);
  const [studioOpen, setStudioOpen] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadPassport = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const normalizedTarget = botId.trim();
      let matched: BotIdentityRecord | null = null;

      if (normalizedTarget) {
        const listFn =
          typeof adapter.listBotIdentities === 'function'
            ? adapter.listBotIdentities.bind(adapter)
            : adapter.listBots.bind(adapter);

        // V2.6 / V2.7: Prefer targeted lookup via externalBotId (strict exact match only)
        const byExternal = await listFn({ externalBotId: normalizedTarget });
        matched =
          byExternal.find(
            (b) =>
              b.externalBotId === normalizedTarget ||
              b.id === normalizedTarget ||
              b.internalId === normalizedTarget,
          ) ?? null;

        // Fallback to full list when caller passed TorchLink bot.id or internalId
        if (!matched) {
          const bots = await listFn();
          matched =
            bots.find(
              (b) =>
                b.id === normalizedTarget ||
                b.internalId === normalizedTarget ||
                b.externalBotId === normalizedTarget,
            ) ?? null;
        }
      }

      if (!matched) {
        setBot(null);
        setPublicPreview(null);
        setRevocations([]);
        return;
      }
      setBot(matched);

      const [previewRes, revRes] = await Promise.allSettled([
        adapter.getBotPublicCardPreview(matched.id),
        adapter.getBotRevocations(matched.id),
      ]);
      setPublicPreview(previewRes.status === 'fulfilled' ? previewRes.value : null);
      setRevocations(revRes.status === 'fulfilled' ? revRes.value : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载企业邮箱与电子名片失败');
    } finally {
      setLoading(false);
    }
  }, [adapter, botId]);

  useEffect(() => {
    void loadPassport();
  }, [loadPassport]);

  const cardPreviewCanvas = useMemo<BusinessCardCanvas | undefined>(() => {
    if (!bot) return undefined;
    if (bot.businessCard?.cardDesign) return bot.businessCard.cardDesign;
    return buildBusinessCardCanvasPreset('minimal_white', {
      orgName: bot.businessCard?.orgName || bot.org,
      displayName: bot.businessCard?.displayName || bot.name,
      roleTitle: bot.businessCard?.roleTitle || bot.role,
      mailbox: bot.mailbox,
      verifyPhone: bot.businessCard?.verifyPhone || '021-0000-0000',
      boundarySummary: bot.businessCard?.boundarySummary || bot.forbidden[0],
    });
  }, [bot]);

  const handleSaveCardAndSignature = useCallback(
    async (
      canvas: BusinessCardCanvas,
      signaturePatch?: { signatureText: string; autoAppendSignature: boolean },
    ) => {
      if (!bot) return;
      const existing = bot.businessCard;
      const displayName = existing?.displayName || bot.name;
      const roleTitle = existing?.roleTitle || bot.role;
      const boundarySummary =
        existing?.boundarySummary || bot.forbidden.slice(0, 2).join('；') || '仅限一般商务协同';
      const verifyPhone = existing?.verifyPhone || '021-0000-0000';
      const signatureText =
        signaturePatch?.signatureText?.trim() ||
        existing?.signatureText ||
        buildDefaultBotSignature({
          displayName,
          roleTitle,
          orgName: existing?.orgName || bot.org,
          mailbox: bot.mailbox,
          verifyPhone,
          boundarySummary,
          publicCardUrl: existing?.publicCardUrl || `https://${bot.e2PublicCard.publisherDomain}`,
        });

      await adapter.updateBotBusinessCard(bot.id, {
        displayName,
        roleTitle,
        boundarySummary,
        verifyPhone,
        signatureText,
        autoAppendSignature:
          signaturePatch?.autoAppendSignature ?? existing?.autoAppendSignature ?? true,
        cardDesign: canvas,
      });
      setStatusMessage('电子名片与签名档已保存');
      await loadPassport();
    },
    [adapter, bot, loadPassport],
  );

  const rootAttrs = {
    'data-torchling-theme': 'v3',
    'data-theme': resolvedTheme,
    'data-host-tokens': hostTokensInherited ? 'inherited' : 'fallback',
    'data-testid': 'bot-communication-passport-card',
  } as const;

  if (loading) {
    return (
      <div
        {...rootAttrs}
        className={`torchlink-mount-root rounded-[14px] bg-[var(--card)] p-4 text-xs text-[var(--muted-foreground)] shadow-[var(--shadow-card)] ${className}`}
      >
        正在加载企业邮箱与电子名片…
      </div>
    );
  }

  if (error) {
    return (
      <div
        {...rootAttrs}
        role="alert"
        className={`torchlink-mount-root rounded-[14px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] p-4 text-xs text-[var(--destructive-fg)] flex items-center justify-between gap-2 ${className}`}
      >
        <span>{error}</span>
        <button
          type="button"
          onClick={() => void loadPassport()}
          className="inline-flex items-center gap-1 rounded-[8px] bg-[var(--card)] px-2.5 py-1 font-semibold text-[var(--foreground)] whitespace-nowrap shrink-0"
        >
          <RefreshCw className="w-3 h-3 shrink-0" />
          重试
        </button>
      </div>
    );
  }

  if (!bot) {
    return (
      <div
        {...rootAttrs}
        className={`torchlink-mount-root rounded-[14px] bg-[var(--card)] p-4 text-xs text-[var(--muted-foreground)] shadow-[var(--shadow-card)] ${className}`}
      >
        该成员尚未开通企业邮箱与对外电子名片（审批通过后将自动启用）。
      </div>
    );
  }

  const lifecycleBadge = getLifecycleBadge(bot.status);
  const mailboxProvisioned = bot.status === 'active' || bot.status === 'revoking' || bot.status === 'revoked';
  const activeCert = bot.certificate;
  const handover = bot.handover;
  const unconfirmedCount = revocations.filter((r) => isRevocationUnconfirmed(r.state)).length;
  const confirmedCount = revocations.filter((r) => r.state === 'revoked_confirmed').length;
  const verifyUrl =
    bot.businessCard?.publicCardUrl ||
    `https://${bot.e2PublicCard.publisherDomain}/verify/${bot.internalId}`;
  const currentSignature =
    bot.businessCard?.signatureText ||
    buildDefaultBotSignature({
      displayName: bot.name,
      roleTitle: bot.role,
      orgName: bot.org,
      mailbox: bot.mailbox,
      verifyPhone: bot.businessCard?.verifyPhone || '021-0000-0000',
      boundarySummary: bot.forbidden.slice(0, 2).join('；'),
      publicCardUrl: verifyUrl,
    });

  return (
    <div
      {...rootAttrs}
      className={`torchlink-mount-root rounded-[14px] bg-[var(--card)] text-[var(--foreground)] shadow-[var(--shadow-card)] p-4 space-y-3.5 ${className}`}
    >
      {/* Header: Title + Status Badge + Optional Single Edit Entry */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[var(--primary)] text-[var(--primary-foreground)]">
            <IdCard className="w-4 h-4 shrink-0" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs font-bold text-[var(--foreground)] truncate">
                企业邮箱与电子名片 · {bot.businessCard?.displayName || bot.name}
              </span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10.5px] font-semibold whitespace-nowrap ${lifecycleBadge.cls}`}
              >
                {lifecycleBadge.label}
              </span>
            </div>
            <div className="text-[11px] text-[var(--muted-foreground)] truncate">
              {bot.org} · {bot.businessCard?.roleTitle || bot.role} · 编号 {bot.internalId}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {onOpenMail && (
            <button
              type="button"
              onClick={() => onOpenMail(bot.mailbox)}
              className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--secondary)] px-2.5 py-1.5 text-[11.5px] font-semibold text-[var(--secondary-foreground)] hover:opacity-90 whitespace-nowrap shrink-0"
            >
              <Mail className="w-3.5 h-3.5 shrink-0" />
              打开邮箱
            </button>
          )}
          {canEdit && (
            <button
              type="button"
              data-testid="passport-edit-card-btn"
              onClick={() => setStudioOpen(true)}
              className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-[11.5px] font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
            >
              <FileSignature className="w-3.5 h-3.5 shrink-0" />
              编辑名片与签名档
            </button>
          )}
        </div>
      </div>

      {statusMessage && (
        <div
          role="status"
          className="rounded-[10px] border border-[var(--success-border)] bg-[var(--success-bg)] px-3 py-1.5 text-[11px] text-[var(--success-fg)]"
        >
          {statusMessage}
        </div>
      )}

      {/* Core Grid: Sender Mailbox + Security Certificate */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
        <div className="rounded-[12px] bg-[var(--muted)] p-3 space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-[var(--muted-foreground)]">
              发件邮箱
            </span>
            <span className="text-[10.5px] font-semibold text-[var(--success-fg)]">
              {mailboxProvisioned ? '已开通' : '待审批开通'}
            </span>
          </div>
          <div className="font-mono text-xs font-bold text-[var(--foreground)] break-all">
            {bot.mailbox}
          </div>
          <div className="text-[11px] text-[var(--faint-foreground)] truncate">
            {bot.since} · 审批人：{bot.approver}
          </div>
        </div>

        <div className="rounded-[12px] bg-[var(--muted)] p-3 space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-[var(--muted-foreground)]">
              安全证书
            </span>
            {activeCert && activeCert.status === 'active' ? (
              <span className="inline-flex items-center gap-1 text-[10.5px] font-semibold text-[var(--success-fg)]">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                已生效（{activeCert.algorithm}）
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-[10.5px] font-semibold text-[var(--warning-fg)]">
                <ShieldOff className="w-3.5 h-3.5 shrink-0" />
                {activeCert?.status === 'revoked' ? '证书已吊销' : '尚未签发'}
              </span>
            )}
          </div>
          <div
            data-testid="passport-cert-fingerprint"
            className="font-mono text-[11px] text-[var(--foreground)] truncate"
            title={activeCert?.sha256Fingerprint || '未签发'}
          >
            {activeCert ? `SHA-256: ${activeCert.sha256Fingerprint}` : '审批通过后自动签发安全证书'}
          </div>
          {activeCert && (
            <div className="text-[10.5px] text-[var(--faint-foreground)]">
              有效期至：{activeCert.notAfter.slice(0, 10)}
            </div>
          )}
        </div>
      </div>

      {/* Electronic Business Card Mini-Preview & Signature Live Preview */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
        <div className="rounded-[12px] bg-[var(--muted)] p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold text-[var(--muted-foreground)]">
              对外电子名片
            </span>
            <span className="text-[10.5px] text-[var(--faint-foreground)]">
              核验电话：{bot.businessCard?.verifyPhone || '待完善'}
            </span>
          </div>
          {cardPreviewCanvas && (
            <div
              data-testid="passport-card-preview"
              className="rounded-[10px] p-3 space-y-1 shadow-sm"
              style={{
                background: cardPreviewCanvas.backgroundGradientEnd
                  ? `linear-gradient(135deg, ${cardPreviewCanvas.backgroundColor}, ${cardPreviewCanvas.backgroundGradientEnd})`
                  : cardPreviewCanvas.backgroundColor,
                borderTop: `4px solid ${cardPreviewCanvas.accentBarColor || cardPreviewCanvas.accentColor}`,
              }}
            >
              <div
                className="text-xs font-bold truncate"
                style={{
                  color:
                    cardPreviewCanvas.preset === 'tech_dark' ||
                    cardPreviewCanvas.preset === 'brand_gradient'
                      ? '#f3f4f6'
                      : '#18181b',
                }}
              >
                {bot.businessCard?.displayName || bot.name}
              </div>
              <div
                className="text-[11px] truncate"
                style={{
                  color:
                    cardPreviewCanvas.preset === 'tech_dark' ||
                    cardPreviewCanvas.preset === 'brand_gradient'
                      ? '#d1d5db'
                      : '#52525b',
                }}
              >
                {bot.businessCard?.orgName || bot.org} · {bot.businessCard?.roleTitle || bot.role}
              </div>
              <div
                className="font-mono text-[10.5px] truncate"
                style={{
                  color:
                    cardPreviewCanvas.preset === 'tech_dark' ||
                    cardPreviewCanvas.preset === 'brand_gradient'
                      ? '#fbbf24'
                      : '#b45309',
                }}
              >
                {bot.mailbox}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-[12px] bg-[var(--muted)] p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-[var(--muted-foreground)]">
              邮件签名档
            </span>
            <span className="text-[10.5px] text-[var(--faint-foreground)]">
              {bot.businessCard?.autoAppendSignature !== false ? '发信自动附带' : '手动附带'}
            </span>
          </div>
          <pre
            data-testid="passport-signature-preview"
            className="max-h-24 overflow-y-auto whitespace-pre-wrap rounded-[8px] bg-[var(--card)] p-2 font-sans text-[11px] leading-relaxed text-[var(--foreground)]"
          >
            {currentSignature}
          </pre>
        </div>
      </div>

      {/* Footer: Public Card Link & Handover Record Summary */}
      <div className="rounded-[12px] bg-[var(--muted)] p-3 flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="space-y-0.5 min-w-0">
          <div className="flex items-center gap-1.5 text-[var(--foreground)] font-semibold">
            <CheckCircle2 className="w-3.5 h-3.5 text-[var(--tone-gold)] shrink-0" />
            <span>
              名片公示状态：{publicPreview?.statusBanner || bot.e2PublicCard.selfAssertedNote}
            </span>
          </div>
          <div className="text-[var(--muted-foreground)] truncate">
            历史交接记录：
            {handover
              ? `已于 ${handover.stoppedAt} 触发交接（签收状态：${handover.acceptanceStatus}，已确认撤权 ${confirmedCount}/${revocations.length || handover.revocations.length}，待核 ${unconfirmedCount}）`
              : '运行中，暂无停用交接记录'}
          </div>
        </div>
        <a
          href={verifyUrl}
          target="_blank"
          rel="noreferrer"
          data-testid="passport-verify-link"
          className="inline-flex items-center gap-1 font-semibold text-[var(--link)] hover:underline whitespace-nowrap shrink-0"
        >
          查看公开名片页
          <ExternalLink className="w-3 h-3 shrink-0" />
        </a>
      </div>

      {/* Single Reusable BusinessCardStudioDialog (Scheme A themed, mounted to document.body) */}
      {canEdit && (
        <BusinessCardStudioDialog
          open={studioOpen}
          onOpenChange={setStudioOpen}
          targetType="bot"
          adapter={adapter}
          theme={resolvedTheme}
          hostTokensInherited={hostTokensInherited}
          initialCanvas={bot.businessCard?.cardDesign}
          signatureText={currentSignature}
          autoAppendSignature={bot.businessCard?.autoAppendSignature ?? true}
          seedInfo={{
            orgName: bot.businessCard?.orgName || bot.org,
            displayName: bot.businessCard?.displayName || bot.name,
            roleTitle: bot.businessCard?.roleTitle || bot.role,
            mailbox: bot.mailbox,
            verifyPhone: bot.businessCard?.verifyPhone || '021-0000-0000',
            boundarySummary: bot.businessCard?.boundarySummary || bot.forbidden[0],
          }}
          onSaveCanvas={handleSaveCardAndSignature}
        />
      )}
    </div>
  );
}
