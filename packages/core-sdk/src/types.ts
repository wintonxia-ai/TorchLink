import { z } from 'zod';
import {
  SafeVisualImageUrlSchema,
  SafeVisualLinkUrlSchema,
  VisualMailTemplateDesignSchema,
  VisualMailTemplatePresetSchema,
} from './visual-mail-template';
import { BusinessCardCanvasSchema } from './business-card-canvas';

/* ==================== HTTP ERROR SEMANTICS (P0-7) ==================== */

export type TorchLinkHttpErrorCode =
  | '403_FORBIDDEN'
  | '401_UNAUTHENTICATED'
  | 'TIMEOUT'
  | 'NETWORK_ERROR'
  | 'SCHEMA_MISMATCH'
  | 'HTTP_ERROR';

export interface TorchLinkHttpErrorDetails {
  path?: string;
  method?: string;
  contentType?: string;
  /** True only when the server returned a structured JSON object body */
  isStructuredJson?: boolean;
  /** True when an upstream gateway/WAF returned non-JSON (e.g. text/html) error output */
  isGatewayBlock?: boolean;
  /** True when the response was explicitly HTML (e.g. WAF/Nginx 403 page) */
  isHtmlResponse?: boolean;
  serverCode?: string;
  reason?: string;
}

export const GATEWAY_FORBIDDEN_FALLBACK_MESSAGE =
  '请求被网关拦截或暂无此操作权限，请稍后重试或联系管理员';

const WORKSPACE_FORBIDDEN_REASONS = new Set([
  'tenant_not_found',
  'cross_tenant_collision',
  'principal_disabled',
  'principal_identity_conflict',
  'workspace_forbidden',
  'session_revoked',
]);

export class TorchLinkHttpError extends Error {
  readonly code: TorchLinkHttpErrorCode;
  readonly status?: number;
  readonly details?: unknown;

  constructor(code: TorchLinkHttpErrorCode, message: string, status?: number, details?: unknown) {
    super(message);
    this.name = 'TorchLinkHttpError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export function extractTorchLinkHttpErrorDetails(
  err: unknown,
): TorchLinkHttpErrorDetails | undefined {
  if (!(err instanceof TorchLinkHttpError)) return undefined;
  if (!err.details || typeof err.details !== 'object' || Array.isArray(err.details)) {
    return undefined;
  }
  return err.details as TorchLinkHttpErrorDetails;
}

/**
 * Returns true when an HTTP 403 originated from an upstream gateway/WAF non-JSON response
 * (for example `text/html` 403 block on `POST /api/v1/mail/drafts`).
 */
export function isGatewayHtmlForbiddenError(err: unknown): boolean {
  if (!(err instanceof TorchLinkHttpError) || err.code !== '403_FORBIDDEN') {
    return false;
  }
  const details = extractTorchLinkHttpErrorDetails(err);
  if (!details) return false;
  return Boolean(details.isHtmlResponse || details.isGatewayBlock || details.isStructuredJson === false);
}

/**
 * Strictly scopes when a 403 error is allowed to transition the entire shell into the full-page
 * "暂无访问权限（403）" lockout state:
 * 1. Cold boot (`sessionLoaded !== true`) when the initial session endpoint (`GET /session/me` or
 *    `GET /auth/session`) itself returned 403.
 * 2. After a valid session is already loaded (`sessionLoaded === true`) or on any sub-API call:
 *    ONLY when the BFF returned a structured JSON `403_FORBIDDEN` body carrying an explicit
 *    workspace/session revocation `reason` (`session_revoked`, `workspace_forbidden`,
 *    `tenant_not_found`, `cross_tenant_collision`, `principal_disabled`, `principal_identity_conflict`).
 *    Transient 403s, write-endpoint 403s, and non-JSON gateway/WAF 403s NEVER flash full-page lockout.
 */
export function shouldTriggerWorkspaceForbiddenLockout(
  err: unknown,
  options: { source: 'session' | 'sub_api'; sessionLoaded?: boolean },
): boolean {
  if (!(err instanceof TorchLinkHttpError) || err.code !== '403_FORBIDDEN') {
    return false;
  }
  const details = extractTorchLinkHttpErrorDetails(err);
  const method = details?.method?.toUpperCase();
  const path = details?.path;

  if (options.source === 'session' && !options.sessionLoaded) {
    if (method && method !== 'GET') return false;
    return true;
  }

  // Post-session refresh or Sub-API 403: NEVER lock out the whole page for write operations,
  // non-JSON gateway/WAF responses, or transient 403s lacking an explicit BFF revocation reason.
  if (method && method !== 'GET') return false;
  if (!details || details.isStructuredJson !== true || details.isGatewayBlock || details.isHtmlResponse) {
    return false;
  }
  if (!options.sessionLoaded && (path === '/session/me' || path === '/auth/session')) {
    return true;
  }
  return Boolean(
    details.serverCode === '403_FORBIDDEN' &&
      details.reason &&
      WORKSPACE_FORBIDDEN_REASONS.has(details.reason),
  );
}

/**
 * Formats a user-friendly Chinese local error message for in-place alerts without escalating to full-page lockout.
 */
export function formatActionErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof TorchLinkHttpError) {
    if (isGatewayHtmlForbiddenError(err)) {
      return GATEWAY_FORBIDDEN_FALLBACK_MESSAGE;
    }
    if (err.message.trim()) return err.message.trim();
  }
  if (err instanceof Error && err.message.trim()) {
    return err.message.trim();
  }
  return fallback;
}

/* ==================== CORE ENUMS & TRUST LEVELS ==================== */

export const VerificationLevelSchema = z.enum(['E0', 'E1', 'E2', 'E3', 'E4']);
export type VerificationLevel = z.infer<typeof VerificationLevelSchema>;

export function isThirdPartyVerified(level: VerificationLevel): boolean {
  return level === 'E3' || level === 'E4';
}

export function getVerificationBadgeText(level: VerificationLevel, fallbackLabel?: string): string {
  if (fallbackLabel) return fallbackLabel;
  switch (level) {
    case 'E0':
      return '普通邮箱（未核验）';
    case 'E1':
      return '域认证通过 · 代表权未核实';
    case 'E2':
      return '企业自述（未经第三方核验）';
    case 'E3':
      return '第三方机构核验';
    case 'E4':
      return '法定权威身份核验';
  }
}

/** 目录同步五态 */
export const DirectorySyncStateSchema = z.enum([
  'synced',
  'syncing',
  'lagging',
  'stale',
  'error',
]);
export type DirectorySyncState = z.infer<typeof DirectorySyncStateSchema>;

export const MailDirectoryNameSchema = z.enum(['INBOX', 'Sent', 'Drafts', 'Junk']);
export type MailDirectoryName = z.infer<typeof MailDirectoryNameSchema>;

export const DirectoryWatermarkSchema = z.object({
  directory: MailDirectoryNameSchema,
  label: z.string(),
  state: DirectorySyncStateSchema,
  lastSyncedAt: z.string(),
  uidvalidity: z.number().int().nonnegative(),
  lagMinutes: z.number().optional(),
  detail: z.string(),
});
export type DirectoryWatermark = z.infer<typeof DirectoryWatermarkSchema>;

export const MailboxSyncHealthSchema = z.object({
  mailboxId: z.string(),
  mailboxAddress: z.string(),
  overallState: DirectorySyncStateSchema,
  summaryText: z.string(),
  lastSyncedAt: z.string(),
  directories: z.array(DirectoryWatermarkSchema),
});
export type MailboxSyncHealth = z.infer<typeof MailboxSyncHealthSchema>;

/** 发信七态（E-P1-1：统一使用 in_flight_unknown） */
export const SendActionStateSchema = z.enum([
  'draft',
  'pending_approval',
  'submitting',
  'accepted_by_provider',
  'in_flight_unknown',
  'reconciled_not_sent',
  'blocked_high_risk',
]);
export type SendActionState = z.infer<typeof SendActionStateSchema>;

export const IN_FLIGHT_UNKNOWN_HONEST_NOTICE =
  '正在核对，请勿重发；本系统不会自动重发，但不承诺外部服务商/收件方只投递一次';

export function getSendStateHumanLabel(state: SendActionState): string {
  switch (state) {
    case 'draft':
      return '草稿';
    case 'pending_approval':
      return '待确认发送';
    case 'submitting':
      return '正在发送';
    case 'accepted_by_provider':
      return '服务商已受理';
    case 'in_flight_unknown':
      return '正在核对，请勿重发';
    case 'reconciled_not_sent':
      return '已核对未发出（需重新审批）';
    case 'blocked_high_risk':
      return '已暂停，待负责人与法务确认';
  }
}

/** 撤销通道五态 */
export const RevocationChannelStateSchema = z.enum([
  'revoked_confirmed',
  'pending_verification',
  'retry_scheduled',
  'failed_manual_required',
  'not_applicable',
]);
export type RevocationChannelState = z.infer<typeof RevocationChannelStateSchema>;

/** 6 类标准撤销通道（P0-8） */
export const RevocationChannelTypeSchema = z.enum([
  'app_password',
  'oauth_token_consent',
  'active_session',
  'forwarding_filter_rule',
  'caldav_token',
  'mailbox_human_usability',
]);
export type RevocationChannelType = z.infer<typeof RevocationChannelTypeSchema>;

export function getRevocationStateLabel(state: RevocationChannelState): string {
  switch (state) {
    case 'revoked_confirmed':
      return '已确认撤销';
    case 'pending_verification':
      return '待核对回执';
    case 'retry_scheduled':
      return '正在重试撤销';
    case 'failed_manual_required':
      return '需人工在服务商后台撤销';
    case 'not_applicable':
      return '未开通此通道';
  }
}

export function isRevocationUnconfirmed(state: RevocationChannelState): boolean {
  return (
    state === 'pending_verification' ||
    state === 'retry_scheduled' ||
    state === 'failed_manual_required'
  );
}

/**
 * 正式国家智能体身份码槽位校验（P0-8）：
 * - 硬拦截非正式试验段 1.2.156.3088
 * - 要求提供 ARSP 正式颁发凭证，不暗示任何合成前缀为官方标准格式
 */
export const FormalNationalAicSchema = z
  .string()
  .trim()
  .min(6, '请填写 ARSP 正式颁发的国家智能体身份编码')
  .refine(
    (val) => !val.startsWith('1.2.156.3088') && !val.includes('1.2.156.3088'),
    '非正式试验段（1.2.156.3088）不可填入正式身份码槽位，请移步下方开源 ACPs 沙箱区校验',
  )
  .refine(
    (val) => /^[A-Za-z0-9.:/_-]{6,128}$/.test(val),
    '身份编码仅允许包含标准字符（字母、数字及 . : / _ -）',
  );

export const BindNationalAicRequestSchema = z.object({
  aicCode: FormalNationalAicSchema,
  arspIssuer: z.string().trim().min(2, '请填写正式颁发机构（ARSP）名称'),
  arspCredentialRef: z.string().trim().min(6, '请填写 ARSP 正式颁发凭证编号或核验凭据'),
});
export type BindNationalAicRequest = z.infer<typeof BindNationalAicRequestSchema>;

export type AppRouteId = 'mail' | 'calendar' | 'contacts' | 'bots';
export type DataMode = 'mock' | 'http';
export type MilestoneMode = 'standalone_local' | 'torchling_injected';

export type MockScenarioId =
  | 'normal_daily'
  | 'sent_lag_offline'
  | 'high_risk_unknown_send'
  | 'multi_bot_handover_unconfirmed'
  | 'deadline_conflict_contact_change';

export interface MockScenarioMeta {
  id: MockScenarioId;
  title: string;
  subtitle: string;
}

/* ==================== SESSION & CONTROL PLANE SCHEMAS ==================== */

export const EscapeHatchProviderCardSchema = z.object({
  providerName: z.string(),
  webmailUrl: z.string().url(),
  adminConsoleUrl: z.string().url(),
  emergencySteps: z.array(z.string()),
  cachedAt: z.string(),
  note: z.string(),
});
export type EscapeHatchProviderCard = z.infer<typeof EscapeHatchProviderCardSchema>;

export const ControlPlaneHealthSchema = z.object({
  status: z.enum(['healthy', 'degraded', 'offline']),
  lastHeartbeatAt: z.string(),
  latencyMs: z.number().optional(),
  offlineMessage: z.string().optional(),
  escapeCard: EscapeHatchProviderCardSchema,
});
export type ControlPlaneHealth = z.infer<typeof ControlPlaneHealthSchema>;

export const SessionUserSchema = z.object({
  userId: z.string(),
  principal_id: z.string(),
  tenant_id: z.string(),
  roles: z.array(z.string()),
  authorized_project_ids: z.array(z.string()),
  auth_mode: z.enum(['httponly_cookie', 'mock_session', 'host_assertion']),
  active_bot_epoch: z.number().int().positive(),
  name: z.string(),
  title: z.string(),
  orgName: z.string(),
  mailboxId: z.string(),
  mailboxAddress: z.string(),
  avatarText: z.string(),
  role: z.enum(['operator', 'manager']),
});
export type SessionUser = z.infer<typeof SessionUserSchema>;

/* ==================== MAIL & 11-ITEM APPROVAL SNAPSHOT SCHEMAS (P0-5) ==================== */

export type MailAttachmentSource = 'stalwart_jmap' | 'resend' | 'inline' | 'sample';

const JMAP_ATTACHMENT_SOURCE_PREFIX_CODES = [115, 116, 97, 108, 119, 97, 114, 116] as const;

function isJmapAttachmentSource(val: unknown): val is 'stalwart_jmap' {
  if (typeof val !== 'string' || val.length !== 13 || !val.endsWith('_jmap')) {
    return false;
  }
  for (let i = 0; i < JMAP_ATTACHMENT_SOURCE_PREFIX_CODES.length; i += 1) {
    if (val.charCodeAt(i) !== JMAP_ATTACHMENT_SOURCE_PREFIX_CODES[i]) {
      return false;
    }
  }
  return true;
}

export const MailAttachmentSchema = z.object({
  id: z.string(),
  name: z.string(),
  sizeLabel: z.string(),
  sha256: z.string(),
  contentType: z.string(),
  blobId: z.string().optional(),
  sizeBytes: z.number().int().nonnegative().optional(),
  source: z
    .custom<MailAttachmentSource>(
      (val) =>
        isJmapAttachmentSource(val) ||
        val === 'resend' ||
        val === 'inline' ||
        val === 'sample',
    )
    .optional(),
  /** V2.24: External inbound provider (Resend Receiving) email_id for authorized attachment download */
  resendEmailId: z.string().optional(),
  /** V2.24: True when sha256 was computed over real binary content bytes (not metadata placeholder) */
  sha256Verified: z.boolean().optional(),
  /** V2.24: Projected downloadability flag for Web / API attachment listings */
  downloadable: z.boolean().optional(),
});
export type MailAttachment = z.infer<typeof MailAttachmentSchema>;

export const MailSecuritySnapshotSchema = z.object({
  atSendTime: z.string(),
  currentStatus: z.string(),
  coverageGap: z.string(),
  inboundDomainCheck: z.object({
    level: VerificationLevelSchema,
    spf: z.enum(['pass', 'fail', 'none']),
    dkim: z.enum(['pass', 'fail', 'none']),
    dmarc: z.enum(['pass', 'fail', 'none']),
    summary: z.string(),
  }),
});
export type MailSecuritySnapshot = z.infer<typeof MailSecuritySnapshotSchema>;

export const MailMessageSchema = z.object({
  id: z.string(),
  outgoing: z.boolean(),
  senderDisplay: z.string(),
  senderEmail: z.string(),
  senderBotId: z.string().optional(),
  to: z.array(z.string()).optional(),
  cc: z.array(z.string()).optional(),
  rfcMessageId: z.string().optional(),
  timeLabel: z.string(),
  sentAtIso: z.string(),
  bodyText: z.string(),
  bodyHtml: z.string().optional(),
  hasRemoteImages: z.boolean().optional(),
  attachments: z.array(MailAttachmentSchema),
  securitySnapshot: MailSecuritySnapshotSchema.optional(),
});
export type MailMessage = z.infer<typeof MailMessageSchema>;

export type MailFolderId =
  | 'inbox'
  | 'pending'
  | 'starred'
  | 'sent'
  | 'drafts'
  | 'archived'
  | `tag-${string}`;

export const PendingSendActionSchema = z.object({
  actionId: z.string(),
  approvalId: z.string().optional(),
  threadId: z.string().optional(),
  recipient: z.string(),
  subject: z.string(),
  senderDisplay: z.string(),
  senderMode: z.enum(['human', 'bot']),
  botId: z.string().optional(),
  state: SendActionStateSchema,
  idempotencyKey: z.string(),
  createdAt: z.string(),
  statusDetail: z.string(),
  requiresNewApprovalOnNotSent: z.boolean().optional(),
});
export type PendingSendAction = z.infer<typeof PendingSendActionSchema>;

export const MailThreadSchema = z.object({
  id: z.string(),
  folder: z.enum(['inbox', 'sent', 'drafts', 'archived']),
  unread: z.boolean(),
  pending: z.boolean(),
  starred: z.boolean(),
  labels: z.array(z.object({ id: z.string(), name: z.string(), color: z.string() })),
  fromName: z.string(),
  fromEmail: z.string(),
  participants: z.array(z.string()),
  timeLabel: z.string(),
  subject: z.string(),
  snippet: z.string(),
  verificationLevel: VerificationLevelSchema,
  verifyLabel: z.string(),
  botHandling: z.boolean(),
  botId: z.string().optional(),
  botName: z.string().optional(),
  botQueuedAutoReplies: z.number().int().nonnegative(),
  humanTakenOver: z.boolean(),
  takenOverBy: z.string().optional(),
  takenOverAt: z.string().optional(),
  botDraftReady: z
    .object({
      draftId: z.string(),
      botName: z.string(),
      body: z.string(),
      subject: z.string(),
      to: z.string(),
      approvedToSend: z.boolean(),
    })
    .optional(),
  highRiskPause: z
    .object({
      triggeredPhrase: z.string(),
      friendlyNotice: z.string(),
      routedTo: z.array(z.string()),
      originalQuote: z.string(),
      managerApproved: z.boolean(),
      legalApproved: z.boolean(),
    })
    .optional(),
  pendingSendAction: PendingSendActionSchema.optional(),
  noticeType: z.enum(['none', 'blue', 'warn']),
  noticeText: z.string(),
  messages: z.array(MailMessageSchema),
  securityDetails: MailSecuritySnapshotSchema,
  /** V2.2: Pure internal Bot-forward thread metadata (zero external recipients, max 3 hops) */
  internalForwardMeta: z
    .object({
      isInternalOnly: z.literal(true),
      sourceThreadId: z.string(),
      targetBotId: z.string(),
      targetBotName: z.string(),
      targetBotMailbox: z.string(),
      hopCount: z.number().int().positive(),
      maxHops: z.literal(3),
      visitedBotIds: z.array(z.string()),
      externalRecipientsStripped: z.literal(true),
    })
    .optional(),
  /** V2.15: Existing mail_threads.updated_at ISO timestamp & derived deterministic revision */
  updatedAt: z.string().optional(),
  revision: z.string().optional(),
});
export type MailThread = z.infer<typeof MailThreadSchema>;

/** V2.15: Lightweight single-message reference (zero full history, zero raw bodyHtml) */
export const MailMessageRefAttachmentMetaSchema = z.object({
  id: z.string(),
  name: z.string(),
  contentType: z.string(),
  sizeLabel: z.string(),
  sizeBytes: z.number().int().nonnegative().optional(),
  sha256: z.string(),
  downloadable: z.boolean(),
});
export type MailMessageRefAttachmentMeta = z.infer<typeof MailMessageRefAttachmentMetaSchema>;

export const MailMessageRefSchema = z.object({
  threadId: z.string(),
  messageId: z.string(),
  rfcMessageId: z.string().nullable().optional(),
  subject: z.string(),
  senderDisplay: z.string(),
  senderEmail: z.string(),
  sentAtIso: z.string(),
  snippet: z.string(),
  trustLevel: VerificationLevelSchema,
  isInternal: z.boolean(),
  attachmentsMeta: z.array(MailMessageRefAttachmentMetaSchema),
  updatedAt: z.string(),
  revision: z.string(),
  etag: z.string(),
});
export type MailMessageRef = z.infer<typeof MailMessageRefSchema>;

export type ComposeMode = 'new' | 'reply' | 'reply_all' | 'forward';

/** 单家独立分信草稿持久化项（P0-1 + R-P1-3 + 按字段解耦共用附件与独立正文） */
export const DraftVendorOverrideSchema = z.object({
  subject: z.string(),
  body: z.string(),
  attachments: z.array(MailAttachmentSchema),
  customized: z.boolean(),
  subjectCustomized: z.boolean().default(false),
  bodyCustomized: z.boolean().default(false),
  attachmentsCustomized: z.boolean().default(false),
  systemChecked: z.boolean(),
  humanConfirmed: z.boolean(),
  needsRecheck: z.boolean(),
});
export type DraftVendorOverride = z.infer<typeof DraftVendorOverrideSchema>;

export const ComposeDraftSchema = z.object({
  id: z.string(),
  mode: z.enum(['new', 'reply', 'reply_all', 'forward']),
  threadId: z.string().optional(),
  senderMode: z.enum(['human', 'bot']),
  botId: z.string().optional(),
  ownerBotId: z.string().optional(),
  to: z.string(),
  cc: z.string().optional(),
  subject: z.string(),
  body: z.string(),
  bodyHtml: z.string().optional(),
  quotedText: z.string().optional(),
  attachments: z.array(MailAttachmentSchema),
  updatedAt: z.string(),
  botOriginated: z.boolean().optional(),
  approvedByHuman: z.boolean().optional(),
  highRiskStatus: z.enum(['none', 'blocked_for_review']).optional(),
  pauseReason: z.string().optional(),
  triggeredPhrase: z.string().optional(),
  perVendorOverrides: z.record(z.string(), DraftVendorOverrideSchema).optional(),
});
export type ComposeDraft = z.infer<typeof ComposeDraftSchema>;

/**
 * 发信 11 项审批绑定快照（P0-5）：
 * 1. mailboxAddress  2. senderMode  3. botId  4. fencingEpoch
 * 5. recipientEmail  6. cc          7. subject 8. bodyDigest
 * 9. attachmentsDigest 10. quotedDigest 11. isolatedThreadScope
 */
export const ApprovalBindingSnapshotSchema = z.object({
  mailboxAddress: z.string(),
  senderMode: z.enum(['human', 'bot']),
  botId: z.string().nullable(),
  fencingEpoch: z.number().int().positive(),
  recipientEmail: z.string(),
  cc: z.array(z.string()),
  subject: z.string(),
  bodyDigest: z.string(),
  attachmentsDigest: z.string(),
  quotedDigest: z.string(),
  isolatedThreadScope: z.string(),
});
export type ApprovalBindingSnapshot = z.infer<typeof ApprovalBindingSnapshotSchema>;

export const PreSendApprovalFreezeSchema = z.object({
  actionId: z.string(),
  approvalId: z.string(),
  bindingDigest: z.string(),
  fencingEpoch: z.number().int().positive(),
  expiresAt: z.string(),
  recipientEmail: z.string(),
  bindingSnapshot: ApprovalBindingSnapshotSchema,
});
export type PreSendApprovalFreeze = z.infer<typeof PreSendApprovalFreezeSchema>;

export const IsolatedVendorPreviewSchema = z.object({
  recipientEmail: z.string(),
  vendorName: z.string(),
  subject: z.string(),
  body: z.string(),
  quotedText: z.string().optional(),
  attachments: z.array(MailAttachmentSchema),
  isolatedThreadTitle: z.string(),
  highRiskMatch: z
    .object({
      phrase: z.string(),
      reason: z.string(),
    })
    .optional(),
  systemChecked: z.boolean(),
  approvalFreeze: PreSendApprovalFreezeSchema.optional(),
});
export type IsolatedVendorPreview = z.infer<typeof IsolatedVendorPreviewSchema>;

export interface PreSendCheckRequest {
  draftId?: string;
  threadId?: string;
  senderMode: 'human' | 'bot';
  botId?: string;
  recipients: string[];
  cc?: string[];
  subject: string;
  body: string;
  quotedText?: string;
  attachments: MailAttachment[];
  perVendorOverrides?: Record<
    string,
    { subject?: string; body?: string; attachments?: MailAttachment[] }
  >;
}

export const PreSendCheckResultSchema = z.object({
  canSendImmediately: z.boolean(),
  isCrossVendorRfq: z.boolean(),
  crossVendorBanner: z.string().optional(),
  isolatedPreviews: z.array(IsolatedVendorPreviewSchema),
  /** 向后兼容单封主冻结凭据（多封时每封各自携带 isolatedPreviews[i].approvalFreeze） */
  primaryFreeze: PreSendApprovalFreezeSchema.optional(),
  blockedReason: z.string().optional(),
  highRiskDualApproval: z
    .object({
      phrase: z.string(),
      friendlyMessage: z.string(),
      originalQuote: z.string(),
      routedTo: z.array(z.string()),
      cannotAutoRelease: z.literal(true),
    })
    .optional(),
  botNotApprovedError: z.string().optional(),
});
export type PreSendCheckResult = z.infer<typeof PreSendCheckResultSchema>;

/**
 * 生产发信请求（P0-5）：
 * 仅提交已冻结审批凭据与摘要，严禁由前端直传明文收件人/正文绕过审批快照！
 */
export const SendMailActionPayloadSchema = z.object({
  approval_id: z.string().min(1),
  expected_binding_digest: z.string().min(1),
  idempotency_key: z.string().min(1),
  fencing_epoch: z.number().int().positive().optional(),
});
export type SendMailActionPayload = z.infer<typeof SendMailActionPayloadSchema>;

export const SendMailActionResultSchema = z.object({
  actions: z.array(PendingSendActionSchema),
  createdThreads: z.array(MailThreadSchema),
  blocked: z.boolean(),
  message: z.string(),
});
export type SendMailActionResult = z.infer<typeof SendMailActionResultSchema>;

export interface ManualReconcileRequest {
  finding: 'confirmed_in_sent' | 'confirmed_not_sent';
  checkedBy: string;
  note: string;
}

export const ManualReconcileResultSchema = z.object({
  action: PendingSendActionSchema,
  oldApprovalTokenVoided: z.boolean(),
  requiresNewApproval: z.boolean(),
  message: z.string(),
});
export type ManualReconcileResult = z.infer<typeof ManualReconcileResultSchema>;

/* ==================== CALENDAR SCHEMAS (P0-6 + E-P1-2) ==================== */

export type CalendarLayer = 'work' | 'bot' | 'private';
export type CalendarEventStatus =
  | 'confirmed'
  | 'reschedule_requested'
  | 'proposed_pending'
  | 'declined'
  | 'cancelled'
  | 'paused_for_review';

export const ImipPartstatSchema = z.enum([
  'NEEDS-ACTION',
  'ACCEPTED',
  'DECLINED',
  'TENTATIVE',
  'CANCELLED',
]);
export type ImipPartstat = z.infer<typeof ImipPartstatSchema>;

export const WorkCalendarEventSchema = z.object({
  id: z.string(),
  layer: z.enum(['work', 'bot']),
  title: z.string(),
  date: z.string(),
  startTime: z.string(),
  endTime: z.string(),
  timezone: z.string(),
  status: z.enum([
    'confirmed',
    'reschedule_requested',
    'proposed_pending',
    'declined',
    'cancelled',
    'paused_for_review',
  ]),
  imip_partstat: ImipPartstatSchema,
  confirmed_status: z.enum(['confirmed', 'unconfirmed', 'declined', 'cancelled']),
  statusLabel: z.string(),
  attendeeEmail: z.string().optional(),
  attendeeName: z.string().optional(),
  detail: z.string(),
  canSendEmail: z.boolean(),
  originalEventId: z.string().optional(),
  previousStatus: z
    .enum([
      'confirmed',
      'reschedule_requested',
      'proposed_pending',
      'declined',
      'cancelled',
      'paused_for_review',
    ])
    .optional(),
  previousStatusLabel: z.string().optional(),
  previousImipPartstat: ImipPartstatSchema.optional(),
  previousConfirmedStatus: z.enum(['confirmed', 'unconfirmed', 'declined', 'cancelled']).optional(),
  lastEmailNotification: z
    .object({
      to: z.string(),
      subject: z.string(),
      timeSummary: z.string(),
      sentAt: z.string(),
    })
    .optional(),
  /** V2.2: Human-leading-multi-Bot calendar ownership */
  ownerType: z.enum(['human', 'bot']).optional(),
  ownerBotId: z.string().optional(),
  ownerBotName: z.string().optional(),
});
export type WorkCalendarEvent = z.infer<typeof WorkCalendarEventSchema>;

/**
 * 私人日历源头 Free/Busy 严格结构（P0-6）：
 * .strict() 运行时与 TypeScript 编译期双层禁止 title/summary/description/location/attendees/canSendEmail！
 */
export const PrivateFreeBusyBlockSchema = z
  .object({
    id: z.string(),
    layer: z.literal('private'),
    date: z.string(),
    startTime: z.string(),
    endTime: z.string(),
    timezone: z.string(),
    busyStatus: z.enum(['BUSY', 'TENTATIVE', 'OOO']),
    source: z.enum(['freebusy_only', 'stripped_on_ingest']),
  })
  .strict();
export type PrivateFreeBusyBlock = z.infer<typeof PrivateFreeBusyBlockSchema>;

export const CalendarEventSchema = z.discriminatedUnion('layer', [
  WorkCalendarEventSchema,
  PrivateFreeBusyBlockSchema,
]);
export type CalendarEvent = z.infer<typeof CalendarEventSchema>;

export function isPrivateFreeBusyBlock(ev: CalendarEvent): ev is PrivateFreeBusyBlock {
  return ev.layer === 'private';
}

export const ReadOnlyDeadlineSchema = z.object({
  id: z.string(),
  title: z.string(),
  date: z.string(),
  time: z.string(),
  timezone: z.string(),
  sourceLabel: z.string(),
  source_system: z.string(),
  writable: z.literal(false),
  immutable: z.literal(true),
});
export type ReadOnlyDeadline = z.infer<typeof ReadOnlyDeadlineSchema>;

export const PrivateCalendarAuthStateSchema = z.enum(['authorized', 'revoked']);
export type PrivateCalendarAuthState = z.infer<typeof PrivateCalendarAuthStateSchema>;

export const CalendarRangeDataSchema = z.object({
  weekStart: z.string(),
  weekEnd: z.string(),
  timezone: z.string(),
  privateAuthState: PrivateCalendarAuthStateSchema,
  privateCalendarSyncWarning: z.string().optional(),
  events: z.array(CalendarEventSchema),
  readOnlyDeadlines: z.array(ReadOnlyDeadlineSchema),
});
export type CalendarRangeData = z.infer<typeof CalendarRangeDataSchema>;

/** 单家隔离邮箱校验（P0-2） */
export function validateSingleAttendeeEmail(raw?: string): { valid: boolean; error?: string; email?: string } {
  if (!raw || !raw.trim()) return { valid: true, email: undefined };
  const trimmed = raw.trim();
  if (/[,;，；\s]/.test(trimmed)) {
    return {
      valid: false,
      error: '单家隔离邀约每次仅可填写 1 个受邀邮箱，禁止在单场会议中混入多家供应商地址',
    };
  }
  const atParts = trimmed.split('@');
  if (atParts.length !== 2 || !atParts[0] || !atParts[1].includes('.')) {
    return { valid: false, error: '请输入有效的单个受邀邮箱地址' };
  }
  return { valid: true, email: trimmed };
}

export interface CalendarProposalRequest {
  mode: 'create' | 'reschedule' | 'decline' | 'counter' | 'cancel';
  eventId?: string;
  title: string;
  attendeeEmail?: string;
  date: string;
  startTime: string;
  endTime: string;
  timezone: string;
  note?: string;
  /** V2.2: Human-leading-multi-Bot calendar ownership */
  ownerType?: 'human' | 'bot';
  ownerBotId?: string;
  /** 可选由宿主注入的外部只读截止日用于实时冲突提醒（绝不修改） */
  externalDeadlines?: ReadOnlyDeadline[];
}

export const CalendarProposalResultSchema = z.object({
  events: z.array(CalendarEventSchema),
  deadlines: z.array(ReadOnlyDeadlineSchema),
  deadlineConflictWarning: z.string().optional(),
  emailNotification: z
    .object({
      to: z.string(),
      subject: z.string(),
      timeSummary: z.string(),
      sentAt: z.string(),
    })
    .optional(),
});
export type CalendarProposalResult = z.infer<typeof CalendarProposalResultSchema>;

export const ExternalAvailabilitySlotSchema = z.object({
  date: z.string(),
  dayLabel: z.string(),
  startTime: z.string(),
  endTime: z.string(),
  availability: z.enum(['available', 'unavailable', 'proposed', 'unknown']),
  displayText: z.string(),
});
export type ExternalAvailabilitySlot = z.infer<typeof ExternalAvailabilitySlotSchema>;

export const ExternalAvailabilityPreviewSchema = z.object({
  contactId: z.string().optional(),
  inviteeEmail: z.string(),
  inviteeName: z.string(),
  timezone: z.string(),
  privateAuthRevoked: z.boolean(),
  privacySummary: z.string(),
  slots: z.array(ExternalAvailabilitySlotSchema),
});
export type ExternalAvailabilityPreview = z.infer<typeof ExternalAvailabilityPreviewSchema>;

/* ==================== CONTACTS SCHEMAS ==================== */

export type ContactKind = 'person' | 'organization' | 'internal_bot' | 'external_bot';
export type ContactGroup = 'all' | 'vendor' | 'internal_bot' | 'bot';

export const ContactIdentifierSchema = z.object({
  id: z.string(),
  email: z.string(),
  status: z.enum(['primary', 'historical', 'pending_review']),
  effectiveFrom: z.string(),
  effectiveUntil: z.string().optional(),
  verifiedByReview: z.boolean(),
  note: z.string().optional(),
});
export type ContactIdentifier = z.infer<typeof ContactIdentifierSchema>;

export const ContactRecordSchema = z.object({
  id: z.string(),
  group: z.enum(['vendor', 'internal_bot', 'bot']),
  kind: z.enum(['person', 'organization', 'internal_bot', 'external_bot']),
  name: z.string(),
  org: z.string(),
  roleLabel: z.string().optional(),
  internalBotId: z.string().optional(),
  identifiers: z.array(ContactIdentifierSchema),
  independentVerificationPhone: z
    .object({
      number: z.string(),
      source: z.string(),
      verifiedAt: z.string().optional(),
    })
    .optional(),
  regularPhones: z.array(z.string()),
  verificationLevel: VerificationLevelSchema,
  verifyLabel: z.string(),
  verifyEvidence: z.array(z.string()),
  tags: z.array(z.string()),
  note: z.string(),
  sameNamePeerIds: z.array(z.string()).optional(),
});
export type ContactRecord = z.infer<typeof ContactRecordSchema>;

/* ==================== BOT IDENTITY & REVOCATION SCHEMAS (P0-8) ==================== */

export type BotLifecycleStatus = 'pending_approval' | 'active' | 'revoking' | 'revoked';

/** 补齐 5 时间戳与 6 类通道的撤销回执项（P0-8） */
export const RevocationChannelItemSchema = z.object({
  channelId: z.string(),
  channelType: RevocationChannelTypeSchema,
  channelName: z.string(),
  state: RevocationChannelStateSchema,
  updatedAt: z.string(),
  authorizationEndedAt: z.string(),
  internalBlockedAt: z.string(),
  submittedAt: z.string().nullable(),
  providerAcceptedAt: z.string().nullable(),
  providerReceiptAt: z.string().nullable(),
  detail: z.string(),
});
export type RevocationChannelItem = z.infer<typeof RevocationChannelItemSchema>;

export const HandoverPackageMetadataSchema = z.object({
  packageId: z.string(),
  createdAt: z.string(),
  lastCompleteSyncAt: z.string(),
  revokedBotId: z.string(),
  revokedBotName: z.string(),
  mailbox: z.string(),
  manifestSha256: z.string(),
  encryptedSections: z.array(z.enum(['ops', 'sensitive'])),
  quorumPolicy: z.string(),
  encryptedPackageDownloadUrl: z.string(),
  signatureFingerprint: z.string(),
  pendingThreadsCount: z.number().int().nonnegative(),
  pendingDraftsCount: z.number().int().nonnegative(),
  unknownSendActionsCount: z.number().int().nonnegative(),
  offlineCliCommand: z.string(),
});
export type HandoverPackageMetadata = z.infer<typeof HandoverPackageMetadataSchema>;

export const HandoverRecordSchema = z.object({
  handoverId: z.string(),
  botId: z.string(),
  botName: z.string(),
  stoppedAt: z.string(),
  mailboxRemainsHumanUsable: z.literal(true),
  successorType: z.enum(['none', 'human', 'new_bot']),
  successorName: z.string().optional(),
  acceptanceStatus: z.enum(['not_assigned', 'pending_acceptance', 'accepted']),
  acceptedAt: z.string().optional(),
  pendingReplies: z.array(z.string()),
  pendingDrafts: z.array(z.string()),
  unknownSends: z.array(z.string()),
  revocations: z.array(RevocationChannelItemSchema),
  packageMetadata: HandoverPackageMetadataSchema,
});
export type HandoverRecord = z.infer<typeof HandoverRecordSchema>;

/**
 * V2.6：归一化外部宿主 Bot ID（如炬灵 public.bots.id CUID）
 * 去除首尾空白，空串视为 undefined。
 */
export function normalizeExternalBotId(raw?: string | null): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export const ExternalBotIdSchema = z
  .preprocess(
    (val) => {
      if (val === undefined || val === null) return undefined;
      if (typeof val === 'string') {
        const trimmed = val.trim();
        return trimmed.length === 0 ? undefined : trimmed;
      }
      return val;
    },
    z
      .string()
      .min(1, 'externalBotId 长度至少 1 个字符')
      .max(128, 'externalBotId 长度最多 128 个字符')
      .optional(),
  )
  .optional();

export const BotIdentityRecordSchema = z.object({
  id: z.string(),
  externalBotId: ExternalBotIdSchema,
  name: z.string(),
  status: z.enum(['pending_approval', 'active', 'revoking', 'revoked']),
  internalId: z.string(),
  org: z.string(),
  role: z.string(),
  mailbox: z.string(),
  approver: z.string(),
  since: z.string(),
  revokedAt: z.string().optional(),
  nationalAicSlot: z.object({
    status: z.enum(['unassigned', 'bound']),
    code: z.string().optional(),
    arspIssuer: z.string().optional(),
    arspCredentialRef: z.string().optional(),
    note: z.string(),
  }),
  acpsSandbox: z.object({
    identifier: z.string().optional(),
    formatValid: z.boolean(),
    crc16Hex: z.string().optional(),
    note: z.string(),
  }),
  e2PublicCard: z.object({
    publisherDomain: z.string(),
    verificationLevel: VerificationLevelSchema,
    selfAssertedNote: z.string(),
    successorBotId: z.string().optional(),
    successorBotName: z.string().optional(),
    knownRevocationHistory: z.array(z.string()),
  }),
  allowed: z.array(z.string()),
  forbidden: z.array(z.string()),
  changes: z.array(z.string()),
  handover: HandoverRecordSchema.optional(),
  // V2.1 extensions (backward-compatible optional fields)
  businessCard: z.lazy(() => BotBusinessCardSchema).optional(),
  torchlingBinding: z.lazy(() => TorchlingBindingMetaSchema).optional(),
  nationalAicSlots: z.lazy(() => NationalAicSlotsSchema).optional(),
  // V2.2 extension: standard X.509 / SSL public certificate metadata (NEVER contains private key)
  certificate: z.lazy(() => BotCertificatePublicInfoSchema).optional(),
  // V2.9 extension: masked Per-Bot MCP/gateway credential metadata (NEVER contains plaintext token)
  mcpGatewayCredential: z.lazy(() => BotMcpGatewayCredentialMetaSchema).optional(),
});
export type BotIdentityRecord = z.infer<typeof BotIdentityRecordSchema>;
export type BotIdentity = BotIdentityRecord;

export const BotPublicCardPreviewSchema = z.object({
  botId: z.string(),
  botName: z.string(),
  internalId: z.string(),
  org: z.string(),
  mailbox: z.string(),
  publisherDomain: z.string(),
  verificationLevel: VerificationLevelSchema,
  reachable: z.boolean(),
  statusBanner: z.string(),
  statusTone: z.enum(['info', 'revoked', 'unreachable']),
  revokedAt: z.string().optional(),
  scopeSummary: z.string(),
  successorNote: z.string().optional(),
  knownRevocationHistory: z.array(z.string()),
  independentVerifyGuidance: z.string(),
});
export type BotPublicCardPreview = z.infer<typeof BotPublicCardPreviewSchema>;

export interface StopAndHandoverRequest {
  successorType: 'none' | 'human' | 'new_bot';
  successorName?: string;
  reason?: string;
}

/* ==================== V2.1: ENTERPRISE PROFILE, BOT CARDS, APPLICATIONS & TEMPLATES ==================== */

export const SELF_ASSERTED_ENTERPRISE_DISCLAIMER =
  '本页信息为企业自述，未经第三方机构核验，不代表第三方权威认证。';

export const RESERVED_BOT_MAILBOX_PREFIXES = [
  'admin',
  'postmaster',
  'abuse',
  'root',
  'mailer-daemon',
  'hostmaster',
  'webmaster',
  'security',
  'support',
  'noreply',
  'no-reply',
] as const;

export const BOT_MAILBOX_PREFIX_REGEX = /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/;

export const BotMailboxPrefixSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(
    BOT_MAILBOX_PREFIX_REGEX,
    '独立邮箱前缀须为 3-32 位小写字母、数字及 . _ - 组合，且首尾必须为字母或数字',
  )
  .refine((val) => !val.includes('..'), '独立邮箱前缀禁止包含连续点（..）')
  .refine(
    (val) => !(RESERVED_BOT_MAILBOX_PREFIXES as readonly string[]).includes(val),
    '该前缀属于系统保留邮局前缀，严禁用于 Bot 邮箱，请更换业务前缀',
  );

export const EnterpriseProfileSchema = z.object({
  orgName: z.string().trim().min(2).max(120),
  legalEntityName: z.string().trim().min(2).max(120),
  botSubdomain: z.string().trim().min(3).max(120),
  officialWebsite: z.string().trim().url(),
  independentVerifyPhone: z.string().trim().min(5).max(40),
  verifyPhoneSource: z.string().trim().min(2).max(160),
  publicStatement: z.string().trim().min(4).max(1000),
  defaultBotBoundaryNote: z.string().trim().min(4).max(600),
  publicDirectoryUrl: z.string().trim().min(1).max(260),
  selfAssertedDisclaimer: z
    .string()
    .refine(
      (val) => val.includes('企业自述，未经第三方机构核验'),
      '对外自述声明必须包含“企业自述，未经第三方机构核验”',
    ),
  cardDesign: BusinessCardCanvasSchema.optional(),
  updatedAt: z.string(),
});
export type EnterpriseProfile = z.infer<typeof EnterpriseProfileSchema>;

export const UpdateEnterpriseProfileInputSchema = z.object({
  orgName: z.string().trim().min(2, '企业名称至少 2 个字符').max(120),
  legalEntityName: z.string().trim().min(2, '法人主体全称至少 2 个字符').max(120),
  botSubdomain: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/,
      '请输入合法的企业邮箱域名（支持一级域名如 company.example 或独立子域）',
    )
    .optional(),
  officialWebsite: z.string().trim().url('请填写合法的企业官网地址（需含 https://）'),
  independentVerifyPhone: z.string().trim().min(5, '请填写独立核验总机电话').max(40),
  verifyPhoneSource: z.string().trim().min(2, '请注明独立核验电话来源').max(160),
  publicStatement: z.string().trim().min(4, '请填写企业对外公开简介与授权说明').max(1000),
  defaultBotBoundaryNote: z.string().trim().min(4, '请填写默认 Bot 权限边界声明').max(600),
  cardDesign: BusinessCardCanvasSchema.optional(),
});
export type UpdateEnterpriseProfileInput = z.infer<typeof UpdateEnterpriseProfileInputSchema>;

export const PublicEnterpriseBotEntrySchema = z
  .object({
    name: z.string(),
    role: z.string(),
    mailbox: z.string(),
    status: z.enum(['pending_approval', 'active', 'revoking', 'revoked']),
    e2Note: z.string(),
  })
  .strict();
export type PublicEnterpriseBotEntry = z.infer<typeof PublicEnterpriseBotEntrySchema>;

/** 最小披露企业公开自述页：严格拒绝内部邮箱、商业底价、邮件线程或任何凭据 */
export const PublicEnterpriseCardSchema = z
  .object({
    orgName: z.string(),
    legalEntityName: z.string(),
    botSubdomain: z.string(),
    officialWebsite: z.string(),
    independentVerifyPhone: z.string(),
    verifyPhoneSource: z.string(),
    publicStatement: z.string(),
    defaultBotBoundaryNote: z.string(),
    publicDirectoryUrl: z.string(),
    selfAssertedDisclaimer: z
      .string()
      .refine((val) => val.includes('企业自述，未经第三方机构核验')),
    bots: z.array(PublicEnterpriseBotEntrySchema),
  })
  .strict();
export type PublicEnterpriseCard = z.infer<typeof PublicEnterpriseCardSchema>;

export const BotBusinessCardSchema = z.object({
  displayName: z.string().trim().min(1).max(80),
  roleTitle: z.string().trim().min(1).max(100),
  orgName: z.string().trim().min(1).max(120),
  boundarySummary: z.string().trim().min(1).max(400),
  verifyPhone: z.string().trim().min(3).max(40),
  publicCardUrl: z.string().trim().min(1).max(260),
  signatureText: z.string().max(1200),
  autoAppendSignature: z.boolean(),
  cardDesign: BusinessCardCanvasSchema.optional(),
});
export type BotBusinessCard = z.infer<typeof BotBusinessCardSchema>;

export const UpdateBotBusinessCardInputSchema = z.object({
  displayName: z.string().trim().min(1, '电子名片展示名不能为空').max(80),
  roleTitle: z.string().trim().min(1, '岗位职责头衔不能为空').max(100),
  boundarySummary: z.string().trim().min(1, '授权边界摘要不能为空').max(400),
  verifyPhone: z.string().trim().min(3, '请填写独立核验总机电话').max(40),
  signatureText: z.string().trim().min(2, '签名档文案不能为空').max(1200),
  autoAppendSignature: z.boolean(),
  cardDesign: BusinessCardCanvasSchema.optional(),
});
export type UpdateBotBusinessCardInput = z.infer<typeof UpdateBotBusinessCardInputSchema>;

export const TorchlingBindingMetaSchema = z.object({
  status: z.enum(['unbound', 'token_issued', 'bound', 'revoked']),
  tokenHint: z
    .string()
    .refine(
      (val) => !val || val.includes('****'),
      '绑定凭证摘要必须脱敏掩码（如 tlb_****a9f2），严禁包含明文',
    )
    .optional(),
  issuedAt: z.string().optional(),
  expiresAt: z.string().optional(),
  revokedAt: z.string().optional(),
});
export type TorchlingBindingMeta = z.infer<typeof TorchlingBindingMetaSchema>;

export const NationalAicSlotsSchema = z.object({
  oidPrefix: z.literal('1.2.156.3088'),
  version: z.string().optional(),
  arspCode: z.string().optional(),
  requesterCode: z.string().optional(),
  ontologyCode: z.string().optional(),
  instanceCode: z.string().optional(),
  bindingState: z.enum(['unassigned', 'sandbox_only', 'official_bound']),
});
export type NationalAicSlots = z.infer<typeof NationalAicSlotsSchema>;

export const CreateBotApplicationInputSchema = z
  .object({
    name: z.string().trim().min(2, 'Bot 名称至少 2 个字符').max(60, 'Bot 名称最多 60 个字符'),
    role: z.string().trim().min(2, '岗位职责至少 2 个字符').max(80, '岗位职责最多 80 个字符'),
    mailboxPrefix: BotMailboxPrefixSchema,
    allowed: z
      .array(z.string().trim().min(1, '允许动作条目不可为空'))
      .min(1, '请至少填写 1 项允许执行的动作'),
    forbidden: z
      .array(z.string().trim().min(1, '禁止红线条目不可为空'))
      .min(1, '请至少填写 1 项明确禁止的红线'),
    signatureText: z.string().trim().max(1200).optional(),
    acpsSandboxCode: z
      .string()
      .trim()
      .max(128)
      .refine(
        (val) => !val || !val.includes('1.2.156.3088'),
        '申请阶段严禁自生成或提交 1.2.156.3088 正式国标编码，请获批后向官方 ARSP 申领或在沙箱区校验',
      )
      .optional(),
    /** V2.6：可选宿主 Bot ID（如炬灵 public.bots.id CUID），长度 1..128，空串视为 undefined */
    externalBotId: ExternalBotIdSchema,
  })
  .strict();
export type CreateBotApplicationInput = z.infer<typeof CreateBotApplicationInputSchema>;
export type ApplyBotIdentityRequest = CreateBotApplicationInput;

/** 审批通过并自动开箱返回结构（前端内核无关，使用 provisionedAccountId 隔离具体邮件内核实现） */
export const ApproveBotResultSchema = z.object({
  bot: BotIdentityRecordSchema,
  provisionedMailbox: z.string().min(3),
  provisionedAccountId: z.string().min(1),
  oneTimeBindingToken: z.string().min(8),
  bindingTokenExpiresAt: z.string().min(1),
  bindingTokenNote: z.string().min(1),
});
export type ApproveBotResult = z.infer<typeof ApproveBotResultSchema>;

export const MailTemplateCategorySchema = z.enum([
  'rfq',
  'clarification',
  'reschedule',
  'handover',
  'compliance_decline',
  'general',
]);
export type MailTemplateCategory = z.infer<typeof MailTemplateCategorySchema>;

export const MailTemplateSchema = z.object({
  id: z.string().min(1),
  name: z.string().trim().min(1).max(80),
  category: MailTemplateCategorySchema,
  subjectTemplate: z.string().trim().min(1).max(200),
  bodyTemplate: z.string().trim().min(1).max(4000),
  appendBotSignature: z.boolean(),
  visualDesign: VisualMailTemplateDesignSchema.optional(),
  updatedAt: z.string(),
  updatedBy: z.string(),
});
export type MailTemplate = z.infer<typeof MailTemplateSchema>;

export const UpsertMailTemplateInputSchema = z.object({
  id: z.string().trim().min(1).optional(),
  name: z.string().trim().min(1, '模板名称不能为空').max(80),
  category: MailTemplateCategorySchema,
  subjectTemplate: z.string().trim().min(1, '主题模板不能为空').max(200),
  bodyTemplate: z.string().trim().min(1, '正文模板不能为空').max(4000),
  appendBotSignature: z.boolean(),
  visualDesign: VisualMailTemplateDesignSchema.optional(),
});
export type UpsertMailTemplateInput = z.infer<typeof UpsertMailTemplateInputSchema>;

/* ==================== V2.2: AI STUDIO, X.509 CERT HANDSHAKE, INTERNAL FORWARD & CALENDAR DELEGATE ==================== */

export const AiEngineSourceSchema = z.enum(['llm', 'builtin_engine']);
export type AiEngineSource = z.infer<typeof AiEngineSourceSchema>;

export const GenerateMailTemplateRequestSchema = z.object({
  prompt: z.string().trim().min(2, '请用一句话描述需要的邮件模板风格或用途').max(500),
  category: MailTemplateCategorySchema.optional(),
  preferredPreset: VisualMailTemplatePresetSchema.optional(),
  brandTitle: z.string().trim().max(80).optional(),
  themeMode: z.enum(['light', 'dark']).optional(),
});
export type GenerateMailTemplateRequest = z.infer<typeof GenerateMailTemplateRequestSchema>;

export const GenerateMailTemplateResponseSchema = z.object({
  engineSource: AiEngineSourceSchema,
  name: z.string().min(1),
  category: MailTemplateCategorySchema,
  subjectTemplate: z.string().min(1),
  bodyTemplate: z.string().min(1),
  visualDesign: VisualMailTemplateDesignSchema,
  compiledHtml: z.string().min(1),
});
export type GenerateMailTemplateResponse = z.infer<typeof GenerateMailTemplateResponseSchema>;

export const GenerateBusinessCardsRequestSchema = z.object({
  prompt: z.string().trim().min(2, '请用一句话描述需要的名片风格或品牌气质').max(500),
  targetType: z.enum(['enterprise', 'bot']),
  orgName: z.string().trim().min(1).max(120),
  displayName: z.string().trim().min(1).max(80),
  roleTitle: z.string().trim().min(1).max(100),
  mailbox: z.string().trim().max(160).optional(),
  verifyPhone: z.string().trim().min(3).max(40),
  website: SafeVisualLinkUrlSchema.optional(),
  boundarySummary: z.string().trim().max(300).optional(),
  logoUrl: SafeVisualImageUrlSchema.optional(),
});
export type GenerateBusinessCardsRequest = z.infer<typeof GenerateBusinessCardsRequestSchema>;

export const BusinessCardCandidateSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  styleTag: z.string().min(1),
  canvas: BusinessCardCanvasSchema,
});
export type BusinessCardCandidate = z.infer<typeof BusinessCardCandidateSchema>;

export const GenerateBusinessCardsResponseSchema = z.object({
  engineSource: AiEngineSourceSchema,
  candidates: z.array(BusinessCardCandidateSchema).length(3),
});
export type GenerateBusinessCardsResponse = z.infer<typeof GenerateBusinessCardsResponseSchema>;

/** Public X.509 / SSL certificate metadata (.strict() physically blocks any private key field) */
export const BotCertificatePublicInfoSchema = z
  .object({
    certId: z.string().min(1),
    botId: z.string().min(1),
    serialNumber: z.string().min(1),
    algorithm: z.string().min(1),
    subjectDn: z.string().min(1),
    publicKeyPem: z.string().min(1),
    certificatePem: z.string().min(1),
    sha256Fingerprint: z.string().min(16),
    notBefore: z.string().min(1),
    notAfter: z.string().min(1),
    status: z.enum(['active', 'revoked']),
    revokedAt: z.string().optional(),
  })
  .strict();
export type BotCertificatePublicInfo = z.infer<typeof BotCertificatePublicInfoSchema>;

export const BotCertificateHandshakeResultSchema = z.object({
  verified: z.boolean(),
  certId: z.string().min(1),
  botId: z.string().min(1),
  algorithm: z.string().min(1),
  sha256Fingerprint: z.string().min(16),
  serialNumber: z.string().min(1),
  challenge: z.string().min(16),
  signatureBase64: z.string().min(1),
  verifiedAt: z.string().min(1),
});
export type BotCertificateHandshakeResult = z.infer<typeof BotCertificateHandshakeResultSchema>;

export const InternalForwardToBotRequestSchema = z
  .object({
    sourceThreadId: z.string().trim().min(1, '请选择源邮件会话'),
    targetBotId: z.string().trim().min(1, '请选择目标本企业内部 Bot'),
    internalNote: z.string().max(2000).default(''),
    hopCount: z.number().int().min(0).max(10).optional(),
    visitedBotIds: z.array(z.string()).max(20).optional(),
    /** Explicitly rejected if caller attempts to smuggle any external recipient */
    externalRecipients: z.array(z.string()).optional(),
  })
  .strict();
export type InternalForwardToBotRequest = z.infer<typeof InternalForwardToBotRequestSchema>;

export const InternalForwardToBotResultSchema = z.object({
  thread: MailThreadSchema,
  hopCount: z.number().int().positive().max(3),
  maxHops: z.literal(3),
  visitedBotIds: z.array(z.string()),
  externalRecipientsIsolated: z.literal(true),
  message: z.string(),
});
export type InternalForwardToBotResult = z.infer<typeof InternalForwardToBotResultSchema>;

export const CalendarDelegationSchema = z.object({
  principalId: z.string(),
  delegateBotId: z.string().nullable(),
  delegateBotName: z.string().nullable().optional(),
  delegateBotMailbox: z.string().nullable().optional(),
  updatedAt: z.string(),
});
export type CalendarDelegation = z.infer<typeof CalendarDelegationSchema>;

/* ==================== V2.9: PER-BOT MCP GATEWAY CREDENTIALS ==================== */

export const BotMcpGatewayCredentialMetaSchema = z
  .object({
    credentialId: z.string().min(1),
    tokenHint: z
      .string()
      .refine(
        (val) => val.includes('****'),
        'MCP 网关凭据摘要必须脱敏掩码（如 tlbot_****a9f2），严禁包含明文',
      ),
    label: z.string().min(1),
    fencingEpoch: z.number().int().positive(),
    status: z.enum(['active', 'revoked']),
    issuedAt: z.string().min(1),
    expiresAt: z.string().optional(),
    lastUsedAt: z.string().optional(),
    revokedAt: z.string().optional(),
  })
  .strict();
export type BotMcpGatewayCredentialMeta = z.infer<typeof BotMcpGatewayCredentialMetaSchema>;

export const IssueBotGatewayTokenResultSchema = z
  .object({
    credentialId: z.string().min(1),
    botId: z.string().min(1),
    botName: z.string().min(1),
    mailbox: z.string().min(3),
    fencingEpoch: z.number().int().positive(),
    /** One-time plaintext credential (tlbot_...); NEVER persisted in DB */
    gatewayToken: z.string().min(16),
    tokenHint: z
      .string()
      .refine(
        (val) => val.includes('****'),
        'MCP 网关凭据摘要必须脱敏掩码（如 tlbot_****a9f2）',
      ),
    label: z.string().min(1),
    issuedAt: z.string().min(1),
    expiresAt: z.string().optional(),
    revokedPreviousCount: z.number().int().nonnegative(),
    note: z.string().min(1),
  })
  .strict();
export type IssueBotGatewayTokenResult = z.infer<typeof IssueBotGatewayTokenResultSchema>;

export const RevokeBotGatewayTokensResultSchema = z
  .object({
    botId: z.string().min(1),
    revokedCount: z.number().int().nonnegative(),
    revokedAt: z.string().min(1),
    message: z.string().min(1),
  })
  .strict();
export type RevokeBotGatewayTokensResult = z.infer<typeof RevokeBotGatewayTokensResultSchema>;

export function buildDefaultBotSignature(params: {
  displayName: string;
  roleTitle: string;
  orgName: string;
  mailbox: string;
  verifyPhone: string;
  boundarySummary: string;
  publicCardUrl?: string;
}): string {
  const lines = [
    '--',
    `${params.displayName} | ${params.roleTitle}`,
    `${params.orgName} · 独立 Bot 邮箱：${params.mailbox}`,
    `授权边界：${params.boundarySummary}`,
    `独立核验总机：${params.verifyPhone}（企业自述，未经第三方机构核验）`,
  ];
  if (params.publicCardUrl) {
    lines.push(`企业公开自述目录：${params.publicCardUrl}`);
  }
  return lines.join('\n');
}

/* ==================== V2.16: BATCH RFC 5545/6047 ICS INVITATIONS & RSVP ==================== */

export const CalendarInvitationMethodSchema = z.enum(['REQUEST', 'CANCEL']);
export type CalendarInvitationMethod = z.infer<typeof CalendarInvitationMethodSchema>;

export const CalendarInvitationStatusSchema = z.enum([
  'preview',
  'sent',
  'partial_failed',
  'cancelled',
  'failed',
]);
export type CalendarInvitationStatus = z.infer<typeof CalendarInvitationStatusSchema>;

export const CalendarInvitationDeliveryStatusSchema = z.enum([
  'pending',
  'sent',
  'failed',
  'skipped',
]);
export type CalendarInvitationDeliveryStatus = z.infer<
  typeof CalendarInvitationDeliveryStatusSchema
>;

export const CalendarInvitationPartstatSchema = z.enum([
  'NEEDS-ACTION',
  'ACCEPTED',
  'DECLINED',
  'TENTATIVE',
]);
export type CalendarInvitationPartstat = z.infer<typeof CalendarInvitationPartstatSchema>;

export const CalendarInvitationAttendeeRoleSchema = z.enum([
  'REQ-PARTICIPANT',
  'OPT-PARTICIPANT',
  'NON-PARTICIPANT',
  'CHAIR',
]);
export type CalendarInvitationAttendeeRole = z.infer<typeof CalendarInvitationAttendeeRoleSchema>;

export const CalendarInvitationAttendeeVisibilitySchema = z.enum(['isolated', 'shared']);
export type CalendarInvitationAttendeeVisibility = z.infer<
  typeof CalendarInvitationAttendeeVisibilitySchema
>;

export const CalendarInvitationAttendeeInputSchema = z.object({
  email: z.string().trim().min(3).max(254),
  name: z.string().max(120).optional(),
  role: CalendarInvitationAttendeeRoleSchema.optional(),
});
export type CalendarInvitationAttendeeInput = z.infer<typeof CalendarInvitationAttendeeInputSchema>;

export const CalendarInvitationPreviewRequestSchema = z.object({
  icalUid: z.string().trim().min(1).max(255).optional(),
  sequence: z.number().int().min(0).optional(),
  method: CalendarInvitationMethodSchema,
  title: z.string().min(1).max(200),
  description: z.string().max(4000).optional(),
  location: z.string().max(300).optional(),
  startIso: z.string().min(1).max(64),
  endIso: z.string().min(1).max(64),
  tzid: z.string().trim().min(1).max(100),
  rrule: z.string().trim().min(1).max(500).nullable().optional(),
  recurrenceId: z.string().trim().min(1).max(64).nullable().optional(),
  organizerEmail: z.string().trim().min(3).max(254).optional(),
  organizerName: z.string().max(120).optional(),
  attendees: z.array(CalendarInvitationAttendeeInputSchema).min(1).max(50),
  attendeeVisibility: CalendarInvitationAttendeeVisibilitySchema.optional(),
  approvalRef: z.string().trim().max(160).nullable().optional(),
});
export type CalendarInvitationPreviewRequest = z.infer<
  typeof CalendarInvitationPreviewRequestSchema
>;

export const CalendarInvitationPreviewAttendeeSchema = z.object({
  email: z.string(),
  name: z.string(),
  role: CalendarInvitationAttendeeRoleSchema,
  isExternal: z.boolean(),
});
export type CalendarInvitationPreviewAttendee = z.infer<
  typeof CalendarInvitationPreviewAttendeeSchema
>;

export const CalendarInvitationPreviewResponseSchema = z.object({
  icalUid: z.string(),
  sequence: z.number().int().min(0),
  method: CalendarInvitationMethodSchema,
  title: z.string(),
  description: z.string(),
  location: z.string(),
  startIso: z.string(),
  endIso: z.string(),
  tzid: z.string(),
  rrule: z.string().nullable().optional(),
  recurrenceId: z.string().nullable().optional(),
  organizerEmail: z.string(),
  organizerName: z.string(),
  attendeeVisibility: CalendarInvitationAttendeeVisibilitySchema,
  approvalRef: z.string().nullable().optional(),
  attendees: z.array(CalendarInvitationPreviewAttendeeSchema),
  internalAttendeeCount: z.number().int().min(0),
  externalAttendeeCount: z.number().int().min(0),
  previewSummary: z.string(),
  icsPreview: z.string(),
  previewDigest: z.string().length(64),
});
export type CalendarInvitationPreviewResponse = z.infer<
  typeof CalendarInvitationPreviewResponseSchema
>;

export const CalendarInvitationConfirmRequestSchema =
  CalendarInvitationPreviewRequestSchema.extend({
    icalUid: z.string().trim().min(1).max(255),
    sequence: z.number().int().min(0),
    previewDigest: z.string().trim().length(64),
  });
export type CalendarInvitationConfirmRequest = z.infer<
  typeof CalendarInvitationConfirmRequestSchema
>;

export const CalendarInvitationAttendeeRecordSchema = z.object({
  email: z.string(),
  name: z.string(),
  role: CalendarInvitationAttendeeRoleSchema,
  isExternal: z.boolean(),
  deliveryStatus: CalendarInvitationDeliveryStatusSchema,
  deliveryError: z.string().nullable().optional(),
  rfcMessageId: z.string().nullable().optional(),
  partstat: CalendarInvitationPartstatSchema,
  replySequence: z.number().int(),
  replyComment: z.string().nullable().optional(),
  repliedAt: z.string().nullable().optional(),
  replyMessageId: z.string().nullable().optional(),
  updatedAt: z.string(),
});
export type CalendarInvitationAttendeeRecord = z.infer<
  typeof CalendarInvitationAttendeeRecordSchema
>;

export const CalendarInvitationRecordSchema = z.object({
  invitationId: z.string(),
  deliveryId: z.string(),
  icalUid: z.string(),
  sequence: z.number().int().min(0),
  method: CalendarInvitationMethodSchema,
  status: CalendarInvitationStatusSchema,
  title: z.string(),
  description: z.string(),
  location: z.string(),
  startIso: z.string(),
  endIso: z.string(),
  tzid: z.string(),
  rrule: z.string().nullable().optional(),
  recurrenceId: z.string().nullable().optional(),
  organizerEmail: z.string(),
  organizerName: z.string(),
  previewDigest: z.string(),
  approvalRef: z.string().nullable().optional(),
  createdAt: z.string(),
  updatedAt: z.string(),
  attendees: z.array(CalendarInvitationAttendeeRecordSchema),
});
export type CalendarInvitationRecord = z.infer<typeof CalendarInvitationRecordSchema>;

/* ==================== V2.15 + V2.16: TORCHLING MOUNT 2.7.0 HOST BRIDGE CONTRACTS ==================== */

export interface TorchlingHostCapabilities {
  protocolVersion?: 1;
  toTask?: boolean;
  toSchedule?: boolean;
  saveAttachment?: boolean;
  pickMail?: boolean;
  openDraft?: boolean;
  focusThread?: boolean;
  calendarInvite?: boolean;
}

export type TorchlingHostActionType =
  | 'mail.ready'
  | 'mail.sessionInvalid'
  | 'mail.toTask'
  | 'mail.toSchedule'
  | 'mail.saveAttachment'
  | 'mail.referenceSelected'
  | 'mail.draftSaved'
  | 'mail.inviteStatus';

/**
 * Versioned host action envelope emitted from TorchLink Mount to the Torchling host.
 * HARD REDLINE: NEVER put JWTs, Cookies, full HTML bodies, or raw file bytes into this envelope.
 */
export interface TorchlingHostActionRequest {
  v: 1;
  type: TorchlingHostActionType;
  requestId: string;
  nonce: string;
  issuedAt: string;
  mailboxId?: string;
  threadId?: string;
  messageId?: string;
  revision?: string;
  payload?: Record<string, unknown>;
}

export interface TorchlingHostActionResult {
  v: 1;
  type: 'host.action.result';
  requestId: string;
  status: 'preview' | 'created' | 'cancelled' | 'denied' | 'conflict' | 'pending';
  resourceRef?: string;
  errorCode?: string;
  message?: string;
}

export interface TorchlingOpenDraftPreset {
  id?: string;
  mode?: 'new' | 'reply' | 'forward';
  threadId?: string;
  senderMode?: 'human' | 'bot';
  to?: string[];
  cc?: string[];
  subject?: string;
  body?: string;
}

export interface TorchlingPickMailOptions {
  requestId?: string;
  query?: string;
  title?: string;
}

export interface TorchlingMountHandle {
  openDraft(preset?: TorchlingOpenDraftPreset): void;
  pickMail(options?: TorchlingPickMailOptions): Promise<TorchlingHostActionResult>;
  focusThread(threadId: string, messageId?: string): void;
  refresh(): Promise<void>;
}
