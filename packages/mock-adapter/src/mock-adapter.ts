import {
  ApproveBotResultSchema,
  BindNationalAicRequestSchema,
  BotCertificateHandshakeResultSchema,
  BotCertificatePublicInfoSchema,
  buildBusinessCardCanvasPreset,
  buildDefaultBotSignature,
  CalendarDelegationSchema,
  CalendarInvitationConfirmRequestSchema,
  CalendarInvitationPreviewRequestSchema,
  CalendarInvitationPreviewResponseSchema,
  CalendarInvitationRecordSchema,
  compileVisualMailTemplateToHtml,
  compileVisualMailTemplateToText,
  computeDeterministicDigest,
  CreateBotApplicationInputSchema,
  createVisualPresetById,
  EnterpriseProfileSchema,
  GenerateBusinessCardsResponseSchema,
  GenerateMailTemplateResponseSchema,
  IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
  InternalForwardToBotRequestSchema,
  InternalForwardToBotResultSchema,
  IssueBotGatewayTokenResultSchema,
  isPrivateFreeBusyBlock,
  MailTemplateSchema,
  normalizeExternalBotId,
  PublicEnterpriseCardSchema,
  SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
  SendMailActionPayloadSchema,
  UpdateBotBusinessCardInputSchema,
  UpdateEnterpriseProfileInputSchema,
  UpsertMailTemplateInputSchema,
  validateAcpsSandboxIdentifier,
  validateSingleAttendeeEmail,
  type ApprovalBindingSnapshot,
  type ApproveBotResult,
  type BindNationalAicRequest,
  type BotCertificateHandshakeResult,
  type BotCertificatePublicInfo,
  type BotIdentityRecord,
  type BotPublicCardPreview,
  type CalendarDelegation,
  type CalendarInvitationConfirmRequest,
  type CalendarInvitationPreviewRequest,
  type CalendarInvitationPreviewResponse,
  type CalendarInvitationRecord,
  type CalendarProposalRequest,
  type CalendarProposalResult,
  type CalendarRangeData,
  type ComposeDraft,
  type ContactGroup,
  type ContactRecord,
  type ControlPlaneHealth,
  type CreateBotApplicationInput,
  type CreateBotRequest,
  type DataAdapter,
  type EnterpriseProfile,
  type ExternalAvailabilityPreview,
  type ExternalAvailabilitySlot,
  type ExternalPreviewQuery,
  type GenerateBusinessCardsRequest,
  type GenerateBusinessCardsResponse,
  type GenerateMailTemplateRequest,
  type GenerateMailTemplateResponse,
  type HandoverRecord,
  type InternalForwardToBotRequest,
  type InternalForwardToBotResult,
  type IssueBotGatewayTokenResult,
  type IsolatedVendorPreview,
  type ListBotsQuery,
  type ListMailThreadsQuery,
  type MailAttachment,
  type MailboxSyncHealth,
  type MailMessageRef,
  type MailTemplate,
  type MailThread,
  type ManualReconcileRequest,
  type ManualReconcileResult,
  type MockScenarioController,
  type MockScenarioId,
  type MockScenarioMeta,
  type PendingSendAction,
  type PreSendApprovalFreeze,
  type PreSendCheckRequest,
  type PreSendCheckResult,
  type PrivateCalendarAuthState,
  type PublicEnterpriseCard,
  type RevocationChannelItem,
  type SendMailActionPayload,
  type SendMailActionResult,
  type SessionUser,
  type StopAndHandoverRequest,
  type UpdateBotBusinessCardInput,
  type UpdateEnterpriseProfileInput,
  type UpdateMailThreadPatch,
  type UpsertMailTemplateInput,
  type WorkCalendarEvent,
} from '@torchlink/core-sdk';
import {
  buildSixStandardRevocationChannels,
  createScenarioSnapshot,
  MOCK_SCENARIOS,
  type MockStoreSnapshot,
} from './scenarios';

const HIGH_RISK_HOLD_REGEX = /(留货|排产|先留两台|锁货|确认下单|正式下单|同意留货)/;

function clone<T>(value: T): T {
  return structuredClone(value);
}

function extractDomain(email: string): string {
  const parts = email.trim().toLowerCase().split('@');
  return parts[1] || '';
}

function formatDayLabel(dateStr: string): string {
  const map: Record<string, string> = {
    '2026-12-14': '周一 12-14',
    '2026-12-15': '周二 12-15',
    '2026-12-16': '周三 12-16',
    '2026-12-17': '周四 12-17',
    '2026-12-18': '周五 12-18',
    '2026-12-21': '周一 12-21',
    '2026-12-22': '周二 12-22',
    '2026-12-23': '周三 12-23',
    '2026-12-24': '周四 12-24',
    '2026-12-25': '周五 12-25',
    '2026-12-28': '周一 12-28',
    '2026-12-29': '周二 12-29',
    '2026-12-30': '周三 12-30',
    '2026-12-31': '周四 12-31',
    '2027-01-01': '周五 01-01',
  };
  return map[dateStr] || dateStr;
}

function addDaysIso(isoDate: string, days: number): string {
  const d = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return isoDate;
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function timeToMinutes(hhmm: string): number {
  const [h, m] = hhmm.split(':').map((n) => Number.parseInt(n, 10));
  return (Number.isNaN(h) ? 0 : h) * 60 + (Number.isNaN(m) ? 0 : m);
}

interface FrozenApprovalRecord {
  freeze: PreSendApprovalFreeze;
  draftId?: string;
  threadId?: string;
  recipientEmail: string;
  vendorName: string;
  subject: string;
  body: string;
  attachments: MailAttachment[];
  senderMode: 'human' | 'bot';
  botId?: string;
  consumed: boolean;
  voided: boolean;
}

export class MockDataAdapter implements DataAdapter, MockScenarioController {
  readonly mode = 'mock' as const;
  private scenarioId: MockScenarioId;
  private store: MockStoreSnapshot;
  private idempotencyRegistry = new Map<string, PendingSendAction[]>();
  private frozenApprovals = new Map<string, FrozenApprovalRecord>();
  private simulateNextSendUnknown = false;
  private simulateE2Unreachable = false;
  private calendarDelegateBotId: string | null = null;
  private calendarDelegateUpdatedAt = new Date().toISOString();
  private calendarInvitations = new Map<string, CalendarInvitationRecord>();
  private calendarInvitationIdempotency = new Map<string, CalendarInvitationRecord>();

  constructor(initialScenario: MockScenarioId = 'normal_daily') {
    this.scenarioId = initialScenario;
    this.store = createScenarioSnapshot(initialScenario);
    this.seedScenarioApprovals();
  }

  private seedScenarioApprovals(): void {
    this.frozenApprovals.clear();
    if (this.scenarioId === 'high_risk_unknown_send') {
      const snapshot: ApprovalBindingSnapshot = {
        mailboxAddress: this.store.session.mailboxAddress,
        senderMode: 'human',
        botId: null,
        fencingEpoch: this.store.session.active_bot_epoch,
        recipientEmail: 'quote@beichen.example',
        cc: [],
        subject: 'Re: 500 kW 储能变流器询价补充参数',
        bodyDigest: computeDeterministicDigest('补充参数说明'),
        attachmentsDigest: computeDeterministicDigest([]),
        quotedDigest: computeDeterministicDigest(''),
        isolatedThreadScope: 'thread:m3',
      };
      const digest = computeDeterministicDigest(snapshot);
      this.frozenApprovals.set('act_unknown_bc_01', {
        freeze: {
          actionId: 'act_unknown_bc_01',
          approvalId: 'apr_bc_unknown_01',
          bindingDigest: digest,
          fencingEpoch: this.store.session.active_bot_epoch,
          expiresAt: '2026-12-18T17:15:00+08:00',
          recipientEmail: 'quote@beichen.example',
          bindingSnapshot: snapshot,
        },
        threadId: 'm3',
        recipientEmail: 'quote@beichen.example',
        vendorName: '北辰能源 · 报价邮箱',
        subject: 'Re: 500 kW 储能变流器询价补充参数',
        body: '补充参数说明',
        attachments: [],
        senderMode: 'human',
        consumed: true,
        voided: false,
      });
    }
  }

  private assertControlPlaneOnline(): void {
    if (this.store.controlPlaneHealth.status === 'offline') {
      throw new Error('控制面已断联（fail-closed）：已暂停一切外发、停用与变更操作，请使用服务商后台逃生卡核查');
    }
  }

  getAvailableScenarios(): MockScenarioMeta[] {
    return MOCK_SCENARIOS;
  }

  getCurrentScenario(): MockScenarioId {
    return this.scenarioId;
  }

  setScenario(scenarioId: MockScenarioId): void {
    this.scenarioId = scenarioId;
    this.store = createScenarioSnapshot(scenarioId);
    this.idempotencyRegistry.clear();
    this.simulateNextSendUnknown = false;
    this.simulateE2Unreachable = false;
    this.seedScenarioApprovals();
  }

  setControlPlaneOffline(offline: boolean): void {
    this.store.controlPlaneHealth = {
      ...this.store.controlPlaneHealth,
      status: offline ? 'offline' : 'healthy',
      offlineMessage: offline ? '连接已中断 · 界面离线不代表 Bot 已停发' : undefined,
      latencyMs: offline ? undefined : 40,
    };
  }

  setSimulateNextSendUnknown(enabled: boolean): void {
    this.simulateNextSendUnknown = enabled;
  }

  getSimulateNextSendUnknown(): boolean {
    return this.simulateNextSendUnknown;
  }

  setSimulateE2Unreachable(enabled: boolean): void {
    this.simulateE2Unreachable = enabled;
  }

  getSimulateE2Unreachable(): boolean {
    return this.simulateE2Unreachable;
  }

  async getSessionMe(): Promise<SessionUser> {
    return clone(this.store.session);
  }

  async getControlPlaneHealth(signal?: AbortSignal): Promise<ControlPlaneHealth> {
    if (signal?.aborted) {
      throw new DOMException('Aborted', 'AbortError');
    }
    return clone(this.store.controlPlaneHealth);
  }

  async getMailboxSyncHealth(_mailboxId: string): Promise<MailboxSyncHealth> {
    return clone(this.store.syncHealth);
  }

  async listMailThreads(query?: ListMailThreadsQuery): Promise<MailThread[]> {
    const q = (query?.search || '').trim().toLowerCase();
    const folder = query?.folder;

    const filtered = this.store.threads.filter((thread) => {
      if (query?.confirmedEmailsOnly && query.confirmedEmailsOnly.length > 0) {
        const confirmedSet = new Set(query.confirmedEmailsOnly.map((e) => e.toLowerCase()));
        const matchesParticipant = thread.participants.some((p) =>
          confirmedSet.has(p.toLowerCase()),
        );
        if (!matchesParticipant) return false;
      } else if (query?.contactEmail) {
        const target = query.contactEmail.toLowerCase();
        if (!thread.participants.some((p) => p.toLowerCase() === target)) return false;
      }

      if (q) {
        const searchable = [
          thread.fromName,
          thread.fromEmail,
          thread.subject,
          thread.snippet,
          thread.botName || '',
          ...thread.labels.map((l) => l.name),
          ...thread.messages.map((m) => `${m.senderDisplay} ${m.bodyText}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!searchable.includes(q)) return false;
      }

      if (!folder || folder === 'inbox') {
        if (!folder) return true;
        return thread.folder === 'inbox';
      }
      if (folder === 'pending') return thread.pending;
      if (folder === 'starred') return thread.starred;
      if (folder === 'sent') return thread.folder === 'sent';
      if (folder === 'drafts') return thread.folder === 'drafts';
      if (folder === 'archived') return thread.folder === 'archived';
      if (folder.startsWith('tag-')) {
        return thread.labels.some((l) => l.id === folder);
      }
      return true;
    });

    return clone(filtered);
  }

  async getMailThread(
    threadId: string,
    _options?: { signal?: AbortSignal },
  ): Promise<MailThread | null> {
    const found = this.store.threads.find((t) => t.id === threadId);
    return found ? clone(found) : null;
  }

  async getMailMessageRef(
    threadId: string,
    messageId: string,
    options?: { ifNoneMatch?: string },
  ): Promise<
    | { notModified: true; etag?: string }
    | { notModified: false; messageRef: MailMessageRef; etag?: string }
    | null
  > {
    const thread = this.store.threads.find((t) => t.id === threadId);
    if (!thread) return null;
    const message = thread.messages.find((m) => m.id === messageId);
    if (!message) return null;
    const updatedAt = thread.updatedAt ?? message.sentAtIso ?? '1970-01-01T00:00:00.000Z';
    const revision = computeDeterministicDigest({
      threadId: thread.id,
      messageId: message.id,
      updatedAt,
      subject: thread.subject,
      bodyText: message.bodyText,
    }).slice(0, 16);
    const etag = `W/"${revision}"`;
    if (
      options?.ifNoneMatch &&
      options.ifNoneMatch.replace(/^W\//i, '').trim() === etag.replace(/^W\//i, '').trim()
    ) {
      return { notModified: true, etag };
    }
    const snippetSource = (message.bodyText || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    const snippet = snippetSource.length <= 280 ? snippetSource : `${snippetSource.slice(0, 279)}…`;
    const messageRef: MailMessageRef = {
      threadId: thread.id,
      messageId: message.id,
      rfcMessageId: message.rfcMessageId ?? null,
      subject: thread.subject,
      senderDisplay: message.senderDisplay,
      senderEmail: message.senderEmail,
      sentAtIso: message.sentAtIso,
      snippet,
      trustLevel: thread.verificationLevel,
      isInternal: Boolean(thread.internalForwardMeta?.isInternalOnly),
      attachmentsMeta: message.attachments.map((att) => ({
        id: att.id,
        name: att.name,
        contentType: att.contentType,
        sizeLabel: att.sizeLabel,
        ...(typeof att.sizeBytes === 'number' ? { sizeBytes: att.sizeBytes } : {}),
        sha256: att.sha256,
        downloadable: Boolean(att.blobId && att.source !== 'sample'),
      })),
      updatedAt,
      revision,
      etag,
    };
    return { notModified: false, messageRef, etag };
  }

  getMailAttachmentContentUrl(threadId: string, messageId: string, attachmentId: string): string {
    return `/api/v1/mail/threads/${encodeURIComponent(threadId)}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}/content`;
  }

  async updateMailThreads(
    threadIds: string[],
    patch: UpdateMailThreadPatch,
  ): Promise<MailThread[]> {
    this.assertControlPlaneOnline();
    const idSet = new Set(threadIds);
    const updated: MailThread[] = [];
    for (const thread of this.store.threads) {
      if (!idSet.has(thread.id)) continue;
      if (typeof patch.unread === 'boolean') thread.unread = patch.unread;
      if (typeof patch.starred === 'boolean') thread.starred = patch.starred;
      if (patch.folder) thread.folder = patch.folder;
      if (patch.addLabel && !thread.labels.some((l) => l.id === patch.addLabel!.id)) {
        thread.labels.push(patch.addLabel);
      }
      updated.push(clone(thread));
    }
    return updated;
  }

  async listDrafts(): Promise<ComposeDraft[]> {
    return clone(this.store.drafts);
  }

  async saveDraft(draft: Omit<ComposeDraft, 'updatedAt'>): Promise<ComposeDraft> {
    const saved: ComposeDraft = {
      ...clone(draft),
      updatedAt: '刚刚保存',
    };
    const idx = this.store.drafts.findIndex((d) => d.id === saved.id);
    if (idx >= 0) {
      this.store.drafts[idx] = saved;
    } else {
      this.store.drafts.unshift(saved);
    }
    return clone(saved);
  }

  async deleteDraft(draftId: string): Promise<void> {
    this.store.drafts = this.store.drafts.filter((d) => d.id !== draftId);
  }

  async takeoverMailThread(threadId: string, _reason?: string): Promise<MailThread> {
    this.assertControlPlaneOnline();
    const thread = this.store.threads.find((t) => t.id === threadId);
    if (!thread) {
      throw new Error('未找到对应的邮件会话');
    }
    thread.humanTakenOver = true;
    thread.botHandling = false;
    thread.botQueuedAutoReplies = 0;
    thread.takenOverBy = this.store.session.name;
    thread.takenOverAt = '刚刚';
    if (thread.botDraftReady) {
      thread.botDraftReady.approvedToSend = false;
    }
    return clone(thread);
  }

  private lookupVendorName(email: string): string {
    const lower = email.toLowerCase();
    const contact = this.store.contacts.find((c) =>
      c.identifiers.some((id) => id.email.toLowerCase() === lower),
    );
    return contact ? contact.name : email;
  }

  private findBot(botId?: string): BotIdentityRecord | undefined {
    const target = botId?.trim();
    if (!target) return undefined;
    return (
      this.store.bots.find((b) => b.id === target) ??
      this.store.bots.find((b) => b.internalId === target) ??
      this.store.bots.find((b) => b.externalBotId === target)
    );
  }

  /**
   * 预审并冻结 11 项审批绑定快照（P0-5）
   */
  async preSendCheck(
    request: PreSendCheckRequest,
    _options?: { signal?: AbortSignal },
  ): Promise<PreSendCheckResult> {
    const recipients = request.recipients
      .map((r) => r.trim())
      .filter((r) => r.length > 0);

    if (this.store.controlPlaneHealth.status === 'offline') {
      return {
        canSendImmediately: false,
        isCrossVendorRfq: false,
        isolatedPreviews: [],
        blockedReason: '控制面连接已中断，离线状态下禁止执行发信审批与外发',
      };
    }

    if (request.senderMode === 'bot') {
      const bot = this.findBot(request.botId);
      if (!bot) {
        return {
          canSendImmediately: false,
          isCrossVendorRfq: false,
          isolatedPreviews: [],
          botNotApprovedError: '请选择已获批准的运行中 Bot 身份',
          blockedReason: '所选 Bot 身份无效',
        };
      }
      if (bot.status !== 'active') {
        const reason =
          bot.status === 'pending_approval'
            ? `「${bot.name}」当前处于待批准状态，批准前不可代发邮件`
            : `「${bot.name}」已停用，不可再代发邮件`;
        return {
          canSendImmediately: false,
          isCrossVendorRfq: false,
          isolatedPreviews: [],
          botNotApprovedError: reason,
          blockedReason: reason,
        };
      }
    }

    const distinctDomains = new Set(recipients.map(extractDomain).filter(Boolean));
    const isCrossVendorRfq =
      recipients.length >= 2 &&
      (distinctDomains.size >= 2 || /询价|报价|RFQ/i.test(`${request.subject} ${request.body}`));

    const combinedText = [
      request.subject,
      request.body,
      ...Object.values(request.perVendorOverrides || {}).map(
        (v) => `${v.subject ?? ''} ${v.body ?? ''}`,
      ),
    ].join('\n');
    const riskMatch = combinedText.match(HIGH_RISK_HOLD_REGEX);

    const isolatedPreviews: IsolatedVendorPreview[] = recipients.map((email, idx) => {
      const override = request.perVendorOverrides?.[email];
      const subj = override?.subject !== undefined ? override.subject : request.subject;
      const body = override?.body !== undefined ? override.body : request.body;
      const attachments =
        override?.attachments !== undefined ? override.attachments : request.attachments;
      const vendorName = this.lookupVendorName(email);
      const localRisk = `${subj}\n${body}`.match(HIGH_RISK_HOLD_REGEX);

      const snapshot: ApprovalBindingSnapshot = {
        mailboxAddress: this.store.session.mailboxAddress,
        senderMode: request.senderMode,
        botId: request.senderMode === 'bot' ? request.botId ?? null : null,
        fencingEpoch: this.store.session.active_bot_epoch,
        recipientEmail: email,
        cc: request.cc ? [...request.cc] : [],
        subject: subj || '(无主题)',
        bodyDigest: computeDeterministicDigest(body),
        attachmentsDigest: computeDeterministicDigest(
          attachments.map((a) => ({ name: a.name, sha256: a.sha256 })),
        ),
        quotedDigest: computeDeterministicDigest(request.quotedText ?? ''),
        isolatedThreadScope: isCrossVendorRfq
          ? `isolated_rfq:${email}`
          : request.threadId
            ? `thread:${request.threadId}`
            : `new:${email}`,
      };
      const bindingDigest = computeDeterministicDigest(snapshot);
      const actionId = `act_${Date.now()}_${idx}_${Math.random().toString(36).slice(2, 6)}`;
      const approvalId = `apr_${Date.now()}_${idx}_${Math.random().toString(36).slice(2, 6)}`;

      const approvalFreeze: PreSendApprovalFreeze | undefined =
        !riskMatch && !localRisk
          ? {
              actionId,
              approvalId,
              bindingDigest,
              fencingEpoch: this.store.session.active_bot_epoch,
              expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
              recipientEmail: email,
              bindingSnapshot: snapshot,
            }
          : undefined;

      if (approvalFreeze) {
        this.frozenApprovals.set(actionId, {
          freeze: approvalFreeze,
          draftId: request.draftId,
          threadId: request.threadId,
          recipientEmail: email,
          vendorName,
          subject: subj || '(无主题)',
          body,
          attachments: clone(attachments),
          senderMode: request.senderMode,
          botId: request.senderMode === 'bot' ? request.botId : undefined,
          consumed: false,
          voided: false,
        });
      }

      return {
        recipientEmail: email,
        vendorName,
        subject: subj,
        body,
        quotedText: request.quotedText,
        attachments: clone(attachments),
        isolatedThreadTitle: `${vendorName} · 独立会话`,
        highRiskMatch: localRisk
          ? {
              phrase: localRisk[0],
              reason: '疑似留货或排产承诺，需负责人与法务双控确认',
            }
          : undefined,
        systemChecked: !localRisk && !riskMatch,
        approvalFreeze,
      };
    });

    if (riskMatch) {
      const phrase = riskMatch[0];
      return {
        canSendImmediately: false,
        isCrossVendorRfq,
        crossVendorBanner: isCrossVendorRfq
          ? `检测到跨供应商询价：将分别发送 ${recipients.length} 封 · 逐封查看（互不泄露地址、引文与附件）`
          : undefined,
        isolatedPreviews,
        blockedReason: '检测到疑似留货或排产承诺，已暂停发送并同步交负责人与法务审核',
        highRiskDualApproval: {
          phrase,
          friendlyMessage: '这句话可能表示同意留货，已暂停自动回复与直接发送',
          originalQuote: `“${phrase}”`,
          routedTo: ['采购总监 李明', '法务部'],
          cannotAutoRelease: true,
        },
      };
    }

    return {
      canSendImmediately: recipients.length > 0,
      isCrossVendorRfq,
      crossVendorBanner: isCrossVendorRfq
        ? `检测到跨供应商询价：将分别发送 ${recipients.length} 封 · 逐封查看（互不泄露地址、引文与附件）`
        : undefined,
      isolatedPreviews,
      primaryFreeze: isolatedPreviews[0]?.approvalFreeze,
    };
  }

  /**
   * P0-5 发信强门禁：
   * 仅接受 { approval_id, expected_binding_digest, idempotency_key }，
   * 校验快照摘要、fencingEpoch、单次消费 CAS 锁与未作废状态，仅按冻结快照发信！
   */
  async sendMailAction(
    actionId: string,
    rawPayload: SendMailActionPayload,
  ): Promise<SendMailActionResult> {
    this.assertControlPlaneOnline();
    const payload = SendMailActionPayloadSchema.parse(rawPayload);

    // 幂等键拦截重复提交
    const existing = this.idempotencyRegistry.get(payload.idempotency_key);
    if (existing) {
      return {
        actions: clone(existing),
        createdThreads: [],
        blocked: false,
        message:
          existing[0]?.state === 'in_flight_unknown'
            ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE
            : '该发送请求已提交，已阻止重复发送',
      };
    }

    const record = this.frozenApprovals.get(actionId);
    if (!record || record.freeze.approvalId !== payload.approval_id) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '未找到有效的预审冻结凭据（approval_id 无效或已失效），请重新核查审批',
      };
    }

    // 确认未发后已作废的旧审批严禁复用
    if (record.voided) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '旧审批令牌已永久作废，禁止解锁复用，请重新核查并新建审批',
      };
    }

    // 单次消费 CAS 锁
    if (record.consumed) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '该审批凭据已被消费，禁止重复触发发送（单次消费保护）',
      };
    }

    // 11 项绑定快照摘要强校验
    if (record.freeze.bindingDigest !== payload.expected_binding_digest) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '审批绑定快照摘要不一致（内容或收件人已变更），请重新核查后再发',
      };
    }

    // fencing_epoch 防过期 Bot/代发穿透
    if (
      record.freeze.fencingEpoch !== this.store.session.active_bot_epoch ||
      (payload.fencing_epoch !== undefined &&
        payload.fencing_epoch !== this.store.session.active_bot_epoch)
    ) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '发件授权代际已更新，旧预审快照已失效，请重新核查审批',
      };
    }

    // 若所属会话存在未核实的 in_flight_unknown，拒绝重发
    if (record.threadId) {
      const existingThread = this.store.threads.find((t) => t.id === record.threadId);
      if (existingThread?.pendingSendAction?.state === 'in_flight_unknown') {
        return {
          actions: [clone(existingThread.pendingSendAction)],
          createdThreads: [],
          blocked: true,
          message: IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
        };
      }
    }

    // 二次确认所选 Bot 仍处于 active
    const bot = record.senderMode === 'bot' ? this.findBot(record.botId) : undefined;
    if (record.senderMode === 'bot' && (!bot || bot.status !== 'active')) {
      return {
        actions: [],
        createdThreads: [],
        blocked: true,
        message: '代发 Bot 当前不可用（待批准或已停用），已拦截发送',
      };
    }

    // CAS 消费此审批快照
    record.consumed = true;

    const senderDisplay =
      record.senderMode === 'bot' && bot
        ? `${bot.name}（经${this.store.session.name}确认发出）`
        : `${this.store.session.name}（${this.store.session.mailboxAddress}）`;

    const isUnknown = this.simulateNextSendUnknown;
    const newThreadId = `m_sent_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const action: PendingSendAction = {
      actionId: record.freeze.actionId,
      approvalId: record.freeze.approvalId,
      threadId: newThreadId,
      recipient: record.recipientEmail,
      subject: record.subject,
      senderDisplay,
      senderMode: record.senderMode,
      botId: bot?.id,
      state: isUnknown ? 'in_flight_unknown' : 'accepted_by_provider',
      idempotencyKey: payload.idempotency_key,
      createdAt: '刚刚',
      statusDetail: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : '服务商已受理投递',
      requiresNewApprovalOnNotSent: isUnknown,
    };

    const newThread: MailThread = {
      id: newThreadId,
      folder: 'sent',
      unread: false,
      pending: isUnknown,
      starred: false,
      labels: [],
      fromName: `发往 ${record.vendorName}`,
      fromEmail: record.recipientEmail,
      participants: [record.recipientEmail, this.store.session.mailboxAddress],
      timeLabel: '刚刚',
      subject: record.subject,
      snippet: record.body.slice(0, 56),
      verificationLevel: 'E2',
      verifyLabel: isUnknown ? '正在核对，请勿重发' : '已发送 · 服务商已受理',
      botHandling: false,
      botId: bot?.id,
      botName: bot?.name,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      pendingSendAction: isUnknown ? action : undefined,
      noticeType: isUnknown ? 'warn' : 'none',
      noticeText: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : '',
      messages: [
        {
          id: `msg_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          outgoing: true,
          senderDisplay,
          senderEmail: this.store.session.mailboxAddress,
          senderBotId: bot?.id,
          timeLabel: '刚刚',
          sentAtIso: new Date().toISOString(),
          bodyText: record.body,
          attachments: clone(record.attachments),
        },
      ],
      securityDetails: {
        atSendTime: isUnknown
          ? '发信时：已通过 11 项审批绑定核验，服务商投递回执暂未返回。'
          : '发信时：已通过 11 项审批绑定核验，服务商已受理。',
        currentStatus: isUnknown
          ? `当前：${IN_FLIGHT_UNKNOWN_HONEST_NOTICE}`
          : '当前：已归档留存，仅发往本收件方，无其他供应商信息泄露。',
        coverageGap: '覆盖缺口：对方内部转发、电话及微信沟通未收录。',
        inboundDomainCheck: {
          level: 'E2',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '企业自述发件声明（acme.example）。',
        },
      },
    };

    this.store.threads.unshift(newThread);
    this.idempotencyRegistry.set(payload.idempotency_key, [clone(action)]);

    if (record.draftId) {
      this.store.drafts = this.store.drafts.filter((d) => d.id !== record.draftId);
    }

    return {
      actions: [clone(action)],
      createdThreads: [clone(newThread)],
      blocked: false,
      message: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : '邮件已提交，服务商已受理',
    };
  }

  async manualReconcileMailAction(
    actionId: string,
    request: ManualReconcileRequest,
  ): Promise<ManualReconcileResult> {
    this.assertControlPlaneOnline();
    const thread = this.store.threads.find((t) => t.pendingSendAction?.actionId === actionId);
    if (!thread || !thread.pendingSendAction) {
      throw new Error('未找到待核对的发送记录');
    }

    if (request.finding === 'confirmed_in_sent') {
      thread.pendingSendAction.state = 'accepted_by_provider';
      thread.pendingSendAction.statusDetail = `经 ${request.checkedBy} 在服务商已发箱人工核实已发出（${request.note || '已登记'}）`;
      thread.verifyLabel = '已发送 · 人工核验确认已发出';
      thread.noticeType = 'none';
      thread.noticeText = '';
      thread.pending = false;
      return {
        action: clone(thread.pendingSendAction),
        oldApprovalTokenVoided: false,
        requiresNewApproval: false,
        message: '已登记人工核验结果：服务商已发箱确认发出',
      };
    }

    // 确认未发 -> 永久作废旧 approval_id，严禁解锁旧令牌
    const frozenRecord = this.frozenApprovals.get(actionId);
    if (frozenRecord) {
      frozenRecord.voided = true;
      frozenRecord.consumed = true;
    }

    thread.pendingSendAction.state = 'reconciled_not_sent';
    thread.pendingSendAction.requiresNewApprovalOnNotSent = true;
    thread.pendingSendAction.statusDetail = `经 ${request.checkedBy} 核实服务商已发箱无此邮件；旧审批令牌已永久作废，如需重发须新建审批。`;
    thread.verifyLabel = '已核对未发出 · 旧令牌已作废';
    thread.noticeType = 'blue';
    thread.noticeText = '已登记为未发出，旧审批令牌已永久作废；如需重新发送，请重新起草并新建审批。';

    return {
      action: clone(thread.pendingSendAction),
      oldApprovalTokenVoided: true,
      requiresNewApproval: true,
      message: '已确认未发出并永久作废旧审批令牌，请新建审批后再发送（不解锁旧令牌）',
    };
  }

  async getCalendarWeek(weekStart?: string): Promise<CalendarRangeData> {
    const start = weekStart || this.store.calendarWeekStart;
    const end = weekStart ? addDaysIso(weekStart, 4) : this.store.calendarWeekEnd;
    // P0-6：撤权后立即清除私人忙闲块，不再返回旧缓存私人块
    const visibleEvents =
      this.store.privateAuthState === 'revoked'
        ? this.store.events.filter((e) => !isPrivateFreeBusyBlock(e))
        : this.store.events;

    return {
      weekStart: start,
      weekEnd: end,
      timezone: 'GMT+8',
      privateAuthState: this.store.privateAuthState,
      events: clone(visibleEvents),
      readOnlyDeadlines: clone(this.store.readOnlyDeadlines),
    };
  }

  async setPrivateCalendarAuth(state: PrivateCalendarAuthState): Promise<CalendarRangeData> {
    this.assertControlPlaneOnline();
    this.store.privateAuthState = state;
    return this.getCalendarWeek();
  }

  async validateAndSendCalendarProposal(
    request: CalendarProposalRequest,
  ): Promise<CalendarProposalResult> {
    this.assertControlPlaneOnline();

    // P0-2：单家隔离邀约严格拦截多邮箱输入
    const attendeeCheck = validateSingleAttendeeEmail(request.attendeeEmail);
    if (!attendeeCheck.valid) {
      throw new Error(attendeeCheck.error);
    }

    // P0-6：全分支显式拒绝针对私人日历忙闲块的任何提案/改期/取消/拒绝操作
    if (request.eventId) {
      const targetEv = this.store.events.find((e) => e.id === request.eventId);
      if (targetEv && isPrivateFreeBusyBlock(targetEv)) {
        throw new Error('私人日历忙闲块为只读隐私块，禁止改期、取消或发起对外邮件通知');
      }
    }

    const timeSummary = `${formatDayLabel(request.date)} ${request.startTime}–${request.endTime} (${request.timezone})`;
    let deadlineConflictWarning: string | undefined;

    const allDeadlines = [...this.store.readOnlyDeadlines, ...(request.externalDeadlines || [])];
    const uniqueDeadlines = allDeadlines.filter(
      (dl, idx, arr) => arr.findIndex((x) => x.id === dl.id) === idx,
    );

    // 仅检测并提示冲突，绝不修改任何只读截止日
    for (const dl of uniqueDeadlines) {
      if (
        (request.mode === 'create' || request.mode === 'reschedule' || request.mode === 'counter') &&
        (request.date > dl.date ||
          (request.date === dl.date && timeToMinutes(request.endTime) > timeToMinutes(dl.time)))
      ) {
        deadlineConflictWarning = `提示：所选时间（${timeSummary}）已触及或超过只读截止日「${dl.title}」（${dl.date} ${dl.time}），系统不会修改任务截止日。`;
      }
    }

    let emailNotification: CalendarProposalResult['emailNotification'];

    if (request.mode === 'create') {
      const ownerType = request.ownerType ?? (request.ownerBotId ? 'bot' : 'human');
      const ownerBot = request.ownerBotId
        ? this.store.bots.find((b) => b.id === request.ownerBotId && b.status === 'active')
        : undefined;
      const ev: WorkCalendarEvent = {
        id: `ev_${Date.now()}`,
        layer: ownerType === 'bot' ? 'bot' : 'work',
        title: request.title,
        date: request.date,
        startTime: request.startTime,
        endTime: request.endTime,
        timezone: request.timezone,
        status: 'proposed_pending',
        imip_partstat: 'NEEDS-ACTION',
        confirmed_status: 'unconfirmed',
        statusLabel: '已发邀请 · 待对方确认',
        attendeeEmail: attendeeCheck.email,
        attendeeName: attendeeCheck.email ? this.lookupVendorName(attendeeCheck.email) : undefined,
        detail: request.note || '单家隔离邀约，已自动隐藏私人日历详情与其他供应商会议。',
        canSendEmail: true,
        ownerType,
        ownerBotId: ownerBot?.id,
        ownerBotName: ownerBot?.name,
      };
      if (attendeeCheck.email) {
        emailNotification = {
          to: attendeeCheck.email,
          subject: `会议邀请：${request.title}（${timeSummary}）`,
          timeSummary,
          sentAt: '刚刚',
        };
        ev.lastEmailNotification = emailNotification;
      }
      this.store.events.push(ev);
    } else if (request.mode === 'reschedule' || request.mode === 'counter') {
      const orig = this.store.events.find((e) => e.id === request.eventId);
      if (orig && !isPrivateFreeBusyBlock(orig)) {
        // 保存原状态，以便取消改期提议后精准恢复（R-P1-2）
        orig.previousStatus = orig.status;
        orig.previousStatusLabel = orig.statusLabel;
        orig.previousImipPartstat = orig.imip_partstat;
        orig.previousConfirmedStatus = orig.confirmed_status;

        orig.status = 'reschedule_requested';
        orig.statusLabel = '已保留原时段 · 改期待确认';
      }
      const resolvedAttendee =
        attendeeCheck.email || (orig && !isPrivateFreeBusyBlock(orig) ? orig.attendeeEmail : undefined);
      const proposed: WorkCalendarEvent = {
        id: `ev_prop_${Date.now()}`,
        layer: 'bot',
        title: `拟改期：${request.title.replace(/^拟改期：/, '')}`,
        date: request.date,
        startTime: request.startTime,
        endTime: request.endTime,
        timezone: request.timezone,
        status: 'proposed_pending',
        imip_partstat: 'NEEDS-ACTION',
        confirmed_status: 'unconfirmed',
        statusLabel: deadlineConflictWarning ? '待对方确认 · 触及截标截止' : '待对方确认',
        attendeeEmail: resolvedAttendee,
        attendeeName: resolvedAttendee ? this.lookupVendorName(resolvedAttendee) : undefined,
        detail:
          request.note ||
          `保留原时段，新增待确认改期提议（${timeSummary}），绝不修改内部只读截止日。`,
        canSendEmail: true,
        originalEventId: orig?.id,
      };
      if (proposed.attendeeEmail) {
        emailNotification = {
          to: proposed.attendeeEmail,
          subject: `改期提议：${request.title}（${timeSummary}）`,
          timeSummary,
          sentAt: '刚刚',
        };
        proposed.lastEmailNotification = emailNotification;
      }
      this.store.events.push(proposed);
    } else if (request.mode === 'decline') {
      const orig = this.store.events.find((e) => e.id === request.eventId);
      if (orig && !isPrivateFreeBusyBlock(orig)) {
        orig.status = 'declined';
        orig.imip_partstat = 'DECLINED';
        orig.confirmed_status = 'declined';
        orig.statusLabel = '已拒绝（未接受）';
        if (orig.attendeeEmail) {
          const origTime = `${formatDayLabel(orig.date)} ${orig.startTime}–${orig.endTime} (${orig.timezone})`;
          emailNotification = {
            to: orig.attendeeEmail,
            subject: `已拒绝日程提议：${orig.title}（${origTime}）`,
            timeSummary: origTime,
            sentAt: '刚刚',
          };
          orig.lastEmailNotification = emailNotification;
        }
      }
    } else if (request.mode === 'cancel') {
      const orig = this.store.events.find((e) => e.id === request.eventId);
      if (orig && !isPrivateFreeBusyBlock(orig)) {
        orig.status = 'cancelled';
        orig.imip_partstat = 'CANCELLED';
        orig.confirmed_status = 'cancelled';
        orig.statusLabel = '已取消';

        // R-P1-2：取消改期提议后，清除原时段的“改期待确认”标记并恢复原状态（例如原拒绝态）
        if (orig.originalEventId) {
          const parent = this.store.events.find((e) => e.id === orig.originalEventId);
          if (parent && !isPrivateFreeBusyBlock(parent)) {
            parent.status = parent.previousStatus ?? 'confirmed';
            parent.statusLabel = parent.previousStatusLabel ?? '已恢复原时段状态';
            parent.imip_partstat = parent.previousImipPartstat ?? 'NEEDS-ACTION';
            parent.confirmed_status = parent.previousConfirmedStatus ?? 'unconfirmed';
          }
        }

        const origTime = `${formatDayLabel(orig.date)} ${orig.startTime}–${orig.endTime} (${orig.timezone})`;
        if (orig.attendeeEmail) {
          emailNotification = {
            to: orig.attendeeEmail,
            subject: `会议取消通知：${orig.title}（${origTime}）`,
            timeSummary: origTime,
            sentAt: '刚刚',
          };
          orig.lastEmailNotification = emailNotification;
        }
      }
    }

    const visibleEvents =
      this.store.privateAuthState === 'revoked'
        ? this.store.events.filter((e) => !isPrivateFreeBusyBlock(e))
        : this.store.events;

    return {
      events: clone(visibleEvents),
      deadlines: clone(this.store.readOnlyDeadlines),
      deadlineConflictWarning,
      emailNotification,
    };
  }

  async getExternalAvailabilityPreview(
    query: ExternalPreviewQuery,
  ): Promise<ExternalAvailabilityPreview> {
    let contact: ContactRecord | undefined;
    if (query.contactId) {
      contact = this.store.contacts.find((c) => c.id === query.contactId);
    }
    const primaryEmail =
      contact?.identifiers.find((i) => i.status === 'primary' && i.verifiedByReview)?.email ||
      query.inviteeEmail ||
      'sales@starlight.example';

    const inviteeLower = primaryEmail.trim().toLowerCase();
    const inviteeName = contact ? contact.name : this.lookupVendorName(primaryEmail);
    const revoked = this.store.privateAuthState === 'revoked';

    const candidateWindows = [
      { date: '2026-12-23', startTime: '10:00', endTime: '10:45' },
      { date: '2026-12-23', startTime: '14:00', endTime: '16:00' },
      { date: '2026-12-24', startTime: '10:00', endTime: '12:00' },
      { date: '2026-12-24', startTime: '14:00', endTime: '14:45' },
      { date: '2026-12-24', startTime: '16:00', endTime: '16:45' },
    ];

    // P0-6：撤权后绝不依据旧私人块报 unavailable，彻底剥离私人块
    const activeEvents = revoked
      ? this.store.events.filter((ev) => !isPrivateFreeBusyBlock(ev))
      : this.store.events;

    const slots: ExternalAvailabilitySlot[] = candidateWindows.map((win) => {
      const overlapping = activeEvents.filter((ev) => {
        if (ev.date !== win.date) return false;
        if (!isPrivateFreeBusyBlock(ev) && (ev.status === 'cancelled' || ev.status === 'declined')) {
          return false;
        }
        return (
          timeToMinutes(ev.startTime) < timeToMinutes(win.endTime) &&
          timeToMinutes(ev.endTime) > timeToMinutes(win.startTime)
        );
      });

      const ownProposed = overlapping.find(
        (ev): ev is WorkCalendarEvent =>
          !isPrivateFreeBusyBlock(ev) && ev.attendeeEmail?.toLowerCase() === inviteeLower,
      );
      if (ownProposed) {
        return {
          date: win.date,
          dayLabel: formatDayLabel(win.date),
          startTime: ownProposed.startTime,
          endTime: ownProposed.endTime,
          availability: 'proposed',
          displayText: `与贵司沟通中的时段（${ownProposed.statusLabel}）`,
        };
      }

      if (overlapping.length > 0) {
        return {
          date: win.date,
          dayLabel: formatDayLabel(win.date),
          startTime: win.startTime,
          endTime: win.endTime,
          availability: 'unavailable',
          displayText: '不可用（隐藏原因）',
        };
      }

      // 撤权后所有非工作占用的时段均诚实返回“可用性未知”，绝不推荐为空闲，也不依据旧私人块报不可用
      if (revoked) {
        return {
          date: win.date,
          dayLabel: formatDayLabel(win.date),
          startTime: win.startTime,
          endTime: win.endTime,
          availability: 'unknown',
          displayText: '可用性未知（私人日历已撤销读取，不得推荐为空闲）',
        };
      }

      return {
        date: win.date,
        dayLabel: formatDayLabel(win.date),
        startTime: win.startTime,
        endTime: win.endTime,
        availability: 'available',
        displayText: '空闲可约',
      };
    });

    return {
      contactId: contact?.id,
      inviteeEmail: primaryEmail,
      inviteeName,
      timezone: 'GMT+8',
      privateAuthRevoked: revoked,
      privacySummary: `以下为发往 ${inviteeName}（${primaryEmail}）的独立忙闲预览：其他供应商会议、私人日历详情及内部任务截止日均完全不可见。`,
      slots,
    };
  }

  async listContacts(query?: {
    group?: ContactGroup;
    search?: string;
  }): Promise<ContactRecord[]> {
    const group = query?.group || 'all';
    const q = (query?.search || '').trim().toLowerCase();

    const internalBotContacts: ContactRecord[] = this.store.bots
      .filter((b) => b.status === 'active')
      .map((b) => ({
        id: `c_intbot_${b.id}`,
        group: 'internal_bot' as const,
        kind: 'internal_bot' as const,
        internalBotId: b.id,
        name: b.name,
        org: b.org,
        roleLabel: `${b.role}（本企业内部）`,
        identifiers: [
          {
            id: `id_intbot_${b.id}`,
            email: b.mailbox,
            status: 'primary' as const,
            effectiveFrom: '2026-12-18',
            verifiedByReview: true,
            note: '本企业已启用内部 Bot，支持安全内部转发',
          },
        ],
        independentVerificationPhone: b.businessCard?.verifyPhone
          ? { number: b.businessCard.verifyPhone, source: '企业官网公开总机' }
          : undefined,
        regularPhones: [],
        verificationLevel: 'E2' as const,
        verifyLabel: '本企业内部 Bot',
        verifyEvidence: [`内部编号：${b.internalId}`, `邮箱：${b.mailbox}`],
        tags: ['本企业内部', b.role],
        note: '本企业同法人内部 Bot，仅限内部协同，严禁跨法人混入。',
      }));

    const combined = [...this.store.contacts, ...internalBotContacts];
    const filtered = combined.filter((c) => {
      if (group !== 'all' && c.group !== group) return false;
      if (q) {
        const hay = [
          c.name,
          c.org,
          c.roleLabel || '',
          c.note,
          ...c.identifiers.map((i) => i.email),
          ...c.tags,
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return clone(filtered);
  }

  async addContactIdentifier(
    contactId: string,
    payload: { email: string; effectiveFrom: string; note?: string },
  ): Promise<ContactRecord> {
    this.assertControlPlaneOnline();
    const contact = this.store.contacts.find((c) => c.id === contactId);
    if (!contact) throw new Error('未找到该联系人');

    const cleanEmail = payload.email.trim();
    if (!cleanEmail.includes('@')) {
      throw new Error('请输入有效的邮箱地址');
    }

    contact.identifiers.push({
      id: `id_${Date.now()}`,
      email: cleanEmail,
      status: 'pending_review',
      effectiveFrom: payload.effectiveFrom || '2026-12-18',
      verifiedByReview: false,
      note: payload.note || '待独立复核后方可设为当前投递邮箱',
    });

    return clone(contact);
  }

  async reviewContactIdentifier(
    contactId: string,
    identifierId: string,
    decision: 'approve_primary' | 'unlink',
  ): Promise<ContactRecord> {
    this.assertControlPlaneOnline();
    const contact = this.store.contacts.find((c) => c.id === contactId);
    if (!contact) throw new Error('未找到该联系人');

    const target = contact.identifiers.find((i) => i.id === identifierId);
    if (!target) throw new Error('未找到该邮箱记录');

    if (decision === 'unlink') {
      // E-P1-3：严禁删除最后一个已复核有效邮箱，防止回退到未复核 pending_review
      const verifiedOthers = contact.identifiers.filter(
        (i) => i.id !== identifierId && i.verifiedByReview,
      );
      if (target.verifiedByReview && verifiedOthers.length === 0) {
        throw new Error('不可解除最后一个已复核有效邮箱（防止误投递至未复核地址）');
      }

      contact.identifiers = contact.identifiers.filter((i) => i.id !== identifierId);

      // 如果解绑了当前主邮箱，自动将另一条已复核的历史邮箱提升为主邮箱（绝不选 pending_review）
      if (target.status === 'primary') {
        const nextPrimary = contact.identifiers.find((i) => i.verifiedByReview);
        if (nextPrimary) {
          nextPrimary.status = 'primary';
          nextPrimary.effectiveUntil = undefined;
        }
      }
      return clone(contact);
    }

    for (const ident of contact.identifiers) {
      if (ident.status === 'primary') {
        ident.status = 'historical';
        ident.effectiveUntil = target.effectiveFrom;
      }
    }
    target.status = 'primary';
    target.verifiedByReview = true;
    target.note = '已通过独立复核，关联历史往来并启用为当前投递邮箱';

    return clone(contact);
  }

  async listBots(query?: ListBotsQuery): Promise<BotIdentityRecord[]> {
    const externalBotId = normalizeExternalBotId(query?.externalBotId);
    if (externalBotId) {
      return clone(this.store.bots.filter((b) => b.externalBotId === externalBotId));
    }
    return clone(this.store.bots);
  }

  async listBotIdentities(query?: ListBotsQuery): Promise<BotIdentityRecord[]> {
    return this.listBots(query);
  }

  async createBot(request: CreateBotRequest): Promise<BotIdentityRecord> {
    this.assertControlPlaneOnline();
    const externalBotId = normalizeExternalBotId(request.externalBotId);
    if (externalBotId && externalBotId.length > 128) {
      throw new Error('externalBotId 长度最多 128 个字符');
    }
    if (externalBotId && this.store.bots.some((b) => b.externalBotId === externalBotId)) {
      throw new Error(`externalBotId "${externalBotId}" 在当前作用域内已绑定其他 Bot，禁止重复映射`);
    }
    const id = `b_${Date.now()}`;
    const num = 20 + (this.store.bots.length % 70);
    const newBot: BotIdentityRecord = {
      id,
      ...(externalBotId ? { externalBotId } : {}),
      name: request.name.trim(),
      status: 'pending_approval',
      internalId: `TL-AGT-${num}`,
      org: this.store.session.orgName,
      role: request.role.trim() || '协助岗',
      mailbox: request.mailbox.trim() || this.store.session.mailboxAddress,
      approver: '待企业管理员批准',
      since: '刚刚创建 · 待批准（不可代发）',
      nationalAicSlot: {
        status: 'unassigned',
        note: '尚未绑定正式国家身份编码',
      },
      acpsSandbox: {
        formatValid: false,
        note: '仅格式/CRC-16 校验，非官方认证',
      },
      e2PublicCard: {
        publisherDomain: 'acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: '由 acme.example 域名发布（该身份尚未获批生效）',
        knownRevocationHistory: ['尚未生效'],
      },
      allowed:
        request.allowed && request.allowed.length > 0
          ? request.allowed
          : ['待企业管理员批准后生效（批准前无对外发送权限）'],
      forbidden: [
        '待批准前严禁代发任何外部邮件或日历邀请',
        '跨企业法人严禁继承原权限、客户资料或历史记忆',
      ],
      changes: ['刚刚 · 创建全新独立身份（初始状态：待批准，批准前不可代发）'],
    };

    this.store.bots.unshift(newBot);
    return clone(newBot);
  }

  async approveBot(botId: string): Promise<BotIdentityRecord> {
    const result = await this.approveBotIdentity(botId);
    return result.bot;
  }

  async approveBotIdentity(botId: string): Promise<ApproveBotResult> {
    this.assertControlPlaneOnline();
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');

    const nowIso = new Date().toISOString();
    const expiresIso = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const accountId = bot.internalId.toLowerCase();
    const tokenSuffix = Math.random().toString(16).slice(2, 6).padEnd(4, '0');
    const oneTimeBindingToken = `tlb_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}${tokenSuffix}`;
    const tokenHint = `tlb_****${tokenSuffix}`;

    if (bot.status === 'pending_approval') {
      bot.status = 'active';
      bot.approver = '采购总监 李明';
      bot.since = '刚刚已获批启用';
      bot.e2PublicCard.selfAssertedNote = `由 ${bot.e2PublicCard.publisherDomain} 域名发布的企业自述名片（未经第三方机构核验）`;
      bot.torchlingBinding = {
        status: 'token_issued',
        tokenHint,
        issuedAt: nowIso,
        expiresAt: expiresIso,
      };
      bot.certificate = BotCertificatePublicInfoSchema.parse({
        certId: `cert_mock_${Date.now()}`,
        botId: bot.id,
        serialNumber: `${Date.now().toString(16).toUpperCase()}A1`,
        algorithm: 'Ed25519',
        subjectDn: `CN=${bot.mailbox}, OU=${bot.name}, O=${bot.org}`,
        publicKeyPem:
          '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMockIssuedPublicKey000000000000000000000000=\n-----END PUBLIC KEY-----',
        certificatePem:
          '-----BEGIN CERTIFICATE-----\nMIIBMockIssuedX509Certificate000000000000000000000000000000=\n-----END CERTIFICATE-----',
        sha256Fingerprint:
          'D1:E2:F3:04:15:26:37:48:59:6A:7B:8C:9D:AE:BF:C0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:11',
        notBefore: nowIso,
        notAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
        status: 'active',
      });
      if (!bot.businessCard) {
        const profile = this.store.enterpriseProfile;
        bot.businessCard = {
          displayName: bot.name,
          roleTitle: bot.role,
          orgName: bot.org,
          boundarySummary: profile.defaultBotBoundaryNote,
          verifyPhone: profile.independentVerifyPhone,
          publicCardUrl: `${profile.publicDirectoryUrl}#${bot.id}`,
          signatureText: buildDefaultBotSignature({
            displayName: bot.name,
            roleTitle: bot.role,
            orgName: bot.org,
            mailbox: bot.mailbox,
            verifyPhone: profile.independentVerifyPhone,
            boundarySummary: profile.defaultBotBoundaryNote,
            publicCardUrl: `${profile.publicDirectoryUrl}#${bot.id}`,
          }),
          autoAppendSignature: true,
        };
      }
      bot.changes.unshift(
        `刚刚 · 企业管理员批准启用，已自动开通独立邮箱 ${bot.mailbox} 并签发一次性炬灵绑定凭证（${tokenHint}）`,
      );
    }

    return ApproveBotResultSchema.parse({
      bot: clone(bot),
      provisionedMailbox: bot.mailbox,
      provisionedAccountId: accountId,
      oneTimeBindingToken,
      bindingTokenExpiresAt: expiresIso,
      bindingTokenNote:
        '该一次性炬灵绑定凭证仅本次展示，用于在炬灵挂载此 Bot 身份；绝非邮局 IMAP/SMTP 直连密码，Bot 一旦停用即刻作废。',
    });
  }

  async bindNationalAic(
    botId: string,
    request: BindNationalAicRequest,
  ): Promise<BotIdentityRecord> {
    this.assertControlPlaneOnline();
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');

    // P0-8：禁止对已停用/停用核对中的 Bot 绑定 AIC
    if (bot.status === 'revoked' || bot.status === 'revoking') {
      throw new Error('已停用或停用核对中的 Bot 禁止绑定正式国家身份编码');
    }

    const parsed = BindNationalAicRequestSchema.safeParse(request);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '正式身份编码或 ARSP 颁发凭证校验未通过');
    }

    bot.nationalAicSlot = {
      status: 'bound',
      code: parsed.data.aicCode,
      arspIssuer: parsed.data.arspIssuer,
      arspCredentialRef: parsed.data.arspCredentialRef,
      note: `已登记 ARSP（${parsed.data.arspIssuer}）正式颁发编码（换模型保码以该 ARSP 书面规则为准）`,
    };
    // P1-6: Sync nationalAicSlots.bindingState to 'official_bound'
    bot.nationalAicSlots = {
      ...(bot.nationalAicSlots ?? { oidPrefix: '1.2.156.3088' as const }),
      oidPrefix: '1.2.156.3088',
      arspCode: parsed.data.arspIssuer,
      instanceCode: parsed.data.aicCode,
      bindingState: 'official_bound',
    };
    bot.changes.unshift(
      `刚刚 · 绑定正式身份编码 ${parsed.data.aicCode}（颁发机构：${parsed.data.arspIssuer}，凭证：${parsed.data.arspCredentialRef}）`,
    );
    return clone(bot);
  }

  async updateAcpsSandbox(botId: string, identifier: string): Promise<BotIdentityRecord> {
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');
    const result = validateAcpsSandboxIdentifier(identifier);
    bot.acpsSandbox = {
      identifier: identifier.trim(),
      formatValid: result.valid,
      crc16Hex: result.crc16Hex,
      note: `${result.message}（${result.disclaimer}）`,
    };
    // P1-6: Sync nationalAicSlots.bindingState when ACPs sandbox check passes and not officially bound
    if (bot.nationalAicSlot.status !== 'bound') {
      bot.nationalAicSlots = {
        ...(bot.nationalAicSlots ?? { oidPrefix: '1.2.156.3088' as const }),
        oidPrefix: '1.2.156.3088',
        bindingState: result.valid ? 'sandbox_only' : 'unassigned',
      };
    }
    return clone(bot);
  }

  async getBotPublicCardPreview(botId: string): Promise<BotPublicCardPreview> {
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');

    const successorNote = bot.e2PublicCard.successorBotName
      ? `另列接任经办：${bot.e2PublicCard.successorBotName}（独立新身份，与本号权限分离）`
      : undefined;

    if (this.simulateE2Unreachable) {
      return {
        botId: bot.id,
        botName: bot.name,
        internalId: bot.internalId,
        org: bot.org,
        mailbox: bot.mailbox,
        publisherDomain: bot.e2PublicCard.publisherDomain,
        verificationLevel: bot.e2PublicCard.verificationLevel,
        reachable: false,
        statusBanner: '暂时无法核实（对外核验页当前不可达）',
        statusTone: 'unreachable',
        revokedAt: bot.revokedAt,
        scopeSummary: '核验服务暂时无法连通，不可将本身份推定为有效；下方保留本地已知的撤销历史。',
        successorNote,
        knownRevocationHistory: [...bot.e2PublicCard.knownRevocationHistory],
        independentVerifyGuidance:
          '请通过双方既有合同联系人或独立查得的官网总机电话核实当前经办身份。',
      };
    }

    const isRevoked = bot.status === 'revoked' || bot.status === 'revoking';
    const isPending = bot.status === 'pending_approval';

    return {
      botId: bot.id,
      botName: bot.name,
      internalId: bot.internalId,
      org: bot.org,
      mailbox: bot.mailbox,
      publisherDomain: bot.e2PublicCard.publisherDomain,
      verificationLevel: bot.e2PublicCard.verificationLevel,
      reachable: true,
      statusBanner: isRevoked
        ? `已停用${bot.revokedAt ? `（停用时间：${bot.revokedAt}）` : ''}`
        : isPending
          ? '待批准（尚未对外生效）'
          : '企业自述生效中（未经第三方核验）',
      statusTone: isRevoked ? 'revoked' : 'info',
      revokedAt: bot.revokedAt,
      scopeSummary: isRevoked
        ? '该经办已停用，历史截图或旧邮件不可证明当前代表资格；即使接任者有效，本旧号也绝不再显示为有效。'
        : isPending
          ? '该身份尚未获企业批准，目前不具备任何对外发件资格。'
          : '授权范围：仅限一般商务询价与会议协调；明确无权下单、排产、留货或签约。',
      successorNote,
      knownRevocationHistory: [...bot.e2PublicCard.knownRevocationHistory],
      independentVerifyGuidance:
        '独立复核指引：涉及价格确认、留货或合同承诺，请通过双方既有合同联系人或独立查得的我司官网总机复核。',
    };
  }

  async stopAndHandoverBot(
    botId: string,
    request: StopAndHandoverRequest,
  ): Promise<HandoverRecord> {
    this.assertControlPlaneOnline();
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到要停用的 Bot');

    const stoppedAt = '2026-12-18 16:55';
    const hasUnconfirmed =
      this.scenarioId === 'multi_bot_handover_unconfirmed' || bot.id === 'b3';

    const revocations = buildSixStandardRevocationChannels(stoppedAt, hasUnconfirmed);

    bot.status = hasUnconfirmed ? 'revoking' : 'revoked';
    bot.revokedAt = stoppedAt;
    if (bot.certificate) {
      bot.certificate = {
        ...bot.certificate,
        status: 'revoked',
        revokedAt: stoppedAt,
      };
    }
    if (this.calendarDelegateBotId === bot.id) {
      this.calendarDelegateBotId = null;
      this.calendarDelegateUpdatedAt = new Date().toISOString();
    }
    if (bot.torchlingBinding) {
      bot.torchlingBinding = {
        ...bot.torchlingBinding,
        status: 'revoked',
        revokedAt: stoppedAt,
      };
    } else {
      bot.torchlingBinding = {
        status: 'revoked',
        revokedAt: stoppedAt,
      };
    }
    bot.since = `${stoppedAt} 已停用${hasUnconfirmed ? '（尚有通道待核对）' : ''}`;
    bot.allowed = ['已停用，当前无任何对外操作权限'];
    bot.e2PublicCard.knownRevocationHistory.unshift(
      `${stoppedAt} · 已停用并撤销权限${request.successorName ? `，拟交接至 ${request.successorName}` : '（暂未指定接任人）'}`,
    );
    if (request.successorType !== 'none' && request.successorName) {
      bot.e2PublicCard.successorBotName = request.successorName;
    }

    // 停用 Bot 同步推进 active_bot_epoch，使该 Bot 之前的预审快照失效
    this.store.session.active_bot_epoch += 1;

    const pendingReplies = this.store.threads
      .filter((t) => t.botId === bot.id && t.pending)
      .map((t) => `${t.fromName}：${t.subject}`);
    const pendingDrafts = this.store.drafts
      .filter((d) => d.botId === bot.id)
      .map((d) => `${d.to || '未填收件人'} · ${d.subject || '无主题草稿'}`);
    const unknownSends = this.store.threads
      .filter((t) => t.pendingSendAction?.state === 'in_flight_unknown')
      .map((t) => `${t.fromName}：${t.pendingSendAction!.subject}`);

    const pkgId = `pkg_handover_${bot.internalId}_20261218`;
    const handover: HandoverRecord = {
      handoverId: `ho_${bot.id}_${Date.now()}`,
      botId: bot.id,
      botName: bot.name,
      stoppedAt,
      mailboxRemainsHumanUsable: true,
      successorType: request.successorType,
      successorName: request.successorType === 'none' ? undefined : request.successorName,
      acceptanceStatus:
        request.successorType === 'none' ? 'not_assigned' : 'pending_acceptance',
      pendingReplies:
        pendingReplies.length > 0 ? pendingReplies : ['无待回复会话（历史记录已只读留存）'],
      pendingDrafts: pendingDrafts.length > 0 ? pendingDrafts : ['无未发出草稿'],
      unknownSends: unknownSends.length > 0 ? unknownSends : ['无发送结果待核邮件'],
      revocations,
      packageMetadata: {
        packageId: pkgId,
        createdAt: stoppedAt,
        lastCompleteSyncAt: this.store.syncHealth.lastSyncedAt,
        revokedBotId: bot.id,
        revokedBotName: bot.name,
        mailbox: bot.mailbox,
        manifestSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        encryptedSections: ['ops', 'sensitive'],
        quorumPolicy: 'ops / sensitive 加密分区采用 2-of-3 离线门限密钥保护（在线浏览器零私钥输入）',
        encryptedPackageDownloadUrl: `/api/v1/handovers/${pkgId}.tlpkg`,
        signatureFingerprint: 'ED25519:YS-SEC-2026-8F4A',
        pendingThreadsCount: pendingReplies.length,
        pendingDraftsCount: pendingDrafts.length,
        unknownSendActionsCount: unknownSends.length,
        offlineCliCommand: `torchlink-handover-cli decrypt --package ${pkgId}.tlpkg --shares 2-of-3 --key-file /secure/offline-custodian.key --out ./handover-review/`,
      },
    };

    bot.handover = handover;
    bot.changes.unshift(
      `${stoppedAt} · 停用已生效（仅影响「${bot.name}」，岗位邮箱 ${bot.mailbox} 仍可人工收发）${
        request.successorType === 'none'
          ? '，未指定接任人'
          : `，已指派 ${request.successorName} 待签收`
      }`,
    );

    for (const t of this.store.threads) {
      if (t.botId === bot.id) {
        t.botHandling = false;
        t.botQueuedAutoReplies = 0;
      }
    }

    return clone(handover);
  }

  async acceptHandover(botId: string): Promise<HandoverRecord> {
    this.assertControlPlaneOnline();
    const bot = this.findBot(botId);
    if (!bot || !bot.handover) throw new Error('未找到对应的交接单');
    bot.handover.acceptanceStatus = 'accepted';
    bot.handover.acceptedAt = '刚刚已签收';
    bot.changes.unshift(`刚刚 · 接任人「${bot.handover.successorName}」已签收交接清单`);
    return clone(bot.handover);
  }

  async getBotRevocations(botId: string): Promise<RevocationChannelItem[]> {
    const bot = this.findBot(botId);
    return clone(bot?.handover?.revocations || []);
  }

  // 12. V2.1: Enterprise Profile & Public Enterprise Self-Asserted Card
  async getEnterpriseProfile(): Promise<EnterpriseProfile> {
    return EnterpriseProfileSchema.parse(clone(this.store.enterpriseProfile));
  }

  async updateEnterpriseProfile(input: UpdateEnterpriseProfileInput): Promise<EnterpriseProfile> {
    this.assertControlPlaneOnline();
    const parsed = UpdateEnterpriseProfileInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '企业名片信息校验未通过');
    }
    const next: EnterpriseProfile = {
      ...this.store.enterpriseProfile,
      ...parsed.data,
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
    };
    this.store.enterpriseProfile = EnterpriseProfileSchema.parse(next);
    return clone(this.store.enterpriseProfile);
  }

  async getPublicEnterpriseCardPreview(): Promise<PublicEnterpriseCard> {
    const p = this.store.enterpriseProfile;
    return PublicEnterpriseCardSchema.parse({
      orgName: p.orgName,
      legalEntityName: p.legalEntityName,
      botSubdomain: p.botSubdomain,
      officialWebsite: p.officialWebsite,
      independentVerifyPhone: p.independentVerifyPhone,
      verifyPhoneSource: p.verifyPhoneSource,
      publicStatement: p.publicStatement,
      defaultBotBoundaryNote: p.defaultBotBoundaryNote,
      publicDirectoryUrl: p.publicDirectoryUrl,
      selfAssertedDisclaimer: p.selfAssertedDisclaimer,
      // P1-1: Public minimal disclosure excludes pending_approval draft Bots
      bots: this.store.bots
        .filter((b) => b.status !== 'pending_approval')
        .map((b) => ({
          name: b.name,
          role: b.role,
          mailbox: b.mailbox,
          status: b.status,
          e2Note: b.e2PublicCard.selfAssertedNote,
        })),
    });
  }

  // 13. V2.1: Bot Online Application & Business Card
  async applyBotIdentity(input: CreateBotApplicationInput): Promise<BotIdentityRecord> {
    this.assertControlPlaneOnline();
    const parsed = CreateBotApplicationInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'Bot 申请参数校验未通过');
    }
    const profile = this.store.enterpriseProfile;
    const mailbox = `${parsed.data.mailboxPrefix}@${profile.botSubdomain}`.toLowerCase();
    const conflict = this.store.bots.find((b) => b.mailbox.toLowerCase() === mailbox);
    if (conflict) {
      throw new Error(`独立邮箱前缀 "${parsed.data.mailboxPrefix}"（${mailbox}）已被历史或现有 Bot 占用，严禁复用`);
    }
    const externalBotId = normalizeExternalBotId(parsed.data.externalBotId);
    if (externalBotId && this.store.bots.some((b) => b.externalBotId === externalBotId)) {
      throw new Error(`externalBotId "${externalBotId}" 在当前作用域内已绑定其他 Bot，禁止重复映射`);
    }

    const id = `b_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const internalId = `TL-AGT-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
    const boundarySummary = parsed.data.forbidden.slice(0, 2).join('；');
    const publicCardUrl = `${profile.publicDirectoryUrl}#${parsed.data.mailboxPrefix}`;
    const signatureText =
      parsed.data.signatureText && parsed.data.signatureText.trim().length > 0
        ? parsed.data.signatureText.trim()
        : buildDefaultBotSignature({
            displayName: parsed.data.name,
            roleTitle: parsed.data.role,
            orgName: profile.orgName,
            mailbox,
            verifyPhone: profile.independentVerifyPhone,
            boundarySummary,
            publicCardUrl,
          });

    const acpsCheck = parsed.data.acpsSandboxCode
      ? validateAcpsSandboxIdentifier(parsed.data.acpsSandboxCode)
      : null;

    const newBot: BotIdentityRecord = {
      id,
      ...(externalBotId ? { externalBotId } : {}),
      name: parsed.data.name,
      status: 'pending_approval',
      internalId,
      org: profile.orgName,
      role: parsed.data.role,
      mailbox,
      approver: '待企业管理员批准',
      since: '刚刚提交申请 · 待批准（不可代发）',
      nationalAicSlot: {
        status: 'unassigned',
        note: '尚未绑定正式国家身份编码（待向官方 ARSP 申领，申请阶段禁填 1.2.156.3088）',
      },
      nationalAicSlots: {
        oidPrefix: '1.2.156.3088',
        bindingState: acpsCheck?.valid ? 'sandbox_only' : 'unassigned',
      },
      acpsSandbox: acpsCheck
        ? {
            identifier: parsed.data.acpsSandboxCode,
            formatValid: acpsCheck.valid,
            crc16Hex: acpsCheck.crc16Hex,
            note: `${acpsCheck.message}（${acpsCheck.disclaimer}）`,
          }
        : {
            formatValid: false,
            note: '仅格式/CRC-16 校验，非官方认证',
          },
      e2PublicCard: {
        publisherDomain: profile.botSubdomain,
        verificationLevel: 'E2',
        selfAssertedNote: `企业自述，未经第三方核验（由 ${profile.botSubdomain} 发布，尚未获批生效）`,
        knownRevocationHistory: ['尚未生效'],
      },
      businessCard: {
        displayName: parsed.data.name,
        roleTitle: parsed.data.role,
        orgName: profile.orgName,
        boundarySummary,
        verifyPhone: profile.independentVerifyPhone,
        publicCardUrl,
        signatureText,
        autoAppendSignature: true,
      },
      torchlingBinding: {
        status: 'unbound',
      },
      allowed: [...parsed.data.allowed],
      forbidden: [...parsed.data.forbidden],
      changes: [`刚刚 · 在线提交 Bot 身份申请（独立邮箱 ${mailbox}，初态：待批准，批准前不可代发）`],
    };

    this.store.bots.unshift(newBot);
    return clone(newBot);
  }

  async updateBotBusinessCard(
    botId: string,
    input: UpdateBotBusinessCardInput,
  ): Promise<BotIdentityRecord> {
    this.assertControlPlaneOnline();
    const parsed = UpdateBotBusinessCardInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'Bot 电子名片参数校验未通过');
    }
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');

    const profile = this.store.enterpriseProfile;
    bot.businessCard = {
      displayName: parsed.data.displayName,
      roleTitle: parsed.data.roleTitle,
      orgName: bot.businessCard?.orgName || bot.org || profile.orgName,
      boundarySummary: parsed.data.boundarySummary,
      verifyPhone: parsed.data.verifyPhone,
      publicCardUrl: bot.businessCard?.publicCardUrl || `${profile.publicDirectoryUrl}#${bot.id}`,
      signatureText: parsed.data.signatureText,
      autoAppendSignature: parsed.data.autoAppendSignature,
      cardDesign: parsed.data.cardDesign ?? bot.businessCard?.cardDesign,
    };
    bot.changes.unshift('刚刚 · 更新了 Bot 电子名片与自动签名档配置');
    return clone(bot);
  }

  // 14. V2.1: Mail Templates CRUD
  async listMailTemplates(): Promise<MailTemplate[]> {
    return clone(this.store.mailTemplates);
  }

  async saveMailTemplate(input: UpsertMailTemplateInput): Promise<MailTemplate> {
    this.assertControlPlaneOnline();
    const parsed = UpsertMailTemplateInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '邮件模板参数校验未通过');
    }
    const nowLabel = new Date().toISOString().slice(0, 16).replace('T', ' ');
    const id = parsed.data.id || `tpl_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const record: MailTemplate = MailTemplateSchema.parse({
      id,
      name: parsed.data.name,
      category: parsed.data.category,
      subjectTemplate: parsed.data.subjectTemplate,
      bodyTemplate: parsed.data.bodyTemplate,
      appendBotSignature: parsed.data.appendBotSignature,
      visualDesign: parsed.data.visualDesign,
      updatedAt: nowLabel,
      updatedBy: this.store.session.name,
    });
    const idx = this.store.mailTemplates.findIndex((t) => t.id === id);
    if (idx >= 0) {
      this.store.mailTemplates[idx] = record;
    } else {
      this.store.mailTemplates.unshift(record);
    }
    return clone(record);
  }

  async deleteMailTemplate(templateId: string): Promise<void> {
    this.assertControlPlaneOnline();
    this.store.mailTemplates = this.store.mailTemplates.filter((t) => t.id !== templateId);
  }

  // 15. V2.2: AI Dual-Engine Studio (Mock builtin_engine)
  async generateMailTemplateWithAi(
    input: GenerateMailTemplateRequest,
  ): Promise<GenerateMailTemplateResponse> {
    const preset =
      input.preferredPreset ??
      (/雷达|深色|暗黑|dark/i.test(input.prompt)
        ? 'radar_dark'
        : /正式|通知|函/i.test(input.prompt)
          ? 'official_letter'
          : 'business_rfq');
    const design = createVisualPresetById(
      preset,
      input.brandTitle || this.store.enterpriseProfile.orgName,
    );
    if (input.themeMode) {
      design.themeMode = input.themeMode;
    }
    if (design.blocks[0]?.type === 'headline') {
      design.blocks[0] = {
        ...design.blocks[0],
        text: `关于「${input.prompt.slice(0, 32)}」的商务通知`,
      };
    }
    return GenerateMailTemplateResponseSchema.parse({
      engineSource: 'builtin_engine',
      name: `${input.prompt.slice(0, 18)}模板`,
      category: input.category ?? 'rfq',
      subjectTemplate: `【视觉模板】${input.prompt.slice(0, 36)}`,
      bodyTemplate: compileVisualMailTemplateToText(design),
      visualDesign: design,
      compiledHtml: compileVisualMailTemplateToHtml(design),
    });
  }

  async generateBusinessCardsWithAi(
    input: GenerateBusinessCardsRequest,
  ): Promise<GenerateBusinessCardsResponse> {
    const seed = {
      displayName: input.displayName,
      roleTitle: input.roleTitle,
      orgName: input.orgName,
      mailbox: input.mailbox || 'rfq-01@company.example',
      verifyPhone: input.verifyPhone,
      website: input.website || 'https://www.company.example',
      boundarySummary: input.boundarySummary,
      logoUrl: input.logoUrl?.trim() || undefined,
    };
    return GenerateBusinessCardsResponseSchema.parse({
      engineSource: 'builtin_engine',
      candidates: [
        {
          id: 'cand_minimal_1',
          title: '极简留白官方版',
          styleTag: '经典白底 · 清晰克制',
          canvas: buildBusinessCardCanvasPreset('minimal_white', seed),
        },
        {
          id: 'cand_dark_2',
          title: '深空科技旗舰版',
          styleTag: '暗黑高对比 · 现代感',
          canvas: buildBusinessCardCanvasPreset('tech_dark', seed),
        },
        {
          id: 'cand_split_3',
          title: '双栏品牌名片版',
          styleTag: '左品牌栏 + 右联系信息',
          canvas: buildBusinessCardCanvasPreset('classic_split', seed),
        },
      ],
    });
  }

  // 16. V2.2: X.509 Certificate & Handshake
  async issueBotCertificate(botId: string): Promise<BotCertificatePublicInfo> {
    this.assertControlPlaneOnline();
    const bot = this.findBot(botId);
    if (!bot) throw new Error('未找到该 Bot');
    if (bot.status !== 'active') throw new Error('仅运行中的 Bot 可签发加密证书');
    const nowIso = new Date().toISOString();
    const cert = BotCertificatePublicInfoSchema.parse({
      certId: `cert_mock_${Date.now()}`,
      botId: bot.id,
      serialNumber: `${Date.now().toString(16).toUpperCase()}FF`,
      algorithm: 'Ed25519',
      subjectDn: `CN=${bot.mailbox}, OU=${bot.name}, O=${bot.org}`,
      publicKeyPem:
        '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMockRotatedPublicKey0000000000000000000000=\n-----END PUBLIC KEY-----',
      certificatePem:
        '-----BEGIN CERTIFICATE-----\nMIIBMockRotatedX509Certificate0000000000000000000000000000=\n-----END CERTIFICATE-----',
      sha256Fingerprint:
        'B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:A1:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:22',
      notBefore: nowIso,
      notAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
      status: 'active',
    });
    bot.certificate = cert;
    return clone(cert);
  }

  async handshakeBotCertificate(
    botId: string,
    challenge: string,
  ): Promise<BotCertificateHandshakeResult> {
    const bot = this.findBot(botId);
    if (!bot || bot.status !== 'active' || !bot.certificate || bot.certificate.status !== 'active') {
      throw new Error('证书已吊销，握手验证失败');
    }
    return BotCertificateHandshakeResultSchema.parse({
      verified: true,
      certId: bot.certificate.certId,
      botId: bot.id,
      algorithm: bot.certificate.algorithm,
      sha256Fingerprint: bot.certificate.sha256Fingerprint,
      serialNumber: bot.certificate.serialNumber,
      challenge,
      signatureBase64: btoa(`sig:${bot.id}:${challenge.slice(0, 16)}`),
      verifiedAt: new Date().toISOString(),
    });
  }

  // 17. V2.2: Internal Bot Forward
  async internalForwardToBot(
    input: InternalForwardToBotRequest,
  ): Promise<InternalForwardToBotResult> {
    this.assertControlPlaneOnline();
    const parsed = InternalForwardToBotRequestSchema.parse(input);
    if (parsed.externalRecipients && parsed.externalRecipients.length > 0) {
      throw new Error('企业内部转发严禁携带任何外部收件人或外部抄送');
    }
    const source = this.store.threads.find((t) => t.id === parsed.sourceThreadId);
    if (!source) throw new Error('未找到源邮件会话');
    const targetBot = this.store.bots.find((b) => b.id === parsed.targetBotId);
    if (!targetBot || targetBot.status !== 'active') {
      throw new Error('仅允许转发至同企业运行中的内部 Bot');
    }
    const prevHop = Math.max(source.internalForwardMeta?.hopCount ?? 0, parsed.hopCount ?? 0);
    const nextHop = prevHop + 1;
    const prevVisited = Array.from(
      new Set([
        ...(source.internalForwardMeta?.visitedBotIds ?? []),
        ...(parsed.visitedBotIds ?? []),
      ]),
    );
    if (nextHop > 3) {
      throw new Error(`防死循环熔断触发：内部转发跳数已超过上限（最多 3 跳，当前第 ${nextHop} 跳）`);
    }
    if (prevVisited.includes(targetBot.id)) {
      throw new Error(`防死循环熔断触发：检测到环路转发（${targetBot.name} 已在本次转发链中）`);
    }
    const visitedBotIds = [...prevVisited, targetBot.id];
    const nowIso = new Date().toISOString();
    const noteText = parsed.internalNote.trim() || '请内部协同跟进以下摘要。';
    const newThread: MailThread = {
      id: `m_int_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-internal-bot', name: '内部 Bot 转交', color: '#0284c7' }],
      fromName: `${this.store.session.name} → ${targetBot.name}`,
      fromEmail: this.store.session.mailboxAddress,
      participants: [this.store.session.mailboxAddress, targetBot.mailbox],
      timeLabel: nowIso.slice(11, 16),
      subject: `[内部转交] ${source.subject}`,
      snippet: noteText.slice(0, 64),
      verificationLevel: 'E2',
      verifyLabel: '本企业内部纯内链（已断外链）',
      botHandling: true,
      botId: targetBot.id,
      botName: targetBot.name,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'blue',
      noticeText: `纯内部新线程（第 ${nextHop}/3 跳）：已自动清空全部外部收件人。`,
      messages: [
        {
          id: `msg_int_${Date.now()}`,
          outgoing: false,
          senderDisplay: `${this.store.session.name}（内部转交给 ${targetBot.name}）`,
          senderEmail: this.store.session.mailboxAddress,
          timeLabel: nowIso.slice(11, 16),
          sentAtIso: nowIso,
          bodyText: `【纯内部转交批注（第 ${nextHop}/3 跳）】\n${noteText}\n\n--- 源会话摘要 ---\n${source.snippet}`,
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: `纯内部转发（第 ${nextHop}/3 跳），已物理隔离外部地址。`,
        currentStatus: '纯内部线程，禁止自动外发。',
        coverageGap: '仅限本企业内部协同。',
        inboundDomainCheck: {
          level: 'E2',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '本企业内部纯内链转交。',
        },
      },
      internalForwardMeta: {
        isInternalOnly: true,
        sourceThreadId: source.id,
        targetBotId: targetBot.id,
        targetBotName: targetBot.name,
        targetBotMailbox: targetBot.mailbox,
        hopCount: nextHop,
        maxHops: 3,
        visitedBotIds,
        externalRecipientsStripped: true,
      },
    };
    this.store.threads.unshift(newThread);
    return InternalForwardToBotResultSchema.parse({
      thread: clone(newThread),
      hopCount: nextHop,
      maxHops: 3,
      visitedBotIds,
      externalRecipientsIsolated: true,
      message: `已纯内部转交给「${targetBot.name}」（第 ${nextHop}/3 跳，已自动隔离外部收件人）`,
    });
  }

  // 18. V2.2: Calendar Delegation
  async getCalendarDelegate(): Promise<CalendarDelegation> {
    const bot = this.calendarDelegateBotId
      ? this.store.bots.find((b) => b.id === this.calendarDelegateBotId && b.status === 'active')
      : undefined;
    return CalendarDelegationSchema.parse({
      principalId: this.store.session.principal_id,
      delegateBotId: bot?.id ?? null,
      delegateBotName: bot?.name ?? null,
      delegateBotMailbox: bot?.mailbox ?? null,
      updatedAt: this.calendarDelegateUpdatedAt,
    });
  }

  async setCalendarDelegate(delegateBotId: string | null): Promise<CalendarDelegation> {
    this.assertControlPlaneOnline();
    if (delegateBotId !== null) {
      const bot = this.store.bots.find((b) => b.id === delegateBotId && b.status === 'active');
      if (!bot) throw new Error('仅运行中的本企业 Bot 可委派为行程管家');
    }
    this.calendarDelegateBotId = delegateBotId;
    this.calendarDelegateUpdatedAt = new Date().toISOString();
    return this.getCalendarDelegate();
  }

  // 19. V2.9: Per-Bot Least-Privilege MCP Gateway Credential Issue/Rotate (mock mode)
  async issueBotGatewayToken(
    botId: string,
    options?: { label?: string; expiresInDays?: number },
  ): Promise<IssueBotGatewayTokenResult> {
    this.assertControlPlaneOnline();
    if (this.store.session.role !== 'manager') {
      throw new Error('仅企业审批负责人（manager）有权签发或轮换 Bot 的 MCP 网关凭据');
    }
    const bot = this.store.bots.find((b) => b.id === botId || b.externalBotId === botId);
    if (!bot) throw new Error('未找到该 Bot');
    if (bot.status !== 'active') {
      throw new Error(`仅运行中的 Bot 可签发 MCP 网关凭据，当前状态为「${bot.status}」`);
    }
    const nowIso = new Date().toISOString();
    const rand = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 14)}${Math.random().toString(36).slice(2, 14)}`;
    const gatewayToken = `tlbot_${rand}`;
    const tokenHint = `tlbot_****${gatewayToken.slice(-4)}`;
    const credentialId = `bgc_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const expiresAt =
      options?.expiresInDays && options.expiresInDays > 0
        ? new Date(Date.now() + options.expiresInDays * 24 * 60 * 60 * 1000).toISOString()
        : undefined;
    const revokedPreviousCount = bot.mcpGatewayCredential?.status === 'active' ? 1 : 0;
    bot.mcpGatewayCredential = {
      credentialId,
      tokenHint,
      label: options?.label?.trim() || 'default',
      fencingEpoch: 1,
      status: 'active',
      issuedAt: nowIso,
      ...(expiresAt ? { expiresAt } : {}),
    };
    bot.changes.unshift(`刚刚 · 签发/轮换 MCP 网关凭据（${tokenHint}）`);
    return IssueBotGatewayTokenResultSchema.parse({
      credentialId,
      botId: bot.id,
      botName: bot.name,
      mailbox: bot.mailbox,
      fencingEpoch: 1,
      gatewayToken,
      tokenHint,
      label: options?.label?.trim() || 'default',
      issuedAt: nowIso,
      ...(expiresAt ? { expiresAt } : {}),
      revokedPreviousCount,
      note: '该最小权限 Per-Bot MCP 凭据仅本次展示一次，严禁提交至 Git 或日志；一旦停用或轮换即刻失效。',
    });
  }

  // 21. V2.16: Batch RFC 5545/6047 ICS Calendar Invitations & RSVP (mock mode)
  async previewCalendarInvitation(
    request: CalendarInvitationPreviewRequest,
  ): Promise<CalendarInvitationPreviewResponse> {
    this.assertControlPlaneOnline();
    const parsed = CalendarInvitationPreviewRequestSchema.parse(request);
    const icalUid = parsed.icalUid ?? `tl-ics-mock-${Date.now()}@company.example`;
    const sequence = parsed.sequence ?? 0;
    const organizerEmail = (parsed.organizerEmail || this.store.session.mailboxAddress).toLowerCase();
    const organizerName = parsed.organizerName || this.store.session.name;
    const orgDomain = organizerEmail.split('@')[1] || 'company.example';

    const seen = new Set<string>();
    const attendees = parsed.attendees
      .map((a) => ({
        email: a.email.trim().toLowerCase(),
        name: (a.name ?? '').trim(),
        role: a.role ?? ('REQ-PARTICIPANT' as const),
      }))
      .filter((a) => {
        if (seen.has(a.email)) return false;
        seen.add(a.email);
        return true;
      })
      .map((a) => ({
        ...a,
        isExternal: !a.email.endsWith(`@${orgDomain}`),
      }));

    const attendeeVisibility = parsed.attendeeVisibility ?? 'isolated';
    const digestRaw = computeDeterministicDigest({
      icalUid,
      sequence,
      method: parsed.method,
      title: parsed.title,
      description: parsed.description ?? '',
      location: parsed.location ?? '',
      startIso: parsed.startIso,
      endIso: parsed.endIso,
      tzid: parsed.tzid,
      rrule: parsed.rrule ?? null,
      recurrenceId: parsed.recurrenceId ?? null,
      organizerEmail,
      organizerName: organizerName.trim(),
      attendeeVisibility,
      attendees: [...attendees].sort((x, y) => x.email.localeCompare(y.email)),
    });
    const previewDigest = digestRaw
      .toLowerCase()
      .replace(/[^a-f0-9]/g, '0')
      .padEnd(64, '0')
      .slice(0, 64);

    const internalAttendeeCount = attendees.filter((a) => !a.isExternal).length;
    const externalAttendeeCount = attendees.length - internalAttendeeCount;
    const icsPreview = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//TorchLink//Calendar Invite 2.16//EN',
      `METHOD:${parsed.method}`,
      'BEGIN:VEVENT',
      `UID:${icalUid}`,
      `SEQUENCE:${sequence}`,
      `SUMMARY:${parsed.title}`,
      'END:VEVENT',
      'END:VCALENDAR',
      '',
    ].join('\r\n');

    return CalendarInvitationPreviewResponseSchema.parse({
      icalUid,
      sequence,
      method: parsed.method,
      title: parsed.title,
      description: parsed.description ?? '',
      location: parsed.location ?? '',
      startIso: parsed.startIso,
      endIso: parsed.endIso,
      tzid: parsed.tzid,
      rrule: parsed.rrule ?? null,
      recurrenceId: parsed.recurrenceId ?? null,
      organizerEmail,
      organizerName,
      attendeeVisibility,
      approvalRef: parsed.approvalRef ?? null,
      attendees,
      internalAttendeeCount,
      externalAttendeeCount,
      previewSummary: `预览「${parsed.title}」共 ${attendees.length} 位参会人（内部 ${internalAttendeeCount} 人，外部 ${externalAttendeeCount} 人）`,
      icsPreview,
      previewDigest,
    });
  }

  async confirmCalendarInvitation(
    request: CalendarInvitationConfirmRequest,
    options: { idempotencyKey: string },
  ): Promise<CalendarInvitationRecord> {
    this.assertControlPlaneOnline();
    const key = options?.idempotencyKey?.trim();
    if (!key) throw new Error('确认发送批量日程邀约必须提供 Idempotency-Key');
    const cached = this.calendarInvitationIdempotency.get(key);
    if (cached) return clone(cached);

    const parsed = CalendarInvitationConfirmRequestSchema.parse(request);
    const preview = await this.previewCalendarInvitation(parsed);
    if (preview.previewDigest !== parsed.previewDigest) {
      throw new Error('日程预览摘要不匹配（preview_digest_mismatch）');
    }

    const nowIso = new Date().toISOString();
    const invitationId = `calinv_mock_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const record = CalendarInvitationRecordSchema.parse({
      invitationId,
      deliveryId: invitationId,
      icalUid: preview.icalUid,
      sequence: preview.sequence,
      method: preview.method,
      status: preview.method === 'CANCEL' ? 'cancelled' : 'sent',
      title: preview.title,
      description: preview.description,
      location: preview.location,
      startIso: preview.startIso,
      endIso: preview.endIso,
      tzid: preview.tzid,
      rrule: preview.rrule ?? null,
      recurrenceId: preview.recurrenceId ?? null,
      organizerEmail: preview.organizerEmail,
      organizerName: preview.organizerName,
      previewDigest: preview.previewDigest,
      approvalRef: preview.approvalRef ?? null,
      createdAt: nowIso,
      updatedAt: nowIso,
      attendees: preview.attendees.map((att, idx) => ({
        email: att.email,
        name: att.name,
        role: att.role,
        isExternal: att.isExternal,
        deliveryStatus: 'sent' as const,
        deliveryError: null,
        rfcMessageId: `<tl-ics-${invitationId}-${idx}@company.example>`,
        partstat: 'NEEDS-ACTION' as const,
        replySequence: -1,
        replyComment: null,
        repliedAt: null,
        replyMessageId: null,
        updatedAt: nowIso,
      })),
    });

    this.calendarInvitations.set(invitationId, record);
    this.calendarInvitationIdempotency.set(key, record);
    return clone(record);
  }

  async getCalendarInvitation(invitationId: string): Promise<CalendarInvitationRecord | null> {
    const found = this.calendarInvitations.get(invitationId);
    return found ? clone(found) : null;
  }
}
