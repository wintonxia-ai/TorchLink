import { Readable } from 'node:stream';
import type {
  DirectoryWatermark,
  MailAttachment,
  MailboxSyncHealth,
  PrivateFreeBusyBlock,
  RevocationChannelType,
} from '@torchlink/core-sdk';
import { sanitizePrivateFreeBusyBlocks } from './private-calendar-sanitizer';
import {
  isValidJmapBlobId,
  KernelBlobDownloadError,
  type KernelCalendarPart,
  type KernelCalendarPutRequest,
  type KernelDownloadBlobRequest,
  type KernelDownloadBlobResult,
  type KernelHealthProbe,
  type KernelInboundMessage,
  type KernelProviderRecheckResult,
  type KernelProvisionBotResult,
  type KernelRevocationChannelReceipt,
  type KernelSubmitCalendarInvitationRequest,
  type KernelSubmitEmailRequest,
  type KernelSubmitEmailResult,
  type RawCalendarEventCandidate,
  type SelfHostedMailKernelAdapter,
} from './types';

export interface InMemorySentEmailRecord {
  actionId: string;
  stalwartSubmissionId: string;
  rfc822MessageId: string;
  mailboxAddress: string;
  fromDisplay?: string;
  to: string;
  cc: string[];
  subject: string;
  bodyText: string;
  bodyHtml?: string;
  attachments?: MailAttachment[];
  attachmentBlobs?: Record<string, Buffer>;
  calendarPart?: KernelCalendarPart;
  inReplyTo?: string;
  references?: string[];
  submittedAt: string;
}

export interface InMemoryBotKernelAccount {
  botId: string;
  stalwartAccountId: string;
  mailboxAddress: string;
  appPasswordsActive: boolean;
  oauthGrantsActive: boolean;
  sieveRulesActive: boolean;
  caldavTokensActive: boolean;
  disabled: boolean;
}

/**
 * Deterministic Local Stalwart Protocol Emulator for full-stack BFF + HttpDataAdapter
 * E2E verification without requiring Docker or external cloud SMTP.
 *
 * Fault-injection hooks exist strictly on this in-memory test double instance and are
 * NEVER exposed as production HTTP endpoints.
 */
export class InMemoryStalwartAdapter implements SelfHostedMailKernelAdapter {
  readonly kernelId = 'in-memory-stalwart-emulator';
  readonly trustedAuthservId: string;

  private healthy = true;
  private sentLog: InMemorySentEmailRecord[] = [];
  private inboundQueue: KernelInboundMessage[] = [];
  private botAccounts = new Map<string, InMemoryBotKernelAccount>();
  private calendarEvents = new Map<string, KernelCalendarPutRequest>();
  private rawPrivateCalendarByPrincipal = new Map<string, RawCalendarEventCandidate[]>();
  private blobs = new Map<
    string,
    { bytes: Buffer; contentType: string; mailboxAddress?: string; omitContentLength?: boolean }
  >();

  // Deterministic simulation controls (test harness only)
  private nextSubmitDisconnect: { enabled: boolean; stillDeliveredToSent: boolean } = {
    enabled: false,
    stillDeliveredToSent: false,
  };
  private unconfirmedRevocationChannels = new Set<RevocationChannelType>();
  private submissionAttemptCount = 0;
  private failNextProvisionReason: string | null = null;
  private provisionAttemptCount = 0;
  private unprovisionedMailboxes = new Set<string>();
  private failRecipients = new Map<string, string>();

  constructor(options?: { trustedAuthservId?: string }) {
    this.trustedAuthservId = options?.trustedAuthservId ?? 'mx1.bot.acme.example';

    // Seed realistic raw private calendar items containing sensitive fields to prove physical stripping
    this.rawPrivateCalendarByPrincipal.set('prn_demo_zhangwei', [
      {
        id: 'priv_1',
        date: '2026-12-23',
        startTime: '14:00',
        endTime: '15:00',
        timezone: 'GMT+8',
        busyStatus: 'BUSY',
        source: 'freebusy_only',
        summary: '私人医院复诊（严禁泄露）',
        location: '协和医院门诊楼 3 层',
        description: '个人体检复查报告与病历号 #8891',
        attendees: ['doctor@hospital.example'],
      },
      {
        id: 'priv_2',
        date: '2026-12-24',
        startTime: '16:00',
        endTime: '16:45',
        timezone: 'GMT+8',
        busyStatus: 'OOO',
        source: 'freebusy_only',
      },
    ]);
  }

  /* ---- Test Harness Controls (never wired to HTTP routes) ---- */

  setKernelHealthy(healthy: boolean): void {
    this.healthy = healthy;
  }

  simulateNextSubmissionDisconnect(enabled: boolean, stillDeliveredToSent = false): void {
    this.nextSubmitDisconnect = { enabled, stillDeliveredToSent };
  }

  setUnconfirmedRevocationChannels(channels: RevocationChannelType[]): void {
    this.unconfirmedRevocationChannels = new Set(channels);
  }

  setRawPrivateCalendarEvents(principalId: string, events: RawCalendarEventCandidate[]): void {
    this.rawPrivateCalendarByPrincipal.set(principalId, events);
  }

  setFailNextProvision(reason: string | null): void {
    this.failNextProvisionReason = reason;
  }

  setUnprovisionedMailboxes(emails: string[]): void {
    this.unprovisionedMailboxes = new Set(emails.map((e) => e.trim().toLowerCase()));
  }

  setFailRecipients(entries: Record<string, string>): void {
    this.failRecipients = new Map(
      Object.entries(entries).map(([k, v]) => [k.trim().toLowerCase(), v]),
    );
  }

  getProvisionAttemptCount(): number {
    return this.provisionAttemptCount;
  }

  /**
   * Simulates external supplier MTA delivering mail directly to Stalwart TCP 25
   * even while the TorchLink BFF HTTP server is shut down (decoupled fault domain).
   */
  receiveInboundExternalEmail(message: KernelInboundMessage): void {
    this.inboundQueue.push(message);
  }

  /** Registers an attachment blob in the in-memory kernel emulator for deterministic E2E tests */
  registerBlob(
    blobId: string,
    bytes: Buffer | Uint8Array,
    options?: { contentType?: string; mailboxAddress?: string; omitContentLength?: boolean },
  ): void {
    this.blobs.set(blobId, {
      bytes: Buffer.from(bytes),
      contentType: options?.contentType ?? 'application/octet-stream',
      mailboxAddress: options?.mailboxAddress?.trim().toLowerCase(),
      omitContentLength: options?.omitContentLength,
    });
  }

  getSentEmails(): InMemorySentEmailRecord[] {
    return [...this.sentLog];
  }

  getSubmissionAttemptCount(): number {
    return this.submissionAttemptCount;
  }

  getBotKernelAccount(botId: string): InMemoryBotKernelAccount | undefined {
    return this.botAccounts.get(botId);
  }

  getCalendarEvents(): KernelCalendarPutRequest[] {
    return [...this.calendarEvents.values()];
  }

  /* ---- SelfHostedMailKernelAdapter Implementation ---- */

  async probeHealth(): Promise<KernelHealthProbe> {
    return {
      healthy: this.healthy,
      kernelName: 'Stalwart Community Edition (In-Memory Protocol Emulator)',
      protocol: 'jmap+caldav+management',
      latencyMs: this.healthy ? 6 : 0,
      detail: this.healthy
        ? 'Stalwart JMAP/CalDAV/Management 协议仿真运行正常（与 BFF 独立故障域解耦）'
        : '模拟 Stalwart 内核不可达',
    };
  }

  async getDirectoryWatermarks(_mailboxAddress: string): Promise<DirectoryWatermark[]> {
    const nowLabel = new Date().toISOString().slice(11, 16);
    const state = this.healthy ? 'synced' : 'error';
    return [
      {
        directory: 'INBOX',
        label: '收件箱 (INBOX)',
        state,
        lastSyncedAt: nowLabel,
        uidvalidity: 17345001,
        lagMinutes: 0,
        detail: this.healthy
          ? `JMAP INBOX 水位同步正常（当前内核收件队列 ${this.inboundQueue.length} 封）`
          : '内核不可达',
      },
      {
        directory: 'Sent',
        label: '已发送 (Sent)',
        state,
        lastSyncedAt: nowLabel,
        uidvalidity: 17345002,
        lagMinutes: 0,
        detail: this.healthy
          ? `JMAP Sent 水位同步正常（已受理 ${this.sentLog.length} 封）`
          : '内核不可达',
      },
      {
        directory: 'Drafts',
        label: '草稿箱 (Drafts)',
        state,
        lastSyncedAt: nowLabel,
        uidvalidity: 17345003,
        lagMinutes: 0,
        detail: 'JMAP Drafts 水位正常',
      },
      {
        directory: 'Junk',
        label: '垃圾邮件 (Junk)',
        state,
        lastSyncedAt: nowLabel,
        uidvalidity: 17345004,
        lagMinutes: 0,
        detail: '反垃圾目录已巡检，无误拦记录',
      },
    ];
  }

  async getMailboxSyncHealth(
    mailboxId: string,
    mailboxAddress: string,
  ): Promise<MailboxSyncHealth> {
    const directories = await this.getDirectoryWatermarks(mailboxAddress);
    const nowLabel = new Date().toISOString().slice(11, 16);
    return {
      mailboxId,
      mailboxAddress,
      overallState: this.healthy ? 'synced' : 'error',
      summaryText: this.healthy ? `已同步 · ${nowLabel}` : 'Stalwart 内核暂不可达',
      lastSyncedAt: nowLabel,
      directories,
    };
  }

  async providerRecheck(
    mailboxAddress: string,
    sinceIso?: string,
  ): Promise<KernelProviderRecheckResult> {
    if (!this.healthy) {
      return {
        ok: false,
        hasNewExternalInboundAfterBaseline: false,
        detail: 'Stalwart 内核不可达，fail-closed 阻断发信',
      };
    }
    if (this.unprovisionedMailboxes.has(mailboxAddress.trim().toLowerCase())) {
      return {
        ok: false,
        hasNewExternalInboundAfterBaseline: false,
        detail: `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局发件身份，请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`,
      };
    }
    const newer = sinceIso
      ? this.inboundQueue.some((msg) => msg.sentAtIso > sinceIso)
      : false;
    return {
      ok: true,
      hasNewExternalInboundAfterBaseline: newer,
      detail: 'JMAP provider_recheck 通过',
    };
  }

  async submitEmail(request: KernelSubmitEmailRequest): Promise<KernelSubmitEmailResult> {
    this.submissionAttemptCount += 1;
    if (this.unprovisionedMailboxes.has(request.mailboxAddress.trim().toLowerCase())) {
      return {
        outcome: 'rejected',
        rejectReason: 'sender_identity_not_found',
        rfc822MessageId: request.rfc822MessageId,
        detail: `当前发件邮箱（${request.mailboxAddress}）尚未开通企业邮局发件身份（精确匹配的 JMAP Identity 不存在）`,
      };
    }
    const failReason = this.failRecipients.get(request.to.trim().toLowerCase());
    if (failReason) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: failReason,
      };
    }
    if (!this.healthy) {
      return {
        outcome: 'in_flight_unknown',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'Stalwart JMAP 连接不可用，已锁定 in_flight_unknown（0 自动重试）',
      };
    }

    const clonedBlobs = request.attachmentBlobs
      ? Object.fromEntries(
          Object.entries(request.attachmentBlobs).map(([key, bytes]) => [key, Buffer.from(bytes)]),
        )
      : undefined;

    if (this.nextSubmitDisconnect.enabled) {
      const stillDelivered = this.nextSubmitDisconnect.stillDeliveredToSent;
      this.nextSubmitDisconnect = { enabled: false, stillDeliveredToSent: false };
      if (stillDelivered) {
        this.sentLog.push({
          actionId: request.actionId,
          stalwartSubmissionId: `sub_late_${Date.now()}`,
          rfc822MessageId: request.rfc822MessageId,
          mailboxAddress: request.mailboxAddress,
          fromDisplay: request.fromDisplay,
          to: request.to,
          cc: request.cc ?? [],
          subject: request.subject,
          bodyText: request.bodyText,
          bodyHtml: request.bodyHtml,
          attachments: request.attachments.map((att) => ({ ...att })),
          ...(clonedBlobs ? { attachmentBlobs: clonedBlobs } : {}),
          calendarPart: request.calendarPart,
          inReplyTo: request.inReplyTo,
          ...(request.references && request.references.length > 0
            ? { references: [...request.references] }
            : {}),
          submittedAt: new Date().toISOString(),
        });
      }
      return {
        outcome: 'in_flight_unknown',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'JMAP EmailSubmission/set 末尾断连，投递结果未知（0 自动重试，须人工核查 Sent）',
      };
    }

    const submissionId = `sub_st_${Date.now()}_${this.sentLog.length + 1}`;
    const uploadedAttachmentBlobIds: Record<string, string> = {};
    for (let idx = 0; idx < request.attachments.length; idx += 1) {
      const att = request.attachments[idx]!;
      const rawBytes = clonedBlobs?.[att.id] ?? clonedBlobs?.[att.sha256];
      if (rawBytes && rawBytes.byteLength > 0) {
        const sentBlobId = `blob_sent_${submissionId}_${idx + 1}`;
        this.registerBlob(sentBlobId, rawBytes, {
          contentType: att.contentType || 'application/octet-stream',
          mailboxAddress: request.mailboxAddress,
        });
        uploadedAttachmentBlobIds[att.id] = sentBlobId;
      }
    }

    this.sentLog.push({
      actionId: request.actionId,
      stalwartSubmissionId: submissionId,
      rfc822MessageId: request.rfc822MessageId,
      mailboxAddress: request.mailboxAddress,
      fromDisplay: request.fromDisplay,
      to: request.to,
      cc: request.cc ?? [],
      subject: request.subject,
      bodyText: request.bodyText,
      bodyHtml: request.bodyHtml,
      attachments: request.attachments.map((att) => ({
        ...att,
        ...(uploadedAttachmentBlobIds[att.id]
          ? { blobId: uploadedAttachmentBlobIds[att.id], source: 'stalwart_jmap' as const }
          : {}),
      })),
      ...(clonedBlobs ? { attachmentBlobs: clonedBlobs } : {}),
      calendarPart: request.calendarPart,
      inReplyTo: request.inReplyTo,
      ...(request.references && request.references.length > 0
        ? { references: [...request.references] }
        : {}),
      submittedAt: new Date().toISOString(),
    });

    return {
      outcome: 'accepted',
      stalwartSubmissionId: submissionId,
      rfc822MessageId: request.rfc822MessageId,
      ...(Object.keys(uploadedAttachmentBlobIds).length > 0 ? { uploadedAttachmentBlobIds } : {}),
      detail: `Stalwart JMAP 已原子落盘 Sent 并受理外发 (${submissionId})`,
    };
  }

  async submitCalendarInvitationEmail(
    request: KernelSubmitCalendarInvitationRequest,
  ): Promise<KernelSubmitEmailResult> {
    return this.submitEmail({
      actionId: request.actionId,
      mailboxAddress: request.mailboxAddress,
      fromDisplay: request.fromDisplay,
      to: request.to,
      subject: request.subject,
      bodyText: request.bodyText,
      bodyHtml: request.bodyHtml,
      calendarPart: request.calendarPart,
      attachments: [],
      rfc822MessageId: request.rfc822MessageId,
    });
  }

  async hasMessageInSent(_mailboxAddress: string, rfc822MessageId: string): Promise<boolean> {
    return this.sentLog.some((item) => item.rfc822MessageId === rfc822MessageId);
  }

  async listInboundMessages(
    mailboxAddress: string,
    options?: { limit?: number },
  ): Promise<KernelInboundMessage[]> {
    const lower = mailboxAddress.toLowerCase();
    const matched = this.inboundQueue.filter(
      (m) =>
        m.toEmail.toLowerCase() === lower ||
        (m.toEmails?.some((e) => e.toLowerCase() === lower) ?? false) ||
        (m.ccEmails?.some((e) => e.toLowerCase() === lower) ?? false),
    );
    if (typeof options?.limit === 'number' && Number.isInteger(options.limit) && options.limit > 0) {
      return matched.slice(-options.limit);
    }
    return matched;
  }

  async downloadBlob(request: KernelDownloadBlobRequest): Promise<KernelDownloadBlobResult> {
    if (!isValidJmapBlobId(request.blobId)) {
      throw new KernelBlobDownloadError(
        'invalid_blob_id',
        400,
        'invalid_blob_id',
        '附件 blobId 格式不合法，已拒绝下载',
      );
    }
    const entry = this.blobs.get(request.blobId);
    if (!entry) {
      throw new KernelBlobDownloadError(
        'blob_unavailable',
        409,
        'attachment_blob_unavailable',
        '邮局内核中未找到该附件实体或已过期清理',
      );
    }
    if (
      entry.mailboxAddress &&
      entry.mailboxAddress !== request.mailboxAddress.trim().toLowerCase()
    ) {
      throw new KernelBlobDownloadError(
        'identity_mismatch',
        403,
        'mailbox_identity_mismatch',
        '当前邮箱与目标附件归属邮箱身份不匹配',
      );
    }
    if (!entry.omitContentLength && entry.bytes.byteLength > request.maxBytes) {
      throw new KernelBlobDownloadError(
        'blob_too_large',
        413,
        'attachment_too_large',
        `附件大小 (${entry.bytes.byteLength} 字节) 超过允许下载上限 (${request.maxBytes} 字节)`,
      );
    }

    const chunkSize = 16 * 1024;
    let offset = 0;
    let totalRead = 0;
    const bytes = entry.bytes;
    const maxBytes = request.maxBytes;

    const stream = new Readable({
      read() {
        if (offset >= bytes.byteLength) {
          this.push(null);
          return;
        }
        const nextEnd = Math.min(offset + chunkSize, bytes.byteLength);
        const slice = bytes.subarray(offset, nextEnd);
        offset = nextEnd;
        totalRead += slice.byteLength;
        if (totalRead > maxBytes) {
          this.destroy(
            new KernelBlobDownloadError(
              'blob_too_large',
              413,
              'attachment_too_large',
              `附件流式读取字节数超过允许下载上限 (${maxBytes} 字节)`,
            ),
          );
          return;
        }
        this.push(slice);
      },
    });

    return {
      stream,
      contentType: entry.contentType,
      contentLength: entry.omitContentLength ? undefined : entry.bytes.byteLength,
      abort: () => {
        stream.destroy();
      },
    };
  }

  async queryPrivateFreeBusy(
    principalId: string,
    _weekStart: string,
    _weekEnd: string,
  ): Promise<PrivateFreeBusyBlock[]> {
    const normalized = principalId.trim().toLowerCase();
    const localPart = normalized.includes('@') ? normalized.split('@')[0] : normalized;
    const aliasKey =
      localPart === 'procurement' ? 'prn_demo_zhangwei' : principalId;
    const raw =
      this.rawPrivateCalendarByPrincipal.get(principalId) ??
      this.rawPrivateCalendarByPrincipal.get(aliasKey) ??
      [];
    // Physical zero-leak stripping on ingest
    return sanitizePrivateFreeBusyBlocks(raw);
  }

  async putCalendarEventAndImip(
    request: KernelCalendarPutRequest,
  ): Promise<{ synced: boolean; icalUid: string }> {
    this.calendarEvents.set(request.icalUid, request);
    return { synced: this.healthy, icalUid: request.icalUid };
  }

  async provisionBotAccount(params: {
    botId: string;
    internalAgentId: string;
    legalEntityId: string;
    mailboxAddress: string;
    internalSecret?: string;
  }): Promise<KernelProvisionBotResult> {
    this.provisionAttemptCount += 1;
    if (this.failNextProvisionReason) {
      const reason = this.failNextProvisionReason;
      this.failNextProvisionReason = null;
      throw new Error(reason);
    }
    const stalwartAccountId = params.internalAgentId.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
    this.botAccounts.set(params.botId, {
      botId: params.botId,
      stalwartAccountId,
      mailboxAddress: params.mailboxAddress,
      appPasswordsActive: true,
      oauthGrantsActive: true,
      sieveRulesActive: true,
      caldavTokensActive: true,
      disabled: false,
    });
    return {
      stalwartAccountId,
      provisionedMailbox: params.mailboxAddress,
      credentialSlotId: `slot_${stalwartAccountId}`,
    };
  }

  async revokeBotCredentialsParallel(params: {
    botId: string;
    stalwartAccountId: string;
    mailboxAddress: string;
    authorizationEndedAt: string;
    internalBlockedAt: string;
  }): Promise<KernelRevocationChannelReceipt[]> {
    const submittedAt = new Date().toISOString();
    const acct = this.botAccounts.get(params.botId);
    if (acct) {
      acct.disabled = true;
      if (!this.unconfirmedRevocationChannels.has('app_password')) {
        acct.appPasswordsActive = false;
      }
      if (!this.unconfirmedRevocationChannels.has('oauth_token_consent')) {
        acct.oauthGrantsActive = false;
      }
      if (!this.unconfirmedRevocationChannels.has('forwarding_filter_rule')) {
        acct.sieveRulesActive = false;
      }
      if (!this.unconfirmedRevocationChannels.has('caldav_token')) {
        acct.caldavTokensActive = false;
      }
    }

    const buildReceipt = (
      channelType: RevocationChannelType,
      confirmedDetail: string,
      unknownDetail: string,
    ): KernelRevocationChannelReceipt => {
      const isUnknown = this.unconfirmedRevocationChannels.has(channelType);
      const receiptAt = new Date().toISOString();
      if (isUnknown) {
        return {
          channelType,
          state: 'pending_verification',
          confirmedByKernel: false,
          submittedAt,
          providerAcceptedAt: null,
          providerReceiptAt: null,
          detail: unknownDetail,
        };
      }
      return {
        channelType,
        state: 'revoked_confirmed',
        confirmedByKernel: true,
        submittedAt,
        providerAcceptedAt: receiptAt,
        providerReceiptAt: receiptAt,
        detail: confirmedDetail,
      };
    };

    return [
      buildReceipt(
        'app_password',
        'Stalwart Management API 已确认删除该 Bot 全部 App Password（与 OAuth 独立吊销）',
        'App Password 吊销回执未获内核实证（unknown），请核查 Stalwart 后台',
      ),
      buildReceipt(
        'oauth_token_consent',
        'Stalwart Management API 已并行吊销全部 OAuth 2.0 Grant',
        'OAuth Grant 吊销回执未获内核实证（unknown），待重试或人工核查',
      ),
      buildReceipt(
        'active_session',
        'BFF fencing_epoch 已毫秒级阻断 + Stalwart connections/kick 返回 2xx 确认断链',
        '单节点 Stalwart 未返回 connections/kick 实证回执（诚实标记 unknown；BFF fencing_epoch 已阻断全部新动作）',
      ),
      buildReceipt(
        'forwarding_filter_rule',
        '已清理并核验该 Bot 无残留 Sieve 自动转发或隐藏过滤规则',
        'Sieve 规则清理未获内核实证（unknown），需人工核查',
      ),
      buildReceipt(
        'caldav_token',
        '已吊销该 Bot 的 CalDAV 日历同步凭据并获内核实证',
        'CalDAV 凭据吊销未获内核实证（unknown）',
      ),
      buildReceipt(
        'mailbox_human_usability',
        `已确认岗位邮箱 ${params.mailboxAddress} 保持人工 IMAPS/SMTPS/Webmail 正常收发`,
        `无法确认岗位邮箱 ${params.mailboxAddress} 人工可用性（unknown）`,
      ),
    ];
  }
}
