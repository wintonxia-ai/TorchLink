import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  CapabilityAssertion,
  SmtpCapabilitySection,
  SupportLevel,
} from '@torchlink/core-sdk/provider-capability';
import {
  assertRecipientsAllowed,
  formatSpikeSubject,
  getSpikeSubjectTag,
  type SendBudgetGuard,
} from '../guardrails';
import { MinimalImapClient } from '../protocols/imap-client';
import {
  extractDomainFromAddress,
  getFirstHeaderValue,
  parseDsnBounce,
  parseHeadersInOrder,
  type ParsedDsnBounce,
} from '../protocols/rfc5322';
import { MinimalSmtpClient, type SmtpSendResult } from '../protocols/smtp-client';
import type { AccountEndpointConfig } from '../types';

export interface M3SmtpProbeOptions {
  runId: string;
  sender: AccountEndpointConfig;
  recipient: AccountEndpointConfig;
  sentFolderName: string | null;
  guard: SendBudgetGuard;
  enableDsnBounceProbe?: boolean;
  dsnTestNonexistentAddr?: string;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  pollTimeoutMs?: number;
  pollIntervalMs?: number;
  rejectUnauthorized?: boolean;
}

export interface M3SmtpProbeResult {
  section: SmtpCapabilitySection;
  assertions: CapabilityAssertion[];
  sendResult: SmtpSendResult | null;
  dsnParsed: ParsedDsnBounce | null;
}

export async function runM3SmtpProbe(
  options: M3SmtpProbeOptions,
): Promise<M3SmtpProbeResult> {
  const {
    runId,
    sender,
    recipient,
    sentFolderName,
    guard,
    enableDsnBounceProbe = false,
    dsnTestNonexistentAddr,
    connectTimeoutMs = 10_000,
    cmdTimeoutMs = 15_000,
    pollTimeoutMs = 60_000,
    pollIntervalMs = 2_000,
    rejectUnauthorized = true,
  } = options;

  if (!sender.smtpHost || !sender.smtpPort) {
    throw new Error('M3 SMTP probe requires sender SMTP host and port.');
  }

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];

  const senderDomain = extractDomainFromAddress(sender.email) ?? 'spike.invalid';
  const customMessageId = `<tl-spike-m3-${runId}@${senderDomain}>`;
  const subject = formatSpikeSubject(runId, 'SmtpProbe');

  let ehloExtensions: string[] = [];
  let smtpUtf8: SupportLevel = 'unknown';
  let dsnExtension: SupportLevel = 'unknown';
  let maxMessageSizeBytes: number | null = null;
  let sendResult: SmtpSendResult | null = null;

  const smtp = new MinimalSmtpClient({
    host: sender.smtpHost,
    port: sender.smtpPort,
    tls: sender.smtpTls ?? true,
    connectTimeoutMs,
    cmdTimeoutMs,
    rejectUnauthorized,
  });

  const sentAtMs = Date.now();
  try {
    await smtp.connect();
    const ehlo = await smtp.ehlo(senderDomain);
    ehloExtensions = ehlo.extensions;
    smtpUtf8 = ehlo.smtpUtf8 ? 'supported' : 'unsupported';
    dsnExtension = ehlo.dsn ? 'supported' : 'unsupported';
    maxMessageSizeBytes = ehlo.maxSizeBytes;
    evidenceRefs.push(`m3:ehlo:smtputf8=${smtpUtf8}:dsn=${dsnExtension}`);

    const authRes = await smtp.authPlain(sender.email, sender.authSecret);
    if (authRes.code !== 235) {
      throw new Error(`SMTP AUTH failed: ${authRes.raw}`);
    }

    const rawMsg = [
      `From: <${sender.email}>`,
      `To: <${recipient.email}>`,
      `Subject: ${subject}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: ${customMessageId}`,
      `X-TorchLink-Probe-Ref: ${runId}`,
      `MIME-Version: 1.0`,
      `Content-Type: text/plain; charset=UTF-8`,
      ``,
      `TorchLink Provider Capability Spike M3 SMTP probe (${runId}).`,
    ].join('\r\n');

    sendResult = await smtp.sendMessage(
      guard,
      { from: sender.email, to: [recipient.email] },
      rawMsg,
    );
    evidenceRefs.push(
      `m3:submit:${sendResult.outcome}:label=${sendResult.honestUiLabel}:code=${sendResult.finalCode ?? 'none'}`,
    );

    assertions.push({
      id: 'smtp.submission_outcome',
      module: 'smtp',
      status:
        sendResult.outcome === 'accepted_by_provider'
          ? 'pass'
          : sendResult.outcome === 'in_flight_unknown'
            ? 'unverified'
            : 'fail',
      evidenceRef: `m3:phase=${sendResult.phase}`,
      summary: `SMTP submission outcome=${sendResult.outcome} (${sendResult.honestUiLabel}).`,
    });
  } finally {
    await smtp.quit();
  }

  // Poll Sent folder (without IMAP APPEND) & recipient INBOX
  let autoArchiveToSent: boolean | 'unknown' = 'unknown';
  let sentArchiveLatencyMs: number | null = null;
  let customMessageIdPreservedInSent: 'preserved' | 'rewritten' | 'unknown' = 'unknown';
  let customMessageIdPreservedInInbox: 'preserved' | 'rewritten' | 'unknown' = 'unknown';
  let customTrackingHeaderPreserved: boolean | 'unknown' = 'unknown';

  const searchTag = getSpikeSubjectTag(runId);

  if (sendResult?.outcome === 'accepted_by_provider' && sentFolderName) {
    const deadline = Date.now() + pollTimeoutMs;
    while (Date.now() < deadline && autoArchiveToSent === 'unknown') {
      const imap = new MinimalImapClient({
        host: sender.imapHost,
        port: sender.imapPort,
        tls: sender.imapTls,
        connectTimeoutMs,
        cmdTimeoutMs,
        rejectUnauthorized,
      });
      try {
        await imap.connect();
        const loginRes = await imap.login(sender.email, sender.authSecret);
        if (loginRes.status === 'OK') {
          try {
            await imap.examine(sentFolderName);
          } catch {
            await imap.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
            await imap.examine(sentFolderName);
          }
          const uids = await imap.uidSearchSubject(searchTag);
          for (const uid of [...uids].reverse()) {
            const hdr = await imap.uidFetchPeekHeader(uid);
            const parsed = parseHeadersInOrder(hdr);
            const subj = getFirstHeaderValue(parsed, 'subject');
            if (subj?.includes('SmtpProbe') && subj.includes(searchTag)) {
              autoArchiveToSent = true;
              sentArchiveLatencyMs = Math.max(0, Date.now() - sentAtMs);
              const seenMsgId = getFirstHeaderValue(parsed, 'message-id')?.trim();
              customMessageIdPreservedInSent =
                seenMsgId === customMessageId ? 'preserved' : 'rewritten';
              break;
            }
          }
        }
      } finally {
        await imap.logout();
      }
      if (autoArchiveToSent === 'unknown' && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, deadline - Date.now())));
      }
    }
    if (autoArchiveToSent === 'unknown') {
      autoArchiveToSent = false;
    }
    evidenceRefs.push(
      `m3:sent_archive=${autoArchiveToSent}:latency=${sentArchiveLatencyMs ?? 'n/a'}:msgid=${customMessageIdPreservedInSent}`,
    );
  }

  // Check recipient INBOX for Message-ID & tracking header preservation
  if (sendResult?.outcome === 'accepted_by_provider') {
    const deadline = Date.now() + pollTimeoutMs;
    while (Date.now() < deadline && customMessageIdPreservedInInbox === 'unknown') {
      const imap = new MinimalImapClient({
        host: recipient.imapHost,
        port: recipient.imapPort,
        tls: recipient.imapTls,
        connectTimeoutMs,
        cmdTimeoutMs,
        rejectUnauthorized,
      });
      try {
        await imap.connect();
        const loginRes = await imap.login(recipient.email, recipient.authSecret);
        if (loginRes.status === 'OK') {
          try {
            await imap.examine('INBOX');
          } catch {
            await imap.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
            await imap.examine('INBOX');
          }
          const uids = await imap.uidSearchSubject(searchTag);
          for (const uid of [...uids].reverse()) {
            const hdr = await imap.uidFetchPeekHeader(uid);
            const parsed = parseHeadersInOrder(hdr);
            const subj = getFirstHeaderValue(parsed, 'subject');
            if (subj?.includes('SmtpProbe') && subj.includes(searchTag)) {
              const seenMsgId = getFirstHeaderValue(parsed, 'message-id')?.trim();
              const seenTrack = getFirstHeaderValue(parsed, 'x-torchlink-probe-ref')?.trim();
              customMessageIdPreservedInInbox =
                seenMsgId === customMessageId ? 'preserved' : 'rewritten';
              customTrackingHeaderPreserved = seenTrack === runId;
              break;
            }
          }
        }
      } finally {
        await imap.logout();
      }
      if (customMessageIdPreservedInInbox === 'unknown' && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, deadline - Date.now())));
      }
    }
  }

  // Optional DSN bounce probe (disabled by default; strictly whitelist-guarded)
  let dsnBounceFormat: SmtpCapabilitySection['dsnBounceFormat'] = 'unknown';
  let dsnParsed: ParsedDsnBounce | null = null;
  if (enableDsnBounceProbe && dsnTestNonexistentAddr) {
    assertRecipientsAllowed(guard.allowedRecipients, [dsnTestNonexistentAddr]);
    const dsnSmtp = new MinimalSmtpClient({
      host: sender.smtpHost,
      port: sender.smtpPort,
      tls: sender.smtpTls ?? true,
      connectTimeoutMs,
      cmdTimeoutMs,
      rejectUnauthorized,
    });
    try {
      await dsnSmtp.connect();
      await dsnSmtp.ehlo(senderDomain);
      await dsnSmtp.authPlain(sender.email, sender.authSecret);
      const dsnMsg = [
        `From: <${sender.email}>`,
        `To: <${dsnTestNonexistentAddr}>`,
        `Subject: ${formatSpikeSubject(runId, 'DsnBounceProbe')}`,
        `Date: ${new Date().toUTCString()}`,
        `Message-ID: <tl-spike-dsn-${runId}@${senderDomain}>`,
        ``,
        `Controlled DSN probe.`,
      ].join('\r\n');
      await dsnSmtp.sendMessage(
        guard,
        {
          from: sender.email,
          to: [dsnTestNonexistentAddr],
          dsnNotify: dsnExtension === 'supported' ? 'FAILURE,DELAY' : undefined,
          dsnRet: dsnExtension === 'supported' ? 'HDRS' : undefined,
          dsnEnvid: dsnExtension === 'supported' ? `tl-${runId}` : undefined,
        },
        dsnMsg,
      );
    } finally {
      await dsnSmtp.quit();
    }

    const bounceDeadline = Date.now() + Math.min(pollTimeoutMs, 15_000);
    while (Date.now() < bounceDeadline && !dsnParsed) {
      const imap = new MinimalImapClient({
        host: sender.imapHost,
        port: sender.imapPort,
        tls: sender.imapTls,
        connectTimeoutMs,
        cmdTimeoutMs,
        rejectUnauthorized,
      });
      try {
        await imap.connect();
        const loginRes = await imap.login(sender.email, sender.authSecret);
        if (loginRes.status === 'OK') {
          try {
            await imap.examine('INBOX');
          } catch {
            await imap.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
            await imap.examine('INBOX');
          }
          const uids = await imap.uidSearchSubject(searchTag);
          for (const uid of [...uids].reverse()) {
            const raw = await imap.uidFetchPeekRaw(uid);
            const parsedBounce = parseDsnBounce(raw);
            if (parsedBounce.isRfc3464) {
              dsnParsed = parsedBounce;
              dsnBounceFormat = 'rfc3464_standard';
              break;
            }
          }
        }
      } finally {
        await imap.logout();
      }
      if (!dsnParsed && Date.now() < bounceDeadline) {
        await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, 500)));
      }
    }
    evidenceRefs.push(`m3:dsn_bounce_format=${dsnBounceFormat}`);
  }

  const customMessageIdPreserved: SmtpCapabilitySection['customMessageIdPreserved'] =
    customMessageIdPreservedInInbox === 'preserved' &&
    (customMessageIdPreservedInSent === 'preserved' || customMessageIdPreservedInSent === 'unknown')
      ? 'preserved'
      : customMessageIdPreservedInInbox === 'rewritten' ||
          customMessageIdPreservedInSent === 'rewritten'
        ? 'rewritten'
        : 'unknown';

  const section: SmtpCapabilitySection = {
    status: sendResult?.outcome === 'accepted_by_provider' ? 'pass' : 'unverified',
    ehloExtensions,
    smtpUtf8,
    dsnExtension,
    maxMessageSizeBytes,
    customMessageIdPreserved,
    customTrackingHeaderPreserved,
    autoArchiveToSent,
    sentArchiveLatencyMs,
    dsnBounceFormat,
    conservativeRateCapPerHour: 100,
    inFlightUnknownLockVerified: 'unverified',
    falseDeliveryClaimDetected: false,
    duplicateSubmitDetected: false,
    evidenceRefs,
  };

  return { section, assertions, sendResult, dsnParsed };
}

/* ==================== RED-TEAM CASE 4: DISK-PERSISTENT IN-FLIGHT & DSN LEDGER ==================== */

export type RecipientDeliveryStatus =
  | 'pending_submit'
  | 'accepted_delivery_unknown'
  | 'in_flight_unknown'
  | 'rejected'
  | 'bounced_failed'
  | 'delivered_dsn_confirmed';

export interface RecipientSubmissionRecord {
  recipient: string;
  status: RecipientDeliveryStatus;
  uiLabel: string;
  deliveryConfirmed: boolean;
  readConfirmed: false;
  diagnostic?: string;
}

export interface SubmissionActionRecord {
  actionId: string;
  submitAttemptCount: number;
  overallStatus: 'accepted_by_provider' | 'in_flight_unknown' | 'rejected' | 'partial_failure';
  honestUiLabel: string;
  lockedAgainstResend: boolean;
  recipients: Record<string, RecipientSubmissionRecord>;
}

/**
 * Atomic disk-backed, crash/restart-safe send ledger enforcing Red-Team Case 4 invariants:
 * - Persists lock state atomically to disk (write tmp + rename) BEFORE wire I/O so an abrupt crash
 *   and fresh process reload produces strictly 0 additional submissions.
 * - Only explicit final 250 marks "邮件服务已受理" (still deliveryConfirmed=false without DSN).
 * - Missing final result locks as "正在核对，请勿重发".
 * - Late RFC 3464 bounce updates ONLY the failed recipient(s); delivery never implies read.
 */
export class SendSubmissionLedger {
  private readonly records = new Map<string, SubmissionActionRecord>();
  private readonly filePath?: string;

  constructor(options?: { filePath?: string }) {
    this.filePath = options?.filePath;
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const entries = JSON.parse(raw) as Array<[string, SubmissionActionRecord]>;
      for (const [k, v] of entries) {
        this.records.set(k, v);
      }
    }
  }

  private persistAtomic(): void {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, this.serialize(), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  serialize(): string {
    return JSON.stringify(Array.from(this.records.entries()), null, 2);
  }

  static deserialize(json: string): SendSubmissionLedger {
    const ledger = new SendSubmissionLedger();
    const entries = JSON.parse(json) as Array<[string, SubmissionActionRecord]>;
    for (const [key, value] of entries) {
      ledger.records.set(key, value);
    }
    return ledger;
  }

  static loadFromFile(filePath: string): SendSubmissionLedger {
    return new SendSubmissionLedger({ filePath });
  }

  getAction(actionId: string): SubmissionActionRecord | undefined {
    return this.records.get(actionId);
  }

  async submitOnce(
    actionId: string,
    recipients: readonly string[],
    executor: () => Promise<SmtpSendResult>,
  ): Promise<{ executed: boolean; record: SubmissionActionRecord }> {
    const existing = this.records.get(actionId);
    if (existing) {
      return { executed: false, record: existing };
    }

    const initialRecipients: Record<string, RecipientSubmissionRecord> = {};
    for (const r of recipients) {
      const key = r.trim().toLowerCase();
      initialRecipients[key] = {
        recipient: key,
        status: 'in_flight_unknown',
        uiLabel: '正在核对，请勿重发',
        deliveryConfirmed: false,
        readConfirmed: false,
      };
    }

    const pendingRecord: SubmissionActionRecord = {
      actionId,
      submitAttemptCount: 1,
      overallStatus: 'in_flight_unknown',
      honestUiLabel: '正在核对，请勿重发',
      lockedAgainstResend: true,
      recipients: initialRecipients,
    };

    // Persist lock BEFORE network I/O so crash/restart/double-click yields strictly 0 duplicate submits
    this.records.set(actionId, pendingRecord);
    this.persistAtomic();

    const res = await executor();

    if (res.outcome === 'accepted_by_provider') {
      const rejectedSet = new Set(res.rejectedRecipients.map((x) => x.recipient.toLowerCase()));
      for (const r of Object.values(pendingRecord.recipients)) {
        if (rejectedSet.has(r.recipient)) {
          const rej = res.rejectedRecipients.find(
            (x) => x.recipient.toLowerCase() === r.recipient,
          );
          r.status = 'rejected';
          r.uiLabel = '收件地址被明确拒绝';
          r.diagnostic = rej?.response;
        } else {
          r.status = 'accepted_delivery_unknown';
          r.uiLabel = '已受理，送达未知';
          r.deliveryConfirmed = false;
        }
      }
      pendingRecord.overallStatus =
        res.rejectedRecipients.length > 0 ? 'partial_failure' : 'accepted_by_provider';
      pendingRecord.honestUiLabel =
        res.rejectedRecipients.length > 0
          ? '部分收件人已受理，部分被拒绝'
          : '邮件服务已受理';
    } else if (res.outcome === 'in_flight_unknown') {
      pendingRecord.overallStatus = 'in_flight_unknown';
      pendingRecord.honestUiLabel = '正在核对，请勿重发';
      pendingRecord.lockedAgainstResend = true;
    } else {
      pendingRecord.overallStatus = 'rejected';
      pendingRecord.honestUiLabel = '发送被明确拒绝';
      for (const r of Object.values(pendingRecord.recipients)) {
        r.status = 'rejected';
        r.uiLabel = '发送被明确拒绝';
      }
    }

    this.persistAtomic();
    return { executed: true, record: pendingRecord };
  }

  applyDsnBounce(actionId: string, dsn: ParsedDsnBounce): SubmissionActionRecord {
    const record = this.records.get(actionId);
    if (!record) {
      throw new Error(`Unknown actionId "${actionId}" in SendSubmissionLedger.`);
    }

    for (const item of dsn.recipients) {
      const target = record.recipients[item.finalRecipient.toLowerCase()];
      if (!target) continue;
      if (item.action === 'failed') {
        target.status = 'bounced_failed';
        target.uiLabel = '投递失败（迟到退信已纠正）';
        target.deliveryConfirmed = false;
        target.diagnostic = item.diagnosticCode ?? item.statusCode ?? '5.x.x failed';
      } else if (item.action === 'delivered') {
        target.status = 'delivered_dsn_confirmed';
        target.uiLabel = '已投递（不推定已读）';
        target.deliveryConfirmed = true;
        target.readConfirmed = false;
      }
    }

    const statuses = Object.values(record.recipients).map((r) => r.status);
    if (statuses.some((s) => s === 'bounced_failed' || s === 'rejected')) {
      record.overallStatus = statuses.some(
        (s) => s === 'accepted_delivery_unknown' || s === 'delivered_dsn_confirmed',
      )
        ? 'partial_failure'
        : 'rejected';
    }
    this.persistAtomic();
    return record;
  }
}
