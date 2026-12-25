import crypto from 'node:crypto';
import type { MailMessage, MailSecuritySnapshot, MailThread } from '@torchlink/core-sdk';
import { isTechnicalIdentifierName, sanitizeSenderDisplayName } from '../auth/host-assertion';
import type { IngestInboundEmailInput } from './types';

export const HIGH_RISK_INBOUND_REGEX = /(留货|排产|先留两台|锁货|确认下单|正式下单|同意留货)/;

/**
 * Strips repeated reply/forward prefixes (`Re:`, `Fwd:`, `Fw:`, `回复:`, `转发:`)
 * and normalizes whitespace/case for fallback thread matching.
 */
export function normalizeSubjectForThreading(subject: string): string {
  return subject
    .trim()
    .replace(/^(?:(?:re|fwd?|回复|转发)\s*[:：]\s*)+/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function normalizeRfcIdForLookup(raw: string): string {
  return raw
    .trim()
    .replace(/^<+/, '')
    .replace(/>+$/, '')
    .trim()
    .toLowerCase();
}

export function mergeParticipantsCaseInsensitive(
  existing: string[],
  additions: string[],
): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of [...existing, ...additions]) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      result.push(lower);
    }
  }
  return result;
}

function formatTimeLabel(sentAtIso: string): string {
  const d = new Date(sentAtIso);
  if (Number.isNaN(d.getTime())) {
    return new Date().toISOString().slice(11, 16);
  }
  return d.toISOString().slice(11, 16);
}

function buildSecuritySnapshot(input: IngestInboundEmailInput, merged: boolean): MailSecuritySnapshot {
  const auth = input.authSummary;
  const level = auth?.e1Eligible ? 'E1' : 'E0';
  const spf = auth?.spf ?? 'none';
  const dkim = auth?.dkim ?? 'none';
  const dmarc = auth?.dmarc ?? 'none';
  const summary =
    auth?.summary ?? '外部入站邮件已通过签名验真入箱（发件方企业代表权仍需独立复核）。';

  return {
    atSendTime: `收信时：${summary}`,
    currentStatus: merged
      ? '当前：已收到外部最新回复并通过签名入站校验，已自动归并置顶至收件箱。'
      : '当前：外部来信已通过签名入站校验并安全投递至收件箱。',
    coverageGap: '覆盖缺口：对方内部转发、电话及即时通讯沟通未收录。',
    inboundDomainCheck: {
      level,
      spf,
      dkim,
      dmarc,
      summary,
    },
  };
}

export function buildInboundMailMessage(input: IngestInboundEmailInput): MailMessage {
  const hash = crypto
    .createHash('sha256')
    .update(
      `${input.scope.tenantId}:${input.scope.legalEntityId}:${input.scope.projectId}:${input.providerEmailId}:${input.svixId}`,
    )
    .digest('hex')
    .slice(0, 12);

  const timeLabel = formatTimeLabel(input.sentAtIso);
  const securitySnapshot = buildSecuritySnapshot(input, false);

  const safeFromName =
    input.fromName && isTechnicalIdentifierName(input.fromName)
      ? sanitizeSenderDisplayName(input.fromName, input.fromEmail)
      : input.fromName || input.fromEmail;

  return {
    id: `msg_in_${hash}`,
    outgoing: false,
    senderDisplay: safeFromName,
    senderEmail: input.fromEmail.toLowerCase(),
    timeLabel,
    sentAtIso: input.sentAtIso,
    bodyText: input.bodyText,
    attachments: input.attachments.map((a) => ({ ...a })),
    securitySnapshot,
  };
}

export function doesThreadMatchSubjectAndSender(
  thread: MailThread,
  input: IngestInboundEmailInput,
): boolean {
  if (thread.folder === 'drafts') return false;

  const targetSubject = normalizeSubjectForThreading(input.subject);
  if (!targetSubject || targetSubject === '（无主题）' || targetSubject === '(无主题)') {
    return false;
  }
  const threadSubject = normalizeSubjectForThreading(thread.subject);
  if (threadSubject !== targetSubject) {
    return false;
  }

  const recipientLower = input.recipientMailbox.toLowerCase();
  const senderLower = input.fromEmail.toLowerCase();
  const participantsLower = new Set(thread.participants.map((p) => p.toLowerCase()));

  const recipientMatches =
    participantsLower.has(recipientLower) ||
    (input.recipientKind === 'bot' && Boolean(input.bot) && thread.botId === input.bot!.record.id);
  if (!recipientMatches) {
    return false;
  }

  const senderMatches =
    thread.fromEmail.toLowerCase() === senderLower || participantsLower.has(senderLower);
  return senderMatches;
}

export function applyInboundMessageToExistingThread(
  existing: MailThread,
  message: MailMessage,
  input: IngestInboundEmailInput,
): MailThread {
  const thread: MailThread = structuredClone(existing);
  const riskMatch = `${input.subject}\n${input.bodyText}`.match(HIGH_RISK_INBOUND_REGEX);

  thread.messages = [...thread.messages, message];
  thread.unread = true;
  thread.pending = true;
  thread.snippet = input.snippet;
  thread.timeLabel = message.timeLabel;

  // Promote sent / archived thread back into inbox so external replies surface at top immediately
  if (thread.folder === 'sent' || thread.folder === 'archived') {
    thread.folder = 'inbox';
  }

  thread.participants = mergeParticipantsCaseInsensitive(thread.participants, [
    input.fromEmail,
    input.recipientMailbox,
    ...input.to,
    ...input.cc,
  ]);

  if (thread.fromName.startsWith('发往 ')) {
    thread.fromName =
      input.fromName && isTechnicalIdentifierName(input.fromName)
        ? sanitizeSenderDisplayName(input.fromName, input.fromEmail)
        : input.fromName || input.fromEmail;
    thread.fromEmail = input.fromEmail.toLowerCase();
  }

  if (!thread.labels.some((l) => l.id === 'tag-inbound')) {
    thread.labels = [
      ...thread.labels,
      { id: 'tag-inbound', name: '外部来信', color: '#0f766e' },
    ];
  }

  if (input.recipientKind === 'bot' && input.bot) {
    thread.botId = thread.botId ?? input.bot.record.id;
    thread.botName = thread.botName ?? input.bot.record.name;
    if (input.botDisabledOrRevoked) {
      thread.botHandling = false;
      thread.botQueuedAutoReplies = 0;
      thread.humanTakenOver = true;
      if (thread.noticeType === 'none') {
        thread.noticeType = 'blue';
        thread.noticeText = `原收件 Bot「${input.bot.record.name}」已停用，外部来信已安全交接至企业收件箱供人工处理，未触发任何 Bot 动作。`;
      }
    }
  }

  if (riskMatch && !thread.highRiskPause) {
    thread.highRiskPause = {
      triggeredPhrase: riskMatch[0],
      friendlyNotice: '检测到疑似留货或排产承诺，已冻结自动回复并交负责人与法务双控审核',
      routedTo: ['采购总监 李明', '法务部'],
      originalQuote: `“${riskMatch[0]}”`,
      managerApproved: false,
      legalApproved: false,
    };
    thread.noticeType = 'warn';
    thread.noticeText = '高危疑似承诺冻结：请人工复核，禁止自动放行。';
    thread.botHandling = false;
    thread.botQueuedAutoReplies = 0;
  }

  thread.securityDetails = {
    ...thread.securityDetails,
    currentStatus: '当前：已收到外部最新回复并通过签名入站校验，已自动归并置顶至收件箱。',
  };

  return thread;
}

export function createNewInboundThread(
  message: MailMessage,
  input: IngestInboundEmailInput,
): MailThread {
  const hash = crypto
    .createHash('sha256')
    .update(
      `${input.scope.tenantId}:${input.scope.legalEntityId}:${input.scope.projectId}:${input.providerEmailId}:${input.recipientMailbox}`,
    )
    .digest('hex')
    .slice(0, 12);

  const riskMatch = `${input.subject}\n${input.bodyText}`.match(HIGH_RISK_INBOUND_REGEX);
  const securityDetails = buildSecuritySnapshot(input, false);
  const verificationLevel = securityDetails.inboundDomainCheck.level;
  const verifyLabel =
    verificationLevel === 'E1' ? '域认证通过 · 代表权未核实' : '普通邮箱（未核验）';

  const isBotRecipient = input.recipientKind === 'bot' && Boolean(input.bot);
  const botDisabledOrRevoked = Boolean(isBotRecipient && input.botDisabledOrRevoked);

  let noticeType: MailThread['noticeType'] = 'none';
  let noticeText = '';
  if (riskMatch) {
    noticeType = 'warn';
    noticeText = '高危疑似承诺冻结：请人工复核，禁止自动放行。';
  } else if (botDisabledOrRevoked && input.bot) {
    noticeType = 'blue';
    noticeText = `原收件 Bot「${input.bot.record.name}」已停用，外部来信已安全交接至企业收件箱供人工处理，未触发任何 Bot 动作。`;
  }

  const safeFromName =
    input.fromName && isTechnicalIdentifierName(input.fromName)
      ? sanitizeSenderDisplayName(input.fromName, input.fromEmail)
      : input.fromName || input.fromEmail;

  return {
    id: `m_in_${hash}`,
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: safeFromName,
    fromEmail: input.fromEmail.toLowerCase(),
    participants: mergeParticipantsCaseInsensitive([], [
      input.fromEmail,
      input.recipientMailbox,
      ...input.to,
      ...input.cc,
    ]),
    timeLabel: message.timeLabel,
    subject: input.subject,
    snippet: input.snippet,
    verificationLevel,
    verifyLabel,
    botHandling: isBotRecipient && !botDisabledOrRevoked && !riskMatch,
    botId: isBotRecipient ? input.bot!.record.id : undefined,
    botName: isBotRecipient ? input.bot!.record.name : undefined,
    botQueuedAutoReplies: 0,
    humanTakenOver: botDisabledOrRevoked,
    highRiskPause: riskMatch
      ? {
          triggeredPhrase: riskMatch[0],
          friendlyNotice: '检测到疑似留货或排产承诺，已冻结自动回复并交负责人与法务双控审核',
          routedTo: ['采购总监 李明', '法务部'],
          originalQuote: `“${riskMatch[0]}”`,
          managerApproved: false,
          legalApproved: false,
        }
      : undefined,
    noticeType,
    noticeText,
    messages: [message],
    securityDetails,
  };
}
