import type {
  CapabilityAssertion,
  ImipCapabilitySection,
  ImipClientChecklistItem,
  SupportLevel,
} from '@torchlink/core-sdk/provider-capability';
import {
  formatSpikeSubject,
  getSpikeSubjectTag,
  type SendBudgetGuard,
} from '../guardrails';
import { MinimalImapClient } from '../protocols/imap-client';
import {
  extractDomainFromAddress,
  getFirstHeaderValue,
  parseHeadersInOrder,
} from '../protocols/rfc5322';
import { MinimalSmtpClient } from '../protocols/smtp-client';
import type { AccountEndpointConfig } from '../types';

export function buildImipCalendarPayload(params: {
  uid: string;
  method: 'REQUEST' | 'CANCEL';
  sequence: number;
  organizerEmail: string;
  attendeeEmail: string;
  summary: string;
  dtStartLocal: string; // YYYYMMDDTHHMMSS
  dtEndLocal: string;   // YYYYMMDDTHHMMSS
}): string {
  const statusLine = params.method === 'CANCEL' ? 'STATUS:CANCELLED' : 'STATUS:CONFIRMED';
  return [
    'BEGIN:VCALENDAR',
    'PRODID:-//TorchLink//Provider Capability Spike 0.1//CN',
    'VERSION:2.0',
    `METHOD:${params.method}`,
    'BEGIN:VTIMEZONE',
    'TZID:Asia/Shanghai',
    'BEGIN:STANDARD',
    'DTSTART:19700101T000000',
    'TZOFFSETFROM:+0800',
    'TZOFFSETTO:+0800',
    'TZNAME:CST',
    'END:STANDARD',
    'END:VTIMEZONE',
    'BEGIN:VEVENT',
    `UID:${params.uid}`,
    `DTSTAMP:20261217T080000Z`,
    `SEQUENCE:${params.sequence}`,
    `DTSTART;TZID=Asia/Shanghai:${params.dtStartLocal}`,
    `DTEND;TZID=Asia/Shanghai:${params.dtEndLocal}`,
    `ORGANIZER:mailto:${params.organizerEmail}`,
    `ATTENDEE;RSVP=TRUE:mailto:${params.attendeeEmail}`,
    `SUMMARY:${params.summary}`,
    statusLine,
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\r\n');
}

export function buildImipMimeMessage(params: {
  from: string;
  to: string;
  subject: string;
  messageId: string;
  method: 'REQUEST' | 'CANCEL';
  icsBody: string;
  runId: string;
}): string {
  const boundary = `----=_TL_SPIKE_IMIP_${params.runId}_${params.method}`;
  return [
    `From: <${params.from}>`,
    `To: <${params.to}>`,
    `Subject: ${params.subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${params.messageId}`,
    `X-TorchLink-Probe-Ref: ${params.runId}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset=UTF-8`,
    ``,
    `TorchLink iMIP Spike (${params.method}) - ${params.subject}`,
    `--${boundary}`,
    `Content-Type: text/calendar; method=${params.method}; charset=UTF-8`,
    `Content-Transfer-Encoding: 8bit`,
    ``,
    params.icsBody,
    `--${boundary}--`,
  ].join('\r\n');
}

export const DEFAULT_IMIP_MANUAL_CHECKLIST: ImipClientChecklistItem[] = [
  {
    client: 'Provider Webmail',
    status: 'pending_manual_check',
    note: '核查日程卡片渲染、Asia/Shanghai 时区显示及“接受/拒绝”是否产出 METHOD:REPLY .ics。',
  },
  {
    client: 'Foxmail',
    status: 'pending_manual_check',
    note: '核查 SEQUENCE:1 改期与 METHOD:CANCEL 是否覆盖原日程而非重复建单。',
  },
  {
    client: 'Microsoft Outlook',
    status: 'pending_manual_check',
    note: '核查跨客户端邀约与回执格式兼容性。',
  },
  {
    client: 'Apple Mail / Calendar',
    status: 'pending_manual_check',
    note: '核查 VTIMEZONE Asia/Shanghai 与取消回执兼容性。',
  },
];

export interface M6ImipProbeOptions {
  runId: string;
  sender: AccountEndpointConfig;
  recipient: AccountEndpointConfig;
  guard: SendBudgetGuard;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  pollTimeoutMs?: number;
  pollIntervalMs?: number;
  rejectUnauthorized?: boolean;
}

export interface M6ImipProbeResult {
  section: ImipCapabilitySection;
  assertions: CapabilityAssertion[];
}

export async function runM6ImipProbe(options: M6ImipProbeOptions): Promise<M6ImipProbeResult> {
  const {
    runId,
    sender,
    recipient,
    guard,
    connectTimeoutMs = 10_000,
    cmdTimeoutMs = 15_000,
    pollTimeoutMs = 60_000,
    pollIntervalMs = 2_000,
    rejectUnauthorized = true,
  } = options;

  if (!sender.smtpHost || !sender.smtpPort) {
    throw new Error('M6 iMIP probe requires sender SMTP host and port.');
  }

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];

  const senderDomain = extractDomainFromAddress(sender.email) ?? 'spike.invalid';
  const eventUid = `tl-spike-imip-${runId}@${senderDomain}`;

  const steps: Array<{
    tag: string;
    method: 'REQUEST' | 'CANCEL';
    sequence: number;
    dtStart: string;
    dtEnd: string;
  }> = [
    {
      tag: 'ImipRequestSeq0',
      method: 'REQUEST',
      sequence: 0,
      dtStart: '20261220T100000',
      dtEnd: '20261220T110000',
    },
    {
      tag: 'ImipRescheduleSeq1',
      method: 'REQUEST',
      sequence: 1,
      dtStart: '20261220T140000',
      dtEnd: '20261220T150000',
    },
    {
      tag: 'ImipCancelSeq2',
      method: 'CANCEL',
      sequence: 2,
      dtStart: '20261220T140000',
      dtEnd: '20261220T150000',
    },
  ];

  // Send 3 structured iMIP messages via SendBudgetGuard (each respects >=3000ms interval and maxSendCount)
  for (const step of steps) {
    const ics = buildImipCalendarPayload({
      uid: eventUid,
      method: step.method,
      sequence: step.sequence,
      organizerEmail: sender.email,
      attendeeEmail: recipient.email,
      summary: formatSpikeSubject(runId, step.tag),
      dtStartLocal: step.dtStart,
      dtEndLocal: step.dtEnd,
    });
    const rawMsg = buildImipMimeMessage({
      from: sender.email,
      to: recipient.email,
      subject: formatSpikeSubject(runId, step.tag),
      messageId: `<tl-spike-${step.tag.toLowerCase()}-${runId}@${senderDomain}>`,
      method: step.method,
      icsBody: ics,
      runId,
    });

    const smtp = new MinimalSmtpClient({
      host: sender.smtpHost,
      port: sender.smtpPort,
      tls: sender.smtpTls ?? true,
      connectTimeoutMs,
      cmdTimeoutMs,
      rejectUnauthorized,
    });
    try {
      await smtp.connect();
      await smtp.ehlo(senderDomain);
      const authRes = await smtp.authPlain(sender.email, sender.authSecret);
      if (authRes.code !== 235) {
        throw new Error(`SMTP auth failed for M6 ${step.tag}: ${authRes.raw}`);
      }
      const sendRes = await smtp.sendMessage(
        guard,
        { from: sender.email, to: [recipient.email] },
        rawMsg,
      );
      evidenceRefs.push(`m6:send:${step.tag}:${sendRes.outcome}`);
    } finally {
      await smtp.quit();
    }
  }

  // Poll recipient INBOX via EXAMINE + BODY.PEEK[] to verify structural preservation
  const foundByTag = new Map<string, string>();
  const searchTag = getSpikeSubjectTag(runId);
  const deadline = Date.now() + pollTimeoutMs;

  while (Date.now() < deadline && foundByTag.size < steps.length) {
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
        for (const uid of uids) {
          const raw = await imap.uidFetchPeekRaw(uid);
          const headers = parseHeadersInOrder(raw);
          const subj = getFirstHeaderValue(headers, 'subject') ?? '';
          for (const step of steps) {
            if (subj.includes(step.tag) && !foundByTag.has(step.tag)) {
              foundByTag.set(step.tag, raw);
            }
          }
        }
      }
    } finally {
      await imap.logout();
    }
    if (foundByTag.size < steps.length && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, deadline - Date.now())));
    }
  }

  const req0 = foundByTag.get('ImipRequestSeq0') ?? '';
  const req1 = foundByTag.get('ImipRescheduleSeq1') ?? '';
  const cancel2 = foundByTag.get('ImipCancelSeq2') ?? '';

  const hasTextCalendarMime =
    /content-type\s*:\s*text\/calendar/i.test(req0) &&
    /method\s*=\s*REQUEST/i.test(req0) &&
    req0.includes(`UID:${eventUid}`);

  const hasAsiaShanghai =
    req0.includes('TZID:Asia/Shanghai') && req0.includes('TZID=Asia/Shanghai:');

  const hasSequence1 =
    req1.includes(`UID:${eventUid}`) &&
    req1.includes('SEQUENCE:1') &&
    req1.includes('DTSTART;TZID=Asia/Shanghai:20261220T140000');

  const hasCancel =
    /method\s*=\s*CANCEL/i.test(cancel2) &&
    cancel2.includes('METHOD:CANCEL') &&
    cancel2.includes(`UID:${eventUid}`) &&
    cancel2.includes('SEQUENCE:2');

  const imipMimePreserved: SupportLevel =
    foundByTag.size === 0
      ? 'unknown'
      : hasTextCalendarMime && hasSequence1 && hasCancel
        ? 'supported'
        : hasTextCalendarMime
          ? 'partial'
          : 'unsupported';

  const overallPass = hasTextCalendarMime && hasAsiaShanghai && hasSequence1 && hasCancel;

  assertions.push({
    id: 'imip.lifecycle_preservation',
    module: 'imip',
    status: foundByTag.size === 0 ? 'unverified' : overallPass ? 'pass' : 'fail',
    evidenceRef: `m6:found=${foundByTag.size}/3:mime=${hasTextCalendarMime}:tz=${hasAsiaShanghai}:seq1=${hasSequence1}:cancel=${hasCancel}`,
    summary: overallPass
      ? 'iMIP REQUEST(SEQ:0) -> RESCHEDULE(SEQ:1) -> CANCEL(SEQ:2) with Asia/Shanghai preserved.'
      : `iMIP structural check incomplete (${foundByTag.size}/3 messages observed).`,
  });

  const section: ImipCapabilitySection = {
    status: foundByTag.size === 0 ? 'unverified' : overallPass ? 'pass' : 'fail',
    imipMimePreserved,
    tzidAsiaShanghaiPreserved:
      foundByTag.size === 0 ? 'unverified' : hasAsiaShanghai ? 'pass' : 'fail',
    sequenceUpdatePreserved:
      !foundByTag.has('ImipRescheduleSeq1') ? 'unverified' : hasSequence1 ? 'pass' : 'fail',
    cancelMethodPreserved:
      !foundByTag.has('ImipCancelSeq2') ? 'unverified' : hasCancel ? 'pass' : 'fail',
    clientReplyMatrixManualChecklist: DEFAULT_IMIP_MANUAL_CHECKLIST.map((item) => ({ ...item })),
    evidenceRefs,
  };

  return { section, assertions };
}
