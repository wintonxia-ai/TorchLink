import crypto from 'node:crypto';
import {
  CalendarInvitationRecordSchema,
  type CalendarInvitationAttendeeRole,
  type CalendarInvitationAttendeeVisibility,
  type CalendarInvitationDeliveryStatus,
  type CalendarInvitationMethod,
  type CalendarInvitationRecord,
  type CalendarInvitationStatus,
} from '@torchlink/core-sdk';
import { normalizeValidMailboxEmail } from '../auth/host-assertion';
import type { KernelInboundMessage, SelfHostedMailKernelAdapter } from '../kernel/types';
import type { BffStore, CalendarInvitationEntity, IsolationScope } from '../store/types';
import {
  evaluateInboundMessageVerification,
  extractStrictSingleRfc5322Email,
} from '../utils/inbound-verification';
import {
  buildCalendarInvitationIcs,
  buildInvitationEmailBodies,
  IcsValidationError,
  MAX_INVITATION_ATTENDEES,
  parseInboundIcsReply,
  type NormalizedInvitationAttendee,
} from './ics-engine';

export interface ClassifiedInvitationAttendee extends NormalizedInvitationAttendee {
  isExternal: boolean;
}

export interface InvitationRsvpSummary {
  total: number;
  accepted: number;
  declined: number;
  tentative: number;
  needsAction: number;
}

export function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.trim().toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.trim().toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function toCalendarInvitationRecord(
  entity: CalendarInvitationEntity,
): CalendarInvitationRecord & { pendingCount: number } {
  const record = CalendarInvitationRecordSchema.parse({
    invitationId: entity.invitationId,
    deliveryId: entity.invitationId,
    icalUid: entity.icalUid,
    sequence: entity.sequence,
    method: entity.method,
    status: entity.status,
    title: entity.title,
    description: entity.description,
    location: entity.location,
    startIso: entity.startIso,
    endIso: entity.endIso,
    tzid: entity.tzid,
    rrule: entity.rrule ?? null,
    recurrenceId: entity.recurrenceId ?? null,
    organizerEmail: entity.organizerEmail,
    organizerName: entity.organizerName,
    previewDigest: entity.previewDigest,
    approvalRef: entity.approvalRef ?? null,
    createdAt: entity.createdAt,
    updatedAt: entity.updatedAt,
    attendees: entity.attendees.map((att) => ({
      email: att.attendeeEmail,
      name: att.attendeeName,
      role: att.role,
      isExternal: att.isExternal,
      deliveryStatus: att.deliveryStatus,
      deliveryError: att.deliveryError ?? null,
      rfcMessageId: att.rfcMessageId ?? null,
      partstat: att.partstat,
      replySequence: att.replySequence,
      replyComment: att.replyComment ?? null,
      repliedAt: att.repliedAt ?? null,
      replyMessageId: att.replyMessageId ?? null,
      updatedAt: att.updatedAt,
    })),
  });
  return { ...record, pendingCount: entity.attendees.filter(a => a.deliveryStatus === 'pending').length };
}

export function summarizeInvitationRsvp(entity: CalendarInvitationEntity): InvitationRsvpSummary {
  let accepted = 0;
  let declined = 0;
  let tentative = 0;
  let needsAction = 0;
  for (const att of entity.attendees) {
    if (att.partstat === 'ACCEPTED') accepted += 1;
    else if (att.partstat === 'DECLINED') declined += 1;
    else if (att.partstat === 'TENTATIVE') tentative += 1;
    else needsAction += 1;
  }
  return {
    total: entity.attendees.length,
    accepted,
    declined,
    tentative,
    needsAction,
  };
}

export function normalizeAndDedupeAttendees(
  rawAttendees: Array<{
    email: string;
    name?: string;
    role?: CalendarInvitationAttendeeRole;
    optional?: boolean;
  }>,
): NormalizedInvitationAttendee[] {
  const deduped: NormalizedInvitationAttendee[] = [];
  const seen = new Set<string>();
  for (const item of rawAttendees) {
    const email = normalizeValidMailboxEmail(item.email);
    if (!email) {
      throw new IcsValidationError('invalid_attendee_email', `参会人邮箱地址格式无效：${item.email}`);
    }
    if (seen.has(email)) continue;
    seen.add(email);
    const resolvedRole: CalendarInvitationAttendeeRole =
      item.role ?? (item.optional ? 'OPT-PARTICIPANT' : 'REQ-PARTICIPANT');
    deduped.push({
      email,
      name: (item.name ?? '').trim(),
      role: resolvedRole,
    });
  }
  if (deduped.length === 0 || deduped.length > MAX_INVITATION_ATTENDEES) {
    throw new IcsValidationError(
      'invalid_attendees',
      `参会人数必须在 1–${MAX_INVITATION_ATTENDEES} 人之间（去重后当前为 ${deduped.length} 人）`,
    );
  }
  return deduped;
}

export async function classifyInvitationAttendees(
  store: BffStore,
  scope: IsolationScope,
  attendees: NormalizedInvitationAttendee[],
): Promise<ClassifiedInvitationAttendee[]> {
  return Promise.all(
    attendees.map(async (att) => {
      const internal = await store.findActiveInternalSenderByEmailInLegalEntity(
        scope.tenantId,
        scope.legalEntityId,
        att.email,
      );
      return {
        ...att,
        isExternal: internal === null,
      };
    }),
  );
}

export interface DeliverCalendarInvitationBatchInput {
  batch?: import('../kernel/gateway').Batch;
  createdAt?: string;
  kernel: SelfHostedMailKernelAdapter;
  invitationId: string;
  icalUid: string;
  sequence: number;
  method: CalendarInvitationMethod;
  title: string;
  description: string;
  location: string;
  startIso: string;
  endIso: string;
  tzid: string;
  rrule: string | null;
  recurrenceId: string | null;
  organizerEmail: string;
  organizerName: string;
  attendeeVisibility: CalendarInvitationAttendeeVisibility;
  classifiedAttendees: ClassifiedInvitationAttendee[];
  sharedIcsContent: string;
}

export interface DeliverCalendarInvitationBatchResult {
  conflict?: boolean;
  counts: { failedCount: number; pendingCount: number };
  finalStatus: CalendarInvitationStatus;
  sentCount: number;
  identityNotFoundCount: number;
  deliveryUpdates: Array<{
    attendeeEmail: string;
    deliveryStatus: CalendarInvitationDeliveryStatus;
    stalwartSubmissionId?: string;
    deliveryError?: string | null;
    rfcMessageId?: string | null;
  }>;
}

/**
 * Shared V2.16 per-attendee RFC 5545/6047 iMIP MIME delivery engine used by both
 * human calendar routes and controlled Bot Gateway routes (zero copy-paste drift).
 *
 * Privacy isolation invariant:
 * - In `isolated` mode (default), external recipients receive ONLY `ORGANIZER + their own single ATTENDEE`
 *   in `invite.ics`, with ZERO internal colleagues, ZERO other external attendees, and ZERO headcount split disclosure.
 */
export async function deliverCalendarInvitationBatch(
  input: DeliverCalendarInvitationBatchInput,
): Promise<DeliverCalendarInvitationBatchResult> {
  const {
    kernel,
    invitationId,
    icalUid,
    sequence,
    method,
    title,
    description,
    location,
    startIso,
    endIso,
    tzid,
    rrule,
    recurrenceId,
    organizerEmail,
    organizerName,
    attendeeVisibility,
    classifiedAttendees,
    sharedIcsContent,
  } = input;

  const internalOnlyAttendees: NormalizedInvitationAttendee[] = classifiedAttendees
    .filter((a) => !a.isExternal)
    .map(({ email, name, role }) => ({ email, name, role }));
  const internalCount = internalOnlyAttendees.length;
  const externalCount = classifiedAttendees.length - internalCount;

  const orgDomain = organizerEmail.split('@')[1] || 'company.example';
  const deliveryUpdates: DeliverCalendarInvitationBatchResult['deliveryUpdates'] = [];
  const messages: import('../kernel/types').KernelSubmitCalendarInvitationRequest[] = [];
  let sentCount = 0;
  let identityNotFoundCount = 0;

  for (let idx = 0; idx < classifiedAttendees.length; idx += 1) {
    const att = classifiedAttendees[idx]!;
    const rfc822MessageId = `<tl-ics-${invitationId}-${idx}@${orgDomain}>`;

    let recipientIcs: string;
    let recipientAttendeeSummary: string | undefined;

    if (attendeeVisibility === 'shared') {
      recipientIcs = sharedIcsContent;
      recipientAttendeeSummary = `共 ${classifiedAttendees.length} 人（内部 ${internalCount} 人，外部 ${externalCount} 人）`;
    } else if (att.isExternal) {
      // P0-2: External isolated recipient receives ONLY ORGANIZER + their own single ATTENDEE line,
      // with ZERO internal employees, ZERO other external attendees, and ZERO headcount split disclosure!
      recipientIcs = buildCalendarInvitationIcs({
        icalUid,
        sequence,
        method,
        title,
        description,
        location,
        startIso,
        endIso,
        tzid,
        rrule,
        recurrenceId,
        organizerEmail,
        organizerName,
        attendees: [{ email: att.email, name: att.name, role: att.role }],
      });
      recipientAttendeeSummary = undefined;
    } else {
      // Internal colleague in isolated mode sees internal colleagues only (no cross-vendor external leak)
      recipientIcs = buildCalendarInvitationIcs({
        icalUid,
        sequence,
        method,
        title,
        description,
        location,
        startIso,
        endIso,
        tzid,
        rrule,
        recurrenceId,
        organizerEmail,
        organizerName,
        attendees: internalOnlyAttendees,
      });
      recipientAttendeeSummary =
        externalCount > 0
          ? `本企业内部参会人 ${internalCount} 人（外部受邀人已按隔离策略独立投递）`
          : `本企业内部参会人 ${internalCount} 人`;
    }

    const emailBodies = buildInvitationEmailBodies({
      method,
      title,
      description,
      location,
      startIso,
      endIso,
      tzid,
      rrule,
      organizerEmail,
      organizerName,
      attendeeSummary: recipientAttendeeSummary,
    });

    if (input.createdAt) recipientIcs = recipientIcs.replace(/^DTSTAMP:.+$/m, 'DTSTAMP:' + input.createdAt.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z'));
    messages.push({
      actionId: `${invitationId}_${idx}`,
      mailboxAddress: organizerEmail,
      fromDisplay: organizerName,
      to: att.email,
      toDisplay: att.name || undefined,
      subject: emailBodies.subject,
      bodyText: emailBodies.bodyText,
      bodyHtml: emailBodies.bodyHtml,
      calendarPart: {
        method,
        icsContent: recipientIcs,
        filename: 'invite.ics',
      },
      rfc822MessageId,
    });

  }
  let conflict = false;
  if (input.batch && !await input.batch.prepare(messages)) return {
    counts: { failedCount: 0, pendingCount: messages.length }, finalStatus: 'preview', sentCount, identityNotFoundCount, deliveryUpdates
  };
  for (const m of messages) {
    const att = { email: m.to };
    const kernelRes = await kernel.submitCalendarInvitationEmail(m);
    if (kernelRes.rejectReason === 'INTENT_MISMATCH') conflict = true;
    if (kernelRes.outcome === 'accepted') {
      sentCount += 1;
      deliveryUpdates.push({
        attendeeEmail: att.email,
        deliveryStatus: 'sent',
        stalwartSubmissionId: kernelRes.stalwartSubmissionId,
        deliveryError: input.batch ? kernelRes.detail : null,
        rfcMessageId: kernelRes.rfc822MessageId,
      });
    } else {
      if (kernelRes.rejectReason === 'sender_identity_not_found') {
        identityNotFoundCount += 1;
      }
      deliveryUpdates.push({
        attendeeEmail: att.email,
        deliveryStatus: input.batch && kernelRes.outcome === 'in_flight_unknown' &&
          kernelRes.rejectReason !== 'delivery_failed' ? 'pending' : 'failed',
        stalwartSubmissionId: kernelRes.stalwartSubmissionId,
        deliveryError: kernelRes.detail,
        rfcMessageId: kernelRes.rfc822MessageId,
      });
    }
  }

  const counts = {
    failedCount: deliveryUpdates.filter(a => a.deliveryStatus === 'failed').length,
    pendingCount: deliveryUpdates.filter(a => a.deliveryStatus === 'pending').length,
  };
  const finalStatus: CalendarInvitationStatus =
    (input.batch ? input.batch.finish() : sentCount === classifiedAttendees.length)
      ? method === 'CANCEL'
        ? 'cancelled'
        : 'sent'
      : counts.pendingCount > 0 ? 'preview' : sentCount > 0
        ? 'partial_failed'
        : 'failed';

  return {
    conflict,
    finalStatus,
    counts,
    sentCount,
    identityNotFoundCount,
    deliveryUpdates,
  };
}

/**
 * Shared V2.16 inbound `METHOD:REPLY` / `PARTSTAT` RSVP processor used by BOTH
 * human inbound mail sync (`mail.ts`) and Bot Gateway inbound sync (`bot-gateway.ts`).
 *
 * Security invariants:
 * - Strictly enforces single-From RFC 5322 anti-spoofing, same-enterprise E2 internal gate,
 *   and external SPF/DKIM/DMARC fail-closed rejection.
 * - Sender A may ONLY update Attendee A's own `PARTSTAT`, NEVER Attendee B.
 * - Binds lookup strictly to current synced mailbox `organizerEmail` within `(tenantId, legalEntityId)`.
 * - Enforces <= 256 KiB ICS size ceiling (via `parseInboundIcsReply`) and monotonic `SEQUENCE` + `DTSTAMP`.
 */
export async function processInboundCalendarReplies(params: {
  store: BffStore;
  scope: IsolationScope;
  organizerEmail: string;
  msg: KernelInboundMessage;
  verification: Awaited<ReturnType<typeof evaluateInboundMessageVerification>>;
  actorPrincipalId?: string;
}): Promise<number> {
  const { store, scope, organizerEmail, msg, verification, actorPrincipalId } = params;
  if (!msg.calendarParts || msg.calendarParts.length === 0) {
    return 0;
  }

  const normalizedSyncOrganizerEmail = normalizeValidMailboxEmail(organizerEmail);
  if (!normalizedSyncOrganizerEmail) {
    return 0;
  }

  const {
    normalizedFromEmail,
    authResult,
    candidateInternalSender,
    isSameEnterpriseInternal,
  } = verification;

  const verifiedReplySender = (() => {
    const validFrom = normalizeValidMailboxEmail(normalizedFromEmail);
    if (!validFrom) return null;
    if (msg.fromCount !== undefined && msg.fromCount !== 1) return null;
    if (msg.rawFromHeaderCount !== undefined && msg.rawFromHeaderCount !== 1) return null;

    const fromHeaderVals = msg.rawHeaders
      .filter((h) => h.name.trim().toLowerCase() === 'from')
      .map((h) => h.value);
    if (fromHeaderVals.length > 1) return null;
    if (fromHeaderVals.length === 1) {
      const strictEmail = extractStrictSingleRfc5322Email(fromHeaderVals[0]!);
      if (!strictEmail || strictEmail !== validFrom) return null;
    }

    // Internal sender address: MUST pass local internal anti-spoofing gate (blocks external forging colleague)
    if (candidateInternalSender !== null) {
      return isSameEnterpriseInternal ? validFrom : null;
    }

    // External attendee: reject explicit SPF/DKIM/DMARC failures or forged Authentication-Results headers
    if (
      authResult.spf === 'fail' ||
      authResult.dkim === 'fail' ||
      authResult.dmarc === 'fail' ||
      authResult.forgedHeaderStripped
    ) {
      return null;
    }
    return validFrom;
  })();

  if (!verifiedReplySender) {
    return 0;
  }

  let appliedCount = 0;
  for (const calPart of msg.calendarParts) {
    const parsedReply = parseInboundIcsReply(calPart.content);
    if (!parsedReply.ok) continue;

    // HARD ANTI-SPOOFING REDLINE: Sender A may ONLY update Attendee A's own PARTSTAT, NEVER Attendee B!
    const matchedAttendee = parsedReply.attendees.find(
      (att) => att.email.toLowerCase() === verifiedReplySender,
    );
    if (!matchedAttendee) continue;

    // P0-1: Bind lookup strictly to current synced mailbox `organizerEmail`
    // P1-1: Prefer VEVENT DTSTAMP, falling back to msg.sentAtIso for same-SEQUENCE timestamp monotonicity
    const replyTimestampIso = parsedReply.replyDtstampIso ?? msg.sentAtIso;
    const applyRes = await store.applyCalendarInvitationReplyPartstat({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      organizerEmail: normalizedSyncOrganizerEmail,
      icalUid: parsedReply.uid,
      attendeeEmail: verifiedReplySender,
      partstat: matchedAttendee.partstat,
      incomingSequence: parsedReply.sequence,
      replyComment: parsedReply.comment ?? null,
      repliedAtIso: replyTimestampIso,
      replyMessageId: msg.rfc822MessageId,
    });

    if (applyRes.updated && applyRes.invitation) {
      appliedCount += 1;
      await store.appendAuditEvent({
        scope: {
          tenantId: applyRes.invitation.tenantId,
          legalEntityId: applyRes.invitation.legalEntityId,
          projectId: applyRes.invitation.projectId,
        },
        actorPrincipalId: actorPrincipalId ?? applyRes.invitation.principalId,
        eventType: 'calendar.invitation.reply_applied',
        resourceType: 'calendar_invitation',
        resourceId: applyRes.invitation.invitationId,
        payload: {
          icalUid: parsedReply.uid,
          organizerEmail: normalizedSyncOrganizerEmail,
          attendeeEmail: verifiedReplySender,
          partstat: matchedAttendee.partstat,
          incomingSequence: parsedReply.sequence,
          repliedAtIso: replyTimestampIso,
          replyMessageId: msg.rfc822MessageId,
        },
      });
    }
  }

  return appliedCount;
}

/* ==================== CALENDAR TIMEZONE & REAL FREE/BUSY COMPUTATION ==================== */

const FIXED_OFFSET_TZ_RE = /^(?:GMT|UTC)([+-])(\d{1,2})(?::?(\d{2}))?$/i;
const YMD_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const HHMM_TIME_RE = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/;

function getZonedOffsetMinutesForIana(utcDate: Date, ianaTz: string): number {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: ianaTz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(utcDate);
  const getNum = (t: string) => Number.parseInt(parts.find((p) => p.type === t)?.value ?? '0', 10);
  const zonedAsUtcMs = Date.UTC(
    getNum('year'),
    getNum('month') - 1,
    getNum('day'),
    getNum('hour') % 24,
    getNum('minute'),
    getNum('second'),
  );
  const actualMs = Date.UTC(
    utcDate.getUTCFullYear(),
    utcDate.getUTCMonth(),
    utcDate.getUTCDate(),
    utcDate.getUTCHours(),
    utcDate.getUTCMinutes(),
    utcDate.getUTCSeconds(),
  );
  return Math.round((zonedAsUtcMs - actualMs) / 60_000);
}

/**
 * Converts a local calendar `(YYYY-MM-DD, HH:MM, timezone)` tuple (supporting `GMT+8`, `UTC`,
 * or any valid IANA timezone such as `Asia/Shanghai`) into an exact UTC timestamp in milliseconds.
 */
export function zonedWallClockToUtcMs(
  dateStr: string,
  hhmm: string,
  timezone = 'Asia/Shanghai',
): number | null {
  const dm = dateStr.trim().match(YMD_DATE_RE);
  const tm = hhmm.trim().match(HHMM_TIME_RE);
  if (!dm || !tm) return null;
  const year = Number.parseInt(dm[1]!, 10);
  const month = Number.parseInt(dm[2]!, 10);
  const day = Number.parseInt(dm[3]!, 10);
  const hour = Number.parseInt(tm[1]!, 10);
  const minute = Number.parseInt(tm[2]!, 10);
  const second = tm[3] ? Number.parseInt(tm[3], 10) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second > 59) {
    return null;
  }

  const wallAsUtcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  const tzTrim = timezone.trim();
  const tzUpper = tzTrim.toUpperCase();
  if (tzUpper === 'UTC' || tzUpper === 'GMT' || tzUpper === 'ETC/UTC' || tzUpper === 'ETC/GMT') {
    return wallAsUtcMs;
  }

  const fixedMatch = tzTrim.match(FIXED_OFFSET_TZ_RE);
  if (fixedMatch) {
    const sign = fixedMatch[1] === '-' ? -1 : 1;
    const offHours = Number.parseInt(fixedMatch[2]!, 10);
    const offMins = fixedMatch[3] ? Number.parseInt(fixedMatch[3], 10) : 0;
    const totalOffsetMs = sign * (offHours * 60 + offMins) * 60_000;
    return wallAsUtcMs - totalOffsetMs;
  }

  try {
    const guess1 = new Date(wallAsUtcMs);
    const offset1 = getZonedOffsetMinutesForIana(guess1, tzTrim);
    const candidateMs = wallAsUtcMs - offset1 * 60_000;
    const offset2 = getZonedOffsetMinutesForIana(new Date(candidateMs), tzTrim);
    return wallAsUtcMs - offset2 * 60_000;
  } catch {
    // Fallback to Asia/Shanghai (+08:00) for unrecognized legacy timezone labels
    return wallAsUtcMs - 8 * 60 * 60_000;
  }
}

export function formatUtcMsInTimeZone(
  utcMs: number,
  ianaTz: string,
): { date: string; time: string } {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: ianaTz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(new Date(utcMs));
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? '00';
  const hourNum = Number.parseInt(get('hour'), 10) % 24;
  return {
    date: `${get('year')}-${get('month')}-${get('day')}`,
    time: `${String(hourNum).padStart(2, '0')}:${get('minute')}`,
  };
}

export interface RealBusyBlock {
  startIso: string;
  endIso: string;
  status: 'BUSY' | 'TENTATIVE' | 'OOO';
  source: 'bot_calendar' | 'bot_invitation' | 'caldav_freebusy';
}

export interface RealSuggestedSlot {
  startIso: string;
  endIso: string;
  date: string;
  startTime: string;
  endTime: string;
  timeZone: string;
  durationMinutes: number;
  availability: 'unknown';
  isConfirmedFree: false;
  botScheduleFree: true;
  displayText: string;
}

function addDaysYmd(ymd: string, days: number): string {
  const d = new Date(`${ymd}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

/**
 * Dynamically computes real non-overlapping suggested slots within `[fromMs, toMs]`
 * after subtracting all merged busy intervals (ZERO hardcoded Wed/Thu mock windows).
 */
export function computeRealSuggestedSlots(params: {
  fromMs: number;
  toMs: number;
  durationMinutes: number;
  timeZone: string;
  busyBlocks: RealBusyBlock[];
  maxSlots?: number;
}): RealSuggestedSlot[] {
  const { fromMs, toMs, durationMinutes, timeZone, busyBlocks } = params;
  const maxSlots = params.maxSlots ?? 20;
  const durationMs = durationMinutes * 60_000;
  if (toMs - fromMs < durationMs) {
    return [];
  }

  // Merge busy intervals intersecting [fromMs, toMs]
  const rawIntervals = busyBlocks
    .map((b) => ({
      start: Math.max(fromMs, Date.parse(b.startIso)),
      end: Math.min(toMs, Date.parse(b.endIso)),
    }))
    .filter((iv) => Number.isFinite(iv.start) && Number.isFinite(iv.end) && iv.end > iv.start)
    .sort((a, b) => a.start - b.start || a.end - b.end);

  const mergedBusy: Array<{ start: number; end: number }> = [];
  for (const iv of rawIntervals) {
    const last = mergedBusy[mergedBusy.length - 1];
    if (!last || iv.start > last.end) {
      mergedBusy.push({ start: iv.start, end: iv.end });
    } else if (iv.end > last.end) {
      last.end = iv.end;
    }
  }

  const subtractBusyFromWindow = (
    winStart: number,
    winEnd: number,
  ): Array<{ start: number; end: number }> => {
    const free: Array<{ start: number; end: number }> = [];
    let cursor = winStart;
    for (const busy of mergedBusy) {
      if (busy.end <= cursor) continue;
      if (busy.start >= winEnd) break;
      if (busy.start > cursor) {
        free.push({ start: cursor, end: Math.min(busy.start, winEnd) });
      }
      cursor = Math.max(cursor, busy.end);
      if (cursor >= winEnd) break;
    }
    if (cursor < winEnd) {
      free.push({ start: cursor, end: winEnd });
    }
    return free;
  };

  // Build local-day business-hour candidate windows (09:00..18:00 in requested timeZone)
  const startLocal = formatUtcMsInTimeZone(fromMs, timeZone);
  const endLocal = formatUtcMsInTimeZone(toMs, timeZone);
  const candidateWindows: Array<{ start: number; end: number }> = [];

  let dayCursor = startLocal.date;
  let guard = 0;
  while (dayCursor <= endLocal.date && guard < 100) {
    guard += 1;
    const dayStartMs = zonedWallClockToUtcMs(dayCursor, '09:00', timeZone);
    const dayEndMs = zonedWallClockToUtcMs(dayCursor, '18:00', timeZone);
    if (dayStartMs !== null && dayEndMs !== null) {
      const clippedStart = Math.max(fromMs, dayStartMs);
      const clippedEnd = Math.min(toMs, dayEndMs);
      if (clippedEnd - clippedStart >= durationMs) {
        candidateWindows.push({ start: clippedStart, end: clippedEnd });
      }
    }
    dayCursor = addDaysYmd(dayCursor, 1);
  }

  // If the requested window falls strictly outside 09:00..18:00 local business hours,
  // fall back to the exact requested [fromMs, toMs] window so short/evening queries still compute real free gaps.
  const effectiveWindows =
    candidateWindows.length > 0 ? candidateWindows : [{ start: fromMs, end: toMs }];

  const slots: RealSuggestedSlot[] = [];
  for (const win of effectiveWindows) {
    const freeGaps = subtractBusyFromWindow(win.start, win.end);
    for (const gap of freeGaps) {
      let cursor = gap.start;
      while (cursor + durationMs <= gap.end && slots.length < maxSlots) {
        const slotStart = cursor;
        const slotEnd = cursor + durationMs;
        const localStart = formatUtcMsInTimeZone(slotStart, timeZone);
        const localEnd = formatUtcMsInTimeZone(slotEnd, timeZone);
        slots.push({
          startIso: new Date(slotStart).toISOString(),
          endIso: new Date(slotEnd).toISOString(),
          date: localStart.date,
          startTime: localStart.time,
          endTime: localEnd.time,
          timeZone,
          durationMinutes,
          availability: 'unknown',
          isConfirmedFree: false,
          botScheduleFree: true,
          displayText: '当前 Bot 日程无冲突（外部/私人日历未授权，绝不视作人类已确认空闲）',
        });
        cursor += durationMs;
      }
      if (slots.length >= maxSlots) break;
    }
    if (slots.length >= maxSlots) break;
  }

  return slots;
}
