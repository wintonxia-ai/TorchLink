import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  CalendarDelegationSchema,
  CalendarInvitationConfirmRequestSchema,
  CalendarInvitationPreviewRequestSchema,
  CalendarInvitationPreviewResponseSchema,
  CalendarInvitationRecordSchema,
  CalendarProposalResultSchema,
  CalendarRangeDataSchema,
  ExternalAvailabilityPreviewSchema,
  isPrivateFreeBusyBlock,
  PrivateCalendarAuthStateSchema,
  PrivateFreeBusyBlockSchema,
  ReadOnlyDeadlineSchema,
  validateSingleAttendeeEmail,
  type CalendarEvent,
  type CalendarInvitationAttendeeRole,
  type CalendarInvitationDeliveryStatus,
  type CalendarInvitationRecord,
  type CalendarInvitationStatus,
  type ExternalAvailabilitySlot,
  type PrivateFreeBusyBlock,
  type WorkCalendarEvent,
} from '@torchlink/core-sdk';
import {
  normalizeValidMailboxEmail,
  sanitizeSenderDisplayName,
} from '../auth/host-assertion';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  type AuthContext,
  type SecurityOptions,
} from '../auth/security';
import {
  buildCalendarInvitationIcs,
  buildInvitationEmailBodies,
  computeCalendarInvitationPreviewDigest,
  IcsValidationError,
  MAX_INVITATION_ATTENDEES,
  validateIanaTzid,
  validateOrGenerateIcalUid,
  validateRecurrenceId,
  validateRrule,
  validateStartAndEndIso,
  type NormalizedInvitationAttendee,
} from '../calendar/ics-engine';
import type { SelfHostedMailKernelAdapter } from '../kernel/types';
import type { BffStore, CalendarInvitationEntity } from '../store/types';
import { acquireIdempotencySlot, parseIdempotencyKeyHeader } from '../utils/idempotency';
import { syncInboundMessagesFromKernel } from './mail';

export interface CalendarRouteDeps {
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  security: SecurityOptions;
  idempotencyInProgressTtlMs?: number;
}

const PrivateAuthBodySchema = z.object({
  state: PrivateCalendarAuthStateSchema,
});

const CalendarProposalBodySchema = z.object({
  mode: z.enum(['create', 'reschedule', 'decline', 'counter', 'cancel']),
  eventId: z.string().optional(),
  title: z.string(),
  attendeeEmail: z.string().optional(),
  date: z.string(),
  startTime: z.string(),
  endTime: z.string(),
  timezone: z.string().default('GMT+8'),
  note: z.string().optional(),
  ownerType: z.enum(['human', 'bot']).optional(),
  ownerBotId: z.string().optional(),
  externalDeadlines: z.array(ReadOnlyDeadlineSchema).optional(),
});

const SetCalendarDelegateBodySchema = z.object({
  delegateBotId: z.string().trim().min(1).nullable(),
});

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

function formatDayLabel(dateStr: string): string {
  const d = new Date(`${dateStr}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return dateStr;
  const days = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
  return `${days[d.getUTCDay()]} ${dateStr.slice(5)}`;
}

/**
 * P2: Dynamically builds candidate external availability windows from weekStart
 * (Wed + Thu windows of the requested week, avoiding hardcoded static dates).
 */
function buildCandidateWindowsForWeek(
  weekStart: string,
): Array<{ date: string; startTime: string; endTime: string }> {
  const dayWed = addDaysIso(weekStart, 2);
  const dayThu = addDaysIso(weekStart, 3);
  return [
    { date: dayWed, startTime: '10:00', endTime: '10:45' },
    { date: dayWed, startTime: '14:00', endTime: '16:00' },
    { date: dayThu, startTime: '10:00', endTime: '12:00' },
    { date: dayThu, startTime: '14:00', endTime: '14:45' },
    { date: dayThu, startTime: '16:00', endTime: '16:45' },
  ];
}

async function resolveVisibleCalendarEvents(
  store: BffStore,
  kernel: SelfHostedMailKernelAdapter,
  principal: { principal_id: string; mailboxAddress?: string },
  scope: { tenantId: string; legalEntityId: string; projectId: string },
  weekStart: string,
  weekEnd: string,
): Promise<{
  privateAuthState: 'authorized' | 'revoked';
  privateCalendarSyncWarning?: string;
  events: CalendarEvent[];
}> {
  const principalId = principal.principal_id;
  const [rawWorkEvents, bots] = await Promise.all([
    store.listWorkCalendarEvents(scope),
    store.listBots(scope),
  ]);
  const botNameById = new Map(bots.map((b) => [b.record.id, b.record.name]));
  const workEvents: CalendarEvent[] = rawWorkEvents.map((ev) => {
    if (isPrivateFreeBusyBlock(ev)) return ev;
    const ownerBotName =
      ev.ownerBotName ?? (ev.ownerBotId ? botNameById.get(ev.ownerBotId) : undefined);
    return {
      ...ev,
      ownerType: ev.ownerType ?? (ev.layer === 'bot' ? 'bot' : 'human'),
      ownerBotName,
    };
  });
  const privateAuthState = await store.getPrivateCalendarAuth(principalId);

  if (privateAuthState === 'revoked') {
    await store.clearPrivateFreeBusyCache(principalId);
    return {
      privateAuthState: 'revoked',
      events: workEvents.filter((e) => !isPrivateFreeBusyBlock(e)),
    };
  }

  // Bug-2 + P1-3 fix: Pass full mailboxAddress (or principal_id) directly to kernel so StalwartKernelAdapter
  // can match full-email `caldavPrincipalMap` & `serviceAuthByMailbox` first before falling back to local-part;
  // gracefully degrade on CalDAV 404/unavailable so missing private calendars NEVER 500 work/Bot week views!
  const caldavSubject = principal.mailboxAddress?.trim() || principal.principal_id;
  try {
    const sanitizedRaw = await kernel.queryPrivateFreeBusy(caldavSubject, weekStart, weekEnd);
    const strictPrivateBlocks: PrivateFreeBusyBlock[] = sanitizedRaw.map((b) =>
      PrivateFreeBusyBlockSchema.parse(b),
    );
    await store.setPrivateFreeBusyCache(principalId, strictPrivateBlocks);

    return {
      privateAuthState: 'authorized',
      events: [...workEvents, ...strictPrivateBlocks],
    };
  } catch (err) {
    const cachedPrivate = await store.getPrivateFreeBusyCache(principalId);
    const reason = err instanceof Error ? err.message : 'CalDAV 不可达';
    return {
      privateAuthState: 'authorized',
      privateCalendarSyncWarning: `私人日历暂未开通或同步降级，已展示工作与 Bot 日程并回退本地忙闲缓存（${reason}）`,
      events: [...workEvents, ...cachedPrivate],
    };
  }
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.trim().toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.trim().toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function toCalendarInvitationRecord(entity: CalendarInvitationEntity): CalendarInvitationRecord {
  return CalendarInvitationRecordSchema.parse({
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
}

function normalizeAndDedupeAttendees(
  rawAttendees: Array<{
    email: string;
    name?: string;
    role?: CalendarInvitationAttendeeRole;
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
    deduped.push({
      email,
      name: (item.name ?? '').trim(),
      role: item.role ?? 'REQ-PARTICIPANT',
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

type ResolvedOrganizerResult =
  | { ok: true; organizerEmail: string; organizerName: string; senderKind: 'human' | 'bot' }
  | { ok: false; status: 400 | 403 | 422; code: string; reason: string; message: string };

async function resolveAndAuthorizeOrganizer(
  store: BffStore,
  kernel: SelfHostedMailKernelAdapter,
  auth: AuthContext,
  requestedOrganizerEmail?: string,
  requestedOrganizerName?: string,
): Promise<ResolvedOrganizerResult> {
  const callerPrimary = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
  const callerCorp = normalizeValidMailboxEmail(auth.principal.corp_email);
  const scopedBots = await store.listBots(auth.scope);

  let organizerEmail: string | null = null;
  let organizerName = '';
  let senderKind: 'human' | 'bot' = 'human';

  if (requestedOrganizerEmail !== undefined && requestedOrganizerEmail.trim().length > 0) {
    const normalizedRequested = normalizeValidMailboxEmail(requestedOrganizerEmail);
    if (!normalizedRequested) {
      return {
        ok: false,
        status: 400,
        code: 'HTTP_ERROR',
        reason: 'invalid_organizer_email',
        message: '组织者邮箱地址格式无效',
      };
    }

    if (normalizedRequested === callerPrimary || normalizedRequested === callerCorp) {
      organizerEmail = normalizedRequested;
      organizerName =
        requestedOrganizerName?.trim() ||
        sanitizeSenderDisplayName(auth.principal.name, normalizedRequested);
      senderKind = 'human';
    } else {
      const matchedBot = scopedBots.find(
        (b) =>
          b.record.status === 'active' &&
          normalizeValidMailboxEmail(b.record.mailbox) === normalizedRequested,
      );
      if (!matchedBot) {
        return {
          ok: false,
          status: 403,
          code: '403_FORBIDDEN',
          reason: 'organizer_mailbox_forbidden',
          message: `严禁借用他人邮箱（${normalizedRequested}）发起日程邀约，仅允许使用本人已开通邮箱或当前作用域运行中 Bot 邮箱`,
        };
      }
      organizerEmail = normalizedRequested;
      organizerName = requestedOrganizerName?.trim() || matchedBot.record.name;
      senderKind = 'bot';
    }
  } else {
    if (!callerPrimary) {
      return {
        ok: false,
        status: 422,
        code: 'HTTP_ERROR',
        reason: 'sender_identity_not_found',
        message: '当前登录账号尚未开通有效企业邮箱，无法发起日程邀约，请切换已开通的协作 Bot 邮箱或联系管理员开通',
      };
    }
    organizerEmail = callerPrimary;
    organizerName =
      requestedOrganizerName?.trim() ||
      sanitizeSenderDisplayName(auth.principal.name, callerPrimary);
    senderKind = 'human';
  }

  // Verify mailbox identity is provisioned in kernel (fail-closed -> 422)
  const recheck = await kernel.providerRecheck(organizerEmail);
  if (
    !recheck.ok &&
    (recheck.detail.includes('尚未开通') || recheck.detail.includes('JMAP Identity'))
  ) {
    return {
      ok: false,
      status: 422,
      code: 'HTTP_ERROR',
      reason: 'sender_identity_not_found',
      message:
        senderKind === 'human'
          ? `当前发件邮箱（${organizerEmail}）尚未开通企业邮局发件身份，无法发起日程邀约，请切换已开通的协作 Bot 邮箱或联系管理员开通`
          : `当前协作 Bot 邮箱（${organizerEmail}）尚未在企业邮局开通有效发件身份，请联系管理员核查邮局开箱状态`,
    };
  }

  return { ok: true, organizerEmail, organizerName, senderKind };
}

async function canPrincipalAccessCalendarInvitation(
  store: BffStore,
  auth: AuthContext,
  invitation: CalendarInvitationEntity,
): Promise<boolean> {
  if (invitation.principalId === auth.principal.principal_id) {
    return true;
  }
  const orgLower = invitation.organizerEmail.trim().toLowerCase();
  const callerPrimary = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
  const callerCorp = normalizeValidMailboxEmail(auth.principal.corp_email);
  if ((callerPrimary && callerPrimary === orgLower) || (callerCorp && callerCorp === orgLower)) {
    return true;
  }
  const scopedBots = await store.listBots(auth.scope);
  return scopedBots.some(
    (b) =>
      (b.record.status === 'active' ||
        b.record.status === 'revoking' ||
        b.record.status === 'revoked') &&
      normalizeValidMailboxEmail(b.record.mailbox) === orgLower,
  );
}

export function registerCalendarRoutes(app: FastifyInstance, deps: CalendarRouteDeps): void {
  const { store, kernel, security, idempotencyInProgressTtlMs } = deps;

  // 8a. GET /api/v1/calendar/week (plus V2.10 alias GET /api/v1/calendar/events)
  const handleGetCalendarWeek = async (
    request: import('fastify').FastifyRequest<{ Querystring: { weekStart?: string } }>,
    reply: import('fastify').FastifyReply,
  ) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '日历详情与会议议题')) return;

    const defaults = store.getCalendarWeekBounds();
    const weekStart = request.query.weekStart || defaults.weekStart;
    const weekEnd = request.query.weekStart ? addDaysIso(weekStart, 6) : defaults.weekEnd;

    const { privateAuthState, privateCalendarSyncWarning, events } =
      await resolveVisibleCalendarEvents(
        store,
        kernel,
        auth.principal,
        auth.scope,
        weekStart,
        weekEnd,
      );
    const readOnlyDeadlines = await store.getReadOnlyDeadlines(auth.scope);

    return reply.code(200).send(
      CalendarRangeDataSchema.parse({
        weekStart,
        weekEnd,
        timezone: 'GMT+8',
        privateAuthState,
        privateCalendarSyncWarning,
        events,
        readOnlyDeadlines,
      }),
    );
  };
  app.get<{ Querystring: { weekStart?: string } }>('/api/v1/calendar/week', handleGetCalendarWeek);
  app.get<{ Querystring: { weekStart?: string } }>('/api/v1/calendar/events', handleGetCalendarWeek);

  // 8b. POST /api/v1/calendar/private-auth
  app.post('/api/v1/calendar/private-auth', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '私人日历授权设置')) return;

    const parsed = PrivateAuthBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '私人日历授权状态参数无效',
      });
    }

    await store.setPrivateCalendarAuth(auth.principal.principal_id, parsed.data.state, auth.scope);
    if (parsed.data.state === 'revoked') {
      await store.clearPrivateFreeBusyCache(auth.principal.principal_id);
    }

    const defaults = store.getCalendarWeekBounds();
    const { privateAuthState, privateCalendarSyncWarning, events } =
      await resolveVisibleCalendarEvents(
        store,
        kernel,
        auth.principal,
        auth.scope,
        defaults.weekStart,
        defaults.weekEnd,
      );
    const readOnlyDeadlines = await store.getReadOnlyDeadlines(auth.scope);

    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'calendar.private_auth.updated',
      resourceType: 'private_calendar_auth',
      resourceId: auth.principal.principal_id,
      payload: { state: parsed.data.state },
    });

    return reply.code(200).send(
      CalendarRangeDataSchema.parse({
        weekStart: defaults.weekStart,
        weekEnd: defaults.weekEnd,
        timezone: 'GMT+8',
        privateAuthState,
        privateCalendarSyncWarning,
        events,
        readOnlyDeadlines,
      }),
    );
  });

  // V2.2: GET /api/v1/calendar/delegate & PUT /api/v1/calendar/delegate (Human-Leading-Multi-Bot Schedule Butler)
  app.get('/api/v1/calendar/delegate', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '行程管家委派配置')) return;

    const delegation = await store.getCalendarDelegation(auth.scope, auth.principal.principal_id);
    let delegateBotName: string | null = null;
    let delegateBotMailbox: string | null = null;
    let effectiveBotId = delegation.delegateBotId;
    if (effectiveBotId) {
      const bot = await store.getBot(auth.scope, effectiveBotId);
      if (!bot || bot.record.status !== 'active') {
        effectiveBotId = null;
      } else {
        delegateBotName = bot.record.name;
        delegateBotMailbox = bot.record.mailbox;
      }
    }

    return reply.code(200).send(
      CalendarDelegationSchema.parse({
        principalId: auth.principal.principal_id,
        delegateBotId: effectiveBotId,
        delegateBotName,
        delegateBotMailbox,
        updatedAt: delegation.updatedAt,
      }),
    );
  });

  app.put('/api/v1/calendar/delegate', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '行程管家委派设置')) return;

    const parsed = SetCalendarDelegateBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ code: 'HTTP_ERROR', message: '行程管家委派参数无效' });
    }

    let delegateBotName: string | null = null;
    let delegateBotMailbox: string | null = null;
    const targetBotId = parsed.data.delegateBotId;
    if (targetBotId !== null) {
      const bot = await store.getBot(auth.scope, targetBotId);
      if (!bot) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未在当前租户/法人/项目作用域内找到指定 Bot',
        });
      }
      if (bot.record.status !== 'active') {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: `仅运行中的 Bot 可被委派为行程管家，当前「${bot.record.name}」状态为 ${bot.record.status}`,
        });
      }
      delegateBotName = bot.record.name;
      delegateBotMailbox = bot.record.mailbox;
    }

    const saved = await store.setCalendarDelegation(
      auth.scope,
      auth.principal.principal_id,
      targetBotId,
    );
    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'calendar.delegate.updated',
      resourceType: 'calendar_delegation',
      resourceId: auth.principal.principal_id,
      payload: { delegateBotId: targetBotId, delegateBotName },
    });

    return reply.code(200).send(
      CalendarDelegationSchema.parse({
        principalId: auth.principal.principal_id,
        delegateBotId: saved.delegateBotId,
        delegateBotName,
        delegateBotMailbox,
        updatedAt: saved.updatedAt,
      }),
    );
  });

  // 9a. POST /api/v1/calendar/proposals/validate-and-send
  app.post('/api/v1/calendar/proposals/validate-and-send', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '日程邀约与修改')) return;

    const parsed = CalendarProposalBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '日程提案参数不合法',
      });
    }

    const req = parsed.data;
    const attendeeCheck = validateSingleAttendeeEmail(req.attendeeEmail);
    if (!attendeeCheck.valid) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: attendeeCheck.error ?? '仅允许填写单个受邀邮箱',
      });
    }

    const workEvents = await store.listWorkCalendarEvents(auth.scope);
    const cachedPrivate = await store.getPrivateFreeBusyCache(auth.principal.principal_id);

    if (req.eventId && cachedPrivate.some((p) => p.id === req.eventId)) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '私人日历忙闲块为只读隐私块，禁止改期、取消或发起对外邮件通知',
      });
    }

    const contacts = await store.listContacts(auth.scope);
    const lookupVendorName = (email?: string): string | undefined => {
      if (!email) return undefined;
      const lower = email.toLowerCase();
      const c = contacts.find((x) => x.identifiers.some((i) => i.email.toLowerCase() === lower));
      return c ? c.name : email;
    };

    const readOnlyDeadlines = await store.getReadOnlyDeadlines(auth.scope);
    const allDeadlines = [...readOnlyDeadlines, ...(req.externalDeadlines ?? [])].filter(
      (dl, idx, arr) => arr.findIndex((x) => x.id === dl.id) === idx,
    );

    const timeSummary = `${formatDayLabel(req.date)} ${req.startTime}–${req.endTime} (${req.timezone})`;
    let deadlineConflictWarning: string | undefined;
    for (const dl of allDeadlines) {
      if (
        (req.mode === 'create' || req.mode === 'reschedule' || req.mode === 'counter') &&
        (req.date > dl.date ||
          (req.date === dl.date && timeToMinutes(req.endTime) > timeToMinutes(dl.time)))
      ) {
        deadlineConflictWarning = `提示：所选时间（${timeSummary}）已触及或超过只读截止日「${dl.title}」（${dl.date} ${dl.time}），系统不会修改任务截止日。`;
      }
    }

    let emailNotification:
      | { to: string; subject: string; timeSummary: string; sentAt: string }
      | undefined;
    const nowIso = new Date().toISOString();

    let resolvedOwnerType: 'human' | 'bot' = req.ownerType ?? 'human';
    let resolvedOwnerBotId: string | undefined;
    let resolvedOwnerBotName: string | undefined;
    if (resolvedOwnerType === 'bot' || req.ownerBotId) {
      const botEntity = req.ownerBotId ? await store.getBot(auth.scope, req.ownerBotId) : null;
      if (!botEntity || botEntity.record.status !== 'active') {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '请选择当前作用域内已获批准运行中的 Bot 作为日程归属主体',
        });
      }
      resolvedOwnerType = 'bot';
      resolvedOwnerBotId = botEntity.record.id;
      resolvedOwnerBotName = botEntity.record.name;
    }

    // Enforce delegation boundary: a non-delegated Bot may NOT modify a human-owned event
    if (req.mode !== 'create' && req.eventId && resolvedOwnerType === 'bot' && resolvedOwnerBotId) {
      const targetEv = workEvents.find(
        (e): e is WorkCalendarEvent => !isPrivateFreeBusyBlock(e) && e.id === req.eventId,
      );
      if (targetEv && (targetEv.ownerType ?? 'human') === 'human') {
        const delegation = await store.getCalendarDelegation(
          auth.scope,
          auth.principal.principal_id,
        );
        if (delegation.delegateBotId !== resolvedOwnerBotId) {
          return reply.code(403).send({
            code: '403_FORBIDDEN',
            message: '非被委派的行程管家 Bot 严禁代改人类工作日程',
          });
        }
      }
    }

    if (req.mode === 'create') {
      const icalUid = `tl-cal-${Date.now()}-${crypto.randomBytes(3).toString('hex')}@company.example`;
      const ev: WorkCalendarEvent = {
        id: `ev_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
        layer: resolvedOwnerType === 'bot' ? 'bot' : 'work',
        title: req.title,
        date: req.date,
        startTime: req.startTime,
        endTime: req.endTime,
        timezone: req.timezone,
        status: 'proposed_pending',
        imip_partstat: 'NEEDS-ACTION',
        confirmed_status: 'unconfirmed',
        statusLabel: '已发邀请 · 待对方确认',
        attendeeEmail: attendeeCheck.email,
        attendeeName: lookupVendorName(attendeeCheck.email),
        detail: req.note || '单家隔离邀约，已自动隐藏私人日历详情与其他供应商会议。',
        canSendEmail: true,
        ownerType: resolvedOwnerType,
        ownerBotId: resolvedOwnerBotId,
        ownerBotName: resolvedOwnerBotName,
      };
      if (attendeeCheck.email) {
        emailNotification = {
          to: attendeeCheck.email,
          subject: `会议邀请：${req.title}（${timeSummary}）`,
          timeSummary,
          sentAt: nowIso,
        };
        ev.lastEmailNotification = emailNotification;
      }
      workEvents.push(ev);
      await kernel.putCalendarEventAndImip({
        icalUid,
        title: ev.title,
        description: ev.detail,
        date: ev.date,
        startTime: ev.startTime,
        endTime: ev.endTime,
        timezone: ev.timezone,
        attendeeEmail: attendeeCheck.email,
        method: 'REQUEST',
        partstat: 'NEEDS-ACTION',
      });
    } else if (req.mode === 'reschedule' || req.mode === 'counter') {
      const orig = workEvents.find(
        (e): e is WorkCalendarEvent => !isPrivateFreeBusyBlock(e) && e.id === req.eventId,
      );
      if (orig) {
        orig.previousStatus = orig.status;
        orig.previousStatusLabel = orig.statusLabel;
        orig.previousImipPartstat = orig.imip_partstat;
        orig.previousConfirmedStatus = orig.confirmed_status;
        orig.status = 'reschedule_requested';
        orig.statusLabel = '已保留原时段 · 改期待确认';
      }
      const resolvedAttendee = attendeeCheck.email || orig?.attendeeEmail;
      const icalUid = `tl-cal-prop-${Date.now()}-${crypto.randomBytes(3).toString('hex')}@bot.acme.example`;
      const proposed: WorkCalendarEvent = {
        id: `ev_prop_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
        layer: 'bot',
        title: `拟改期：${req.title.replace(/^拟改期：/, '')}`,
        date: req.date,
        startTime: req.startTime,
        endTime: req.endTime,
        timezone: req.timezone,
        status: 'proposed_pending',
        imip_partstat: 'NEEDS-ACTION',
        confirmed_status: 'unconfirmed',
        statusLabel: deadlineConflictWarning ? '待对方确认 · 触及截标截止' : '待对方确认',
        attendeeEmail: resolvedAttendee,
        attendeeName: lookupVendorName(resolvedAttendee),
        detail:
          req.note ||
          `保留原时段，新增待确认改期提议（${timeSummary}），绝不修改内部只读截止日。`,
        canSendEmail: true,
        originalEventId: orig?.id,
      };
      if (proposed.attendeeEmail) {
        emailNotification = {
          to: proposed.attendeeEmail,
          subject: `改期提议：${req.title}（${timeSummary}）`,
          timeSummary,
          sentAt: nowIso,
        };
        proposed.lastEmailNotification = emailNotification;
      }
      workEvents.push(proposed);
      await kernel.putCalendarEventAndImip({
        icalUid,
        title: proposed.title,
        description: proposed.detail,
        date: proposed.date,
        startTime: proposed.startTime,
        endTime: proposed.endTime,
        timezone: proposed.timezone,
        attendeeEmail: proposed.attendeeEmail,
        method: 'REQUEST',
        partstat: 'NEEDS-ACTION',
      });
    } else if (req.mode === 'decline') {
      const orig = workEvents.find(
        (e): e is WorkCalendarEvent => !isPrivateFreeBusyBlock(e) && e.id === req.eventId,
      );
      if (orig) {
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
            sentAt: nowIso,
          };
          orig.lastEmailNotification = emailNotification;
        }
        await kernel.putCalendarEventAndImip({
          icalUid: `tl-cal-${orig.id}@bot.acme.example`,
          title: orig.title,
          date: orig.date,
          startTime: orig.startTime,
          endTime: orig.endTime,
          timezone: orig.timezone,
          attendeeEmail: orig.attendeeEmail,
          method: 'REPLY',
          partstat: 'DECLINED',
        });
      }
    } else if (req.mode === 'cancel') {
      const orig = workEvents.find(
        (e): e is WorkCalendarEvent => !isPrivateFreeBusyBlock(e) && e.id === req.eventId,
      );
      if (orig) {
        orig.status = 'cancelled';
        orig.imip_partstat = 'CANCELLED';
        orig.confirmed_status = 'cancelled';
        orig.statusLabel = '已取消';
        if (orig.originalEventId) {
          const parent = workEvents.find(
            (e): e is WorkCalendarEvent =>
              !isPrivateFreeBusyBlock(e) && e.id === orig.originalEventId,
          );
          if (parent) {
            parent.status = parent.previousStatus ?? 'confirmed';
            parent.statusLabel = parent.previousStatusLabel ?? '已恢复原时段状态';
            parent.imip_partstat = parent.previousImipPartstat ?? 'NEEDS-ACTION';
            parent.confirmed_status = parent.previousConfirmedStatus ?? 'unconfirmed';
          }
        }
        if (orig.attendeeEmail) {
          const origTime = `${formatDayLabel(orig.date)} ${orig.startTime}–${orig.endTime} (${orig.timezone})`;
          emailNotification = {
            to: orig.attendeeEmail,
            subject: `会议取消通知：${orig.title}（${origTime}）`,
            timeSummary: origTime,
            sentAt: nowIso,
          };
          orig.lastEmailNotification = emailNotification;
        }
        await kernel.putCalendarEventAndImip({
          icalUid: `tl-cal-${orig.id}@bot.acme.example`,
          title: orig.title,
          date: orig.date,
          startTime: orig.startTime,
          endTime: orig.endTime,
          timezone: orig.timezone,
          attendeeEmail: orig.attendeeEmail,
          method: 'CANCEL',
          partstat: 'CANCELLED',
        });
      }
    }

    await store.saveWorkCalendarEvents(auth.scope, workEvents);

    const defaults = store.getCalendarWeekBounds();
    const { events } = await resolveVisibleCalendarEvents(
      store,
      kernel,
      auth.principal,
      auth.scope,
      defaults.weekStart,
      defaults.weekEnd,
    );

    return reply.code(200).send(
      CalendarProposalResultSchema.parse({
        events,
        deadlines: readOnlyDeadlines,
        deadlineConflictWarning,
        emailNotification,
      }),
    );
  });

  // 9b. GET /api/v1/calendar/external-preview?contact_id=&invitee_email=&week_start=
  app.get<{
    Querystring: { contact_id?: string; invitee_email?: string; week_start?: string };
  }>('/api/v1/calendar/external-preview', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '外部忙闲预览')) return;

    const contacts = await store.listContacts(auth.scope);
    const contact = request.query.contact_id
      ? contacts.find((c) => c.id === request.query.contact_id)
      : undefined;

    const primaryEmail =
      contact?.identifiers.find((i) => i.status === 'primary' && i.verifiedByReview)?.email ||
      request.query.invitee_email ||
      'sales@starlight.example';
    const inviteeLower = primaryEmail.trim().toLowerCase();
    const inviteeName =
      contact?.name ??
      contacts.find((c) => c.identifiers.some((i) => i.email.toLowerCase() === inviteeLower))
        ?.name ??
      primaryEmail;

    const defaults = store.getCalendarWeekBounds();
    const weekStart = request.query.week_start || defaults.weekStart;
    const weekEnd = request.query.week_start ? addDaysIso(weekStart, 6) : defaults.weekEnd;
    const { privateAuthState, events } = await resolveVisibleCalendarEvents(
      store,
      kernel,
      auth.principal,
      auth.scope,
      weekStart,
      weekEnd,
    );
    const revoked = privateAuthState === 'revoked';

    const candidateWindows = buildCandidateWindowsForWeek(weekStart);

    const slots: ExternalAvailabilitySlot[] = candidateWindows.map((win) => {
      const overlapping = events.filter((ev) => {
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

    return reply.code(200).send(
      ExternalAvailabilityPreviewSchema.parse({
        contactId: contact?.id,
        inviteeEmail: primaryEmail,
        inviteeName,
        timezone: 'GMT+8',
        privateAuthRevoked: revoked,
        privacySummary: `以下为发往 ${inviteeName}（${primaryEmail}）的独立忙闲预览：其他供应商会议、私人日历详情及内部任务截止日均完全不可见。`,
        slots,
      }),
    );
  });

  /* ==================== V2.16: BATCH RFC 5545/6047 ICS INVITATIONS & RSVP ==================== */

  // 9c. POST /api/v1/calendar/invitations/preview (zero side effects, deterministic previewDigest)
  app.post('/api/v1/calendar/invitations/preview', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '批量日程邀约预览')) return;

    const parsed = CalendarInvitationPreviewRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        reason: 'invalid_invitation_request',
        message: parsed.error.issues[0]?.message || '批量日程邀约预览参数不合法',
      });
    }

    const req = parsed.data;
    let attendees: NormalizedInvitationAttendee[];
    let icalUid: string;
    let tzid: string;
    let normalizedRrule: string | null;
    let normalizedRecurrenceId: string | null;
    let normalizedStartIso: string;
    let normalizedEndIso: string;

    try {
      attendees = normalizeAndDedupeAttendees(req.attendees);
      icalUid = validateOrGenerateIcalUid(req.icalUid);
      tzid = validateIanaTzid(req.tzid);
      const { startDate, endDate } = validateStartAndEndIso(req.startIso, req.endIso);
      normalizedStartIso = startDate.toISOString();
      normalizedEndIso = endDate.toISOString();
      normalizedRrule = req.rrule ? validateRrule(req.rrule) : null;
      normalizedRecurrenceId = req.recurrenceId ? validateRecurrenceId(req.recurrenceId) : null;
    } catch (err) {
      const reason = err instanceof IcsValidationError ? err.reason : 'invalid_ics_params';
      const message = err instanceof Error ? err.message : '日程 ICS 参数校验失败';
      return reply.code(400).send({ code: 'HTTP_ERROR', reason, message });
    }

    const orgRes = await resolveAndAuthorizeOrganizer(
      store,
      kernel,
      auth,
      req.organizerEmail,
      req.organizerName,
    );
    if (!orgRes.ok) {
      return reply.code(orgRes.status).send({
        code: orgRes.code,
        reason: orgRes.reason,
        message: orgRes.message,
      });
    }

    const latest = await store.getLatestCalendarInvitationByUidInScope(auth.scope, icalUid);
    const resolvedSequence =
      req.sequence !== undefined ? req.sequence : latest ? latest.sequence + 1 : 0;
    if (latest && resolvedSequence <= latest.sequence) {
      return reply.code(409).send({
        code: '409_CONFLICT',
        reason: 'sequence_conflict',
        latestSequence: latest.sequence,
        expectedMinSequence: latest.sequence + 1,
        message: `日程 UID「${icalUid}」当前最新版本为 SEQUENCE=${latest.sequence}，新邀约版本号必须严格递增（期望 >= ${latest.sequence + 1}）`,
      });
    }

    const classifiedAttendees = await Promise.all(
      attendees.map(async (att) => {
        const internal = await store.findActiveInternalSenderByEmailInLegalEntity(
          auth.scope.tenantId,
          auth.scope.legalEntityId,
          att.email,
        );
        return {
          ...att,
          isExternal: internal === null,
        };
      }),
    );

    const internalAttendeeCount = classifiedAttendees.filter((a) => !a.isExternal).length;
    const externalAttendeeCount = classifiedAttendees.filter((a) => a.isExternal).length;
    const attendeeVisibility = req.attendeeVisibility ?? 'isolated';

    let icsPreview: string;
    try {
      icsPreview = buildCalendarInvitationIcs({
        icalUid,
        sequence: resolvedSequence,
        method: req.method,
        title: req.title,
        description: req.description ?? '',
        location: req.location ?? '',
        startIso: normalizedStartIso,
        endIso: normalizedEndIso,
        tzid,
        rrule: normalizedRrule,
        recurrenceId: normalizedRecurrenceId,
        organizerEmail: orgRes.organizerEmail,
        organizerName: orgRes.organizerName,
        attendees,
      });
    } catch (err) {
      const reason = err instanceof IcsValidationError ? err.reason : 'invalid_ics_params';
      const message = err instanceof Error ? err.message : '生成 RFC 5545 ICS 预览失败';
      return reply.code(400).send({ code: 'HTTP_ERROR', reason, message });
    }

    const previewDigest = computeCalendarInvitationPreviewDigest({
      icalUid,
      sequence: resolvedSequence,
      method: req.method,
      title: req.title,
      description: req.description ?? '',
      location: req.location ?? '',
      startIso: normalizedStartIso,
      endIso: normalizedEndIso,
      tzid,
      rrule: normalizedRrule,
      recurrenceId: normalizedRecurrenceId,
      organizerEmail: orgRes.organizerEmail,
      organizerName: orgRes.organizerName,
      attendeeVisibility,
      attendees,
    });

    const visibilityDesc =
      attendeeVisibility === 'shared'
        ? '共享名单模式（所有参会人可见完整受邀名单）'
        : '隐私隔离模式（外部参会人仅见组织者与本人，零泄露内部员工或其他外部受邀人）';
    const previewSummary =
      `${req.method === 'CANCEL' ? '取消会议' : '发起日程邀约'}「${req.title.replace(/[\r\n]+/g, ' ')}」` +
      `（${normalizedStartIso} ~ ${normalizedEndIso}，时区 ${tzid}，SEQUENCE=${resolvedSequence}）：` +
      `共 ${classifiedAttendees.length} 位参会人（本企业内部 ${internalAttendeeCount} 人，外部邮箱 ${externalAttendeeCount} 人），` +
      `组织者 ${orgRes.organizerName} <${orgRes.organizerEmail}>，可见性：${visibilityDesc}。`;

    return reply.code(200).send(
      CalendarInvitationPreviewResponseSchema.parse({
        icalUid,
        sequence: resolvedSequence,
        method: req.method,
        title: req.title,
        description: req.description ?? '',
        location: req.location ?? '',
        startIso: normalizedStartIso,
        endIso: normalizedEndIso,
        tzid,
        rrule: normalizedRrule,
        recurrenceId: normalizedRecurrenceId,
        organizerEmail: orgRes.organizerEmail,
        organizerName: orgRes.organizerName,
        attendeeVisibility,
        approvalRef: req.approvalRef ?? null,
        attendees: classifiedAttendees,
        internalAttendeeCount,
        externalAttendeeCount,
        previewSummary,
        icsPreview,
        previewDigest,
      }),
    );
  });

  // 9d. POST /api/v1/calendar/invitations/confirm (mandatory Idempotency-Key + timingSafe previewDigest)
  app.post('/api/v1/calendar/invitations/confirm', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '批量日程邀约确认发送')) return;

    // 1. Mandatory Idempotency-Key Header
    const parsedIdem = parseIdempotencyKeyHeader(request);
    if (!parsedIdem.ok) {
      return reply.code(parsedIdem.status).send({
        code: parsedIdem.code,
        reason: parsedIdem.reason,
        message: parsedIdem.message,
      });
    }
    if (!parsedIdem.key) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        reason: 'missing_idempotency_key',
        message: '确认发送批量日程邀约必须提供 Idempotency-Key 请求头以防止重复投递',
      });
    }

    // 2. Validate body schema
    const parsed = CalendarInvitationConfirmRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        reason: 'invalid_invitation_request',
        message: parsed.error.issues[0]?.message || '批量日程邀约确认参数不合法',
      });
    }
    const req = parsed.data;

    // 3. Atomic V2.15 idempotency reservation with P1-2 beforeStaleTakeover self-healing replay
    const idemSlot = await acquireIdempotencySlot({
      store,
      scope: auth.scope,
      request,
      reply,
      routeKey: 'POST:/api/v1/calendar/invitations/confirm',
      body: req,
      explicitKey: parsedIdem.key,
      inProgressTtlMs: idempotencyInProgressTtlMs,
      beforeStaleTakeover: async () => {
        const existingInv = await store.findCalendarInvitationByIdempotencyKey(
          auth.scope,
          parsedIdem.key!,
        );
        if (!existingInv) return null;
        if (existingInv.status === 'preview') {
          return { inProgress: true };
        }
        return {
          statusCode: 200,
          body: toCalendarInvitationRecord(existingInv),
        };
      },
    });
    if (idemSlot.handled) {
      return;
    }
    const claim = idemSlot.claim;

    try {
      let attendees: NormalizedInvitationAttendee[];
      let icalUid: string;
      let tzid: string;
      let normalizedRrule: string | null;
      let normalizedRecurrenceId: string | null;
      let normalizedStartIso: string;
      let normalizedEndIso: string;

      try {
        attendees = normalizeAndDedupeAttendees(req.attendees);
        icalUid = validateOrGenerateIcalUid(req.icalUid);
        tzid = validateIanaTzid(req.tzid);
        const { startDate, endDate } = validateStartAndEndIso(req.startIso, req.endIso);
        normalizedStartIso = startDate.toISOString();
        normalizedEndIso = endDate.toISOString();
        normalizedRrule = req.rrule ? validateRrule(req.rrule) : null;
        normalizedRecurrenceId = req.recurrenceId ? validateRecurrenceId(req.recurrenceId) : null;
      } catch (err) {
        const reason = err instanceof IcsValidationError ? err.reason : 'invalid_ics_params';
        const message = err instanceof Error ? err.message : '日程 ICS 参数校验失败';
        return reply.code(400).send({ code: 'HTTP_ERROR', reason, message });
      }

      const orgRes = await resolveAndAuthorizeOrganizer(
        store,
        kernel,
        auth,
        req.organizerEmail,
        req.organizerName,
      );
      if (!orgRes.ok) {
        return reply.code(orgRes.status).send({
          code: orgRes.code,
          reason: orgRes.reason,
          message: orgRes.message,
        });
      }

      // 4. Server-side previewDigest recomputation (including organizerName & attendeeVisibility) + constant-time comparison
      const attendeeVisibility = req.attendeeVisibility ?? 'isolated';
      const expectedDigest = computeCalendarInvitationPreviewDigest({
        icalUid,
        sequence: req.sequence,
        method: req.method,
        title: req.title,
        description: req.description ?? '',
        location: req.location ?? '',
        startIso: normalizedStartIso,
        endIso: normalizedEndIso,
        tzid,
        rrule: normalizedRrule,
        recurrenceId: normalizedRecurrenceId,
        organizerEmail: orgRes.organizerEmail,
        organizerName: orgRes.organizerName,
        attendeeVisibility,
        attendees,
      });

      if (!timingSafeHexEqual(expectedDigest, req.previewDigest)) {
        return reply.code(409).send({
          code: '409_CONFLICT',
          reason: 'preview_digest_mismatch',
          message: '日程预览摘要校验失败：检测到预览后参会人、可见性、组织者或日程内容被修改，请重新执行 preview 获取最新摘要',
        });
      }

      const classifiedAttendees = await Promise.all(
        attendees.map(async (att) => {
          const internal = await store.findActiveInternalSenderByEmailInLegalEntity(
            auth.scope.tenantId,
            auth.scope.legalEntityId,
            att.email,
          );
          return {
            ...att,
            isExternal: internal === null,
          };
        }),
      );

      // Validate ICS buildability up front before persisting to DB
      const internalOnlyAttendees: NormalizedInvitationAttendee[] = classifiedAttendees
        .filter((a) => !a.isExternal)
        .map(({ email, name, role }) => ({ email, name, role }));
      const internalCount = internalOnlyAttendees.length;
      const externalCount = classifiedAttendees.length - internalCount;

      let sharedIcsContent: string;
      try {
        sharedIcsContent = buildCalendarInvitationIcs({
          icalUid,
          sequence: req.sequence,
          method: req.method,
          title: req.title,
          description: req.description ?? '',
          location: req.location ?? '',
          startIso: normalizedStartIso,
          endIso: normalizedEndIso,
          tzid,
          rrule: normalizedRrule,
          recurrenceId: normalizedRecurrenceId,
          organizerEmail: orgRes.organizerEmail,
          organizerName: orgRes.organizerName,
          attendees,
        });
      } catch (err) {
        const reason = err instanceof IcsValidationError ? err.reason : 'invalid_ics_params';
        const message = err instanceof Error ? err.message : '生成 RFC 5545 ICS 失败';
        return reply.code(400).send({ code: 'HTTP_ERROR', reason, message });
      }

      const nowIso = new Date().toISOString();
      const invitationId = `calinv_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;

      // 5. Transactional persistence with monotonic SEQUENCE enforcement
      const createRes = await store.createCalendarInvitationTransactional({
        invitationId,
        tenantId: auth.scope.tenantId,
        legalEntityId: auth.scope.legalEntityId,
        projectId: auth.scope.projectId,
        principalId: auth.principal.principal_id,
        organizerEmail: orgRes.organizerEmail,
        organizerName: orgRes.organizerName,
        icalUid,
        sequence: req.sequence,
        method: req.method,
        title: req.title,
        description: req.description ?? '',
        location: req.location ?? '',
        startIso: normalizedStartIso,
        endIso: normalizedEndIso,
        tzid,
        rrule: normalizedRrule,
        recurrenceId: normalizedRecurrenceId,
        previewDigest: expectedDigest,
        approvalRef: req.approvalRef ?? null,
        idempotencyKey: parsedIdem.key,
        status: 'preview',
        createdAt: nowIso,
        updatedAt: nowIso,
        attendees: classifiedAttendees.map((att) => ({
          invitationId,
          tenantId: auth.scope.tenantId,
          legalEntityId: auth.scope.legalEntityId,
          projectId: auth.scope.projectId,
          attendeeEmail: att.email,
          attendeeName: att.name,
          role: att.role,
          isExternal: att.isExternal,
          deliveryStatus: 'pending',
          deliveryError: null,
          rfcMessageId: null,
          partstat: 'NEEDS-ACTION',
          replySequence: -1,
          replyComment: null,
          repliedAt: null,
          replyMessageId: null,
          updatedAt: nowIso,
        })),
      });

      if (!createRes.ok) {
        return reply.code(409).send({
          code: '409_CONFLICT',
          reason: createRes.reason,
          ...(createRes.latestSequence !== undefined
            ? { latestSequence: createRes.latestSequence }
            : {}),
          message: createRes.message,
        });
      }

      // 6. Per-attendee isolated iMIP MIME delivery (P0-2 + P2-5 strict external privacy isolation)
      const orgDomain = orgRes.organizerEmail.split('@')[1] || 'company.example';
      const deliveryUpdates: Array<{
        attendeeEmail: string;
        deliveryStatus: CalendarInvitationDeliveryStatus;
        deliveryError?: string | null;
        rfcMessageId?: string | null;
      }> = [];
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
            sequence: req.sequence,
            method: req.method,
            title: req.title,
            description: req.description ?? '',
            location: req.location ?? '',
            startIso: normalizedStartIso,
            endIso: normalizedEndIso,
            tzid,
            rrule: normalizedRrule,
            recurrenceId: normalizedRecurrenceId,
            organizerEmail: orgRes.organizerEmail,
            organizerName: orgRes.organizerName,
            attendees: [{ email: att.email, name: att.name, role: att.role }],
          });
          recipientAttendeeSummary = undefined;
        } else {
          // Internal colleague in isolated mode sees internal colleagues only (no cross-vendor external leak)
          recipientIcs = buildCalendarInvitationIcs({
            icalUid,
            sequence: req.sequence,
            method: req.method,
            title: req.title,
            description: req.description ?? '',
            location: req.location ?? '',
            startIso: normalizedStartIso,
            endIso: normalizedEndIso,
            tzid,
            rrule: normalizedRrule,
            recurrenceId: normalizedRecurrenceId,
            organizerEmail: orgRes.organizerEmail,
            organizerName: orgRes.organizerName,
            attendees: internalOnlyAttendees,
          });
          recipientAttendeeSummary =
            externalCount > 0
              ? `本企业内部参会人 ${internalCount} 人（外部受邀人已按隔离策略独立投递）`
              : `本企业内部参会人 ${internalCount} 人`;
        }

        const emailBodies = buildInvitationEmailBodies({
          method: req.method,
          title: req.title,
          description: req.description ?? '',
          location: req.location ?? '',
          startIso: normalizedStartIso,
          endIso: normalizedEndIso,
          tzid,
          rrule: normalizedRrule,
          organizerEmail: orgRes.organizerEmail,
          organizerName: orgRes.organizerName,
          attendeeSummary: recipientAttendeeSummary,
        });

        const kernelRes = await kernel.submitCalendarInvitationEmail({
          actionId: `${invitationId}_${idx}`,
          mailboxAddress: orgRes.organizerEmail,
          fromDisplay: orgRes.organizerName,
          to: att.email,
          toDisplay: att.name || undefined,
          subject: emailBodies.subject,
          bodyText: emailBodies.bodyText,
          bodyHtml: emailBodies.bodyHtml,
          calendarPart: {
            method: req.method,
            icsContent: recipientIcs,
            filename: 'invite.ics',
          },
          rfc822MessageId,
        });

        if (kernelRes.outcome === 'accepted') {
          sentCount += 1;
          deliveryUpdates.push({
            attendeeEmail: att.email,
            deliveryStatus: 'sent',
            deliveryError: null,
            rfcMessageId: kernelRes.rfc822MessageId,
          });
        } else {
          if (kernelRes.rejectReason === 'sender_identity_not_found') {
            identityNotFoundCount += 1;
          }
          deliveryUpdates.push({
            attendeeEmail: att.email,
            deliveryStatus: 'failed',
            deliveryError: kernelRes.detail,
            rfcMessageId: kernelRes.rfc822MessageId,
          });
        }
      }

      const finalStatus: CalendarInvitationStatus =
        sentCount === classifiedAttendees.length
          ? req.method === 'CANCEL'
            ? 'cancelled'
            : 'sent'
          : sentCount > 0
            ? 'partial_failed'
            : 'failed';

      const updatedEntity = await store.updateCalendarInvitationDeliveryResult(
        auth.scope,
        invitationId,
        {
          status: finalStatus,
          attendees: deliveryUpdates,
        },
      );

      if (sentCount === 0 && identityNotFoundCount === classifiedAttendees.length) {
        return reply.code(422).send({
          code: 'HTTP_ERROR',
          reason: 'sender_identity_not_found',
          message: `当前发件邮箱（${orgRes.organizerEmail}）尚未开通企业邮局发件身份，无法投递日程邀约`,
        });
      }

      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'calendar.invitation.confirmed',
        resourceType: 'calendar_invitation',
        resourceId: invitationId,
        payload: {
          icalUid,
          sequence: req.sequence,
          method: req.method,
          status: finalStatus,
          organizerEmail: orgRes.organizerEmail,
          attendeeCount: classifiedAttendees.length,
          sentCount,
          failedCount: classifiedAttendees.length - sentCount,
          approvalRef: req.approvalRef ?? null,
        },
      });

      const responseBody = toCalendarInvitationRecord(updatedEntity ?? createRes.invitation);
      await claim?.complete(200, responseBody);
      return reply.code(200).send(responseBody);
    } finally {
      await claim?.release();
    }
  });

  // 9e. GET /api/v1/calendar/invitations/:id (strict member visibility isolation + optional ?syncReplies=1)
  app.get<{
    Params: { id: string };
    Querystring: { syncReplies?: string };
  }>('/api/v1/calendar/invitations/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '批量日程邀约详情与参会回执')) return;

    const invitation = await store.getCalendarInvitationById(auth.scope, request.params.id);
    if (!invitation) {
      return reply.code(404).send({
        code: '404_NOT_FOUND',
        message: '未在当前租户/法人/项目作用域内找到对应日程邀约记录',
      });
    }

    const canAccess = await canPrincipalAccessCalendarInvitation(store, auth, invitation);
    if (!canAccess) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: '无权查看其他成员的个人日程邀约与参会回执',
      });
    }

    const shouldSyncReplies =
      request.query.syncReplies === '1' || request.query.syncReplies === 'true';
    if (shouldSyncReplies) {
      await syncInboundMessagesFromKernel(store, kernel, auth.scope, invitation.organizerEmail);
      const refreshed = await store.getCalendarInvitationById(auth.scope, request.params.id);
      return reply.code(200).send(toCalendarInvitationRecord(refreshed ?? invitation));
    }

    return reply.code(200).send(toCalendarInvitationRecord(invitation));
  });
}
