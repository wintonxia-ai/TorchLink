// @vitest-environment node
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { WorkCalendarEvent } from '@torchlink/core-sdk';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  signHostAssertionJwt,
} from '../src';
import { MAX_ICS_BYTES } from '../src/calendar/ics-engine';

const TEST_HS256_SECRET = 'torchlink-v222-bot-gateway-calendar-ics-secret-32ch!';

function makeHostToken(
  scope: { tenantId: string; legalEntityId: string; projectId: string },
  overrides?: { sub?: string; name?: string; email?: string },
) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: overrides?.sub ?? `usr_v222_${scope.tenantId}_${scope.legalEntityId}`,
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      roles: ['manager'],
      name: overrides?.name ?? '企业日程管理员',
      orgName: '焱盛科技有限公司',
      ...(overrides?.email ? { email: overrides.email } : {}),
      iat: now,
      exp: now + 60,
      jti: `jti_v222_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

async function createAndIssueBot(
  app: Awaited<ReturnType<typeof createBffServer>>['app'],
  scope: { tenantId: string; legalEntityId: string; projectId: string },
  name: string,
  mailbox: string,
  role = '项目协作官',
): Promise<{ botId: string; credential: string }> {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/v1/bots',
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    payload: { name, role, mailbox },
  });
  expect(createRes.statusCode).toBe(200);
  const botId = (createRes.json() as { id: string }).id;

  const approveRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/approve`,
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
  });
  expect(approveRes.statusCode).toBe(200);

  const issueRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/gateway-token/issue`,
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    payload: { label: `v222-${name}` },
  });
  expect(issueRes.statusCode).toBe(200);
  const credential = (issueRes.json() as { gatewayToken: string }).gatewayToken;
  return { botId, credential };
}

function buildReplyIcs(params: {
  uid: string;
  sequence: number;
  organizerEmail: string;
  attendeeEmail: string;
  partstat: 'ACCEPTED' | 'DECLINED' | 'TENTATIVE' | 'NEEDS-ACTION';
  dtstampUtc: string;
  comment?: string;
}): string {
  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//External//Client//EN',
    'METHOD:REPLY',
    'BEGIN:VEVENT',
    `UID:${params.uid}`,
    `SEQUENCE:${params.sequence}`,
    `DTSTAMP:${params.dtstampUtc}`,
    `ORGANIZER:mailto:${params.organizerEmail}`,
    `ATTENDEE;PARTSTAT=${params.partstat}:mailto:${params.attendeeEmail}`,
  ];
  if (params.comment) {
    lines.push(`COMMENT:${params.comment}`);
  }
  lines.push('END:VEVENT', 'END:VCALENDAR');
  return `${lines.join('\r\n')}\r\n`;
}

describe('TorchLink V2.22 BFF: Bot Gateway Calendar, Free/Busy, Batch RFC 5545/6047 ICS & Inbound RSVP', () => {
  it('supports list_calendar_events & real query_free_busy (zero static mock, real conflict detection, CalDAV zero-title-leak, strict cross-Bot/human/tenant isolation)', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = { tenantId: 'tnt_v222_cal', legalEntityId: 'le_v222_cal', projectId: 'proj_a' };
    const scopeOther = {
      tenantId: 'tnt_v222_other',
      legalEntityId: 'le_v222_other',
      projectId: 'proj_x',
    };

    try {
      const botA = await createAndIssueBot(app, scopeA, 'BotA', 'cal-bot-a@company.example');
      const botB = await createAndIssueBot(app, scopeA, 'BotB', 'cal-bot-b@company.example');
      const botOther = await createAndIssueBot(app, scopeOther, 'BotOther', 'cal-other@other.example');

      // Seed work events on arbitrary non-default date 2027-01-12 (Tuesday) to prove zero hardcoded Wed/Thu mock
      const eventsScopeA: WorkCalendarEvent[] = [
        {
          id: 'ev_bota_morning',
          layer: 'bot',
          title: 'BotA 上午供应商评审',
          date: '2027-01-12',
          startTime: '10:00',
          endTime: '11:00',
          timezone: 'Asia/Shanghai',
          status: 'confirmed',
          imip_partstat: 'ACCEPTED',
          confirmed_status: 'confirmed',
          statusLabel: '已确认',
          detail: 'BotA 自身会议',
          canSendEmail: true,
          ownerType: 'bot',
          ownerBotId: botA.botId,
          ownerBotName: 'BotA',
        },
        {
          id: 'ev_botb_secret',
          layer: 'bot',
          title: 'BotB 机密谈判（严禁泄露给 BotA）',
          date: '2027-01-12',
          startTime: '14:00',
          endTime: '15:00',
          timezone: 'Asia/Shanghai',
          status: 'confirmed',
          imip_partstat: 'ACCEPTED',
          confirmed_status: 'confirmed',
          statusLabel: '已确认',
          detail: 'BotB 私有',
          canSendEmail: true,
          ownerType: 'bot',
          ownerBotId: botB.botId,
          ownerBotName: 'BotB',
        },
        {
          id: 'ev_human_private',
          layer: 'work',
          title: 'CEO 私人董事会议（严禁泄露给 BotA）',
          date: '2027-01-12',
          startTime: '15:00',
          endTime: '16:00',
          timezone: 'Asia/Shanghai',
          status: 'confirmed',
          imip_partstat: 'ACCEPTED',
          confirmed_status: 'confirmed',
          statusLabel: '已确认',
          detail: '人类高管日程',
          canSendEmail: false,
          ownerType: 'human',
        },
      ];
      await store.saveWorkCalendarEvents(scopeA, eventsScopeA);
      await store.saveWorkCalendarEvents(scopeOther, [
        {
          id: 'ev_other_tenant',
          layer: 'bot',
          title: '其他租户日程',
          date: '2027-01-12',
          startTime: '11:00',
          endTime: '12:00',
          timezone: 'Asia/Shanghai',
          status: 'confirmed',
          imip_partstat: 'ACCEPTED',
          confirmed_status: 'confirmed',
          statusLabel: '已确认',
          detail: '跨租户',
          canSendEmail: true,
          ownerType: 'bot',
          ownerBotId: botOther.botId,
        },
      ]);

      // Seed CalDAV raw event for BotA with sensitive title/location/attendees to verify zero-title-leak stripping!
      kernel.setRawPrivateCalendarEvents('cal-bot-a@company.example', [
        {
          id: 'caldav_bota_1',
          date: '2027-01-12',
          startTime: '13:00',
          endTime: '14:00',
          timezone: 'Asia/Shanghai',
          busyStatus: 'BUSY',
          source: 'freebusy_only',
          summary: '绝密薪资核对（绝不可泄露）',
          location: 'VIP 密室',
          description: '敏感详情',
          attendees: ['secret@corp.example'],
        },
      ]);

      // 1. Span > 90 days rejected (400)
      const tooWideRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'list_calendar_events',
          params: {
            fromIso: '2027-01-01T00:00:00Z',
            toIso: '2027-06-01T00:00:00Z',
          },
        },
      });
      expect(tooWideRes.statusCode).toBe(400);
      expect(tooWideRes.json().blockedBy).toBe('calendar_range_too_large');

      // 2. list_calendar_events returns ONLY BotA's own event, ZERO BotB / human / cross-tenant events
      const listRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'list_calendar_events',
          params: {
            fromIso: '2027-01-12T00:00:00Z',
            toIso: '2027-01-12T16:00:00Z',
            includeInvitations: true,
          },
        },
      });
      expect(listRes.statusCode).toBe(200);
      const listResult = listRes.json().result as {
        count: number;
        events: Array<{ eventId: string; title: string; startIso: string }>;
      };
      expect(listResult.count).toBe(1);
      expect(listResult.events[0]!.eventId).toBe('ev_bota_morning');
      expect(JSON.stringify(listResult)).not.toContain('BotB 机密谈判');
      expect(JSON.stringify(listResult)).not.toContain('CEO 私人董事会议');
      expect(JSON.stringify(listResult)).not.toContain('其他租户日程');

      // 3. query_free_busy dynamically queries 2027-01-12 (NOT hardcoded Wed/Thu!), detects BotA + CalDAV busyBlocks with ZERO title leak
      const fbRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'query_free_busy',
          params: {
            fromIso: '2027-01-12T01:00:00Z', // 09:00 Asia/Shanghai
            toIso: '2027-01-12T08:00:00Z', // 16:00 Asia/Shanghai
            durationMinutes: 60,
            timeZone: 'Asia/Shanghai',
          },
        },
      });
      expect(fbRes.statusCode).toBe(200);
      const fbResult = fbRes.json().result as {
        timeZone: string;
        durationMinutes: number;
        busyBlocks: Array<{ startIso: string; endIso: string; status: string; source: string }>;
        suggestedSlots: Array<{ date: string; startTime: string; endTime: string; startIso: string; endIso: string }>;
      };
      expect(fbResult.timeZone).toBe('Asia/Shanghai');
      expect(fbResult.durationMinutes).toBe(60);
      // Must include BotA 10:00-11:00 (02:00-03:00Z) and CalDAV 13:00-14:00 (05:00-06:00Z), NOT BotB 14:00-15:00 or Human 15:00-16:00
      expect(fbResult.busyBlocks).toHaveLength(2);
      expect(fbResult.busyBlocks[0]).toMatchObject({
        startIso: '2027-01-12T02:00:00.000Z',
        endIso: '2027-01-12T03:00:00.000Z',
        source: 'bot_calendar',
      });
      expect(fbResult.busyBlocks[1]).toMatchObject({
        startIso: '2027-01-12T05:00:00.000Z',
        endIso: '2027-01-12T06:00:00.000Z',
        source: 'caldav_freebusy',
      });
      // Zero sensitive title/location/attendee leak from CalDAV or work events in free/busy response
      const fbSerialized = JSON.stringify(fbResult);
      expect(fbSerialized).not.toContain('绝密薪资核对');
      expect(fbSerialized).not.toContain('VIP 密室');
      expect(fbSerialized).not.toContain('secret@corp.example');
      expect(fbSerialized).not.toContain('BotA 上午供应商评审');
      // All suggested slots must be on 2027-01-12 and strictly NOT overlap 10:00-11:00 or 13:00-14:00
      expect(fbResult.suggestedSlots.length).toBeGreaterThanOrEqual(4);
      expect(fbResult.suggestedSlots.every((s) => s.date === '2027-01-12')).toBe(true);
      expect(fbResult.suggestedSlots.some((s) => s.startTime === '09:00' && s.endTime === '10:00')).toBe(true);
      expect(fbResult.suggestedSlots.some((s) => s.startTime === '11:00' && s.endTime === '12:00')).toBe(true);
      expect(fbResult.suggestedSlots.some((s) => s.startTime === '10:00')).toBe(false);
      expect(fbResult.suggestedSlots.some((s) => s.startTime === '13:00')).toBe(false);
    } finally {
      await app.close();
    }
  });

  it('closes full RFC 5545/6047 batch ICS lifecycle: preview -> confirm (create/update/cancel), digest tamper 409 + non-deadlock retry, atomic idempotency + stale takeover, isolated single-ATTENDEE external ICS, anti-injection, FK-safe principalId & metadata-only audit', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      idempotencyInProgressTtlMs: 25,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v222_ics', legalEntityId: 'le_v222_ics', projectId: 'proj_ics' };

    try {
      const botA = await createAndIssueBot(app, scope, '商务增长官A', 'growth-a@company.example');
      const botInternal = await createAndIssueBot(app, scope, '法务审核官B', 'legal-b@company.example');

      const attendees = [
        { email: 'legal-b@company.example', name: '法务审核官B', optional: false },
        { email: 'vendor-alpha@alpha.example', name: '供应商甲', optional: false },
        { email: 'vendor-beta@beta.example', name: '供应商乙', optional: true },
      ];

      // 1. Anti-impersonation: attempting to set another organizerEmail -> 403
      const impersonateRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'preview_calendar_invitation',
          params: {
            organizerEmail: 'legal-b@company.example',
            title: '冒充测试',
            startIso: '2027-01-15T02:00:00Z',
            endIso: '2027-01-15T03:00:00Z',
            timeZone: 'Asia/Shanghai',
            attendees,
          },
        },
      });
      expect(impersonateRes.statusCode).toBe(403);
      expect(impersonateRes.json().blockedBy).toBe('organizer_impersonation_forbidden');

      // 2. ICS injection / CRLF / invalid IANA TZID / invalid RRULE -> 400
      for (const badParams of [
        {
          title: '恶意标题\r\nATTENDEE:mailto:evil@attacker.example',
          startIso: '2027-01-15T02:00:00Z',
          endIso: '2027-01-15T03:00:00Z',
          timeZone: 'Asia/Shanghai',
          attendees,
        },
        {
          title: '非法时区测试',
          startIso: '2027-01-15T02:00:00Z',
          endIso: '2027-01-15T03:00:00Z',
          timeZone: 'Mars/Olympus_Mons',
          attendees,
        },
        {
          title: '非法重复规则测试',
          startIso: '2027-01-15T02:00:00Z',
          endIso: '2027-01-15T03:00:00Z',
          timeZone: 'Asia/Shanghai',
          rrule: 'FREQ=SECONDLY;COUNT=999999',
          attendees,
        },
      ]) {
        const badRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: { action: 'preview_calendar_invitation', params: badParams },
        });
        expect(badRes.statusCode).toBe(400);
      }

      // 3. Valid preview (zero writes, zero sends)
      const createPayload = {
        mode: 'create' as const,
        title: 'V2.22 批量项目对齐会',
        startIso: '2027-01-15T02:00:00.000Z',
        endIso: '2027-01-15T03:00:00.000Z',
        timeZone: 'Asia/Shanghai',
        location: '线上会议室 301',
        description: '核对季度合作清单与交付里程碑',
        rrule: 'FREQ=WEEKLY;COUNT=3',
        attendeeVisibility: 'isolated' as const,
        attendees,
      };
      const prevRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'preview_calendar_invitation', params: createPayload },
      });
      expect(prevRes.statusCode).toBe(200);
      const prev = prevRes.json().result as {
        icalUid: string;
        sequence: number;
        previewDigest: string;
        internalAttendeeCount: number;
        externalAttendeeCount: number;
        isolatedExternalIcsSample: string;
      };
      expect(prev.sequence).toBe(0);
      expect(prev.previewDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(prev.internalAttendeeCount).toBe(1);
      expect(prev.externalAttendeeCount).toBe(2);
      expect(prev.isolatedExternalIcsSample).not.toContain('legal-b@company.example');
      expect(prev.isolatedExternalIcsSample).not.toContain('vendor-beta@beta.example');
      expect(kernel.getSentEmails()).toHaveLength(0);

      // 4. Tampered payload after preview -> 409 preview_digest_mismatch, ZERO emails sent, AND idempotency slot released (no 409 deadlock on subsequent retry!)
      const idemKeyCreate = 'v222-idem-create-001';
      const tamperedRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            ...createPayload,
            title: '被篡改的会议主题',
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            previewDigest: prev.previewDigest,
            idempotencyKey: idemKeyCreate,
          },
        },
      });
      expect(tamperedRes.statusCode).toBe(409);
      expect(tamperedRes.json().blockedBy).toBe('preview_digest_mismatch');
      expect(kernel.getSentEmails()).toHaveLength(0);

      // 5. Retry with exact same idempotencyKey + valid preview payload -> succeeds 200!
      const confirmRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            ...createPayload,
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            previewDigest: prev.previewDigest,
            idempotencyKey: idemKeyCreate,
          },
        },
      });
      expect(confirmRes.statusCode).toBe(200);
      const createdInv = confirmRes.json().result as {
        invitationId: string;
        icalUid: string;
        sequence: number;
        method: string;
        status: string;
        attendees: Array<{ email: string; deliveryStatus: string; partstat: string; optional: boolean }>;
      };
      expect(createdInv.status).toBe('sent');
      expect(createdInv.method).toBe('REQUEST');
      expect(createdInv.sequence).toBe(0);
      expect(createdInv.attendees.find((a) => a.email === 'vendor-beta@beta.example')?.optional).toBe(true);

      // Verify PG16 FK safety: persisted calendar_invitations.principalId is a REAL principal, NEVER `bot:*`
      const persisted = await store.getCalendarInvitationById(scope, createdInv.invitationId);
      expect(persisted).not.toBeNull();
      expect(persisted!.principalId).not.toMatch(/^bot:/);
      const ownerPrincipal = await store.findPrincipalById(persisted!.principalId);
      expect(ownerPrincipal).not.toBeNull();
      expect(ownerPrincipal!.status).toBe('active');

      // Verify metadata-only audit event (zero title/description/location/attendee email leakage)
      const audits = await store.listAuditEvents(scope);
      const confirmAudit = audits.find(
        (a) =>
          a.eventType === 'bot_gateway.confirm_calendar_invitation' &&
          a.resourceId === createdInv.invitationId,
      );
      expect(confirmAudit).toBeDefined();
      const auditJson = JSON.stringify(confirmAudit!.payload);
      expect(auditJson).not.toContain('V2.22 批量项目对齐会');
      expect(auditJson).not.toContain('vendor-alpha@alpha.example');
      expect(auditJson).not.toContain('线上会议室 301');

      // Verify external isolated single-ATTENDEE .ics zero-leak!
      const sentAfterCreate = kernel.getSentEmails();
      expect(sentAfterCreate).toHaveLength(3);
      const alphaMail = sentAfterCreate.find((m) => m.to === 'vendor-alpha@alpha.example')!;
      const betaMail = sentAfterCreate.find((m) => m.to === 'vendor-beta@beta.example')!;
      const internalMail = sentAfterCreate.find((m) => m.to === 'legal-b@company.example')!;
      expect(alphaMail.calendarPart?.method).toBe('REQUEST');
      expect(alphaMail.calendarPart?.icsContent).toContain('ORGANIZER;');
      expect(alphaMail.calendarPart?.icsContent).toContain('mailto:growth-a@company.example');
      expect(alphaMail.calendarPart?.icsContent).toContain('mailto:vendor-alpha@alpha.example');
      expect(alphaMail.calendarPart?.icsContent).not.toContain('vendor-beta@beta.example');
      expect(alphaMail.calendarPart?.icsContent).not.toContain('legal-b@company.example');
      expect(alphaMail.bodyText).not.toContain('内部');
      expect(betaMail.calendarPart?.icsContent).toContain('mailto:vendor-beta@beta.example');
      expect(betaMail.calendarPart?.icsContent).toContain('ROLE=OPT-PARTICIPANT');
      expect(betaMail.calendarPart?.icsContent).not.toContain('vendor-alpha@alpha.example');
      expect(betaMail.calendarPart?.icsContent).not.toContain('legal-b@company.example');
      expect(internalMail.calendarPart?.icsContent).toContain('mailto:legal-b@company.example');
      expect(internalMail.calendarPart?.icsContent).not.toContain('vendor-alpha@alpha.example');

      // 6. Idempotent replay (same key + same payload) -> 200 with ZERO additional emails sent
      const replayRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            ...createPayload,
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            previewDigest: prev.previewDigest,
            idempotencyKey: idemKeyCreate,
          },
        },
      });
      expect(replayRes.statusCode).toBe(200);
      expect(replayRes.json().result.invitationId).toBe(createdInv.invitationId);
      expect(kernel.getSentEmails()).toHaveLength(3);

      // 7. Same idempotencyKey + DIFFERENT payload -> 409 idempotency_key_conflict
      const conflictIdemRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            ...createPayload,
            location: '变更地点触发幂等冲突',
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            previewDigest: prev.previewDigest,
            idempotencyKey: idemKeyCreate,
          },
        },
      });
      expect(conflictIdemRes.statusCode).toBe(409);
      expect(conflictIdemRes.json().reason).toBe('idempotency_key_conflict');

      // 8. Reschedule (mode='update' -> SEQUENCE=1)
      const updPreviewRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'preview_calendar_invitation',
          params: {
            mode: 'update',
            invitationId: createdInv.invitationId,
            startIso: '2027-01-15T06:00:00.000Z',
            endIso: '2027-01-15T07:00:00.000Z',
          },
        },
      });
      expect(updPreviewRes.statusCode).toBe(200);
      const updPrev = updPreviewRes.json().result as {
        sequence: number;
        icalUid: string;
        previewDigest: string;
      };
      expect(updPrev.sequence).toBe(1);
      expect(updPrev.icalUid).toBe(prev.icalUid);

      const updConfirmRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            mode: 'update',
            invitationId: createdInv.invitationId,
            startIso: '2027-01-15T06:00:00.000Z',
            endIso: '2027-01-15T07:00:00.000Z',
            sequence: updPrev.sequence,
            previewDigest: updPrev.previewDigest,
            idempotencyKey: 'v222-idem-update-001',
          },
        },
      });
      expect(updConfirmRes.statusCode).toBe(200);
      const updatedInv = updConfirmRes.json().result as {
        invitationId: string;
        sequence: number;
        status: string;
      };
      expect(updatedInv.sequence).toBe(1);
      expect(updatedInv.status).toBe('sent');
      expect(kernel.getSentEmails()).toHaveLength(6);

      // 9. Cancel (mode='cancel' -> SEQUENCE=2, METHOD:CANCEL, status='cancelled')
      const cancelPrevRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'preview_calendar_invitation',
          params: {
            mode: 'cancel',
            invitationId: updatedInv.invitationId,
          },
        },
      });
      expect(cancelPrevRes.statusCode).toBe(200);
      const cancelPrev = cancelPrevRes.json().result as {
        sequence: number;
        method: string;
        previewDigest: string;
      };
      expect(cancelPrev.sequence).toBe(2);
      expect(cancelPrev.method).toBe('CANCEL');

      const cancelConfirmRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            mode: 'cancel',
            invitationId: updatedInv.invitationId,
            sequence: cancelPrev.sequence,
            previewDigest: cancelPrev.previewDigest,
            idempotencyKey: 'v222-idem-cancel-001',
          },
        },
      });
      expect(cancelConfirmRes.statusCode).toBe(200);
      expect(cancelConfirmRes.json().result.status).toBe('cancelled');
      expect(cancelConfirmRes.json().result.method).toBe('CANCEL');
      expect(cancelConfirmRes.json().result.sequence).toBe(2);
      expect(kernel.getSentEmails()).toHaveLength(9);
      expect(kernel.getSentEmails()[8]!.calendarPart?.method).toBe('CANCEL');

      // Cancelled invitation no longer blocks query_free_busy!
      const fbAfterCancel = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'query_free_busy',
          params: {
            fromIso: '2027-01-15T01:00:00.000Z',
            toIso: '2027-01-15T09:00:00.000Z',
            timeZone: 'Asia/Shanghai',
          },
        },
      });
      expect(fbAfterCancel.statusCode).toBe(200);
      expect(fbAfterCancel.json().result.busyBlocks).toHaveLength(0);

      // 10. Cross-Bot isolation: BotB cannot get/update/cancel BotA's invitation (403) and list_calendar_invitations only shows own invitations
      const botBGetRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botInternal.credential}` },
        payload: {
          action: 'get_calendar_invitation',
          params: { invitationId: createdInv.invitationId },
        },
      });
      expect(botBGetRes.statusCode).toBe(403);
      expect(botBGetRes.json().blockedBy).toBe('bot_calendar_ownership_mismatch');

      const botBListRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botInternal.credential}` },
        payload: { action: 'list_calendar_invitations' },
      });
      expect(botBListRes.statusCode).toBe(200);
      expect(botBListRes.json().result.total).toBe(0);

      // P1-1: Default list_calendar_invitations deduplicates by icalUid (3 versions of 1 UID -> 1 latest cancelled entry)
      const botAListSingleRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_calendar_invitations' },
      });
      expect(botAListSingleRes.statusCode).toBe(200);
      expect(botAListSingleRes.json().result.total).toBe(1);
      expect(botAListSingleRes.json().result.invitations[0].sequence).toBe(2);
      expect(botAListSingleRes.json().result.invitations[0].status).toBe('cancelled');

      // Create 2 more distinct invitations (different icalUids) to verify pagination across 3 logical invitations
      for (let i = 1; i <= 2; i += 1) {
        const extraPrev = (
          await app.inject({
            method: 'POST',
            url: '/api/v1/internal/bot-gateway/execute',
            headers: { Authorization: `Bearer ${botA.credential}` },
            payload: {
              action: 'preview_calendar_invitation',
              params: {
                title: `分页验证会议 #${i}`,
                startIso: `2027-01-1${6 + i}T02:00:00.000Z`,
                endIso: `2027-01-1${6 + i}T03:00:00.000Z`,
                timeZone: 'Asia/Shanghai',
                attendees: [{ email: 'vendor-alpha@alpha.example', name: '供应商甲' }],
              },
            },
          })
        ).json().result as { icalUid: string; sequence: number; previewDigest: string };
        const extraConf = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'confirm_calendar_invitation',
            params: {
              idempotencyKey: `v222-idem-page-${i}`,
              previewDigest: extraPrev.previewDigest,
              icalUid: extraPrev.icalUid,
              sequence: extraPrev.sequence,
              title: `分页验证会议 #${i}`,
              startIso: `2027-01-1${6 + i}T02:00:00.000Z`,
              endIso: `2027-01-1${6 + i}T03:00:00.000Z`,
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'vendor-alpha@alpha.example', name: '供应商甲' }],
            },
          },
        });
        expect(extraConf.statusCode).toBe(200);
      }

      const botAListRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_calendar_invitations', params: { limit: 2, offset: 0 } },
      });
      expect(botAListRes.statusCode).toBe(200);
      expect(botAListRes.json().result.total).toBe(3);
      expect(botAListRes.json().result.count).toBe(2);
      expect(botAListRes.json().result.hasMore).toBe(true);
      expect(botAListRes.json().result.nextOffset).toBe(2);
    } finally {
      await app.close();
    }
  });

  it('enforces BFF_AUTO_SEND_LOCKED_ON_BOOT (HTTP 423 for external attendees, 200 for pure same-enterprise internal invitations) and high-risk commitment guardrail (HTTP 422)', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
        autoSendLockedOnBoot: true,
      },
    });

    const scope = { tenantId: 'tnt_v222_lock', legalEntityId: 'le_v222_lock', projectId: 'proj_lock' };

    try {
      const botA = await createAndIssueBot(app, scope, 'BotA', 'lock-a@company.example');
      await createAndIssueBot(app, scope, 'BotB', 'lock-b@company.example');

      // 1. External attendee under autoSendLockedOnBoot -> HTTP 423 fail-closed
      const extPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: '外部客户产品演示',
              startIso: '2027-01-20T02:00:00Z',
              endIso: '2027-01-20T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'client@external.example', name: '外部客户' }],
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string; willBeBlockedByAutoSendLock: boolean };
      expect(extPrev.willBeBlockedByAutoSendLock).toBe(true);

      const extConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            idempotencyKey: 'lock-ext-001',
            previewDigest: extPrev.previewDigest,
            icalUid: extPrev.icalUid,
            sequence: extPrev.sequence,
            title: '外部客户产品演示',
            startIso: '2027-01-20T02:00:00Z',
            endIso: '2027-01-20T03:00:00Z',
            timeZone: 'Asia/Shanghai',
            attendees: [{ email: 'client@external.example', name: '外部客户' }],
          },
        },
      });
      expect(extConfirm.statusCode).toBe(423);
      expect(extConfirm.json().blockedBy).toBe('auto_send_locked_on_boot');
      expect(kernel.getSentEmails()).toHaveLength(0);

      // 2. Pure same-enterprise internal attendee under autoSendLockedOnBoot -> HTTP 200 allowed!
      const intPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: '内部团队技术复盘',
              startIso: '2027-01-20T04:00:00Z',
              endIso: '2027-01-20T05:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'lock-b@company.example', name: 'BotB' }],
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string; willBeBlockedByAutoSendLock: boolean };
      expect(intPrev.willBeBlockedByAutoSendLock).toBe(false);

      const intConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            idempotencyKey: 'lock-int-001',
            previewDigest: intPrev.previewDigest,
            icalUid: intPrev.icalUid,
            sequence: intPrev.sequence,
            title: '内部团队技术复盘',
            startIso: '2027-01-20T04:00:00Z',
            endIso: '2027-01-20T05:00:00Z',
            timeZone: 'Asia/Shanghai',
            attendees: [{ email: 'lock-b@company.example', name: 'BotB' }],
          },
        },
      });
      expect(intConfirm.statusCode).toBe(200);
      expect(intConfirm.json().result.status).toBe('sent');
      expect(kernel.getSentEmails()).toHaveLength(1);

      // 3. High-risk commitment phrase in internal invitation -> HTTP 422 blocked
      const riskPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: '变更收款账号与立即打款确认会',
              startIso: '2027-01-20T06:00:00Z',
              endIso: '2027-01-20T07:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'lock-b@company.example', name: 'BotB' }],
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string; highRiskTriggeredPhrase: string | null };
      expect(riskPrev.highRiskTriggeredPhrase).toBeTruthy();

      const riskConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            idempotencyKey: 'lock-risk-001',
            previewDigest: riskPrev.previewDigest,
            icalUid: riskPrev.icalUid,
            sequence: riskPrev.sequence,
            title: '变更收款账号与立即打款确认会',
            startIso: '2027-01-20T06:00:00Z',
            endIso: '2027-01-20T07:00:00Z',
            timeZone: 'Asia/Shanghai',
            attendees: [{ email: 'lock-b@company.example', name: 'BotB' }],
          },
        },
      });
      expect(riskConfirm.statusCode).toBe(422);
      expect(riskConfirm.json().blockedBy).toBe('high_risk_commitment_blocked');
      expect(kernel.getSentEmails()).toHaveLength(1);
    } finally {
      await app.close();
    }
  });

  it('auto-syncs inbound METHOD:REPLY PARTSTAT via get_calendar_invitation(syncReplies=true) & list_threads with strict anti-spoofing, cross-organizer isolation, 256KiB cap & monotonic SEQUENCE/DTSTAMP protection', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v222_rsvp', legalEntityId: 'le_v222_rsvp', projectId: 'proj_rsvp' };

    try {
      const botA = await createAndIssueBot(app, scope, 'RSVP-BotA', 'rsvp-a@company.example');
      const botB = await createAndIssueBot(app, scope, 'RSVP-BotB', 'rsvp-b@company.example');

      const inviteAttendees = [
        { email: 'guest-1@partner-one.example', name: '嘉宾一' },
        { email: 'guest-2@partner-two.example', name: '嘉宾二' },
      ];
      const prev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: 'V2.22 RSVP 同步验证会',
              startIso: '2027-01-25T02:00:00Z',
              endIso: '2027-01-25T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: inviteAttendees,
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string };

      const inv = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'confirm_calendar_invitation',
            params: {
              idempotencyKey: 'rsvp-create-001',
              previewDigest: prev.previewDigest,
              icalUid: prev.icalUid,
              sequence: prev.sequence,
              title: 'V2.22 RSVP 同步验证会',
              startIso: '2027-01-25T02:00:00Z',
              endIso: '2027-01-25T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: inviteAttendees,
            },
          },
        })
      ).json().result as { invitationId: string; icalUid: string };

      // 1. Out-of-order inbound replies for guest-1: newer ACCEPTED arrives in queue BEFORE older DECLINED!
      //    Monotonic DTSTAMP + sentAtIso ascending sort must ensure ACCEPTED wins and is NOT overwritten by older DECLINED.
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_newer',
        rfc822MessageId: '<rsvp-g1-newer@partner-one.example>',
        fromName: '嘉宾一',
        fromEmail: 'guest-1@partner-one.example',
        toEmail: 'rsvp-a@company.example',
        subject: 'Accepted: V2.22 RSVP 同步验证会',
        bodyText: '我会准时参加',
        sentAtIso: '2027-01-24T10:00:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: '嘉宾一 <guest-1@partner-one.example>' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: buildReplyIcs({
              uid: inv.icalUid,
              sequence: 0,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-1@partner-one.example',
              partstat: 'ACCEPTED',
              dtstampUtc: '20270124T100000Z',
              comment: '准时参加',
            }),
          },
        ],
      });

      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_older',
        rfc822MessageId: '<rsvp-g1-older@partner-one.example>',
        fromName: '嘉宾一',
        fromEmail: 'guest-1@partner-one.example',
        toEmail: 'rsvp-a@company.example',
        subject: 'Declined (old): V2.22 RSVP 同步验证会',
        bodyText: '旧回执',
        sentAtIso: '2027-01-24T09:00:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: '嘉宾一 <guest-1@partner-one.example>' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: buildReplyIcs({
              uid: inv.icalUid,
              sequence: 0,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-1@partner-one.example',
              partstat: 'DECLINED',
              dtstampUtc: '20270124T090000Z',
              comment: '旧拒会',
            }),
          },
        ],
      });

      // 2. Spoofing attack: guest-1 tries to forge guest-2's DECLINED -> MUST be rejected!
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_spoof',
        rfc822MessageId: '<rsvp-spoof-g2@partner-one.example>',
        fromName: '嘉宾一',
        fromEmail: 'guest-1@partner-one.example',
        toEmail: 'rsvp-a@company.example',
        subject: 'Spoofed reply',
        bodyText: 'spoof',
        sentAtIso: '2027-01-24T11:00:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: 'guest-1@partner-one.example' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: buildReplyIcs({
              uid: inv.icalUid,
              sequence: 5,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-2@partner-two.example',
              partstat: 'DECLINED',
              dtstampUtc: '20270124T110000Z',
            }),
          },
        ],
      });

      // 3. Cross-organizer attack: guest-2 sends reply to BotB's mailbox with BotA's UID -> MUST NOT mutate BotA's invitation!
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_cross_org',
        rfc822MessageId: '<rsvp-cross-org@partner-two.example>',
        fromName: '嘉宾二',
        fromEmail: 'guest-2@partner-two.example',
        toEmail: 'rsvp-b@company.example',
        subject: 'Cross org reply',
        bodyText: 'cross org',
        sentAtIso: '2027-01-24T12:00:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: 'guest-2@partner-two.example' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: buildReplyIcs({
              uid: inv.icalUid,
              sequence: 0,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-2@partner-two.example',
              partstat: 'DECLINED',
              dtstampUtc: '20270124T120000Z',
            }),
          },
        ],
      });

      // 4. Oversized > 256 KiB ICS reply for guest-2 -> safely ignored!
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_oversized',
        rfc822MessageId: '<rsvp-oversized@partner-two.example>',
        fromName: '嘉宾二',
        fromEmail: 'guest-2@partner-two.example',
        toEmail: 'rsvp-a@company.example',
        subject: 'Oversized ICS',
        bodyText: 'oversized',
        sentAtIso: '2027-01-24T12:05:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: 'guest-2@partner-two.example' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: `${buildReplyIcs({
              uid: inv.icalUid,
              sequence: 0,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-2@partner-two.example',
              partstat: 'DECLINED',
              dtstampUtc: '20270124T120500Z',
            })}${'X'.repeat(MAX_ICS_BYTES + 100)}`,
          },
        ],
      });

      // Trigger sync on BotB first via list_threads -> proves cross-organizer UID does NOT touch BotA's invitation
      await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botB.credential}` },
        payload: { action: 'list_threads' },
      });

      // Trigger get_calendar_invitation(syncReplies=true) on BotA
      const getRes1 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'get_calendar_invitation',
          params: { invitationId: inv.invitationId, syncReplies: true },
        },
      });
      expect(getRes1.statusCode).toBe(200);
      const detail1 = getRes1.json().result as {
        attendees: Array<{ email: string; partstat: string; respondedAtIso: string | null; replyComment: string | null }>;
      };
      const g1 = detail1.attendees.find((a) => a.email === 'guest-1@partner-one.example')!;
      const g2 = detail1.attendees.find((a) => a.email === 'guest-2@partner-two.example')!;
      expect(g1.partstat).toBe('ACCEPTED');
      expect(g1.respondedAtIso).toBe('2027-01-24T10:00:00.000Z');
      expect(g1.replyComment).toBe('准时参加');
      // guest-2 remains NEEDS-ACTION despite spoof, cross-organizer, and oversized attacks!
      expect(g2.partstat).toBe('NEEDS-ACTION');

      // 5. Genuine guest-2 DECLINED reply arrives and is picked up automatically by list_threads!
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_g2_legit',
        rfc822MessageId: '<rsvp-g2-legit@partner-two.example>',
        fromName: '嘉宾二',
        fromEmail: 'guest-2@partner-two.example',
        toEmail: 'rsvp-a@company.example',
        subject: 'Declined: V2.22 RSVP 同步验证会',
        bodyText: '时间冲突，暂无法出席',
        sentAtIso: '2027-01-24T13:00:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'From', value: '嘉宾二 <guest-2@partner-two.example>' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
        calendarParts: [
          {
            contentType: 'text/calendar; method=REPLY',
            content: buildReplyIcs({
              uid: inv.icalUid,
              sequence: 0,
              organizerEmail: 'rsvp-a@company.example',
              attendeeEmail: 'guest-2@partner-two.example',
              partstat: 'DECLINED',
              dtstampUtc: '20270124T130000Z',
              comment: '时间冲突',
            }),
          },
        ],
      });

      await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads' },
      });

      // Read with syncReplies=false to verify list_threads already synced the RSVP!
      const getRes2 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'get_calendar_invitation',
          params: { invitationId: inv.invitationId, syncReplies: false },
        },
      });
      expect(getRes2.statusCode).toBe(200);
      const detail2 = getRes2.json().result as {
        rsvpSummary: { accepted: number; declined: number; needsAction: number };
        attendees: Array<{ email: string; partstat: string; respondedAtIso: string | null }>;
      };
      expect(detail2.rsvpSummary.accepted).toBe(1);
      expect(detail2.rsvpSummary.declined).toBe(1);
      expect(detail2.rsvpSummary.needsAction).toBe(0);
      expect(detail2.attendees.find((a) => a.email === 'guest-2@partner-two.example')?.partstat).toBe('DECLINED');
    } finally {
      await app.close();
    }
  });

  it('heals stale in-progress idempotency placeholders via beforeStaleTakeover replay without double-sending and isolates human/cross-tenant invitations (403/404)', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      idempotencyInProgressTtlMs: 20,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = { tenantId: 'tnt_v222_heal', legalEntityId: 'le_v222_heal', projectId: 'proj_a' };
    const scopeOther = {
      tenantId: 'tnt_v222_heal_other',
      legalEntityId: 'le_v222_heal_other',
      projectId: 'proj_b',
    };

    try {
      const botA = await createAndIssueBot(app, scopeA, 'HealBot', 'heal-a@company.example');
      const botOther = await createAndIssueBot(app, scopeOther, 'OtherBot', 'other-b@other.example');

      // 1. Human creates an invitation in scopeA -> BotA MUST get 403 on get_calendar_invitation
      const humanPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: {
            'x-torchlink-host-assertion': makeHostToken(scopeA, {
              sub: 'usr_v222_human_alice',
              name: '林晨',
              email: 'alice-human@company.example',
            }),
          },
          payload: {
            method: 'REQUEST',
            title: '人类私密日程邀约',
            startIso: '2027-02-01T02:00:00Z',
            endIso: '2027-02-01T03:00:00Z',
            tzid: 'Asia/Shanghai',
            attendees: [{ email: 'vip@external.example', name: 'VIP' }],
          },
        })
      ).json() as { icalUid: string; sequence: number; previewDigest: string };

      const humanConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: {
          'x-torchlink-host-assertion': makeHostToken(scopeA, {
            sub: 'usr_v222_human_alice',
            name: '林晨',
            email: 'alice-human@company.example',
          }),
          'Idempotency-Key': 'human-inv-001',
        },
        payload: {
          method: 'REQUEST',
          icalUid: humanPrev.icalUid,
          sequence: humanPrev.sequence,
          title: '人类私密日程邀约',
          startIso: '2027-02-01T02:00:00Z',
          endIso: '2027-02-01T03:00:00Z',
          tzid: 'Asia/Shanghai',
          attendees: [{ email: 'vip@external.example', name: 'VIP' }],
          previewDigest: humanPrev.previewDigest,
        },
      });
      expect(humanConfirm.statusCode).toBe(200);
      const humanInvId = (humanConfirm.json() as { invitationId: string }).invitationId;

      const botGetHuman = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'get_calendar_invitation', params: { invitationId: humanInvId } },
      });
      expect(botGetHuman.statusCode).toBe(403);
      expect(botGetHuman.json().blockedBy).toBe('bot_calendar_ownership_mismatch');

      // 2. Other tenant Bot creates invitation -> BotA MUST get 404 (zero cross-tenant existence oracle)
      const otherPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botOther.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: '跨租户邀约',
              startIso: '2027-02-02T02:00:00Z',
              endIso: '2027-02-02T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'ext@other.example' }],
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string };
      const otherInvId = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botOther.credential}` },
          payload: {
            action: 'confirm_calendar_invitation',
            params: {
              idempotencyKey: 'other-tenant-inv-001',
              previewDigest: otherPrev.previewDigest,
              icalUid: otherPrev.icalUid,
              sequence: otherPrev.sequence,
              title: '跨租户邀约',
              startIso: '2027-02-02T02:00:00Z',
              endIso: '2027-02-02T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'ext@other.example' }],
            },
          },
        })
      ).json().result.invitationId as string;

      const botGetCrossTenant = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'get_calendar_invitation', params: { invitationId: otherInvId } },
      });
      expect(botGetCrossTenant.statusCode).toBe(404);

      // 3. Stale in-progress idempotency placeholder recovery via beforeStaleTakeover -> replays existing sent invitation with ZERO duplicate email!
      const healPrev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              title: '自愈回放验证会',
              startIso: '2027-02-03T02:00:00Z',
              endIso: '2027-02-03T03:00:00Z',
              timeZone: 'Asia/Shanghai',
              attendees: [{ email: 'partner@heal.example', name: '合作方' }],
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string };

      const staleKey = 'v222-stale-heal-key-001';
      const ownerPrincipalId = await store.findActiveDraftOwnerPrincipalId(
        scopeA.tenantId,
        scopeA.legalEntityId,
      );
      expect(ownerPrincipalId).toBeTruthy();

      // Simulate a process crash after DB commit & mail delivery, leaving status_code = 0 in internal_idempotency_keys
      const preCommittedInvId = 'calinv_precommitted_heal_1';
      await store.createCalendarInvitationTransactional({
        invitationId: preCommittedInvId,
        tenantId: scopeA.tenantId,
        legalEntityId: scopeA.legalEntityId,
        projectId: scopeA.projectId,
        principalId: ownerPrincipalId!,
        organizerEmail: 'heal-a@company.example',
        organizerName: 'HealBot',
        icalUid: healPrev.icalUid,
        sequence: healPrev.sequence,
        method: 'REQUEST',
        title: '自愈回放验证会',
        description: '',
        location: '',
        startIso: '2027-02-03T02:00:00.000Z',
        endIso: '2027-02-03T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        rrule: null,
        recurrenceId: null,
        previewDigest: healPrev.previewDigest,
        approvalRef: null,
        idempotencyKey: staleKey,
        status: 'sent',
        createdAt: '2027-02-02T00:00:00.000Z',
        updatedAt: '2027-02-02T00:00:00.000Z',
        attendees: [
          {
            invitationId: preCommittedInvId,
            tenantId: scopeA.tenantId,
            legalEntityId: scopeA.legalEntityId,
            projectId: scopeA.projectId,
            attendeeEmail: 'partner@heal.example',
            attendeeName: '合作方',
            role: 'REQ-PARTICIPANT',
            isExternal: true,
            deliveryStatus: 'sent',
            partstat: 'NEEDS-ACTION',
            replySequence: -1,
            updatedAt: '2027-02-02T00:00:00.000Z',
          },
        ],
      });

      const confirmRouteKey = `POST:/api/v1/internal/bot-gateway/execute#confirm_calendar_invitation:${botA.botId}`;
      const { computeCanonicalRequestHash } = await import('../src/utils/idempotency');
      const reqHash = computeCanonicalRequestHash(confirmRouteKey, {
        mode: 'create',
        invitationId: null,
        icalUid: healPrev.icalUid,
        sequence: healPrev.sequence,
        title: '自愈回放验证会',
        description: null,
        location: null,
        startIso: '2027-02-03T02:00:00Z',
        endIso: '2027-02-03T03:00:00Z',
        timeZone: 'Asia/Shanghai',
        rrule: null,
        recurrenceId: null,
        attendees: [{ email: 'partner@heal.example', name: '合作方' }],
        attendeeVisibility: 'isolated',
        previewDigest: healPrev.previewDigest.toLowerCase(),
        approvalRef: null,
      });
      await store.claimInternalIdempotencyKey({
        tenantId: scopeA.tenantId,
        legalEntityId: scopeA.legalEntityId,
        projectId: scopeA.projectId,
        idempotencyKey: staleKey,
        routeKey: confirmRouteKey,
        requestHash: reqHash,
      });

      // Wait > 20ms TTL so the status_code=0 placeholder is stale
      await new Promise((r) => setTimeout(r, 35));
      const sentBeforeHeal = kernel.getSentEmails().length;

      const healedRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            idempotencyKey: staleKey,
            previewDigest: healPrev.previewDigest,
            icalUid: healPrev.icalUid,
            sequence: healPrev.sequence,
            title: '自愈回放验证会',
            startIso: '2027-02-03T02:00:00Z',
            endIso: '2027-02-03T03:00:00Z',
            timeZone: 'Asia/Shanghai',
            attendees: [{ email: 'partner@heal.example', name: '合作方' }],
          },
        },
      });
      expect(healedRes.statusCode).toBe(200);
      expect(healedRes.json().result.invitationId).toBe(preCommittedInvId);
      // Zero duplicate emails sent during stale-lease self-healing!
      expect(kernel.getSentEmails().length).toBe(sentBeforeHeal);
    } finally {
      await app.close();
    }
  });

  it('P1-1: eliminates ghost events and phantom BUSY conflicts in narrow time windows after reschedule (SEQ=0 -> SEQ=1) and cancel (SEQ=2)', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v222_p1', legalEntityId: 'le_v222_p1', projectId: 'proj_p1' };

    try {
      const botA = await createAndIssueBot(app, scope, 'GhostGuardBot', 'ghost-guard@company.example');
      const attendees = [{ email: 'partner@narrow.example', name: '窄窗口合作方' }];

      // T1: 2027-03-10 10:00-11:00 Asia/Shanghai (02:00Z-03:00Z)
      const t1Start = '2027-03-10T02:00:00.000Z';
      const t1End = '2027-03-10T03:00:00.000Z';
      const t1WindowFrom = '2027-03-10T01:30:00.000Z'; // 09:30 Asia/Shanghai
      const t1WindowTo = '2027-03-10T03:30:00.000Z'; // 11:30 Asia/Shanghai

      // T2: 2027-03-11 14:00-15:00 Asia/Shanghai (06:00Z-07:00Z)
      const t2Start = '2027-03-11T06:00:00.000Z';
      const t2End = '2027-03-11T07:00:00.000Z';
      const t2WindowFrom = '2027-03-11T05:30:00.000Z'; // 13:30 Asia/Shanghai
      const t2WindowTo = '2027-03-11T07:30:00.000Z'; // 15:30 Asia/Shanghai

      // 1. Create SEQ=0 at T1
      const prev0 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              mode: 'create',
              title: '窄窗口改期防幽灵测试会',
              startIso: t1Start,
              endIso: t1End,
              timeZone: 'Asia/Shanghai',
              attendees,
            },
          },
        })
      ).json().result as { icalUid: string; sequence: number; previewDigest: string };

      const conf0 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'confirm_calendar_invitation',
            params: {
              idempotencyKey: 'p1-narrow-seq0',
              previewDigest: prev0.previewDigest,
              mode: 'create',
              icalUid: prev0.icalUid,
              sequence: prev0.sequence,
              title: '窄窗口改期防幽灵测试会',
              startIso: t1Start,
              endIso: t1End,
              timeZone: 'Asia/Shanghai',
              attendees,
            },
          },
        })
      ).json().result as { invitationId: string };

      // 2. Reschedule SEQ=1 from T1 -> T2
      const prev1 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              mode: 'update',
              invitationId: conf0.invitationId,
              startIso: t2Start,
              endIso: t2End,
            },
          },
        })
      ).json().result as { sequence: number; previewDigest: string };
      expect(prev1.sequence).toBe(1);

      const conf1 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'confirm_calendar_invitation',
            params: {
              idempotencyKey: 'p1-narrow-seq1',
              previewDigest: prev1.previewDigest,
              mode: 'update',
              invitationId: conf0.invitationId,
              sequence: prev1.sequence,
              startIso: t2Start,
              endIso: t2End,
            },
          },
        })
      ).json().result as { invitationId: string };

      // 3. Narrow window covering ONLY T1 -> ZERO ghost event, ZERO BUSY block, hasConflicts === false!
      const listT1AfterReschedule = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'list_calendar_events',
          params: { fromIso: t1WindowFrom, toIso: t1WindowTo, includeInvitations: true },
        },
      });
      expect(listT1AfterReschedule.statusCode).toBe(200);
      expect(listT1AfterReschedule.json().result.count).toBe(0);
      expect(listT1AfterReschedule.json().result.events).toHaveLength(0);
      expect(listT1AfterReschedule.json().result.invitations).toHaveLength(0);

      const fbT1AfterReschedule = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'query_free_busy',
          params: {
            fromIso: t1WindowFrom,
            toIso: t1WindowTo,
            durationMinutes: 60,
            timeZone: 'Asia/Shanghai',
          },
        },
      });
      expect(fbT1AfterReschedule.statusCode).toBe(200);
      expect(fbT1AfterReschedule.json().result.busyBlocks).toHaveLength(0);

      const prevNewAtT1 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'preview_calendar_invitation',
          params: {
            mode: 'create',
            title: '在原时段 T1 预约的新会议',
            startIso: t1Start,
            endIso: t1End,
            timeZone: 'Asia/Shanghai',
            attendees,
          },
        },
      });
      expect(prevNewAtT1.statusCode).toBe(200);
      expect(prevNewAtT1.json().result.hasConflicts).toBe(false);
      expect(prevNewAtT1.json().result.conflicts).toHaveLength(0);

      // Narrow window covering T2 -> sees the real SEQ=1 event & BUSY block!
      const listT2AfterReschedule = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'list_calendar_events',
          params: { fromIso: t2WindowFrom, toIso: t2WindowTo, includeInvitations: true },
        },
      });
      expect(listT2AfterReschedule.statusCode).toBe(200);
      expect(listT2AfterReschedule.json().result.count).toBe(1);
      expect(listT2AfterReschedule.json().result.events[0].sequence).toBe(1);

      const fbT2AfterReschedule = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'query_free_busy',
          params: {
            fromIso: t2WindowFrom,
            toIso: t2WindowTo,
            durationMinutes: 60,
            timeZone: 'Asia/Shanghai',
          },
        },
      });
      expect(fbT2AfterReschedule.statusCode).toBe(200);
      expect(fbT2AfterReschedule.json().result.busyBlocks).toHaveLength(1);

      // 4. Cancel SEQ=1 (SEQ=2, METHOD:CANCEL)
      const prev2 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: { mode: 'cancel', invitationId: conf1.invitationId },
          },
        })
      ).json().result as { sequence: number; previewDigest: string };
      expect(prev2.sequence).toBe(2);

      const conf2 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'confirm_calendar_invitation',
          params: {
            idempotencyKey: 'p1-narrow-seq2-cancel',
            previewDigest: prev2.previewDigest,
            mode: 'cancel',
            invitationId: conf1.invitationId,
            sequence: prev2.sequence,
          },
        },
      });
      expect(conf2.statusCode).toBe(200);

      // 5. After cancel, BOTH T1 and T2 narrow windows have ZERO ghost events, ZERO BUSY blocks, and hasConflicts === false!
      for (const [winFrom, winTo, slotStart, slotEnd] of [
        [t1WindowFrom, t1WindowTo, t1Start, t1End],
        [t2WindowFrom, t2WindowTo, t2Start, t2End],
      ] as const) {
        const listRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'list_calendar_events',
            params: { fromIso: winFrom, toIso: winTo, includeInvitations: true },
          },
        });
        expect(listRes.statusCode).toBe(200);
        expect(listRes.json().result.count).toBe(0);
        expect(listRes.json().result.events).toHaveLength(0);

        const fbRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'query_free_busy',
            params: { fromIso: winFrom, toIso: winTo, durationMinutes: 60, timeZone: 'Asia/Shanghai' },
          },
        });
        expect(fbRes.statusCode).toBe(200);
        expect(fbRes.json().result.busyBlocks).toHaveLength(0);

        const prevRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'preview_calendar_invitation',
            params: {
              mode: 'create',
              title: '取消后的新会议',
              startIso: slotStart,
              endIso: slotEnd,
              timeZone: 'Asia/Shanghai',
              attendees,
            },
          },
        });
        expect(prevRes.statusCode).toBe(200);
        expect(prevRes.json().result.hasConflicts).toBe(false);
      }
    } finally {
      await app.close();
    }
  });
});
