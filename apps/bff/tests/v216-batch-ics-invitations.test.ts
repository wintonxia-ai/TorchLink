// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildCalendarInvitationIcs,
  computeCalendarInvitationPreviewDigest,
  escapeIcsText,
  foldIcsLineUtf8,
  IcsValidationError,
  MAX_ICS_BYTES,
  parseInboundIcsReply,
  validateIanaTzid,
  validateRecurrenceId,
  validateRrule,
} from '../src/calendar/ics-engine';
import { buildImipMimeMessage, StalwartKernelAdapter } from '../src/kernel/stalwart-kernel-adapter';
import { InMemoryStalwartAdapter } from '../src/kernel/in-memory-stalwart-adapter';
import { signHostAssertionJwt } from '../src/auth/host-assertion';
import { createBffServer } from '../src/server';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';
import { PgBffStore, type PgClientLike, type PgPoolLike } from '../src/store/pg-store';
import type { IsolationScope, PrincipalRecord } from '../src/store/types';

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function makePrincipal(overrides: Partial<PrincipalRecord>): PrincipalRecord {
  return {
    userId: 'usr_v216_alice',
    principal_id: 'prn_v216_alice',
    tenant_id: 'tnt_demo_acme',
    legal_entity_id: 'le_demo_hq',
    project_id: 'RFQ-2026-041',
    username: 'alice_v216',
    passwordSalt: '',
    passwordHash: '',
    name: '林晨',
    title: '项目经理',
    orgName: '示例企业',
    avatarText: '林',
    primaryRole: 'manager',
    roles: ['manager'],
    authorized_project_ids: ['RFQ-2026-041', 'space:sp_alpha', 'space:sp_beta'],
    mailboxId: 'mbx_alice',
    mailboxAddress: 'alice@bot.acme.example',
    corp_email: 'alice@bot.acme.example',
    emp_no: 'EMP-216-1',
    oidc_subject: 'prn_v216_alice',
    status: 'active',
    ...overrides,
  };
}

describe('V2.16 Batch RFC 5545/6047 ICS Invitations, Inbound METHOD:REPLY RSVP & Security', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn();
    }
  });

  describe('Module A: PG16 Migration 008_v216_calendar_invitations.sql & PgBffStore SQL', () => {
    it('provides an idempotent PG16 migration with triple isolation, cross-space legal-entity index, and conditional torchlink GRANT', () => {
      const migrationPath = path.resolve(
        __dirname,
        '../migrations/008_v216_calendar_invitations.sql',
      );
      expect(fs.existsSync(migrationPath)).toBe(true);
      const sql = fs.readFileSync(migrationPath, 'utf8');

      expect(sql).toContain('CREATE TABLE IF NOT EXISTS calendar_invitations');
      expect(sql).toContain('CREATE TABLE IF NOT EXISTS calendar_invitation_attendees');
      expect(sql).toContain('CREATE UNIQUE INDEX IF NOT EXISTS uq_calendar_invitations_active_version');
      expect(sql).toContain(
        'ON calendar_invitations (tenant_id, legal_entity_id, project_id, ical_uid, sequence, method)',
      );
      expect(sql).toContain("WHERE status <> 'failed'");
      expect(sql).toContain('CREATE INDEX IF NOT EXISTS idx_calendar_invitations_scope_uid');
      expect(sql).toContain('CREATE INDEX IF NOT EXISTS idx_calendar_invitations_legal_entity_uid');
      expect(sql).toContain(
        'ON calendar_invitations (tenant_id, legal_entity_id, organizer_email, ical_uid)',
      );
      expect(sql).toContain('CREATE INDEX IF NOT EXISTS idx_calendar_invitations_scope_idem');
      expect(sql).toContain('WHERE idempotency_key IS NOT NULL');
      expect(sql).toContain("CHECK (method IN ('REQUEST', 'CANCEL'))");
      expect(sql).toContain(
        "CHECK (status IN ('preview', 'sent', 'partial_failed', 'cancelled', 'failed'))",
      );
      expect(sql).toContain(
        "CHECK (delivery_status IN ('pending', 'sent', 'failed', 'skipped'))",
      );
      expect(sql).toContain(
        "CHECK (partstat IN ('NEEDS-ACTION', 'ACCEPTED', 'DECLINED', 'TENTATIVE'))",
      );
      expect(sql).toContain("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'torchlink')");
      expect(sql).toContain('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE calendar_invitations TO torchlink');
      expect(sql).toContain(
        'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE calendar_invitation_attendees TO torchlink',
      );
    });

    it('executes parameterized triple-isolated & monotonic SEQUENCE SQL in PgBffStore', async () => {
      const queries: Array<{ sql: string; values: unknown[] }> = [];
      const nowIso = '2026-12-24T05:00:00.000Z';
      const invRow = {
        invitation_id: 'calinv_pg_1',
        tenant_id: 'tnt_demo_acme',
        legal_entity_id: 'le_demo_hq',
        project_id: 'space:sp_1',
        principal_id: 'prn_v216_alice',
        organizer_email: 'alice@bot.acme.example',
        organizer_name: '林晨',
        ical_uid: 'uid-pg-1@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: 'PG 测试会议',
        description: '议程说明',
        location: '3F 会议室',
        start_iso: '2026-12-25T02:00:00.000Z',
        end_iso: '2026-12-25T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        rrule: null,
        recurrence_id: null,
        preview_digest: 'a'.repeat(64),
        approval_ref: 'apr_1',
        idempotency_key: 'idem_pg_1',
        status: 'sent',
        created_at: nowIso,
        updated_at: nowIso,
      };
      const attRow = {
        invitation_id: 'calinv_pg_1',
        tenant_id: 'tnt_demo_acme',
        legal_entity_id: 'le_demo_hq',
        project_id: 'space:sp_1',
        attendee_email: 'guest@external.example',
        attendee_name: '外部嘉宾',
        role: 'REQ-PARTICIPANT',
        is_external: true,
        delivery_status: 'sent',
        delivery_error: null,
        rfc_message_id: '<tl-ics-1@bot.acme.example>',
        partstat: 'ACCEPTED',
        reply_sequence: 1,
        reply_comment: '准时参加',
        replied_at: nowIso,
        reply_message_id: '<reply-1@external.example>',
        updated_at: nowIso,
      };

      const exec = async (text: string, values: unknown[] = []) => {
        const sql = text.replace(/\s+/g, ' ').trim();
        queries.push({ sql, values });
        if (sql.includes('UPDATE calendar_invitations SET status =')) {
          return { rows: [invRow], rowCount: 1 };
        }
        if (sql.includes('UPDATE calendar_invitations SET updated_at = NOW()')) {
          return { rows: [invRow], rowCount: 1 };
        }
        if (sql.startsWith('UPDATE calendar_invitation_attendees SET delivery_status = $6,')) {
          const matches = values[0] === invRow.invitation_id && values[4] === attRow.attendee_email;
          return { rows: [], rowCount: matches ? 1 : 0 };
        }
        if (sql.includes('UPDATE calendar_invitation_attendees SET partstat =')) {
          return { rows: [{ invitation_id: 'calinv_pg_1' }], rowCount: 1 };
        }
        if (sql.includes('SELECT * FROM calendar_invitations')) {
          return { rows: [invRow], rowCount: 1 };
        }
        if (sql.includes('SELECT * FROM calendar_invitation_attendees')) {
          return { rows: [attRow], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      };
      const client: PgClientLike = { query: exec, release: () => {} };
      const pool: PgPoolLike = { query: exec, connect: async () => client, end: async () => {} };
      const pgStore = new PgBffStore(pool);

      const scope: IsolationScope = {
        tenantId: 'tnt_demo_acme',
        legalEntityId: 'le_demo_hq',
        projectId: 'space:sp_1',
      };

      const created = await pgStore.createCalendarInvitationTransactional({
        invitationId: 'calinv_pg_1',
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        principalId: 'prn_v216_alice',
        organizerEmail: 'alice@bot.acme.example',
        organizerName: '林晨',
        icalUid: 'uid-pg-1@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: 'PG 测试会议',
        description: '议程说明',
        location: '3F 会议室',
        startIso: '2026-12-25T02:00:00.000Z',
        endIso: '2026-12-25T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        previewDigest: 'a'.repeat(64),
        status: 'preview',
        createdAt: nowIso,
        updatedAt: nowIso,
        attendees: [
          {
            invitationId: 'calinv_pg_1',
            tenantId: scope.tenantId,
            legalEntityId: scope.legalEntityId,
            projectId: scope.projectId,
            attendeeEmail: 'guest@external.example',
            attendeeName: '外部嘉宾',
            role: 'REQ-PARTICIPANT',
            isExternal: true,
            deliveryStatus: 'pending',
            partstat: 'NEEDS-ACTION',
            replySequence: -1,
            updatedAt: nowIso,
          },
        ],
      });
      expect(created.ok).toBe(true);
      expect(queries.some((q) => q.sql.includes('pg_advisory_xact_lock'))).toBe(true);
      expect(queries.some((q) => q.sql.includes('INSERT INTO calendar_invitations'))).toBe(true);
      expect(queries.some((q) => q.sql.includes('INSERT INTO calendar_invitation_attendees'))).toBe(
        true,
      );

      const updated = await pgStore.updateCalendarInvitationDeliveryResult(scope, 'calinv_pg_1', {
        status: 'sent',
        attendees: [
          {
            attendeeEmail: 'guest@external.example',
            deliveryStatus: 'sent',
            rfcMessageId: '<tl-ics-1@bot.acme.example>',
          },
        ],
      });
      expect(updated?.status).toBe('sent');
      await expect(pgStore.updateCalendarInvitationDeliveryResult(scope, 'calinv_pg_1', {
        status: 'preview',
        attendees: [{ attendeeEmail: 'missing@example.test', deliveryStatus: 'pending' }],
      })).rejects.toThrow('DELIVERY_UNCONFIRMED');
      expect(queries.at(-1)?.sql).toBe('ROLLBACK');

      const found = await pgStore.getCalendarInvitationById(scope, 'calinv_pg_1');
      expect(found?.invitationId).toBe('calinv_pg_1');

      const latest = await pgStore.findLatestActiveCalendarInvitationByUidInLegalEntity(
        scope.tenantId,
        scope.legalEntityId,
        'alice@bot.acme.example',
        'uid-pg-1@company.example',
      );
      expect(latest?.icalUid).toBe('uid-pg-1@company.example');
      expect(
        queries.some((q) => q.sql.includes('LOWER(organizer_email) = LOWER($3)')),
      ).toBe(true);

      const byIdem = await pgStore.findCalendarInvitationByIdempotencyKey(scope, 'idem_pg_1');
      expect(byIdem?.invitationId).toBe('calinv_pg_1');

      const replyRes = await pgStore.applyCalendarInvitationReplyPartstat({
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        organizerEmail: 'alice@bot.acme.example',
        icalUid: 'uid-pg-1@company.example',
        attendeeEmail: 'guest@external.example',
        partstat: 'ACCEPTED',
        incomingSequence: 1,
        replyComment: '准时参加',
        repliedAtIso: nowIso,
        replyMessageId: '<reply-1@external.example>',
      });
      expect(replyRes.updated).toBe(true);
      expect(
        queries.some(
          (q) =>
            q.sql.includes('UPDATE calendar_invitation_attendees') &&
            q.sql.includes('$6 > reply_sequence') &&
            q.sql.includes('$8::timestamptz > replied_at'),
        ),
      ).toBe(true);
    });
  });

  describe('Module B: RFC 5545/6047 ICS Engine, Anti-Injection & UTF-8 75-Octet Folding', () => {
    it('escapes RFC 5545 specials, blocks CRLF property injection and illegal control chars', () => {
      const escaped = escapeIcsText('报价;核对,方案\\v2\r\nATTENDEE:mailto:evil@attacker.com');
      expect(escaped).toBe('报价\\;核对\\,方案\\\\v2\\nATTENDEE:mailto:evil@attacker.com');
      expect(escaped).not.toMatch(/[\r\n]/);

      expect(() => escapeIcsText('Bad\x00Null')).toThrow(IcsValidationError);
      expect(() => escapeIcsText('Bad\x07Bell')).toThrow(IcsValidationError);
      expect(() => escapeIcsText('Bad\x7fDel')).toThrow(IcsValidationError);

      const ics = buildCalendarInvitationIcs({
        icalUid: 'inject-test-001@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: '评审会\r\nATTENDEE:mailto:evil@attacker.com\r\nBEGIN:VALARM',
        description: '第一行\r\n第二行;含逗号,与反斜杠\\',
        location: '会议室A;二楼\r\nX-INJECTED:true',
        startIso: '2026-12-25T02:00:00.000Z',
        endIso: '2026-12-25T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        organizerEmail: 'alice@bot.acme.example',
        organizerName: '林晨"\r\nROLE=CHAIR',
        attendees: [
          {
            email: 'bob@external.example',
            name: '王博"\r\nATTENDEE:mailto:spoof@evil.example',
            role: 'REQ-PARTICIPANT',
          },
        ],
      });

      const unfoldedLines = ics.replace(/\r\n /g, '').split('\r\n');
      expect(unfoldedLines.filter((l) => l.startsWith('ATTENDEE'))).toHaveLength(1);
      expect(unfoldedLines.some((l) => l.startsWith('BEGIN:VALARM'))).toBe(false);
      expect(unfoldedLines.some((l) => l.startsWith('X-INJECTED:'))).toBe(false);
      expect(ics).toContain('BEGIN:VTIMEZONE');
      expect(ics).toContain('TZID:Asia/Shanghai');
      expect(ics).toContain('TZOFFSETTO:+0800');
      expect(ics).toContain('METHOD:REQUEST');
      expect(ics).toContain('STATUS:CONFIRMED');
      expect(ics).toContain('RSVP=TRUE');
    });

    it('folds long Chinese UTF-8 lines strictly <= 75 octets without splitting multibyte chars', () => {
      const longChinese = `SUMMARY:${'炬灵企业级批量日程邀约与多方协同评审会议纪要超长标题测试'.repeat(4)}`;
      const folded = foldIcsLineUtf8(longChinese, 75);
      const physicalLines = folded.split('\r\n');
      expect(physicalLines.length).toBeGreaterThan(2);

      for (const line of physicalLines) {
        expect(Buffer.byteLength(line, 'utf8')).toBeLessThanOrEqual(75);
        expect(line).not.toContain('\uFFFD');
      }
      // Unfolding restores byte-for-byte identical Chinese text
      expect(folded.replace(/\r\n /g, '')).toBe(longChinese);
    });

    it('strictly validates IANA TZID, RRULE allowlist, UTC Z formatting, and CANCEL method', () => {
      expect(validateIanaTzid('Asia/Shanghai')).toBe('Asia/Shanghai');
      expect(validateIanaTzid('UTC')).toBe('UTC');
      expect(validateIanaTzid('America/New_York')).toBe('America/New_York');
      expect(() => validateIanaTzid('Mars/Phobos')).toThrow(IcsValidationError);
      expect(() => validateIanaTzid('Asia/Shanghai\r\nX-EVIL:1')).toThrow(IcsValidationError);
      expect(() => validateIanaTzid('GMT+8')).toThrow(IcsValidationError);

      expect(validateRrule('FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE,FR;COUNT=10')).toBe(
        'FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE,FR;COUNT=10',
      );
      expect(() => validateRrule('FREQ=SECONDLY;COUNT=99')).toThrow(IcsValidationError);
      expect(() => validateRrule('FREQ=DAILY;EVIL=1')).toThrow(IcsValidationError);
      expect(() => validateRrule('FREQ=DAILY;COUNT=5;UNTIL=20270101T000000Z')).toThrow(
        IcsValidationError,
      );
      expect(() => validateRrule('FREQ=DAILY\r\nATTENDEE:mailto:evil@x.com')).toThrow(
        IcsValidationError,
      );

      const cancelUtcIcs = buildCalendarInvitationIcs({
        icalUid: 'cancel-utc-001@company.example',
        sequence: 2,
        method: 'CANCEL',
        title: '已取消的周会',
        startIso: '2026-12-26T08:00:00.000Z',
        endIso: '2026-12-26T09:00:00.000Z',
        tzid: 'UTC',
        rrule: 'FREQ=WEEKLY;BYDAY=SA;COUNT=3',
        organizerEmail: 'alice@bot.acme.example',
        attendees: [{ email: 'bob@external.example', name: 'Bob', role: 'REQ-PARTICIPANT' }],
      });
      expect(cancelUtcIcs).toContain('METHOD:CANCEL');
      expect(cancelUtcIcs).toContain('STATUS:CANCELLED');
      expect(cancelUtcIcs).toContain('DTSTART:20261226T080000Z');
      expect(cancelUtcIcs).toContain('RRULE:FREQ=WEEKLY;BYDAY=SA;COUNT=3');
      expect(cancelUtcIcs).not.toContain('BEGIN:VTIMEZONE');
    });

    it('parses folded inbound METHOD:REPLY and rejects oversized (>256 KiB) or non-REPLY ICS', () => {
      const replyIcs = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:meeting-rsvp-01@company.example',
        'SEQUENCE:2',
        'COMMENT:同意参会\\,稍晚5分钟\\n谢谢',
        'ATTENDEE;CN="Guest One";',
        ' PARTSTAT=ACCEPTED:mailto:guest1@external.example',
        'BEGIN:VALARM',
        'ACTION:DISPLAY',
        'DESCRIPTION:Ignore nested alarm',
        'END:VALARM',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');

      const parsed = parseInboundIcsReply(replyIcs);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(parsed.uid).toBe('meeting-rsvp-01@company.example');
        expect(parsed.sequence).toBe(2);
        expect(parsed.comment).toBe('同意参会,稍晚5分钟\n谢谢');
        expect(parsed.attendees).toEqual([
          { email: 'guest1@external.example', partstat: 'ACCEPTED', cn: 'Guest One' },
        ]);
      }

      const hugeIcs = `BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\n${'X'.repeat(MAX_ICS_BYTES + 100)}\r\nEND:VCALENDAR`;
      expect(parseInboundIcsReply(hugeIcs)).toEqual({ ok: false, reason: 'ics_too_large' });

      const requestIcs = replyIcs.replace('METHOD:REPLY', 'METHOD:REQUEST');
      expect(parseInboundIcsReply(requestIcs)).toEqual({ ok: false, reason: 'not_reply_method' });
    });
  });

  describe('Module C: Stalwart RFC 6047 iMIP MIME Upload + Email/import + Inbound text/calendar Pull', () => {
    it('builds standards-compliant multipart/mixed + multipart/alternative(text/plain, text/html, text/calendar) + application/ics MIME', () => {
      const ics = buildCalendarInvitationIcs({
        icalUid: 'mime-test@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: '季度复盘会',
        startIso: '2026-12-25T02:00:00.000Z',
        endIso: '2026-12-25T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        organizerEmail: 'alice@bot.acme.example',
        organizerName: '林晨',
        attendees: [{ email: 'bob@external.example', name: 'Bob', role: 'REQ-PARTICIPANT' }],
      });

      const mime = buildImipMimeMessage({
        fromEmail: 'alice@bot.acme.example',
        fromDisplay: '林晨',
        toEmail: 'bob@external.example',
        toDisplay: 'Bob',
        subject: '会议邀请：季度复盘会',
        bodyText: '会议摘要文本',
        bodyHtml: '<p>会议摘要HTML</p>',
        method: 'REQUEST',
        icsContent: ics,
        rfc822MessageId: '<tl-ics-mime-1@bot.acme.example>',
      }).toString('utf8');

      expect(mime).toContain('Content-Type: multipart/mixed; boundary="');
      expect(mime).toContain('Content-Type: multipart/alternative; boundary="');
      expect(mime).toContain('Content-Type: text/plain; charset=utf-8');
      expect(mime).toContain('Content-Type: text/html; charset=utf-8');
      expect(mime).toContain('Content-Type: text/calendar; charset=utf-8; method=REQUEST');
      expect(mime).toContain('Content-Type: application/ics; name="invite.ics"');
      expect(mime).toContain('Content-Disposition: attachment; filename="invite.ics"');
      expect(mime).toContain('Message-ID: <tl-ics-mime-1@bot.acme.example>');
    });

    it('submits iMIP MIME via JMAP uploadUrl -> Email/import -> EmailSubmission/set, enforces exact Identity match, and pulls bounded inbound text/calendar blobs', async () => {
      const uploadedBlobs: Array<{ contentType: string; bytes: Buffer }> = [];
      const jmapMethodsCalled: string[] = [];
      const validReplyIcs = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:stalwart-rsvp-1@company.example',
        'SEQUENCE:1',
        'ATTENDEE;PARTSTAT=ACCEPTED:mailto:partner@external.example',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');

      const mockStalwart = http.createServer((req, res) => {
        const url = req.url ?? '';
        const authHeader = req.headers.authorization ?? '';

        if (url === '/.well-known/jmap' || url === '/jmap/session') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              apiUrl: '/jmap',
              uploadUrl: '/jmap/upload/{accountId}',
              downloadUrl: '/jmap/download/{accountId}/{blobId}/{name}?type={type}',
              primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_alice' },
            }),
          );
          return;
        }

        if (url.startsWith('/jmap/upload/')) {
          const chunks: Buffer[] = [];
          req.on('data', (c) => chunks.push(Buffer.from(c)));
          req.on('end', () => {
            uploadedBlobs.push({
              contentType: String(req.headers['content-type'] ?? ''),
              bytes: Buffer.concat(chunks),
            });
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ blobId: `blob_imip_${uploadedBlobs.length}` }));
          });
          return;
        }

        if (url.startsWith('/jmap/download/acc_alice/blob_reply_small/')) {
          res.writeHead(200, {
            'Content-Type': 'text/calendar',
            'Content-Length': String(Buffer.byteLength(validReplyIcs, 'utf8')),
          });
          res.end(validReplyIcs);
          return;
        }

        if (url.startsWith('/jmap/download/acc_alice/blob_reply_huge/')) {
          res.writeHead(200, {
            'Content-Type': 'text/calendar',
            'Content-Length': String(MAX_ICS_BYTES + 1024),
          });
          res.end('X'.repeat(100));
          return;
        }

        if (url === '/jmap') {
          let body = '';
          req.on('data', (c) => (body += c));
          req.on('end', () => {
            const payload = JSON.parse(body) as {
              methodCalls: Array<[string, Record<string, unknown>, string]>;
            };
            const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
            for (const [name, _args, callId] of payload.methodCalls) {
              jmapMethodsCalled.push(name);
              if (name === 'Mailbox/get') {
                methodResponses.push([
                  'Mailbox/get',
                  {
                    list: [
                      { id: 'mb_inbox', role: 'inbox' },
                      { id: 'mb_drafts', role: 'drafts' },
                      { id: 'mb_sent', role: 'sent' },
                    ],
                  },
                  callId,
                ]);
              } else if (name === 'Identity/get') {
                const identities =
                  authHeader === 'Basic alice-token'
                    ? [{ id: 'id_alice', email: 'alice@bot.acme.example' }]
                    : [{ id: 'id_other', email: 'someone-else@bot.acme.example' }];
                methodResponses.push(['Identity/get', { list: identities }, callId]);
              } else if (name === 'Email/import') {
                methodResponses.push([
                  'Email/import',
                  { created: { imp_act_imip_1: { id: 'em_imip_1' } } },
                  callId,
                ]);
              } else if (name === 'EmailSubmission/set') {
                methodResponses.push([
                  'EmailSubmission/set',
                  { created: { sub_act_imip_1: { id: 'sub_imip_ok_1' } } },
                  callId,
                ]);
              } else if (name === 'Email/query') {
                methodResponses.push(['Email/query', { ids: ['em_in_1'] }, callId]);
              } else if (name === 'Email/get') {
                methodResponses.push([
                  'Email/get',
                  {
                    list: [
                      {
                        id: 'em_in_1',
                        messageId: ['reply-rsvp-1@external.example'],
                        from: [{ name: 'Partner', email: 'partner@external.example' }],
                        to: [{ email: 'alice@bot.acme.example' }],
                        subject: 'Accepted: Q4 评审会',
                        receivedAt: '2026-12-24T06:00:00.000Z',
                        textBody: [{ partId: 'p_txt' }],
                        bodyValues: { p_txt: { value: '已接受会议邀请' } },
                        bodyStructure: {
                          type: 'multipart/mixed',
                          subParts: [
                            { partId: 'p_txt', type: 'text/plain' },
                            {
                              partId: 'p_ics_ok',
                              blobId: 'blob_reply_small',
                              type: 'text/calendar',
                              name: 'reply.ics',
                              size: Buffer.byteLength(validReplyIcs, 'utf8'),
                            },
                            {
                              partId: 'p_ics_huge',
                              blobId: 'blob_reply_huge',
                              type: 'application/ics',
                              name: 'huge.ics',
                              size: MAX_ICS_BYTES + 1024,
                            },
                          ],
                        },
                        attachments: [],
                        headers: [{ name: 'From', value: 'Partner <partner@external.example>' }],
                      },
                    ],
                  },
                  callId,
                ]);
              }
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ methodResponses }));
          });
          return;
        }

        res.writeHead(404);
        res.end();
      });

      await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
      closers.push(
        () => new Promise<void>((resolve) => mockStalwart.close(() => resolve())),
      );
      const { port } = mockStalwart.address() as { port: number };

      const adapter = new StalwartKernelAdapter({
        baseUrl: `http://127.0.0.1:${port}`,
        serviceAuthHeader: 'Basic default-wrong',
        serviceAuthByMailbox: {
          'alice@bot.acme.example': 'Basic alice-token',
        },
        adminAuthHeader: 'Basic admin',
        trustedAuthservId: 'mx1.bot.acme.example',
      });

      const sampleIcs = buildCalendarInvitationIcs({
        icalUid: 'stalwart-rsvp-1@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: 'Q4 评审会',
        startIso: '2026-12-25T02:00:00.000Z',
        endIso: '2026-12-25T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        organizerEmail: 'alice@bot.acme.example',
        attendees: [{ email: 'partner@external.example', name: 'Partner', role: 'REQ-PARTICIPANT' }],
      });

      // 1. Unprovisioned sender -> fail-closed BEFORE any blob upload
      const unprovRes = await adapter.submitCalendarInvitationEmail({
        actionId: 'act_unprov',
        mailboxAddress: 'unprovisioned@external.example',
        fromDisplay: 'Unprov',
        to: 'partner@external.example',
        subject: 'Invite',
        bodyText: 'Text',
        bodyHtml: '<p>Text</p>',
        calendarPart: { method: 'REQUEST', icsContent: sampleIcs },
        rfc822MessageId: '<tl-ics-unprov@external.example>',
      });
      expect(unprovRes.outcome).toBe('rejected');
      expect(unprovRes.rejectReason).toBe('sender_identity_not_found');
      expect(uploadedBlobs).toHaveLength(0);

      // 2. Provisioned sender -> uploads message/rfc822 blob, calls Email/import + EmailSubmission/set
      const okRes = await adapter.submitCalendarInvitationEmail({
        actionId: 'act_imip_1',
        mailboxAddress: 'alice@bot.acme.example',
        fromDisplay: '林晨',
        to: 'partner@external.example',
        subject: '会议邀请：Q4 评审会',
        bodyText: 'Text',
        bodyHtml: '<p>Text</p>',
        calendarPart: { method: 'REQUEST', icsContent: sampleIcs },
        rfc822MessageId: '<tl-ics-ok-1@bot.acme.example>',
      });
      expect(okRes.outcome).toBe('accepted');
      expect(okRes.stalwartSubmissionId).toBe('sub_imip_ok_1');
      expect(uploadedBlobs).toHaveLength(1);
      expect(uploadedBlobs[0]!.contentType).toBe('message/rfc822');
      expect(uploadedBlobs[0]!.bytes.toString('utf8')).toContain(
        'Content-Type: text/calendar; charset=utf-8; method=REQUEST',
      );
      expect(jmapMethodsCalled).toContain('Email/import');
      expect(jmapMethodsCalled).toContain('EmailSubmission/set');

      // 3. Inbound pull extracts bounded text/calendar part and skips > 256 KiB blob
      const inbound = await adapter.listInboundMessages('alice@bot.acme.example');
      expect(inbound).toHaveLength(1);
      expect(inbound[0]!.calendarParts).toHaveLength(1);
      expect(inbound[0]!.calendarParts![0]!.content).toContain('METHOD:REPLY');
      expect(inbound[0]!.calendarParts![0]!.content).toContain('PARTSTAT=ACCEPTED');
    });
  });

  describe('Module D: End-to-End API preview -> confirm -> GET :id, Anti-Spoofing RSVP & RBAC', () => {
    it('enforces full preview/confirm digest binding, Idempotency-Key replay, SEQUENCE monotonicity, partial_failed honesty, RSVP anti-spoofing & member/ops_admin isolation', async () => {
      const keypair = generateEd25519Keypair();
      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();

      const alice = makePrincipal({
        principal_id: 'prn_v216_alice',
        userId: 'usr_v216_alice',
        name: '林晨',
        mailboxAddress: 'alice@bot.acme.example',
        corp_email: 'alice@bot.acme.example',
      });
      const bob = makePrincipal({
        principal_id: 'prn_v216_bob',
        userId: 'usr_v216_bob',
        username: 'bob_v216',
        name: '周凯',
        mailboxId: 'mbx_bob',
        mailboxAddress: 'bob@bot.acme.example',
        corp_email: 'bob@bot.acme.example',
        oidc_subject: 'prn_v216_bob',
      });
      const opsAdmin = makePrincipal({
        principal_id: 'prn_v216_ops',
        userId: 'usr_v216_ops',
        username: 'ops_v216',
        name: '运维审计员',
        primaryRole: 'ops_admin',
        roles: ['ops_admin'],
        mailboxId: 'mbx_ops',
        mailboxAddress: 'ops@bot.acme.example',
        corp_email: 'ops@bot.acme.example',
        oidc_subject: 'prn_v216_ops',
      });
      const unprovisionedUser = makePrincipal({
        principal_id: 'prn_v216_unprov',
        userId: 'usr_v216_unprov',
        username: 'unprov_v216',
        name: '未开箱成员',
        mailboxId: '',
        mailboxAddress: 'unprovisioned@external.example',
        corp_email: 'unprovisioned@external.example',
        oidc_subject: 'prn_v216_unprov',
      });

      store.upsertPrincipal(alice);
      store.upsertPrincipal(bob);
      store.upsertPrincipal(opsAdmin);
      store.upsertPrincipal(unprovisionedUser);
      kernel.setUnprovisionedMailboxes(['unprovisioned@external.example']);

      const { app } = await createBffServer({
        store,
        kernel,
        security: {
          hostAssertionPublicKeysByKid: { k1: keypair.publicKeyPem },
        },
      });
      closers.push(async () => {
        await app.close();
      });

      const authHeader = (principal: PrincipalRecord, projectId = 'space:sp_alpha') => ({
        'x-torchlink-host-assertion': signHostAssertionJwt(
          {
            sub: principal.principal_id,
            tenantId: principal.tenant_id,
            legalEntityId: principal.legal_entity_id,
            projectId,
            roles: [principal.primaryRole],
            email: principal.mailboxAddress,
            displayName: principal.name,
            iat: nowSec(),
            exp: nowSec() + 60,
            jti: `jti_${crypto.randomUUID()}`,
          },
          { alg: 'EdDSA', privateKeyPem: keypair.privateKeyPem, kid: 'k1' },
        ),
      });

      const basePayload = {
        icalUid: 'v216-kickoff-001@company.example',
        method: 'REQUEST' as const,
        title: 'V2.16 联合评审会',
        description: '核对 RFC 5545/6047 批量邀约与回执闭环',
        location: '上海研发中心 5F-A',
        startIso: '2026-12-26T02:00:00.000Z',
        endIso: '2026-12-26T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [
          { email: 'BOB@bot.acme.example', name: '周凯', role: 'REQ-PARTICIPANT' as const },
          { email: 'guestA@external.example', name: '嘉宾A', role: 'REQ-PARTICIPANT' as const },
          { email: 'guestB@external.example', name: '嘉宾B', role: 'OPT-PARTICIPANT' as const },
          // Duplicate email should be deduped cleanly
          { email: 'guesta@external.example', name: '重复嘉宾A', role: 'REQ-PARTICIPANT' as const },
        ],
        approvalRef: 'apr_v216_001',
      };

      // 1. ops_admin strictly blocked with 403
      const opsPreview = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(opsAdmin),
        payload: basePayload,
      });
      expect(opsPreview.statusCode).toBe(403);

      // 2. Unprovisioned mailbox returns 422
      const unprovPreview = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(unprovisionedUser),
        payload: basePayload,
      });
      expect(unprovPreview.statusCode).toBe(422);
      expect(unprovPreview.json().reason).toBe('sender_identity_not_found');

      // 3. Borrowing colleague mailbox returns 403
      const borrowPreview = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(alice),
        payload: { ...basePayload, organizerEmail: 'bob@bot.acme.example' },
      });
      expect(borrowPreview.statusCode).toBe(403);

      // 4. Valid preview -> zero emails sent, classifies internal vs external, returns previewDigest
      const previewRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(alice),
        payload: basePayload,
      });
      expect(previewRes.statusCode).toBe(200);
      const previewBody = previewRes.json();
      expect(previewBody.sequence).toBe(0);
      expect(previewBody.attendees).toHaveLength(3);
      expect(previewBody.internalAttendeeCount).toBe(1);
      expect(previewBody.externalAttendeeCount).toBe(2);
      expect(previewBody.previewDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(kernel.getSentEmails()).toHaveLength(0);

      // 5. confirm without Idempotency-Key -> 400
      const noIdemRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: authHeader(alice),
        payload: {
          ...basePayload,
          sequence: previewBody.sequence,
          previewDigest: previewBody.previewDigest,
        },
      });
      expect(noIdemRes.statusCode).toBe(400);
      expect(noIdemRes.json().reason).toBe('missing_idempotency_key');

      // 6. confirm with tampered payload after preview -> 409 preview_digest_mismatch
      const tamperedRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: {
          ...authHeader(alice),
          'idempotency-key': 'idem-tampered-1',
        },
        payload: {
          ...basePayload,
          title: '被篡改的会议主题',
          sequence: previewBody.sequence,
          previewDigest: previewBody.previewDigest,
        },
      });
      expect(tamperedRes.statusCode).toBe(409);
      expect(tamperedRes.json().reason).toBe('preview_digest_mismatch');
      expect(kernel.getSentEmails()).toHaveLength(0);

      // 7. Valid confirm -> 200, sends 3 isolated iMIP emails
      const confirmPayload = {
        ...basePayload,
        sequence: previewBody.sequence,
        previewDigest: previewBody.previewDigest,
      };
      const confirmRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: {
          ...authHeader(alice),
          'idempotency-key': 'idem-confirm-seq0',
        },
        payload: confirmPayload,
      });
      expect(confirmRes.statusCode).toBe(200);
      const confirmed = confirmRes.json();
      expect(confirmed.status).toBe('sent');
      expect(confirmed.deliveryId).toBe(confirmed.invitationId);
      expect(confirmed.attendees).toHaveLength(3);
      expect(confirmed.attendees.every((a: { deliveryStatus: string }) => a.deliveryStatus === 'sent')).toBe(
        true,
      );
      expect(kernel.getSentEmails()).toHaveLength(3);
      expect(kernel.getSentEmails()[0]!.calendarPart?.method).toBe('REQUEST');

      // 8. Same Idempotency-Key replay -> exact cached 200 response & ZERO duplicate emails!
      const replayRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: {
          ...authHeader(alice),
          'idempotency-key': 'idem-confirm-seq0',
        },
        payload: confirmPayload,
      });
      expect(replayRes.statusCode).toBe(200);
      expect(replayRes.json().invitationId).toBe(confirmed.invitationId);
      expect(kernel.getSentEmails()).toHaveLength(3);

      // 9. SEQUENCE conflict: attempting sequence=0 again -> 409
      const seqConflictPreview = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(alice),
        payload: { ...basePayload, sequence: 0 },
      });
      expect(seqConflictPreview.statusCode).toBe(409);
      expect(seqConflictPreview.json().reason).toBe('sequence_conflict');

      // 10. Cross-member isolation on GET /api/v1/calendar/invitations/:id -> 403; ops_admin -> 403; missing -> 404
      const bobGet = await app.inject({
        method: 'GET',
        url: `/api/v1/calendar/invitations/${confirmed.invitationId}`,
        headers: authHeader(bob),
      });
      expect(bobGet.statusCode).toBe(403);

      const opsGet = await app.inject({
        method: 'GET',
        url: `/api/v1/calendar/invitations/${confirmed.invitationId}`,
        headers: authHeader(opsAdmin),
      });
      expect(opsGet.statusCode).toBe(403);

      const missingGet = await app.inject({
        method: 'GET',
        url: '/api/v1/calendar/invitations/calinv_nonexistent',
        headers: authHeader(alice),
      });
      expect(missingGet.statusCode).toBe(404);

      // 11. Inbound METHOD:REPLY RSVP tests:
      // 11a. Legitimate GuestA accepts at SEQUENCE=1 (even synced from a DIFFERENT space:sp_beta!)
      const guestAReplySeq1 = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:v216-kickoff-001@company.example',
        'SEQUENCE:1',
        'COMMENT:确认参会',
        'ATTENDEE;PARTSTAT=ACCEPTED:mailto:guesta@external.example',
        // Spoofing attempt inside same ICS: GuestA tries to set GuestB to DECLINED -> MUST BE IGNORED!
        'ATTENDEE;PARTSTAT=DECLINED:mailto:guestb@external.example',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_1',
        rfc822MessageId: '<rsvp-guesta-seq1@external.example>',
        fromName: '嘉宾A',
        fromEmail: 'guesta@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'alice@bot.acme.example',
        subject: 'Accepted: V2.16 联合评审会',
        bodyText: '确认参会',
        sentAtIso: '2026-12-24T07:00:00.000Z',
        attachments: [],
        calendarParts: [{ contentType: 'text/calendar', content: guestAReplySeq1 }],
        rawHeaders: [
          { name: 'From', value: '嘉宾A <guesta@external.example>' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
          },
        ],
      });

      // 11b. Out-of-order stale SEQUENCE=0 reply from GuestA trying to downgrade ACCEPTED -> DECLINED
      const guestAStaleSeq0 = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:v216-kickoff-001@company.example',
        'SEQUENCE:0',
        'ATTENDEE;PARTSTAT=DECLINED:mailto:guesta@external.example',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_stale',
        rfc822MessageId: '<rsvp-guesta-seq0-stale@external.example>',
        fromName: '嘉宾A',
        fromEmail: 'guesta@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'alice@bot.acme.example',
        subject: 'Declined: V2.16 联合评审会',
        bodyText: '旧乱序回执',
        sentAtIso: '2026-12-24T07:01:00.000Z',
        attachments: [],
        calendarParts: [{ contentType: 'text/calendar', content: guestAStaleSeq0 }],
        rawHeaders: [{ name: 'From', value: 'guesta@external.example' }],
      });

      // 11c. External attacker spoofing internal colleague Bob (no authentic local delivery + spf=fail)
      const spoofedBobReply = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:v216-kickoff-001@company.example',
        'SEQUENCE:5',
        'ATTENDEE;PARTSTAT=DECLINED:mailto:bob@bot.acme.example',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_spoof_bob',
        rfc822MessageId: '<rsvp-spoof-bob@evil.example>',
        fromName: '伪造周凯',
        fromEmail: 'bob@bot.acme.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'alice@bot.acme.example',
        subject: 'Declined',
        bodyText: '伪造内部同事拒绝',
        sentAtIso: '2026-12-24T07:02:00.000Z',
        attachments: [],
        calendarParts: [{ contentType: 'text/calendar', content: spoofedBobReply }],
        rawHeaders: [
          { name: 'From', value: 'bob@bot.acme.example' },
          {
            name: 'Authentication-Results',
            value: 'mx1.bot.acme.example; spf=fail; dkim=fail; dmarc=fail',
          },
        ],
      });

      // 11d. Oversized (> 256 KiB) malformed ICS attachment must be safely ignored
      kernel.receiveInboundExternalEmail({
        id: 'in_rsvp_oversized',
        rfc822MessageId: '<rsvp-huge@external.example>',
        fromName: '嘉宾B',
        fromEmail: 'guestb@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'alice@bot.acme.example',
        subject: 'Huge ICS',
        bodyText: '畸形大附件',
        sentAtIso: '2026-12-24T07:03:00.000Z',
        attachments: [],
        calendarParts: [
          {
            contentType: 'text/calendar',
            content: `BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\n${'A'.repeat(MAX_ICS_BYTES + 2048)}\r\nEND:VCALENDAR`,
          },
        ],
        rawHeaders: [{ name: 'From', value: 'guestb@external.example' }],
      });

      // Trigger sync from a DIFFERENT dynamic space (`space:sp_beta`) via /mail/threads -> proves cross-space legal-entity UID matching!
      const syncThreadsRes = await app.inject({
        method: 'GET',
        url: '/api/v1/mail/threads',
        headers: authHeader(alice, 'space:sp_beta'),
      });
      expect(syncThreadsRes.statusCode).toBe(200);

      // Inspect updated invitation status in original space:sp_alpha
      const getUpdated = await app.inject({
        method: 'GET',
        url: `/api/v1/calendar/invitations/${confirmed.invitationId}`,
        headers: authHeader(alice, 'space:sp_alpha'),
      });
      expect(getUpdated.statusCode).toBe(200);
      const invAfterReplies = getUpdated.json();
      const attMap = new Map<string, { partstat: string; replySequence: number; replyComment?: string | null }>(
        invAfterReplies.attendees.map(
          (a: { email: string; partstat: string; replySequence: number; replyComment?: string | null }) => [
            a.email,
            a,
          ],
        ),
      );
      // GuestA updated to ACCEPTED at sequence 1, NOT downgraded by stale sequence 0!
      expect(attMap.get('guesta@external.example')?.partstat).toBe('ACCEPTED');
      expect(attMap.get('guesta@external.example')?.replySequence).toBe(1);
      expect(attMap.get('guesta@external.example')?.replyComment).toBe('确认参会');
      // GuestB was NOT spoofed by GuestA's ICS nor crashed by oversized ICS!
      expect(attMap.get('guestb@external.example')?.partstat).toBe('NEEDS-ACTION');
      // Internal colleague Bob was NOT spoofed by external forged mail!
      expect(attMap.get('bob@bot.acme.example')?.partstat).toBe('NEEDS-ACTION');

      // 12. Partial delivery failure honesty: GuestB fails -> status='partial_failed'
      kernel.setFailRecipients({
        'guestb@external.example': 'SMTP 550 5.1.1 Mailbox does not exist',
      });
      const seq1PreviewRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/preview',
        headers: authHeader(alice),
        payload: {
          ...basePayload,
          title: 'V2.16 联合评审会（改期版）',
        },
      });
      expect(seq1PreviewRes.statusCode).toBe(200);
      const seq1Preview = seq1PreviewRes.json();
      expect(seq1Preview.sequence).toBe(1); // Auto-incremented monotonic sequence!

      const partialConfirmRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: {
          ...authHeader(alice),
          'idempotency-key': 'idem-confirm-partial-seq1',
        },
        payload: {
          ...basePayload,
          title: 'V2.16 联合评审会（改期版）',
          sequence: seq1Preview.sequence,
          previewDigest: seq1Preview.previewDigest,
        },
      });
      expect(partialConfirmRes.statusCode).toBe(200);
      const partialBody = partialConfirmRes.json();
      expect(partialBody.status).toBe('partial_failed');
      const partialMap = new Map<string, { deliveryStatus: string; deliveryError?: string | null }>(
        partialBody.attendees.map(
          (a: { email: string; deliveryStatus: string; deliveryError?: string | null }) => [
            a.email,
            a,
          ],
        ),
      );
      expect(partialMap.get('guesta@external.example')?.deliveryStatus).toBe('sent');
      expect(partialMap.get('bob@bot.acme.example')?.deliveryStatus).toBe('sent');
      expect(partialMap.get('guestb@external.example')?.deliveryStatus).toBe('failed');
      expect(partialMap.get('guestb@external.example')?.deliveryError).toContain('550');

      // 13. PreviewDigest determinism check
      const d1 = computeCalendarInvitationPreviewDigest({
        icalUid: 'uid-d@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: 'T',
        startIso: '2026-12-26T02:00:00.000Z',
        endIso: '2026-12-26T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        organizerEmail: 'alice@bot.acme.example',
        attendees: [
          { email: 'b@x.com', name: 'B', role: 'REQ-PARTICIPANT' },
          { email: 'a@x.com', name: 'A', role: 'REQ-PARTICIPANT' },
        ],
      });
      const d2 = computeCalendarInvitationPreviewDigest({
        icalUid: 'uid-d@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: 'T',
        startIso: '2026-12-26T02:00:00.000Z',
        endIso: '2026-12-26T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        organizerEmail: 'ALICE@bot.acme.example',
        attendees: [
          { email: 'a@x.com', name: 'A', role: 'REQ-PARTICIPANT' },
          { email: 'B@x.com', name: 'B', role: 'REQ-PARTICIPANT' },
        ],
      });
      expect(d1).toBe(d2);
    });

    it('[P0-1] binds cross-space METHOD:REPLY strictly to organizer_email so same-legal-entity UID collisions never cross-mutate another organizer', async () => {
      const keypair = generateEd25519Keypair();
      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();

      const alice = makePrincipal({
        principal_id: 'prn_p01_alice',
        userId: 'usr_p01_alice',
        username: 'alice_p01',
        name: '林晨',
        mailboxAddress: 'alice@bot.acme.example',
        corp_email: 'alice@bot.acme.example',
        authorized_project_ids: ['space:sp_alpha', 'space:sp_beta'],
      });
      const carol = makePrincipal({
        principal_id: 'prn_p01_carol',
        userId: 'usr_p01_carol',
        username: 'carol_p01',
        name: '陈雪',
        mailboxId: 'mbx_carol',
        mailboxAddress: 'carol@bot.acme.example',
        corp_email: 'carol@bot.acme.example',
        oidc_subject: 'prn_p01_carol',
        authorized_project_ids: ['space:sp_gamma'],
      });
      const bob = makePrincipal({
        principal_id: 'prn_p01_bob',
        userId: 'usr_p01_bob',
        username: 'bob_p01',
        name: '周凯',
        mailboxId: 'mbx_bob',
        mailboxAddress: 'bob@bot.acme.example',
        corp_email: 'bob@bot.acme.example',
        oidc_subject: 'prn_p01_bob',
        authorized_project_ids: ['space:sp_alpha'],
      });
      store.upsertPrincipal(alice);
      store.upsertPrincipal(carol);
      store.upsertPrincipal(bob);

      const { app } = await createBffServer({
        store,
        kernel,
        security: { hostAssertionPublicKeysByKid: { k1: keypair.publicKeyPem } },
      });
      closers.push(() => app.close());

      const authHeader = (p: PrincipalRecord, projectId: string) => ({
        'x-torchlink-host-assertion': signHostAssertionJwt(
          {
            sub: p.principal_id,
            tenantId: p.tenant_id,
            legalEntityId: p.legal_entity_id,
            projectId,
            roles: [p.primaryRole],
            email: p.mailboxAddress,
            displayName: p.name,
            iat: nowSec(),
            exp: nowSec() + 60,
            jti: `jti_${crypto.randomUUID()}`,
          },
          { alg: 'EdDSA', privateKeyPem: keypair.privateKeyPem, kid: 'k1' },
        ),
      });

      const sharedUid = 'colliding-uid-999@company.example';
      const payload = {
        icalUid: sharedUid,
        method: 'REQUEST' as const,
        title: '同 UID 不同组织者测试',
        startIso: '2026-12-27T02:00:00.000Z',
        endIso: '2026-12-27T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [{ email: 'shared-guest@external.example', name: '共同外部嘉宾' }],
      };

      // Alice sends in space:sp_alpha
      const prevA = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(alice, 'space:sp_alpha'),
          payload,
        })
      ).json();
      const invA = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/confirm',
          headers: { ...authHeader(alice, 'space:sp_alpha'), 'idempotency-key': 'p01-alice' },
          payload: { ...payload, sequence: prevA.sequence, previewDigest: prevA.previewDigest },
        })
      ).json();

      // Carol sends SAME UID in space:sp_gamma
      const prevC = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(carol, 'space:sp_gamma'),
          payload,
        })
      ).json();
      const invC = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/confirm',
          headers: { ...authHeader(carol, 'space:sp_gamma'), 'idempotency-key': 'p01-carol' },
          payload: { ...payload, sequence: prevC.sequence, previewDigest: prevC.previewDigest },
        })
      ).json();

      const makeReply = (partstat: 'ACCEPTED' | 'DECLINED') =>
        [
          'BEGIN:VCALENDAR',
          'VERSION:2.0',
          'METHOD:REPLY',
          'BEGIN:VEVENT',
          `UID:${sharedUid}`,
          'SEQUENCE:0',
          'DTSTAMP:20261224T100500Z',
          `ATTENDEE;PARTSTAT=${partstat}:mailto:shared-guest@external.example`,
          'END:VEVENT',
          'END:VCALENDAR',
        ].join('\r\n');

      // 1. Reply sent to non-organizer Bob's mailbox -> MUST NOT update Alice OR Carol!
      kernel.receiveInboundExternalEmail({
        id: 'p01_to_bob',
        rfc822MessageId: '<p01-bob@external.example>',
        fromName: '共同外部嘉宾',
        fromEmail: 'shared-guest@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'bob@bot.acme.example',
        subject: 'Declined',
        bodyText: '发给非组织者',
        sentAtIso: '2026-12-24T10:05:00.000Z',
        attachments: [],
        calendarParts: [{ contentType: 'text/calendar', content: makeReply('DECLINED') }],
        rawHeaders: [{ name: 'From', value: 'shared-guest@external.example' }],
      });
      await app.inject({
        method: 'GET',
        url: '/api/v1/mail/threads',
        headers: authHeader(bob, 'space:sp_alpha'),
      });

      // 2. Reply sent to Alice's mailbox -> ONLY updates Alice (even when synced from space:sp_beta), NEVER Carol!
      kernel.receiveInboundExternalEmail({
        id: 'p01_to_alice',
        rfc822MessageId: '<p01-alice@external.example>',
        fromName: '共同外部嘉宾',
        fromEmail: 'shared-guest@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'alice@bot.acme.example',
        subject: 'Accepted',
        bodyText: '发给组织者A',
        sentAtIso: '2026-12-24T10:06:00.000Z',
        attachments: [],
        calendarParts: [{ contentType: 'text/calendar', content: makeReply('ACCEPTED') }],
        rawHeaders: [{ name: 'From', value: 'shared-guest@external.example' }],
      });
      await app.inject({
        method: 'GET',
        url: '/api/v1/mail/threads',
        headers: authHeader(alice, 'space:sp_beta'),
      });

      const fetchedA = (
        await app.inject({
          method: 'GET',
          url: `/api/v1/calendar/invitations/${invA.invitationId}`,
          headers: authHeader(alice, 'space:sp_alpha'),
        })
      ).json();
      const fetchedC = (
        await app.inject({
          method: 'GET',
          url: `/api/v1/calendar/invitations/${invC.invitationId}`,
          headers: authHeader(carol, 'space:sp_gamma'),
        })
      ).json();

      expect(fetchedA.attendees[0].partstat).toBe('ACCEPTED');
      expect(fetchedC.attendees[0].partstat).toBe('NEEDS-ACTION');
    });

    it('[P0-2 + P2-5] isolates external recipient .ics and email bodies by default (zero leak of internal staff, other external recipients, or headcount split) and honors explicit shared mode', async () => {
      const keypair = generateEd25519Keypair();
      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();

      const alice = makePrincipal({
        principal_id: 'prn_p02_alice',
        mailboxAddress: 'alice@bot.acme.example',
      });
      const internalBob = makePrincipal({
        principal_id: 'prn_p02_bob',
        userId: 'usr_p02_bob',
        username: 'bob_p02',
        name: '内部同事周凯',
        mailboxId: 'mbx_bob',
        mailboxAddress: 'bob@bot.acme.example',
        corp_email: 'bob@bot.acme.example',
        oidc_subject: 'prn_p02_bob',
      });
      store.upsertPrincipal(alice);
      store.upsertPrincipal(internalBob);

      const { app } = await createBffServer({
        store,
        kernel,
        security: { hostAssertionPublicKeysByKid: { k1: keypair.publicKeyPem } },
      });
      closers.push(() => app.close());

      const authHeader = () => ({
        'x-torchlink-host-assertion': signHostAssertionJwt(
          {
            sub: alice.principal_id,
            tenantId: alice.tenant_id,
            legalEntityId: alice.legal_entity_id,
            projectId: 'space:sp_alpha',
            roles: ['manager'],
            email: alice.mailboxAddress,
            displayName: alice.name,
            iat: nowSec(),
            exp: nowSec() + 60,
            jti: `jti_${crypto.randomUUID()}`,
          },
          { alg: 'EdDSA', privateKeyPem: keypair.privateKeyPem, kid: 'k1' },
        ),
      });

      const baseReq = {
        icalUid: 'p02-isolation-01@company.example',
        method: 'REQUEST' as const,
        title: '供应商技术澄清会',
        description: '请准时参加',
        startIso: '2026-12-27T02:00:00.000Z',
        endIso: '2026-12-27T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [
          { email: 'bob@bot.acme.example', name: '内部同事周凯' },
          { email: 'ext1@vendor-a.com', name: '供应商A代表' },
          { email: 'ext2@vendor-b.com', name: '供应商B代表' },
        ],
      };

      // Default mode -> 'isolated'
      const prevIsolated = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: baseReq,
        })
      ).json();
      expect(prevIsolated.attendeeVisibility).toBe('isolated');

      // P2-2: Tampering organizerName or attendeeVisibility after preview triggers 409 preview_digest_mismatch
      const tamperVis = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p02-tamper-vis' },
        payload: {
          ...baseReq,
          attendeeVisibility: 'shared',
          sequence: prevIsolated.sequence,
          previewDigest: prevIsolated.previewDigest,
        },
      });
      expect(tamperVis.statusCode).toBe(409);
      expect(tamperVis.json().reason).toBe('preview_digest_mismatch');

      const tamperOrgName = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p02-tamper-org' },
        payload: {
          ...baseReq,
          organizerName: '篡改后的组织者名',
          sequence: prevIsolated.sequence,
          previewDigest: prevIsolated.previewDigest,
        },
      });
      expect(tamperOrgName.statusCode).toBe(409);
      expect(tamperOrgName.json().reason).toBe('preview_digest_mismatch');

      // Confirm isolated invitation
      const confirmIsolated = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p02-isolated-ok' },
        payload: {
          ...baseReq,
          sequence: prevIsolated.sequence,
          previewDigest: prevIsolated.previewDigest,
        },
      });
      expect(confirmIsolated.statusCode).toBe(200);

      const sent = kernel.getSentEmails();
      const mailToExt1 = sent.find((m) => m.to === 'ext1@vendor-a.com')!;
      expect(mailToExt1).toBeDefined();
      const ext1Ics = mailToExt1.calendarPart!.icsContent.replace(/\r\n /g, '');
      const ext1AttendeeLines = ext1Ics.split('\r\n').filter((l) => l.startsWith('ATTENDEE'));
      // External recipient receives ONLY their own ATTENDEE line — zero internal/other external emails!
      expect(ext1AttendeeLines).toHaveLength(1);
      expect(ext1AttendeeLines[0]).toContain('mailto:ext1@vendor-a.com');
      expect(ext1Ics).not.toContain('bob@bot.acme.example');
      expect(ext1Ics).not.toContain('内部同事周凯');
      expect(ext1Ics).not.toContain('ext2@vendor-b.com');
      expect(ext1Ics).not.toContain('供应商B代表');
      // P2-5: Neither bodyText nor bodyHtml discloses headcount split to isolated external recipient!
      expect(mailToExt1.bodyText).not.toContain('参会概况');
      expect(mailToExt1.bodyText).not.toContain('内部');
      expect(mailToExt1.bodyHtml ?? '').not.toContain('参会概况');
      expect(mailToExt1.bodyHtml ?? '').not.toContain('内部');

      // Explicit shared mode includes unified attendeeSummary in BOTH bodyText and bodyHtml + full attendee list
      const sharedReq = { ...baseReq, icalUid: 'p02-shared-02@company.example', attendeeVisibility: 'shared' as const };
      const prevShared = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: sharedReq,
        })
      ).json();
      expect(prevShared.attendeeVisibility).toBe('shared');
      const confirmShared = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p02-shared-ok' },
        payload: {
          ...sharedReq,
          sequence: prevShared.sequence,
          previewDigest: prevShared.previewDigest,
        },
      });
      expect(confirmShared.statusCode).toBe(200);
      const sharedExt1 = kernel
        .getSentEmails()
        .filter((m) => m.to === 'ext1@vendor-a.com')
        .at(-1)!;
      expect(sharedExt1.calendarPart!.icsContent).toContain('ext2@vendor-b.com');
      expect(sharedExt1.bodyText).toContain('参会概况：共 3 人（内部 1 人，外部 2 人）');
      expect(sharedExt1.bodyHtml ?? '').toContain('参会概况');
      expect(sharedExt1.bodyHtml ?? '').toContain('共 3 人（内部 1 人，外部 2 人）');
    });

    it('[P1-1] prevents Stalwart receivedAt DESC older same-SEQUENCE replies from overwriting newer ACCEPTED replies', async () => {
      const keypair = generateEd25519Keypair();
      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();
      const alice = makePrincipal({ principal_id: 'prn_p11_alice' });
      store.upsertPrincipal(alice);

      const { app } = await createBffServer({
        store,
        kernel,
        security: { hostAssertionPublicKeysByKid: { k1: keypair.publicKeyPem } },
      });
      closers.push(() => app.close());

      const authHeader = () => ({
        'x-torchlink-host-assertion': signHostAssertionJwt(
          {
            sub: alice.principal_id,
            tenantId: alice.tenant_id,
            legalEntityId: alice.legal_entity_id,
            projectId: 'space:sp_alpha',
            roles: ['manager'],
            email: alice.mailboxAddress,
            displayName: alice.name,
            iat: nowSec(),
            exp: nowSec() + 60,
            jti: `jti_${crypto.randomUUID()}`,
          },
          { alg: 'EdDSA', privateKeyPem: keypair.privateKeyPem, kid: 'k1' },
        ),
      });

      const uid = 'p11-same-seq-ts@company.example';
      const req = {
        icalUid: uid,
        method: 'REQUEST' as const,
        title: '同 SEQUENCE 时间戳单调测试',
        startIso: '2026-12-27T02:00:00.000Z',
        endIso: '2026-12-27T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [{ email: 'guest@external.example', name: 'Guest' }],
      };
      const prev = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: req,
        })
      ).json();
      const confirmed = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/confirm',
          headers: { ...authHeader(), 'idempotency-key': 'p11-idem-1' },
          payload: { ...req, sequence: prev.sequence, previewDigest: prev.previewDigest },
        })
      ).json();

      // Simulate Stalwart `receivedAt DESC`: 10:05 ACCEPTED appears FIRST, 10:00 TENTATIVE appears SECOND (both SEQUENCE:0)
      kernel.receiveInboundExternalEmail({
        id: 'p11_newer_1005',
        rfc822MessageId: '<p11-1005@external.example>',
        fromName: 'Guest',
        fromEmail: 'guest@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: alice.mailboxAddress,
        subject: 'Accepted',
        bodyText: '10:05 Accepted',
        sentAtIso: '2026-12-24T10:05:00.000Z',
        attachments: [],
        calendarParts: [
          {
            contentType: 'text/calendar',
            content: [
              'BEGIN:VCALENDAR',
              'VERSION:2.0',
              'METHOD:REPLY',
              'BEGIN:VEVENT',
              `UID:${uid}`,
              'SEQUENCE:0',
              'DTSTAMP:20261224T100500Z',
              'ATTENDEE;PARTSTAT=ACCEPTED:mailto:guest@external.example',
              'END:VEVENT',
              'END:VCALENDAR',
            ].join('\r\n'),
          },
        ],
        rawHeaders: [{ name: 'From', value: 'guest@external.example' }],
      });
      kernel.receiveInboundExternalEmail({
        id: 'p11_older_1000',
        rfc822MessageId: '<p11-1000@external.example>',
        fromName: 'Guest',
        fromEmail: 'guest@external.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: alice.mailboxAddress,
        subject: 'Tentative',
        bodyText: '10:00 Tentative',
        sentAtIso: '2026-12-24T10:00:00.000Z',
        attachments: [],
        calendarParts: [
          {
            contentType: 'text/calendar',
            content: [
              'BEGIN:VCALENDAR',
              'VERSION:2.0',
              'METHOD:REPLY',
              'BEGIN:VEVENT',
              `UID:${uid}`,
              'SEQUENCE:0',
              'DTSTAMP:20261224T100000Z',
              'ATTENDEE;PARTSTAT=TENTATIVE:mailto:guest@external.example',
              'END:VEVENT',
              'END:VCALENDAR',
            ].join('\r\n'),
          },
        ],
        rawHeaders: [{ name: 'From', value: 'guest@external.example' }],
      });

      const refreshed = (
        await app.inject({
          method: 'GET',
          url: `/api/v1/calendar/invitations/${confirmed.invitationId}?syncReplies=1`,
          headers: authHeader(),
        })
      ).json();
      expect(refreshed.attendees[0].partstat).toBe('ACCEPTED');
      expect(refreshed.attendees[0].repliedAt).toBe('2026-12-24T10:05:00.000Z');

      // Direct store guard: older or identical timestamp at same SEQUENCE:0 is strictly rejected!
      const staleDirect = await store.applyCalendarInvitationReplyPartstat({
        tenantId: alice.tenant_id,
        legalEntityId: alice.legal_entity_id,
        organizerEmail: alice.mailboxAddress,
        icalUid: uid,
        attendeeEmail: 'guest@external.example',
        partstat: 'DECLINED',
        incomingSequence: 0,
        repliedAtIso: '2026-12-24T10:05:00.000Z',
        replyMessageId: '<p11-same-ts@external.example>',
      });
      expect(staleDirect.updated).toBe(false);
      expect(staleDirect.reason).toBe('stale_sequence');
    });

    it('[P1-2] self-heals stale status_code=0 placeholder via beforeStaleTakeover without duplicate send, blocks in-progress preview rows, and unblocks retries after status=failed', async () => {
      const keypair = generateEd25519Keypair();
      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();
      const alice = makePrincipal({ principal_id: 'prn_p12_alice' });
      store.upsertPrincipal(alice);

      // Tiny stale lease TTL (1ms) so stale placeholder takeover triggers deterministically
      const { app } = await createBffServer({
        store,
        kernel,
        idempotencyInProgressTtlMs: 1,
        security: { hostAssertionPublicKeysByKid: { k1: keypair.publicKeyPem } },
      });
      closers.push(() => app.close());

      const authHeader = () => ({
        'x-torchlink-host-assertion': signHostAssertionJwt(
          {
            sub: alice.principal_id,
            tenantId: alice.tenant_id,
            legalEntityId: alice.legal_entity_id,
            projectId: 'space:sp_alpha',
            roles: ['manager'],
            email: alice.mailboxAddress,
            displayName: alice.name,
            iat: nowSec(),
            exp: nowSec() + 60,
            jti: `jti_${crypto.randomUUID()}`,
          },
          { alg: 'EdDSA', privateKeyPem: keypair.privateKeyPem, kid: 'k1' },
        ),
      });

      const scope: IsolationScope = {
        tenantId: alice.tenant_id,
        legalEntityId: alice.legal_entity_id,
        projectId: 'space:sp_alpha',
      };

      // Part 1: Full delivery failure (status='failed') MUST NOT permanently deadlock same (uid, seq, method) with 409!
      const retryUid = 'p12-failed-retry@company.example';
      const retryReq = {
        icalUid: retryUid,
        method: 'REQUEST' as const,
        title: '失败后重试不卡409测试',
        startIso: '2026-12-27T02:00:00.000Z',
        endIso: '2026-12-27T03:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [{ email: 'retry-guest@external.example', name: 'Retry Guest' }],
      };
      kernel.setFailRecipients({ 'retry-guest@external.example': 'Temporary 451' });

      const prev1 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: retryReq,
        })
      ).json();
      const failedConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p12-fail-attempt-1' },
        payload: { ...retryReq, sequence: prev1.sequence, previewDigest: prev1.previewDigest },
      });
      expect(failedConfirm.statusCode).toBe(200);
      expect(failedConfirm.json().status).toBe('failed');

      // Clear failure and retry preview -> confirm for SAME (uid, sequence=0, method=REQUEST)
      kernel.setFailRecipients({});
      const prev2 = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: retryReq,
        })
      ).json();
      expect(prev2.sequence).toBe(0);
      const retryConfirm = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': 'p12-retry-attempt-2' },
        payload: { ...retryReq, sequence: prev2.sequence, previewDigest: prev2.previewDigest },
      });
      expect(retryConfirm.statusCode).toBe(200);
      expect(retryConfirm.json().status).toBe('sent');

      // Part 2: Stale status_code=0 placeholder + already-sent calendar_invitations row -> self-heals & replays original 200 with ZERO duplicate emails!
      const healUid = 'p12-stale-heal@company.example';
      const healReq = {
        icalUid: healUid,
        method: 'REQUEST' as const,
        title: '过期占位自愈回放测试',
        startIso: '2026-12-27T04:00:00.000Z',
        endIso: '2026-12-27T05:00:00.000Z',
        tzid: 'Asia/Shanghai',
        attendees: [{ email: 'heal-guest@external.example', name: 'Heal Guest' }],
      };
      const prevHeal = (
        await app.inject({
          method: 'POST',
          url: '/api/v1/calendar/invitations/preview',
          headers: authHeader(),
          payload: healReq,
        })
      ).json();
      const confirmHealPayload = {
        ...healReq,
        sequence: prevHeal.sequence,
        previewDigest: prevHeal.previewDigest,
      };
      const healIdemKey = 'p12-stale-idem-sent';
      const nowIso = new Date().toISOString();

      // Seed an already-sent invitation row + a stale status_code=0 placeholder (simulating crash right before completeInternalIdempotencyKey)
      await store.createCalendarInvitationTransactional({
        invitationId: 'calinv_pre_sent_1',
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        principalId: alice.principal_id,
        organizerEmail: alice.mailboxAddress,
        organizerName: alice.name,
        icalUid: healUid,
        sequence: prevHeal.sequence,
        method: 'REQUEST',
        title: healReq.title,
        description: '',
        location: '',
        startIso: healReq.startIso,
        endIso: healReq.endIso,
        tzid: healReq.tzid,
        previewDigest: prevHeal.previewDigest,
        idempotencyKey: healIdemKey,
        status: 'sent',
        createdAt: nowIso,
        updatedAt: nowIso,
        attendees: [
          {
            invitationId: 'calinv_pre_sent_1',
            tenantId: scope.tenantId,
            legalEntityId: scope.legalEntityId,
            projectId: scope.projectId,
            attendeeEmail: 'heal-guest@external.example',
            attendeeName: 'Heal Guest',
            role: 'REQ-PARTICIPANT',
            isExternal: true,
            deliveryStatus: 'sent',
            rfcMessageId: '<pre-sent@bot.acme.example>',
            partstat: 'NEEDS-ACTION',
            replySequence: -1,
            updatedAt: nowIso,
          },
        ],
      });
      await store.claimInternalIdempotencyKey({
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        idempotencyKey: healIdemKey,
        routeKey: 'POST:/api/v1/calendar/invitations/confirm',
        requestHash: 'any-stale-hash',
      });
      await new Promise((r) => setTimeout(r, 15));

      const sentCountBeforeHeal = kernel.getSentEmails().length;
      const healedRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': healIdemKey },
        payload: confirmHealPayload,
      });
      expect(healedRes.statusCode).toBe(200);
      expect(healedRes.json().invitationId).toBe('calinv_pre_sent_1');
      expect(healedRes.json().status).toBe('sent');
      // ZERO duplicate emails sent!
      expect(kernel.getSentEmails().length).toBe(sentCountBeforeHeal);

      // Part 3: Stale status_code=0 placeholder + still-'preview' row -> returns 409 idempotency_in_progress & preserves placeholder!
      const inProgKey = 'p12-stale-idem-preview';
      await store.createCalendarInvitationTransactional({
        invitationId: 'calinv_still_preview_1',
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        principalId: alice.principal_id,
        organizerEmail: alice.mailboxAddress,
        organizerName: alice.name,
        icalUid: 'p12-still-preview@company.example',
        sequence: 0,
        method: 'REQUEST',
        title: '进行中测试',
        description: '',
        location: '',
        startIso: healReq.startIso,
        endIso: healReq.endIso,
        tzid: healReq.tzid,
        previewDigest: prevHeal.previewDigest,
        idempotencyKey: inProgKey,
        status: 'preview',
        createdAt: nowIso,
        updatedAt: nowIso,
        attendees: [],
      });
      await store.claimInternalIdempotencyKey({
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        idempotencyKey: inProgKey,
        routeKey: 'POST:/api/v1/calendar/invitations/confirm',
        requestHash: 'any-stale-hash-2',
      });
      await new Promise((r) => setTimeout(r, 15));

      const inProgRes = await app.inject({
        method: 'POST',
        url: '/api/v1/calendar/invitations/confirm',
        headers: { ...authHeader(), 'idempotency-key': inProgKey },
        payload: confirmHealPayload,
      });
      expect(inProgRes.statusCode).toBe(409);
      expect(inProgRes.json().reason).toBe('idempotency_in_progress');
      // Placeholder MUST NOT be deleted
      const placeholderStillExists = await store.getInternalIdempotencyKey(scope, inProgKey);
      expect(placeholderStillExists?.statusCode).toBe(0);
    });

    it('[P1-3 + P2-1..P2-4] streams & aborts chunked >256 KiB inbound ICS, blocks uploadUrl redirects, quotes ASCII specials, escapes fallback HTML, and rejects invalid dates / non-UTC UNTIL / multi-VEVENT', async () => {
      // P2-1: ASCII special characters in display name are properly quoted-escaped in From / To
      const mimeSpecial = buildImipMimeMessage({
        fromEmail: 'alice@bot.acme.example',
        fromDisplay: 'Smith, Alice; "Ops"',
        toEmail: 'bob@external.example',
        toDisplay: 'Doe, Bob <VP>',
        subject: 'Invite',
        bodyText: 'Hi',
        bodyHtml: '<p>Hi</p>',
        method: 'REQUEST',
        icsContent: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n',
        rfc822MessageId: '<p21@bot.acme.example>',
      }).toString('utf8');
      expect(mimeSpecial).toContain('From: "Smith, Alice; \\"Ops\\"" <alice@bot.acme.example>');
      expect(mimeSpecial).toContain('To: "Doe, Bob <VP>" <bob@external.example>');

      // P2-3: Real Gregorian date check on RECURRENCE-ID & UTC-only UNTIL & top-level METHOD & reject multiple VEVENTs
      expect(() => validateRecurrenceId('20260230T100000Z')).toThrow(IcsValidationError);
      expect(() => validateRecurrenceId('2026-02-30T10:00:00Z')).toThrow(IcsValidationError);
      expect(validateRecurrenceId('20260228T100000Z')).toBe('20260228T100000Z');
      expect(() => validateRrule('FREQ=DAILY;UNTIL=20270101T120000')).toThrow(IcsValidationError);
      expect(() => validateRrule('FREQ=DAILY;UNTIL=20260230')).toThrow(IcsValidationError);
      expect(validateRrule('FREQ=DAILY;UNTIL=20270101T120000Z')).toBe(
        'FREQ=DAILY;UNTIL=20270101T120000Z',
      );

      // Multiple VEVENTs -> fail-closed multiple_vevents
      const multiVeventIcs = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'METHOD:REPLY',
        'BEGIN:VEVENT',
        'UID:u1@company.example',
        'ATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x.com',
        'END:VEVENT',
        'BEGIN:VEVENT',
        'UID:u2@company.example',
        'ATTENDEE;PARTSTAT=DECLINED:mailto:a@x.com',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');
      expect(parseInboundIcsReply(multiVeventIcs)).toEqual({
        ok: false,
        reason: 'multiple_vevents',
      });

      // Nested METHOD:REPLY inside VTIMEZONE (without top-level METHOD:REPLY) -> rejected!
      const nestedMethodIcs = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'BEGIN:VTIMEZONE',
        'TZID:Asia/Shanghai',
        'METHOD:REPLY',
        'END:VTIMEZONE',
        'BEGIN:VEVENT',
        'UID:u1@company.example',
        'ATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x.com',
        'END:VEVENT',
        'END:VCALENDAR',
      ].join('\r\n');
      expect(parseInboundIcsReply(nestedMethodIcs)).toEqual({
        ok: false,
        reason: 'not_reply_method',
      });

      // P1-3 + P2-4: Live mock Stalwart server testing chunked >256 KiB streaming abort, uploadUrl 302 redirect fail-closed, and submitEmail HTML escaping
      let uploadMode: 'redirect' | 'capture' = 'redirect';
      let capturedUploadMime = '';

      const mockStalwart = http.createServer((req, res) => {
        const url = req.url ?? '';
        if (url === '/.well-known/jmap') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              apiUrl: '/jmap',
              uploadUrl: '/jmap/upload/{accountId}',
              downloadUrl: '/jmap/download/{accountId}/{blobId}/{name}?type={type}',
              primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_1' },
            }),
          );
          return;
        }
        if (url.startsWith('/jmap/upload/')) {
          if (uploadMode === 'redirect') {
            res.writeHead(302, { Location: 'http://evil.example/steal' });
            res.end();
            return;
          }
          const chunks: Buffer[] = [];
          req.on('data', (c) => chunks.push(Buffer.from(c)));
          req.on('end', () => {
            capturedUploadMime = Buffer.concat(chunks).toString('utf8');
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ blobId: 'blob_p24' }));
          });
          return;
        }
        if (url.startsWith('/jmap/download/acc_1/blob_chunked_huge/')) {
          // Chunked transfer WITHOUT Content-Length exceeding 256 KiB
          res.writeHead(200, { 'Content-Type': 'text/calendar' });
          const chunk = Buffer.alloc(64 * 1024, 'A');
          let sentChunks = 0;
          const pushNext = () => {
            if (res.destroyed || sentChunks >= 6) {
              if (!res.destroyed) res.end();
              return;
            }
            sentChunks += 1;
            res.write(chunk);
            setImmediate(pushNext);
          };
          pushNext();
          return;
        }
        if (url === '/jmap') {
          let body = '';
          req.on('data', (c) => (body += c));
          req.on('end', () => {
            const payload = JSON.parse(body) as {
              methodCalls: Array<[string, Record<string, unknown>, string]>;
            };
            const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
            for (const [name, _args, callId] of payload.methodCalls) {
              if (name === 'Mailbox/get') {
                methodResponses.push([
                  'Mailbox/get',
                  {
                    list: [
                      { id: 'mb_inbox', role: 'inbox' },
                      { id: 'mb_drafts', role: 'drafts' },
                      { id: 'mb_sent', role: 'sent' },
                    ],
                  },
                  callId,
                ]);
              } else if (name === 'Identity/get') {
                methodResponses.push([
                  'Identity/get',
                  { list: [{ id: 'id_1', email: 'alice@bot.acme.example' }] },
                  callId,
                ]);
              } else if (name === 'Email/import') {
                methodResponses.push([
                  'Email/import',
                  { created: { imp_act_p24: { id: 'em_p24' } } },
                  callId,
                ]);
              } else if (name === 'EmailSubmission/set') {
                methodResponses.push([
                  'EmailSubmission/set',
                  { created: { sub_act_p24: { id: 'sub_p24' } } },
                  callId,
                ]);
              } else if (name === 'Email/query') {
                methodResponses.push(['Email/query', { ids: ['em_chunked'] }, callId]);
              } else if (name === 'Email/get') {
                methodResponses.push([
                  'Email/get',
                  {
                    list: [
                      {
                        id: 'em_chunked',
                        messageId: ['chunked-huge@external.example'],
                        from: [{ email: 'guest@external.example' }],
                        to: [{ email: 'alice@bot.acme.example' }],
                        subject: 'Chunked Huge ICS',
                        receivedAt: '2026-12-24T11:00:00.000Z',
                        textBody: [],
                        bodyValues: {},
                        bodyStructure: {
                          type: 'text/calendar',
                          partId: 'p1',
                          blobId: 'blob_chunked_huge',
                          name: 'huge.ics',
                          // Deliberately omit `size` so streaming cap must catch it!
                        },
                        attachments: [],
                        headers: [{ name: 'From', value: 'guest@external.example' }],
                      },
                    ],
                  },
                  callId,
                ]);
              }
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ methodResponses }));
          });
          return;
        }
        res.writeHead(404);
        res.end();
      });

      await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
      closers.push(() => new Promise<void>((resolve) => mockStalwart.close(() => resolve())));
      const { port } = mockStalwart.address() as { port: number };

      const adapter = new StalwartKernelAdapter({
        baseUrl: `http://127.0.0.1:${port}`,
        serviceAuthHeader: 'Basic alice',
        adminAuthHeader: 'Basic admin',
        trustedAuthservId: 'mx1.bot.acme.example',
      });

      // P1-3: uploadUrl 302 redirect MUST fail-closed (redirect: 'error')
      const redirRes = await adapter.submitCalendarInvitationEmail({
        actionId: 'act_redir',
        mailboxAddress: 'alice@bot.acme.example',
        fromDisplay: 'Alice',
        to: 'guest@external.example',
        subject: 'Test',
        bodyText: 'Test',
        bodyHtml: '<p>Test</p>',
        calendarPart: { method: 'REQUEST', icsContent: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n' },
        rfc822MessageId: '<redir@bot.acme.example>',
      });
      expect(redirRes.outcome).toBe('rejected');

      // P1-3: Chunked >256 KiB inbound ICS without Content-Length is aborted mid-stream & skipped
      const inbound = await adapter.listInboundMessages('alice@bot.acme.example');
      expect(inbound).toHaveLength(1);
      expect(inbound[0]!.calendarParts).toBeUndefined();

      // P2-4: submitEmail delegating calendarPart HTML-escapes bodyText before wrapping in <pre>
      uploadMode = 'capture';
      const p24Res = await adapter.submitEmail({
        actionId: 'act_p24',
        mailboxAddress: 'alice@bot.acme.example',
        fromDisplay: 'Alice',
        to: 'guest@external.example',
        subject: 'XSS Guard',
        bodyText: '<script>alert("xss")</script>',
        attachments: [],
        calendarPart: { method: 'REQUEST', icsContent: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n' },
        rfc822MessageId: '<p24@bot.acme.example>',
      });
      expect(p24Res.outcome).toBe('accepted');
      // Decode the text/html base64 part from capturedUploadMime and verify escaped HTML
      const htmlPartMatch = capturedUploadMime.match(
        /Content-Type: text\/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n([A-Za-z0-9+/=\r\n]+)\r\n\r\n--/,
      );
      expect(htmlPartMatch).not.toBeNull();
      const decodedHtml = Buffer.from(htmlPartMatch![1]!.replace(/\r\n/g, ''), 'base64').toString(
        'utf8',
      );
      expect(decodedHtml).toBe('<pre>&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</pre>');
    });
  });
});
