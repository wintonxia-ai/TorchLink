import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { render, waitFor } from '@testing-library/react';
import {
  CalendarInvitationConfirmRequestSchema,
  CalendarInvitationPreviewRequestSchema,
  CalendarInvitationRecordSchema,
  type TorchlingHostActionRequest,
  type TorchlingHostActionType,
  type TorchlingHostCapabilities,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { TorchlingMount } from '../../torchling-mount/src/index';

describe('V2.16 @torchlink/torchling-mount 2.7.0 & SDK Batch ICS Invitation Contracts', () => {
  const samplePreviewReq = {
    method: 'REQUEST' as const,
    title: 'Q1 联合项目启动会',
    description: '确认里程碑与责任矩阵',
    location: '线上会议室',
    startIso: '2026-12-26T02:00:00.000Z',
    endIso: '2026-12-26T03:00:00.000Z',
    tzid: 'Asia/Shanghai',
    attendees: [
      { email: 'sales@starlight.example', name: '恒星能源', role: 'REQ-PARTICIPANT' as const },
      { email: 'procurement@bot.acme.example', name: '张伟', role: 'REQ-PARTICIPANT' as const },
    ],
  };

  it('validates @torchlink/torchling-mount 2.7.0 version, V2.16 Zod schemas and TorchlingHostCapabilities/ActionType backward compatibility', () => {
    const pkgJson = JSON.parse(
      fs.readFileSync(
        path.resolve(process.cwd(), 'packages/torchling-mount/package.json'),
        'utf8',
      ),
    ) as { version: string };
    expect(pkgJson.version).toBe('2.7.0');

    const parsedPreview = CalendarInvitationPreviewRequestSchema.parse(samplePreviewReq);
    expect(parsedPreview.attendees).toHaveLength(2);

    const parsedConfirm = CalendarInvitationConfirmRequestSchema.parse({
      ...samplePreviewReq,
      icalUid: 'uid-sdk-1@company.example',
      sequence: 0,
      previewDigest: 'f'.repeat(64),
    });
    expect(parsedConfirm.previewDigest).toHaveLength(64);

    const caps: TorchlingHostCapabilities = {
      protocolVersion: 1,
      toTask: true,
      toSchedule: true,
      calendarInvite: true,
    };
    const actionType: TorchlingHostActionType = 'mail.inviteStatus';
    expect(caps.calendarInvite).toBe(true);
    expect(actionType).toBe('mail.inviteStatus');
  });

  it('HttpDataAdapter sends Idempotency-Key header on confirmCalendarInvitation and handles preview/get/404 cleanly', async () => {
    const calls: Array<{ url: string; method: string; headers: Record<string, string> }> = [];
    const nowIso = '2026-12-24T08:00:00.000Z';
    const digest = 'b'.repeat(64);
    const mockRecord = CalendarInvitationRecordSchema.parse({
      invitationId: 'calinv_http_1',
      deliveryId: 'calinv_http_1',
      icalUid: 'uid-http-1@company.example',
      sequence: 0,
      method: 'REQUEST',
      status: 'sent',
      title: samplePreviewReq.title,
      description: samplePreviewReq.description,
      location: samplePreviewReq.location,
      startIso: samplePreviewReq.startIso,
      endIso: samplePreviewReq.endIso,
      tzid: samplePreviewReq.tzid,
      rrule: null,
      recurrenceId: null,
      organizerEmail: 'procurement@bot.acme.example',
      organizerName: '张伟',
      previewDigest: digest,
      approvalRef: null,
      createdAt: nowIso,
      updatedAt: nowIso,
      attendees: [
        {
          email: 'sales@starlight.example',
          name: '恒星能源',
          role: 'REQ-PARTICIPANT',
          isExternal: true,
          deliveryStatus: 'sent',
          deliveryError: null,
          rfcMessageId: '<tl-ics-1@bot.acme.example>',
          partstat: 'ACCEPTED',
          replySequence: 0,
          replyComment: 'OK',
          repliedAt: nowIso,
          replyMessageId: '<r1@starlight.example>',
          updatedAt: nowIso,
        },
      ],
    });

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = (init?.headers ?? {}) as Record<string, string>;
      calls.push({ url, method, headers });

      if (url.endsWith('/calendar/invitations/preview')) {
        return new Response(
          JSON.stringify({
            icalUid: 'uid-http-1@company.example',
            sequence: 0,
            method: 'REQUEST',
            title: samplePreviewReq.title,
            description: samplePreviewReq.description,
            location: samplePreviewReq.location,
            startIso: samplePreviewReq.startIso,
            endIso: samplePreviewReq.endIso,
            tzid: samplePreviewReq.tzid,
            rrule: null,
            recurrenceId: null,
            organizerEmail: 'procurement@bot.acme.example',
            organizerName: '张伟',
            attendeeVisibility: 'isolated',
            approvalRef: null,
            attendees: [
              {
                email: 'sales@starlight.example',
                name: '恒星能源',
                role: 'REQ-PARTICIPANT',
                isExternal: true,
              },
            ],
            internalAttendeeCount: 0,
            externalAttendeeCount: 1,
            previewSummary: '预览摘要',
            icsPreview: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n',
            previewDigest: digest,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (url.endsWith('/calendar/invitations/confirm')) {
        return new Response(JSON.stringify(mockRecord), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.includes('/calendar/invitations/calinv_http_1')) {
        return new Response(JSON.stringify(mockRecord), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ code: '404_NOT_FOUND', message: 'Not Found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({
      baseUrl: '/api/v1/torchlink',
      fetchImpl: mockFetch,
    });

    const preview = await adapter.previewCalendarInvitation(samplePreviewReq);
    expect(preview.previewDigest).toBe(digest);

    const confirmed = await adapter.confirmCalendarInvitation(
      {
        ...samplePreviewReq,
        icalUid: preview.icalUid,
        sequence: preview.sequence,
        previewDigest: preview.previewDigest,
      },
      { idempotencyKey: 'idem-sdk-key-001' },
    );
    expect(confirmed.invitationId).toBe('calinv_http_1');
    const confirmCall = calls.find((c) => c.url.endsWith('/calendar/invitations/confirm'));
    expect(confirmCall?.headers['Idempotency-Key']).toBe('idem-sdk-key-001');

    const fetched = await adapter.getCalendarInvitation('calinv_http_1', { syncReplies: true });
    expect(fetched?.attendees[0]?.partstat).toBe('ACCEPTED');
    expect(calls.some((c) => c.url.endsWith('/calendar/invitations/calinv_http_1?syncReplies=1'))).toBe(
      true,
    );

    const notFound = await adapter.getCalendarInvitation('calinv_missing');
    expect(notFound).toBeNull();
  });

  it('MockDataAdapter supports preview -> confirm (with idempotent replay & digest check) -> getCalendarInvitation', async () => {
    const mock = new MockDataAdapter('normal_daily');
    const preview = await mock.previewCalendarInvitation(samplePreviewReq);
    expect(preview.previewDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(preview.attendees).toHaveLength(2);

    await expect(
      mock.confirmCalendarInvitation(
        {
          ...samplePreviewReq,
          icalUid: preview.icalUid,
          sequence: preview.sequence,
          previewDigest: '0'.repeat(64),
        },
        { idempotencyKey: 'mock-idem-bad' },
      ),
    ).rejects.toThrow('preview_digest_mismatch');

    const confirmed = await mock.confirmCalendarInvitation(
      {
        ...samplePreviewReq,
        icalUid: preview.icalUid,
        sequence: preview.sequence,
        previewDigest: preview.previewDigest,
      },
      { idempotencyKey: 'mock-idem-ok' },
    );
    const replayed = await mock.confirmCalendarInvitation(
      {
        ...samplePreviewReq,
        icalUid: preview.icalUid,
        sequence: preview.sequence,
        previewDigest: preview.previewDigest,
      },
      { idempotencyKey: 'mock-idem-ok' },
    );
    expect(replayed.invitationId).toBe(confirmed.invitationId);

    const loaded = await mock.getCalendarInvitation(confirmed.invitationId);
    expect(loaded?.invitationId).toBe(confirmed.invitationId);
  });

  it('TorchlingMount advertises mail.inviteStatus in mail.ready when hostCapabilities.calendarInvite is enabled', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const actions: TorchlingHostActionRequest[] = [];

    render(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        hostCapabilities={{ protocolVersion: 1, calendarInvite: true }}
        onHostAction={(req) => {
          actions.push(req);
        }}
      />,
    );

    await waitFor(() => {
      expect(actions.some((a) => a.type === 'mail.ready')).toBe(true);
    });
    const readyEvent = actions.find((a) => a.type === 'mail.ready');
    const supported = (readyEvent?.payload?.actions as string[]) ?? [];
    expect(supported).toContain('mail.inviteStatus');
  });
});
