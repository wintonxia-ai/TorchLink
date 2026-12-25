// @vitest-environment node
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { PrivateFreeBusyBlockSchema } from '@torchlink/core-sdk';
import { parseAndStripCalDavIcsResponse } from '../src/kernel/private-calendar-sanitizer';
import {
  anchorUrlOriginToBase,
  escapeIcalText,
  normalizeRfc822MessageId,
  parseStalwartManagementResponse,
  StalwartKernelAdapter,
} from '../src/kernel/stalwart-kernel-adapter';

describe('StalwartKernelAdapter Protocol Hardening & RFC 5545 Sanitizer', () => {
  const servers: http.Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) {
        await new Promise<void>((resolve) => s.close(() => resolve()));
      }
    }
  });

  it('uploads approved attachments via JMAP Blob Upload, fails closed when upload capability/bytes are missing, escapes CRLF iCal injection, strips METHOD on CalDAV PUT, and filters hasMessageInSent by inMailbox', async () => {
    const observedCalls: Array<{ method: string; url: string; body: string }> = [];
    let exposeUploadUrl = true;
    let simulateNotCreated = false;

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      observedCalls.push({ method, url, body: bodyStr });

      const addr = mockStalwart.address() as { port: number };

      if (url === '/.well-known/jmap') {
        const mbx = String(req.headers['x-torchlink-mailbox'] ?? 'default');
        const acctId = mbx.includes('other') ? 'acct_other' : 'acct_1';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${addr.port}/jmap/`,
            ...(exposeUploadUrl
              ? { uploadUrl: `http://127.0.0.1:${addr.port}/upload/{accountId}/` }
              : {}),
            primaryAccounts: { 'urn:ietf:params:jmap:mail': acctId },
          }),
        );
        return;
      }

      if (url.startsWith('/upload/') && method === 'POST') {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blobId: 'blob_pdf_991', size: chunks.reduce((s, b) => s + b.length, 0) }));
        return;
      }

      if (url === '/jmap/' && method === 'POST') {
        const payload = JSON.parse(bodyStr) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [mName, args, callId] of payload.methodCalls) {
          if (mName === 'Mailbox/get') {
            methodResponses.push([
              'Mailbox/get',
              {
                list: [
                  { id: 'mb_inbox', role: 'inbox' },
                  { id: 'mb_sent', role: 'sent' },
                  { id: 'mb_drafts', role: 'drafts' },
                  { id: 'mb_junk', role: 'junk' },
                ],
              },
              callId,
            ]);
          } else if (mName === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              { list: [{ id: 'ident_rfq_01', email: 'rfq-01@bot.acme.example' }] },
              callId,
            ]);
          } else if (mName === 'Email/set') {
            if (simulateNotCreated) {
              methodResponses.push([
                'Email/set',
                { notCreated: { draft_act_rej: { type: 'invalidProperties' } } },
                callId,
              ]);
            } else {
              methodResponses.push([
                'Email/set',
                { created: { draft_act_att: { id: 'em_att_1' } } },
                callId,
              ]);
            }
          } else if (mName === 'EmailSubmission/set') {
            if (simulateNotCreated) {
              methodResponses.push([
                'EmailSubmission/set',
                { notCreated: { sub_act_rej: { type: 'forbiddenFrom' } } },
                callId,
              ]);
            } else {
              methodResponses.push([
                'EmailSubmission/set',
                { created: { sub_act_att: { id: 'sub_att_01' } } },
                callId,
              ]);
            }
          } else if (mName === 'Email/query') {
            const filter = args.filter as Record<string, unknown> | undefined;
            const headerFilter = filter?.header as [string, string] | undefined;
            if (filter?.inMailbox === 'mb_sent') {
              // Live Stalwart v0.13.3 behavior: angle-bracketed `<...>` returns `[]`; only bare `id@domain` matches!
              const ids =
                headerFilter?.[1] === 'tl-act-act_att@bot.acme.example'
                  ? ['em_sent_found']
                  : [];
              methodResponses.push(['Email/query', { ids }, callId]);
            } else if (filter?.inMailbox === 'mb_drafts' || filter?.inMailbox === 'mb_inbox') {
              methodResponses.push(['Email/query', { ids: ['em_in_01'] }, callId]);
            } else {
              methodResponses.push(['Email/query', { ids: [] }, callId]);
            }
          } else if (mName === 'Email/get') {
            const ref = args['#ids'] as { resultOf?: string } | undefined;
            if (ref?.resultOf === 'qSent') {
              const qSentResp = methodResponses.find((r) => r[2] === 'qSent');
              const qSentIds = (qSentResp?.[1]?.ids as string[]) ?? [];
              const list = qSentIds.includes('em_sent_found')
                ? [{ id: 'em_sent_found', messageId: ['tl-act-act_att@bot.acme.example'] }]
                : [];
              methodResponses.push(['Email/get', { list }, callId]);
            } else {
              methodResponses.push([
                'Email/get',
                {
                  list: [
                    {
                      id: 'em_in_01',
                      messageId: ['in-01@starlight.example'],
                      from: [{ name: '恒星销售', email: 'sales@starlight.example' }],
                      to: [{ email: 'rfq-01@bot.acme.example' }],
                      subject: 'JMAP 真实入站拉取测试',
                      receivedAt: '2026-12-17T09:00:00Z',
                      textBody: [{ partId: 'p1' }],
                      bodyValues: { p1: { value: '入站正文内容' } },
                      headers: [
                        {
                          name: 'Authentication-Results',
                          value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
                        },
                      ],
                      attachments: [],
                    },
                  ],
                },
                callId,
              ]);
            }
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ methodResponses }));
        return;
      }

      if (url.startsWith('/dav/cal/work/') && method === 'PUT') {
        res.writeHead(201);
        res.end();
        return;
      }

      if (url === '/api/principal/tl-agt-01/app-passwords' && method === 'DELETE') {
        res.writeHead(200);
        res.end('{"ok":true}');
        return;
      }
      if (url === '/api/oauth/grants/tl-agt-01' && method === 'DELETE') {
        res.writeHead(200);
        res.end('{"ok":true}');
        return;
      }
      if (url === '/api/v1/connections/kick' && method === 'POST') {
        res.writeHead(404);
        res.end('{"error":"not_supported_on_single_node_ce"}');
        return;
      }
      if (url.startsWith('/api/principal/tl-agt-01/')) {
        res.writeHead(200);
        res.end('{"ok":true}');
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.bot.acme.example',
    });

    const sampleAtt = {
      id: 'att_pdf_1',
      name: '技术规格书.pdf',
      sizeLabel: '12 KB',
      sha256: 'abc123',
      contentType: 'application/pdf',
    };

    // 1. Attachments with blob bytes -> uploaded via JMAP Blob Upload + attached in Email/set + identityId included
    const withAttRes = await adapter.submitEmail({
      actionId: 'act_att',
      mailboxAddress: 'rfq-01@bot.acme.example',
      fromDisplay: '询价助手',
      to: 'sales@starlight.example',
      subject: '带附件原子发信',
      bodyText: '请查收 PDF',
      attachments: [sampleAtt],
      attachmentBlobs: { att_pdf_1: Buffer.from('%PDF-1.4 sample') },
      rfc822MessageId: '<tl-act-act_att@bot.acme.example>',
    });
    expect(withAttRes.outcome).toBe('accepted');
    const uploadCall = observedCalls.find((c) => c.url === '/upload/acct_1/');
    expect(uploadCall).toBeDefined();
    const submitCall = observedCalls.find(
      (c) => c.url === '/jmap/' && c.body.includes('EmailSubmission/set'),
    );
    expect(submitCall?.body).toContain('"blobId":"blob_pdf_991"');
    expect(submitCall?.body).toContain('"identityId":"ident_rfq_01"');

    // 2. Attachments WITHOUT blob bytes -> FAIL-CLOSED 'rejected' (NEVER silently drop & return accepted!)
    const missingBlobRes = await adapter.submitEmail({
      actionId: 'act_missing_blob',
      mailboxAddress: 'rfq-01@bot.acme.example',
      fromDisplay: '询价助手',
      to: 'sales@starlight.example',
      subject: '缺少二进制附件测试',
      bodyText: '正文',
      attachments: [sampleAtt],
      rfc822MessageId: '<tl-act-missing@bot.acme.example>',
    });
    expect(missingBlobRes.outcome).toBe('rejected');
    expect(missingBlobRes.detail).toContain('fail-closed');

    // 3. Attachments when JMAP Session has NO uploadUrl -> FAIL-CLOSED 'rejected'
    exposeUploadUrl = false;
    const noUploadAdapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.bot.acme.example',
    });
    const noUploadRes = await noUploadAdapter.submitEmail({
      actionId: 'act_no_upload',
      mailboxAddress: 'rfq-02@bot.acme.example',
      fromDisplay: '询价助手',
      to: 'sales@starlight.example',
      subject: '无 uploadUrl 测试',
      bodyText: '正文',
      attachments: [sampleAtt],
      attachmentBlobs: { att_pdf_1: Buffer.from('%PDF-1.4 sample') },
      rfc822MessageId: '<tl-act-noupload@bot.acme.example>',
    });
    expect(noUploadRes.outcome).toBe('rejected');
    expect(noUploadRes.detail).toContain('uploadUrl');
    exposeUploadUrl = true;

    // 4. Explicit JMAP notCreated -> 'rejected' (distinct from in_flight_unknown)
    simulateNotCreated = true;
    const rejRes = await adapter.submitEmail({
      actionId: 'act_rej',
      mailboxAddress: 'rfq-01@bot.acme.example',
      fromDisplay: '询价助手',
      to: 'sales@starlight.example',
      subject: 'JMAP 明确拒收测试',
      bodyText: '正文',
      attachments: [],
      rfc822MessageId: '<tl-act-rej@bot.acme.example>',
    });
    expect(rejRes.outcome).toBe('rejected');
    simulateNotCreated = false;

    // 5. hasMessageInSent strictly scopes Email/query with inMailbox: sentId
    const foundInSent = await adapter.hasMessageInSent(
      'rfq-01@bot.acme.example',
      '<tl-act-act_att@bot.acme.example>',
    );
    expect(foundInSent).toBe(true);
    const sentQueryCall = observedCalls.find(
      (c) => c.url === '/jmap/' && c.body.includes('"inMailbox":"mb_sent"'),
    );
    expect(sentQueryCall).toBeDefined();

    // Negative Sent-folder isolation: Message-ID existing ONLY in Drafts/INBOX (NOT Sent) MUST return false
    const draftOnlyInSent = await adapter.hasMessageInSent(
      'rfq-01@bot.acme.example',
      '<in-01@starlight.example>',
    );
    expect(draftOnlyInSent).toBe(false);

    // 6. listInboundMessages pulls real JMAP inbound mail
    const inbound = await adapter.listInboundMessages('rfq-01@bot.acme.example');
    expect(inbound).toHaveLength(1);
    expect(inbound[0].subject).toBe('JMAP 真实入站拉取测试');

    // 7. CalDAV PUT escapes CRLF/ATTENDEE injection, includes DTSTAMP, and omits METHOD (while imipIcs has METHOD)
    const maliciousTitle = '技术评审\r\nATTENDEE:mailto:competitor@evil.example;CN=Injected';
    expect(escapeIcalText(maliciousTitle)).not.toContain('\r');
    expect(escapeIcalText(maliciousTitle)).not.toContain('\n');

    const calRes = await adapter.putCalendarEventAndImip({
      icalUid: 'uid-cal-01@bot.acme.example',
      title: maliciousTitle,
      date: '2026-12-23',
      startTime: '14:00',
      endTime: '15:00',
      timezone: 'GMT+8',
      attendeeEmail: 'sales@starlight.example',
      method: 'REQUEST',
    });
    expect(calRes.synced).toBe(true);
    expect(calRes.caldavIcs).toContain('DTSTAMP:');
    expect(calRes.caldavIcs).not.toMatch(/^METHOD:/m);
    expect(calRes.imipIcs).toMatch(/^METHOD:REQUEST$/m);
    // Ensure ONLY 1 ATTENDEE line exists (injected competitor ATTENDEE line is impossible!)
    const attendeeLines = (calRes.caldavIcs ?? '')
      .split('\r\n')
      .filter((l) => l.startsWith('ATTENDEE'));
    expect(attendeeLines).toHaveLength(1);
    expect(attendeeLines[0]).toContain('sales@starlight.example');
  });

  it('parses RFC 5545 parameterized FREEBUSY, date-time/duration, VALUE=DATE all-day, LF unfolding, and non-GMT+8 TZID while stripping parameterized sensitive properties', () => {
    // 1. Parameterized FREEBUSY with duration + LF folding
    const fbIcs = [
      'BEGIN:VCALENDAR',
      'BEGIN:VFREEBUSY',
      'FREEBUSY;X-VENDOR=1;FBTYPE=BUSY-TENTATIVE:20261223T060000Z/PT1H30M,',
      ' 20261224T010000Z/PT45M',
      'END:VFREEBUSY',
      'END:VCALENDAR',
    ].join('\n');

    const fbBlocks = parseAndStripCalDavIcsResponse(fbIcs);
    expect(fbBlocks).toHaveLength(2);
    expect(fbBlocks[0]).toMatchObject({
      date: '2026-12-23',
      startTime: '14:00',
      endTime: '15:30',
      busyStatus: 'TENTATIVE',
      source: 'freebusy_only',
    });
    expect(fbBlocks[1]).toMatchObject({
      date: '2026-12-24',
      startTime: '09:00',
      endTime: '09:45',
      busyStatus: 'TENTATIVE',
    });

    // 2. Fallback VEVENT with VALUE=DATE all-day + non-GMT+8 TZID (America/New_York EST UTC-5) + parameterized SUMMARY/ATTENDEE
    const veventIcs = [
      'BEGIN:VCALENDAR',
      'BEGIN:VEVENT',
      'DTSTART;VALUE=DATE:20261225',
      'DTEND;VALUE=DATE:20261226',
      'SUMMARY;LANGUAGE=zh-CN:私人医院手术预约（严禁泄露）',
      'LOCATION;ALTREP="http://priv":协和医院',
      'ATTENDEE;CN="张医生":mailto:doc@hospital.example',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'DTSTART;TZID=America/New_York:20261223T210000',
      'DURATION:PT1H',
      'DESCRIPTION;LANGUAGE=en:Private family call',
      'END:VEVENT',
      'END:VCALENDAR',
    ].join('\n');

    const stripped = parseAndStripCalDavIcsResponse(veventIcs);
    expect(stripped).toHaveLength(2);
    expect(stripped[0]).toMatchObject({
      date: '2026-12-25',
      startTime: '00:00',
      endTime: '23:59',
      source: 'stripped_on_ingest',
    });
    // 2026-12-23 21:00 EST (UTC-5) == 2026-12-24 02:00 UTC == 2026-12-24 10:00 GMT+8
    expect(stripped[1]).toMatchObject({
      date: '2026-12-24',
      startTime: '10:00',
      endTime: '11:00',
      source: 'stripped_on_ingest',
    });
    for (const blk of stripped) {
      expect(() => PrivateFreeBusyBlockSchema.parse(blk)).not.toThrow();
    }
    const serialized = JSON.stringify(stripped);
    expect(serialized).not.toContain('手术');
    expect(serialized).not.toContain('协和');
    expect(serialized).not.toContain('family');
    expect(serialized).not.toContain('hospital.example');
  });

  it('[Stalwart v0.13.3 P0-A + P0-B] never sends DELETE /api/principal/..., revokes via PATCH secrets=[], verifies GET principal survival, and fails on HTTP 200 {"error":...}', async () => {
    // Direct unit checks on parseStalwartManagementResponse
    const err200NotFound = await parseStalwartManagementResponse(
      new Response(JSON.stringify({ error: 'notFound', item: 'ghost' }), { status: 200 }),
    );
    expect(err200NotFound.ok).toBe(false);
    expect(err200NotFound.errorCode).toBe('notFound');

    const err200Unsupported = await parseStalwartManagementResponse(
      new Response(JSON.stringify({ error: 'unsupported' }), { status: 200 }),
    );
    expect(err200Unsupported.ok).toBe(false);
    expect(err200Unsupported.errorCode).toBe('unsupported');

    const ok200NullData = await parseStalwartManagementResponse(
      new Response(JSON.stringify({ data: null }), { status: 200 }),
    );
    expect(ok200NullData.ok).toBe(true);
    expect(ok200NullData.errorCode).toBeNull();

    const observedMgmtCalls: Array<{ method: string; url: string; body: string }> = [];
    const principals = new Map<string, { name: string; secrets: string[] }>([
      ['tl-agt-01', { name: 'tl-agt-01', secrets: ['hashed-secret-1'] }],
    ]);

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      observedMgmtCalls.push({ method, url, body: bodyStr });

      // Simulate Stalwart v0.13.3 behavior: ANY DELETE /api/principal/{id}... deletes the principal!
      if (url.startsWith('/api/principal/') && method === 'DELETE') {
        const acct = decodeURIComponent(url.split('/')[3] ?? '');
        principals.delete(acct);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: null }));
        return;
      }

      if (url.startsWith('/api/principal/') && method === 'PATCH') {
        const acct = decodeURIComponent(url.slice('/api/principal/'.length));
        const existing = principals.get(acct);
        if (!existing) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'notFound', item: acct }));
          return;
        }
        const ops = JSON.parse(bodyStr) as Array<{ action: string; field: string; value: unknown }>;
        for (const op of ops) {
          if (op.action === 'set' && op.field === 'secrets' && Array.isArray(op.value)) {
            existing.secrets = op.value as string[];
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: null }));
        return;
      }

      if (url.startsWith('/api/principal/') && method === 'GET') {
        const acct = decodeURIComponent(url.slice('/api/principal/'.length));
        const existing = principals.get(acct);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (!existing) {
          res.end(JSON.stringify({ error: 'notFound', item: acct }));
        } else {
          res.end(JSON.stringify({ data: existing }));
        }
        return;
      }

      if (url === '/api/principal' && method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unsupported' }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.bot.acme.example',
    });

    // 1. Existing principal: PATCH clears secrets, ZERO DELETE calls, principal survives GET check
    const receipts = await adapter.revokeBotCredentialsParallel({
      botId: 'b1',
      stalwartAccountId: 'tl-agt-01',
      mailboxAddress: 'rfq-01@bot.acme.example',
      authorizationEndedAt: '2026-12-17T12:00:00Z',
      internalBlockedAt: '2026-12-17T12:00:00Z',
    });

    // Strictly ZERO DELETE calls to /api/principal/...
    expect(observedMgmtCalls.some((c) => c.method === 'DELETE')).toBe(false);

    const patchCall = observedMgmtCalls.find(
      (c) => c.method === 'PATCH' && c.url === '/api/principal/tl-agt-01',
    );
    expect(patchCall).toBeDefined();
    expect(JSON.parse(patchCall!.body)).toEqual([{ action: 'set', field: 'secrets', value: [] }]);

    const getCall = observedMgmtCalls.find(
      (c) => c.method === 'GET' && c.url === '/api/principal/tl-agt-01',
    );
    expect(getCall).toBeDefined();
    // GET check runs after PATCH so survival is genuinely verified post-revocation
    expect(observedMgmtCalls.indexOf(getCall!)).toBeGreaterThan(
      observedMgmtCalls.indexOf(patchCall!),
    );
    expect(principals.get('tl-agt-01')?.secrets).toEqual([]);

    const byType = Object.fromEntries(receipts.map((r) => [r.channelType, r]));
    expect(byType.app_password.state).toBe('revoked_confirmed');
    expect(byType.app_password.confirmedByKernel).toBe(true);
    expect(byType.mailbox_human_usability.state).toBe('revoked_confirmed');
    expect(byType.mailbox_human_usability.confirmedByKernel).toBe(true);

    // Unsupported CE sub-channels MUST remain honest pending_verification (never fake revoked_confirmed)
    for (const ch of [
      'oauth_token_consent',
      'active_session',
      'forwarding_filter_rule',
      'caldav_token',
    ] as const) {
      expect(byType[ch].state).toBe('pending_verification');
      expect(byType[ch].confirmedByKernel).toBe(false);
    }

    // 2. HTTP 200 {"error":"notFound"} MUST be treated as failure on BOTH app_password and mailbox_human_usability
    const missingReceipts = await adapter.revokeBotCredentialsParallel({
      botId: 'b_missing',
      stalwartAccountId: 'nonexistent-acct',
      mailboxAddress: 'missing@bot.acme.example',
      authorizationEndedAt: '2026-12-17T12:00:00Z',
      internalBlockedAt: '2026-12-17T12:00:00Z',
    });
    const missingByType = Object.fromEntries(missingReceipts.map((r) => [r.channelType, r]));
    expect(missingByType.app_password.state).toBe('pending_verification');
    expect(missingByType.app_password.confirmedByKernel).toBe(false);
    expect(missingByType.app_password.detail).toContain('notFound');
    expect(missingByType.mailbox_human_usability.state).toBe('pending_verification');
    expect(missingByType.mailbox_human_usability.confirmedByKernel).toBe(false);
    expect(missingByType.mailbox_human_usability.detail).toContain('notFound');

    // 3. provisionBotAccount MUST fail on HTTP 200 {"error":"unsupported"}
    await expect(
      adapter.provisionBotAccount({
        botId: 'b_new',
        internalAgentId: 'tl-agt-new',
        legalEntityId: 'le_1',
        mailboxAddress: 'new@bot.acme.example',
      }),
    ).rejects.toThrow(/unsupported/);
  });

  it('[Stalwart v0.13.3 P0-C + P0-D] anchors public-hostname JMAP apiUrl/uploadUrl to baseUrl origin and strips angle brackets in hasMessageInSent with exact Message-ID verification & Sent-only isolation', async () => {
    expect(
      anchorUrlOriginToBase(
        'http://torchlink.company.example:8080/jmap/upload/{accountId}/?raw=1',
        'http://127.0.0.1:18080',
      ),
    ).toBe('http://127.0.0.1:18080/jmap/upload/{accountId}/?raw=1');
    expect(normalizeRfc822MessageId('  <abc-123@torchlink.company.example>  ')).toBe(
      'abc-123@torchlink.company.example',
    );

    const observedPaths: string[] = [];
    const observedHeaderFilters: Array<[string, string]> = [];

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      observedPaths.push(`${method} ${url}`);

      if (url === '/.well-known/jmap') {
        // Advertise public hostname (unreachable in loopback/private test) just like live Stalwart v0.13.3
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: 'http://torchlink.company.example:8080/jmap/',
            uploadUrl: 'http://torchlink.company.example:8080/jmap/upload/{accountId}/',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_live_1' },
          }),
        );
        return;
      }

      if (url === '/jmap/upload/acct_live_1/' && method === 'POST') {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blobId: 'blob_anchored_01', size: bodyStr.length }));
        return;
      }

      if (url === '/jmap/' && method === 'POST') {
        const payload = JSON.parse(bodyStr) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [mName, args, callId] of payload.methodCalls) {
          if (mName === 'Mailbox/get') {
            methodResponses.push([
              'Mailbox/get',
              {
                list: [
                  { id: 'mb_inbox', role: 'inbox' },
                  { id: 'mb_sent', role: 'sent' },
                  { id: 'mb_drafts', role: 'drafts' },
                ],
              },
              callId,
            ]);
          } else if (mName === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              { list: [{ id: 'ident_live_1', email: 'rfq-01@torchlink.company.example' }] },
              callId,
            ]);
          } else if (mName === 'Email/set') {
            methodResponses.push([
              'Email/set',
              { created: { draft_act_anchor: { id: 'e_anchor_1' } } },
              callId,
            ]);
          } else if (mName === 'EmailSubmission/set') {
            methodResponses.push([
              'EmailSubmission/set',
              { created: { sub_act_anchor: { id: 'sub_anchor_1' } } },
              callId,
            ]);
          } else if (mName === 'Email/query') {
            const filter = args.filter as Record<string, unknown> | undefined;
            const headerFilter = filter?.header as [string, string] | undefined;
            if (headerFilter) observedHeaderFilters.push(headerFilter);

            // Real Stalwart v0.13.3: angle-bracketed Message-ID returns []!
            if (filter?.inMailbox === 'mb_sent' && headerFilter?.[0] === 'Message-ID') {
              const val = headerFilter[1];
              if (val.includes('<') || val.includes('>')) {
                methodResponses.push(['Email/query', { ids: [] }, callId]);
              } else if (val === 'tl-live-sent-1@torchlink.company.example') {
                methodResponses.push(['Email/query', { ids: ['eaaaaab'] }, callId]);
              } else if (val === 'tl-live-prefix@torchlink.company.example') {
                // Substring-only false positive candidate returned by JMAP header search
                methodResponses.push(['Email/query', { ids: ['eaaaaac'] }, callId]);
              } else {
                methodResponses.push(['Email/query', { ids: [] }, callId]);
              }
            } else {
              methodResponses.push(['Email/query', { ids: [] }, callId]);
            }
          } else if (mName === 'Email/get') {
            const qSent = methodResponses.find((r) => r[2] === 'qSent');
            const ids = (qSent?.[1]?.ids as string[]) ?? [];
            const list: Array<{ id: string; messageId: string[] }> = [];
            if (ids.includes('eaaaaab')) {
              list.push({ id: 'eaaaaab', messageId: ['<tl-live-sent-1@torchlink.company.example>'] });
            }
            if (ids.includes('eaaaaac')) {
              list.push({
                id: 'eaaaaac',
                messageId: ['tl-live-prefix-other@torchlink.company.example'],
              });
            }
            methodResponses.push(['Email/get', { list }, callId]);
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ methodResponses }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'torchlink.company.example',
    });

    // 1. P0-C: Both Blob Upload and JMAP API requests succeed against loopback 127.0.0.1 despite public apiUrl/uploadUrl
    const sendRes = await adapter.submitEmail({
      actionId: 'act_anchor',
      mailboxAddress: 'rfq-01@torchlink.company.example',
      fromDisplay: '采购助手',
      to: 'vendor@external.example',
      subject: '源站锚定发信测试',
      bodyText: '正文',
      attachments: [
        {
          id: 'att_1',
          name: 'quote.pdf',
          sizeLabel: '4 KB',
          sha256: 'sha256-q1',
          contentType: 'application/pdf',
        },
      ],
      attachmentBlobs: { att_1: Buffer.from('%PDF-1.4 anchored') },
      rfc822MessageId: '<tl-live-sent-1@torchlink.company.example>',
    });
    expect(sendRes.outcome).toBe('accepted');
    expect(observedPaths).toContain('POST /jmap/upload/acct_live_1/');
    expect(observedPaths).toContain('POST /jmap/');

    // 2. P0-D: Angle-bracketed input is stripped before querying Sent and matches normalized messageId
    const found = await adapter.hasMessageInSent(
      'rfq-01@torchlink.company.example',
      '<tl-live-sent-1@torchlink.company.example>',
    );
    expect(found).toBe(true);
    expect(observedHeaderFilters[0]).toEqual([
      'Message-ID',
      'tl-live-sent-1@torchlink.company.example',
    ]);

    // 3. Substring-only collision rejected by exact normalized messageId comparison
    const prefixCollision = await adapter.hasMessageInSent(
      'rfq-01@torchlink.company.example',
      '<tl-live-prefix@torchlink.company.example>',
    );
    expect(prefixCollision).toBe(false);

    // 4. Negative Sent-folder isolation (Drafts/INBOX-only Message-ID must return false)
    const draftOnly = await adapter.hasMessageInSent(
      'rfq-01@torchlink.company.example',
      '<draft-only-99@torchlink.company.example>',
    );
    expect(draftOnly).toBe(false);
  });

  it('[V2.1] provisionBotAccount sends internalSecret only to Stalwart Management API and never returns it in KernelProvisionBotResult', async () => {
    const capturedBodies: Array<Record<string, unknown>> = [];
    const mockStalwart = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      if (req.url === '/api/principal' && req.method === 'POST') {
        capturedBodies.push(
          JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
        );
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: null }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.bot.acme.example',
    });

    const internalSecret = 'high-entropy-kernel-only-secret-xyz987';
    const result = await adapter.provisionBotAccount({
      botId: 'b_v21',
      internalAgentId: 'TL-AGT-V21',
      legalEntityId: 'le_demo_hq',
      mailboxAddress: 'rfq-v21@bot.acme.example',
      internalSecret,
    });

    expect(capturedBodies).toHaveLength(1);
    expect(capturedBodies[0]?.secrets).toEqual([internalSecret]);
    expect(capturedBodies[0]?.emails).toEqual(['rfq-v21@bot.acme.example']);
    expect(capturedBodies[0]?.roles).toEqual(['user']);
    expect(capturedBodies[0]?.enabledPermissions).toEqual([]);
    expect(result.provisionedMailbox).toBe('rfq-v21@bot.acme.example');
    expect(result.stalwartAccountId).toBe('tl-agt-v21');
    expect(JSON.stringify(result)).not.toContain(internalSecret);
  });

  it('[P0-1] provisionBotAccount verifies ownership via GET /api/principal/{acct} on fieldAlreadyExists: fails closed on mismatch, succeeds idempotently only on exact name+email match', async () => {
    const existingPrincipals = new Map<string, { name: string; emails: string[] }>([
      ['tl-agt-same', { name: 'tl-agt-same', emails: ['same@bot.acme.example'] }],
      ['tl-agt-mismatch', { name: 'tl-agt-mismatch', emails: ['foreign-owner@bot.acme.example'] }],
    ]);

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      if (url === '/api/principal' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'fieldAlreadyExists', item: 'emails' }));
        return;
      }
      if (url.startsWith('/api/principal/') && req.method === 'GET') {
        const acct = decodeURIComponent(url.slice('/api/principal/'.length));
        const found = existingPrincipals.get(acct);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (found) {
          res.end(JSON.stringify({ data: found }));
        } else {
          res.end(JSON.stringify({ error: 'notFound', item: acct }));
        }
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.bot.acme.example',
    });

    // 1. Exact matching name + email -> allowed as idempotent retry
    const idempotentRes = await adapter.provisionBotAccount({
      botId: 'b_same',
      internalAgentId: 'TL-AGT-SAME',
      legalEntityId: 'le_1',
      mailboxAddress: 'same@bot.acme.example',
    });
    expect(idempotentRes.stalwartAccountId).toBe('tl-agt-same');

    // 2. Email belongs to a different principal / mismatch -> MUST fail-closed (throw)
    await expect(
      adapter.provisionBotAccount({
        botId: 'b_mismatch',
        internalAgentId: 'TL-AGT-MISMATCH',
        legalEntityId: 'le_1',
        mailboxAddress: 'stolen@bot.acme.example',
      }),
    ).rejects.toThrow(/fail-closed/);

    // 3. Principal notFound on GET (e.g., email collision on another account name) -> MUST fail-closed (throw)
    await expect(
      adapter.provisionBotAccount({
        botId: 'b_ghost',
        internalAgentId: 'TL-AGT-GHOST',
        legalEntityId: 'le_1',
        mailboxAddress: 'same@bot.acme.example',
      }),
    ).rejects.toThrow(/fail-closed/);
  });

  it('[Red-Team P0 + Expert P2] fails closed when Identity/get lacks exact fromEmail match (no identities[0] or id_accountId fallback), normalizes mailbox keys, evicts runtime auth/session on revoke, and avoids unsynced secret overwrite on alreadyExists', async () => {
    const jmapMethodsSent: string[] = [];
    const seenSessionAuths: Array<{ mailbox: string; auth: string }> = [];
    let identityListToReturn: Array<{ id: string; email: string }> = [
      { id: 'id_other_mailbox', email: 'other@company.example' },
    ];
    let principalPostMode: 'created' | 'alreadyExists' = 'created';

    const defaultAuth = `Basic ${Buffer.from('default-svc:def-pass').toString('base64')}`;
    const existingBotAuth = `Basic ${Buffer.from('tl-exist:old-valid-secret').toString('base64')}`;
    const procAuth = `Basic ${Buffer.from('procurement:proc-pass').toString('base64')}`;

    const adapter = new StalwartKernelAdapter({
      baseUrl: 'http://stalwart.local:8080',
      serviceAuthHeader: defaultAuth,
      serviceAuthByMailbox: {
        '  Procurement@Company.EXAMPLE  ': procAuth,
        'existing@company.example': existingBotAuth,
      },
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? 'GET').toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        const auth = headers.Authorization ?? headers.authorization ?? '';

        if (url.endsWith('/.well-known/jmap')) {
          seenSessionAuths.push({
            mailbox: headers['X-TorchLink-Mailbox'] ?? '',
            auth,
          });
          return new Response(
            JSON.stringify({
              apiUrl: 'http://stalwart.local:8080/jmap/',
              uploadUrl: 'http://stalwart.local:8080/jmap/upload/{accountId}/',
              primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_1' },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }

        if (url.endsWith('/jmap/') && method === 'POST') {
          const body = JSON.parse(String(init?.body ?? '{}')) as {
            methodCalls: Array<[string, Record<string, unknown>, string]>;
          };
          const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
          for (const [mName, _args, callId] of body.methodCalls) {
            jmapMethodsSent.push(mName);
            if (mName === 'Mailbox/get') {
              methodResponses.push([
                'Mailbox/get',
                {
                  list: [
                    { id: 'mb_drafts', role: 'drafts' },
                    { id: 'mb_sent', role: 'sent' },
                  ],
                },
                callId,
              ]);
            } else if (mName === 'Identity/get') {
              methodResponses.push(['Identity/get', { list: identityListToReturn }, callId]);
            } else if (mName === 'Email/set') {
              methodResponses.push(['Email/set', { created: { c: { id: 'e_1' } } }, callId]);
            } else if (mName === 'EmailSubmission/set') {
              methodResponses.push([
                'EmailSubmission/set',
                { created: { s: { id: 'sub_1' } } },
                callId,
              ]);
            }
          }
          return new Response(JSON.stringify({ methodResponses }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        if (url.endsWith('/api/principal') && method === 'POST') {
          if (principalPostMode === 'alreadyExists') {
            return new Response(JSON.stringify({ error: 'alreadyExists', item: 'name' }), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          return new Response(JSON.stringify({ data: null }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        if (url.includes('/api/principal/') && method === 'GET') {
          const acct = decodeURIComponent(url.split('/api/principal/')[1] ?? '');
          return new Response(
            JSON.stringify({
              data: {
                name: acct,
                emails:
                  acct === 'tl-exist' ? ['existing@company.example'] : ['fresh-bot@company.example'],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }

        if (url.includes('/api/principal/') && method === 'PATCH') {
          return new Response(JSON.stringify({ data: null }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        return new Response('Not Found', { status: 404 });
      }) as typeof fetch,
    });

    // 1. Case A: Identity/get returns ONLY another email address -> MUST fail-closed (rejected, 0 Email/set & 0 EmailSubmission/set)
    const mismatchedRes = await adapter.submitEmail({
      actionId: 'act_mismatch_1',
      rfc822MessageId: '<act_mismatch_1@company.example>',
      mailboxAddress: 'procurement@company.example',
      fromDisplay: '采购部',
      to: 'vendor@starlight.example',
      subject: '测试身份不匹配拦截',
      bodyText: '正文',
      attachments: [],
    });
    expect(mismatchedRes.outcome).toBe('rejected');
    expect(mismatchedRes.detail).toContain('精确匹配');
    expect(jmapMethodsSent).not.toContain('Email/set');
    expect(jmapMethodsSent).not.toContain('EmailSubmission/set');
    // Also confirms trimmed+lowercased key in constructor matched 'procurement@company.example'
    expect(seenSessionAuths[0]?.auth).toBe(procAuth);

    // 2. Case B: Identity/get returns empty list [] -> MUST fail-closed (rejected, 0 Email/set & 0 EmailSubmission/set)
    jmapMethodsSent.length = 0;
    identityListToReturn = [];
    const emptyIdentRes = await adapter.submitEmail({
      actionId: 'act_empty_ident',
      rfc822MessageId: '<act_empty_ident@company.example>',
      mailboxAddress: 'procurement@company.example',
      fromDisplay: '采购部',
      to: 'vendor@starlight.example',
      subject: '测试空身份列表拦截',
      bodyText: '正文',
      attachments: [],
    });
    expect(emptyIdentRes.outcome).toBe('rejected');
    expect(emptyIdentRes.detail).toContain('精确匹配');
    expect(jmapMethodsSent).not.toContain('Email/set');
    expect(jmapMethodsSent).not.toContain('EmailSubmission/set');

    // 3. Provision fresh Bot -> runtime auth registered -> revokeBotCredentialsParallel evicts runtime auth & session cache
    principalPostMode = 'created';
    await adapter.provisionBotAccount({
      botId: 'b_fresh',
      internalAgentId: 'TL-FRESH',
      legalEntityId: 'le_1',
      mailboxAddress: 'fresh-bot@company.example',
      internalSecret: 'fresh-secret-001',
    });
    const expectedFreshAuth = `Basic ${Buffer.from('tl-fresh:fresh-secret-001').toString('base64')}`;
    seenSessionAuths.length = 0;
    await adapter.providerRecheck('fresh-bot@company.example');
    expect(seenSessionAuths[0]?.auth).toBe(expectedFreshAuth);

    // Revoke Bot -> must clear in-memory serviceAuthByMailbox & cachedSessions
    await adapter.revokeBotCredentialsParallel({
      botId: 'b_fresh',
      stalwartAccountId: 'tl-fresh',
      mailboxAddress: 'fresh-bot@company.example',
      authorizationEndedAt: new Date().toISOString(),
      internalBlockedAt: new Date().toISOString(),
    });
    seenSessionAuths.length = 0;
    await adapter.providerRecheck('fresh-bot@company.example');
    // Re-discovered session (cache was evicted) AND no longer carries revoked Bot's Basic header!
    expect(seenSessionAuths.length).toBe(1);
    expect(seenSessionAuths[0]?.auth).toBe(defaultAuth);

    // 4. Idempotent alreadyExists retry MUST NOT overwrite existing configured auth with an unsynced internalSecret
    principalPostMode = 'alreadyExists';
    await adapter.provisionBotAccount({
      botId: 'b_exist',
      internalAgentId: 'TL-EXIST',
      legalEntityId: 'le_1',
      mailboxAddress: 'existing@company.example',
      internalSecret: 'unsynced-new-secret-999',
    });
    seenSessionAuths.length = 0;
    await adapter.providerRecheck('existing@company.example');
    expect(seenSessionAuths[0]?.auth).toBe(existingBotAuth);
  });
});
