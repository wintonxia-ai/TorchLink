// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { describe, expect, it, vi } from 'vitest';
import type { MailThread } from '@torchlink/core-sdk';
import {
  ATTACHMENT_DOWNLOAD_CSP_HEADER,
  buildSafeContentDisposition,
  createBffServer,
  parseAttachmentDownloadConfigFromEnv,
  PgBffStore,
  resolveSafeAttachmentMimeType,
  sanitizeAttachmentMimeType,
  signHostAssertionJwt,
  StalwartKernelAdapter,
  type PgPoolLike,
} from '../src';
import { InMemoryStalwartAdapter } from '../src/kernel/in-memory-stalwart-adapter';
import { KernelBlobDownloadError } from '../src/kernel/types';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';

const TEST_HS256_SECRET = 'torchlink-v215-host-assertion-hs256-secret-32ch!';

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function makeHostToken(claims: {
  sub: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  roles: string[];
  mailboxAddress?: string;
  email?: string;
  name?: string;
}) {
  const t = nowSec();
  return signHostAssertionJwt(
    {
      sub: claims.sub,
      tenantId: claims.tenantId,
      legalEntityId: claims.legalEntityId,
      projectId: claims.projectId,
      roles: claims.roles,
      mailboxAddress: claims.mailboxAddress,
      email: claims.email,
      name: claims.name,
      iat: t,
      exp: t + 45,
      jti: `jti_v215_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

function buildSampleThread(overrides: Partial<MailThread> & { id: string }): MailThread {
  return {
    folder: 'inbox',
    unread: true,
    pending: false,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '外部伙伴',
    fromEmail: 'partner@external.example',
    participants: ['partner@external.example', 'alice@corp.example'],
    timeLabel: '10:30',
    subject: 'V2.15 采购合同技术附件',
    snippet: '请查收附件',
    verificationLevel: 'E1',
    verifyLabel: '域认证通过 · 代表权未核实',
    botHandling: false,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: 'msg_1',
        outgoing: false,
        senderDisplay: '外部伙伴',
        senderEmail: 'partner@external.example',
        rfcMessageId: '<v215-msg-1@external.example>',
        timeLabel: '10:30',
        sentAtIso: '2026-12-23T02:30:00.000Z',
        bodyText: '<p>您好，这是一封包含 <b>HTML 标签</b> 的测试邮件正文，用于验证纯文本去标签与 280 字符截断。</p>',
        bodyHtml: '<html><body><script>alert(1)</script><p>SENSITIVE RAW HTML</p></body></html>',
        attachments: [],
      },
    ],
    securityDetails: {
      atSendTime: 'SPF/DKIM/DMARC pass',
      currentStatus: 'verified',
      coverageGap: 'none',
      inboundDomainCheck: {
        level: 'E1',
        spf: 'pass',
        dkim: 'pass',
        dmarc: 'pass',
        summary: 'pass',
      },
    },
    ...overrides,
  };
}

describe('TorchLink V2.15 BFF: 附件受权流式下载 (B) + 单消息轻查与邮箱级隔离 (C) + 公共原子幂等 (D)', () => {
  it('模块 B/C：多成员同空间邮箱级可见性隔离（禁跨同事越权、防存在性探测、活跃 Bot 共享可读、ops_admin 403、零 JMAP 同步副作用）', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const listInboundSpy = vi.spyOn(kernel, 'listInboundMessages');

    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'space:sp_shared_team',
    };

    const aliceBytes = Buffer.from('%PDF-1.7\nAlice secret contract quote\n', 'utf8');
    const aliceSha = crypto.createHash('sha256').update(aliceBytes).digest('hex');
    kernel.registerBlob('blob_alice_pdf', aliceBytes, {
      contentType: 'application/pdf',
      mailboxAddress: 'alice@acme.example',
    });

    // Alice's personal thread (NOT owned by any Bot)
    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_alice_private',
        participants: ['partner@external.example', 'alice@acme.example'],
        messages: [
          {
            id: 'msg_alice_1',
            outgoing: false,
            senderDisplay: '外部伙伴',
            senderEmail: 'partner@external.example',
            rfcMessageId: '<alice-1@external.example>',
            timeLabel: '11:00',
            sentAtIso: '2026-12-23T03:00:00.000Z',
            bodyText: `${'A'.repeat(320)} 尾部会被截断`,
            bodyHtml: '<div>SECRET_HTML_SHOULD_NEVER_LEAK</div>',
            attachments: [
              {
                id: 'att_alice_1',
                name: '报价单 "V2"\r\n/evil\\name.pdf',
                sizeLabel: '1 KB',
                sizeBytes: aliceBytes.byteLength,
                sha256: aliceSha,
                contentType: 'application/pdf',
                blobId: 'blob_alice_pdf',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_sample_1',
                name: '示例附件.pdf',
                sizeLabel: '10 KB',
                sha256: 'sample',
                contentType: 'application/pdf',
                source: 'sample',
              },
            ],
          },
        ],
      }),
    );

    // Seed an active Bot in the same space + Bot-owned thread
    await store.saveBot({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      stalwartAccountId: 'tl-agt-shared',
      fencingEpoch: 1,
      record: {
        id: 'bot_shared_active',
        name: '共享采购 Bot',
        status: 'active',
        internalId: 'TL-AGT-SH01',
        org: '示例企业',
        role: '采购协同',
        mailbox: 'shared-bot@bot.acme.example',
        approver: '李明',
        since: '2026-12-20',
        nationalAicSlot: { status: 'unassigned', note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: '自述',
          knownRevocationHistory: [],
        },
        allowed: [],
        forbidden: [],
        changes: [],
      },
    });
    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_bot_shared',
        botId: 'bot_shared_active',
        participants: ['vendor@external.example', 'shared-bot@bot.acme.example'],
        messages: [
          {
            id: 'msg_bot_1',
            outgoing: false,
            senderDisplay: '供应商',
            senderEmail: 'vendor@external.example',
            timeLabel: '11:10',
            sentAtIso: '2026-12-23T03:10:00.000Z',
            bodyText: '共享 Bot 收到的公开询价回复。',
            attachments: [],
          },
        ],
      }),
    );

    const aliceHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'usr_alice',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'alice@acme.example',
        name: 'Alice',
      }),
    });
    const bobHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'usr_bob',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'bob@acme.example',
        name: 'Bob',
      }),
    });
    const opsHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'usr_ops',
        ...scope,
        roles: ['ops_admin'],
        mailboxAddress: 'ops@acme.example',
        name: 'Ops',
      }),
    });

    // 1. Unauthenticated -> 401
    const unauthMsg = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1',
    });
    expect(unauthMsg.statusCode).toBe(401);

    // 2. ops_admin -> 403 on both message ref and attachment content
    const opsMsg = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_bot_shared/messages/msg_bot_1',
      headers: opsHeaders(),
    });
    expect(opsMsg.statusCode).toBe(403);

    const opsAtt = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1/attachments/att_alice_1/content',
      headers: opsHeaders(),
    });
    expect(opsAtt.statusCode).toBe(403);

    // 3. Same-space colleague Bob MUST get 403 on Alice's personal thread (GET thread, GET message, GET attachment)
    const bobThreadRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private',
      headers: bobHeaders(),
    });
    expect(bobThreadRes.statusCode).toBe(403);
    expect(bobThreadRes.json().code).toBe('403_FORBIDDEN');
    expect(bobThreadRes.json().reason).toBe('mailbox_access_forbidden');

    listInboundSpy.mockClear();

    const bobMsgRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1',
      headers: bobHeaders(),
    });
    expect(bobMsgRes.statusCode).toBe(403);

    // Existence oracle check: Bob asks for a NON-EXISTENT message/attachment inside Alice's thread -> MUST still be 403 (NOT 404)!
    const bobOracleAtt = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/non_existent_msg/attachments/non_existent_att/content',
      headers: bobHeaders(),
    });
    expect(bobOracleAtt.statusCode).toBe(403);

    // 4. Bob CAN read active Bot-owned thread in the same space
    const bobBotMsg = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_bot_shared/messages/msg_bot_1',
      headers: bobHeaders(),
    });
    expect(bobBotMsg.statusCode).toBe(200);
    expect(bobBotMsg.json().threadId).toBe('thr_bot_shared');

    // 5. Alice reads her own single-message ref -> 200, minimal sanitized payload (NO bodyHtml, snippet <= 280), ETag + 304
    const aliceMsgRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1',
      headers: aliceHeaders(),
    });
    expect(aliceMsgRes.statusCode).toBe(200);
    expect(aliceMsgRes.headers['cache-control']).toBe('private, no-store');
    const etag = aliceMsgRes.headers.etag as string;
    expect(etag).toMatch(/^W\/"[a-f0-9]{16}"$/);

    const msgBody = aliceMsgRes.json();
    expect(msgBody.threadId).toBe('thr_alice_private');
    expect(msgBody.messageId).toBe('msg_alice_1');
    expect(msgBody.rfcMessageId).toBe('<alice-1@external.example>');
    expect(msgBody.snippet.length).toBeLessThanOrEqual(280);
    expect(msgBody.bodyHtml).toBeUndefined();
    expect(msgBody.messages).toBeUndefined();
    expect(JSON.stringify(msgBody)).not.toContain('SECRET_HTML_SHOULD_NEVER_LEAK');
    expect(msgBody.revision).toMatch(/^[a-f0-9]{16}$/);
    expect(msgBody.etag).toBe(etag);
    expect(msgBody.updatedAt).toBeTruthy();
    expect(msgBody.attachmentsMeta).toEqual([
      expect.objectContaining({
        id: 'att_alice_1',
        downloadable: true,
        sizeBytes: aliceBytes.byteLength,
      }),
      expect.objectContaining({
        id: 'att_sample_1',
        downloadable: false,
      }),
    ]);

    // If-None-Match hits -> 304 Not Modified
    const notModifiedRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1',
      headers: {
        ...aliceHeaders(),
        'if-none-match': etag,
      },
    });
    expect(notModifiedRes.statusCode).toBe(304);
    expect(notModifiedRes.headers.etag).toBe(etag);
    expect(notModifiedRes.headers['cache-control']).toBe('private, no-store');

    // 6. Alice downloads her real PDF attachment -> 200 with exact bytes & hardened headers
    const attRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1/attachments/att_alice_1/content',
      headers: aliceHeaders(),
    });
    expect(attRes.statusCode).toBe(200);
    expect(attRes.rawPayload.equals(aliceBytes)).toBe(true);
    expect(attRes.headers['content-type']).toBe('application/pdf');
    expect(attRes.headers['x-content-type-options']).toBe('nosniff');
    expect(attRes.headers['cache-control']).toBe('private, no-store');
    expect(attRes.headers['x-torchlink-attachment-sha256']).toBe(aliceSha);
    const cd = attRes.headers['content-disposition'] as string;
    expect(cd).toContain('attachment;');
    expect(cd).not.toMatch(/[\r\n]/);
    expect(cd).not.toContain('/evil');
    expect(cd).toContain("filename*=UTF-8''");

    // Sample attachment without blob -> 409 attachment_not_downloadable
    const sampleAttRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1/attachments/att_sample_1/content',
      headers: aliceHeaders(),
    });
    expect(sampleAttRes.statusCode).toBe(409);
    expect(sampleAttRes.json().reason).toBe('attachment_not_downloadable');

    // Missing thread / message / attachment -> 404
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/mail/threads/no_such_thread/messages/msg_1',
          headers: aliceHeaders(),
        })
      ).statusCode,
    ).toBe(404);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/mail/threads/thr_alice_private/messages/no_such_msg',
          headers: aliceHeaders(),
        })
      ).statusCode,
    ).toBe(404);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/mail/threads/thr_alice_private/messages/msg_alice_1/attachments/no_such_att/content',
          headers: aliceHeaders(),
        })
      ).statusCode,
    ).toBe(404);

    // ZERO JMAP inbound sync calls triggered by single-message ref or attachment download!
    expect(listInboundSpy).not.toHaveBeenCalled();

    // GET /mail/threads/:id exposes updatedAt & revision for authorized owner
    const aliceThreadRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_alice_private',
      headers: aliceHeaders(),
    });
    expect(aliceThreadRes.statusCode).toBe(200);
    expect(aliceThreadRes.json().updatedAt).toBeTruthy();
    expect(aliceThreadRes.json().revision).toMatch(/^[a-f0-9]{16}$/);

    await app.close();
  });

  it('模块 B：活性 MIME 降级、413 超限（元数据 + 无 Content-Length 流式）、409 上游缺失与 429 滑动窗限流 + 启动期正整数校验', async () => {
    // Startup fail-closed config validation
    expect(parseAttachmentDownloadConfigFromEnv({})).toEqual({
      maxAttachmentDownloadBytes: 26_214_400,
      attachmentDownloadRateLimitPerMin: 60,
    });
    expect(() =>
      parseAttachmentDownloadConfigFromEnv({ BFF_MAX_ATTACHMENT_DOWNLOAD_BYTES: '0' }),
    ).toThrow(/Fail-closed/);
    expect(() =>
      parseAttachmentDownloadConfigFromEnv({ BFF_MAX_ATTACHMENT_DOWNLOAD_BYTES: '-5' }),
    ).toThrow(/Fail-closed/);
    expect(() =>
      parseAttachmentDownloadConfigFromEnv({ BFF_MAX_ATTACHMENT_DOWNLOAD_BYTES: '25MB' }),
    ).toThrow(/Fail-closed/);
    expect(() =>
      parseAttachmentDownloadConfigFromEnv({ BFF_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN: 'abc' }),
    ).toThrow(/Fail-closed/);

    // MIME & Content-Disposition unit checks
    for (const dangerous of [
      'text/html',
      'text/html; charset=utf-8',
      'application/xhtml+xml',
      'image/svg+xml',
      'text/javascript',
      'application/javascript',
      'text/xml',
      'application/xml',
      '',
      'not-a-mime',
    ]) {
      expect(sanitizeAttachmentMimeType(dangerous)).toBe('application/octet-stream');
    }
    expect(sanitizeAttachmentMimeType('application/pdf')).toBe('application/pdf');
    expect(buildSafeContentDisposition('foo\r\nbar"../baz.svg')).not.toMatch(/[\r\n\/\\]/);

    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      maxAttachmentDownloadBytes: 32,
      attachmentDownloadRateLimitPerMin: 3,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };

    kernel.registerBlob('blob_html', Buffer.from('<script>alert(1)</script>'), {
      contentType: 'text/html',
      mailboxAddress: 'procurement@bot.acme.example',
    });
    kernel.registerBlob('blob_stream_over', Buffer.alloc(64, 0x41), {
      contentType: 'application/octet-stream',
      mailboxAddress: 'procurement@bot.acme.example',
      omitContentLength: true,
    });

    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_sec_att',
        participants: ['ext@vendor.example', 'procurement@bot.acme.example'],
        messages: [
          {
            id: 'msg_sec',
            outgoing: false,
            senderDisplay: 'Ext',
            senderEmail: 'ext@vendor.example',
            timeLabel: '12:00',
            sentAtIso: '2026-12-23T04:00:00.000Z',
            bodyText: 'attachments',
            attachments: [
              {
                id: 'att_html',
                name: 'xss.html',
                sizeLabel: '1 KB',
                sizeBytes: 25,
                sha256: '',
                contentType: 'text/html',
                blobId: 'blob_html',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_meta_over',
                name: 'huge.bin',
                sizeLabel: '10 MB',
                sizeBytes: 999999,
                sha256: '',
                contentType: 'application/octet-stream',
                blobId: 'blob_html',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_stream_over',
                name: 'stream_over.bin',
                sizeLabel: '1 KB',
                sha256: '',
                contentType: 'application/octet-stream',
                blobId: 'blob_stream_over',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_missing_blob',
                name: 'gone.pdf',
                sizeLabel: '1 KB',
                sizeBytes: 10,
                sha256: '',
                contentType: 'application/pdf',
                blobId: 'blob_does_not_exist',
                source: 'stalwart_jmap',
              },
            ],
          },
        ],
      }),
    );

    const makeAuth = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'prn_demo_zhangwei',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'procurement@bot.acme.example',
      }),
    });

    // 1. Active HTML MIME downgraded to application/octet-stream (1st of 3 rate slots)
    const r1 = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_sec_att/messages/msg_sec/attachments/att_html/content',
      headers: makeAuth(),
    });
    expect(r1.statusCode).toBe(200);
    expect(r1.headers['content-type']).toBe('application/octet-stream');
    expect(r1.headers['x-content-type-options']).toBe('nosniff');

    // 2. Metadata sizeBytes > maxBytes -> 413 (2nd of 3 rate slots)
    const r2 = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_sec_att/messages/msg_sec/attachments/att_meta_over/content',
      headers: makeAuth(),
    });
    expect(r2.statusCode).toBe(413);

    // 3. Streaming overflow without Content-Length -> 413 (3rd of 3 rate slots)
    const r3 = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_sec_att/messages/msg_sec/attachments/att_stream_over/content',
      headers: makeAuth(),
    });
    expect(r3.statusCode).toBe(413);

    // 4. 4th request within same minute -> 429 + Retry-After
    const r4 = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_sec_att/messages/msg_sec/attachments/att_html/content',
      headers: makeAuth(),
    });
    expect(r4.statusCode).toBe(429);
    expect(Number(r4.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    // 5. Different principal (liming) is unaffected by zhangwei's rate limit; missing upstream blob -> 409
    const r5 = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_sec_att/messages/msg_sec/attachments/att_missing_blob/content',
      headers: {
        'x-torchlink-host-assertion': makeHostToken({
          sub: 'prn_demo_liming',
          ...scope,
          roles: ['manager'],
          mailboxAddress: 'procurement@bot.acme.example',
        }),
      },
    });
    expect(r5.statusCode).toBe(409);
    expect(r5.json().reason).toBe('attachment_blob_unavailable');

    await app.close();
  });

  it('模块 B：StalwartKernelAdapter JMAP downloadUrl 源锚定、Identity fail-closed、blobId 防穿越、404/410->409 与流式超限立即中止', async () => {
    const fetchedUrls: string[] = [];
    const fetchInits: Array<RequestInit | undefined> = [];
    let abortedMidStream = false;

    const fakeFetch = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      fetchedUrls.push(url);
      fetchInits.push(init);

      if (url.endsWith('/.well-known/jmap')) {
        // Malicious/public origin advertised in session -> MUST be anchored back to 127.0.0.1:8080!
        return new Response(
          JSON.stringify({
            apiUrl: 'https://evil-public.example/jmap/',
            uploadUrl: 'https://evil-public.example/jmap/upload/{accountId}/',
            downloadUrl:
              'https://evil-public.example/jmap/download/{accountId}/{blobId}/{name}?type={type}',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_1' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (url === 'http://127.0.0.1:8080/jmap/') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const call = body.methodCalls[0];
        if (call?.[0] === 'Identity/get') {
          return new Response(
            JSON.stringify({
              methodResponses: [
                [
                  'Identity/get',
                  {
                    list: [{ id: 'id_1', email: 'alice@acme.example' }],
                  },
                  call[2],
                ],
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (call?.[0] === 'Mailbox/get') {
          return new Response(
            JSON.stringify({
              methodResponses: [
                ['Mailbox/get', { list: [{ id: 'mb_inbox', role: 'inbox' }] }, 'mbIn'],
                [
                  'Identity/get',
                  { list: [{ id: 'id_1', email: 'alice@acme.example' }] },
                  'idIn',
                ],
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (call?.[0] === 'Email/query') {
          return new Response(
            JSON.stringify({
              methodResponses: [
                ['Email/query', { ids: ['em_1'] }, 'qIn'],
                [
                  'Email/get',
                  {
                    list: [
                      {
                        id: 'em_1',
                        messageId: ['m1@vendor.example'],
                        from: [{ name: 'Vendor', email: 'v@vendor.example' }],
                        to: [{ email: 'alice@acme.example' }],
                        subject: 'With attachment',
                        receivedAt: '2026-12-23T05:00:00.000Z',
                        textBody: [{ partId: 'p1' }],
                        bodyValues: { p1: { value: 'Body' } },
                        headers: [],
                        attachments: [
                          {
                            blobId: 'G_blob_123',
                            name: 'spec.pdf',
                            size: 2048,
                            type: 'application/pdf',
                          },
                        ],
                      },
                    ],
                  },
                  'gIn',
                ],
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
      }

      if (url.includes('/jmap/download/acct_1/blob_gone/')) {
        return new Response('Gone', { status: 410 });
      }
      if (url.includes('/jmap/download/acct_1/blob_chunked_big/')) {
        const signal = init?.signal;
        if (signal) {
          signal.addEventListener('abort', () => {
            abortedMidStream = true;
          });
        }
        let sent = 0;
        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            sent += 1;
            if (sent <= 4) {
              controller.enqueue(new Uint8Array(10).fill(65));
            } else {
              controller.close();
            }
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'Content-Type': 'application/octet-stream' },
        });
      }
      if (url.includes('/jmap/download/acct_1/G_blob_123/')) {
        return new Response(Buffer.from('hello-pdf'), {
          status: 200,
          headers: {
            'Content-Type': 'application/pdf',
            'Content-Length': '9',
          },
        });
      }

      return new Response('Not Found', { status: 404 });
    });

    const adapter = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8080',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.acme.example',
      fetchImpl: fakeFetch as unknown as typeof fetch,
    });

    // 1. listInboundMessages populates blobId, sizeBytes, source='stalwart_jmap'
    const inbound = await adapter.listInboundMessages('alice@acme.example');
    expect(inbound[0]?.attachments[0]).toMatchObject({
      id: 'G_blob_123',
      blobId: 'G_blob_123',
      sizeBytes: 2048,
      source: 'stalwart_jmap',
    });

    // 2. Invalid blobId rejected BEFORE any network call
    fetchedUrls.length = 0;
    for (const badBlob of ['../etc/passwd', 'a/b', 'a\\b', 'a?x=1', 'a#frag', 'a b', 'a\r\nb']) {
      await expect(
        adapter.downloadBlob({
          mailboxAddress: 'alice@acme.example',
          blobId: badBlob,
          maxBytes: 1024,
        }),
      ).rejects.toMatchObject({ httpStatus: 400, code: 'invalid_blob_id' });
    }
    expect(fetchedUrls).toHaveLength(0);

    // 3. Unmatched Identity fail-closed 403 (zero default account fallback!)
    await expect(
      adapter.downloadBlob({
        mailboxAddress: 'other@acme.example',
        blobId: 'G_blob_123',
        maxBytes: 1024,
      }),
    ).rejects.toMatchObject({ httpStatus: 403, code: 'identity_mismatch' });

    // 4. Valid download anchors origin to 127.0.0.1:8080 and enforces redirect: 'error'
    fetchedUrls.length = 0;
    fetchInits.length = 0;
    const dl = await adapter.downloadBlob({
      mailboxAddress: 'alice@acme.example',
      blobId: 'G_blob_123',
      name: 'spec.pdf',
      contentType: 'application/pdf',
      maxBytes: 1024,
    });
    const chunks: Buffer[] = [];
    for await (const c of dl.stream) {
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    }
    expect(Buffer.concat(chunks).toString('utf8')).toBe('hello-pdf');
    const dlUrlIdx = fetchedUrls.findIndex((u) => u.includes('/jmap/download/'));
    expect(fetchedUrls[dlUrlIdx]).toMatch(/^http:\/\/127\.0\.0\.1:8080\/jmap\/download\/acct_1\/G_blob_123\//);
    expect(fetchInits[dlUrlIdx]?.redirect).toBe('error');

    // 5. Upstream 410 maps to 409 attachment_blob_unavailable
    await expect(
      adapter.downloadBlob({
        mailboxAddress: 'alice@acme.example',
        blobId: 'blob_gone',
        maxBytes: 1024,
      }),
    ).rejects.toMatchObject({ httpStatus: 409, reason: 'attachment_blob_unavailable' });

    // 6. Chunked overflow without Content-Length immediately aborts upstream & throws 413
    const overDl = await adapter.downloadBlob({
      mailboxAddress: 'alice@acme.example',
      blobId: 'blob_chunked_big',
      maxBytes: 25,
    });
    let caughtErr: unknown = null;
    try {
      for await (const _chunk of overDl.stream) {
        // consume
      }
    } catch (err) {
      caughtErr = err;
    }
    expect(caughtErr).toBeInstanceOf(KernelBlobDownloadError);
    expect((caughtErr as KernelBlobDownloadError).httpStatus).toBe(413);
    expect(abortedMidStream).toBe(true);
  });

  it('模块 D：公共原子 Idempotency-Key（非法头 400、并发抢占防双写 409 in_progress、失败释放可重试、send Header 兼容与冲突 409）+ PgBffStore 原子 SQL', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };
    const mgrHeaders = (extra?: Record<string, string>) => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'prn_demo_liming',
        ...scope,
        roles: ['manager'],
        mailboxAddress: 'procurement@bot.acme.example',
      }),
      ...extra,
    });

    // 1. Invalid Idempotency-Key headers -> strictly 400
    for (const badKey of ['', '   ', 'a'.repeat(129), 'has space', '中文key']) {
      const badRes = await app.inject({
        method: 'POST',
        url: '/api/v1/bots',
        headers: mgrHeaders({ 'idempotency-key': badKey }),
        payload: { name: 'BadKeyBot', role: 'test', mailbox: 'badkey@bot.acme.example' },
      });
      expect(badRes.statusCode).toBe(400);
      expect(badRes.json().reason).toBe('invalid_idempotency_key');
    }

    // 2. Concurrent double-write protection: delay saveBot so 2nd request hits status_code=0 placeholder -> 409 idempotency_in_progress
    const origSaveBot = store.saveBot.bind(store);
    let releaseFirstSave!: () => void;
    const firstSaveBlocked = new Promise<void>((resolve) => {
      releaseFirstSave = resolve;
    });
    let saveCalls = 0;
    vi.spyOn(store, 'saveBot').mockImplementation(async (bot) => {
      saveCalls += 1;
      if (saveCalls === 1) {
        await firstSaveBlocked;
      }
      return origSaveBot(bot);
    });

    const body = { name: 'ConcurrentBot', role: '采购', mailbox: 'concurrent-01@bot.acme.example' };
    const req1Promise = app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'idem_concurrent_01' }),
      payload: body,
    });

    // Wait one microtask/tick for req1 to claim placeholder & pause inside saveBot
    await new Promise((r) => setTimeout(r, 20));

    const req2 = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'idem_concurrent_01' }),
      payload: body,
    });
    expect(req2.statusCode).toBe(409);
    expect(req2.json().code).toBe('409_CONFLICT');
    expect(req2.json().reason).toBe('idempotency_in_progress');

    releaseFirstSave();
    const req1 = await req1Promise;
    expect(req1.statusCode).toBe(200);
    expect(saveCalls).toBe(1);

    // Replay after completion returns exact cached 200 without creating a 2nd Bot
    const req3 = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'idem_concurrent_01' }),
      payload: body,
    });
    expect(req3.statusCode).toBe(200);
    expect(req3.json().id).toBe(req1.json().id);
    expect(saveCalls).toBe(1);

    // Failure releases placeholder so caller can safely retry with the SAME key
    const failRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'idem_retry_after_fail' }),
      payload: { name: '' }, // invalid -> 400
    });
    expect(failRes.statusCode).toBe(400);
    expect(await store.getInternalIdempotencyKey(scope, 'idem_retry_after_fail')).toBeNull();

    const retryOk = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'idem_retry_after_fail' }),
      payload: { name: 'RecoveredBot', role: '采购', mailbox: 'recovered-01@bot.acme.example' },
    });
    expect(retryOk.statusCode).toBe(200);

    // 3. POST /api/v1/mail/actions/:actionId/send backward-compatible Idempotency-Key Header + mismatch 409
    const preCheck = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: mgrHeaders(),
      payload: {
        senderMode: 'human',
        recipients: ['sales@starlight.example'],
        subject: 'V2.15 幂等头测试',
        body: '正常询价正文，无高危词。',
        attachments: [],
      },
    });
    expect(preCheck.statusCode).toBe(200);
    const freeze = preCheck.json().primaryFreeze;
    expect(freeze).toBeTruthy();

    // Header & body mismatch -> fail-closed 409 with 0 submissions
    const mismatchSend = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${freeze.actionId}/send`,
      headers: mgrHeaders({ 'idempotency-key': 'hdr_key_A' }),
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        idempotency_key: 'body_key_B',
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(mismatchSend.statusCode).toBe(409);
    expect(mismatchSend.json().code).toBe('409_CONFLICT');
    expect(mismatchSend.json().reason).toBe('idempotency_key_conflict');
    expect(kernel.getSubmissionAttemptCount()).toBe(0);

    // Header-only (body omits idempotency_key) -> succeeds 200 and replays idempotently
    const hdrOnlySend1 = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${freeze.actionId}/send`,
      headers: mgrHeaders({ 'idempotency-key': 'hdr_only_send_01' }),
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(hdrOnlySend1.statusCode).toBe(200);
    expect(hdrOnlySend1.json().blocked).toBe(false);
    expect(hdrOnlySend1.json().actions[0].idempotencyKey).toBe('hdr_only_send_01');
    expect(kernel.getSubmissionAttemptCount()).toBe(1);

    // Replay same Header -> replays cached 200, 0 extra submissions
    const hdrOnlySend2 = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${freeze.actionId}/send`,
      headers: mgrHeaders({ 'idempotency-key': 'hdr_only_send_01' }),
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(hdrOnlySend2.statusCode).toBe(200);
    expect(kernel.getSubmissionAttemptCount()).toBe(1);

    // 4. PgBffStore parameterized SQL check for atomic claim/complete/release & updatedAt mapping
    const sqlLog: Array<{ text: string; values: unknown[] }> = [];
    const mockPool: PgPoolLike = {
      async query(text: string, values: unknown[] = []) {
        sqlLog.push({ text, values });
        if (text.includes('INSERT INTO internal_idempotency_keys')) {
          return { rows: [{ tenant_id: scope.tenantId }], rowCount: 1 };
        }
        if (text.includes('SELECT * FROM mail_threads')) {
          return {
            rows: [
              {
                thread_id: 'pg_thr_1',
                folder: 'inbox',
                unread: false,
                pending: false,
                starred: false,
                labels_json: [],
                from_name: 'PG',
                from_email: 'pg@example.com',
                participants_json: ['pg@example.com'],
                time_label: '10:00',
                subject: 'PG UpdatedAt',
                snippet: 'hi',
                verification_level: 'E1',
                verify_label: 'E1',
                bot_handling: false,
                bot_queued_auto_replies: 0,
                human_taken_over: false,
                notice_type: 'none',
                notice_text: '',
                messages_json: [],
                security_details_json: {
                  atSendTime: '',
                  currentStatus: '',
                  coverageGap: '',
                  inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: '' },
                },
                updated_at: new Date('2026-12-23T08:00:00.000Z'),
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 1 };
      },
      async connect() {
        throw new Error('not needed');
      },
      async end() {},
    };
    const pgStore = new PgBffStore(mockPool);
    const claimRes = await pgStore.claimInternalIdempotencyKey({
      ...scope,
      idempotencyKey: 'pg_idem_1',
      routeKey: 'POST:/api/v1/bots',
      requestHash: 'abc123',
    });
    expect(claimRes.claimed).toBe(true);
    expect(sqlLog[0]?.text).toContain('ON CONFLICT (tenant_id, legal_entity_id, project_id, idempotency_key) DO NOTHING');
    expect(sqlLog[0]?.text).toContain(', 0,');

    await pgStore.completeInternalIdempotencyKey({
      scope,
      idempotencyKey: 'pg_idem_1',
      routeKey: 'POST:/api/v1/bots',
      requestHash: 'abc123',
      statusCode: 200,
      responseJson: { ok: true },
    });
    expect(sqlLog[1]?.text).toContain('UPDATE internal_idempotency_keys');
    expect(sqlLog[1]?.text).toContain('status_code = 0');

    await pgStore.releaseInternalIdempotencyKey({
      scope,
      idempotencyKey: 'pg_idem_1',
      routeKey: 'POST:/api/v1/bots',
      requestHash: 'abc123',
    });
    expect(sqlLog[2]?.text).toContain('DELETE FROM internal_idempotency_keys');
    expect(sqlLog[2]?.text).toContain('status_code = 0');

    const pgThread = await pgStore.getMailThread(scope, 'pg_thr_1');
    expect(pgThread?.updatedAt).toBe('2026-12-23T08:00:00.000Z');

    await app.close();
  });

  it('[P0-1] 全邮件读写与草稿路由同空间邮箱级可见性隔离（GET/PATCH threads、takeover、internal-forward、pre-send-check、manual-reconcile、drafts CRUD）', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'space:sp_p01_isolation',
    };

    const aliceHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'usr_alice_p01',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'alice@acme.example',
        name: 'Alice',
      }),
    });
    const bobHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'usr_bob_p01',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'bob@acme.example',
        name: 'Bob',
      }),
    });

    // Seed active Bot in same space
    await store.saveBot({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      stalwartAccountId: 'tl-agt-p01',
      fencingEpoch: 1,
      record: {
        id: 'bot_p01_active',
        name: 'P01 协作 Bot',
        status: 'active',
        internalId: 'TL-AGT-P01',
        org: '示例企业',
        role: '采购协同',
        mailbox: 'p01-bot@bot.acme.example',
        approver: '李明',
        since: '2026-12-20',
        nationalAicSlot: { status: 'unassigned', note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: '自述',
          knownRevocationHistory: [],
        },
        allowed: [],
        forbidden: [],
        changes: [],
      },
    });

    // Alice's private thread with highRiskPause + sensitive quote
    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_alice_p01',
        participants: ['vendor@ext.example', 'alice@acme.example'],
        subject: 'Alice 秘密底价协议',
        snippet: '绝密报价 12.5 万',
        highRiskPause: {
          triggeredPhrase: '先留两台',
          friendlyNotice: '疑似留货承诺',
          routedTo: ['采购总监', '法务部'],
          originalQuote: 'ALICE_SECRET_QUOTE_DO_NOT_LEAK',
          managerApproved: false,
          legalApproved: false,
        },
        messages: [
          {
            id: 'msg_alice_p01',
            outgoing: false,
            senderDisplay: 'Vendor',
            senderEmail: 'vendor@ext.example',
            timeLabel: '10:00',
            sentAtIso: '2026-12-23T02:00:00.000Z',
            bodyText: 'ALICE_PRIVATE_BODY_SECRET',
            attachments: [],
          },
        ],
      }),
    );

    // Active Bot-owned thread in same space (shared visible to both Alice & Bob)
    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_bot_p01',
        botId: 'bot_p01_active',
        participants: ['vendor@ext.example', 'p01-bot@bot.acme.example'],
        subject: 'Bot 公共询价单',
      }),
    );

    // Alice creates a private human draft & an active Bot draft
    const aliceDraftRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/drafts',
      headers: aliceHeaders(),
      payload: {
        id: 'draft_alice_private',
        mode: 'new',
        senderMode: 'human',
        to: 'vendor@ext.example',
        subject: 'Alice 私密草稿',
        body: 'ALICE_DRAFT_SECRET',
        attachments: [],
      },
    });
    expect(aliceDraftRes.statusCode).toBe(200);

    const botDraftRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/drafts',
      headers: aliceHeaders(),
      payload: {
        id: 'draft_bot_shared',
        mode: 'new',
        senderMode: 'bot',
        botId: 'bot_p01_active',
        to: 'vendor@ext.example',
        subject: 'Bot 共享草稿',
        body: '共享询价正文',
        attachments: [],
      },
    });
    expect(botDraftRes.statusCode).toBe(200);

    // Alice creates an in_flight_unknown outbox action via pre-send-check + send
    kernel.simulateNextSubmissionDisconnect(true, false);
    const alicePre = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: aliceHeaders(),
      payload: {
        senderMode: 'human',
        recipients: ['vendor@ext.example'],
        subject: 'Alice 个人发信核验',
        body: '普通内容',
        attachments: [],
      },
    });
    expect(alicePre.statusCode).toBe(200);
    const aliceFreeze = alicePre.json().primaryFreeze;
    const aliceSend = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${aliceFreeze.actionId}/send`,
      headers: aliceHeaders(),
      payload: {
        approval_id: aliceFreeze.approvalId,
        expected_binding_digest: aliceFreeze.bindingDigest,
        idempotency_key: 'alice_p01_unknown_1',
        fencing_epoch: aliceFreeze.fencingEpoch,
      },
    });
    expect(aliceSend.statusCode).toBe(200);

    // 1. Bob GET /mail/threads & ?search= -> NEVER sees Alice's private threads; DOES see active Bot thread
    const bobList = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: bobHeaders(),
    });
    expect(bobList.statusCode).toBe(200);
    const bobThreadIds = (bobList.json() as MailThread[]).map((t) => t.id);
    expect(bobThreadIds).toContain('thr_bot_p01');
    expect(bobThreadIds).not.toContain('thr_alice_p01');

    const bobSearch = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads?search=ALICE_PRIVATE_BODY_SECRET',
      headers: bobHeaders(),
    });
    expect(bobSearch.statusCode).toBe(200);
    expect(bobSearch.json()).toEqual([]);

    // 2. Bob PATCH /mail/threads (including mixed batch) -> 403 fail-closed, ZERO mutations
    const bobPatch = await app.inject({
      method: 'PATCH',
      url: '/api/v1/mail/threads',
      headers: bobHeaders(),
      payload: {
        threadIds: ['thr_bot_p01', 'thr_alice_p01'],
        patch: { starred: true },
      },
    });
    expect(bobPatch.statusCode).toBe(403);
    expect((await store.getMailThread(scope, 'thr_alice_p01'))?.starred).toBe(false);
    expect((await store.getMailThread(scope, 'thr_bot_p01'))?.starred).toBe(false);

    // 3. Bob POST /mail/threads/:id/takeover -> 403
    const bobTakeover = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/threads/thr_alice_p01/takeover',
      headers: bobHeaders(),
      payload: { reason: 'unauthorized' },
    });
    expect(bobTakeover.statusCode).toBe(403);

    // 4. Bob POST /mail/actions/internal-forward -> 403 (prevents leaking Alice body into Bot thread)
    const bobForward = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/internal-forward',
      headers: bobHeaders(),
      payload: {
        sourceThreadId: 'thr_alice_p01',
        targetBotId: 'bot_p01_active',
        internalNote: 'steal',
      },
    });
    expect(bobForward.statusCode).toBe(403);

    // 5. Bob POST /mail/actions/pre-send-check with Alice's threadId or draftId -> 403 (no highRiskPause oracle)
    const bobPreThread = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: bobHeaders(),
      payload: {
        threadId: 'thr_alice_p01',
        senderMode: 'human',
        recipients: ['vendor@ext.example'],
        subject: 'probe',
        body: 'probe',
        attachments: [],
      },
    });
    expect(bobPreThread.statusCode).toBe(403);
    expect(bobPreThread.body).not.toContain('ALICE_SECRET_QUOTE_DO_NOT_LEAK');

    const bobPreDraft = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: bobHeaders(),
      payload: {
        draftId: 'draft_alice_private',
        senderMode: 'human',
        recipients: ['vendor@ext.example'],
        subject: 'probe',
        body: 'probe',
        attachments: [],
      },
    });
    expect(bobPreDraft.statusCode).toBe(403);

    // 6. Bob POST /mail/actions/:actionId/manual-reconcile on Alice's send -> 403
    const bobReconcile = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${aliceFreeze.actionId}/manual-reconcile`,
      headers: bobHeaders(),
      payload: { finding: 'confirmed_not_sent', checkedBy: 'Bob', note: 'tamper' },
    });
    expect(bobReconcile.statusCode).toBe(403);

    // 7. Bob GET / POST / DELETE /mail/drafts -> isolated from Alice's private draft; sees active Bot draft
    const bobDrafts = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/drafts',
      headers: bobHeaders(),
    });
    expect(bobDrafts.statusCode).toBe(200);
    const bobDraftIds = (bobDrafts.json() as Array<{ id: string }>).map((d) => d.id);
    expect(bobDraftIds).toContain('draft_bot_shared');
    expect(bobDraftIds).not.toContain('draft_alice_private');

    const bobOverwriteDraft = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/drafts',
      headers: bobHeaders(),
      payload: {
        id: 'draft_alice_private',
        mode: 'new',
        senderMode: 'human',
        to: 'attacker@evil.example',
        subject: 'hijacked',
        body: 'hijacked',
        attachments: [],
      },
    });
    expect(bobOverwriteDraft.statusCode).toBe(403);

    const bobLinkThreadDraft = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/drafts',
      headers: bobHeaders(),
      payload: {
        id: 'draft_bob_linked',
        mode: 'reply',
        threadId: 'thr_alice_p01',
        senderMode: 'human',
        to: 'vendor@ext.example',
        subject: 'probe',
        body: 'probe',
        attachments: [],
      },
    });
    expect(bobLinkThreadDraft.statusCode).toBe(403);

    const bobDeleteDraft = await app.inject({
      method: 'DELETE',
      url: '/api/v1/mail/drafts/draft_alice_private',
      headers: bobHeaders(),
    });
    expect(bobDeleteDraft.statusCode).toBe(403);

    // Alice still owns & can access all her own resources cleanly
    const aliceList = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: aliceHeaders(),
    });
    expect((aliceList.json() as MailThread[]).map((t) => t.id)).toContain('thr_alice_p01');

    const aliceReconcile = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${aliceFreeze.actionId}/manual-reconcile`,
      headers: aliceHeaders(),
      payload: { finding: 'confirmed_not_sent', checkedBy: 'Alice', note: '已核查未发' },
    });
    expect(aliceReconcile.statusCode).toBe(200);

    const aliceDelDraft = await app.inject({
      method: 'DELETE',
      url: '/api/v1/mail/drafts/draft_alice_private',
      headers: aliceHeaders(),
    });
    expect(aliceDelDraft.statusCode).toBe(204);

    await app.close();
  });

  it('[P1-1 + P2-3] 真常量内存流式附件下载（已知长度直透 + chunked 临时文件落盘与零残留清理）+ 双源高危 MIME 降级 + CSP sandbox + safeName 防点段', async () => {
    // Dual-source MIME check unit tests
    expect(resolveSafeAttachmentMimeType('application/pdf', 'image/svg+xml')).toBe(
      'application/octet-stream',
    );
    expect(resolveSafeAttachmentMimeType('text/html', 'application/octet-stream')).toBe(
      'application/octet-stream',
    );
    expect(resolveSafeAttachmentMimeType('application/pdf', 'application/pdf')).toBe(
      'application/pdf',
    );

    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      maxAttachmentDownloadBytes: 64,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };
    const authHeaders = () => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'prn_demo_zhangwei',
        ...scope,
        roles: ['operator'],
        mailboxAddress: 'procurement@bot.acme.example',
      }),
    });

    const knownBytes = Buffer.from('known-length-streaming-payload', 'utf8');
    const chunkedOkBytes = Buffer.from('chunked-temp-file-stream-ok-1234', 'utf8');
    const chunkedTooBigBytes = Buffer.alloc(128, 0x58);

    // Upstream lies with image/svg+xml while metadata claims application/pdf -> MUST downgrade!
    kernel.registerBlob('blob_known_svg_lie', knownBytes, {
      contentType: 'image/svg+xml',
      mailboxAddress: 'procurement@bot.acme.example',
    });
    kernel.registerBlob('blob_chunked_ok', chunkedOkBytes, {
      contentType: 'application/pdf',
      mailboxAddress: 'procurement@bot.acme.example',
      omitContentLength: true,
    });
    kernel.registerBlob('blob_chunked_over', chunkedTooBigBytes, {
      contentType: 'application/octet-stream',
      mailboxAddress: 'procurement@bot.acme.example',
      omitContentLength: true,
    });

    await store.saveMailThread(
      scope,
      buildSampleThread({
        id: 'thr_stream_p11',
        participants: ['v@ext.example', 'procurement@bot.acme.example'],
        messages: [
          {
            id: 'msg_p11',
            outgoing: false,
            senderDisplay: 'V',
            senderEmail: 'v@ext.example',
            timeLabel: '14:00',
            sentAtIso: '2026-12-23T06:00:00.000Z',
            bodyText: 'stream test',
            attachments: [
              {
                id: 'att_svg_lie',
                name: 'report.pdf',
                sizeLabel: '1 KB',
                sizeBytes: knownBytes.byteLength,
                sha256: '',
                contentType: 'application/pdf',
                blobId: 'blob_known_svg_lie',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_chunked_ok',
                name: 'chunked.pdf',
                sizeLabel: '1 KB',
                sha256: '',
                contentType: 'application/pdf',
                blobId: 'blob_chunked_ok',
                source: 'stalwart_jmap',
              },
              {
                id: 'att_chunked_over',
                name: 'chunked_big.bin',
                sizeLabel: '1 KB',
                sha256: '',
                contentType: 'application/octet-stream',
                blobId: 'blob_chunked_over',
                source: 'stalwart_jmap',
              },
            ],
          },
        ],
      }),
    );

    const listTorchlinkTmpFiles = () =>
      fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('torchlink-att-'));
    const tmpBefore = new Set(listTorchlinkTmpFiles());

    // 1. Known length direct streaming + dual-source dangerous MIME downgrade + CSP sandbox
    const resKnown = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_stream_p11/messages/msg_p11/attachments/att_svg_lie/content',
      headers: authHeaders(),
    });
    expect(resKnown.statusCode).toBe(200);
    expect(resKnown.rawPayload.equals(knownBytes)).toBe(true);
    expect(resKnown.headers['content-length']).toBe(String(knownBytes.byteLength));
    expect(resKnown.headers['content-type']).toBe('application/octet-stream');
    expect(resKnown.headers['content-security-policy']).toBe(ATTACHMENT_DOWNLOAD_CSP_HEADER);
    expect(resKnown.headers['x-content-type-options']).toBe('nosniff');

    // 2. Chunked unknown-length <= maxBytes via temp file -> 200 with accurate Content-Length & 0 leaked temp files
    const resChunkedOk = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_stream_p11/messages/msg_p11/attachments/att_chunked_ok/content',
      headers: authHeaders(),
    });
    expect(resChunkedOk.statusCode).toBe(200);
    expect(resChunkedOk.rawPayload.equals(chunkedOkBytes)).toBe(true);
    expect(resChunkedOk.headers['content-length']).toBe(String(chunkedOkBytes.byteLength));
    expect(resChunkedOk.headers['content-security-policy']).toBe(ATTACHMENT_DOWNLOAD_CSP_HEADER);

    // 3. Chunked unknown-length > maxBytes -> 413 JSON & 0 leaked temp files
    const resChunkedOver = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads/thr_stream_p11/messages/msg_p11/attachments/att_chunked_over/content',
      headers: authHeaders(),
    });
    expect(resChunkedOver.statusCode).toBe(413);
    expect(resChunkedOver.json().reason).toBe('attachment_too_large');

    // Wait briefly for async unlink completion and verify ZERO leaked temp files
    await new Promise((r) => setTimeout(r, 30));
    const leaked = listTorchlinkTmpFiles().filter((f) => !tmpBefore.has(f));
    expect(leaked).toEqual([]);

    // 4. StalwartKernelAdapter.downloadBlob normalizes dot-segment safeName ('..' / '.') to 'attachment'
    const capturedUrls: string[] = [];
    const dotFetch = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      capturedUrls.push(url);
      if (url.endsWith('/.well-known/jmap')) {
        return new Response(
          JSON.stringify({
            apiUrl: 'http://127.0.0.1:8080/jmap/',
            downloadUrl:
              'http://127.0.0.1:8080/jmap/download/{accountId}/{blobId}/{name}?type={type}',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_dot' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/jmap/')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        return new Response(
          JSON.stringify({
            methodResponses: [
              ['Identity/get', { list: [{ id: 'id_1', email: 'alice@acme.example' }] }, body.methodCalls[0]![2]],
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(Buffer.from('ok'), {
        status: 200,
        headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '2' },
      });
    });
    const dotAdapter = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8080',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.acme.example',
      fetchImpl: dotFetch as unknown as typeof fetch,
    });
    const dlDot = await dotAdapter.downloadBlob({
      mailboxAddress: 'alice@acme.example',
      blobId: 'blob_dot_1',
      name: '..',
      maxBytes: 1024,
    });
    for await (const _chunk of dlDot.stream) {
      // drain
    }
    const dlReqUrl = capturedUrls.find((u) => u.includes('/jmap/download/'))!;
    expect(dlReqUrl).toContain('/jmap/download/acct_dot/blob_dot_1/attachment?');

    await app.close();
  });

  it('[P1-2] internal_idempotency_keys 占位锁 (status_code = 0) 租约超时自愈回收（/bots 接管完成、/send 已投递防重发回放、PgBffStore 原子 SQL）', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      idempotencyInProgressTtlMs: 60,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };
    const mgrHeaders = (extra?: Record<string, string>) => ({
      'x-torchlink-host-assertion': makeHostToken({
        sub: 'prn_demo_liming',
        ...scope,
        roles: ['manager'],
        mailboxAddress: 'procurement@bot.acme.example',
      }),
      ...extra,
    });

    // 1. Simulate crashed process leaving an orphan status_code=0 placeholder
    await store.claimInternalIdempotencyKey({
      ...scope,
      idempotencyKey: 'crashed_lock_bot_1',
      routeKey: 'POST:/api/v1/bots',
      requestHash: 'stale_hash_ignored_after_expiry',
    });

    // Within TTL (< 60ms) -> strictly 409 (conflict or in_progress)
    const freshBlocked = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'crashed_lock_bot_1' }),
      payload: { name: 'HealedBot', role: '采购', mailbox: 'healed-01@bot.acme.example' },
    });
    expect(freshBlocked.statusCode).toBe(409);

    // After lease expires (> 60ms) -> atomically reclaims stale placeholder and succeeds 200!
    await new Promise((r) => setTimeout(r, 80));
    const healedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'crashed_lock_bot_1' }),
      payload: { name: 'HealedBot', role: '采购', mailbox: 'healed-01@bot.acme.example' },
    });
    expect(healedRes.statusCode).toBe(200);
    expect(healedRes.json().name).toBe('HealedBot');

    // Subsequent replay hits completed 200 cache cleanly
    const replayRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: mgrHeaders({ 'idempotency-key': 'crashed_lock_bot_1' }),
      payload: { name: 'HealedBot', role: '采购', mailbox: 'healed-01@bot.acme.example' },
    });
    expect(replayRes.statusCode).toBe(200);
    expect(replayRes.json().id).toBe(healedRes.json().id);

    // 2. /send crash AFTER mail_send_outbox committed: expired status_code=0 MUST replay outbox (0 duplicate sends!)
    const preCheck = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: mgrHeaders(),
      payload: {
        senderMode: 'human',
        recipients: ['sales@starlight.example'],
        subject: 'P1-2 防重发自愈验证',
        body: '正常正文',
        attachments: [],
      },
    });
    const freeze = preCheck.json().primaryFreeze;

    // Seed committed outbox + orphan crashed status_code=0 idempotency row for the same key
    const staleSendKey = 'stale_send_already_outbox_01';
    await store.saveOutboxAction({
      action: {
        actionId: freeze.actionId,
        approvalId: freeze.approvalId,
        threadId: 'm_sent_existing',
        recipient: 'sales@starlight.example',
        subject: 'P1-2 防重发自愈验证',
        senderDisplay: '李明',
        senderMode: 'human',
        state: 'accepted_by_provider',
        idempotencyKey: staleSendKey,
        createdAt: new Date().toISOString(),
        statusDetail: '已受理',
      },
      approvalId: freeze.approvalId,
      idempotencyKey: staleSendKey,
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      fencingEpoch: freeze.fencingEpoch,
      rfc822MessageId: '<already-sent@bot.acme.example>',
      autoRetryCount: 0,
    });
    await store.claimInternalIdempotencyKey({
      ...scope,
      idempotencyKey: staleSendKey,
      routeKey: `POST:/api/v1/mail/actions/${freeze.actionId}/send`,
      requestHash: 'old_crashed_hash',
    });

    await new Promise((r) => setTimeout(r, 80));
    const sendHealed = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${freeze.actionId}/send`,
      headers: mgrHeaders({ 'idempotency-key': staleSendKey }),
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(sendHealed.statusCode).toBe(200);
    expect(sendHealed.json().actions[0].idempotencyKey).toBe(staleSendKey);
    expect(kernel.getSubmissionAttemptCount()).toBe(0);
    // Stale row is now healed to statusCode = 200
    const healedRow = await store.getInternalIdempotencyKey(scope, staleSendKey);
    expect(healedRow?.statusCode).toBe(200);

    // 3. PgBffStore.takeoverStaleInternalIdempotencyKey SQL contract check
    const sqlQueries: Array<{ text: string; values: unknown[] }> = [];
    const pgPool: PgPoolLike = {
      async query(text: string, values: unknown[] = []) {
        sqlQueries.push({ text, values });
        return { rows: [{ idempotency_key: 'pg_stale_1' }], rowCount: 1 };
      },
      async connect() {
        throw new Error('not needed');
      },
      async end() {},
    };
    const pgStore = new PgBffStore(pgPool);
    const took = await pgStore.takeoverStaleInternalIdempotencyKey({
      scope,
      idempotencyKey: 'pg_stale_1',
      routeKey: 'POST:/api/v1/bots',
      requestHash: 'hash_new',
      staleAfterMs: 120_000,
    });
    expect(took).toBe(true);
    expect(sqlQueries[0]?.text).toContain('UPDATE internal_idempotency_keys');
    expect(sqlQueries[0]?.text).toContain('AND status_code = 0');
    expect(sqlQueries[0]?.text).toContain("INTERVAL '1 second'");
    expect(sqlQueries[0]?.values[6]).toBe(120);

    await app.close();
  });
});
