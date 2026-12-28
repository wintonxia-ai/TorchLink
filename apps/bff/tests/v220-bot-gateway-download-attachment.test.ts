// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { describe, expect, it } from 'vitest';
import type { MailThread } from '@torchlink/core-sdk';
import {
  ATTACHMENT_DOWNLOAD_CSP_HEADER,
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  signHostAssertionJwt,
  StalwartKernelAdapter,
} from '../src';

const TEST_HS256_SECRET = 'torchlink-v220-bot-gateway-download-att-secret-32ch!';

function makeHostToken(scope: { tenantId: string; legalEntityId: string; projectId: string }) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: `usr_v220_${scope.tenantId}_${scope.legalEntityId}`,
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      roles: ['manager'],
      name: '测试管理员',
      orgName: '测试企业有限公司',
      iat: now,
      exp: now + 60,
      jti: `jti_v220_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

function buildThread(overrides: Partial<MailThread> & { id: string }): MailThread {
  return {
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '合作同事',
    fromEmail: 'colleague@partner.example',
    participants: ['colleague@partner.example', 'bot-a@company.example'],
    timeLabel: '10:00',
    subject: '送审稿附件',
    snippet: '请查收送审稿',
    verificationLevel: 'E1',
    verifyLabel: '域认证通过 · 代表权未核实',
    botHandling: true,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [],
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

async function createAndIssueBot(
  app: Awaited<ReturnType<typeof createBffServer>>['app'],
  scope: { tenantId: string; legalEntityId: string; projectId: string },
  name: string,
  mailbox: string,
): Promise<{ botId: string; credential: string }> {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/v1/bots',
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    payload: { name, role: '增长与法务协同', mailbox },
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
    payload: { label: `v220-${name}` },
  });
  expect(issueRes.statusCode).toBe(200);
  const credential = (issueRes.json() as { gatewayToken: string }).gatewayToken;
  return { botId, credential };
}

describe('TorchLink V2.20 BFF: Bot Gateway Attachment Metadata & Authorized Streaming Download', () => {
  it('exposes complete attachment metadata in list_threads/read_thread, streams exact bytes with security headers & real SHA-256, and logs metadata-only audit events', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_v220_main',
      legalEntityId: 'le_v220_main',
      projectId: 'proj_v220_main',
    };

    try {
      const botA = await createAndIssueBot(app, scope, 'BotA 审稿官', 'bot-a@company.example');

      // Seed real binary .docx + .md inbound email (simulating JMAP inbound with non-hex blobId in sha256)
      const docxBytes = Buffer.concat([
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00, 0x00, 0xff, 0xfe, 0x7f]),
        Buffer.from('word/document.xml<w:document>V2.20 送审稿正文</w:document>', 'utf8'),
        crypto.randomBytes(1024),
      ]);
      const mdBytes = Buffer.from('# 送审稿摘要\n\n- 支持 Bot 端到端下载收件箱附件\n', 'utf8');
      const expectedDocxSha = crypto.createHash('sha256').update(docxBytes).digest('hex');
      const expectedMdSha = crypto.createHash('sha256').update(mdBytes).digest('hex');

      kernel.registerBlob('blob_v220_docx_01', docxBytes, {
        contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        mailboxAddress: 'bot-a@company.example',
      });
      kernel.registerBlob('blob_v220_md_02', mdBytes, {
        contentType: 'text/markdown',
        mailboxAddress: 'bot-a@company.example',
      });

      kernel.receiveInboundExternalEmail({
        id: 'msg_in_v220_01',
        rfc822MessageId: '<v220-in-01@partner.example>',
        fromName: '合作同事',
        fromEmail: 'colleague@partner.example',
        toEmail: 'bot-a@company.example',
        subject: 'V2.20 合作协议送审稿',
        bodyText: '请查收附件中的 Word 送审稿与 Markdown 摘要。',
        sentAtIso: '2026-12-28T01:00:00.000Z',
        attachments: [
          {
            id: 'att_v220_docx',
            name: '合作协议_送审稿.docx',
            sizeLabel: '2 KB',
            sizeBytes: docxBytes.byteLength,
            // Deliberately non-SHA256 (like real Stalwart JMAP raw blobId) to verify real SHA-256 computation!
            sha256: 'blob_v220_docx_01',
            contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            blobId: 'blob_v220_docx_01',
            source: 'stalwart_jmap',
          },
          {
            id: 'att_v220_md',
            name: '审稿说明.md',
            sizeLabel: '1 KB',
            sizeBytes: mdBytes.byteLength,
            sha256: expectedMdSha,
            contentType: 'text/markdown',
            blobId: 'blob_v220_md_02',
            source: 'stalwart_jmap',
          },
        ],
        rawHeaders: [],
      });

      // 1. list_threads syncs inbound email and exposes attachment metadata
      const listRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { folder: 'inbox', limit: 20 } },
      });
      expect(listRes.statusCode).toBe(200);
      const listBody = listRes.json() as {
        result: {
          threads: Array<{
            threadId: string;
            latestMessageId: string;
            hasAttachments: boolean;
            attachmentCount: number;
            attachments: Array<{
              threadId: string;
              messageId: string;
              attachmentId: string;
              filename: string;
              contentType: string;
              sizeBytes: number;
              downloadable: boolean;
            }>;
          }>;
        };
      };
      expect(listBody.result.threads).toHaveLength(1);
      const threadSummary = listBody.result.threads[0]!;
      expect(threadSummary.hasAttachments).toBe(true);
      expect(threadSummary.attachmentCount).toBe(2);
      expect(threadSummary.latestMessageId).toBe('msg_in_v220_01');
      expect(threadSummary.attachments[0]).toMatchObject({
        threadId: threadSummary.threadId,
        messageId: 'msg_in_v220_01',
        attachmentId: 'att_v220_docx',
        filename: '合作协议_送审稿.docx',
        contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        sizeBytes: docxBytes.byteLength,
        downloadable: true,
      });

      // 2. read_thread exposes messageId, threadId & attachmentId/filename/contentType/sizeBytes
      const readRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_thread', params: { threadId: threadSummary.threadId } },
      });
      expect(readRes.statusCode).toBe(200);
      const readBody = readRes.json() as {
        result: {
          thread: {
            threadId: string;
            messages: Array<{
              id: string;
              messageId: string;
              threadId: string;
              attachments: Array<{
                id: string;
                attachmentId: string;
                name: string;
                filename: string;
                contentType: string;
                sizeBytes: number;
                downloadable: boolean;
              }>;
            }>;
          };
        };
      };
      const msg = readBody.result.thread.messages[0]!;
      expect(msg.messageId).toBe('msg_in_v220_01');
      expect(msg.threadId).toBe(threadSummary.threadId);
      expect(msg.attachments).toHaveLength(2);
      expect(msg.attachments[0]).toMatchObject({
        id: 'att_v220_docx',
        attachmentId: 'att_v220_docx',
        name: '合作协议_送审稿.docx',
        filename: '合作协议_送审稿.docx',
        contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        sizeBytes: docxBytes.byteLength,
        downloadable: true,
      });

      // 3. Download .docx WITHOUT threadId (Case 2: computes real SHA-256 over stream)
      const docxRes = await app.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/msg_in_v220_01/attachments/att_v220_docx/content`,
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(docxRes.statusCode).toBe(200);
      expect(Buffer.compare(docxRes.rawPayload, docxBytes)).toBe(0);
      expect(docxRes.headers['content-type']).toBe(
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      );
      expect(docxRes.headers['x-torchlink-attachment-sha256']).toBe(expectedDocxSha);
      expect(docxRes.headers['x-content-type-options']).toBe('nosniff');
      expect(docxRes.headers['content-security-policy']).toBe(ATTACHMENT_DOWNLOAD_CSP_HEADER);
      expect(docxRes.headers['cache-control']).toBe('private, no-store');
      expect(String(docxRes.headers['content-disposition'])).toContain('attachment;');
      expect(String(docxRes.headers['content-disposition'])).toContain("filename*=UTF-8''");
      expect(String(docxRes.headers['content-disposition'])).toContain(
        encodeURIComponent('合作协议_送审稿.docx'),
      );

      // 4. Download .md WITH ?threadId=... (Case 1: known length + stored 64-hex SHA-256)
      const mdRes = await app.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/msg_in_v220_01/attachments/att_v220_md/content?threadId=${encodeURIComponent(threadSummary.threadId)}`,
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(mdRes.statusCode).toBe(200);
      expect(Buffer.compare(mdRes.rawPayload, mdBytes)).toBe(0);
      expect(mdRes.headers['content-type']).toBe('text/markdown');
      expect(mdRes.headers['x-torchlink-attachment-sha256']).toBe(expectedMdSha);

      // 5. Verify audit log records ONLY metadata (ZERO binary bytes / ZERO base64)
      const audits = await store.listAuditEvents(scope);
      const downloadAudits = audits.filter((e) => e.eventType === 'bot_gateway.download_attachment');
      expect(downloadAudits).toHaveLength(2);
      expect(downloadAudits[0]!.payload).toMatchObject({
        botId: botA.botId,
        messageId: 'msg_in_v220_01',
        attachmentId: 'att_v220_docx',
        filename: '合作协议_送审稿.docx',
        contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        sizeBytes: docxBytes.byteLength,
        sha256: expectedDocxSha,
      });
      const serializedAudits = JSON.stringify(downloadAudits);
      expect(serializedAudits).not.toContain(docxBytes.toString('base64'));
      expect(serializedAudits).not.toContain(mdBytes.toString('base64'));
      expect(serializedAudits).not.toContain('V2.20 送审稿正文');
      expect(serializedAudits).not.toContain('contentBase64');
    } finally {
      await app.close();
    }
  });

  it('strictly blocks cross-tenant, cross-legal-entity, human private mailbox, and peer Bot attachment downloads with zero existence oracle', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = { tenantId: 'tnt_iso_a', legalEntityId: 'le_iso_1', projectId: 'proj_iso_1' };
    const scopeOtherLe = { tenantId: 'tnt_iso_a', legalEntityId: 'le_iso_2', projectId: 'proj_iso_1' };
    const scopeOtherTenant = { tenantId: 'tnt_iso_b', legalEntityId: 'le_iso_b', projectId: 'proj_iso_b' };

    try {
      const botA = await createAndIssueBot(app, scopeA, 'BotA', 'bota@company.example');
      const botB = await createAndIssueBot(app, scopeA, 'BotB', 'botb@company.example');
      const botOtherLe = await createAndIssueBot(app, scopeOtherLe, 'BotLE2', 'botle2@company.example');
      const botOtherTenant = await createAndIssueBot(
        app,
        scopeOtherTenant,
        'BotTenantB',
        'bot-tnt-b@other.example',
      );

      const secretBytes = Buffer.from('CONFIDENTIAL_ATTACHMENT_PAYLOAD', 'utf8');
      const secretSha = crypto.createHash('sha256').update(secretBytes).digest('hex');
      kernel.registerBlob('blob_human_secret', secretBytes, {
        contentType: 'application/pdf',
        mailboxAddress: 'alice@company.example',
      });
      kernel.registerBlob('blob_botb_secret', secretBytes, {
        contentType: 'application/pdf',
        mailboxAddress: 'botb@company.example',
      });

      // Human private thread in scopeA
      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'thr_human_private',
          participants: ['vendor@ext.example', 'alice@company.example'],
          botHandling: false,
          botId: undefined,
          messages: [
            {
              id: 'msg_human_secret',
              outgoing: false,
              senderDisplay: '外部供应商',
              senderEmail: 'vendor@ext.example',
              timeLabel: '09:00',
              sentAtIso: '2026-12-28T01:00:00.000Z',
              bodyText: '人类私人报价',
              attachments: [
                {
                  id: 'att_human_secret',
                  name: '人类机密报价.pdf',
                  sizeLabel: '1 KB',
                  sizeBytes: secretBytes.byteLength,
                  sha256: secretSha,
                  contentType: 'application/pdf',
                  blobId: 'blob_human_secret',
                  source: 'stalwart_jmap',
                },
              ],
            },
          ],
        }),
      );

      // BotB thread in scopeA
      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'thr_botb_private',
          botId: botB.botId,
          participants: ['vip@ext.example', 'botb@company.example'],
          messages: [
            {
              id: 'msg_botb_secret',
              outgoing: false,
              senderDisplay: 'VIP 客户',
              senderEmail: 'vip@ext.example',
              timeLabel: '09:30',
              sentAtIso: '2026-12-28T01:30:00.000Z',
              bodyText: 'BotB 专属合同',
              attachments: [
                {
                  id: 'att_botb_secret',
                  name: 'BotB合同.pdf',
                  sizeLabel: '1 KB',
                  sizeBytes: secretBytes.byteLength,
                  sha256: secretSha,
                  contentType: 'application/pdf',
                  blobId: 'blob_botb_secret',
                  source: 'stalwart_jmap',
                },
              ],
            },
          ],
        }),
      );

      // 1. BotA -> Human private attachment (with & without threadId + nonexistent oracle check)
      const botToHumanWithThread = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_human_secret/attachments/att_human_secret/content?threadId=thr_human_private',
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(botToHumanWithThread.statusCode).toBe(403);
      expect(botToHumanWithThread.body).not.toContain('CONFIDENTIAL_ATTACHMENT_PAYLOAD');

      const botToHumanOracle = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/nonexistent/attachments/nonexistent/content?threadId=thr_human_private',
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(botToHumanOracle.statusCode).toBe(403);

      const botToHumanNoThread = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_human_secret/attachments/att_human_secret/content',
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(botToHumanNoThread.statusCode).toBe(404);
      expect(botToHumanNoThread.body).not.toContain('CONFIDENTIAL_ATTACHMENT_PAYLOAD');

      // 2. BotA -> Peer BotB attachment in same scope
      const botAToBotBWithThread = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content?threadId=thr_botb_private',
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(botAToBotBWithThread.statusCode).toBe(403);

      const botAToBotBNoThread = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content',
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(botAToBotBNoThread.statusCode).toBe(404);

      // 3. Cross-legal-entity Bot -> BotB attachment
      const crossLeRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content?threadId=thr_botb_private',
        headers: { Authorization: `Bearer ${botOtherLe.credential}` },
      });
      expect(crossLeRes.statusCode).toBe(404);

      // 4. Cross-tenant Bot -> BotB attachment
      const crossTenantRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content',
        headers: { Authorization: `Bearer ${botOtherTenant.credential}` },
      });
      expect(crossTenantRes.statusCode).toBe(404);

      // 5. Anti-impersonation: BotA passing ?botId=botB
      const impersonateRes = await app.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content?botId=${encodeURIComponent(botB.botId)}`,
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(impersonateRes.statusCode).toBe(403);
      expect(impersonateRes.json().blockedBy).toBe('bot_credential_scope_mismatch');

      // 6. Sanity check: BotB itself CAN download its own attachment -> 200
      const botBSelfRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_botb_secret/attachments/att_botb_secret/content',
        headers: { Authorization: `Bearer ${botB.credential}` },
      });
      expect(botBSelfRes.statusCode).toBe(200);
      expect(botBSelfRes.rawPayload.equals(secretBytes)).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('rejects missing/invalid/revoked/stopped Bot credentials (401/403) and allows download even when BFF_AUTO_SEND_LOCKED_ON_BOOT=true', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_v220_auth',
      legalEntityId: 'le_v220_auth',
      projectId: 'proj_v220_auth',
    };

    const prevAutoSendLock = process.env.BFF_AUTO_SEND_LOCKED_ON_BOOT;
    try {
      const bot = await createAndIssueBot(app, scope, 'AuthBot', 'auth-bot@company.example');
      const payload = Buffer.from('Read-only attachment content', 'utf8');
      const sha = crypto.createHash('sha256').update(payload).digest('hex');
      kernel.registerBlob('blob_auth_ok', payload, {
        contentType: 'text/plain',
        mailboxAddress: 'auth-bot@company.example',
      });

      await store.saveMailThread(
        scope,
        buildThread({
          id: 'thr_auth_bot',
          botId: bot.botId,
          participants: ['sender@ext.example', 'auth-bot@company.example'],
          messages: [
            {
              id: 'msg_auth_1',
              outgoing: false,
              senderDisplay: '发件人',
              senderEmail: 'sender@ext.example',
              timeLabel: '11:00',
              sentAtIso: '2026-12-28T03:00:00.000Z',
              bodyText: '测试读附件',
              attachments: [
                {
                  id: 'att_auth_1',
                  name: 'readme.txt',
                  sizeLabel: '1 KB',
                  sizeBytes: payload.byteLength,
                  sha256: sha,
                  contentType: 'text/plain',
                  blobId: 'blob_auth_ok',
                  source: 'stalwart_jmap',
                },
              ],
            },
          ],
        }),
      );

      // 1. Missing credential -> 401
      const noAuth = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
      });
      expect(noAuth.statusCode).toBe(401);

      // 2. Invalid credential -> 401
      const badAuth = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
        headers: { Authorization: 'Bearer tlbot_invalid_credential_0000' },
      });
      expect(badAuth.statusCode).toBe(401);

      // 3. BFF_AUTO_SEND_LOCKED_ON_BOOT=true does NOT block reading/downloading attachments -> 200
      process.env.BFF_AUTO_SEND_LOCKED_ON_BOOT = 'true';
      const lockedBootDownload = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(lockedBootDownload.statusCode).toBe(200);
      expect(lockedBootDownload.rawPayload.equals(payload)).toBe(true);

      // 4. Rotate credential -> old credential immediately rejected (401)
      const rotateRes = await app.inject({
        method: 'POST',
        url: `/api/v1/bots/${bot.botId}/gateway-token/issue`,
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: { label: 'rotated' },
      });
      expect(rotateRes.statusCode).toBe(200);
      const newCred = (rotateRes.json() as { gatewayToken: string }).gatewayToken;

      const revokedRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(revokedRes.statusCode).toBe(401);
      expect(revokedRes.json().blockedBy).toBe('bot_credential_revoked');

      // New credential works
      const newCredRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
        headers: { Authorization: `Bearer ${newCred}` },
      });
      expect(newCredRes.statusCode).toBe(200);

      // 5. Stop Bot -> new credential immediately blocked (401/403)
      const stopRes = await app.inject({
        method: 'POST',
        url: `/api/v1/bots/${bot.botId}/stop-and-handover`,
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: { successorType: 'none', reason: 'V2.20 停用拦截测试' },
      });
      expect(stopRes.statusCode).toBe(200);

      const postStopRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_auth_1/attachments/att_auth_1/content',
        headers: { Authorization: `Bearer ${newCred}` },
      });
      expect([401, 403]).toContain(postStopRes.statusCode);
    } finally {
      if (prevAutoSendLock === undefined) {
        delete process.env.BFF_AUTO_SEND_LOCKED_ON_BOOT;
      } else {
        process.env.BFF_AUTO_SEND_LOCKED_ON_BOOT = prevAutoSendLock;
      }
      await app.close();
    }
  });

  it('downgrades dangerous MIME (text/html, image/svg+xml), enforces metadata/stream/chunked size caps (413) with zero temp file residue, and enforces per-Bot rate limit (429)', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const maxBytes = 4096; // 4 KiB deterministic cap for fast test
    const { app } = await createBffServer({
      store,
      kernel,
      maxAttachmentDownloadBytes: maxBytes,
      attachmentDownloadRateLimitPerMin: 20,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'tnt_v220_sec',
      legalEntityId: 'le_v220_sec',
      projectId: 'proj_v220_sec',
    };

    try {
      const bot = await createAndIssueBot(app, scope, 'SecBot', 'sec-bot@company.example');

      const htmlBytes = Buffer.from('<html><script>alert(1)</script></html>', 'utf8');
      const svgBytes = Buffer.from('<svg onload="alert(1)"></svg>', 'utf8');
      const bigBytes = crypto.randomBytes(maxBytes + 512);
      const smallChunkedBytes = Buffer.from('Chunked small valid payload', 'utf8');

      kernel.registerBlob('blob_html', htmlBytes, {
        contentType: 'text/html',
        mailboxAddress: 'sec-bot@company.example',
      });
      kernel.registerBlob('blob_svg_spoof', svgBytes, {
        contentType: 'image/svg+xml',
        mailboxAddress: 'sec-bot@company.example',
      });
      kernel.registerBlob('blob_big_known', bigBytes, {
        contentType: 'application/octet-stream',
        mailboxAddress: 'sec-bot@company.example',
      });
      kernel.registerBlob('blob_big_chunked', bigBytes, {
        contentType: 'application/octet-stream',
        mailboxAddress: 'sec-bot@company.example',
        omitContentLength: true,
      });
      kernel.registerBlob('blob_small_chunked', smallChunkedBytes, {
        contentType: 'text/plain',
        mailboxAddress: 'sec-bot@company.example',
        omitContentLength: true,
      });

      await store.saveMailThread(
        scope,
        buildThread({
          id: 'thr_sec_bot',
          botId: bot.botId,
          participants: ['ext@example.com', 'sec-bot@company.example'],
          messages: [
            {
              id: 'msg_sec_1',
              outgoing: false,
              senderDisplay: '外部发件人',
              senderEmail: 'ext@example.com',
              timeLabel: '12:00',
              sentAtIso: '2026-12-28T04:00:00.000Z',
              bodyText: '安全边界测试',
              attachments: [
                {
                  id: 'att_html',
                  name: 'page.html',
                  sizeLabel: '1 KB',
                  sizeBytes: htmlBytes.byteLength,
                  sha256: crypto.createHash('sha256').update(htmlBytes).digest('hex'),
                  contentType: 'text/html',
                  blobId: 'blob_html',
                  source: 'stalwart_jmap',
                },
                {
                  id: 'att_svg',
                  name: 'logo.svg',
                  sizeLabel: '1 KB',
                  sizeBytes: svgBytes.byteLength,
                  sha256: crypto.createHash('sha256').update(svgBytes).digest('hex'),
                  // Metadata claims image/png, upstream returns image/svg+xml -> dual-source check MUST downgrade!
                  contentType: 'image/png',
                  blobId: 'blob_svg_spoof',
                  source: 'stalwart_jmap',
                },
                {
                  id: 'att_meta_too_big',
                  name: 'meta-huge.bin',
                  sizeLabel: '100 MB',
                  sizeBytes: maxBytes + 1,
                  sha256: 'blob_big_known',
                  contentType: 'application/octet-stream',
                  blobId: 'blob_big_known',
                  source: 'stalwart_jmap',
                },
                {
                  id: 'att_stream_too_big',
                  name: 'stream-huge.bin',
                  sizeLabel: '1 KB',
                  sizeBytes: 128, // Under-declared metadata, real known length > maxBytes
                  sha256: 'blob_big_known',
                  contentType: 'application/octet-stream',
                  blobId: 'blob_big_known',
                  source: 'stalwart_jmap',
                },
                {
                  id: 'att_chunked_too_big',
                  name: 'chunked-huge.bin',
                  sizeLabel: '1 KB',
                  sizeBytes: 128, // Under-declared metadata, unknown-length chunked stream > maxBytes
                  sha256: 'blob_big_chunked',
                  contentType: 'application/octet-stream',
                  blobId: 'blob_big_chunked',
                  source: 'stalwart_jmap',
                },
                {
                  id: 'att_chunked_ok',
                  name: 'chunked-ok.txt',
                  sizeLabel: '1 KB',
                  sizeBytes: smallChunkedBytes.byteLength,
                  sha256: 'blob_small_chunked',
                  contentType: 'text/plain',
                  blobId: 'blob_small_chunked',
                  source: 'stalwart_jmap',
                },
              ],
            },
          ],
        }),
      );

      // 1. Dangerous MIME downgrade (text/html & dual-source image/svg+xml -> application/octet-stream)
      const htmlRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_html/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(htmlRes.statusCode).toBe(200);
      expect(htmlRes.headers['content-type']).toBe('application/octet-stream');
      expect(htmlRes.headers['content-security-policy']).toBe(ATTACHMENT_DOWNLOAD_CSP_HEADER);

      const svgRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_svg/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(svgRes.statusCode).toBe(200);
      expect(svgRes.headers['content-type']).toBe('application/octet-stream');

      // 2. Metadata size cap -> 413
      const metaBigRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_meta_too_big/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(metaBigRes.statusCode).toBe(413);
      expect(metaBigRes.json().blockedBy).toBe('attachment_too_large');

      // 3. Real known Content-Length > cap -> 413
      const streamBigRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_stream_too_big/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(streamBigRes.statusCode).toBe(413);

      // 4. Chunked unknown-length stream > cap -> 413 + ZERO leftover temp files
      const tmpFilesBefore = new Set(
        fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('torchlink-bot-att-')),
      );
      const chunkedBigRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_chunked_too_big/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(chunkedBigRes.statusCode).toBe(413);
      const tmpFilesAfterBig = fs
        .readdirSync(os.tmpdir())
        .filter((f) => f.startsWith('torchlink-bot-att-') && !tmpFilesBefore.has(f));
      expect(tmpFilesAfterBig).toEqual([]);

      // 5. Chunked unknown-length stream <= cap -> 200 + real SHA-256 + ZERO leftover temp files
      const chunkedOkRes = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_sec_1/attachments/att_chunked_ok/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(chunkedOkRes.statusCode).toBe(200);
      expect(chunkedOkRes.rawPayload.equals(smallChunkedBytes)).toBe(true);
      expect(chunkedOkRes.headers['x-torchlink-attachment-sha256']).toBe(
        crypto.createHash('sha256').update(smallChunkedBytes).digest('hex'),
      );
      // Allow async close/unlink callback to settle
      await new Promise((r) => setTimeout(r, 50));
      const tmpFilesAfterOk = fs
        .readdirSync(os.tmpdir())
        .filter((f) => f.startsWith('torchlink-bot-att-') && !tmpFilesBefore.has(f));
      expect(tmpFilesAfterOk).toEqual([]);
    } finally {
      await app.close();
    }

    // 6. Per-Bot rate limit (429) boundary on dedicated BFF instance
    const rlStore = new InMemoryTransactionalStore();
    const rlKernel = new InMemoryStalwartAdapter();
    const { app: rlApp } = await createBffServer({
      store: rlStore,
      kernel: rlKernel,
      attachmentDownloadRateLimitPerMin: 2,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });
    try {
      const bot = await createAndIssueBot(rlApp, scope, 'RateLimitBot', 'rl-bot@company.example');
      const data = Buffer.from('rate limit check', 'utf8');
      const sha = crypto.createHash('sha256').update(data).digest('hex');
      rlKernel.registerBlob('blob_rl', data, {
        contentType: 'text/plain',
        mailboxAddress: 'rl-bot@company.example',
      });
      await rlStore.saveMailThread(
        scope,
        buildThread({
          id: 'thr_rl',
          botId: bot.botId,
          participants: ['ext@example.com', 'rl-bot@company.example'],
          messages: [
            {
              id: 'msg_rl',
              outgoing: false,
              senderDisplay: 'ext',
              senderEmail: 'ext@example.com',
              timeLabel: '12:00',
              sentAtIso: '2026-12-28T04:00:00.000Z',
              bodyText: 'rl',
              attachments: [
                {
                  id: 'att_rl',
                  name: 'rl.txt',
                  sizeLabel: '1 KB',
                  sizeBytes: data.byteLength,
                  sha256: sha,
                  contentType: 'text/plain',
                  blobId: 'blob_rl',
                  source: 'stalwart_jmap',
                },
              ],
            },
          ],
        }),
      );

      const r1 = await rlApp.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_rl/attachments/att_rl/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      const r2 = await rlApp.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_rl/attachments/att_rl/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      const r3 = await rlApp.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_rl/attachments/att_rl/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(r1.statusCode).toBe(200);
      expect(r2.statusCode).toBe(200);
      expect(r3.statusCode).toBe(429);
      expect(r3.headers['retry-after']).toBeDefined();
      expect(r3.json().blockedBy).toBe('rate_limit_exceeded');
    } finally {
      await rlApp.close();
    }
  });

  it('extracts multipart/mixed attachments from StalwartKernelAdapter JMAP sync and streams via Bot Gateway with origin anchoring & redirect:error', async () => {
    const docxBytes = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04]),
      Buffer.from('Stalwart JMAP real multipart/mixed .docx payload', 'utf8'),
    ]);
    const pdfBytes = Buffer.from('%PDF-1.7\nStalwart JMAP bodyStructure attachment\n', 'utf8');
    const seenDownloadRedirectModes: Array<string | undefined> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/.well-known/jmap')) {
        return new Response(
          JSON.stringify({
            apiUrl: 'https://public-mail.example/jmap/',
            downloadUrl: 'https://public-mail.example/jmap/download/{accountId}/{blobId}/{name}?type={type}',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_bot_jmap' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'http://127.0.0.1:8080/jmap/') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [method, _args, callId] of body.methodCalls) {
          if (method === 'Mailbox/get') {
            methodResponses.push([
              'Mailbox/get',
              { list: [{ id: 'mb_inbox', role: 'inbox' }] },
              callId,
            ]);
          } else if (method === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              { list: [{ id: 'id_bot', email: 'jmap-bot@company.example' }] },
              callId,
            ]);
          } else if (method === 'Email/query') {
            methodResponses.push(['Email/query', { ids: ['e_jmap_1'] }, callId]);
          } else if (method === 'Email/get') {
            methodResponses.push([
              'Email/get',
              {
                list: [
                  {
                    id: 'e_jmap_1',
                    messageId: ['jmap-mixed-01@partner.example'],
                    from: [{ name: '评审同事', email: 'reviewer@partner.example' }],
                    to: [{ email: 'jmap-bot@company.example' }],
                    subject: 'JMAP multipart/mixed 双附件送审',
                    receivedAt: '2026-12-28T05:00:00.000Z',
                    textBody: [{ partId: 'p_text' }],
                    bodyValues: { p_text: { value: '请审阅附件中的 docx 与 pdf。' } },
                    headers: [],
                    attachments: [
                      {
                        blobId: 'Gb_docx_01',
                        partId: 'p_docx',
                        name: '方案终稿.docx',
                        size: docxBytes.byteLength,
                        type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                      },
                    ],
                    bodyStructure: {
                      type: 'multipart/mixed',
                      subParts: [
                        { partId: 'p_text', type: 'text/plain' },
                        {
                          partId: 'p_docx',
                          blobId: 'Gb_docx_01',
                          disposition: 'attachment',
                          name: '方案终稿.docx',
                          size: docxBytes.byteLength,
                          type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                        },
                        {
                          partId: 'p_pdf',
                          blobId: 'Gb_pdf_02',
                          disposition: 'attachment',
                          name: '补充附录.pdf',
                          size: pdfBytes.byteLength,
                          type: 'application/pdf',
                        },
                      ],
                    },
                  },
                ],
              },
              callId,
            ]);
          }
        }
        return new Response(JSON.stringify({ methodResponses }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.startsWith('http://127.0.0.1:8080/jmap/download/acc_bot_jmap/Gb_docx_01/')) {
        seenDownloadRedirectModes.push(init?.redirect);
        return new Response(docxBytes, {
          status: 200,
          headers: {
            'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'Content-Length': String(docxBytes.byteLength),
          },
        });
      }
      if (url.startsWith('http://127.0.0.1:8080/jmap/download/acc_bot_jmap/Gb_pdf_02/')) {
        seenDownloadRedirectModes.push(init?.redirect);
        return new Response(pdfBytes, {
          status: 200,
          headers: {
            'Content-Type': 'application/pdf',
            'Content-Length': String(pdfBytes.byteLength),
          },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const kernel = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8080',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: mockFetch,
    });
    const store = new InMemoryTransactionalStore();
    const scope = {
      tenantId: 'tnt_v220_jmap',
      legalEntityId: 'le_v220_jmap',
      projectId: 'proj_v220_jmap',
    };

    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    try {
      // Seed Bot directly in store so we don't hit Stalwart management API during unit test
      const botId = 'bot_jmap_v220';
      await store.saveBot({
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        stalwartAccountId: 'jmap-bot',
        fencingEpoch: 1,
        record: {
          id: botId,
          name: 'JMAP 审稿 Bot',
          status: 'active',
          internalId: 'TL-AGT-JMAP',
          org: '测试企业',
          role: '审稿',
          mailbox: 'jmap-bot@company.example',
          approver: '管理员',
          since: '2026-12-28',
          nationalAicSlot: { status: 'unassigned', note: '' },
          acpsSandbox: { formatValid: false, note: '' },
          e2PublicCard: {
            publisherDomain: 'company.example',
            verificationLevel: 'E2',
            selfAssertedNote: '自述',
            knownRevocationHistory: [],
          },
          allowed: [],
          forbidden: [],
          changes: [],
        },
      });
      const issueRes = await app.inject({
        method: 'POST',
        url: `/api/v1/bots/${botId}/gateway-token/issue`,
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: { label: 'jmap-v220' },
      });
      expect(issueRes.statusCode).toBe(200);
      const cred = (issueRes.json() as { gatewayToken: string }).gatewayToken;

      const listRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${cred}` },
        payload: { action: 'list_threads', params: { folder: 'inbox' } },
      });
      expect(listRes.statusCode).toBe(200);
      const threads = (listRes.json() as { result: { threads: Array<{ attachments: Array<{ attachmentId: string; filename: string; sizeBytes: number }> }> } }).result.threads;
      expect(threads).toHaveLength(1);
      expect(threads[0]!.attachments).toHaveLength(2);
      expect(threads[0]!.attachments.map((a) => a.filename)).toEqual(['方案终稿.docx', '补充附录.pdf']);

      const dlDocx = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/e_jmap_1/attachments/Gb_docx_01/content',
        headers: { Authorization: `Bearer ${cred}` },
      });
      expect(dlDocx.statusCode).toBe(200);
      expect(dlDocx.rawPayload.equals(docxBytes)).toBe(true);
      expect(dlDocx.headers['x-torchlink-attachment-sha256']).toBe(
        crypto.createHash('sha256').update(docxBytes).digest('hex'),
      );

      const dlPdf = await app.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/e_jmap_1/attachments/Gb_pdf_02/content',
        headers: { Authorization: `Bearer ${cred}` },
      });
      expect(dlPdf.statusCode).toBe(200);
      expect(dlPdf.rawPayload.equals(pdfBytes)).toBe(true);
      expect(seenDownloadRedirectModes).toEqual(['error', 'error']);
    } finally {
      await app.close();
    }
  });

  it('[P2-1/P2-7/P2-8] handles opaque 64-hex JMAP blobIds with real computed SHA-256, preserves duplicate-content attachments with distinct IDs, downgrades dangerous extensions, returns 409 for missing blobId, and supports legacy shared-secret mode', async () => {
    const sharedBytes = Buffer.from('IDENTICAL_CONTENT_FOR_DUAL_ATTACHMENTS_V220', 'utf8');
    const realSha256 = crypto.createHash('sha256').update(sharedBytes).digest('hex');
    // Opaque 64-hex Stalwart-style blobId that does NOT equal the real SHA-256 of sharedBytes!
    const opaque64HexBlobId = 'a'.repeat(64);
    expect(opaque64HexBlobId).not.toBe(realSha256);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/.well-known/jmap')) {
        return new Response(
          JSON.stringify({
            apiUrl: 'http://127.0.0.1:8081/jmap/',
            downloadUrl: 'http://127.0.0.1:8081/jmap/download/{accountId}/{blobId}/{name}?type={type}',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_p21' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'http://127.0.0.1:8081/jmap/') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [method, _args, callId] of body.methodCalls) {
          if (method === 'Mailbox/get') {
            methodResponses.push(['Mailbox/get', { list: [{ id: 'mb_in', role: 'inbox' }] }, callId]);
          } else if (method === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              { list: [{ id: 'id_p21', email: 'p21-bot@company.example' }] },
              callId,
            ]);
          } else if (method === 'Email/query') {
            methodResponses.push(['Email/query', { ids: ['e_p21_dup'] }, callId]);
          } else if (method === 'Email/get') {
            methodResponses.push([
              'Email/get',
              {
                list: [
                  {
                    id: 'e_p21_dup',
                    messageId: ['p21-dup@partner.example'],
                    from: [{ name: '发件同事', email: 'sender@partner.example' }],
                    to: [{ email: 'p21-bot@company.example' }],
                    subject: '同内容双附件 + 64-hex opaque blobId',
                    receivedAt: '2026-12-28T06:00:00.000Z',
                    textBody: [{ partId: 'p0' }],
                    bodyValues: { p0: { value: '两份相同内容的附件。' } },
                    headers: [],
                    attachments: [
                      {
                        blobId: opaque64HexBlobId,
                        partId: 'part_copy1',
                        name: 'copy1.txt',
                        size: sharedBytes.byteLength,
                        type: 'text/plain',
                      },
                    ],
                    bodyStructure: {
                      type: 'multipart/mixed',
                      subParts: [
                        { partId: 'p0', type: 'text/plain' },
                        {
                          partId: 'part_copy1',
                          blobId: opaque64HexBlobId,
                          disposition: 'attachment',
                          name: 'copy1.txt',
                          size: sharedBytes.byteLength,
                          type: 'text/plain',
                        },
                        {
                          partId: 'part_copy2',
                          blobId: opaque64HexBlobId,
                          disposition: 'attachment',
                          name: 'copy2.txt',
                          size: sharedBytes.byteLength,
                          type: 'text/plain',
                        },
                      ],
                    },
                  },
                ],
              },
              callId,
            ]);
          }
        }
        return new Response(JSON.stringify({ methodResponses }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.startsWith(`http://127.0.0.1:8081/jmap/download/acc_p21/${opaque64HexBlobId}/`)) {
        return new Response(sharedBytes, {
          status: 200,
          headers: {
            'Content-Type': 'text/plain',
            'Content-Length': String(sharedBytes.byteLength),
          },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const jmapKernel = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8081',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: mockFetch,
    });
    const jmapStore = new InMemoryTransactionalStore();
    const jmapScope = {
      tenantId: 'tnt_v220_p21',
      legalEntityId: 'le_v220_p21',
      projectId: 'proj_v220_p21',
    };
    const { app: jmapApp } = await createBffServer({
      store: jmapStore,
      kernel: jmapKernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
        botGatewaySharedSecret: 'v220-shared-gateway-secret-min16chars',
      },
    });

    try {
      const botId = 'bot_p21_jmap';
      await jmapStore.saveBot({
        tenantId: jmapScope.tenantId,
        legalEntityId: jmapScope.legalEntityId,
        projectId: jmapScope.projectId,
        stalwartAccountId: 'p21-bot',
        fencingEpoch: 3,
        record: {
          id: botId,
          name: 'P2-1 Bot',
          status: 'active',
          internalId: 'TL-AGT-P21',
          org: '测试企业',
          role: '审稿',
          mailbox: 'p21-bot@company.example',
          approver: '管理员',
          since: '2026-12-28',
          nationalAicSlot: { status: 'unassigned', note: '' },
          acpsSandbox: { formatValid: false, note: '' },
          e2PublicCard: {
            publisherDomain: 'company.example',
            verificationLevel: 'E2',
            selfAssertedNote: '自述',
            knownRevocationHistory: [],
          },
          allowed: [],
          forbidden: [],
          changes: [],
        },
      });
      const issueRes = await jmapApp.inject({
        method: 'POST',
        url: `/api/v1/bots/${botId}/gateway-token/issue`,
        headers: { 'x-torchlink-host-assertion': makeHostToken(jmapScope) },
        payload: { label: 'p21-cred' },
      });
      expect(issueRes.statusCode).toBe(200);
      const cred = (issueRes.json() as { gatewayToken: string }).gatewayToken;

      // Sync inbound and verify BOTH identical-content attachments exist with distinct IDs and empty stored sha256
      const inboundMsgs = await jmapKernel.listInboundMessages('p21-bot@company.example');
      expect(inboundMsgs).toHaveLength(1);
      expect(inboundMsgs[0]!.attachments).toHaveLength(2);
      expect(inboundMsgs[0]!.attachments[0]!.sha256).toBe('');
      expect(inboundMsgs[0]!.attachments[1]!.sha256).toBe('');
      expect(inboundMsgs[0]!.attachments[0]!.id).not.toBe(inboundMsgs[0]!.attachments[1]!.id);

      const listRes = await jmapApp.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${cred}` },
        payload: { action: 'list_threads', params: { folder: 'inbox' } },
      });
      expect(listRes.statusCode).toBe(200);
      const atts = (
        listRes.json() as {
          result: { threads: Array<{ attachments: Array<{ attachmentId: string; filename: string }> }> };
        }
      ).result.threads[0]!.attachments;
      expect(atts).toHaveLength(2);
      expect(atts.map((a) => a.filename)).toEqual(['copy1.txt', 'copy2.txt']);
      expect(atts[0]!.attachmentId).not.toBe(atts[1]!.attachmentId);

      // Download BOTH -> MUST return REAL SHA-256 of sharedBytes (NOT opaque64HexBlobId!)
      for (const att of atts) {
        const dlRes = await jmapApp.inject({
          method: 'GET',
          url: `/api/v1/internal/bot-gateway/messages/e_p21_dup/attachments/${encodeURIComponent(att.attachmentId)}/content`,
          headers: { Authorization: `Bearer ${cred}` },
        });
        expect(dlRes.statusCode).toBe(200);
        expect(dlRes.rawPayload.equals(sharedBytes)).toBe(true);
        expect(dlRes.headers['x-torchlink-attachment-sha256']).toBe(realSha256);
        expect(dlRes.headers['x-torchlink-attachment-sha256']).not.toBe(opaque64HexBlobId);
      }

      // Legacy shared-secret mode tests (valid -> 200, wrong secret -> 401, stale epoch -> 403, missing params -> 400)
      const sharedOk = await jmapApp.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/e_p21_dup/attachments/${encodeURIComponent(atts[0]!.attachmentId)}/content`,
        headers: {
          'x-bot-gateway-token': 'v220-shared-gateway-secret-min16chars',
          'x-bot-id': botId,
          'x-bot-fencing-epoch': '3',
        },
      });
      expect(sharedOk.statusCode).toBe(200);
      expect(sharedOk.rawPayload.equals(sharedBytes)).toBe(true);

      const sharedBadSecret = await jmapApp.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/e_p21_dup/attachments/${encodeURIComponent(atts[0]!.attachmentId)}/content`,
        headers: {
          'x-bot-gateway-token': 'wrong-secret',
          'x-bot-id': botId,
          'x-bot-fencing-epoch': '3',
        },
      });
      expect(sharedBadSecret.statusCode).toBe(401);

      const sharedStaleEpoch = await jmapApp.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/e_p21_dup/attachments/${encodeURIComponent(atts[0]!.attachmentId)}/content`,
        headers: {
          'x-bot-gateway-token': 'v220-shared-gateway-secret-min16chars',
          'x-bot-id': botId,
          'x-bot-fencing-epoch': '2',
        },
      });
      expect(sharedStaleEpoch.statusCode).toBe(403);
      expect(sharedStaleEpoch.json().blockedBy).toBe('fencing_epoch_mismatch');

      const sharedMissingMeta = await jmapApp.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/e_p21_dup/attachments/${encodeURIComponent(atts[0]!.attachmentId)}/content`,
        headers: {
          'x-bot-gateway-token': 'v220-shared-gateway-secret-min16chars',
        },
      });
      expect(sharedMissingMeta.statusCode).toBe(400);
    } finally {
      await jmapApp.close();
    }

    // P2-7 dangerous extension MIME downgrade + missing blobId 409
    const extStore = new InMemoryTransactionalStore();
    const extKernel = new InMemoryStalwartAdapter();
    const { app: extApp } = await createBffServer({
      store: extStore,
      kernel: extKernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });
    const extScope = {
      tenantId: 'tnt_v220_ext',
      legalEntityId: 'le_v220_ext',
      projectId: 'proj_v220_ext',
    };
    try {
      const bot = await createAndIssueBot(extApp, extScope, 'ExtBot', 'ext-bot@company.example');
      const payload = Buffer.from('console.log("active content disguised as text/plain")', 'utf8');
      const sha = crypto.createHash('sha256').update(payload).digest('hex');
      const dangerousNames = [
        'disguised.html',
        'disguised.HTM',
        'disguised.xhtml',
        'disguised.svg',
        'disguised.js',
        'disguised.mjs',
        'disguised.xml',
        'disguised.swf',
      ];
      dangerousNames.forEach((_fname, idx) => {
        extKernel.registerBlob(`blob_ext_${idx}`, payload, {
          contentType: 'text/plain',
          mailboxAddress: 'ext-bot@company.example',
        });
      });

      await extStore.saveMailThread(
        extScope,
        buildThread({
          id: 'thr_ext_test',
          botId: bot.botId,
          participants: ['sender@ext.example', 'ext-bot@company.example'],
          messages: [
            {
              id: 'msg_ext_1',
              outgoing: false,
              senderDisplay: 'sender',
              senderEmail: 'sender@ext.example',
              timeLabel: '13:00',
              sentAtIso: '2026-12-28T05:00:00.000Z',
              bodyText: 'ext test',
              attachments: [
                ...dangerousNames.map((fname, idx) => ({
                  id: `att_ext_${idx}`,
                  name: fname,
                  sizeLabel: '1 KB',
                  sizeBytes: payload.byteLength,
                  sha256: sha,
                  // Both metadata and upstream claim benign text/plain, but extension is dangerous!
                  contentType: 'text/plain',
                  blobId: `blob_ext_${idx}`,
                  source: 'stalwart_jmap' as const,
                })),
                {
                  id: 'att_no_blob',
                  name: 'missing-blob.pdf',
                  sizeLabel: '1 KB',
                  sizeBytes: 100,
                  sha256: sha,
                  contentType: 'application/pdf',
                  source: 'resend' as const,
                },
              ],
            },
          ],
        }),
      );

      for (let idx = 0; idx < dangerousNames.length; idx += 1) {
        const res = await extApp.inject({
          method: 'GET',
          url: `/api/v1/internal/bot-gateway/messages/msg_ext_1/attachments/att_ext_${idx}/content`,
          headers: { Authorization: `Bearer ${bot.credential}` },
        });
        expect(res.statusCode).toBe(200);
        expect(res.headers['content-type'], `Expected ${dangerousNames[idx]} to downgrade`).toBe(
          'application/octet-stream',
        );
      }

      // Missing blobId -> 409 attachment_not_downloadable
      const noBlobRes = await extApp.inject({
        method: 'GET',
        url: '/api/v1/internal/bot-gateway/messages/msg_ext_1/attachments/att_no_blob/content',
        headers: { Authorization: `Bearer ${bot.credential}` },
      });
      expect(noBlobRes.statusCode).toBe(409);
      expect(noBlobRes.json().blockedBy).toBe('attachment_not_downloadable');
    } finally {
      await extApp.close();
    }
  });
});
