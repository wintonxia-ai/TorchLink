// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import readline from 'node:readline';
import { afterEach, describe, expect, it } from 'vitest';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  TorchLinkGatewayClient,
  TorchLinkMcpServer,
} from '../../../packages/mcp-server/src/index';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  isValidResendProviderId,
  PgBffStore,
  ResendAttachmentDownloadError,
  signSvixPayload,
  validateAndResolveResendDownloadUrl,
  type BffServerContext,
  type IsolationScope,
} from '../src/index';

const TEST_WEBHOOK_SECRET = `whsec_${Buffer.from('torchlink-v224-svix-signing-secret-32b').toString('base64')}`;
const TEST_RESEND_API_KEY = 're_v224_super_secret_api_key_NEVER_LEAK_9911';
const TEST_GATEWAY_SECRET = 'torchlink-v224-gateway-secret-32-chars-min';

const DEFAULT_SCOPE: IsolationScope = {
  tenantId: 'tnt_demo_acme',
  legalEntityId: 'le_demo_hq',
  projectId: 'RFQ-2026-041',
};

class HttpCookieJarClient {
  private cookies = new Map<string, string>();

  fetchImpl: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    const cookieHeader = [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookieHeader && !headers.has('cookie')) {
      headers.set('cookie', cookieHeader);
    }
    const res = await fetch(input, { ...init, headers });
    const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const setCookies = getSetCookie ? getSetCookie.call(res.headers) : [];
    for (const raw of setCookies) {
      const firstPair = raw.split(';')[0] ?? '';
      const eqIdx = firstPair.indexOf('=');
      if (eqIdx > 0) {
        const name = firstPair.slice(0, eqIdx).trim();
        const val = firstPair.slice(eqIdx + 1).trim();
        if (val === '') this.cookies.delete(name);
        else this.cookies.set(name, val);
      }
    }
    return res;
  };
}

function buildSignedWebhookHeaders(
  rawBody: string,
  options: { svixId?: string; timestampSec?: number } = {},
): Record<string, string> {
  const svixId = options.svixId ?? `msg_${crypto.randomBytes(6).toString('hex')}`;
  const ts = options.timestampSec ?? Math.floor(Date.now() / 1000);
  const sig = signSvixPayload(TEST_WEBHOOK_SECRET, svixId, ts, rawBody);
  return {
    'content-type': 'application/json',
    'svix-id': svixId,
    'svix-timestamp': String(ts),
    'svix-signature': sig,
  };
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function issuePerBotCredential(
  store: InMemoryTransactionalStore,
  botId: string,
): Promise<{ credential: string; botMailbox: string; scope: IsolationScope }> {
  const bot = await store.getBotByIdGlobal(botId);
  if (!bot) throw new Error(`Bot not found: ${botId}`);
  const rawCredential = `tlbot_${crypto.randomBytes(24).toString('hex')}`;
  const tokenSha256 = crypto.createHash('sha256').update(rawCredential, 'utf8').digest('hex');
  const res = await store.issueBotGatewayCredentialAtomic({
    credentialId: `cred_${crypto.randomBytes(6).toString('hex')}`,
    botId: bot.record.id,
    tenantId: bot.tenantId,
    legalEntityId: bot.legalEntityId,
    projectId: bot.projectId,
    tokenSha256,
    tokenHint: `tlbot_****${rawCredential.slice(-4)}`,
    fencingEpoch: bot.fencingEpoch,
    label: 'v224-test',
    issuedBy: 'usr_mgr_01',
    issuedAt: new Date().toISOString(),
  });
  if (!res.ok) throw new Error(`Failed to issue Bot credential: ${res.message}`);
  return {
    credential: rawCredential,
    botMailbox: bot.record.mailbox,
    scope: {
      tenantId: bot.tenantId,
      legalEntityId: bot.legalEntityId,
      projectId: bot.projectId,
    },
  };
}

describe('TorchLink V2.24 External Inbound (Resend Receiving) Attachment Download & Historical Backfill', () => {
  const activeServers: BffServerContext[] = [];
  const activeHttpServers: http.Server[] = [];
  const tempDirs: string[] = [];

  async function startLocalFileServer(
    handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
  ): Promise<{ baseUrl: string; port: number; server: http.Server }> {
    const server = http.createServer(handler);
    activeHttpServers.push(server);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    return { baseUrl: `http://127.0.0.1:${port}`, port, server };
  }

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      if (srv) {
        srv.app.server.closeAllConnections?.();
        await srv.app.close();
      }
    }
    while (activeHttpServers.length > 0) {
      const srv = activeHttpServers.pop();
      if (srv) {
        srv.closeAllConnections?.();
        await new Promise<void>((resolve) => srv.close(() => resolve()));
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('supports new Resend inbound .docx & .zip attachments across Bot Gateway, Web (both routes), and MCP stdio with real SHA-256 & zero credentials on download_url', async () => {
    const docxBytes = Buffer.from(
      `PK\x03\x04Sample_V1_DOCX_BINARY_${crypto.randomBytes(512).toString('hex')}`,
    );
    const zipBytes = Buffer.from(
      `PK\x03\x04Sample_Review_ZIP_BINARY_${crypto.randomBytes(1024).toString('hex')}`,
    );
    const docxSha = sha256Hex(docxBytes);
    const zipSha = sha256Hex(zipBytes);

    const downloadUrlRequests: Array<{
      url: string;
      authorization: string | undefined;
      cookie: string | undefined;
    }> = [];

    // Real local HTTP server simulating Resend CDN `download_url` (exercising real Pinned-IP Node transport!)
    const cdn = await startLocalFileServer((req, res) => {
      downloadUrlRequests.push({
        url: req.url ?? '',
        authorization: req.headers.authorization,
        cookie: req.headers.cookie,
      });
      if (req.url?.startsWith('/signed/docx')) {
        res.writeHead(200, {
          'Content-Type':
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          'Content-Length': String(docxBytes.byteLength),
        });
        res.end(docxBytes);
        return;
      }
      if (req.url?.startsWith('/signed/zip')) {
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'Content-Length': String(zipBytes.byteLength),
        });
        res.end(zipBytes);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    const emailId = '33333333-3333-4333-8333-333333333333';
    const docxAttId = '11111111-1111-4111-8111-111111111111';
    const zipAttId = '22222222-2222-4222-8222-222222222222';
    const resendApiAuthHeaders: string[] = [];

    const mockResendApiFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      resendApiAuthHeaders.push(new Headers(init?.headers).get('authorization') ?? '');

      if (url === `https://api.resend.com/emails/receiving/${emailId}`) {
        return new Response(
          JSON.stringify({
            id: emailId,
            from: 'Partner Sender <partner.sender@external.example>',
            to: ['rfq-01@bot.acme.example'],
            received_for: ['rfq-01@bot.acme.example'],
            subject: 'Sample Architecture Spec and Review Package',
            text: 'Please review the attached specification document and archive.',
            message_id: '<v224-new-inbound-01@mail.external.example>',
            created_at: '2026-12-31T08:00:00.000Z',
            headers: {
              'Message-ID': '<v224-new-inbound-01@mail.external.example>',
              'Authentication-Results': 'mx.resend.com; spf=pass; dkim=pass; dmarc=pass',
            },
            attachments: [
              {
                id: docxAttId,
                filename: 'Sample_Architecture_Spec_V1.docx',
                content_type:
                  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                size: docxBytes.byteLength,
              },
              {
                id: zipAttId,
                filename: 'Sample_Review_Package_V2.zip',
                content_type: 'application/zip',
                size: zipBytes.byteLength,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (url === `https://api.resend.com/emails/receiving/${emailId}/attachments/${docxAttId}`) {
        return new Response(
          JSON.stringify({
            object: 'attachment',
            id: docxAttId,
            filename: 'Sample_Architecture_Spec_V1.docx',
            content_type:
              'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            size: docxBytes.byteLength,
            download_url: `${cdn.baseUrl}/signed/docx?X-Amz-Signature=SECRET_DOCX_SIG_123`,
            expires_at: '2026-12-31T09:00:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (url === `https://api.resend.com/emails/receiving/${emailId}/attachments/${zipAttId}`) {
        return new Response(
          JSON.stringify({
            object: 'attachment',
            id: zipAttId,
            filename: 'Sample_Review_Package_V2.zip',
            content_type: 'application/zip',
            size: zipBytes.byteLength,
            download_url: `${cdn.baseUrl}/signed/zip?X-Amz-Signature=SECRET_ZIP_SIG_456`,
            expires_at: '2026-12-31T09:00:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
    };

    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const ctx = await createBffServer({
      store,
      kernel,
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      inboundWebhook: {
        webhookSecret: TEST_WEBHOOK_SECRET,
        resendApiKey: TEST_RESEND_API_KEY,
        resendApiBaseUrl: 'https://api.resend.com',
        fetchImpl: mockResendApiFetch,
        allowUnsafeLoopbackForTest: true,
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });

    // 1. Ingest Resend inbound webhook
    const rawWebhook = JSON.stringify({ type: 'email.received', data: { email_id: emailId } });
    const webhookRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawWebhook, { svixId: 'svix_v224_new_1' }),
      body: rawWebhook,
    });
    expect(webhookRes.status).toBe(200);
    const webhookJson = (await webhookRes.json()) as {
      ok: boolean;
      threadId: string;
      messageId: string;
    };
    expect(webhookJson.ok).toBe(true);

    // 2. Bot Gateway list_threads & read_thread report downloadable: true & exact sizeBytes
    const rfqBot = await issuePerBotCredential(store, 'b1');
    const listRes = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${rfqBot.credential}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ action: 'list_threads', params: { folder: 'inbox' } }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      result: { threads: Array<{ threadId: string; attachments: Array<Record<string, unknown>> }> };
    };
    const listedThread = listJson.result.threads.find((t) => t.threadId === webhookJson.threadId);
    expect(listedThread).toBeTruthy();
    expect(listedThread!.attachments).toHaveLength(2);
    expect(listedThread!.attachments[0]).toMatchObject({
      attachmentId: docxAttId,
      sizeBytes: docxBytes.byteLength,
      downloadable: true,
    });
    expect(listedThread!.attachments[1]).toMatchObject({
      attachmentId: zipAttId,
      sizeBytes: zipBytes.byteLength,
      downloadable: true,
    });

    const readRes = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${rfqBot.credential}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        action: 'read_thread',
        params: { threadId: webhookJson.threadId },
      }),
    });
    expect(readRes.status).toBe(200);
    const readJson = (await readRes.json()) as {
      result: {
        thread: { messages: Array<{ id: string; attachments: Array<Record<string, unknown>> }> };
      };
    };
    expect(readJson.result.thread.messages[0]!.attachments[0]).toMatchObject({
      attachmentId: docxAttId,
      sizeBytes: docxBytes.byteLength,
      downloadable: true,
    });

    // 3. Bot Gateway binary download -> 200, real SHA-256, exact Content-Length, zero auth on CDN
    const botDlRes = await fetch(
      `${baseUrl}/api/v1/internal/bot-gateway/messages/${encodeURIComponent(webhookJson.messageId)}/attachments/${encodeURIComponent(docxAttId)}/content?threadId=${encodeURIComponent(webhookJson.threadId)}`,
      { headers: { Authorization: `Bearer ${rfqBot.credential}` } },
    );
    expect(botDlRes.status).toBe(200);
    expect(botDlRes.headers.get('x-torchlink-attachment-sha256')).toBe(docxSha);
    expect(botDlRes.headers.get('content-length')).toBe(String(docxBytes.byteLength));
    expect(botDlRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(botDlRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    const downloadedDocxBuf = Buffer.from(await botDlRes.arrayBuffer());
    expect(downloadedDocxBuf.equals(docxBytes)).toBe(true);

    // Verify Authorization & Cookie were NEVER forwarded to download_url!
    expect(downloadUrlRequests.length).toBeGreaterThanOrEqual(1);
    for (const req of downloadUrlRequests) {
      expect(req.authorization).toBeUndefined();
      expect(req.cookie).toBeUndefined();
    }
    // Verify Bearer RESEND_API_KEY WAS sent only to Resend API
    expect(resendApiAuthHeaders.every((h) => h === `Bearer ${TEST_RESEND_API_KEY}`)).toBe(true);

    // Verify sanitized audit record (ZERO API key, ZERO signed query string!)
    const auditEvents = await store.listAuditEvents(DEFAULT_SCOPE);
    const dlAudit = auditEvents.find((e) => e.eventType === 'bot_gateway.download_attachment');
    expect(dlAudit).toBeTruthy();
    expect(dlAudit!.payload).toMatchObject({
      attachmentId: docxAttId,
      sizeBytes: docxBytes.byteLength,
      sha256: docxSha,
      sourceKind: 'resend',
      targetHost: '127.0.0.1',
    });
    const auditSerialized = JSON.stringify(dlAudit!.payload);
    expect(auditSerialized).not.toContain(TEST_RESEND_API_KEY);
    expect(auditSerialized).not.toContain('SECRET_DOCX_SIG_123');

    // 4. Web end (HttpDataAdapter + BOTH thread-scoped & message-scoped download routes)
    const jar = new HttpCookieJarClient();
    const webAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: jar.fetchImpl,
    });
    await webAdapter.login({ username: 'zhangwei', password: 'TorchLink#2026' });

    const webThread = await webAdapter.getMailThread(webhookJson.threadId);
    expect(webThread).toBeTruthy();
    expect(webThread!.messages[0]!.attachments[0]!.downloadable).toBe(true);
    expect(webThread!.messages[0]!.attachments[0]!.sizeBytes).toBe(docxBytes.byteLength);
    // Backfilled real sha256 after first download
    expect(webThread!.messages[0]!.attachments[0]!.sha256).toBe(docxSha);

    const webMsgRef = await webAdapter.getMailMessageRef!(
      webhookJson.threadId,
      webhookJson.messageId,
    );
    expect(webMsgRef && !webMsgRef.notModified && webMsgRef.messageRef.attachmentsMeta[1]).toMatchObject({
      id: zipAttId,
      sizeBytes: zipBytes.byteLength,
      downloadable: true,
    });

    // Web route 1: /api/v1/mail/threads/:threadId/messages/:messageId/attachments/:attachmentId/content
    const webDl1 = await jar.fetchImpl(
      `${baseUrl}/api/v1/mail/threads/${encodeURIComponent(webhookJson.threadId)}/messages/${encodeURIComponent(webhookJson.messageId)}/attachments/${encodeURIComponent(zipAttId)}/content`,
    );
    expect(webDl1.status).toBe(200);
    expect(webDl1.headers.get('x-torchlink-attachment-sha256')).toBe(zipSha);
    expect(webDl1.headers.get('content-length')).toBe(String(zipBytes.byteLength));
    expect(Buffer.from(await webDl1.arrayBuffer()).equals(zipBytes)).toBe(true);

    // Web route 2: /api/v1/mail/messages/:messageId/attachments/:attachmentId/content
    const webDl2 = await jar.fetchImpl(
      `${baseUrl}/api/v1/mail/messages/${encodeURIComponent(webhookJson.messageId)}/attachments/${encodeURIComponent(zipAttId)}/content`,
    );
    expect(webDl2.status).toBe(200);
    expect(webDl2.headers.get('x-torchlink-attachment-sha256')).toBe(zipSha);
    expect(webDl2.headers.get('content-length')).toBe(String(zipBytes.byteLength));
    expect(Buffer.from(await webDl2.arrayBuffer()).equals(zipBytes)).toBe(true);

    // 5. End-to-End MCP stdio (`torchlink_download_attachment`) verifies X-TorchLink-Attachment-Sha256 & Content-Length and saves exact file
    const saveDir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-v224-mcp-'));
    tempDirs.push(saveDir);
    const mcpInput = new PassThrough();
    const mcpOutput = new PassThrough();
    const mcpClient = new TorchLinkGatewayClient({
      bffUrl: baseUrl,
      botCredential: rfqBot.credential,
      timeoutMs: 10_000,
    });
    const mcpServer = new TorchLinkMcpServer(mcpClient);
    const stdioDone = mcpServer.attachStdio(mcpInput, mcpOutput);

    const rl = readline.createInterface({ input: mcpOutput });
    const responses: Array<Record<string, unknown>> = [];
    const nextResponse = () =>
      new Promise<Record<string, unknown>>((resolve) => {
        rl.once('line', (line) => {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          responses.push(parsed);
          resolve(parsed);
        });
      });

    const dlRespPromise = nextResponse();
    mcpInput.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'torchlink_download_attachment',
          arguments: {
            threadId: webhookJson.threadId,
            messageId: webhookJson.messageId,
            attachmentId: zipAttId,
            savePath: saveDir,
          },
        },
      })}\n`,
    );
    const dlResp = await dlRespPromise;
    mcpInput.end();
    await stdioDone;
    rl.close();

    const resultObj = dlResp.result as {
      isError?: boolean;
      content: Array<{ type: string; text: string }>;
    };
    expect(resultObj.isError).not.toBe(true);
    const text = resultObj.content[0]?.text ?? '';
    expect(text).toContain(zipSha);
    expect(text).toContain('Sample_Review_Package_V2.zip');
    const savedFile = path.join(saveDir, 'Sample_Review_Package_V2.zip');
    expect(fs.existsSync(savedFile)).toBe(true);
    expect(fs.readFileSync(savedFile).equals(zipBytes)).toBe(true);
  });

  it('transparently resolves & downloads pre-V2.24 historical msg_in_* records (missing blobId/sizeBytes/resendEmailId) via inbound ledger & audit fanout without resending', async () => {
    const legacyDocxBytes = Buffer.from('LEGACY_DOCX_CONTENT_709KB_EQUIVALENT_' + 'A'.repeat(2048));
    const legacyDocxSha = sha256Hex(legacyDocxBytes);
    const fanoutZipBytes = Buffer.from('FANOUT_ZIP_CONTENT_' + 'B'.repeat(1536));
    const fanoutZipSha = sha256Hex(fanoutZipBytes);

    const cdn = await startLocalFileServer((req, res) => {
      if (req.url === '/legacy/docx') {
        res.writeHead(200, {
          'Content-Type':
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          'Content-Length': String(legacyDocxBytes.byteLength),
        });
        res.end(legacyDocxBytes);
        return;
      }
      if (req.url === '/fanout/zip') {
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'Content-Length': String(fanoutZipBytes.byteLength),
        });
        res.end(fanoutZipBytes);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const legacyEmailId = '33333333-3333-4333-8333-333333333333';
    const legacyAttId = '11111111-1111-4111-8111-111111111111';
    const fanoutEmailId = '44444444-4444-4444-8444-444444444444';
    const fanoutAttId = '22222222-2222-4222-8222-222222222222';

    const mockResendApiFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `https://api.resend.com/emails/receiving/${legacyEmailId}/attachments/${legacyAttId}`) {
        return new Response(
          JSON.stringify({
            id: legacyAttId,
            filename: 'Sample_Architecture_Spec_V1.docx',
            content_type:
              'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            size: legacyDocxBytes.byteLength,
            download_url: `${cdn.baseUrl}/legacy/docx`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === `https://api.resend.com/emails/receiving/${fanoutEmailId}/attachments/${fanoutAttId}`) {
        return new Response(
          JSON.stringify({
            id: fanoutAttId,
            filename: 'Sample_Review_Package_V2.zip',
            content_type: 'application/zip',
            size: fanoutZipBytes.byteLength,
            download_url: `${cdn.baseUrl}/fanout/zip`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
    };

    const store = new InMemoryTransactionalStore();
    const ctx = await createBffServer({
      store,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      inboundWebhook: {
        webhookSecret: TEST_WEBHOOK_SECRET,
        resendApiKey: TEST_RESEND_API_KEY,
        fetchImpl: mockResendApiFetch,
        allowUnsafeLoopbackForTest: true,
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });

    // Seed exact pre-V2.24 historical thread #1 (linked via inbound_webhook_events; NO blobId/sizeBytes/source/resendEmailId; fake metadata sha256!)
    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'm_in_sample_thread_01',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
      fromName: 'Partner Sender',
      fromEmail: 'partner.sender@external.example',
      participants: ['partner.sender@external.example', 'rfq-01@bot.acme.example'],
      timeLabel: '05:17',
      subject: 'Historical inbound: Architecture Spec V1',
      snippet: '附件见正文',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      botHandling: true,
      botId: 'b1',
      botName: '华东询价助手 #01',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_in_sample_01',
          outgoing: false,
          senderDisplay: 'Partner Sender',
          senderEmail: 'partner.sender@external.example',
          timeLabel: '05:17',
          sentAtIso: '2026-12-31T05:17:53.784Z',
          bodyText: 'Please see the attached specification.',
          attachments: [
            {
              id: legacyAttId,
              name: 'Sample_Architecture_Spec_V1.docx',
              sizeLabel: '709.8 KB',
              // Deliberately synthetic metadata-only hash (does NOT match file bytes!)
              sha256: '0b070823edca36e776702c540b66c1f438db3b617acbcee2629ff0827112893b',
              contentType:
                'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '收信时：SPF/DKIM/DMARC 通过',
        currentStatus: '当前：已落箱',
        coverageGap: '无',
        inboundDomainCheck: {
          level: 'E1',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: 'ok',
        },
      },
    });
    await store.claimInboundWebhookEvent({
      svixId: 'svix_legacy_01',
      provider: 'resend',
      eventType: 'email.received',
      providerEmailId: legacyEmailId,
    });
    await store.finalizeInboundWebhookEvent({
      svixId: 'svix_legacy_01',
      status: 'ingested',
      matchedThreadId: 'm_in_sample_thread_01',
      matchedMessageId: 'msg_in_sample_01',
      recipientMailbox: 'rfq-01@bot.acme.example',
      detail: 'ingested:new_thread',
    });

    // Seed pre-V2.24 historical thread #2 (multi-scope fanout linked ONLY via triple-scoped audit_event_chain!)
    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'm_in_sample_thread_02',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
      fromName: 'Partner Sender',
      fromEmail: 'partner.sender@external.example',
      participants: ['partner.sender@external.example', 'rfq-01@bot.acme.example'],
      timeLabel: '08:07',
      subject: 'Historical inbound: Review Package V2',
      snippet: '附件见正文',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      botHandling: true,
      botId: 'b1',
      botName: '华东询价助手 #01',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_in_sample_02',
          outgoing: false,
          senderDisplay: 'Partner Sender',
          senderEmail: 'partner.sender@external.example',
          timeLabel: '08:07',
          sentAtIso: '2026-12-31T08:07:08.495Z',
          bodyText: '请查收评审包。',
          attachments: [
            {
              id: fanoutAttId,
              name: 'Sample_Review_Package_V2.zip',
              sizeLabel: '1.1 MB',
              sha256: 'b115f80610a79112ebb2ada10c16aa2ad171b412549d9631d4354455e949ad82',
              contentType: 'application/zip',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '收信时：SPF/DKIM/DMARC 通过',
        currentStatus: '当前：已落箱',
        coverageGap: '无',
        inboundDomainCheck: {
          level: 'E1',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: 'ok',
        },
      },
    });
    await store.appendAuditEvent({
      scope: DEFAULT_SCOPE,
      actorPrincipalId: 'system:inbound_webhook',
      eventType: 'mail.inbound.webhook_ingested',
      resourceType: 'mail_thread',
      resourceId: 'm_in_sample_thread_02',
      payload: {
        provider: 'resend',
        providerEmailId: fanoutEmailId,
        messageId: 'msg_in_sample_02',
      },
    });

    const rfqBot = await issuePerBotCredential(store, 'b1');

    // Before download: read_thread reports downloadable: true for BOTH historical threads
    for (const [tid, aid] of [
      ['m_in_sample_thread_01', legacyAttId],
      ['m_in_sample_thread_02', fanoutAttId],
    ]) {
      const readRes = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${rfqBot.credential}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ action: 'read_thread', params: { threadId: tid } }),
      });
      expect(readRes.status).toBe(200);
      const readJson = (await readRes.json()) as {
        result: { thread: { messages: Array<{ attachments: Array<Record<string, unknown>> }> } };
      };
      expect(readJson.result.thread.messages[0]!.attachments[0]).toMatchObject({
        attachmentId: aid,
        downloadable: true,
      });
    }

    // Download historical #1 via MCP stdio (must pass strict V2.20 real SHA-256 + Content-Length check!)
    const saveDir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-v224-legacy-mcp-'));
    tempDirs.push(saveDir);
    const mcpClient = new TorchLinkGatewayClient({
      bffUrl: baseUrl,
      botCredential: rfqBot.credential,
      timeoutMs: 10_000,
    });
    const mcpServer = new TorchLinkMcpServer(mcpClient);
    const mcpResp = await mcpServer.handleRawLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'torchlink_download_attachment',
          arguments: {
            threadId: 'm_in_sample_thread_01',
            messageId: 'msg_in_sample_01',
            attachmentId: legacyAttId,
            savePath: saveDir,
          },
        },
      }),
    );
    const mcpResult = mcpResp?.result as { isError?: boolean; content: Array<{ text: string }> };
    expect(mcpResult.isError).not.toBe(true);
    expect(mcpResult.content[0]?.text).toContain(legacyDocxSha);
    expect(
      fs
        .readFileSync(
          path.join(saveDir, 'Sample_Architecture_Spec_V1.docx'),
        )
        .equals(legacyDocxBytes),
    ).toBe(true);

    // Download historical #2 (fanout audit fallback) via Bot Gateway & verify backfill persisted real sizeBytes & sha256!
    const dl2 = await fetch(
      `${baseUrl}/api/v1/internal/bot-gateway/messages/msg_in_sample_02/attachments/${fanoutAttId}/content`,
      { headers: { Authorization: `Bearer ${rfqBot.credential}` } },
    );
    expect(dl2.status).toBe(200);
    expect(dl2.headers.get('x-torchlink-attachment-sha256')).toBe(fanoutZipSha);
    expect(Buffer.from(await dl2.arrayBuffer()).equals(fanoutZipBytes)).toBe(true);

    const updatedThread1 = await store.getMailThread(DEFAULT_SCOPE, 'm_in_sample_thread_01');
    expect(updatedThread1?.messages[0]?.attachments[0]).toMatchObject({
      sizeBytes: legacyDocxBytes.byteLength,
      sha256: legacyDocxSha,
      sha256Verified: true,
      source: 'resend',
      resendEmailId: legacyEmailId,
    });
  });

  it('enforces anti-SSRF, anti-DNS-rebinding, anti-redirect, zero userinfo, and port 443 strict rules on download_url', async () => {
    const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];
    const blockedUrls = [
      'http://cdn.resend.app/file.pdf?sig=SECRET_SIG_HTTP',
      'https://cdn.resend.app:8443/file.pdf?sig=SECRET_SIG_PORT',
      'https://user:pass@cdn.resend.app/file.pdf?sig=SECRET_SIG_USERINFO',
      'https://localhost/file.pdf',
      'https://sub.localhost/file.pdf',
      'https://127.0.0.1/file.pdf',
      'https://10.0.0.5/file.pdf',
      'https://169.254.169.254/latest/meta-data',
      'https://100.64.0.1/tailscale-node',
      'https://172.16.0.1/internal',
      'https://192.168.1.1/router',
      'https://192.0.2.1/rfc5737',
      'https://[::1]/loopback',
      'https://[fc00::1]/ula',
      'https://[fe80::1]/link-local',
      'https://[2001:db8::1]/rfc3849',
      'https://[2001:0::1]/teredo',
      'https://[::ffff:127.0.0.1]/v4mapped',
    ];

    for (const badUrl of blockedUrls) {
      let caught: unknown;
      try {
        await validateAndResolveResendDownloadUrl(badUrl, {
          dnsLookup: publicDns,
          allowUnsafeLoopbackForTest: false,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ResendAttachmentDownloadError);
      expect((caught as ResendAttachmentDownloadError).code).toBe('ssrf_blocked');
      expect((caught as ResendAttachmentDownloadError).message).not.toContain('SECRET_SIG_');
    }

    // Mixed DNS Rebinding record (1 public + 1 private IP -> MUST reject ALL!)
    let rebindErr: unknown;
    try {
      await validateAndResolveResendDownloadUrl(
        'https://cdn.resend.app/secret/path?X-Amz-Signature=REBIND_SECRET_XYZ',
        {
          dnsLookup: async () => [
            { address: '93.184.216.34', family: 4 },
            { address: '10.10.0.5', family: 4 },
          ],
          allowUnsafeLoopbackForTest: false,
        },
      );
    } catch (err) {
      rebindErr = err;
    }
    expect(rebindErr).toBeInstanceOf(ResendAttachmentDownloadError);
    expect((rebindErr as ResendAttachmentDownloadError).code).toBe('ssrf_blocked');
    expect((rebindErr as ResendAttachmentDownloadError).message).not.toContain('REBIND_SECRET_XYZ');

    // End-to-end 3xx redirect blocking on real HTTP server (NEVER follows redirect!)
    let redirectTargetHit = false;
    const redirectServer = await startLocalFileServer((req, res) => {
      if (req.url?.startsWith('/step1')) {
        res.writeHead(302, { Location: `http://127.0.0.1:${redirectServer.port}/secret-internal` });
        res.end();
        return;
      }
      redirectTargetHit = true;
      res.writeHead(200);
      res.end('SHOULD_NEVER_BE_REACHED');
    });

    const store = new InMemoryTransactionalStore();
    const ctx = await createBffServer({
      store,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      inboundWebhook: {
        resendApiKey: TEST_RESEND_API_KEY,
        allowUnsafeLoopbackForTest: true,
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              id: 'att_redir_1',
              filename: 'doc.pdf',
              content_type: 'application/pdf',
              size: 128,
              download_url: `${redirectServer.baseUrl}/step1?token=SUPER_SECRET_REDIR_TOKEN`,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      },
    });
    activeServers.push(ctx);
    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'thr_redir',
      folder: 'inbox',
      unread: true,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'Ext',
      fromEmail: 'ext@external.example',
      participants: ['ext@external.example', 'rfq-01@bot.acme.example'],
      timeLabel: '10:00',
      subject: 'Redirect Test',
      snippet: 'test',
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      botHandling: true,
      botId: 'b1',
      botName: '华东询价助手 #01',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_redir',
          outgoing: false,
          senderDisplay: 'Ext',
          senderEmail: 'ext@external.example',
          timeLabel: '10:00',
          sentAtIso: '2026-12-31T10:00:00.000Z',
          bodyText: 'test',
          attachments: [
            {
              id: 'att_redir_1',
              name: 'doc.pdf',
              sizeLabel: '128 B',
              sha256: 'a'.repeat(64),
              contentType: 'application/pdf',
              source: 'resend',
              resendEmailId: 'em_redir_1',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '',
        currentStatus: '',
        coverageGap: '',
        inboundDomainCheck: { level: 'E0', spf: 'none', dkim: 'none', dmarc: 'none', summary: '' },
      },
    });

    const rfqBot = await issuePerBotCredential(store, 'b1');
    const redirRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_redir/attachments/att_redir_1/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(redirRes.statusCode).toBe(502);
    expect(redirRes.json().blockedBy).toBe('attachment_download_redirect_blocked');
    expect(redirRes.body).not.toContain('SUPER_SECRET_REDIR_TOKEN');
    expect(redirRes.body).not.toContain(TEST_RESEND_API_KEY);
    expect(redirectTargetHit).toBe(false);
  });

  it('enforces size limits (metadata 413, Content-Length 413, chunked stream 413), dangerous MIME downgrade & Bidi stripping, IDOR isolation, 404/410 fallback, and timeout with zero secret leaks', async () => {
    const MAX_BYTES = 1024;
    const oversizedPayload = Buffer.alloc(MAX_BYTES + 256, 0x58);
    const svgPayload = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    const svgSha = sha256Hex(svgPayload);

    let chunkedStreamAborted = false;
    let resendApiCalls = 0;

    const cdn = await startLocalFileServer((req, res) => {
      if (req.url === '/cl-too-big') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(MAX_BYTES + 500),
        });
        res.end(oversizedPayload);
        return;
      }
      if (req.url === '/chunked-too-big') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.on('close', () => {
          chunkedStreamAborted = true;
        });
        res.write(Buffer.alloc(700, 0x41));
        setTimeout(() => {
          if (!res.destroyed) {
            res.write(Buffer.alloc(700, 0x42));
            res.end();
          }
        }, 15);
        return;
      }
      if (req.url === '/dangerous-svg') {
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml',
          'Content-Length': String(svgPayload.byteLength),
        });
        res.end(svgPayload);
        return;
      }
      if (req.url?.startsWith('/slow-stall')) {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.write(Buffer.from('partial'));
        // Never ends -> triggers full-lifecycle timeout!
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const mockResendApiFetch: typeof fetch = async (input) => {
      resendApiCalls += 1;
      const url = String(input);
      if (url.endsWith('/att_meta_413')) {
        return new Response(
          JSON.stringify({
            id: 'att_meta_413',
            filename: 'huge.zip',
            content_type: 'application/zip',
            size: MAX_BYTES + 10,
            download_url: `${cdn.baseUrl}/never-called`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/att_cl_413')) {
        return new Response(
          JSON.stringify({
            id: 'att_cl_413',
            filename: 'cl.zip',
            content_type: 'application/zip',
            size: 100,
            download_url: `${cdn.baseUrl}/cl-too-big`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/att_chunked_413')) {
        return new Response(
          JSON.stringify({
            id: 'att_chunked_413',
            filename: 'chunked.zip',
            content_type: 'application/zip',
            download_url: `${cdn.baseUrl}/chunked-too-big`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/att_svg_bidi')) {
        return new Response(
          JSON.stringify({
            id: 'att_svg_bidi',
            filename: 'evil\u202efdp.svg',
            content_type: 'image/svg+xml',
            size: svgPayload.byteLength,
            download_url: `${cdn.baseUrl}/dangerous-svg`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/att_gone_410')) {
        return new Response(JSON.stringify({ message: 'gone' }), { status: 410 });
      }
      if (url.endsWith('/att_timeout')) {
        return new Response(
          JSON.stringify({
            id: 'att_timeout',
            filename: 'slow.bin',
            content_type: 'application/octet-stream',
            download_url: `${cdn.baseUrl}/slow-stall?X-Amz-Signature=STALL_SECRET_TOKEN_777`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
    };

    const store = new InMemoryTransactionalStore();
    const ctx = await createBffServer({
      store,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      maxAttachmentDownloadBytes: MAX_BYTES,
      inboundWebhook: {
        resendApiKey: TEST_RESEND_API_KEY,
        fetchImpl: mockResendApiFetch,
        allowUnsafeLoopbackForTest: true,
        timeoutMs: 180,
      },
    });
    activeServers.push(ctx);

    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'thr_sec_v224',
      folder: 'inbox',
      unread: true,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'Ext',
      fromEmail: 'ext@vendor.example',
      participants: ['ext@vendor.example', 'rfq-01@bot.acme.example'],
      timeLabel: '11:00',
      subject: 'Security Test',
      snippet: 'sec',
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      botHandling: true,
      botId: 'b1',
      botName: '华东询价助手 #01',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_sec_v224',
          outgoing: false,
          senderDisplay: 'Ext',
          senderEmail: 'ext@vendor.example',
          timeLabel: '11:00',
          sentAtIso: '2026-12-31T11:00:00.000Z',
          bodyText: 'sec',
          attachments: [
            {
              id: 'att_meta_413',
              name: 'huge.zip',
              sizeLabel: '2 KB',
              sha256: '1'.repeat(64),
              contentType: 'application/zip',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_cl_413',
              name: 'cl.zip',
              sizeLabel: '100 B',
              sha256: '2'.repeat(64),
              contentType: 'application/zip',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_chunked_413',
              name: 'chunked.zip',
              sizeLabel: '未知大小',
              sha256: '3'.repeat(64),
              contentType: 'application/zip',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_svg_bidi',
              name: '../../evil\u202efdp.svg',
              sizeLabel: '75 B',
              sha256: '4'.repeat(64),
              contentType: 'image/svg+xml',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_gone_410',
              name: 'expired.pdf',
              sizeLabel: '10 KB',
              sha256: '5'.repeat(64),
              contentType: 'application/pdf',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_timeout',
              name: 'slow.bin',
              sizeLabel: '100 B',
              sha256: '6'.repeat(64),
              contentType: 'application/octet-stream',
              source: 'resend',
              resendEmailId: 'em_sec_1',
            },
            {
              id: 'att_unlinked_legacy',
              name: 'orphan.pdf',
              sizeLabel: '10 KB',
              sha256: '7'.repeat(64),
              contentType: 'application/pdf',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '',
        currentStatus: '',
        coverageGap: '',
        inboundDomainCheck: { level: 'E0', spf: 'none', dkim: 'none', dmarc: 'none', summary: '' },
      },
    });

    const peerBotTemplate = structuredClone((await store.getBotByIdGlobal('b1'))!);
    peerBotTemplate.record.id = 'b_peer_02';
    peerBotTemplate.record.internalId = 'TL-AGT-PEER-02';
    peerBotTemplate.record.name = '同行 Bot #02';
    peerBotTemplate.record.mailbox = 'peer-02@bot.acme.example';
    peerBotTemplate.stalwartAccountId = 'tl-agt-peer-02';
    await store.saveBot(peerBotTemplate);

    const rfqBot = await issuePerBotCredential(store, 'b1');
    const qaBot = await issuePerBotCredential(store, 'b_peer_02');

    // 1. Cross-Bot IDOR rejected BEFORE any upstream Resend call!
    const callsBeforeIdor = resendApiCalls;
    const idorWithTid = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_svg_bidi/content?threadId=thr_sec_v224',
      headers: { Authorization: `Bearer ${qaBot.credential}` },
    });
    expect(idorWithTid.statusCode).toBe(403);
    const idorWithoutTid = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_svg_bidi/content',
      headers: { Authorization: `Bearer ${qaBot.credential}` },
    });
    expect(idorWithoutTid.statusCode).toBe(404);
    expect(resendApiCalls).toBe(callsBeforeIdor);

    // 2. Metadata size > limit -> 413
    const meta413 = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_meta_413/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(meta413.statusCode).toBe(413);
    expect(meta413.json().blockedBy).toBe('attachment_too_large');

    // 3. Content-Length > limit -> 413
    const cl413 = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_cl_413/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(cl413.statusCode).toBe(413);

    // 4. Chunked stream overflow > limit -> 413 & upstream aborted
    const chunked413 = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_chunked_413/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(chunked413.statusCode).toBe(413);
    expect(chunkedStreamAborted).toBe(true);

    // 5. Dangerous .svg + Bidi override + path separators -> forced application/octet-stream, nosniff, Bidi stripped
    const svgRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_svg_bidi/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(svgRes.statusCode).toBe(200);
    expect(svgRes.headers['content-type']).toBe('application/octet-stream');
    expect(svgRes.headers['x-content-type-options']).toBe('nosniff');
    expect(svgRes.headers['content-security-policy']).toBe("default-src 'none'; sandbox");
    expect(svgRes.headers['x-torchlink-attachment-sha256']).toBe(svgSha);
    const cd = String(svgRes.headers['content-disposition'] ?? '');
    expect(cd).not.toContain('\u202e');
    expect(cd).not.toContain('%E2%80%AE');
    expect(cd).not.toContain('../');

    // 6. Resend 410 Gone -> graceful 404 without crash
    const gone410 = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_gone_410/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(gone410.statusCode).toBe(404);

    // 7. Unlinked legacy attachment (no blobId, no resendEmailId, no webhook/audit record) -> 409 attachment_not_downloadable
    const orphan409 = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_unlinked_legacy/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(orphan409.statusCode).toBe(409);
    expect(orphan409.json().blockedBy).toBe('attachment_not_downloadable');

    // 8. Stalled body timeout -> clean 502 with ZERO API key & ZERO signed query leak!
    const timeoutRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_sec_v224/attachments/att_timeout/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(timeoutRes.statusCode).toBe(502);
    expect(timeoutRes.body).not.toContain(TEST_RESEND_API_KEY);
    expect(timeoutRes.body).not.toContain('STALL_SECRET_TOKEN_777');
    expect(timeoutRes.body).not.toContain('/slow-stall');
  });

  it('PgBffStore historical lookup & backfill SQL strictly enforce triple isolation (tenant_id, legal_entity_id, project_id)', async () => {
    const executedQueries: Array<{ sql: string; params: unknown[] }> = [];
    const mockClient = {
      query: async (sql: string, params: unknown[] = []) => {
        executedQueries.push({ sql, params });
        if (sql.includes('SELECT messages_json FROM mail_threads')) {
          return {
            rows: [
              {
                messages_json: [
                  {
                    id: 'msg_in_sample_01',
                    attachments: [
                      {
                        id: '11111111-1111-4111-8111-111111111111',
                        name: 'doc.docx',
                        sizeLabel: '709.8 KB',
                        sha256: '0'.repeat(64),
                        contentType:
                          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                      },
                    ],
                  },
                ],
              },
            ],
          };
        }
        return { rows: [], rowCount: 1 };
      },
      release: () => {},
    };

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        executedQueries.push({ sql, params });
        if (sql.includes('FROM mail_messages m')) {
          return {
            rows: [
              {
                message_id: 'msg_in_sample_01',
                provider_email_id: '33333333-3333-4333-8333-333333333333',
              },
            ],
          };
        }
        if (sql.includes('FROM audit_event_chain')) {
          return {
            rows: [
              {
                message_id: 'msg_in_sample_02',
                provider_email_id: '44444444-4444-4444-8444-444444444444',
              },
            ],
          };
        }
        return { rows: [] };
      },
      connect: async () => mockClient,
    };

    const pgStore = new PgBffStore(mockPool as unknown as import('pg').Pool);
    const map = await pgStore.findResendInboundEmailIdsByMessages(DEFAULT_SCOPE, [
      { messageId: 'msg_in_sample_01', threadId: 'm_in_sample_thread_01' },
      { messageId: 'msg_in_sample_02', threadId: 'm_in_sample_thread_02' },
    ]);
    expect(map.get('msg_in_sample_01')).toBe('33333333-3333-4333-8333-333333333333');
    expect(map.get('msg_in_sample_02')).toBe('44444444-4444-4444-8444-444444444444');

    // Verify BOTH queries strictly filter by (tenant_id, legal_entity_id, project_id)
    const primaryQuery = executedQueries.find((q) => q.sql.includes('FROM mail_messages m'));
    expect(primaryQuery?.sql).toContain('m.tenant_id = $1');
    expect(primaryQuery?.sql).toContain('m.legal_entity_id = $2');
    expect(primaryQuery?.sql).toContain('m.project_id = $3');
    expect(primaryQuery?.params.slice(0, 3)).toEqual([
      DEFAULT_SCOPE.tenantId,
      DEFAULT_SCOPE.legalEntityId,
      DEFAULT_SCOPE.projectId,
    ]);

    const auditQuery = executedQueries.find((q) => q.sql.includes('FROM audit_event_chain'));
    expect(auditQuery?.sql).toContain('a.tenant_id = $1');
    expect(auditQuery?.sql).toContain('a.legal_entity_id = $2');
    expect(auditQuery?.sql).toContain('a.project_id = $3');
    // [V2.24 P0-1] Must use real PG16 column `payload_json` + triple-isolated `INNER JOIN mail_messages` (NEVER bare `payload->>`)
    expect(auditQuery?.sql).toContain("a.payload_json->>'providerEmailId'");
    expect(auditQuery?.sql).toContain("a.payload_json->>'messageId'");
    expect(auditQuery?.sql).toContain("a.payload_json->>'provider'");
    expect(auditQuery?.sql).toContain('INNER JOIN mail_messages m');
    expect(auditQuery?.sql).toContain('m.tenant_id = $1');
    expect(auditQuery?.sql).toContain('m.legal_entity_id = $2');
    expect(auditQuery?.sql).toContain('m.project_id = $3');
    expect(auditQuery?.sql).not.toMatch(/\bpayload->>/);

    const realSha = 'a'.repeat(64);
    const ok = await pgStore.backfillAttachmentMetadata(DEFAULT_SCOPE, {
      threadId: 'm_in_sample_thread_01',
      messageId: 'msg_in_sample_01',
      attachmentId: '11111111-1111-4111-8111-111111111111',
      patch: {
        sizeBytes: 726879,
        sizeLabel: '709.8 KB',
        sha256: realSha,
        sha256Verified: true,
        source: 'resend',
        resendEmailId: '33333333-3333-4333-8333-333333333333',
      },
    });
    expect(ok).toBe(true);
    const updateThreadSql = executedQueries.find((q) => q.sql.includes('UPDATE mail_threads'));
    const updateMsgSql = executedQueries.find((q) => q.sql.includes('UPDATE mail_messages'));
    expect(updateThreadSql?.sql).toContain('tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4');
    expect(updateMsgSql?.sql).toContain('tenant_id = $3');
    expect(updateMsgSql?.sql).toContain('legal_entity_id = $4');
    expect(updateMsgSql?.sql).toContain('project_id = $5');

    // [V2.24 P1-1] PgBffStore storage-layer immutability: once `sha256Verified === true`,
    // attempting to overwrite `sha256`, overwrite `sizeBytes`, or downgrade `sha256Verified` to `false`
    // MUST ROLLBACK, return false, and execute ZERO UPDATE statements!
    const immutableQueries: string[] = [];
    const verifiedMockClient = {
      query: async (sql: string) => {
        immutableQueries.push(sql);
        if (sql.includes('SELECT messages_json FROM mail_threads')) {
          return {
            rows: [
              {
                messages_json: [
                  {
                    id: 'msg_in_sample_01',
                    attachments: [
                      {
                        id: '11111111-1111-4111-8111-111111111111',
                        name: 'doc.docx',
                        sizeLabel: '709.8 KB',
                        sizeBytes: 726879,
                        sha256: realSha,
                        sha256Verified: true,
                        source: 'resend',
                        resendEmailId: '33333333-3333-4333-8333-333333333333',
                        contentType:
                          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                      },
                    ],
                  },
                ],
              },
            ],
          };
        }
        return { rows: [], rowCount: 1 };
      },
      release: () => {},
    };
    const verifiedPgStore = new PgBffStore({
      query: async () => ({ rows: [] }),
      connect: async () => verifiedMockClient,
    } as unknown as import('pg').Pool);

    const tamperHashAttempt = await verifiedPgStore.backfillAttachmentMetadata(DEFAULT_SCOPE, {
      threadId: 'm_in_sample_thread_01',
      messageId: 'msg_in_sample_01',
      attachmentId: '11111111-1111-4111-8111-111111111111',
      patch: { sha256: 'b'.repeat(64), sha256Verified: true, sizeBytes: 999 },
    });
    expect(tamperHashAttempt).toBe(false);

    const downgradeAttempt = await verifiedPgStore.backfillAttachmentMetadata(DEFAULT_SCOPE, {
      threadId: 'm_in_sample_thread_01',
      messageId: 'msg_in_sample_01',
      attachmentId: '11111111-1111-4111-8111-111111111111',
      patch: { sha256Verified: false },
    });
    expect(downgradeAttempt).toBe(false);
    expect(immutableQueries.some((q) => q.includes('UPDATE mail_threads'))).toBe(false);
    expect(immutableQueries.some((q) => q.includes('UPDATE mail_messages'))).toBe(false);
    expect(immutableQueries.filter((q) => q === 'ROLLBACK').length).toBe(2);
  });

  it('[V2.24 P1-1 + P2-1 + P2-2 + P2-3] blocks tampered re-download against verified SHA-256 (502 + zero temp residue + immutable store), rejects "." provider IDs, and returns explicit downloadable=false when Resend key is absent', async () => {
    // [P2-1] Strict Resend provider ID validation explicitly rejects "." / ".." / leading-trailing dots or dashes
    expect(isValidResendProviderId('.')).toBe(false);
    expect(isValidResendProviderId('..')).toBe(false);
    expect(isValidResendProviderId('.hidden')).toBe(false);
    expect(isValidResendProviderId('trailing.')).toBe(false);
    expect(isValidResendProviderId('-leading')).toBe(false);
    expect(isValidResendProviderId('trailing-')).toBe(false);
    expect(isValidResendProviderId('a/../b')).toBe(false);
    expect(isValidResendProviderId('')).toBe(false);
    expect(isValidResendProviderId('11111111-1111-4111-8111-111111111111')).toBe(true);
    expect(isValidResendProviderId('em_human_01')).toBe(true);
    expect(isValidResendProviderId('a')).toBe(true);

    // [P1-1] Route-level & InMemoryStore anti-tamper test
    const originalBytes = Buffer.from('ORIGINAL_VERIFIED_DOCX_BYTES_V224_INTEGRITY_OK');
    const originalSha = sha256Hex(originalBytes);
    const tamperedBytes = Buffer.from('TAMPERED_MALICIOUS_PAYLOAD_DIFFERENT_HASH_9999');
    const tamperedSha = sha256Hex(tamperedBytes);
    expect(tamperedSha).not.toBe(originalSha);

    let serveTampered = false;
    const cdn = await startLocalFileServer((req, res) => {
      if (req.url === '/integrity-doc') {
        const payload = serveTampered ? tamperedBytes : originalBytes;
        res.writeHead(200, {
          'Content-Type': 'application/pdf',
          'Content-Length': String(payload.byteLength),
        });
        res.end(payload);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const store = new InMemoryTransactionalStore();
    const ctx = await createBffServer({
      store,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      inboundWebhook: {
        resendApiKey: TEST_RESEND_API_KEY,
        allowUnsafeLoopbackForTest: true,
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              id: 'att_integrity_1',
              filename: 'signed-contract.pdf',
              content_type: 'application/pdf',
              size: (serveTampered ? tamperedBytes : originalBytes).byteLength,
              download_url: `${cdn.baseUrl}/integrity-doc`,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      },
    });
    activeServers.push(ctx);

    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'thr_integrity_v224',
      folder: 'inbox',
      unread: true,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'Vendor',
      fromEmail: 'vendor@external.example',
      participants: ['vendor@external.example', 'rfq-01@bot.acme.example'],
      timeLabel: '14:00',
      subject: 'Integrity Check',
      snippet: 'contract',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过',
      botHandling: true,
      botId: 'b1',
      botName: '华东询价助手 #01',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_integrity_v224',
          outgoing: false,
          senderDisplay: 'Vendor',
          senderEmail: 'vendor@external.example',
          timeLabel: '14:00',
          sentAtIso: '2026-12-31T14:00:00.000Z',
          bodyText: 'contract',
          attachments: [
            {
              id: 'att_integrity_1',
              name: 'signed-contract.pdf',
              sizeLabel: '46 B',
              sizeBytes: originalBytes.byteLength,
              sha256: '0'.repeat(64),
              sha256Verified: false,
              contentType: 'application/pdf',
              source: 'resend',
              resendEmailId: 'em_integrity_1',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '',
        currentStatus: '',
        coverageGap: '',
        inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: '' },
      },
    });

    const rfqBot = await issuePerBotCredential(store, 'b1');

    // First download: verifies real hash H1 & persists sha256Verified = true
    const firstRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_integrity_v224/attachments/att_integrity_1/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(firstRes.statusCode).toBe(200);
    expect(firstRes.headers['x-torchlink-attachment-sha256']).toBe(originalSha);
    expect(firstRes.rawPayload.equals(originalBytes)).toBe(true);

    const afterFirst = await store.getMailThread(DEFAULT_SCOPE, 'thr_integrity_v224');
    expect(afterFirst?.messages[0]?.attachments[0]).toMatchObject({
      sha256: originalSha,
      sha256Verified: true,
      sizeBytes: originalBytes.byteLength,
    });

    // Second download: upstream CDN serves tampered bytes H2 !== H1 -> MUST fail-closed HTTP 502!
    const tmpBefore = new Set(
      fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('torchlink-resend-att-')),
    );
    serveTampered = true;
    const tamperedRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/internal/bot-gateway/messages/msg_integrity_v224/attachments/att_integrity_1/content',
      headers: { Authorization: `Bearer ${rfqBot.credential}` },
    });
    expect(tamperedRes.statusCode).toBe(502);
    expect(tamperedRes.json().blockedBy).toBe('attachment_integrity_mismatch');
    expect(tamperedRes.json().reason).toBe('attachment_integrity_mismatch');
    expect(tamperedRes.body).not.toContain('TAMPERED_MALICIOUS_PAYLOAD');

    // Temp file MUST be unlinked immediately (zero residue)
    const tmpAfter = fs
      .readdirSync(os.tmpdir())
      .filter((f) => f.startsWith('torchlink-resend-att-') && !tmpBefore.has(f));
    expect(tmpAfter).toEqual([]);

    // Stored verified hash H1 & sizeBytes MUST NOT be overwritten!
    const afterTamper = await store.getMailThread(DEFAULT_SCOPE, 'thr_integrity_v224');
    expect(afterTamper?.messages[0]?.attachments[0]).toMatchObject({
      sha256: originalSha,
      sha256Verified: true,
      sizeBytes: originalBytes.byteLength,
    });

    // Direct InMemoryTransactionalStore.backfillAttachmentMetadata immutability guard
    expect(
      await store.backfillAttachmentMetadata(DEFAULT_SCOPE, {
        threadId: 'thr_integrity_v224',
        messageId: 'msg_integrity_v224',
        attachmentId: 'att_integrity_1',
        patch: { sha256: tamperedSha, sizeBytes: tamperedBytes.byteLength, sha256Verified: true },
      }),
    ).toBe(false);
    expect(
      await store.backfillAttachmentMetadata(DEFAULT_SCOPE, {
        threadId: 'thr_integrity_v224',
        messageId: 'msg_integrity_v224',
        attachmentId: 'att_integrity_1',
        patch: { sha256Verified: false },
      }),
    ).toBe(false);
    const afterDirectAttempt = await store.getMailThread(DEFAULT_SCOPE, 'thr_integrity_v224');
    expect(afterDirectAttempt?.messages[0]?.attachments[0]).toMatchObject({
      sha256: originalSha,
      sha256Verified: true,
      sizeBytes: originalBytes.byteLength,
    });

    // [P2-3] When RESEND_API_KEY is NOT configured, Web GET /api/v1/mail/threads/:id explicitly sets downloadable: false
    const noKeyStore = new InMemoryTransactionalStore();
    const noKeyCtx = await createBffServer({
      store: noKeyStore,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      // Deliberately omit resendApiKey / resendApiKeyFile
    });
    activeServers.push(noKeyCtx);
    const noKeyBaseUrl = await noKeyCtx.app.listen({ port: 0, host: '127.0.0.1' });

    await noKeyStore.saveMailThread(DEFAULT_SCOPE, {
      id: 'thr_nokey_resend',
      folder: 'inbox',
      unread: true,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'Ext',
      fromEmail: 'ext@external.example',
      participants: ['ext@external.example', 'procurement@bot.acme.example'],
      timeLabel: '15:00',
      subject: 'No Resend Key',
      snippet: 'test',
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      botHandling: false,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_nokey_1',
          outgoing: false,
          senderDisplay: 'Ext',
          senderEmail: 'ext@external.example',
          timeLabel: '15:00',
          sentAtIso: '2026-12-31T15:00:00.000Z',
          bodyText: 'test',
          attachments: [
            {
              id: 'att_nokey_1',
              name: 'file.docx',
              sizeLabel: '10 KB',
              sizeBytes: 10240,
              sha256: 'e'.repeat(64),
              contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
              source: 'resend',
              resendEmailId: 'em_nokey_1',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '',
        currentStatus: '',
        coverageGap: '',
        inboundDomainCheck: { level: 'E0', spf: 'none', dkim: 'none', dmarc: 'none', summary: '' },
      },
    });

    const jar = new HttpCookieJarClient();
    const webAdapter = new HttpDataAdapter({
      baseUrl: `${noKeyBaseUrl}/api/v1`,
      fetchImpl: jar.fetchImpl,
    });
    await webAdapter.login({ username: 'zhangwei', password: 'TorchLink#2026' });
    const noKeyThread = await webAdapter.getMailThread('thr_nokey_resend');
    expect(noKeyThread?.messages[0]?.attachments[0]?.downloadable).toBe(false);
  });

  it('enforces Web mailbox isolation (zero existence oracle on /api/v1/mail/messages/.../content), ops_admin 403, and cross-tenant historical lookup isolation', async () => {
    let resendCalls = 0;
    const store = new InMemoryTransactionalStore();
    const ctx = await createBffServer({
      store,
      kernel: new InMemoryStalwartAdapter(),
      security: { botGatewaySharedSecret: TEST_GATEWAY_SECRET },
      inboundWebhook: {
        resendApiKey: TEST_RESEND_API_KEY,
        allowUnsafeLoopbackForTest: true,
        fetchImpl: async () => {
          resendCalls += 1;
          return new Response(JSON.stringify({ message: 'should not be called' }), { status: 500 });
        },
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });

    // Seed Alice's private human Resend inbound thread (NOT owned by any Bot or colleague)
    await store.saveMailThread(DEFAULT_SCOPE, {
      id: 'thr_alice_resend_private',
      folder: 'inbox',
      unread: true,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'External Partner',
      fromEmail: 'partner@external.example',
      participants: ['partner@external.example', 'alice.private@bot.acme.example'],
      timeLabel: '12:00',
      subject: 'Private Contract',
      snippet: 'confidential',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过',
      botHandling: false,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_in_alice_private_1',
          outgoing: false,
          senderDisplay: 'External Partner',
          senderEmail: 'partner@external.example',
          timeLabel: '12:00',
          sentAtIso: '2026-12-31T12:00:00.000Z',
          bodyText: 'confidential',
          attachments: [
            {
              id: 'att_alice_resend_1',
              name: 'contract.pdf',
              sizeLabel: '10 KB',
              sha256: 'c'.repeat(64),
              contentType: 'application/pdf',
              source: 'resend',
              resendEmailId: 'em_alice_private_1',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '',
        currentStatus: '',
        coverageGap: '',
        inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: '' },
      },
    });

    await store.claimInboundWebhookEvent({
      svixId: 'svix_alice_priv',
      provider: 'resend',
      eventType: 'email.received',
      providerEmailId: 'em_alice_private_1',
    });
    await store.finalizeInboundWebhookEvent({
      svixId: 'svix_alice_priv',
      status: 'ingested',
      matchedThreadId: 'thr_alice_resend_private',
      matchedMessageId: 'msg_in_alice_private_1',
    });

    // Cross-tenant lookup in a DIFFERENT tenant/project scope MUST return empty map!
    const crossTenantMap = await store.findResendInboundEmailIdsByMessages(
      { tenantId: 'tnt_other_999', legalEntityId: 'le_other_01', projectId: 'PRJ-OTHER' },
      [{ messageId: 'msg_in_alice_private_1', threadId: 'thr_alice_resend_private' }],
    );
    expect(crossTenantMap.size).toBe(0);

    // Colleague zhangmin (different mailbox in same scope) cannot download Alice's private attachment via EITHER Web route!
    const zhangJar = new HttpCookieJarClient();
    const zhangAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: zhangJar.fetchImpl,
    });
    await zhangAdapter.login({ username: 'zhangwei', password: 'TorchLink#2026' });

    const r1 = await zhangJar.fetchImpl(
      `${baseUrl}/api/v1/mail/threads/thr_alice_resend_private/messages/msg_in_alice_private_1/attachments/att_alice_resend_1/content`,
    );
    expect(r1.status).toBe(403);

    const r2 = await zhangJar.fetchImpl(
      `${baseUrl}/api/v1/mail/messages/msg_in_alice_private_1/attachments/att_alice_resend_1/content`,
    );
    expect(r2.status).toBe(404);

    const r3 = await zhangJar.fetchImpl(
      `${baseUrl}/api/v1/mail/messages/msg_in_alice_private_1/attachments/att_alice_resend_1/content?threadId=thr_alice_resend_private`,
    );
    expect(r3.status).toBe(403);

    // ops_admin is strictly forbidden (403) on BOTH Web attachment download routes!
    const opsJar = new HttpCookieJarClient();
    const opsAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: opsJar.fetchImpl,
    });
    await opsAdapter.login({ username: 'opsadmin', password: 'OpsAdmin#2026' });

    const opsRes = await opsJar.fetchImpl(
      `${baseUrl}/api/v1/mail/messages/msg_in_alice_private_1/attachments/att_alice_resend_1/content`,
    );
    expect(opsRes.status).toBe(403);
    expect(resendCalls).toBe(0);
  });
});
