// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import type { MailThread } from '@torchlink/core-sdk';
import {
  buildPinnedRequestOptions,
  createBffServer,
  createPinnedLookupFunction,
  InboundMailWebhookDispatcher,
  InboundWebhookConfigError,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  isBlockedIpAddress,
  parseInboundMailWebhookConfigFromEnv,
  sanitizeSingleLineText,
  signHostAssertionJwt,
  signInboundMailWebhookPayload,
  signSvixPayload,
  validateWebhookTargetUrl,
  type BffServerContext,
  type InboundMailWebhookPayload,
} from '../src/index';

const TEST_SVIX_SECRET = `whsec_${Buffer.from('torchlink-v223-svix-signing-secret-32b').toString('base64')}`;
const TEST_RESEND_API_KEY = 're_test_v223_receiving_api_key_do_not_leak';
const TEST_HS256_SECRET = 'torchlink-v223-host-assertion-secret-32-chars-min!';
const TEST_SCOPE = {
  tenantId: 'tnt_demo_acme',
  legalEntityId: 'le_demo_hq',
  projectId: 'RFQ-2026-041',
};

interface CapturedWebhookRequest {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  rawBody: string;
  json: InboundMailWebhookPayload;
  receivedAtMs: number;
}

interface MockWebhookServer {
  baseUrl: string;
  port: number;
  requests: CapturedWebhookRequest[];
  rawRequestCount: number;
  setHandler: (
    handler: (
      req: http.IncomingMessage,
      rawBody: string,
      res: http.ServerResponse,
    ) => void | Promise<void>,
  ) => void;
  close: () => Promise<void>;
}

async function startMockWebhookServer(): Promise<MockWebhookServer> {
  const requests: CapturedWebhookRequest[] = [];
  let rawRequestCount = 0;
  let customHandler:
    | ((
        req: http.IncomingMessage,
        rawBody: string,
        res: http.ServerResponse,
      ) => void | Promise<void>)
    | null = null;
  const openSockets = new Set<import('node:net').Socket>();

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      rawRequestCount += 1;
      const rawBody = Buffer.concat(chunks).toString('utf8');
      if (customHandler) {
        void customHandler(req, rawBody, res);
        return;
      }
      let parsed: InboundMailWebhookPayload | null = null;
      try {
        parsed = JSON.parse(rawBody) as InboundMailWebhookPayload;
      } catch {
        parsed = null;
      }
      if (parsed) {
        requests.push({
          method: req.method ?? 'POST',
          url: req.url ?? '/',
          headers: req.headers,
          rawBody,
          json: parsed,
          receivedAtMs: Date.now(),
        });
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  server.on('connection', (socket) => {
    openSockets.add(socket);
    socket.on('close', () => openSockets.delete(socket));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Failed to bind local mock webhook server');
  }

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    port: address.port,
    requests,
    get rawRequestCount() {
      return rawRequestCount;
    },
    setHandler(handler) {
      customHandler = handler;
    },
    async close() {
      for (const socket of openSockets) {
        socket.destroy();
      }
      openSockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function buildSignedSvixHeaders(rawBody: string, svixId?: string): Record<string, string> {
  const id = svixId ?? `msg_v223_${crypto.randomBytes(6).toString('hex')}`;
  const ts = Math.floor(Date.now() / 1000);
  const sig = signSvixPayload(TEST_SVIX_SECRET, id, ts, rawBody);
  return {
    'content-type': 'application/json',
    'svix-id': id,
    'svix-timestamp': String(ts),
    'svix-signature': sig,
  };
}

function makeHostToken(
  scope = TEST_SCOPE,
  overrides?: Partial<{ sub: string; mailboxAddress: string; name: string; roles: string[] }>,
) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: overrides?.sub ?? 'usr_v223_admin',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      roles: overrides?.roles ?? ['manager'],
      name: overrides?.name ?? '张伟',
      orgName: '衍圣科技',
      ...(overrides?.mailboxAddress ? { email: overrides.mailboxAddress } : {}),
      iat: now,
      exp: now + 60,
      jti: `jti_v223_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

async function createApprovedBotWithCredential(
  app: BffServerContext['app'],
  name: string,
  mailbox: string,
): Promise<{ botId: string; credential: string }> {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/v1/bots',
    headers: { 'x-torchlink-host-assertion': makeHostToken() },
    payload: { name, role: '外部协同', mailbox },
  });
  expect(createRes.statusCode).toBe(200);
  const botId = (createRes.json() as { id: string }).id;

  const approveRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/approve`,
    headers: { 'x-torchlink-host-assertion': makeHostToken() },
  });
  expect(approveRes.statusCode).toBe(200);

  const issueRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/gateway-token/issue`,
    headers: { 'x-torchlink-host-assertion': makeHostToken() },
    payload: { label: `v223-${name}` },
  });
  expect(issueRes.statusCode).toBe(200);
  const credential = (issueRes.json() as { gatewayToken: string }).gatewayToken;
  return { botId, credential };
}

function buildSeededBotThread(threadId: string, botId: string, botMailbox: string): MailThread {
  return {
    id: threadId,
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '合作客户',
    fromEmail: 'client@partner.example',
    participants: ['client@partner.example', botMailbox],
    timeLabel: '09:00',
    subject: '项目交付资料同步',
    snippet: '请内部团队协助核对',
    verificationLevel: 'E1',
    verifyLabel: '域认证通过 · 代表权未核实',
    botHandling: true,
    botId,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: `msg_${threadId}`,
        outgoing: false,
        senderDisplay: '合作客户',
        senderEmail: 'client@partner.example',
        to: [botMailbox],
        rfcMessageId: `<${threadId}@partner.example>`,
        timeLabel: '09:00',
        sentAtIso: '2026-12-29T01:00:00.000Z',
        bodyText: 'TOP_SECRET_FORWARD_BODY_NEVER_LEAK_TO_WEBHOOK 请核对附件方案。',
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
  };
}

describe('TorchLink V2.23 — Real-Time Per-Mailbox Inbound Mail Outbound Webhook Push Engine', () => {
  const activeServers: BffServerContext[] = [];
  const activeMocks: MockWebhookServer[] = [];
  const activeDispatchers: InboundMailWebhookDispatcher[] = [];

  afterEach(async () => {
    while (activeDispatchers.length > 0) {
      activeDispatchers.pop()?.close();
    }
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      if (srv) await srv.app.close();
    }
    while (activeMocks.length > 0) {
      const mock = activeMocks.pop();
      if (mock) await mock.close();
    }
  });

  describe('1. Config parsing (fail-closed, zero secret/URL leakage)', () => {
    it('silently disables when BFF_BOT_INBOUND_WEBHOOK_MAP_JSON is unset or blank', () => {
      expect(parseInboundMailWebhookConfigFromEnv({})).toBeUndefined();
      expect(
        parseInboundMailWebhookConfigFromEnv({ BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: '   ' }),
      ).toBeUndefined();
    });

    it('parses shorthand string and object entries, skips disabled entries, normalizes mailboxes, and clamps timeout/retries', () => {
      const parsed = parseInboundMailWebhookConfigFromEnv({
        BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
          'Assistant@Company.EXAMPLE': 'https://hooks.automation.example/v1/trigger/abc123',
          'ops@company.example': {
            url: 'https://sub.hooks.automation.example/webhook/xyz789?key=secret',
            secret: 'hmac_secret_value_123',
            enabled: true,
          },
          'disabled@company.example': {
            url: 'http://127.0.0.1:9999/ignored',
            enabled: false,
          },
        }),
        BFF_BOT_INBOUND_WEBHOOK_ALLOWED_HOSTS: 'hooks.automation.example, other.example',
        BFF_BOT_INBOUND_WEBHOOK_TIMEOUT_MS: '500',
        BFF_BOT_INBOUND_WEBHOOK_MAX_RETRIES: '99',
      });

      expect(parsed).toBeDefined();
      expect(Object.keys(parsed!.targets)).toEqual([
        'assistant@company.example',
        'ops@company.example',
      ]);
      expect(parsed!.targets['assistant@company.example']?.url).toBe(
        'https://hooks.automation.example/v1/trigger/abc123',
      );
      expect(parsed!.targets['ops@company.example']?.secret).toBe('hmac_secret_value_123');
      expect(parsed!.timeoutMs).toBe(1000);
      expect(parsed!.maxRetries).toBe(5);

      const upperClamp = parseInboundMailWebhookConfigFromEnv({
        BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
          'bot@company.example': 'https://hooks.automation.example/call',
        }),
        BFF_BOT_INBOUND_WEBHOOK_TIMEOUT_MS: '60000',
        BFF_BOT_INBOUND_WEBHOOK_MAX_RETRIES: '-3',
      });
      expect(upperClamp!.timeoutMs).toBe(15000);
      expect(upperClamp!.maxRetries).toBe(0);
    });

    it('fails closed on invalid JSON, non-object root, non-https, userinfo, non-443 port, private/loopback IPs, and host allowlist violations WITHOUT echoing URL path, query, or secret', () => {
      const secretPath = '/super-secret-orca-path-998877';
      const secretQuery = 'token=ultra_secret_query_token_554433';
      const hmacSecret = 'hmac_super_secret_key_112233';

      const expectFailWithoutLeak = (fn: () => unknown) => {
        let caught: unknown;
        try {
          fn();
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(InboundWebhookConfigError);
        const message = (caught as Error).message;
        expect(message).not.toContain(secretPath);
        expect(message).not.toContain(secretQuery);
        expect(message).not.toContain(hmacSecret);
        expect(message).not.toContain('user_leak');
        expect(message).not.toContain('pass_leak');
      };

      // Invalid JSON
      expectFailWithoutLeak(() =>
        parseInboundMailWebhookConfigFromEnv({
          BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: `{"a@b.com":"https://hooks.example.com${secretPath}?${secretQuery}"`,
        }),
      );

      // Non-object root
      expectFailWithoutLeak(() =>
        parseInboundMailWebhookConfigFromEnv({
          BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify([
            `https://hooks.example.com${secretPath}?${secretQuery}`,
          ]),
        }),
      );

      // Disallowed URLs (http, userinfo, port, loopback/private/CGNAT/metadata/IPv6)
      const forbiddenUrls = [
        `http://hooks.example.com${secretPath}?${secretQuery}`,
        `https://user_leak:pass_leak@hooks.example.com${secretPath}?${secretQuery}`,
        `https://hooks.example.com:8443${secretPath}?${secretQuery}`,
        `https://127.0.0.1${secretPath}?${secretQuery}`,
        `https://localhost${secretPath}?${secretQuery}`,
        `https://10.0.0.1${secretPath}?${secretQuery}`,
        `https://100.64.23.45${secretPath}?${secretQuery}`,
        `https://169.254.169.254${secretPath}?${secretQuery}`,
        `https://172.16.0.1${secretPath}?${secretQuery}`,
        `https://192.168.1.1${secretPath}?${secretQuery}`,
        `https://0.0.0.0${secretPath}?${secretQuery}`,
        `https://[::1]${secretPath}?${secretQuery}`,
        `https://[::]${secretPath}?${secretQuery}`,
        `https://[fc00::1]${secretPath}?${secretQuery}`,
        `https://[fe80::1]${secretPath}?${secretQuery}`,
        `https://[::ffff:10.0.0.1]${secretPath}?${secretQuery}`,
        `https://[::ffff:127.0.0.1]${secretPath}?${secretQuery}`,
      ];

      for (const badUrl of forbiddenUrls) {
        expectFailWithoutLeak(() =>
          parseInboundMailWebhookConfigFromEnv({
            BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
              'assistant@company.example': { url: badUrl, secret: hmacSecret, enabled: true },
            }),
          }),
        );
      }

      // Allowlist rejection (non-matching host & suffix spoof)
      expectFailWithoutLeak(() =>
        parseInboundMailWebhookConfigFromEnv({
          BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
            'assistant@company.example': {
              url: `https://evil-orca.example${secretPath}?${secretQuery}`,
              secret: hmacSecret,
            },
          }),
          BFF_BOT_INBOUND_WEBHOOK_ALLOWED_HOSTS: 'orca.example',
        }),
      );

      // Direct URL validator check for non-https
      expectFailWithoutLeak(() =>
        validateWebhookTargetUrl(`ftp://hooks.example.com${secretPath}?${secretQuery}`, {
          mailboxLabel: 'assistant@company.example',
        }),
      );
    });
  });

  describe('2. Anti-SSRF (IP ranges + DNS Rebinding) & Anti-Redirect', () => {
    it('blocks all private, loopback, link-local, CGNAT, multicast, reserved IPv4/IPv6 & IPv4-mapped IPv6 ranges', () => {
      const blockedIps = [
        '0.0.0.0',
        '0.1.2.3',
        '10.0.0.1',
        '10.255.255.254',
        '100.64.0.1',
        '100.64.12.34',
        '100.127.255.254',
        '127.0.0.1',
        '127.255.255.254',
        '169.254.169.254',
        '172.16.0.1',
        '172.31.255.254',
        '192.168.0.1',
        '224.0.0.1',
        '240.0.0.1',
        '255.255.255.255',
        '::',
        '::1',
        'fc00::1',
        'fd12:3456:789a::1',
        'fe80::1',
        'fe80::1%eth0',
        'ff02::1',
        '::ffff:10.0.0.1',
        '::ffff:127.0.0.1',
        '::ffff:100.64.1.2',
        '::ffff:169.254.169.254',
        '::ffff:a00:1',
        '::ffff:7f00:1',
      ];
      for (const ip of blockedIps) {
        expect(isBlockedIpAddress(ip), `Expected ${ip} to be blocked`).toBe(true);
      }

      const publicIps = [
        '93.184.216.34',
        '1.1.1.1',
        '8.8.8.8',
        '100.63.255.254',
        '100.128.0.1',
        '172.15.255.254',
        '172.32.0.1',
        '2606:2800:220:1:248:1893:25c8:1946',
      ];
      for (const ip of publicIps) {
        expect(isBlockedIpAddress(ip), `Expected ${ip} to be allowed`).toBe(false);
      }
    });

    it('blocks DNS rebinding to private/CGNAT/metadata/loopback IPs before calling fetch and writes sanitized audit only', async () => {
      const store = new InMemoryTransactionalStore();
      let fetchCalls = 0;
      const secretPath = '/hooks/secret-dns-rebind-token-999';
      const secretValue = 'dns_rebind_hmac_secret_777';

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': {
            url: `https://hooks.rebind.example${secretPath}?key=do_not_leak`,
            secret: secretValue,
          },
        },
        maxRetries: 2,
        retryBaseDelayMs: 5,
        store,
        dnsLookup: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '100.64.42.9', family: 4 }, // One private/CGNAT IP -> must fail-closed!
        ],
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response('ok', { status: 200 });
        },
      });
      activeDispatchers.push(dispatcher);

      const enqueueRes = dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b_rfq_01',
        threadId: 'm_dns_rebind',
        messageId: 'msg_dns_rebind',
        rfcMessageId: '<dns-rebind-1@vendor.example>',
        from: 'vendor@external.example',
        fromDisplayName: 'Vendor',
        subject: 'DNS Rebind Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });
      expect(enqueueRes.enqueued).toBe(true);

      await dispatcher.waitForIdle();
      expect(fetchCalls).toBe(0);

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const failedAudit = audits.find((a) => a.eventType === 'inbound_webhook.failed');
      expect(failedAudit).toBeDefined();
      expect(failedAudit!.payload.targetHost).toBe('hooks.rebind.example');
      expect(failedAudit!.payload.errorCode).toBe('ssrf_blocked');
      expect(failedAudit!.payload.attempts).toBe(1);

      const serialized = JSON.stringify(audits);
      expect(serialized).not.toContain(secretPath);
      expect(serialized).not.toContain('do_not_leak');
      expect(serialized).not.toContain(secretValue);
    });

    it('strictly blocks HTTP 302 redirects without following or retrying', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const store = new InMemoryTransactionalStore();

      let redirectedTargetHits = 0;
      mock.setHandler((req, _rawBody, res) => {
        if (req.url?.startsWith('/redirect-target')) {
          redirectedTargetHits += 1;
          res.writeHead(200);
          res.end('should never be reached');
          return;
        }
        res.writeHead(302, { Location: `${mock.baseUrl}/redirect-target` });
        res.end();
      });

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/secret-redirect-path?tok=hidden123`,
        },
        allowUnsafeLoopbackForTest: true,
        maxRetries: 3,
        retryBaseDelayMs: 5,
        store,
      });
      activeDispatchers.push(dispatcher);

      dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b_rfq_01',
        threadId: 'm_redir_1',
        messageId: 'msg_redir_1',
        rfcMessageId: '<redir-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Redirect Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await dispatcher.waitForIdle();
      expect(redirectedTargetHits).toBe(0);
      expect(mock.rawRequestCount).toBe(1); // Zero retries on blocked redirect

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const failedAudit = audits.find((a) => a.eventType === 'inbound_webhook.failed');
      expect(failedAudit).toBeDefined();
      expect(failedAudit!.payload.errorCode).toBe('redirect_blocked');
      expect(failedAudit!.payload.attempts).toBe(1);
      expect(JSON.stringify(audits)).not.toContain('secret-redirect-path');
      expect(JSON.stringify(audits)).not.toContain('hidden123');
    });
  });

  describe('3. Sanitized metadata-only payload & HMAC-SHA256 signature verification', () => {
    it('delivers exact metadata-only JSON, strips control chars & truncates subject <=200, omits body/HTML/secrets, and signs HMAC-SHA256', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      const secretPath = '/hooks/orca-secret-endpoint-abc123';
      const hmacSecret = 'v223_hmac_signing_secret_do_not_expose';
      const sensitiveBodyText = 'CONFIDENTIAL_WIRE_TRANSFER_PASSWORD_999888';
      const sensitiveBodyHtml = '<p><b>HTML_SECRET_TOKEN_777666</b></p>';
      const longDirtySubject = `Line1\r\nLine2\t\x00${'A'.repeat(240)}`;

      const resendFetchMock: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            id: 'em_v223_payload_check',
            from: 'External\tPartner <partner@vendor.example>',
            to: ['rfq-01@bot.acme.example'],
            subject: longDirtySubject,
            text: sensitiveBodyText,
            html: sensitiveBodyHtml,
            created_at: '2026-12-29T07:00:00.000Z',
            headers: {
              'message-id': '<Payload-Check-001@Vendor.Example>',
              'authentication-results': 'mx.resend.com; spf=pass; dkim=pass; dmarc=pass',
            },
            attachments: [
              { id: 'att_1', filename: 'secret-quote.pdf', content_type: 'application/pdf', size: 2048 },
              { id: 'att_2', filename: 'spec.xlsx', content_type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', size: 4096 },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );

      const ctx = await createBffServer({
        security: { botGatewaySharedSecret: 'v223-test-gateway-secret-32-chars!' },
        inboundWebhook: {
          webhookSecret: TEST_SVIX_SECRET,
          resendApiKey: TEST_RESEND_API_KEY,
          resendApiBaseUrl: 'https://mock-resend.internal',
          fetchImpl: resendFetchMock,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': {
              url: `${mock.baseUrl}${secretPath}?key=query_secret_123`,
              secret: hmacSecret,
              enabled: true,
            },
          },
          allowUnsafeLoopbackForTest: true,
          retryBaseDelayMs: 5,
        },
      });
      activeServers.push(ctx);

      const rawWebhookBody = JSON.stringify({
        type: 'email.received',
        data: { email_id: 'em_v223_payload_check', to: ['rfq-01@bot.acme.example'] },
      });

      const res = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawWebhookBody, 'svix_v223_payload_1'),
        payload: rawWebhookBody,
      });
      expect(res.statusCode).toBe(200);

      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);

      const delivered = mock.requests[0]!;
      expect(delivered.headers['content-type']).toBe('application/json; charset=utf-8');
      expect(delivered.headers['user-agent']).toBe('TorchLink-BFF-Webhook/1.0');
      expect(delivered.headers['x-torchlink-event']).toBe('mail.received');
      expect(delivered.headers['x-torchlink-delivery-id']).toBe(delivered.json.deliveryId);
      expect(delivered.headers['x-torchlink-idempotency-key']).toBe(delivered.json.idempotencyKey);

      // Verify HMAC-SHA256 signature header
      const tsHeader = delivered.headers['x-torchlink-timestamp'] as string;
      const sigHeader = delivered.headers['x-torchlink-signature'] as string;
      expect(tsHeader).toMatch(/^\d+$/);
      const expectedSig = signInboundMailWebhookPayload(hmacSecret, tsHeader, delivered.rawBody);
      expect(
        crypto.timingSafeEqual(Buffer.from(sigHeader, 'utf8'), Buffer.from(expectedSig, 'utf8')),
      ).toBe(true);

      // Exact sanitized metadata assertions
      const payload = delivered.json;
      expect(payload.event).toBe('mail.received');
      expect(payload.version).toBe('1');
      expect(payload.deliveryId).toMatch(/^whd_[0-9a-f]{24}$/);
      expect(payload.idempotencyKey).toMatch(/^[0-9a-f]{64}$/);
      expect(payload.mailbox).toBe('rfq-01@bot.acme.example');
      expect(payload.botId).toBe('b1');
      expect(payload.threadId).toBeTruthy();
      expect(payload.messageId).toBeTruthy();
      expect(payload.rfcMessageId).toBe('<Payload-Check-001@Vendor.Example>');
      expect(payload.from).toBe('partner@vendor.example');
      expect(payload.fromDisplayName).toBe('External Partner');
      expect(payload.subject.length).toBeLessThanOrEqual(200);
      expect(payload.subject).not.toMatch(/[\r\n\t\x00]/);
      expect(payload.receivedAtIso).toBe('2026-12-29T07:00:00.000Z');
      expect(payload.attachmentCount).toBe(2);
      expect(payload.channel).toBe('resend_inbound');
      expect(payload.verificationLevel).toBe('E1');

      // Zero leakage of body, HTML, attachment filenames, URL path, query, or secret
      expect(delivered.rawBody).not.toContain(sensitiveBodyText);
      expect(delivered.rawBody).not.toContain(sensitiveBodyHtml);
      expect(delivered.rawBody).not.toContain('bodyText');
      expect(delivered.rawBody).not.toContain('bodyHtml');
      expect(delivered.rawBody).not.toContain('secret-quote.pdf');
      expect(delivered.rawBody).not.toContain(hmacSecret);
      expect(delivered.rawBody).not.toContain(secretPath);
      expect(delivered.rawBody).not.toContain('query_secret_123');
    });
  });

  describe('4. All 4 inbound/delivery paths & cross-path idempotency deduplication', () => {
    it('Resend inbound pushes once, replay pushes 0 times, subsequent JMAP sync of same rfcMessageId pushes 0 times, and direct-to-Stalwart JMAP mail pushes once', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();
      const sharedRfcId = '<EXT-CROSS-PATH-001@vendor.example>';

      const resendFetchMock: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            id: 'em_v223_cross_path',
            from: 'Supplier <sales@vendor.example>',
            to: ['rfq-01@bot.acme.example'],
            subject: 'Cross-Path Dedup Inquiry',
            text: 'Body should never appear in webhook.',
            created_at: '2026-12-29T08:00:00.000Z',
            headers: {
              'message-id': sharedRfcId,
              'authentication-results': 'mx.resend.com; spf=pass; dkim=pass; dmarc=pass',
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );

      const ctx = await createBffServer({
        store,
        kernel,
        security: {
          botGatewaySharedSecret: 'v223-cross-path-gateway-secret-32c',
          hostAssertionSecret: TEST_HS256_SECRET,
        },
        inboundWebhook: {
          webhookSecret: TEST_SVIX_SECRET,
          resendApiKey: TEST_RESEND_API_KEY,
          resendApiBaseUrl: 'https://mock-resend.internal',
          fetchImpl: resendFetchMock,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/rfq-01`,
          },
          allowUnsafeLoopbackForTest: true,
          retryBaseDelayMs: 5,
        },
      });
      activeServers.push(ctx);

      const rawBody = JSON.stringify({
        type: 'email.received',
        data: { email_id: 'em_v223_cross_path', to: ['rfq-01@bot.acme.example'] },
      });

      // Step A: First Resend webhook -> 1 push
      const res1 = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawBody, 'svix_cross_1'),
        payload: rawBody,
      });
      expect(res1.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);
      expect(mock.requests[0]!.json.channel).toBe('resend_inbound');

      // Step B: Duplicate Resend webhook replay -> HTTP 200, 0 extra pushes
      const res2 = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawBody, 'svix_cross_1'),
        payload: rawBody,
      });
      expect(res2.statusCode).toBe(200);
      expect((res2.json() as { duplicate?: boolean }).duplicate).toBe(true);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);

      // Step C: Stalwart JMAP sync encounters the SAME rfcMessageId (different casing/no angle brackets) -> 0 extra pushes!
      kernel.receiveInboundExternalEmail({
        id: 'jmap_dup_1',
        rfc822MessageId: 'ext-cross-path-001@vendor.example',
        fromName: 'Supplier',
        fromEmail: 'sales@vendor.example',
        toEmail: 'rfq-01@bot.acme.example',
        subject: 'Cross-Path Dedup Inquiry',
        bodyText: 'Same email pulled from Stalwart JMAP',
        sentAtIso: '2026-12-29T08:00:00.000Z',
        attachments: [],
        rawHeaders: [],
      });

      const listRes1 = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { 'x-bot-gateway-token': 'v223-cross-path-gateway-secret-32c' },
        payload: {
          botId: 'b1',
          fencingEpoch: 12,
          tenantId: TEST_SCOPE.tenantId,
          legalEntityId: TEST_SCOPE.legalEntityId,
          projectId: TEST_SCOPE.projectId,
          action: 'list_threads',
        },
      });
      expect(listRes1.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);

      // Step D: Direct-to-Stalwart email (bypassing Resend/BFF) -> JMAP sync pushes ONCE!
      kernel.receiveInboundExternalEmail({
        id: 'jmap_fresh_2',
        rfc822MessageId: '<DIRECT-JMAP-002@vendor.example>',
        fromName: 'Direct Partner',
        fromEmail: 'direct@vendor.example',
        toEmail: 'rfq-01@bot.acme.example',
        subject: 'Direct Stalwart Mail',
        bodyText: 'SECRET_JMAP_BODY_NEVER_IN_WEBHOOK',
        sentAtIso: '2026-12-29T08:05:00.000Z',
        attachments: [],
        rawHeaders: [],
      });

      const listRes2 = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { 'x-bot-gateway-token': 'v223-cross-path-gateway-secret-32c' },
        payload: {
          botId: 'b1',
          fencingEpoch: 12,
          tenantId: TEST_SCOPE.tenantId,
          legalEntityId: TEST_SCOPE.legalEntityId,
          projectId: TEST_SCOPE.projectId,
          action: 'list_threads',
        },
      });
      expect(listRes2.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(2);
      expect(mock.requests[1]!.json.channel).toBe('stalwart_jmap_sync');
      expect(mock.requests[1]!.json.rfcMessageId).toBe('<DIRECT-JMAP-002@vendor.example>');
      expect(mock.requests[1]!.rawBody).not.toContain('SECRET_JMAP_BODY_NEVER_IN_WEBHOOK');

      // Step E: Subsequent JMAP poll does not re-push
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { 'x-bot-gateway-token': 'v223-cross-path-gateway-secret-32c' },
        payload: {
          botId: 'b1',
          fencingEpoch: 12,
          tenantId: TEST_SCOPE.tenantId,
          legalEntityId: TEST_SCOPE.legalEntityId,
          projectId: TEST_SCOPE.projectId,
          action: 'list_threads',
        },
      });
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(2);
    });

    it('triggers webhooks on BFF human send, Bot send_email, and internal_forward while preventing self-send loops', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      const store = new InMemoryTransactionalStore();
      const kernel = new InMemoryStalwartAdapter();

      const ctx = await createBffServer({
        store,
        kernel,
        security: {
          botGatewaySharedSecret: 'v223-internal-paths-secret-32chars',
          hostAssertionSecret: TEST_HS256_SECRET,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/rfq-01`,
            'procurement@bot.acme.example': `${mock.baseUrl}/hooks/procurement`,
            'assistant@bot.acme.example': `${mock.baseUrl}/hooks/assistant`,
          },
          allowUnsafeLoopbackForTest: true,
          retryBaseDelayMs: 5,
        },
      });
      activeServers.push(ctx);

      // Provision an additional active Bot `assistant@bot.acme.example`
      const nexusBot = await createApprovedBotWithCredential(
        ctx.app,
        'Assistant 助手',
        'assistant@bot.acme.example',
      );
      const rfqCredRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/bots/b1/gateway-token/issue',
        headers: { 'x-torchlink-host-assertion': makeHostToken() },
        payload: { label: 'v223-rfq-token' },
      });
      expect(rfqCredRes.statusCode).toBe(200);
      const rfqCred = (rfqCredRes.json() as { gatewayToken: string }).gatewayToken;

      // 1) Human login (zhangwei -> procurement@bot.acme.example) & send to same-domain Bot rfq-01@bot.acme.example
      const loginRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        headers: { 'x-torchlink-client': 'standalone-shell' },
        payload: { username: 'zhangwei', password: 'TorchLink#2026' },
      });
      expect(loginRes.statusCode).toBe(200);
      const setCookies = loginRes.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
      const csrfToken = (loginRes.json() as { csrfToken: string }).csrfToken;

      const preCheckToBot = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/mail/actions/pre-send-check',
        headers: { cookie: setCookies, 'x-csrf-token': csrfToken },
        payload: {
          senderMode: 'human',
          recipients: ['rfq-01@bot.acme.example'],
          subject: '内部任务指派给 RFQ Bot',
          body: 'PRIVATE_HUMAN_BODY_MUST_NOT_LEAK 请跟进新报价。',
          attachments: [],
        },
      });
      expect(preCheckToBot.statusCode).toBe(200);
      const freezeToBot = (
        preCheckToBot.json() as {
          isolatedPreviews: Array<{
            approvalFreeze: {
              actionId: string;
              approvalId: string;
              bindingDigest: string;
              fencingEpoch: number;
            };
          }>;
        }
      ).isolatedPreviews[0]!.approvalFreeze;

      const sendToBotRes = await ctx.app.inject({
        method: 'POST',
        url: `/api/v1/mail/actions/${freezeToBot.actionId}/send`,
        headers: { cookie: setCookies, 'x-csrf-token': csrfToken },
        payload: {
          approval_id: freezeToBot.approvalId,
          expected_binding_digest: freezeToBot.bindingDigest,
          fencing_epoch: freezeToBot.fencingEpoch,
          idempotency_key: 'idem_v223_human_to_bot_1',
        },
      });
      expect(sendToBotRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);
      expect(mock.requests[0]!.json.channel).toBe('internal_mail');
      expect(mock.requests[0]!.json.mailbox).toBe('rfq-01@bot.acme.example');
      expect(mock.requests[0]!.json.botId).toBe('b1');
      expect(mock.requests[0]!.json.from).toBe('procurement@bot.acme.example');
      expect(mock.requests[0]!.json.verificationLevel).toBe('E2');
      expect(mock.requests[0]!.rawBody).not.toContain('PRIVATE_HUMAN_BODY_MUST_NOT_LEAK');

      // 2) Human self-send (procurement@bot.acme.example -> procurement@bot.acme.example) -> 0 webhook pushes!
      const preCheckSelf = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/mail/actions/pre-send-check',
        headers: { cookie: setCookies, 'x-csrf-token': csrfToken },
        payload: {
          senderMode: 'human',
          recipients: ['procurement@bot.acme.example'],
          subject: '自发备忘录',
          body: '自己发给自己的提醒。',
          attachments: [],
        },
      });
      expect(preCheckSelf.statusCode).toBe(200);
      const freezeSelf = (
        preCheckSelf.json() as {
          isolatedPreviews: Array<{
            approvalFreeze: {
              actionId: string;
              approvalId: string;
              bindingDigest: string;
              fencingEpoch: number;
            };
          }>;
        }
      ).isolatedPreviews[0]!.approvalFreeze;

      const sendSelfRes = await ctx.app.inject({
        method: 'POST',
        url: `/api/v1/mail/actions/${freezeSelf.actionId}/send`,
        headers: { cookie: setCookies, 'x-csrf-token': csrfToken },
        payload: {
          approval_id: freezeSelf.approvalId,
          expected_binding_digest: freezeSelf.bindingDigest,
          fencing_epoch: freezeSelf.fencingEpoch,
          idempotency_key: 'idem_v223_human_self_1',
        },
      });
      expect(sendSelfRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1); // Self-send produced 0 pushes

      // 3) Bot send_email to same-domain peer Bot (rfq-01 -> assistant, cc procurement) -> pushes for both!
      const botSendRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { authorization: `Bearer ${rfqCred}` },
        payload: {
          action: 'send_email',
          params: {
            to: ['assistant@bot.acme.example'],
            cc: ['procurement@bot.acme.example'],
            subject: 'Bot 间协作通知',
            bodyText: 'BOT_SECRET_BODY_DO_NOT_PUSH 请同步最新规格书。',
          },
        },
      });
      expect(botSendRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(3);
      const botSendEvents = mock.requests.slice(1);
      expect(botSendEvents.map((r) => r.json.mailbox).sort()).toEqual([
        'assistant@bot.acme.example',
        'procurement@bot.acme.example',
      ]);
      for (const ev of botSendEvents) {
        expect(ev.json.channel).toBe('internal_bot_gateway');
        expect(ev.json.from).toBe('rfq-01@bot.acme.example');
        expect(ev.json.verificationLevel).toBe('E2');
        expect(ev.rawBody).not.toContain('BOT_SECRET_BODY_DO_NOT_PUSH');
      }
      const nexusEvent = botSendEvents.find(
        (r) => r.json.mailbox === 'assistant@bot.acme.example',
      )!;
      expect(nexusEvent.json.botId).toBe(nexusBot.botId);

      // 4) Bot self-send (rfq-01 -> rfq-01) -> 0 extra pushes!
      const botSelfSendRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { authorization: `Bearer ${rfqCred}` },
        payload: {
          action: 'send_email',
          params: {
            to: ['rfq-01@bot.acme.example'],
            subject: 'Bot 自发自收测试',
            bodyText: '不得触发自我唤醒死循环。',
          },
        },
      });
      expect(botSelfSendRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(3);

      // 5) Bot internal_forward (rfq-01 -> assistant) -> 1 push with channel='internal_forward'
      await store.saveMailThread(
        TEST_SCOPE,
        buildSeededBotThread('m_v223_src_fwd', 'b1', 'rfq-01@bot.acme.example'),
      );
      const fwdRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { authorization: `Bearer ${rfqCred}` },
        payload: {
          action: 'internal_forward',
          params: {
            threadId: 'm_v223_src_fwd',
            targetBotId: nexusBot.botId,
            internalNote: '请 Assistant 立即处理这份客户资料',
          },
        },
      });
      expect(fwdRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(4);
      const fwdEvent = mock.requests[3]!;
      expect(fwdEvent.json.channel).toBe('internal_forward');
      expect(fwdEvent.json.mailbox).toBe('assistant@bot.acme.example');
      expect(fwdEvent.json.botId).toBe(nexusBot.botId);
      expect(fwdEvent.json.from).toBe('rfq-01@bot.acme.example');
      expect(fwdEvent.json.verificationLevel).toBe('E2');
      expect(fwdEvent.rawBody).not.toContain('TOP_SECRET_FORWARD_BODY_NEVER_LEAK_TO_WEBHOOK');

      // 6) Human mailbox JMAP sync fallback via GET /api/v1/mail/threads triggers once for non-self mail
      kernel.receiveInboundExternalEmail({
        id: 'jmap_human_1',
        rfc822MessageId: '<HUMAN-JMAP-001@vendor.example>',
        fromName: 'External Vendor',
        fromEmail: 'vendor@external.example',
        toEmail: 'procurement@bot.acme.example',
        subject: 'Human JMAP Fallback Notice',
        bodyText: 'HUMAN_JMAP_SECRET_BODY',
        sentAtIso: '2026-12-29T09:10:00.000Z',
        attachments: [],
        rawHeaders: [],
      });
      const humanThreadsRes = await ctx.app.inject({
        method: 'GET',
        url: '/api/v1/mail/threads?folder=inbox',
        headers: { cookie: setCookies },
      });
      expect(humanThreadsRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(5);
      expect(mock.requests[4]!.json.channel).toBe('stalwart_jmap_sync');
      expect(mock.requests[4]!.json.mailbox).toBe('procurement@bot.acme.example');
      expect(mock.requests[4]!.rawBody).not.toContain('HUMAN_JMAP_SECRET_BODY');

      // 7) Cross-path dedup: JMAP sync seeing the exact rfcMessageId already pushed by Bot send_email produces 0 duplicate pushes
      const sentRfcId = (botSendRes.json() as { result: { messageId: string } }).result.messageId;
      kernel.receiveInboundExternalEmail({
        id: 'jmap_dup_internal_bot_send',
        rfc822MessageId: sentRfcId,
        fromName: 'RFQ Bot',
        fromEmail: 'rfq-01@bot.acme.example',
        toEmail: 'assistant@bot.acme.example',
        subject: 'Bot 间协作通知',
        bodyText: 'Same internal email synced via JMAP',
        sentAtIso: '2026-12-29T09:12:00.000Z',
        attachments: [],
        rawHeaders: [],
      });
      const nexusListRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { authorization: `Bearer ${nexusBot.credential}` },
        payload: { action: 'list_threads' },
      });
      expect(nexusListRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(5);

      // 8) Human internal-forward endpoint also triggers channel='internal_forward'
      const humanFwdRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/mail/actions/internal-forward',
        headers: { cookie: setCookies, 'x-csrf-token': csrfToken },
        payload: {
          sourceThreadId: 'm1',
          targetBotId: nexusBot.botId,
          internalNote: '人类主管内部转交给 Assistant 复核',
        },
      });
      expect(humanFwdRes.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(6);
      expect(mock.requests[5]!.json.channel).toBe('internal_forward');
      expect(mock.requests[5]!.json.mailbox).toBe('assistant@bot.acme.example');
      expect(mock.requests[5]!.json.botId).toBe(nexusBot.botId);
    });
  });

  describe('5. Retry backoff, 4xx stop, non-blocking resilience, audit sanitization & clean shutdown', () => {
    it('retries on 503 and 429 until 200 success, and stops immediately with zero retries on 400', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const store = new InMemoryTransactionalStore();

      let attemptCount = 0;
      mock.setHandler((req, _rawBody, res) => {
        if (req.url?.includes('/flaky')) {
          attemptCount += 1;
          if (attemptCount === 1 || attemptCount === 2) {
            res.writeHead(503);
            res.end('service unavailable');
            return;
          }
          if (attemptCount === 3) {
            res.writeHead(429, { 'Retry-After': '0' });
            res.end('rate limited');
            return;
          }
          res.writeHead(200);
          res.end('ok');
          return;
        }
        // /bad-request endpoint always returns 400
        res.writeHead(400);
        res.end('bad request');
      });

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${mock.baseUrl}/flaky/secret-token-flaky`,
          'procurement@bot.acme.example': `${mock.baseUrl}/bad-request/secret-token-400`,
        },
        allowUnsafeLoopbackForTest: true,
        maxRetries: 3,
        retryBaseDelayMs: 5,
        maxRetryAfterMs: 20,
        store,
      });
      activeDispatchers.push(dispatcher);

      dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b_rfq_01',
        threadId: 'm_retry_ok',
        messageId: 'msg_retry_ok',
        rfcMessageId: '<retry-ok@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Retry Backoff Success',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      dispatcher.notifyMailReceived({
        mailbox: 'procurement@bot.acme.example',
        botId: null,
        threadId: 'm_400_stop',
        messageId: 'msg_400_stop',
        rfcMessageId: '<400-stop@vendor.example>',
        from: 'vendor@external.example',
        subject: '400 Immediate Stop',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await dispatcher.waitForIdle();

      expect(attemptCount).toBe(4);
      expect(mock.rawRequestCount).toBe(5); // 4 attempts for flaky + exactly 1 attempt for 400

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const dispatched = audits.find(
        (a) => a.eventType === 'inbound_webhook.dispatched' && a.resourceId === 'm_retry_ok',
      );
      expect(dispatched).toBeDefined();
      expect(dispatched!.payload.attempts).toBe(4);
      expect(dispatched!.payload.httpStatus).toBe(200);
      expect(dispatched!.payload.targetHost).toBe('127.0.0.1');

      const failed400 = audits.find(
        (a) => a.eventType === 'inbound_webhook.failed' && a.resourceId === 'm_400_stop',
      );
      expect(failed400).toBeDefined();
      expect(failed400!.payload.attempts).toBe(1);
      expect(failed400!.payload.httpStatus).toBe(400);
      expect(failed400!.payload.errorCode).toBe('http_4xx');
      expect(failed400!.payload.targetHost).toBe('127.0.0.1');

      // Zero secret path leakage in audit logs
      const auditJson = JSON.stringify(audits);
      expect(auditJson).not.toContain('secret-token-flaky');
      expect(auditJson).not.toContain('secret-token-400');
    });

    it('never blocks Resend webhook or Bot send_email when target hangs/times out, and leaks zero URL path/secret in audits', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const secretPath = '/hooks/never-leak-timeout-path-999';
      const secretQuery = 'api_key=never_leak_timeout_query_888';
      const hmacSecret = 'never_leak_timeout_hmac_777';

      // Hang every request intentionally so dispatcher hits timeout
      mock.setHandler(() => {
        // Intentionally never respond
      });

      const resendFetchMock: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            id: 'em_v223_timeout_nonblocking',
            from: 'Customer <cust@external.example>',
            to: ['rfq-01@bot.acme.example'],
            subject: 'Timeout Non-Blocking Check',
            text: 'SECRET_TIMEOUT_BODY',
            created_at: '2026-12-29T10:00:00.000Z',
            headers: { 'message-id': '<timeout-check-1@external.example>' },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );

      const store = new InMemoryTransactionalStore();
      const ctx = await createBffServer({
        store,
        security: {
          botGatewaySharedSecret: 'v223-timeout-test-gateway-secret-32',
          hostAssertionSecret: TEST_HS256_SECRET,
        },
        inboundWebhook: {
          webhookSecret: TEST_SVIX_SECRET,
          resendApiKey: TEST_RESEND_API_KEY,
          resendApiBaseUrl: 'https://mock-resend.internal',
          fetchImpl: resendFetchMock,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': {
              url: `${mock.baseUrl}${secretPath}?${secretQuery}`,
              secret: hmacSecret,
            },
            'procurement@bot.acme.example': {
              url: `${mock.baseUrl}${secretPath}?${secretQuery}`,
              secret: hmacSecret,
            },
          },
          allowUnsafeLoopbackForTest: true,
          timeoutMs: 80,
          maxRetries: 1,
          retryBaseDelayMs: 15,
        },
      });
      activeServers.push(ctx);

      // 1. Resend inbound webhook MUST return HTTP 200 immediately (well before 80ms*2 retries)
      const rawBody = JSON.stringify({
        type: 'email.received',
        data: { email_id: 'em_v223_timeout_nonblocking', to: ['rfq-01@bot.acme.example'] },
      });
      const t0 = Date.now();
      const resendRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawBody, 'svix_timeout_1'),
        payload: rawBody,
      });
      const resendElapsedMs = Date.now() - t0;
      expect(resendRes.statusCode).toBe(200);
      expect(resendElapsedMs).toBeLessThan(80);

      // 2. Bot gateway send_email MUST return HTTP 200 immediately despite hanging target
      const t1 = Date.now();
      const botSendRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { 'x-bot-gateway-token': 'v223-timeout-test-gateway-secret-32' },
        payload: {
          botId: 'b1',
          fencingEpoch: 12,
          tenantId: TEST_SCOPE.tenantId,
          legalEntityId: TEST_SCOPE.legalEntityId,
          projectId: TEST_SCOPE.projectId,
          action: 'send_email',
          params: {
            to: ['procurement@bot.acme.example'],
            subject: 'Bot Send Non-Blocking Check',
            bodyText: 'Normal update.',
          },
        },
      });
      const botElapsedMs = Date.now() - t1;
      expect(botSendRes.statusCode).toBe(200);
      expect(botElapsedMs).toBeLessThan(80);

      await ctx.inboundMailNotifier!.waitForIdle(3_000);

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const failedAudits = audits.filter((a) => a.eventType === 'inbound_webhook.failed');
      expect(failedAudits.length).toBe(2);
      for (const audit of failedAudits) {
        expect(audit.payload.targetHost).toBe('127.0.0.1');
        expect(audit.payload.attempts).toBe(2);
        expect(audit.payload.errorCode).toBe('timeout');
      }

      const serializedAudits = JSON.stringify(audits);
      expect(serializedAudits).not.toContain(secretPath);
      expect(serializedAudits).not.toContain(secretQuery);
      expect(serializedAudits).not.toContain(hmacSecret);
      expect(serializedAudits).not.toContain('SECRET_TIMEOUT_BODY');
    });

    it('cleanly cancels in-flight requests and retry timers on app.close() without hanging', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      // Hang forever to prove app.close() aborts cleanly
      mock.setHandler(() => {});

      const ctx = await createBffServer({
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/hang-on-close`,
          },
          allowUnsafeLoopbackForTest: true,
          timeoutMs: 10_000,
          maxRetries: 5,
          retryBaseDelayMs: 5_000,
        },
      });

      ctx.inboundMailNotifier!.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b_rfq_01',
        threadId: 'm_close_1',
        messageId: 'msg_close_1',
        rfcMessageId: '<close-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Shutdown Cleanup Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
      });

      const closeStart = Date.now();
      await ctx.app.close();
      const closeElapsedMs = Date.now() - closeStart;

      expect(closeElapsedMs).toBeLessThan(1_000);
      expect(ctx.inboundMailNotifier!.getStats().closed).toBe(true);
      expect(ctx.inboundMailNotifier!.getStats().queued).toBe(0);
    });

    it('bounds response body draining on oversized webhook responses without memory blowup', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const store = new InMemoryTransactionalStore();

      mock.setHandler((_req, _rawBody, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        // Send 256 KiB payload — far above maxResponseDrainBytes (1024)
        res.end('X'.repeat(256 * 1024));
      });

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/huge-response`,
        },
        allowUnsafeLoopbackForTest: true,
        maxResponseDrainBytes: 1024,
        store,
      });
      activeDispatchers.push(dispatcher);

      dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_huge_resp',
        messageId: 'msg_huge_resp',
        rfcMessageId: '<huge-resp-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Huge Response Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await dispatcher.waitForIdle();
      const audits = await store.listAuditEvents(TEST_SCOPE);
      const dispatched = audits.find(
        (a) => a.eventType === 'inbound_webhook.dispatched' && a.resourceId === 'm_huge_resp',
      );
      expect(dispatched).toBeDefined();
      expect(dispatched!.payload.httpStatus).toBe(200);
    });

    it('enforces bounded queue cap and bounded TTL dedup eviction without blocking or crashing', async () => {
      const store = new InMemoryTransactionalStore();
      let now = 1_760_000_000_000;
      const releases: Array<() => void> = [];

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': 'https://hooks.bounded.example/secret-q-path',
        },
        maxQueueSize: 1,
        maxConcurrency: 1,
        dedupMaxEntries: 2,
        dedupTtlMs: 60_000,
        store,
        nowMs: () => now,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async () =>
          new Promise<Response>((resolve) => {
            releases.push(() => resolve(new Response('ok', { status: 200 })));
          }),
      });
      activeDispatchers.push(dispatcher);

      const base = {
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_q',
        from: 'vendor@external.example',
        subject: 'Queue Bound Test',
        channel: 'resend_inbound' as const,
        verificationLevel: 'E1' as const,
        auditScope: TEST_SCOPE,
      };

      // 1st job enters active worker (inFlight=1, queued=0)
      const r1 = dispatcher.notifyMailReceived({ ...base, messageId: 'm1', rfcMessageId: '<q-1@v>' });
      // Duplicate of 1st job -> dropped by dedup
      const rDup = dispatcher.notifyMailReceived({ ...base, messageId: 'm1b', rfcMessageId: '<Q-1@V>' });
      // 2nd distinct job enters pending queue (inFlight=1, queued=1 == maxQueueSize)
      const r2 = dispatcher.notifyMailReceived({ ...base, messageId: 'm2', rfcMessageId: '<q-2@v>' });
      // 3rd distinct job overflows bounded queue (queue_full) without throwing!
      const r3 = dispatcher.notifyMailReceived({ ...base, messageId: 'm3', rfcMessageId: '<q-3@v>' });

      expect(r1.enqueued).toBe(true);
      expect(rDup).toEqual({ enqueued: false, reason: 'duplicate' });
      expect(r2.enqueued).toBe(true);
      expect(r3).toEqual({ enqueued: false, reason: 'queue_full' });

      // Release both in-flight/queued jobs cleanly
      while (releases.length > 0 || dispatcher.getStats().inFlight > 0) {
        const fn = releases.shift();
        if (fn) fn();
        await new Promise((r) => setTimeout(r, 5));
      }
      await dispatcher.waitForIdle();

      // Advance clock past dedupTtlMs -> previously seen key can now be accepted again
      now += 61_000;
      const rAfterTtl = dispatcher.notifyMailReceived({
        ...base,
        messageId: 'm1_after_ttl',
        rfcMessageId: '<q-1@v>',
      });
      expect(rAfterTtl.enqueued).toBe(true);
      dispatcher.close();

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const overflowAudit = audits.find(
        (a) => a.eventType === 'inbound_webhook.failed' && a.payload.errorCode === 'queue_full',
      );
      expect(overflowAudit).toBeDefined();
      expect(overflowAudit!.payload.targetHost).toBe('hooks.bounded.example');
      expect(JSON.stringify(audits)).not.toContain('secret-q-path');
    });
  });

  describe('6. PR #27 Review Remediations (2 P1 + 5 P2 adversarial regression suite)', () => {
    it('[P1-1] pins validated DNS IP into default Node transport (zero 2nd DNS lookup / anti-TOCTOU) and sets TLS servername + rejectUnauthorized + agent:false', async () => {
      // 1) Unit verify createPinnedLookupFunction supports BOTH { all: true } and single-address callbacks
      const pinned = [
        { address: '93.184.216.34', family: 4 as const },
        { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 as const },
      ];
      const lookupFn = createPinnedLookupFunction(pinned);

      const allResult = await new Promise<Array<{ address: string; family: number }>>(
        (resolve, reject) => {
          lookupFn('hooks.automation.example', { all: true }, (err, addresses) => {
            if (err) reject(err);
            else resolve(addresses as unknown as Array<{ address: string; family: number }>);
          });
        },
      );
      expect(allResult).toEqual(pinned);

      const singleV4 = await new Promise<{ address: string; family: number }>((resolve, reject) => {
        lookupFn('hooks.automation.example', { family: 4 }, (err, address, family) => {
          if (err) reject(err);
          else resolve({ address: String(address), family: Number(family) });
        });
      });
      expect(singleV4).toEqual({ address: '93.184.216.34', family: 4 });

      const singleV6 = await new Promise<{ address: string; family: number }>((resolve, reject) => {
        lookupFn('hooks.automation.example', { family: 6 }, (err, address, family) => {
          if (err) reject(err);
          else resolve({ address: String(address), family: Number(family) });
        });
      });
      expect(singleV6).toEqual({ address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 });

      // 2) Unit verify buildPinnedRequestOptions enforces TLS SNI servername, rejectUnauthorized, agent:false, explicit Host
      const builtHttps = buildPinnedRequestOptions({
        target: {
          mailbox: 'rfq-01@bot.acme.example',
          url: 'https://hooks.automation.example/webhook/secret-token?k=1',
          targetHost: 'hooks.automation.example',
        },
        pinnedAddresses: pinned,
        headers: { 'X-TorchLink-Event': 'mail.received' },
        rawBodyBytes: 128,
        allowUnsafeLoopbackForTest: false,
      });
      expect(builtHttps).not.toBeNull();
      expect(builtHttps!.isHttps).toBe(true);
      expect(builtHttps!.requestOptions.servername).toBe('hooks.automation.example');
      expect(builtHttps!.requestOptions.rejectUnauthorized).toBe(true);
      expect(builtHttps!.requestOptions.agent).toBe(false);
      expect(builtHttps!.requestOptions.port).toBe(443);
      expect((builtHttps!.requestOptions.headers as Record<string, string>).Host).toBe(
        'hooks.automation.example',
      );
      expect(typeof builtHttps!.requestOptions.lookup).toBe('function');

      // 3) End-to-end real Node pinned transport (NO custom fetchImpl!):
      //    dnsLookup returns 127.0.0.1 on call #1, and would poison with private 10.0.0.1 if called a 2nd time!
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const store = new InMemoryTransactionalStore();

      let dnsCalls = 0;
      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `http://localhost:${mock.port}/hooks/pinned-e2e`,
        },
        allowUnsafeLoopbackForTest: true,
        maxRetries: 0,
        store,
        dnsLookup: async () => {
          dnsCalls += 1;
          if (dnsCalls === 1) {
            return [{ address: '127.0.0.1', family: 4 }];
          }
          // If a second DNS resolution were ever attempted, fail / return private IP
          return [{ address: '10.0.0.1', family: 4 }];
        },
      });
      activeDispatchers.push(dispatcher);

      dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_pinned_ok',
        messageId: 'msg_pinned_ok',
        rfcMessageId: '<pinned-ok-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Pinned Transport E2E',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await dispatcher.waitForIdle();
      expect(dnsCalls).toBe(1);
      expect(mock.requests).toHaveLength(1);
      expect(mock.requests[0]!.headers.host).toBe(`localhost:${mock.port}`);
      expect(mock.requests[0]!.json.threadId).toBe('m_pinned_ok');
    });

    it('[P1-2] enforces timeout and clean close() across stalled response bodies on both pinned Node transport and custom fetchImpl', async () => {
      // A) Pinned Node transport: server sends 200 OK headers + 100 bytes, then stalls forever
      const slowServer = await startMockWebhookServer();
      activeMocks.push(slowServer);
      const store = new InMemoryTransactionalStore();
      const stalledResponses: http.ServerResponse[] = [];

      slowServer.setHandler((_req, _rawBody, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write('A'.repeat(100)); // < 8 KiB, never calls res.end()!
        stalledResponses.push(res);
      });

      // A1: Timeout aborts stalled body cleanly & releases concurrency slot
      const timeoutDispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${slowServer.baseUrl}/hooks/stalled-body-timeout`,
        },
        allowUnsafeLoopbackForTest: true,
        timeoutMs: 80,
        maxRetries: 1,
        retryBaseDelayMs: 10,
        store,
      });
      activeDispatchers.push(timeoutDispatcher);

      const t0 = Date.now();
      timeoutDispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_slow_body_timeout',
        messageId: 'msg_slow_body_timeout',
        rfcMessageId: '<slow-body-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Slow Body Timeout Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await timeoutDispatcher.waitForIdle(2_000);
      expect(Date.now() - t0).toBeLessThan(1_500);
      expect(timeoutDispatcher.getStats().inFlight).toBe(0);

      const audits = await store.listAuditEvents(TEST_SCOPE);
      const failedTimeout = audits.find(
        (a) => a.eventType === 'inbound_webhook.failed' && a.resourceId === 'm_slow_body_timeout',
      );
      expect(failedTimeout).toBeDefined();
      expect(failedTimeout!.payload.errorCode).toBe('timeout');
      expect(failedTimeout!.payload.attempts).toBe(2);

      // A2: Graceful close() aborts stalled response body immediately (even with 10s timeout)
      const closeDispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${slowServer.baseUrl}/hooks/stalled-body-close`,
        },
        allowUnsafeLoopbackForTest: true,
        timeoutMs: 10_000,
        maxRetries: 3,
      });

      const prevCount = stalledResponses.length;
      closeDispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_slow_body_close',
        messageId: 'msg_slow_body_close',
        rfcMessageId: '<slow-body-close@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Slow Body Close Test',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
      });

      // Wait until server actually wrote the 200 OK header + partial chunk
      for (let i = 0; i < 40 && stalledResponses.length === prevCount; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(stalledResponses.length).toBeGreaterThan(prevCount);

      const closeStart = Date.now();
      closeDispatcher.close();
      await closeDispatcher.waitForIdle(1_000);
      expect(Date.now() - closeStart).toBeLessThan(500);
      expect(closeDispatcher.getStats().inFlight).toBe(0);

      // B) Custom fetchImpl ReadableStream branch: stalled reader.read() aborted by timeout AND by close()
      const makeStalledFetch = (): typeof fetch => async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new Uint8Array(64));
              // Intentionally never closes or errors!
            },
          }),
          { status: 200 },
        );

      const fetchTimeoutDispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': 'https://hooks.stalled-fetch.example/tok',
        },
        allowUnsafeLoopbackForTest: true, // allows small timeoutMs=60 for fast test
        timeoutMs: 60,
        maxRetries: 0,
        store,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: makeStalledFetch(),
      });
      activeDispatchers.push(fetchTimeoutDispatcher);

      fetchTimeoutDispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_fetch_stalled_timeout',
        messageId: 'msg_fetch_stalled_timeout',
        rfcMessageId: '<fetch-stalled-1@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Fetch Stalled Stream Timeout',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
        auditScope: TEST_SCOPE,
      });

      await fetchTimeoutDispatcher.waitForIdle(1_500);
      expect(fetchTimeoutDispatcher.getStats().inFlight).toBe(0);
      const fetchAudits = await store.listAuditEvents(TEST_SCOPE);
      const fetchFailed = fetchAudits.find(
        (a) => a.eventType === 'inbound_webhook.failed' && a.resourceId === 'm_fetch_stalled_timeout',
      );
      expect(fetchFailed).toBeDefined();
      expect(fetchFailed!.payload.errorCode).toBe('timeout');

      // B2: Graceful close() aborts stalled fetchImpl ReadableStream immediately (even with 10s timeout)
      const fetchCloseDispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': 'https://hooks.stalled-fetch-close.example/tok',
        },
        timeoutMs: 10_000,
        maxRetries: 2,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: makeStalledFetch(),
      });
      fetchCloseDispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_fetch_stalled_close',
        messageId: 'msg_fetch_stalled_close',
        rfcMessageId: '<fetch-stalled-close@vendor.example>',
        from: 'vendor@external.example',
        subject: 'Fetch Stalled Stream Close',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
      });
      await new Promise((r) => setTimeout(r, 20));
      const fetchCloseStart = Date.now();
      fetchCloseDispatcher.close();
      await fetchCloseDispatcher.waitForIdle(1_000);
      expect(Date.now() - fetchCloseStart).toBeLessThan(500);
      expect(fetchCloseDispatcher.getStats().inFlight).toBe(0);
    });

    it('[P2-1] blocks IPv4 RFC 5737 TEST-NET-1/2/3 and IPv6 Teredo + RFC 3849 documentation ranges', () => {
      const newlyBlocked = [
        '192.0.2.1',
        '192.0.2.254',
        '198.51.100.1',
        '198.51.100.200',
        '203.0.113.1',
        '203.0.113.99',
        '::ffff:192.0.2.1',
        '::ffff:198.51.100.7',
        '::ffff:203.0.113.42',
        '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
        '2001::1',
        '2001:db8::1',
        '2001:0db8:85a3::8a2e:0370:7334',
      ];
      for (const ip of newlyBlocked) {
        expect(isBlockedIpAddress(ip), `Expected ${ip} to be blocked`).toBe(true);
      }
    });

    it('[P2-2] queue_full does NOT poison dedupCache so subsequent fallback push succeeds after queue drains', async () => {
      const releases: Array<() => void> = [];
      let deliveredIds: string[] = [];

      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': 'https://hooks.queue-retry.example/tok',
        },
        maxQueueSize: 1,
        maxConcurrency: 1,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: async (_url, init) => {
          const parsed = JSON.parse(String(init?.body ?? '{}')) as InboundMailWebhookPayload;
          return new Promise<Response>((resolve) => {
            releases.push(() => {
              deliveredIds.push(parsed.rfcMessageId ?? parsed.messageId);
              resolve(new Response('ok', { status: 200 }));
            });
          });
        },
      });
      activeDispatchers.push(dispatcher);

      const base = {
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_q_poison',
        from: 'vendor@external.example',
        subject: 'Queue Full Retry Check',
        channel: 'resend_inbound' as const,
        verificationLevel: 'E1' as const,
      };

      expect(dispatcher.notifyMailReceived({ ...base, messageId: 'm1', rfcMessageId: '<qp-1@v>' }).enqueued).toBe(true);
      expect(dispatcher.notifyMailReceived({ ...base, messageId: 'm2', rfcMessageId: '<qp-2@v>' }).enqueued).toBe(true);
      // 3rd hits queue_full
      expect(dispatcher.notifyMailReceived({ ...base, messageId: 'm3', rfcMessageId: '<qp-3@v>' })).toEqual({
        enqueued: false,
        reason: 'queue_full',
      });

      // Drain in-flight & queued jobs
      while (releases.length > 0 || dispatcher.getStats().inFlight > 0) {
        const fn = releases.shift();
        if (fn) fn();
        await new Promise((r) => setTimeout(r, 5));
      }
      await dispatcher.waitForIdle();

      // Re-submit the previously dropped <qp-3@v> (e.g., via JMAP fallback): MUST NOT be suppressed as duplicate!
      const retryRes = dispatcher.notifyMailReceived({
        ...base,
        messageId: 'm3_fallback',
        rfcMessageId: '<qp-3@v>',
        channel: 'stalwart_jmap_sync',
      });
      expect(retryRes.enqueued).toBe(true);

      while (releases.length > 0 || dispatcher.getStats().inFlight > 0) {
        const fn = releases.shift();
        if (fn) fn();
        await new Promise((r) => setTimeout(r, 5));
      }
      await dispatcher.waitForIdle();
      expect(deliveredIds).toEqual(['<qp-1@v>', '<qp-2@v>', '<qp-3@v>']);
    });

    it('[P2-3] Resend inbound marks synced_inbound_messages so even a brand-new dispatcher after BFF restart does NOT double-push via JMAP sync', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      const sharedStore = new InMemoryTransactionalStore();
      const sharedKernel = new InMemoryStalwartAdapter();
      const sharedRfcId = '<RESTART-DEDUP-V223@vendor.example>';

      const resendFetchMock: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            id: 'em_v223_restart_dedup',
            from: 'Partner <partner@vendor.example>',
            to: ['rfq-01@bot.acme.example'],
            subject: 'Cross-Restart Dedup Verification',
            text: 'Body content.',
            created_at: '2026-12-29T10:00:00.000Z',
            headers: {
              'message-id': 'RESTART-DEDUP-V223@vendor.example', // unbracketed from Resend -> normalized to <...>
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );

      // Boot #1: Resend webhook ingests & pushes once
      const ctx1 = await createBffServer({
        store: sharedStore,
        kernel: sharedKernel,
        security: { botGatewaySharedSecret: 'v223-restart-secret-32-chars-min!!' },
        inboundWebhook: {
          webhookSecret: TEST_SVIX_SECRET,
          resendApiKey: TEST_RESEND_API_KEY,
          resendApiBaseUrl: 'https://mock-resend.internal',
          fetchImpl: resendFetchMock,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/rfq-restart`,
          },
          allowUnsafeLoopbackForTest: true,
        },
      });
      activeServers.push(ctx1);

      const rawBody = JSON.stringify({
        type: 'email.received',
        data: { email_id: 'em_v223_restart_dedup', to: ['rfq-01@bot.acme.example'] },
      });
      const res1 = await ctx1.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawBody, 'svix_restart_1'),
        payload: rawBody,
      });
      expect(res1.statusCode).toBe(200);
      await ctx1.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);

      // Simulate full BFF restart: close server #1 and create server #2 with a BRAND-NEW empty dedupCache!
      await ctx1.app.close();
      activeServers.pop();

      const ctx2 = await createBffServer({
        store: sharedStore,
        kernel: sharedKernel,
        security: { botGatewaySharedSecret: 'v223-restart-secret-32-chars-min!!' },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/rfq-restart`,
          },
          allowUnsafeLoopbackForTest: true,
        },
      });
      activeServers.push(ctx2);
      expect(ctx2.inboundMailNotifier!.getStats().dedupSize).toBe(0);

      // Stalwart JMAP sync delivers the exact same bracketed RFC Message-ID after restart -> 0 duplicate push!
      sharedKernel.receiveInboundExternalEmail({
        id: 'jmap_after_restart_1',
        rfc822MessageId: sharedRfcId,
        fromName: 'Partner',
        fromEmail: 'partner@vendor.example',
        toEmail: 'rfq-01@bot.acme.example',
        subject: 'Cross-Restart Dedup Verification',
        bodyText: 'Body content.',
        sentAtIso: '2026-12-29T10:00:00.000Z',
        attachments: [],
        rawHeaders: [],
      });

      const listAfterRestart = await ctx2.app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { 'x-bot-gateway-token': 'v223-restart-secret-32-chars-min!!' },
        payload: {
          botId: 'b1',
          fencingEpoch: 12,
          tenantId: TEST_SCOPE.tenantId,
          legalEntityId: TEST_SCOPE.legalEntityId,
          projectId: TEST_SCOPE.projectId,
          action: 'list_threads',
        },
      });
      expect(listAfterRestart.statusCode).toBe(200);
      await ctx2.inboundMailNotifier!.waitForIdle();
      expect(mock.requests).toHaveLength(1);
    });

    it('[P2-4] redacts swapped/URL config keys in errors, strips C1 control chars, avoids lone UTF-16 surrogates on Emoji truncation, and falls back blank subjects to （无主题）', async () => {
      // 1) Swapped config key (URL accidentally put as JSON key) MUST be redacted as <redacted_invalid_key>
      const leakedUrlKey = 'https://hooks.automation.example/ultra-secret-path-999?token=do_not_leak';
      let caught: unknown;
      try {
        parseInboundMailWebhookConfigFromEnv({
          BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
            [leakedUrlKey]: 'assistant@company.example',
          }),
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(InboundWebhookConfigError);
      const errMsg = (caught as Error).message;
      expect(errMsg).toContain('<redacted_invalid_key>');
      expect(errMsg).not.toContain('hooks.automation.example');
      expect(errMsg).not.toContain('ultra-secret-path-999');
      expect(errMsg).not.toContain('do_not_leak');

      // Overlong key (>64 chars) is also redacted
      const longKey = `${'x'.repeat(70)}@company.example`;
      expect(() =>
        parseInboundMailWebhookConfigFromEnv({
          BFF_BOT_INBOUND_WEBHOOK_MAP_JSON: JSON.stringify({
            [longKey]: 'http://invalid',
          }),
        }),
      ).toThrow(/<redacted_invalid_key>/);

      // 2) sanitizeSingleLineText strips C0 & C1 control characters
      const withC1 = 'Hello\u0085World\u0090Test\u009fEnd\u0007!';
      expect(sanitizeSingleLineText(withC1, 200)).toBe('Hello World Test End !');

      // 3) Unicode code-point truncation NEVER slices Emoji into a lone UTF-16 surrogate
      const emojiStr = `${'A'.repeat(199)}🚀🚀🚀`;
      const truncated = sanitizeSingleLineText(emojiStr, 200);
      expect(Array.from(truncated)).toHaveLength(200);
      expect(truncated).toBe(`${'A'.repeat(199)}🚀`);
      // encodeURIComponent throws URIError if any lone surrogate exists!
      expect(() => encodeURIComponent(truncated)).not.toThrow();

      // 4) Pure C1 + whitespace subject falls back to （无主题） in delivered payload
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);
      const dispatcher = new InboundMailWebhookDispatcher({
        targets: {
          'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/blank-subject`,
        },
        allowUnsafeLoopbackForTest: true,
      });
      activeDispatchers.push(dispatcher);

      dispatcher.notifyMailReceived({
        mailbox: 'rfq-01@bot.acme.example',
        botId: 'b1',
        threadId: 'm_blank_subj',
        messageId: 'msg_blank_subj',
        rfcMessageId: '<blank-subj@vendor.example>',
        from: 'vendor@external.example',
        subject: '\u0085\u009b\r\n\t   ',
        channel: 'resend_inbound',
        verificationLevel: 'E1',
      });

      await dispatcher.waitForIdle();
      expect(mock.requests).toHaveLength(1);
      expect(mock.requests[0]!.json.subject).toBe('（无主题）');
    });

    it('[P2-5] skips outbound webhook dispatch when Resend inbound targets a disabled or revoked Bot', async () => {
      const mock = await startMockWebhookServer();
      activeMocks.push(mock);

      const store = new InMemoryTransactionalStore();
      const bot = await store.getBot(TEST_SCOPE, 'b1');
      expect(bot).not.toBeNull();
      // Mark b1 as revoked
      await store.saveBot({
        ...bot!,
        record: { ...bot!.record, status: 'revoked' },
      });

      const resendFetchMock: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            id: 'em_v223_revoked_bot',
            from: 'External <ext@vendor.example>',
            to: ['rfq-01@bot.acme.example'],
            subject: 'Mail To Revoked Bot',
            text: 'Should be handed over to human inbox, never wake revoked bot.',
            created_at: '2026-12-29T11:00:00.000Z',
            headers: { 'message-id': '<revoked-bot-1@vendor.example>' },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );

      const ctx = await createBffServer({
        store,
        inboundWebhook: {
          webhookSecret: TEST_SVIX_SECRET,
          resendApiKey: TEST_RESEND_API_KEY,
          resendApiBaseUrl: 'https://mock-resend.internal',
          fetchImpl: resendFetchMock,
        },
        inboundMailNotifier: {
          targets: {
            'rfq-01@bot.acme.example': `${mock.baseUrl}/hooks/revoked-bot`,
          },
          allowUnsafeLoopbackForTest: true,
        },
      });
      activeServers.push(ctx);

      const rawBody = JSON.stringify({
        type: 'email.received',
        data: { email_id: 'em_v223_revoked_bot', to: ['rfq-01@bot.acme.example'] },
      });
      const res = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/webhooks/resend/inbound',
        headers: buildSignedSvixHeaders(rawBody, 'svix_revoked_1'),
        payload: rawBody,
      });
      expect(res.statusCode).toBe(200);
      await ctx.inboundMailNotifier!.waitForIdle();
      // Mail was still ingested for human handover, but ZERO webhook wake-up sent to revoked Bot!
      expect(mock.requests).toHaveLength(0);
    });
  });
});
