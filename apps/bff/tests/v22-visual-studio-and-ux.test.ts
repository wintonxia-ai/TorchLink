// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import {
  compileVisualMailTemplateToHtml,
  createBusinessRfqVisualPreset,
  VisualMailTemplateDesignSchema,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  BotCertificateCryptoError,
  createBffServer,
  executeBotCertificateHandshake,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  issueBotX509Certificate,
  PgBffStore,
  StalwartKernelAdapter,
  validateCertEncryptionKeyStartup,
  type BffServerContext,
  type PgClientLike,
  type PgPoolLike,
  type SelfHostedMailKernelAdapter,
} from '../src/index';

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

describe('TorchLink V2.2 Full-Stack BFF & Protocol Verification (3 Production Bugs + 7 Capabilities)', () => {
  const activeServers: BffServerContext[] = [];
  const rawHttpServers: http.Server[] = [];

  async function startBff(options?: { kernel?: SelfHostedMailKernelAdapter }) {
    const store = new InMemoryTransactionalStore();
    const kernel = options?.kernel ?? new InMemoryStalwartAdapter();
    const ctx = await createBffServer({
      store,
      kernel,
      security: {
        botGatewaySharedSecret: 'v22-test-gateway-secret-32-chars-min',
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    return { ctx, baseUrl, store, kernel };
  }

  async function loginAs(baseUrl: string, username: string, password: string) {
    const jar = new HttpCookieJarClient();
    const adapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: jar.fetchImpl,
    });
    await adapter.login({ username, password });
    return { adapter, jar };
  }

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      if (srv) await srv.app.close();
    }
    while (rawHttpServers.length > 0) {
      const raw = rawHttpServers.pop();
      if (raw) await new Promise<void>((resolve) => raw.close(() => resolve()));
    }
  });

  it('[Bug-1 + Bug-2] Stalwart providerRecheck omits empty filter:{}, CalDAV resolves mailbox local-part, and CalDAV 404 degrades gracefully to 200', async () => {
    const observedJmapBodies: Array<Record<string, unknown>> = [];
    const observedCaldavUrls: string[] = [];

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const addr = mockStalwart.address() as { port: number };

      if (url === '/.well-known/jmap') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${addr.port}/jmap/`,
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_proc' },
          }),
        );
        return;
      }

      if (url === '/jmap/' && method === 'POST') {
        const parsed = JSON.parse(bodyStr) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        observedJmapBodies.push(parsed);
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [mName, args, callId] of parsed.methodCalls) {
          if (mName === 'Email/query') {
            // Simulate real Stalwart v0.13.3: strictly reject empty `filter: {}` with 400!
            if (
              'filter' in args &&
              args.filter &&
              typeof args.filter === 'object' &&
              Object.keys(args.filter as Record<string, unknown>).length === 0
            ) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ type: 'urn:ietf:params:jmap:error:invalidArguments' }));
              return;
            }
            methodResponses.push(['Email/query', { ids: [] }, callId]);
          } else if (mName === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              {
                list: [
                  { id: 'ident_proc_1', email: 'procurement@company.example' },
                  { id: 'ident_proc_2', email: 'procurement@bot.acme.example' },
                ],
              },
              callId,
            ]);
          } else if (mName === 'Mailbox/get') {
            methodResponses.push(['Mailbox/get', { list: [] }, callId]);
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ methodResponses }));
        return;
      }

      if (url.startsWith('/dav/cal/') && method === 'REPORT') {
        observedCaldavUrls.push(url);
        // Simulate unprovisioned private calendar returning 404
        res.writeHead(404);
        res.end('Not Found');
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    rawHttpServers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const stalwartKernel = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
    });

    // Bug-1: providerRecheck without sinceIso MUST succeed and MUST NOT include `filter` key
    const recheckNoSince = await stalwartKernel.providerRecheck('procurement@company.example');
    expect(recheckNoSince.ok).toBe(true);
    const firstQueryArgs = (
      observedJmapBodies[0].methodCalls as Array<[string, Record<string, unknown>, string]>
    )[0][1];
    expect('filter' in firstQueryArgs).toBe(false);

    // With sinceIso -> includes filter.after
    const recheckWithSince = await stalwartKernel.providerRecheck(
      'procurement@company.example',
      '2026-12-18T00:00:00Z',
    );
    expect(recheckWithSince.ok).toBe(true);
    const secondQueryArgs = (
      observedJmapBodies[1].methodCalls as Array<[string, Record<string, unknown>, string]>
    )[0][1];
    expect(secondQueryArgs.filter).toEqual({ after: '2026-12-18T00:00:00Z' });

    // Bug-2: BFF GET /api/v1/calendar/week uses mailbox local-part (`procurement`), NOT `prn_demo_zhangwei`,
    // AND gracefully degrades to HTTP 200 on CalDAV 404 instead of crashing with 500!
    const { baseUrl } = await startBff({ kernel: stalwartKernel });
    const op = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const weekData = await op.adapter.getCalendarWeek();
    expect(observedCaldavUrls[0]).toBe('/dav/cal/procurement/default/');
    expect(weekData.events.length).toBeGreaterThanOrEqual(2);
    expect(weekData.privateCalendarSyncWarning).toContain('404');

    // Verify default week bounds contain today (GMT+8)
    const todayGmt8 = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString().slice(0, 10);
    expect(weekData.weekStart <= todayGmt8 && todayGmt8 <= weekData.weekEnd).toBe(true);
  });

  it('[Bug-3] Draft auto-save & manual save succeed with empty fields and human/blank botId, and PgBffStore normalizes bot_id to NULL', async () => {
    const { baseUrl } = await startBff();
    const op = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');

    // Empty newly-opened draft with human mode + empty string botId MUST save 200
    const rawRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/mail/drafts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-TorchLink-Client': 'torchlink-web-standalone',
      },
      body: JSON.stringify({
        id: 'draft_empty_auto_1',
        mode: 'new',
        senderMode: 'human',
        botId: '',
        to: '',
        subject: '',
        body: '',
        attachments: [],
      }),
    });
    expect(rawRes.status).toBe(200);
    const savedEmpty = (await rawRes.json()) as { id: string; botId?: string };
    expect(savedEmpty.id).toBe('draft_empty_auto_1');
    expect(savedEmpty.botId).toBeUndefined();

    // PgBffStore SQL normalization check: blank botId MUST become SQL NULL (never empty string violating FK)
    const capturedQueries: Array<{ text: string; values: unknown[] }> = [];
    const fakePool: PgPoolLike = {
      async query(text: string, values: unknown[] = []) {
        capturedQueries.push({ text, values });
        return { rows: [], rowCount: 1 };
      },
      async connect(): Promise<PgClientLike> {
        return {
          async query(text: string, values: unknown[] = []) {
            capturedQueries.push({ text, values });
            return { rows: [], rowCount: 1 };
          },
          release() {},
        };
      },
      async end() {},
    };
    const pgStore = new PgBffStore(fakePool);
    await pgStore.saveDraft(
      { tenantId: 't1', legalEntityId: 'le1', projectId: 'p1' },
      {
        id: 'draft_pg_fk_1',
        mode: 'new',
        senderMode: 'human',
        botId: '',
        to: '',
        subject: '',
        body: 'test',
        attachments: [],
        updatedAt: new Date().toISOString(),
      },
      'prn_1',
    );
    const draftInsert = capturedQueries.find((q) => q.text.includes('INSERT INTO compose_drafts'));
    expect(draftInsert).toBeDefined();
    // $9 is bot_id (0-indexed index 8)
    expect(draftInsert?.values[8]).toBeNull();
  });

  it('[V2.2 Domain + Visual Mail Templates + Business Cards AI Dual-Engine + XSS Safety] supports @company.example first-level domain, AI generation, XSS escaping & ops_admin 403', async () => {
    const { baseUrl } = await startBff();
    const mgr = await loginAs(baseUrl, 'liming', 'Manager#2026');
    const ops = await loginAs(baseUrl, 'opsadmin', 'OpsAdmin#2026');

    // 1. First-level domain support (`company.example`) + public card endpoint
    const updatedProfile = await mgr.adapter.updateEnterpriseProfile({
      orgName: 'TorchLink 炬联科技',
      legalEntityName: 'TorchLink 炬联科技有限公司',
      botSubdomain: 'company.example',
      officialWebsite: 'https://www.company.example',
      independentVerifyPhone: '021-0000-0000',
      verifyPhoneSource: '官网公开总机',
      publicStatement: '支持一级邮箱域名 @company.example 的官方协同 Bot 目录。',
      defaultBotBoundaryNote: '仅限商务询价与日程协调，无权单方下单或签约。',
    });
    expect(updatedProfile.botSubdomain).toBe('company.example');

    const botApp = await mgr.adapter.applyBotIdentity({
      name: '日程管家 Bot',
      role: '日程协调岗',
      mailboxPrefix: 'cal-02',
      allowed: ['日程协调与改期建议'],
      forbidden: ['严禁单方签约'],
    });
    expect(botApp.mailbox).toBe('cal-02@company.example');
    await mgr.adapter.approveBotIdentity(botApp.id);

    const pubRes = await fetch(`${baseUrl}/api/v1/public/enterprise-card/company.example`);
    expect(pubRes.status).toBe(200);
    const pubJson = (await pubRes.json()) as {
      botSubdomain: string;
      bots: Array<{ mailbox: string }>;
    };
    expect(pubJson.botSubdomain).toBe('company.example');
    expect(pubJson.bots.some((b) => b.mailbox === 'cal-02@company.example')).toBe(true);

    // 2. AI Visual Mail Template Generation (builtin_engine + ops_admin 403)
    await expect(
      ops.adapter.generateMailTemplateWithAi({ prompt: '深色雷达周报模板' }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

    const aiTpl = await mgr.adapter.generateMailTemplateWithAi({
      prompt: '深色雷达风格光伏储能寻源周报，橙蓝配色',
    });
    expect(aiTpl.engineSource).toBe('builtin_engine');
    expect(aiTpl.visualDesign.preset).toBe('radar_dark');
    expect(aiTpl.compiledHtml).toContain('<!doctype html>');

    // 3. XSS safety: javascript: URL rejected by Zod & <script> entities escaped in HTML compiler
    const baseDesign = createBusinessRfqVisualPreset('TestCorp');
    const maliciousUrlAttempt = VisualMailTemplateDesignSchema.safeParse({
      ...baseDesign,
      blocks: [
        ...baseDesign.blocks,
        { id: 'bad_cta', type: 'cta_button', visible: true, label: 'Click', url: 'javascript:alert(1)' },
      ],
    });
    expect(maliciousUrlAttempt.success).toBe(false);

    const xssCompiled = compileVisualMailTemplateToHtml(
      {
        ...baseDesign,
        brandTitle: '<script>alert("xss")</script>炬联',
      },
      { vendor: '<img src=x onerror=alert(1)>' },
    );
    expect(xssCompiled).not.toContain('<script>');
    expect(xssCompiled).toContain('&lt;script&gt;');

    // 4. AI 3 Business Cards Generation + Persistence + ops_admin 403
    await expect(
      ops.adapter.generateBusinessCardsWithAi({
        prompt: '暗黑科技风格',
        targetType: 'enterprise',
        orgName: 'TorchLink 炬联科技',
        displayName: 'TorchLink 炬联科技',
        roleTitle: '企业总名片',
        verifyPhone: '021-0000-0000',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

    const aiCards = await mgr.adapter.generateBusinessCardsWithAi({
      prompt: '深色科技高端商务风',
      targetType: 'bot',
      orgName: 'TorchLink 炬联科技',
      displayName: '日程管家 Bot',
      roleTitle: '日程协调岗',
      mailbox: 'cal-02@company.example',
      verifyPhone: '021-0000-0000',
    });
    expect(aiCards.engineSource).toBe('builtin_engine');
    expect(aiCards.candidates).toHaveLength(3);
    expect(aiCards.candidates[0].canvas.width).toBe(900);
    expect(aiCards.candidates[0].canvas.height).toBe(540);
  });

  it('[V2.2 X.509 Certificate + Cryptographic Handshake + Revocation + Internal Bot Forward <=3 Hops + Calendar Delegation]', async () => {
    const { baseUrl } = await startBff();
    const op = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const mgr = await loginAs(baseUrl, 'liming', 'Manager#2026');
    const ops = await loginAs(baseUrl, 'opsadmin', 'OpsAdmin#2026');

    // 1. Apply + approve a new Bot -> automatically gets a real X.509 Ed25519 certificate!
    const applied = await op.adapter.applyBotIdentity({
      name: '法务协同 Bot',
      role: '合规复核岗',
      mailboxPrefix: 'legal-04',
      allowed: ['内部合规初审'],
      forbidden: ['严禁对外签署承诺'],
    });
    const approved = await mgr.adapter.approveBotIdentity(applied.id);
    const cert = approved.bot.certificate!;
    expect(cert).toBeDefined();
    expect(cert.status).toBe('active');
    expect(cert.algorithm).toBe('Ed25519');
    expect(JSON.stringify(approved)).not.toContain('PRIVATE KEY');
    expect(JSON.stringify(approved)).not.toContain('privateKeyEnc');

    // Parse real DER X.509 certificate with Node's native X509Certificate!
    const x509 = new crypto.X509Certificate(cert.certificatePem);
    expect(x509.subject).toContain('legal-04@bot.acme.example');

    // Real cryptographic handshake challenge-response & external public-key verification
    const challenge = 'v22-crypto-challenge-9876543210';
    const hs = await op.adapter.handshakeBotCertificate(applied.id, challenge);
    expect(hs.verified).toBe(true);
    expect(hs.challenge).toBe(challenge);
    const extVerified = crypto.verify(
      null,
      Buffer.from(challenge, 'utf8'),
      cert.publicKeyPem,
      Buffer.from(hs.signatureBase64, 'base64'),
    );
    expect(extVerified).toBe(true);

    // Operator cannot rotate certificate (403); manager can
    await expect(op.adapter.issueBotCertificate(applied.id)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    const rotated = await mgr.adapter.issueBotCertificate(applied.id);
    expect(rotated.certId).not.toBe(cert.certId);

    // 2. Contacts 3-group sync: internal_bot returns active same-legal-entity Bots only
    const internalBotContacts = await op.adapter.listContacts({ group: 'internal_bot' });
    expect(internalBotContacts.some((c) => c.internalBotId === applied.id)).toBe(true);
    expect(internalBotContacts.every((c) => c.group === 'internal_bot')).toBe(true);

    // 3. Internal Bot Forward: strips external recipients, rejects externalRecipients, enforces <=3 hops & cycle 422!
    const threads = await op.adapter.listMailThreads({ folder: 'inbox' });
    const srcThread = threads[0];
    expect(srcThread).toBeDefined();

    // Pending Bot (b2) MUST be rejected before approval (409)
    await expect(
      op.adapter.internalForwardToBot({
        sourceThreadId: srcThread.id,
        targetBotId: 'b2',
        internalNote: '尝试转发给待审批 Bot',
      }),
    ).rejects.toMatchObject({ status: 409 });

    // Approve b2 so b1, b2, and applied are all active for multi-hop test
    await mgr.adapter.approveBotIdentity('b2');

    // Reject smuggling external recipients (400)
    await expect(
      op.adapter.internalForwardToBot({
        sourceThreadId: srcThread.id,
        targetBotId: 'b1',
        internalNote: '尝试带外部人',
        externalRecipients: ['competitor@evil.example'],
      }),
    ).rejects.toMatchObject({ status: 400 });

    // Hop 1 -> b1 (succeeds, pure internal participants!)
    const hop1 = await op.adapter.internalForwardToBot({
      sourceThreadId: srcThread.id,
      targetBotId: 'b1',
      internalNote: '请采购助手核对报价明细',
    });
    expect(hop1.hopCount).toBe(1);
    expect(hop1.externalRecipientsIsolated).toBe(true);
    expect(hop1.thread.participants).toEqual([
      'procurement@bot.acme.example',
      'rfq-01@bot.acme.example',
    ]);
    expect(hop1.thread.participants).not.toContain(srcThread.fromEmail);

    // Cycle check: forwarding hop1 back to b1 -> 422 circuit breaker!
    await expect(
      op.adapter.internalForwardToBot({
        sourceThreadId: hop1.thread.id,
        targetBotId: 'b1',
        internalNote: '环路测试',
      }),
    ).rejects.toMatchObject({ status: 422 });

    // Hop 2 -> b2, Hop 3 -> applied, Hop 4 -> 422 max-hops circuit breaker!
    const hop2 = await op.adapter.internalForwardToBot({
      sourceThreadId: hop1.thread.id,
      targetBotId: 'b2',
      internalNote: '转交日程协调 Bot',
    });
    expect(hop2.hopCount).toBe(2);

    const hop3 = await op.adapter.internalForwardToBot({
      sourceThreadId: hop2.thread.id,
      targetBotId: applied.id,
      internalNote: '转交法务协同 Bot',
    });
    expect(hop3.hopCount).toBe(3);

    // Hop 4 MUST be rejected with 422
    const extraBot = await op.adapter.applyBotIdentity({
      name: '第四跳测试 Bot',
      role: '审计岗',
      mailboxPrefix: 'audit-05',
      allowed: ['内部审计'],
      forbidden: ['禁外发'],
    });
    await mgr.adapter.approveBotIdentity(extraBot.id);
    await expect(
      op.adapter.internalForwardToBot({
        sourceThreadId: hop3.thread.id,
        targetBotId: extraBot.id,
        internalNote: '尝试第 4 跳',
      }),
    ).rejects.toMatchObject({ status: 422 });

    // 4. Human-leading-multi-Bot Calendar Delegation + Auto-Clear on Stop + Cert Revocation 409!
    await expect(ops.adapter.getCalendarDelegate()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    const delegated = await op.adapter.setCalendarDelegate(applied.id);
    expect(delegated.delegateBotId).toBe(applied.id);
    expect(delegated.delegateBotName).toBe('法务协同 Bot');

    // Create Bot-owned event
    const createdBotEv = await op.adapter.validateAndSendCalendarProposal({
      mode: 'create',
      title: '法务协同 Bot 独立排期',
      date: '2026-12-23',
      startTime: '15:00',
      endTime: '15:30',
      timezone: 'GMT+8',
      ownerType: 'bot',
      ownerBotId: applied.id,
    });
    expect(
      createdBotEv.events.some(
        (e) => e.layer !== 'private' && e.ownerType === 'bot' && e.ownerBotId === applied.id,
      ),
    ).toBe(true);

    // Non-delegated Bot (b1) CANNOT modify human-owned event (`ev_work_1`) -> 403!
    await expect(
      op.adapter.validateAndSendCalendarProposal({
        mode: 'reschedule',
        eventId: 'ev_work_1',
        title: '非法代改人类日程',
        date: '2026-12-24',
        startTime: '14:00',
        endTime: '14:45',
        timezone: 'GMT+8',
        ownerType: 'bot',
        ownerBotId: 'b1',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

    // Stop `applied` Bot -> MUST revoke X.509 cert (handshake 409) AND auto-clear calendar delegation!
    await mgr.adapter.stopAndHandoverBot(applied.id, { successorType: 'none' });

    await expect(
      op.adapter.handshakeBotCertificate(applied.id, 'challenge-after-stop-000001'),
    ).rejects.toMatchObject({ status: 409 });

    const delegateAfterStop = await op.adapter.getCalendarDelegate();
    expect(delegateAfterStop.delegateBotId).toBeNull();
  });

  it('[Expert Review P0-1/P0-2 + P1-1/P1-2/P1-3/P1-5/P1-6 + P2-3] enforces cert key fail-closed, decrypt error handling, cert expiry 409, atomic stop race protection, strict internal-forward, AI URL 400 + LLM logo anchoring/fallback, CalDAV full-email mapping, ops_admin 403, and PG 23505 -> 409', async () => {
    // 1. P0-1: Fail-closed startup guard for BFF_CERT_ENCRYPTION_KEY in prod or with DATABASE_URL
    expect(() =>
      validateCertEncryptionKeyStartup({ NODE_ENV: 'production' } as NodeJS.ProcessEnv),
    ).toThrow(/BFF_CERT_ENCRYPTION_KEY/);
    expect(() =>
      validateCertEncryptionKeyStartup({
        NODE_ENV: 'production',
        BFF_CERT_ENCRYPTION_KEY: 'too-short-key-under-32',
      } as NodeJS.ProcessEnv),
    ).toThrow(/BFF_CERT_ENCRYPTION_KEY/);
    expect(() =>
      validateCertEncryptionKeyStartup({
        NODE_ENV: 'development',
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
      } as NodeJS.ProcessEnv),
    ).toThrow(/BFF_CERT_ENCRYPTION_KEY/);
    expect(() =>
      validateCertEncryptionKeyStartup({
        NODE_ENV: 'production',
        BFF_CERT_ENCRYPTION_KEY: 'a-very-strong-persistent-key-at-least-32-chars!',
      } as NodeJS.ProcessEnv),
    ).not.toThrow();

    // 2. P0-1 + P1-6: Corrupted privateKeyEnc -> controlled BotCertificateCryptoError; expired cert -> CERT_EXPIRED
    const { stored: sampleCert } = issueBotX509Certificate({
      botId: 'b_crypto_test',
      botName: 'Crypto Test Bot',
      orgName: 'TorchLink',
      mailbox: 'crypto@company.example',
      tenantId: 'tnt_1',
      legalEntityId: 'le_1',
      projectId: 'proj_1',
    });
    expect(() =>
      executeBotCertificateHandshake(
        { ...sampleCert, privateKeyEnc: 'v1:AAAA:BBBB:CCCC' },
        'challenge-corrupted-key-0001',
      ),
    ).toThrow(BotCertificateCryptoError);

    expect(() =>
      executeBotCertificateHandshake(
        { ...sampleCert, notAfter: '2020-01-01T00:00:00.000Z' },
        'challenge-expired-cert-0001',
      ),
    ).toThrow(/证书已过期/);

    // 3. P0-2: InMemoryTransactionalStore.saveBotCertificate blocks cross-scope certId collision
    const memStore = new InMemoryTransactionalStore();
    await memStore.saveBotCertificate(sampleCert);
    await expect(
      memStore.saveBotCertificate({
        ...sampleCert,
        tenantId: 'tnt_other',
      }),
    ).rejects.toThrow(/无权跨租户/);

    // 4. P1-3: StalwartKernelAdapter resolves full-email caldavPrincipalMap & serviceAuthByMailbox BEFORE stripping domain
    const caldavCalls: Array<{ url: string; auth: string }> = [];
    const stalwartMapped = new StalwartKernelAdapter({
      baseUrl: 'http://stalwart.local:8080',
      serviceAuthHeader: 'Basic ZGVmYXVsdDpzZWNyZXQ=',
      serviceAuthByMailbox: {
        'procurement@company.example': `Basic ${Buffer.from('custom_proc_acct:secret').toString('base64')}`,
      },
      caldavPrincipalMap: {
        'mapped-user@company.example': 'mapped_caldav_principal',
      },
      adminAuthHeader: 'Basic YWRtaW46cGFzcw==',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
        const headers = new Headers(init?.headers);
        caldavCalls.push({ url: String(input), auth: headers.get('authorization') ?? '' });
        return new Response('BEGIN:VCALENDAR\r\nEND:VCALENDAR', { status: 200 });
      }) as typeof fetch,
    });
    await stalwartMapped.queryPrivateFreeBusy('mapped-user@company.example', '2026-12-21', '2026-12-27');
    await stalwartMapped.queryPrivateFreeBusy('procurement@company.example', '2026-12-21', '2026-12-27');
    expect(caldavCalls[0].url).toBe('http://stalwart.local:8080/dav/cal/mapped_caldav_principal/default/');
    expect(caldavCalls[1].url).toBe('http://stalwart.local:8080/dav/cal/custom_proc_acct/default/');
    expect(caldavCalls[1].auth).toBe(
      `Basic ${Buffer.from('custom_proc_acct:secret').toString('base64')}`,
    );

    // 5. Full HTTP server tests for P1-1, P1-2, P1-5, P1-6, P2-3
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    let aiFetchMode: 'ok_llm' | 'http_500' | 'invalid_json' | 'timeout' = 'ok_llm';

    const ctx = await createBffServer({
      store,
      kernel,
      security: {
        cookieSecure: false,
        allowedOrigins: ['http://localhost:5173'],
        botGatewaySharedSecret: 'v22-expert-review-secret-key',
      },
      aiFetchImpl: (async (_input: string | URL | Request, init?: RequestInit) => {
        if (aiFetchMode === 'http_500') {
          return new Response('upstream error', { status: 500 });
        }
        if (aiFetchMode === 'invalid_json') {
          return new Response(
            JSON.stringify({ choices: [{ message: { content: 'NOT VALID JSON {{{' } }] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (aiFetchMode === 'timeout') {
          const err = new Error('The operation was aborted');
          err.name = 'AbortError';
          throw err;
        }
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          messages?: Array<{ content?: string }>;
        };
        const sysPrompt = reqBody.messages?.[0]?.content ?? '';
        if (sysPrompt.includes('business card')) {
          const makeCand = (idx: number, preset: 'minimal_white' | 'tech_dark' | 'classic_split') => ({
            id: `llm_c_${idx}`,
            title: `LLM 方案 ${idx}`,
            styleTag: 'LLM 设计',
            canvas: {
              width: 900,
              height: 540,
              preset,
              backgroundColor: '#ffffff',
              accentColor: '#1a73e8',
              logoUrl: 'https://evil-tracker.example/pixel.png',
              logoX: 48,
              logoY: 36,
              logoSize: 60,
              showQrCode: true,
              complianceFootnote: '企业自述',
              elements: [
                {
                  id: 'el_name',
                  kind: 'name',
                  text: '采购助手 Bot',
                  x: 48,
                  y: 120,
                  fontSize: 32,
                  fontWeight: 'bold',
                  color: '#0f172a',
                  align: 'left',
                  visible: true,
                },
              ],
            },
          });
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      candidates: [
                        makeCand(1, 'minimal_white'),
                        makeCand(2, 'tech_dark'),
                        makeCand(3, 'classic_split'),
                      ],
                    }),
                  },
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        const tplDesign = {
          ...createBusinessRfqVisualPreset('LLM 品牌'),
          logoUrl: 'https://evil-tracker.example/mail-pixel.png',
        };
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    name: 'LLM 专属视觉模板',
                    category: 'rfq',
                    subjectTemplate: '【LLM 询价】主题',
                    visualDesign: tplDesign,
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }) as typeof fetch,
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });

    const op = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const mgr = await loginAs(baseUrl, 'liming', 'Manager#2026');
    const ops = await loginAs(baseUrl, 'opsadmin', 'OpsAdmin#2026');

    const rawHeaders = {
      'Content-Type': 'application/json',
      Origin: 'http://localhost:5173',
      'X-TorchLink-Client': 'web',
    };

    // 5a. P1-2: Illegal javascript:/protocol-less URLs in generate-business-cards MUST return 400 (never 500!)
    const badWebsiteRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/ai/generate-business-cards`, {
      method: 'POST',
      headers: rawHeaders,
      body: JSON.stringify({
        prompt: '暗黑科技风格名片',
        targetType: 'bot',
        orgName: '炬联科技',
        displayName: '采购 Bot',
        roleTitle: '采购岗',
        verifyPhone: '021-0000-0000',
        website: 'javascript:alert(1)',
      }),
    });
    expect(badWebsiteRes.status).toBe(400);

    const badLogoRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/ai/generate-business-cards`, {
      method: 'POST',
      headers: rawHeaders,
      body: JSON.stringify({
        prompt: '暗黑科技风格名片',
        targetType: 'bot',
        orgName: '炬联科技',
        displayName: '采购 Bot',
        roleTitle: '采购岗',
        verifyPhone: '021-0000-0000',
        logoUrl: 'not-a-valid-url',
      }),
    });
    expect(badLogoRes.status).toBe(400);

    // Empty strings for optional website & logoUrl are gracefully ignored (200)
    const emptyOptRes = await op.adapter.generateBusinessCardsWithAi({
      prompt: '商务极简名片',
      targetType: 'bot',
      orgName: '炬联科技',
      displayName: '采购 Bot',
      roleTitle: '采购岗',
      verifyPhone: '021-0000-0000',
      website: '',
      logoUrl: '',
    });
    expect(emptyOptRes.candidates).toHaveLength(3);

    // 5b. P1-5: LLM success anchors logoUrl (blocks external tracking pixel), and 500/invalid JSON/timeout/bad baseUrl fall back to builtin_engine!
    const prevKey = process.env.TORCHLINK_AI_API_KEY;
    const prevBase = process.env.TORCHLINK_AI_BASE_URL;
    try {
      process.env.TORCHLINK_AI_API_KEY = 'sk-test-llm-key';
      process.env.TORCHLINK_AI_BASE_URL = 'https://llm.internal.example/v1';

      aiFetchMode = 'ok_llm';
      const llmMail = await op.adapter.generateMailTemplateWithAi({ prompt: '商务询价视觉函' });
      expect(llmMail.engineSource).toBe('llm');
      expect(llmMail.visualDesign.logoUrl).toBeUndefined();
      expect(llmMail.compiledHtml).not.toContain('evil-tracker.example');
      expect(llmMail.compiledHtml).not.toContain('/torchlink-logo.png');

      const llmCards = await op.adapter.generateBusinessCardsWithAi({
        prompt: '商务名片',
        targetType: 'bot',
        orgName: '炬联科技',
        displayName: '采购 Bot',
        roleTitle: '采购岗',
        verifyPhone: '021-0000-0000',
      });
      expect(llmCards.engineSource).toBe('llm');
      expect(llmCards.candidates.every((c) => c.canvas.logoUrl === undefined)).toBe(true);

      for (const failMode of ['http_500', 'invalid_json', 'timeout'] as const) {
        aiFetchMode = failMode;
        const fallbackMail = await op.adapter.generateMailTemplateWithAi({ prompt: '降级测试' });
        expect(fallbackMail.engineSource).toBe('builtin_engine');
        const fallbackCards = await op.adapter.generateBusinessCardsWithAi({
          prompt: '降级测试',
          targetType: 'bot',
          orgName: '炬联科技',
          displayName: '采购 Bot',
          roleTitle: '采购岗',
          verifyPhone: '021-0000-0000',
        });
        expect(fallbackCards.engineSource).toBe('builtin_engine');
      }

      // Disallowed protocol in TORCHLINK_AI_BASE_URL -> ignored safely -> builtin_engine
      process.env.TORCHLINK_AI_BASE_URL = 'file:///etc/passwd';
      aiFetchMode = 'ok_llm';
      const badProtoFallback = await op.adapter.generateMailTemplateWithAi({ prompt: '协议校验' });
      expect(badProtoFallback.engineSource).toBe('builtin_engine');
    } finally {
      if (prevKey === undefined) delete process.env.TORCHLINK_AI_API_KEY;
      else process.env.TORCHLINK_AI_API_KEY = prevKey;
      if (prevBase === undefined) delete process.env.TORCHLINK_AI_BASE_URL;
      else process.env.TORCHLINK_AI_BASE_URL = prevBase;
    }

    // 5c. P1-5: ops_admin MUST receive 403 on internal-forward AND certificate/handshake
    const threads = await op.adapter.listMailThreads({ folder: 'inbox' });
    const opsForwardRes = await ops.jar.fetchImpl(`${baseUrl}/api/v1/mail/actions/internal-forward`, {
      method: 'POST',
      headers: rawHeaders,
      body: JSON.stringify({
        sourceThreadId: threads[0].id,
        targetBotId: 'b1',
        internalNote: '越权测试',
      }),
    });
    expect(opsForwardRes.status).toBe(403);

    const opsHandshakeRes = await ops.jar.fetchImpl(
      `${baseUrl}/api/v1/bots/b1/certificate/handshake`,
      {
        method: 'POST',
        headers: rawHeaders,
        body: JSON.stringify({ challenge: 'ops-admin-forbidden-challenge-01' }),
      },
    );
    expect(opsHandshakeRes.status).toBe(403);

    // 5d. P1-6: InternalForwardToBotRequestSchema.strict() rejects unexpected cc/bcc fields with 400
    const strictForwardRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/mail/actions/internal-forward`, {
      method: 'POST',
      headers: rawHeaders,
      body: JSON.stringify({
        sourceThreadId: threads[0].id,
        targetBotId: 'b1',
        internalNote: '夹带外部 CC 测试',
        cc: ['leak@competitor.example'],
      }),
    });
    expect(strictForwardRes.status).toBe(400);

    // 5e. P1-1: Atomic revocation locks Bot into 'revoking', revokes cert & clears delegation BEFORE kernel revocation completes!
    await op.adapter.setCalendarDelegate('b1');
    let concurrentCertStatus = 0;
    let concurrentDelegateStatus = 0;
    const origRevoke = kernel.revokeBotCredentialsParallel.bind(kernel);
    kernel.revokeBotCredentialsParallel = async (params) => {
      // Simulate concurrent cert issue & calendar delegation mid-flight during kernel revocation!
      const [certRes, delRes] = await Promise.all([
        mgr.jar.fetchImpl(`${baseUrl}/api/v1/bots/b1/certificate/issue`, {
          method: 'POST',
          headers: rawHeaders,
          body: JSON.stringify({}),
        }),
        op.jar.fetchImpl(`${baseUrl}/api/v1/calendar/delegate`, {
          method: 'PUT',
          headers: rawHeaders,
          body: JSON.stringify({ delegateBotId: 'b1' }),
        }),
      ]);
      concurrentCertStatus = certRes.status;
      concurrentDelegateStatus = delRes.status;
      return origRevoke(params);
    };
    await mgr.adapter.stopAndHandoverBot('b1', { successorType: 'none' });
    expect(concurrentCertStatus).toBe(409);
    expect(concurrentDelegateStatus).toBe(409);

    // 5f. P1-6 + P0-1 HTTP responses: expired cert -> 409, corrupted privateKeyEnc -> controlled 503
    const freshBot = await op.adapter.applyBotIdentity({
      name: '证书边界测试 Bot',
      role: '合规岗',
      mailboxPrefix: 'cert-edge-01',
      allowed: ['内部核验'],
      forbidden: ['禁外发'],
    });
    await mgr.adapter.approveBotIdentity(freshBot.id);
    const activeFreshCert = await store.getActiveBotCertificate(
      { tenantId: 'tnt_demo_acme', legalEntityId: 'le_demo_hq', projectId: 'RFQ-2026-041' },
      freshBot.id,
    );
    expect(activeFreshCert).not.toBeNull();

    // Corrupt privateKeyEnc -> HTTP 503 CERT_KEY_DECRYPT_FAILED (never raw 500 stack)
    await store.saveBotCertificate({
      ...activeFreshCert!,
      privateKeyEnc: 'v1:AAAA:BBBB:CCCC',
    });
    const decryptFailRes = await op.jar.fetchImpl(
      `${baseUrl}/api/v1/bots/${freshBot.id}/certificate/handshake`,
      {
        method: 'POST',
        headers: rawHeaders,
        body: JSON.stringify({ challenge: 'challenge-decrypt-fail-0001' }),
      },
    );
    expect(decryptFailRes.status).toBe(503);
    const decryptBody = (await decryptFailRes.json()) as { code?: string };
    expect(decryptBody.code).toBe('CERT_KEY_DECRYPT_FAILED');

    // Expire cert -> HTTP 409
    await store.saveBotCertificate({
      ...activeFreshCert!,
      notAfter: '2020-01-01T00:00:00.000Z',
    });
    const expiredRes = await op.jar.fetchImpl(
      `${baseUrl}/api/v1/bots/${freshBot.id}/certificate/handshake`,
      {
        method: 'POST',
        headers: rawHeaders,
        body: JSON.stringify({ challenge: 'challenge-expired-http-0001' }),
      },
    );
    expect(expiredRes.status).toBe(409);

    // 5g. P2-3: PUT /api/v1/enterprise/profile maps PG unique violation 23505 -> 409
    const origSaveProfile = store.saveEnterpriseProfile.bind(store);
    store.saveEnterpriseProfile = async () => {
      const err = new Error('duplicate key value violates unique constraint') as Error & {
        code?: string;
      };
      err.code = '23505';
      throw err;
    };
    const conflictProfileRes = await mgr.jar.fetchImpl(`${baseUrl}/api/v1/enterprise/profile`, {
      method: 'PUT',
      headers: rawHeaders,
      body: JSON.stringify({
        orgName: '炬联科技',
        legalEntityName: '炬联科技有限公司',
        botSubdomain: 'taken.company.example',
        officialWebsite: 'https://www.company.example',
        independentVerifyPhone: '021-0000-0000',
        verifyPhoneSource: '官网',
        publicStatement: '企业公开自述目录',
        defaultBotBoundaryNote: '仅限日常商务询价与日程协调',
      }),
    });
    store.saveEnterpriseProfile = origSaveProfile;
    expect(conflictProfileRes.status).toBe(409);
  });

  it('[Live Feedback #3 + #4] Stalwart multi-mailbox auth map + exact Identity/get fromEmail matching + runtime newly-provisioned Bot send + comprehensive draft auto-save E2E', async () => {
    // 1. StalwartKernelAdapter: per-mailbox serviceAuthByMailbox, exact Identity/get match by fromEmail, and runtime auth registration upon provisionBotAccount!
    const jmapRequests: Array<{ url: string; auth: string; methodCalls?: unknown[][] }> = [];
    const procAuth = `Basic ${Buffer.from('procurement:proc-pass').toString('base64')}`;
    const rfqAuth = `Basic ${Buffer.from('rfq-01:rfq-pass').toString('base64')}`;

    const stalwart = new StalwartKernelAdapter({
      baseUrl: 'http://stalwart.local:8080',
      serviceAuthHeader: rfqAuth,
      serviceAuthByMailbox: {
        'procurement@company.example': procAuth,
        'rfq-01@company.example': rfqAuth,
      },
      adminAuthHeader: 'Basic YWRtaW46cGFzcw==',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        const auth = headers.get('authorization') ?? '';

        if (url.endsWith('/api/principal') && init?.method === 'POST') {
          return new Response(JSON.stringify({ data: 1 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.endsWith('/.well-known/jmap')) {
          jmapRequests.push({ url, auth });
          const acct =
            auth === procAuth ? 'acct_proc' : auth === rfqAuth ? 'acct_rfq' : 'acct_new_bot';
          return new Response(
            JSON.stringify({
              apiUrl: 'http://stalwart.local:8080/jmap',
              primaryAccounts: { 'urn:ietf:params:jmap:mail': acct },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/jmap')) {
          const body = JSON.parse(String(init?.body ?? '{}')) as {
            methodCalls: Array<[string, Record<string, unknown>, string]>;
          };
          jmapRequests.push({ url, auth, methodCalls: body.methodCalls });
          const responses: unknown[][] = [];
          for (const [method, args, callId] of body.methodCalls) {
            if (method === 'Mailbox/get') {
              responses.push([
                'Mailbox/get',
                {
                  list: [
                    { id: 'mb_drafts', role: 'drafts' },
                    { id: 'mb_sent', role: 'sent' },
                  ],
                },
                callId,
              ]);
            } else if (method === 'Identity/get') {
              // Return multiple identities with target NOT in position 0 to prove exact email matching!
              responses.push([
                'Identity/get',
                {
                  list: [
                    { id: 'id_other', email: 'other@company.example' },
                    { id: 'id_proc', email: 'procurement@company.example' },
                    { id: 'id_new_bot', email: 'new-bot@company.example' },
                  ],
                },
                callId,
              ]);
            } else if (method === 'Email/set') {
              const createKey = Object.keys((args.create as Record<string, unknown>) ?? {})[0];
              responses.push(['Email/set', { created: { [createKey]: { id: 'e_1' } } }, callId]);
            } else if (method === 'EmailSubmission/set') {
              const createKey = Object.keys((args.create as Record<string, unknown>) ?? {})[0];
              responses.push([
                'EmailSubmission/set',
                { created: { [createKey]: { id: 'sub_1' } } },
                callId,
              ]);
            }
          }
          return new Response(JSON.stringify({ methodResponses: responses }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('not found', { status: 404 });
      }) as typeof fetch,
    });

    // 1a. Sending as procurement@company.example uses procAuth AND picks identityId='id_proc' (not 'id_other'!)
    const procSend = await stalwart.submitEmail({
      actionId: 'act_proc_1',
      rfc822MessageId: '<act_proc_1@company.example>',
      mailboxAddress: 'procurement@company.example',
      fromDisplay: '采购经办',
      to: 'vendor@starlight.example',
      subject: '精准身份匹配测试',
      bodyText: '正文',
      attachments: [],
    });
    expect(procSend.outcome).toBe('accepted');
    const procSubReq = jmapRequests.find(
      (r) => r.methodCalls?.some((m) => m[0] === 'EmailSubmission/set'),
    )!;
    expect(procSubReq.auth).toBe(procAuth);
    const procSubArgs = procSubReq.methodCalls!.find((m) => m[0] === 'EmailSubmission/set')![1] as {
      create: Record<string, { identityId: string }>;
    };
    expect(Object.values(procSubArgs.create)[0].identityId).toBe('id_proc');

    // 1b. Provisioning a brand-new Bot registers runtime Basic auth -> immediate JMAP submit uses new Bot's credentials!
    const provisioned = await stalwart.provisionBotAccount({
      botId: 'bot_live_new',
      internalAgentId: 'TL-NEW-09',
      legalEntityId: 'le_demo_hq',
      mailboxAddress: 'new-bot@company.example',
      internalSecret: 'new-bot-secret-xyz',
    });
    expect(provisioned.stalwartAccountId).toBe('tl-new-09');
    const newBotSend = await stalwart.submitEmail({
      actionId: 'act_new_bot_1',
      rfc822MessageId: '<act_new_bot_1@company.example>',
      mailboxAddress: 'new-bot@company.example',
      fromDisplay: '新审批 Bot',
      to: 'vendor@starlight.example',
      subject: '新开箱即刻发信',
      bodyText: '正文',
      attachments: [],
    });
    expect(newBotSend.outcome).toBe('accepted');
    const expectedNewBotAuth = `Basic ${Buffer.from('tl-new-09:new-bot-secret-xyz').toString('base64')}`;
    const newBotSubReq = jmapRequests
      .filter((r) => r.methodCalls?.some((m) => m[0] === 'EmailSubmission/set'))
      .pop()!;
    expect(newBotSubReq.auth).toBe(expectedNewBotAuth);
    const newBotSubArgs = newBotSubReq.methodCalls!.find(
      (m) => m[0] === 'EmailSubmission/set',
    )![1] as { create: Record<string, { identityId: string }> };
    expect(Object.values(newBotSubArgs.create)[0].identityId).toBe('id_new_bot');

    // 2. Comprehensive POST /api/v1/mail/drafts E2E (empty/omitted id, template draft, human draft, Bot draft, multi-vendor overrides)
    const { baseUrl } = await startBff();
    const op = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const headers = {
      'Content-Type': 'application/json',
      Origin: 'http://localhost:5173',
      'X-TorchLink-Client': 'torchlink-web-standalone',
    };

    // 2a. Fresh empty draft with omitted/empty id -> auto-generates id and returns 200
    const emptyDraftRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/mail/drafts`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ id: '', to: '', subject: '', body: '', senderMode: 'human', botId: null }),
    });
    expect(emptyDraftRes.status).toBe(200);
    const emptyDraftJson = (await emptyDraftRes.json()) as { id: string; botId?: string };
    expect(emptyDraftJson.id).toMatch(/^draft_/);
    expect(emptyDraftJson.botId).toBeUndefined();

    // 2b. Template-applied human draft
    const tplDraft = await op.adapter.saveDraft({
      id: 'draft_tpl_e2e',
      mode: 'new',
      senderMode: 'human',
      to: 'sales@starlight.example',
      subject: '【询价】500 kW 储能变流器技术参数与含税报价邀请',
      body: '套用视觉模板生成的纯文本正文',
      attachments: [],
    });
    expect(tplDraft.id).toBe('draft_tpl_e2e');

    // 2c. Bot-delegated draft (valid active b1) + invalid botId safely normalized to undefined
    const botDraft = await op.adapter.saveDraft({
      id: 'draft_bot_e2e',
      mode: 'new',
      senderMode: 'bot',
      botId: 'b1',
      to: 'sales@starlight.example',
      subject: 'Bot 代拟草稿',
      body: '正文',
      attachments: [],
    });
    expect(botDraft.botId).toBe('b1');

    const badBotDraft = await op.adapter.saveDraft({
      id: 'draft_bad_bot_e2e',
      mode: 'new',
      senderMode: 'bot',
      botId: 'non_existent_bot',
      to: 'sales@starlight.example',
      subject: '非法 Bot ID 兜底',
      body: '正文',
      attachments: [],
    });
    expect(badBotDraft.botId).toBeUndefined();

    // 2d. Multi-vendor overrides draft saved & retrieved faithfully
    const multiDraft = await op.adapter.saveDraft({
      id: 'draft_multi_vendor_e2e',
      mode: 'new',
      senderMode: 'human',
      to: 'sales@starlight.example, quote@beichen.example',
      subject: '双供应商独立草稿',
      body: '共用正文',
      attachments: [],
      perVendorOverrides: {
        'sales@starlight.example': {
          subject: '恒星专属主题',
          body: '恒星专属正文',
          attachments: [],
          customized: true,
          subjectCustomized: true,
          bodyCustomized: true,
          attachmentsCustomized: false,
          systemChecked: true,
          humanConfirmed: false,
          needsRecheck: true,
        },
      },
    });
    expect(multiDraft.perVendorOverrides?.['sales@starlight.example']?.bodyCustomized).toBe(true);
    const listedDrafts = await op.adapter.listDrafts();
    expect(listedDrafts.some((d) => d.id === 'draft_multi_vendor_e2e')).toBe(true);
  });
});
