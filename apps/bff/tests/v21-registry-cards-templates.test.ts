// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PublicEnterpriseCardSchema } from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  StalwartKernelAdapter,
  type BffServerContext,
  type SelfHostedMailKernelAdapter,
} from '../src/index';

class HttpCookieJarClient {
  private cookies = new Map<string, string>();

  getCookieHeader(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  fetchImpl: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    const cookieHeader = this.getCookieHeader();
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

describe('TorchLink V2.1 Full-Stack BFF E2E (Bot Application · Fail-Closed Provisioning · SHA-256 Tokens · Enterprise Card · Templates)', () => {
  const activeServers: BffServerContext[] = [];
  const rawHttpServers: http.Server[] = [];

  async function startTestBff(options?: { kernel?: SelfHostedMailKernelAdapter }) {
    const store = new InMemoryTransactionalStore();
    const kernel = options?.kernel ?? new InMemoryStalwartAdapter();
    const ctx = await createBffServer({
      store,
      kernel,
      security: {
        botGatewaySharedSecret: 'v21-test-gateway-secret-32-chars-min',
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    return { ctx, baseUrl, store, kernel };
  }

  async function createLoggedInAdapter(baseUrl: string, username: string, password: string) {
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

  it('enforces Bot online application prefix rules, non-reuse across active/pending/revoked bots, fail-closed 502 provisioning, SHA-256-only one-time binding tokens, and stop-time token revocation', async () => {
    const { baseUrl, store, kernel } = await startTestBff();
    const op = await createLoggedInAdapter(baseUrl, 'zhangwei', 'TorchLink#2026');
    const mgr = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
    const ops = await createLoggedInAdapter(baseUrl, 'opsadmin', 'OpsAdmin#2026');

    // 1. Reject reserved prefixes, double dots, invalid regex, and self-generated 1.2.156.3088 at HTTP boundary
    for (const badPrefix of ['admin', 'postmaster', 'no-reply', 'ab', 'bad..prefix', '-starts-dash']) {
      const res = await op.jar.fetchImpl(`${baseUrl}/api/v1/bots/applications`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-TorchLink-Client': 'torchlink-web-standalone',
        },
        body: JSON.stringify({
          name: '测试 Bot',
          role: '测试岗位',
          mailboxPrefix: badPrefix,
          allowed: ['一般商务询价'],
          forbidden: ['严禁留货'],
        }),
      });
      expect(res.status).toBe(400);
    }

    const aicInjectRes = await op.jar.fetchImpl(`${baseUrl}/api/v1/bots/applications`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-TorchLink-Client': 'torchlink-web-standalone',
      },
      body: JSON.stringify({
        name: '试图伪造国标码 Bot',
        role: '测试岗位',
        mailboxPrefix: 'rfq-fake-aic',
        allowed: ['询价'],
        forbidden: ['禁下单'],
        acpsSandboxCode: '1.2.156.3088.9999.01',
      }),
    });
    expect(aicInjectRes.status).toBe(400);

    // 2. Reject duplicate prefix against existing active Bot ('rfq-01') -> 409
    await expect(
      op.adapter.applyBotIdentity({
        name: '重复前缀尝试 Bot',
        role: '询价岗',
        mailboxPrefix: 'rfq-01',
        allowed: ['一般商务询价'],
        forbidden: ['严禁下单'],
      }),
    ).rejects.toMatchObject({ status: 409 });

    // 3. ops_admin CANNOT submit Bot application (403)
    await expect(
      ops.adapter.applyBotIdentity({
        name: '运维非法建 Bot',
        role: '运维岗',
        mailboxPrefix: 'ops-illegal-01',
        allowed: ['测试'],
        forbidden: ['测试'],
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

    // 4. Operator submits valid Bot application -> pending_approval with businessCard & unbound torchlingBinding
    const applied = await op.adapter.applyBotIdentity({
      name: '光伏逆变器询价 Bot',
      role: '光伏设备采购询价',
      mailboxPrefix: 'pv-rfq-03',
      allowed: ['发送首轮标准询价邮件', '跟进技术参数澄清'],
      forbidden: ['严禁承诺留货与排产', '严禁披露其他供应商报价'],
    });
    expect(applied.status).toBe('pending_approval');
    expect(applied.mailbox).toBe('pv-rfq-03@bot.acme.example');
    expect(applied.businessCard?.displayName).toBe('光伏逆变器询价 Bot');
    expect(applied.businessCard?.autoAppendSignature).toBe(true);
    expect(applied.torchlingBinding?.status).toBe('unbound');
    expect(applied.nationalAicSlots?.oidPrefix).toBe('1.2.156.3088');

    // Duplicate against pending_approval Bot -> 409
    await expect(
      op.adapter.applyBotIdentity({
        name: '抢占待批前缀 Bot',
        role: '询价岗',
        mailboxPrefix: 'pv-rfq-03',
        allowed: ['询价'],
        forbidden: ['禁留货'],
      }),
    ).rejects.toMatchObject({ status: 409 });

    // 5. Operator & ops_admin CANNOT approve (403)
    await expect(op.adapter.approveBotIdentity(applied.id)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(ops.adapter.approveBotIdentity(applied.id)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    // 6. FAIL-CLOSED: Stalwart kernel provisioning fails -> HTTP 502, Bot MUST stay pending_approval!
    const memKernel = kernel as InMemoryStalwartAdapter;
    memKernel.setFailNextProvision('Stalwart management API 503 unavailable');
    await expect(mgr.adapter.approveBotIdentity(applied.id)).rejects.toMatchObject({
      status: 502,
    });
    const afterFailedProvision = (await mgr.adapter.listBots()).find((b) => b.id === applied.id)!;
    expect(afterFailedProvision.status).toBe('pending_approval');
    expect(afterFailedProvision.torchlingBinding?.status).toBe('unbound');
    const tokensAfterFail = await store.listBotBindingTokens(
      { tenantId: 'tnt_demo_acme', legalEntityId: 'le_demo_hq', projectId: 'RFQ-2026-041' },
      applied.id,
    );
    expect(tokensAfterFail).toHaveLength(0);

    // 7. Manager approves when kernel is healthy -> provisions mailbox + returns one-time binding token
    const approved = await mgr.adapter.approveBotIdentity(applied.id);
    expect(approved.bot.status).toBe('active');
    expect(approved.provisionedMailbox).toBe('pv-rfq-03@bot.acme.example');
    expect(approved.provisionedAccountId).toBe(applied.internalId.toLowerCase());
    expect(approved.oneTimeBindingToken.startsWith('tlb_')).toBe(true);
    expect(approved.bindingTokenNote).toContain('绝非邮局');

    // Kernel actually provisioned the Bot account
    const kernelAcct = memKernel.getBotKernelAccount(applied.id);
    expect(kernelAcct?.mailboxAddress).toBe('pv-rfq-03@bot.acme.example');

    // DB stores ONLY 64-char SHA-256 digest + masked hint, NEVER plaintext token!
    const storedTokens = await store.listBotBindingTokens(
      { tenantId: 'tnt_demo_acme', legalEntityId: 'le_demo_hq', projectId: 'RFQ-2026-041' },
      applied.id,
    );
    expect(storedTokens).toHaveLength(1);
    const expectedSha = crypto
      .createHash('sha256')
      .update(approved.oneTimeBindingToken, 'utf8')
      .digest('hex');
    expect(storedTokens[0].tokenSha256).toBe(expectedSha);
    expect(storedTokens[0].tokenHint).toContain('****');
    expect(JSON.stringify(storedTokens)).not.toContain(approved.oneTimeBindingToken);

    // GET /api/v1/bots NEVER leaks plaintext oneTimeBindingToken
    const botsListAfterApprove = await op.adapter.listBots();
    expect(JSON.stringify(botsListAfterApprove)).not.toContain(approved.oneTimeBindingToken);
    const listedApproved = botsListAfterApprove.find((b) => b.id === applied.id)!;
    expect(listedApproved.torchlingBinding?.status).toBe('token_issued');
    expect(listedApproved.torchlingBinding?.tokenHint).toBe(storedTokens[0].tokenHint);

    // Re-approving an already active Bot -> 409
    await expect(mgr.adapter.approveBotIdentity(applied.id)).rejects.toMatchObject({
      status: 409,
    });

    // 8. Business card PATCH works for operator, blocked (403) for ops_admin
    const cardUpdated = await op.adapter.updateBotBusinessCard(applied.id, {
      displayName: '光伏询价专员 Bot',
      roleTitle: '光伏采购询价岗',
      boundarySummary: '仅限光伏设备询价与参数澄清，严禁下单',
      verifyPhone: '021-0000-0000',
      signatureText: '--\n光伏询价专员 Bot | 示例企业\n独立核验总机：021-0000-0000',
      autoAppendSignature: false,
    });
    expect(cardUpdated.businessCard?.displayName).toBe('光伏询价专员 Bot');
    expect(cardUpdated.businessCard?.autoAppendSignature).toBe(false);

    await expect(
      ops.adapter.updateBotBusinessCard(applied.id, {
        displayName: '非法修改',
        roleTitle: '运维',
        boundarySummary: '非法',
        verifyPhone: '021-0000-0000',
        signatureText: '非法签名',
        autoAppendSignature: false,
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

    // 9. Stopping Bot immediately revokes binding tokens + updates binding_meta status to 'revoked'
    await op.adapter.stopAndHandoverBot(applied.id, {
      successorType: 'human',
      successorName: '张伟',
      reason: '项目阶段结束停用',
    });
    const tokensAfterStop = await store.listBotBindingTokens(
      { tenantId: 'tnt_demo_acme', legalEntityId: 'le_demo_hq', projectId: 'RFQ-2026-041' },
      applied.id,
    );
    expect(tokensAfterStop[0].revokedAt).toBeTruthy();
    const stoppedBot = (await op.adapter.listBots()).find((b) => b.id === applied.id)!;
    expect(stoppedBot.torchlingBinding?.status).toBe('revoked');
    expect(stoppedBot.torchlingBinding?.revokedAt).toBeTruthy();

    // 10. Historical REVOKED Bot prefix MUST NEVER be reused (409)!
    await expect(
      op.adapter.applyBotIdentity({
        name: '试图复用已停用前缀 Bot',
        role: '询价岗',
        mailboxPrefix: 'pv-rfq-03',
        allowed: ['询价'],
        forbidden: ['禁下单'],
      }),
    ).rejects.toMatchObject({ status: 409 });
  });

  it('enforces Enterprise Profile RBAC (manager-only PUT) and minimal-disclosure unauthenticated Public Enterprise Card', async () => {
    const { baseUrl } = await startTestBff();
    const op = await createLoggedInAdapter(baseUrl, 'zhangwei', 'TorchLink#2026');
    const mgr = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
    const ops = await createLoggedInAdapter(baseUrl, 'opsadmin', 'OpsAdmin#2026');

    // Authenticated reads succeed (including ops_admin for non-sensitive enterprise config)
    const profileOp = await op.adapter.getEnterpriseProfile();
    const profileOps = await ops.adapter.getEnterpriseProfile();
    expect(profileOp.botSubdomain).toBe('bot.acme.example');
    expect(profileOps.orgName).toBe(profileOp.orgName);
    expect(profileOp.selfAssertedDisclaimer).toContain('企业自述，未经第三方机构核验');

    // Operator and ops_admin CANNOT modify Enterprise Profile (403)
    const updatePayload = {
      orgName: '示例新能源科技股份有限公司',
      legalEntityName: '示例新能源科技股份有限公司（上海）',
      officialWebsite: 'https://www.acme.example',
      independentVerifyPhone: '021-5500-9999',
      verifyPhoneSource: '官网首页底栏公开总机',
      publicStatement: '更新后的企业公开自述说明与采购协同 Bot 公示。',
      defaultBotBoundaryNote: '所有 Bot 严禁单方下单、留货、排产或签署合同。',
    };
    await expect(op.adapter.updateEnterpriseProfile(updatePayload)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(ops.adapter.updateEnterpriseProfile(updatePayload)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    // Manager CAN update Enterprise Profile
    const updated = await mgr.adapter.updateEnterpriseProfile(updatePayload);
    expect(updated.orgName).toBe('示例新能源科技股份有限公司');
    expect(updated.independentVerifyPhone).toBe('021-5500-9999');

    // Public unauthenticated minimal-disclosure endpoint
    const publicRes = await fetch(
      `${baseUrl}/api/v1/public/enterprise-card/bot.acme.example`,
    );
    expect(publicRes.status).toBe(200);
    const rawPublic = (await publicRes.json()) as Record<string, unknown>;
    const parsedCard = PublicEnterpriseCardSchema.parse(rawPublic);
    expect(parsedCard.orgName).toBe('示例新能源科技股份有限公司');
    expect(parsedCard.independentVerifyPhone).toBe('021-5500-9999');
    expect(parsedCard.selfAssertedDisclaimer).toContain('企业自述，未经第三方机构核验');
    // P1-1: Public directory exposes ONLY active/revoking/revoked Bots, NEVER pending_approval drafts ('cal-02')
    expect(parsedCard.bots.some((b) => b.mailbox === 'rfq-01@bot.acme.example')).toBe(true);
    expect(parsedCard.bots.some((b) => b.status === 'pending_approval')).toBe(false);
    expect(parsedCard.bots.some((b) => b.mailbox === 'cal-02@bot.acme.example')).toBe(false);

    // Strictly ZERO internal emails, quotes, threads, or tokens leaked in public card
    const serialized = JSON.stringify(rawPublic);
    expect(serialized).not.toContain('zhangwei@acme.example');
    expect(serialized).not.toContain('liming@acme.example');
    expect(serialized).not.toContain('185,000');
    expect(serialized).not.toContain('tlb_');
    expect(serialized).not.toContain('tokenSha256');

    // P1-4: Malformed percent-encoded / invalid domain path returns 400 (NEVER 500 URIError!)
    const malformedPctRes = await fetch(
      `${baseUrl}/api/v1/public/enterprise-card/%E0%A4%A`,
    );
    expect(malformedPctRes.status).toBe(400);
    const invalidDomainRes = await fetch(
      `${baseUrl}/api/v1/public/enterprise-card/bad..domain`,
    );
    expect(invalidDomainRes.status).toBe(400);

    // Unknown valid-format subdomain -> 404
    const missingRes = await fetch(
      `${baseUrl}/api/v1/public/enterprise-card/unknown.invalid`,
    );
    expect(missingRes.status).toBe(404);
  });

  it('enforces Mail Templates CRUD, ops_admin full 403 isolation, and triple-scoped cross-project/tenant isolation', async () => {
    const { baseUrl } = await startTestBff();
    const op = await createLoggedInAdapter(baseUrl, 'zhangwei', 'TorchLink#2026');
    const ops = await createLoggedInAdapter(baseUrl, 'opsadmin', 'OpsAdmin#2026');
    const projB = await createLoggedInAdapter(baseUrl, 'wangfang', 'ProjectB#2026');

    // 1. Seeded 4 templates visible to operator in RFQ-2026-041
    const seeded = await op.adapter.listMailTemplates();
    expect(seeded.length).toBe(4);
    expect(seeded.some((t) => t.name === '首轮询价函')).toBe(true);

    // 2. Create -> Update -> Delete lifecycle
    const created = await op.adapter.saveMailTemplate({
      name: '合规婉拒留货声明',
      category: 'compliance_decline',
      subjectTemplate: '关于暂无法确认留货与排产的合规说明',
      bodyTemplate: '您好，根据我司采购内控规定，本阶段仅做技术与商务报价核对，暂不确认任何留货或排产安排。',
      appendBotSignature: true,
    });
    expect(created.id).toBeTruthy();

    const updated = await op.adapter.saveMailTemplate({
      id: created.id,
      name: '合规婉拒留货声明（修订版）',
      category: 'compliance_decline',
      subjectTemplate: '关于暂无法确认留货与排产的正式说明',
      bodyTemplate: '您好，本邮箱无权单方确认留货、排产或正式下单，敬请谅解。',
      appendBotSignature: false,
    });
    expect(updated.name).toBe('合规婉拒留货声明（修订版）');
    expect(updated.appendBotSignature).toBe(false);

    // 3. ops_admin gets 403 on ALL mail template read/write endpoints
    await expect(ops.adapter.listMailTemplates()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(
      ops.adapter.saveMailTemplate({
        name: '运维非法模板',
        category: 'general',
        subjectTemplate: 'S',
        bodyTemplate: 'B',
        appendBotSignature: false,
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(ops.adapter.deleteMailTemplate(created.id)).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    // 4. Cross-project isolation: wangfang (RFQ-2026-099) sees 0 templates from RFQ-2026-041 and cannot modify/delete them
    const projBTemplates = await projB.adapter.listMailTemplates();
    expect(projBTemplates).toHaveLength(0);
    await expect(
      projB.adapter.saveMailTemplate({
        id: created.id,
        name: '跨项目越权覆盖',
        category: 'general',
        subjectTemplate: 'Hijack',
        bodyTemplate: 'Hijack',
        appendBotSignature: false,
      }),
    ).rejects.toMatchObject({ status: 404 });
    await expect(projB.adapter.deleteMailTemplate(created.id)).rejects.toMatchObject({
      status: 404,
    });

    // 5. Operator deletes template cleanly
    await op.adapter.deleteMailTemplate(created.id);
    const afterDelete = await op.adapter.listMailTemplates();
    expect(afterDelete.some((t) => t.id === created.id)).toBe(false);

    // 6. P1-2: POST /api/v1/mail/templates ALWAYS generates a server-side ID (ignores client-supplied id)
    const spoofedRes = await projB.jar.fetchImpl(`${baseUrl}/api/v1/mail/templates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-TorchLink-Client': 'torchlink-web-standalone',
      },
      body: JSON.stringify({
        id: 'tpl_rfq_first',
        name: '试图撞 ID 的模板',
        category: 'general',
        subjectTemplate: 'S',
        bodyTemplate: 'B',
        appendBotSignature: false,
      }),
    });
    expect(spoofedRes.status).toBe(200);
    const spoofedJson = (await spoofedRes.json()) as { id: string };
    expect(spoofedJson.id).not.toBe('tpl_rfq_first');
    // Original RFQ-2026-041 template remains completely untouched
    const opTemplatesAfter = await op.adapter.listMailTemplates();
    expect(opTemplatesAfter.find((t) => t.id === 'tpl_rfq_first')?.name).toBe('首轮询价函');
  });

  it('[P0-1 + P1-3 + P1-6] enforces DB-failure compensation, concurrent dual-manager CAS approval (strictly 1x200 + 1x409), Stalwart fieldAlreadyExists mismatch fail-closed 502, legacy lowercase non-reuse, and AIC/ACPs bindingState sync', async () => {
    const scope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };

    // Part A: Stalwart provisioning succeeds + DB atomic commit throws -> triggers kernel secret compensation, 0 orphan tokens, Bot stays pending_approval
    {
      const { baseUrl, store, kernel } = await startTestBff();
      const memKernel = kernel as InMemoryStalwartAdapter;
      const mgr = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
      const applied = await mgr.adapter.applyBotIdentity({
        name: '补偿测试 Bot',
        role: '询价岗',
        mailboxPrefix: 'comp-test-01',
        allowed: ['询价'],
        forbidden: ['禁下单'],
      });

      const failOnce = vi
        .spyOn(store, 'commitBotApprovalAtomic')
        .mockRejectedValueOnce(new Error('PG connection reset during COMMIT'));

      await expect(mgr.adapter.approveBotIdentity(applied.id)).rejects.toMatchObject({
        status: 500,
      });
      failOnce.mockRestore();

      // Bot remains pending_approval, ZERO binding tokens, and kernel account secrets were cleared by compensation!
      const botAfter = (await mgr.adapter.listBots()).find((b) => b.id === applied.id)!;
      expect(botAfter.status).toBe('pending_approval');
      expect(await store.listBotBindingTokens(scope, applied.id)).toHaveLength(0);
      const compAcct = memKernel.getBotKernelAccount(applied.id);
      expect(compAcct?.disabled).toBe(true);
      expect(compAcct?.appPasswordsActive).toBe(false);
      const audits = await store.listAuditEvents(scope);
      expect(audits.some((a) => a.eventType === 'bot.approve_db_failed_compensated')).toBe(true);
    }

    // Part B: Two managers concurrently approve the SAME pending Bot -> strictly 1x200 + 1x409, strictly 1 token, winner remains active
    {
      const { baseUrl, store, kernel } = await startTestBff();
      const memKernel = kernel as InMemoryStalwartAdapter;
      const mgr1 = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
      const mgr2 = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
      const applied = await mgr1.adapter.applyBotIdentity({
        name: '并发双批测试 Bot',
        role: '询价岗',
        mailboxPrefix: 'race-test-02',
        allowed: ['询价'],
        forbidden: ['禁下单'],
      });

      // Introduce small async overlap in provisionBotAccount so both requests pass the initial pre-check simultaneously
      const origProvision = memKernel.provisionBotAccount.bind(memKernel);
      vi.spyOn(memKernel, 'provisionBotAccount').mockImplementation(async (params) => {
        await new Promise((r) => setTimeout(r, 35));
        return origProvision(params);
      });

      const [r1, r2] = await Promise.all([
        mgr1.jar.fetchImpl(`${baseUrl}/api/v1/bots/${applied.id}/approve`, {
          method: 'POST',
          headers: { 'X-TorchLink-Client': 'torchlink-web-standalone' },
        }),
        mgr2.jar.fetchImpl(`${baseUrl}/api/v1/bots/${applied.id}/approve`, {
          method: 'POST',
          headers: { 'X-TorchLink-Client': 'torchlink-web-standalone' },
        }),
      ]);

      const statuses = [r1.status, r2.status].sort((a, b) => a - b);
      expect(statuses).toEqual([200, 409]);
      const tokens = await store.listBotBindingTokens(scope, applied.id);
      expect(tokens).toHaveLength(1);
      // Winner's kernel account remains active (NOT revoked by loser's 409!)
      expect(memKernel.getBotKernelAccount(applied.id)?.appPasswordsActive).toBe(true);
      expect((await mgr1.adapter.listBots()).find((b) => b.id === applied.id)?.status).toBe('active');
    }

    // Part C: Stalwart returns fieldAlreadyExists AND GET /api/principal returns mismatched owner/email -> Fail-Closed 502!
    {
      const mockStalwart = http.createServer(async (req, res) => {
        const url = req.url ?? '/';
        if (url === '/api/principal' && req.method === 'POST') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'fieldAlreadyExists', item: 'emails' }));
          return;
        }
        if (url.startsWith('/api/principal/') && req.method === 'GET') {
          // Existing principal belongs to a DIFFERENT account/email!
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              data: {
                name: 'other-external-account',
                emails: ['other@bot.acme.example'],
              },
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
      rawHttpServers.push(mockStalwart);
      const { port } = mockStalwart.address() as { port: number };

      const realKernel = new StalwartKernelAdapter({
        baseUrl: `http://127.0.0.1:${port}`,
        serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
        adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
        trustedAuthservId: 'mx1.bot.acme.example',
      });

      const { baseUrl } = await startTestBff({ kernel: realKernel });
      const mgr = await createLoggedInAdapter(baseUrl, 'liming', 'Manager#2026');
      await expect(mgr.adapter.approveBotIdentity('b2')).rejects.toMatchObject({
        status: 502,
      });
      const b2After = (await mgr.adapter.listBots()).find((b) => b.id === 'b2')!;
      expect(b2After.status).toBe('pending_approval');
    }

    // Part D: P1-3 legacy POST /api/v1/bots lowercase normalization + P1-6 AIC & ACPs bindingState sync
    {
      const { baseUrl } = await startTestBff();
      const op = await createLoggedInAdapter(baseUrl, 'zhangwei', 'TorchLink#2026');

      // Uppercase duplicate of existing rfq-01@bot.acme.example -> 409!
      await expect(
        op.adapter.createBot({
          name: '大小写绕过尝试',
          role: '询价岗',
          mailbox: 'RFQ-01@BOT.ACME.EXAMPLE',
        }),
      ).rejects.toMatchObject({ status: 409 });

      // Valid uppercase mailbox is stored normalized lowercase
      const created = await op.adapter.createBot({
        name: '归一化测试 Bot',
        role: '询价岗',
        mailbox: 'Legacy-New-09@BOT.ACME.EXAMPLE',
      });
      expect(created.mailbox).toBe('legacy-new-09@bot.acme.example');

      // P1-6: ACPs valid sandbox sets bindingState='sandbox_only'; formal AIC sets bindingState='official_bound'
      const afterSandbox = await op.adapter.updateAcpsSandbox(
        created.id,
        'acps:acme.example:norm-bot-09',
      );
      expect(afterSandbox.nationalAicSlots?.bindingState).toBe('sandbox_only');

      const afterAic = await op.adapter.bindNationalAic(created.id, {
        aicCode: 'ARSP-2026-990011',
        arspIssuer: '国家权威注册机构 ARSP-01',
        arspCredentialRef: 'CERT-ARSP-2026-9901',
      });
      expect(afterAic.nationalAicSlots?.bindingState).toBe('official_bound');
      expect(afterAic.nationalAicSlots?.instanceCode).toBe('ARSP-2026-990011');
    }
  });
});
