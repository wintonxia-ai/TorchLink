// @vitest-environment node
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { createBffServer, signHostAssertionJwt } from '../src';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';

const TEST_HS256_SECRET = 'torchlink-v26-external-bot-id-secret-32chars!';

function makeScopeToken(params: {
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  sub?: string;
  roles?: Array<'operator' | 'manager' | 'ops_admin'>;
}) {
  const t = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: params.sub ?? 'usr_torchling_mgr',
      tenantId: params.tenantId,
      legalEntityId: params.legalEntityId,
      projectId: params.projectId,
      roles: params.roles ?? ['manager'],
      name: '林致远',
      orgName: '炬灵科技',
      iat: t,
      exp: t + 45,
      jti: `jti_v26_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

describe('TorchLink V2.6: Full-stack externalBotId Unique Mapping, Scoped Filtering & Single-Bot Resolution', () => {
  it('supports POST /api/v1/bots externalBotId persistence, trim/empty normalization, 409 same-scope conflict, cross-scope allowance, and Idempotency-Key synergy', async () => {
    const { app } = await createBffServer({
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = {
      tenantId: 'org_v26_alpha',
      legalEntityId: 'le_v26_alpha',
      projectId: 'space:sp_proc_01',
    };
    const scopeBProject = {
      tenantId: 'org_v26_alpha',
      legalEntityId: 'le_v26_alpha',
      projectId: 'space:sp_proc_02',
    };
    const scopeCTenant = {
      tenantId: 'org_v26_beta',
      legalEntityId: 'le_v26_beta',
      projectId: 'space:sp_proc_01',
    };

    // 1. Create Bot with externalBotId (with surrounding spaces -> trimmed) + Idempotency-Key
    const idemKey1 = 'outbox:bot_create:cuid_host_bot_01:v1';
    const createBody = {
      name: '炬灵宿主映射 Bot A',
      role: '询价专员',
      mailbox: 'v26-alpha-01@company.example',
      externalBotId: '  cuid_host_bot_01  ',
    };
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: {
        'x-torchlink-host-assertion': makeScopeToken(scopeA),
        'idempotency-key': idemKey1,
      },
      payload: createBody,
    });
    expect(createRes.statusCode).toBe(200);
    const botA = createRes.json();
    expect(botA.externalBotId).toBe('cuid_host_bot_01');
    expect(botA.status).toBe('pending_approval');

    // 2. Same Idempotency-Key + same body replays cached 200 without false-positive 409!
    const replayRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: {
        'x-torchlink-host-assertion': makeScopeToken(scopeA),
        'idempotency-key': idemKey1,
      },
      payload: {
        externalBotId: '  cuid_host_bot_01  ',
        mailbox: 'v26-alpha-01@company.example',
        role: '询价专员',
        name: '炬灵宿主映射 Bot A',
      },
    });
    expect(replayRes.statusCode).toBe(200);
    expect(replayRes.json().id).toBe(botA.id);
    expect(replayRes.json().externalBotId).toBe('cuid_host_bot_01');

    // 3. Different Idempotency-Key + same externalBotId in SAME triple scope -> strictly 409 Conflict!
    const dupSameScopeRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: {
        'x-torchlink-host-assertion': makeScopeToken(scopeA),
        'idempotency-key': 'outbox:bot_create:cuid_host_bot_01:v2_different_key',
      },
      payload: {
        name: '冲突 Bot',
        role: '询价专员',
        mailbox: 'v26-alpha-02@company.example',
        externalBotId: 'cuid_host_bot_01',
      },
    });
    expect(dupSameScopeRes.statusCode).toBe(409);

    // 4. Same externalBotId in DIFFERENT projectId or DIFFERENT tenantId -> ALLOWED (200)
    const crossProjectRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeBProject) },
      payload: {
        name: '跨空间同 CUID Bot',
        role: '履约专员',
        mailbox: 'v26-projb-01@company.example',
        externalBotId: 'cuid_host_bot_01',
      },
    });
    expect(crossProjectRes.statusCode).toBe(200);
    expect(crossProjectRes.json().externalBotId).toBe('cuid_host_bot_01');

    const crossTenantRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: {
        'x-torchlink-host-assertion': makeScopeToken({
          ...scopeCTenant,
          sub: 'usr_torchling_mgr_beta',
        }),
      },
      payload: {
        name: '跨租户同 CUID Bot',
        role: '商务助理',
        mailbox: 'v26-beta-01@company.example',
        externalBotId: 'cuid_host_bot_01',
      },
    });
    expect(crossTenantRes.statusCode).toBe(200);
    expect(crossTenantRes.json().externalBotId).toBe('cuid_host_bot_01');

    // 5. Empty/whitespace externalBotId treated as undefined (no conflict even when repeated), >128 chars rejected (400)
    const emptyExtRes1 = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: {
        name: '无宿主映射 Bot 1',
        role: '助理',
        mailbox: 'v26-empty-01@company.example',
        externalBotId: '   ',
      },
    });
    expect(emptyExtRes1.statusCode).toBe(200);
    expect(emptyExtRes1.json().externalBotId).toBeUndefined();

    const emptyExtRes2 = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: {
        name: '无宿主映射 Bot 2',
        role: '助理',
        mailbox: 'v26-empty-02@company.example',
        externalBotId: '',
      },
    });
    expect(emptyExtRes2.statusCode).toBe(200);
    expect(emptyExtRes2.json().externalBotId).toBeUndefined();

    const tooLongRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: {
        name: '超长 ID Bot',
        role: '助理',
        mailbox: 'v26-long-01@company.example',
        externalBotId: 'c'.repeat(129),
      },
    });
    expect(tooLongRes.statusCode).toBe(400);

    // 6. GET /api/v1/bots?externalBotId=... exact filter (hit, miss -> [], triple-isolated)
    const hitListRes = await app.inject({
      method: 'GET',
      url: '/api/v1/bots?externalBotId=cuid_host_bot_01',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(hitListRes.statusCode).toBe(200);
    expect(hitListRes.json()).toHaveLength(1);
    expect(hitListRes.json()[0].id).toBe(botA.id);
    expect(hitListRes.json()[0].externalBotId).toBe('cuid_host_bot_01');

    const missListRes = await app.inject({
      method: 'GET',
      url: '/api/v1/bots?externalBotId=cuid_nonexistent_999',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(missListRes.statusCode).toBe(200);
    expect(missListRes.json()).toEqual([]);

    const allInScopeARes = await app.inject({
      method: 'GET',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(allInScopeARes.statusCode).toBe(200);
    expect(allInScopeARes.json()).toHaveLength(3);

    await app.close();
  });

  it('resolves single-Bot routes (GET /:id, approve, certificate/issue, certificate/handshake, card, stop-and-handover) by externalBotId within strict triple scope', async () => {
    const { app } = await createBffServer({
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = {
      tenantId: 'org_v26_routes',
      legalEntityId: 'le_v26_routes',
      projectId: 'space:sp_routes_01',
    };
    const otherScope = {
      tenantId: 'org_v26_routes',
      legalEntityId: 'le_v26_routes',
      projectId: 'space:sp_routes_other',
    };

    const hostBotId = 'cuid_lifecycle_bot_01';
    const created = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/bots',
        headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
        payload: {
          name: '全生命周期宿主映射 Bot',
          role: '供应链寻源',
          mailbox: 'v26-lifecycle-01@company.example',
          externalBotId: hostBotId,
        },
      })
    ).json();

    // 1. GET /api/v1/bots/:externalBotId hits in scopeA, 404 in otherScope
    const getByExtRes = await app.inject({
      method: 'GET',
      url: `/api/v1/bots/${hostBotId}`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(getByExtRes.statusCode).toBe(200);
    expect(getByExtRes.json().id).toBe(created.id);
    expect(getByExtRes.json().externalBotId).toBe(hostBotId);

    const getCrossScopeRes = await app.inject({
      method: 'GET',
      url: `/api/v1/bots/${hostBotId}`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(otherScope) },
    });
    expect(getCrossScopeRes.statusCode).toBe(404);

    // 2. POST /api/v1/bots/:externalBotId/approve activates Bot & returns externalBotId
    const approveRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${hostBotId}/approve`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(approveRes.statusCode).toBe(200);
    const approveBody = approveRes.json();
    expect(approveBody.bot.id).toBe(created.id);
    expect(approveBody.bot.externalBotId).toBe(hostBotId);
    expect(approveBody.bot.status).toBe('active');

    // 3. POST /api/v1/bots/:externalBotId/certificate/issue & /certificate/handshake
    const certRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${hostBotId}/certificate/issue`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(certRes.statusCode).toBe(200);
    expect(certRes.json().botId).toBe(created.id);
    expect(certRes.json().status).toBe('active');

    const handshakeRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${hostBotId}/certificate/handshake`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: { challenge: 'torchling-v26-handshake-nonce-0001' },
    });
    expect(handshakeRes.statusCode).toBe(200);
    expect(handshakeRes.json().verified).toBe(true);
    expect(handshakeRes.json().botId).toBe(created.id);

    // 4. GET & PATCH /api/v1/bots/:externalBotId/card
    const cardGetRes = await app.inject({
      method: 'GET',
      url: `/api/v1/bots/${hostBotId}/card`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
    });
    expect(cardGetRes.statusCode).toBe(200);
    expect(cardGetRes.json().botId).toBe(created.id);
    expect(cardGetRes.json().mailbox).toBe('v26-lifecycle-01@company.example');

    const cardPatchRes = await app.inject({
      method: 'PATCH',
      url: `/api/v1/bots/${hostBotId}/card`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: {
        displayName: '供应链寻源小助手 V2.6',
        roleTitle: '采购询价专员',
        boundarySummary: '仅限一般商务询价，严禁签约',
        verifyPhone: '021-0000-0000',
        signatureText: 'V2.6 经由 externalBotId 更新的对外签名档',
        autoAppendSignature: true,
      },
    });
    expect(cardPatchRes.statusCode).toBe(200);
    expect(cardPatchRes.json().businessCard.displayName).toBe('供应链寻源小助手 V2.6');

    // 5. POST /api/v1/bots/:externalBotId/stop-and-handover stops Bot & revokes certificate
    const stopRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${hostBotId}/stop-and-handover`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: { successorType: 'human', successorName: '王总监', reason: '阶段交接' },
    });
    expect(stopRes.statusCode).toBe(200);
    expect(stopRes.json().botId).toBe(created.id);

    // Post-stop handshake MUST fail with 409
    const postStopHandshake = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${hostBotId}/certificate/handshake`,
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scopeA) },
      payload: { challenge: 'torchling-v26-handshake-nonce-0002' },
    });
    expect(postStopHandshake.statusCode).toBe(409);

    await app.close();
  });

  it('converts PostgreSQL 23505 unique constraint violation on uq_bot_identities_external_bot_id to HTTP 409 (never 500)', async () => {
    const store = new InMemoryTransactionalStore();
    const originalSaveBot = store.saveBot.bind(store);
    store.saveBot = async () => {
      const pgUniqueError = Object.assign(new Error('duplicate key value violates unique constraint'), {
        code: '23505',
        constraint: 'uq_bot_identities_external_bot_id',
      });
      throw pgUniqueError;
    };

    const { app } = await createBffServer({
      store,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = {
      tenantId: 'org_pg23505',
      legalEntityId: 'le_pg23505',
      projectId: 'space:sp_pg23505',
    };

    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeScopeToken(scope) },
      payload: {
        name: '并发撞锁 Bot',
        role: '询价',
        mailbox: 'pg23505-race@company.example',
        externalBotId: 'cuid_race_01',
      },
    });
    expect(res.statusCode).toBe(409);
    expect(res.json().message).toContain('cuid_race_01');

    // Restore to avoid dangling state
    store.saveBot = originalSaveBot;
    await app.close();
  });

  it('supports HttpDataAdapter applyBotIdentity + listBotIdentities({ externalBotId }) end-to-end against live BFF', async () => {
    const { app } = await createBffServer({
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });
    const scope = {
      tenantId: 'org_http_v26',
      legalEntityId: 'le_http_v26',
      projectId: 'space:sp_http_v26',
    };
    const requestedUrls: string[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      requestedUrls.push(url);
      const parsedUrl = new URL(url, 'http://localhost');
      const headers: Record<string, string> = {
        'x-torchlink-host-assertion': makeScopeToken(scope),
      };
      if (init?.headers) {
        for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
          headers[k] = v;
        }
      }
      const res = await app.inject({
        method: (init?.method ?? 'GET') as 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
        url: `${parsedUrl.pathname}${parsedUrl.search}`,
        headers,
        payload: typeof init?.body === 'string' ? init.body : undefined,
      });
      return new Response(res.body, {
        status: res.statusCode,
        headers: res.headers as Record<string, string>,
      });
    };

    const httpAdapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl });
    const httpApplied = await httpAdapter.applyBotIdentity({
      name: 'HTTP 宿主映射 Bot',
      role: '询价专员',
      mailboxPrefix: 'http-ext-01',
      allowed: ['询价跟进'],
      forbidden: ['禁止下单'],
      externalBotId: 'cuid_http_bot_01',
    });
    expect(httpApplied.externalBotId).toBe('cuid_http_bot_01');

    const httpMatched = await httpAdapter.listBotIdentities({ externalBotId: 'cuid_http_bot_01' });
    expect(httpMatched).toHaveLength(1);
    expect(httpMatched[0].id).toBe(httpApplied.id);
    expect(requestedUrls.some((u) => u.endsWith('/api/v1/bots?externalBotId=cuid_http_bot_01'))).toBe(true);

    const httpAll = await httpAdapter.listBotIdentities();
    expect(httpAll).toHaveLength(1);
    expect(requestedUrls.some((u) => u.endsWith('/api/v1/bots'))).toBe(true);

    await app.close();
  });
});
