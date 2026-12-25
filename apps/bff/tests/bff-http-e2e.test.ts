// @vitest-environment node
import crypto from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  isPrivateFreeBusyBlock,
  PrivateFreeBusyBlockSchema,
  TorchLinkHttpError,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  createBffServer,
  decryptOfflineSectionWithPrivateKey,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  verifyOfflineHandoverBundleSignature,
  type BffServerContext,
  type SecurityOptions,
  type SignedOfflineHandoverBundle,
} from '../src/index';

/**
 * Minimal real-HTTP CookieJar wrapper around Node global fetch so @torchlink/http-adapter
 * carries HttpOnly cookies identically to a real browser session.
 * Note: This suite validates real Fastify HTTP + HttpDataAdapter against in-memory
 * transactional store & protocol emulator (live Stalwart container & PG16 runtime probes
 * are executed separately once external infra is provisioned).
 */
class HttpCookieJarClient {
  private cookies = new Map<string, string>();
  public lastSetCookieHeaders: string[] = [];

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
    if (setCookies.length > 0) {
      this.lastSetCookieHeaders = setCookies;
      for (const raw of setCookies) {
        const firstPair = raw.split(';')[0] ?? '';
        const eqIdx = firstPair.indexOf('=');
        if (eqIdx > 0) {
          const name = firstPair.slice(0, eqIdx).trim();
          const val = firstPair.slice(eqIdx + 1).trim();
          if (val === '') {
            this.cookies.delete(name);
          } else {
            this.cookies.set(name, val);
          }
        }
      }
    }
    return res;
  };
}

async function loginWithJar(
  baseUrl: string,
  jar: HttpCookieJarClient,
  username: string,
  password: string,
): Promise<{ csrfToken: string; rawBody: Record<string, unknown> }> {
  const res = await jar.fetchImpl(`${baseUrl}/api/v1/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-TorchLink-Client': 'web-v2.0',
    },
    body: JSON.stringify({ username, password }),
  });
  expect(res.status).toBe(200);
  const rawBody = (await res.json()) as Record<string, unknown>;
  return { csrfToken: String(rawBody.csrfToken ?? ''), rawBody };
}

describe('TorchLink BFF Real-HTTP E2E Integration (@torchlink/http-adapter -> Fastify BFF)', () => {
  const activeServers: BffServerContext[] = [];

  async function startTestBff(options?: {
    store?: InMemoryTransactionalStore;
    kernel?: InMemoryStalwartAdapter;
    security?: SecurityOptions;
  }): Promise<{
    ctx: BffServerContext;
    baseUrl: string;
    store: InMemoryTransactionalStore;
    kernel: InMemoryStalwartAdapter;
  }> {
    const store = options?.store ?? new InMemoryTransactionalStore();
    const kernel = options?.kernel ?? new InMemoryStalwartAdapter();
    const ctx = await createBffServer({
      store,
      kernel,
      security:
        options?.security ?? {
          botGatewaySharedSecret: 'test-bot-gw-secret-32-chars-minimum',
        },
    });
    activeServers.push(ctx);
    const address = await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    return { ctx, baseUrl: address, store, kernel };
  }

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      if (srv) {
        await srv.app.close();
      }
    }
  });

  it('enforces strict CORS allowlist, auth CSRF/Origin checks, minimal unauth /health, manager-only bot approval, and ops_admin zero-read redaction', async () => {
    const { baseUrl } = await startTestBff({
      security: {
        allowedOrigins: ['http://localhost:5173'],
        botGatewaySharedSecret: 'test-bot-gw-secret-32-chars-minimum',
      },
    });

    // 1. Strict CORS preflight & response check: disallowed Origin gets 403 and ZERO CORS headers
    const evilPreflight = await fetch(`${baseUrl}/api/v1/session/me`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil-attacker.invalid' },
    });
    expect(evilPreflight.status).toBe(403);
    expect(evilPreflight.headers.get('access-control-allow-origin')).toBeNull();
    expect(evilPreflight.headers.get('access-control-allow-credentials')).toBeNull();

    const okPreflight = await fetch(`${baseUrl}/api/v1/session/me`, {
      method: 'OPTIONS',
      headers: { Origin: 'http://localhost:5173' },
    });
    expect(okPreflight.status).toBe(204);
    expect(okPreflight.headers.get('access-control-allow-origin')).toBe('http://localhost:5173');
    expect(okPreflight.headers.get('access-control-allow-credentials')).toBe('true');

    // 2. Unauthenticated /api/v1/health exposes ONLY minimal { status: 'ok' } (zero internal topology/URLs)
    const unauthHealthRes = await fetch(`${baseUrl}/api/v1/health`);
    expect(unauthHealthRes.status).toBe(200);
    const unauthHealth = (await unauthHealthRes.json()) as Record<string, unknown>;
    expect(unauthHealth).toEqual({ status: 'ok' });
    expect(JSON.stringify(unauthHealth)).not.toContain('adminConsoleUrl');
    expect(JSON.stringify(unauthHealth)).not.toContain('trustedAuthservId');
    expect(JSON.stringify(unauthHealth)).not.toContain('directoryWatermarks');

    // Unauthenticated /api/v1/health/control-plane -> 401
    const unauthCpRes = await fetch(`${baseUrl}/api/v1/health/control-plane`);
    expect(unauthCpRes.status).toBe(401);

    // 3. /api/v1/auth/login enforces allowlisted Origin & client/CSRF header
    const evilOriginLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil-attacker.invalid',
        'Content-Type': 'application/json',
        'X-TorchLink-Client': 'web-v2.0',
      },
      body: JSON.stringify({ username: 'zhangwei', password: 'TorchLink#2026' }),
    });
    expect(evilOriginLogin.status).toBe(403);
    expect(evilOriginLogin.headers.get('access-control-allow-origin')).toBeNull();

    const missingHeaderLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'zhangwei', password: 'TorchLink#2026' }),
    });
    expect(missingHeaderLogin.status).toBe(403);

    // 4. Operator login works, HttpOnly + SameSite=Lax cookie issued, OIDC fields reserved
    const opJar = new HttpCookieJarClient();
    const loginRes = await loginWithJar(baseUrl, opJar, 'zhangwei', 'TorchLink#2026');
    expect(
      opJar.lastSetCookieHeaders.some((h) => /HttpOnly/i.test(h) && /SameSite=Lax/i.test(h)),
    ).toBe(true);
    expect(loginRes.rawBody.oidcReadyProfile).toEqual({
      corp_email: 'zhangwei@acme.example',
      emp_no: 'YS-1042',
      oidc_subject: null,
    });
    const opAdapter = new HttpDataAdapter({ baseUrl: `${baseUrl}/api/v1`, fetchImpl: opJar.fetchImpl });

    // 5. Operator CANNOT approve a pending Bot (403); Manager CAN approve (200)
    await expect(opAdapter.approveBot('b2')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    const mgrJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, mgrJar, 'liming', 'Manager#2026');
    const mgrAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: mgrJar.fetchImpl,
    });
    const approvedB2 = await mgrAdapter.approveBot('b2');
    expect(approvedB2.status).toBe('active');

    // Stop b1 (which has pending thread m1 with quote subject) so handover carries pendingReplies
    const hoB1 = await opAdapter.stopAndHandoverBot('b1', {
      successorType: 'human',
      successorName: '张伟',
      reason: '审计脱敏测试',
    });
    expect(hoB1.pendingReplies.some((s) => s.includes('500kW 储能变流器'))).toBe(true);

    // 6. ops_admin: hard 403 on list/search/detail/drafts/calendar/contacts/handover download,
    //    AND GET /api/v1/bots strictly redacts handover business subjects/vendor names!
    const opsJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, opsJar, 'opsadmin', 'OpsAdmin#2026');
    const opsAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: opsJar.fetchImpl,
    });

    await expect(opsAdapter.listMailThreads()).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof TorchLinkHttpError && err.code === '403_FORBIDDEN' && err.status === 403,
    );
    await expect(opsAdapter.listMailThreads({ search: '报价' })).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.getMailThread('m1')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.listDrafts()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.getCalendarWeek()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.listContacts()).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });

    const opsPkgDownload = await opsJar.fetchImpl(
      `${baseUrl}${hoB1.packageMetadata.encryptedPackageDownloadUrl}`,
    );
    expect(opsPkgDownload.status).toBe(403);

    const opsBots = await opsAdapter.listBots();
    const opsB1 = opsBots.find((b) => b.id === 'b1')!;
    const serializedOpsB1 = JSON.stringify(opsB1.handover);
    expect(serializedOpsB1).toContain('已脱敏');
    expect(serializedOpsB1).not.toContain('恒星电气');
    expect(serializedOpsB1).not.toContain('500kW 储能变流器');
    expect(serializedOpsB1).not.toContain('sales@starlight.example');

    // Logout enforces Origin/header check
    const evilLogout = await opsJar.fetchImpl(`${baseUrl}/api/v1/auth/logout`, {
      method: 'POST',
      headers: { Origin: 'https://evil-attacker.invalid', 'X-TorchLink-Client': 'web-v2.0' },
    });
    expect(evilLogout.status).toBe(403);
    const okLogout = await opsJar.fetchImpl(`${baseUrl}/api/v1/auth/logout`, {
      method: 'POST',
      headers: { 'X-TorchLink-Client': 'web-v2.0' },
    });
    expect(okLogout.status).toBe(200);
  });

  it('blocks cross-tenant and cross-project IDOR across threads, approvals, outbox, reconcile, bots, and handover packages', async () => {
    const { baseUrl, kernel } = await startTestBff();

    // Project A operator (zhangwei: tnt_demo_acme / le_demo_hq / RFQ-2026-041)
    const projAJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, projAJar, 'zhangwei', 'TorchLink#2026');
    const projAAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: projAJar.fetchImpl,
    });

    // Freeze an approval & create an in_flight_unknown outbox action + handover package in Project A
    const preSend = await projAAdapter.preSendCheck({
      senderMode: 'human',
      recipients: ['sales@starlight.example', 'quote@beichen.example'],
      subject: '项目 A 机密询价',
      body: '请提供项目 A 报价。',
      attachments: [],
    });
    const freezeForIdor = preSend.isolatedPreviews[0].approvalFreeze!;
    const freezeForUnknown = preSend.isolatedPreviews[1].approvalFreeze!;

    kernel.simulateNextSubmissionDisconnect(true, false);
    const unknownOutbox = await projAAdapter.sendMailAction(freezeForUnknown.actionId, {
      approval_id: freezeForUnknown.approvalId,
      expected_binding_digest: freezeForUnknown.bindingDigest,
      idempotency_key: 'idem_proj_a_unknown',
    });
    expect(unknownOutbox.actions[0].state).toBe('in_flight_unknown');

    const projAHandover = await projAAdapter.stopAndHandoverBot('b1', {
      successorType: 'none',
      reason: 'IDOR 测试交接包',
    });

    // Login as Project B user (SAME tenant & legal entity, DIFFERENT project RFQ-2026-099)
    const projBJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, projBJar, 'wangfang', 'ProjectB#2026');
    const projBAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: projBJar.fetchImpl,
    });

    // Login as Other Tenant user (DIFFERENT tenant tnt_other_corp)
    const otherTenantJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, otherTenantJar, 'alice_other', 'OtherTenant#2026');
    const otherTenantAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: otherTenantJar.fetchImpl,
    });

    for (const [label, attackerAdapter, attackerJar] of [
      ['cross-project', projBAdapter, projBJar],
      ['cross-tenant', otherTenantAdapter, otherTenantJar],
    ] as const) {
      // Cannot list or read Project A threads, contacts, or bots
      expect(await attackerAdapter.listMailThreads(), `${label} threads`).toHaveLength(0);
      expect(await attackerAdapter.getMailThread('m1'), `${label} thread detail`).toBeNull();
      expect(await attackerAdapter.listContacts(), `${label} contacts`).toHaveLength(0);
      expect(await attackerAdapter.listBots(), `${label} bots`).toHaveLength(0);

      // Cannot consume Project A frozen approval (403)
      await expect(
        attackerAdapter.sendMailAction(freezeForIdor.actionId, {
          approval_id: freezeForIdor.approvalId,
          expected_binding_digest: freezeForIdor.bindingDigest,
          idempotency_key: `idem_idor_${label}`,
        }),
        `${label} approval send`,
      ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });

      // Cannot reconcile Project A outbox action (404)
      await expect(
        attackerAdapter.manualReconcileMailAction(freezeForUnknown.actionId, {
          finding: 'confirmed_not_sent',
          checkedBy: 'attacker',
          note: 'idor',
        }),
        `${label} reconcile`,
      ).rejects.toMatchObject({ status: 404 });

      // Cannot download Project A .tlpkg handover package (404)
      const dlRes = await attackerJar.fetchImpl(
        `${baseUrl}${projAHandover.packageMetadata.encryptedPackageDownloadUrl}`,
      );
      expect(dlRes.status, `${label} handover download`).toBe(404);
    }
  });

  it('enforces fail-closed Bot gateway secret, per-Bot fencing_epoch isolation, RSA-OAEP wrapped .tlpkg, and fixed Ed25519 offline verification', async () => {
    // 1. Fail-closed Bot gateway when botGatewaySharedSecret is NOT configured -> 503
    const noSecretBff = await startTestBff({ security: {} });
    const failClosedRes = await fetch(
      `${noSecretBff.baseUrl}/api/v1/internal/bot-gateway/execute`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-bot-gateway-token': 'tl-internal-bot-gateway-dev-secret',
        },
        body: JSON.stringify({ botId: 'b1', fencingEpoch: 12, action: 'read_sync_health' }),
      },
    );
    expect(failClosedRes.status).toBe(503);

    // 2. Generate external offline custodian RSA keypairs + fixed Ed25519 signing keypair
    //    (ONLY public RSA keys are passed to BFF; private RSA keys stay strictly offline!)
    const opsRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const sensitiveRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const signingEd = crypto.generateKeyPairSync('ed25519');
    const opsPubPem = opsRsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const opsPrivPem = opsRsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const sensitivePubPem = sensitiveRsa.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const sensitivePrivPem = sensitiveRsa.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString();
    const signingPubPem = signingEd.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const signingPrivPem = signingEd.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString();

    const { baseUrl, kernel } = await startTestBff({
      security: {
        botGatewaySharedSecret: 'prod-grade-shared-secret-value-9988',
        handoverOpsPublicKeyPem: opsPubPem,
        handoverSensitivePublicKeyPem: sensitivePubPem,
        handoverSigningPrivateKeyPem: signingPrivPem,
        handoverSigningPublicKeyPem: signingPubPem,
      },
    });

    const mgrJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, mgrJar, 'liming', 'Manager#2026');
    const mgrAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: mgrJar.fetchImpl,
    });

    // Activate Bot B (`b2`) alongside Bot A (`b1`) in the SAME legal entity & project
    const botB = await mgrAdapter.approveBot('b2');
    expect(botB.status).toBe('active');

    // Freeze approvals for Bot A (`b1`), Bot B (`b2`), AND Human (`liming`) BEFORE stopping Bot A
    const preBotA = await mgrAdapter.preSendCheck({
      senderMode: 'bot',
      botId: 'b1',
      recipients: ['sales@starlight.example'],
      subject: 'Bot A 询价',
      body: '请提供型式试验报告。',
      attachments: [],
    });
    const preBotB = await mgrAdapter.preSendCheck({
      senderMode: 'bot',
      botId: 'b2',
      recipients: ['sales@starlight.example'],
      subject: 'Bot B 会期确认',
      body: '请确认周四上午会议时段。',
      attachments: [],
    });
    const preHuman = await mgrAdapter.preSendCheck({
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: '人工商务沟通',
      body: '人工发送测试正文。',
      attachments: [],
    });

    const freezeA = preBotA.isolatedPreviews[0].approvalFreeze!;
    const freezeB = preBotB.isolatedPreviews[0].approvalFreeze!;
    const freezeHuman = preHuman.isolatedPreviews[0].approvalFreeze!;

    // Stop ONLY Bot A (with active_session simulated as unconfirmed/unknown on kernel)
    kernel.setUnconfirmedRevocationChannels(['active_session']);
    const handoverA = await mgrAdapter.stopAndHandoverBot('b1', {
      successorType: 'human',
      successorName: '张伟',
      reason: '独立停用 Bot A 验证 Per-Bot fencing_epoch',
    });
    expect(
      handoverA.revocations.find((r) => r.channelType === 'active_session')?.state,
    ).toBe('pending_verification');

    // Bot A's gateway call and frozen send are IMMEDIATELY blocked
    const gwBotABlocked = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-bot-gateway-token': 'prod-grade-shared-secret-value-9988',
      },
      body: JSON.stringify({
        botId: 'b1',
        fencingEpoch: freezeA.fencingEpoch,
        action: 'read_sync_health',
      }),
    });
    expect(gwBotABlocked.status).toBe(403);

    const sendBotABlocked = await mgrAdapter.sendMailAction(freezeA.actionId, {
      approval_id: freezeA.approvalId,
      expected_binding_digest: freezeA.bindingDigest,
      idempotency_key: 'idem_bot_a_blocked',
      fencing_epoch: freezeA.fencingEpoch,
    });
    expect(sendBotABlocked.blocked).toBe(true);

    // Per-Bot fencing_epoch isolation: Bot B's gateway, Bot B's frozen send, AND Human's frozen send ALL SUCCEED!
    const gwBotBOk = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-bot-gateway-token': 'prod-grade-shared-secret-value-9988',
      },
      body: JSON.stringify({
        botId: 'b2',
        fencingEpoch: freezeB.fencingEpoch,
        action: 'read_sync_health',
      }),
    });
    expect(gwBotBOk.status).toBe(200);
    expect(((await gwBotBOk.json()) as { directCredentialsExposed: boolean }).directCredentialsExposed).toBe(false);

    const sendBotBOk = await mgrAdapter.sendMailAction(freezeB.actionId, {
      approval_id: freezeB.approvalId,
      expected_binding_digest: freezeB.bindingDigest,
      idempotency_key: 'idem_bot_b_unaffected',
      fencing_epoch: freezeB.fencingEpoch,
    });
    expect(sendBotBOk.blocked).toBe(false);
    expect(sendBotBOk.actions[0].state).toBe('accepted_by_provider');

    const sendHumanOk = await mgrAdapter.sendMailAction(freezeHuman.actionId, {
      approval_id: freezeHuman.approvalId,
      expected_binding_digest: freezeHuman.bindingDigest,
      idempotency_key: 'idem_human_unaffected',
      fencing_epoch: freezeHuman.fencingEpoch,
    });
    expect(sendHumanOk.blocked).toBe(false);
    expect(sendHumanOk.actions[0].state).toBe('accepted_by_provider');

    // 3. Download .tlpkg & verify RSA-OAEP wrapped DEKs + fixed Ed25519 signature + offline decryption (ZERO private keys online)
    const pkgRes = await mgrJar.fetchImpl(
      `${baseUrl}${handoverA.packageMetadata.encryptedPackageDownloadUrl}`,
    );
    expect(pkgRes.status).toBe(200);
    const bundle = (await pkgRes.json()) as SignedOfflineHandoverBundle;
    expect(bundle.quorumDescriptor.onlinePrivateKeyStored).toBe(false);
    expect(bundle.opsCipher.keyWrapAlgorithm).toBe('RSA-OAEP-SHA256');
    expect(bundle.opsCipher.wrappedKeyBase64.length).toBeGreaterThan(64);
    expect(bundle.sensitiveCipher.wrappedKeyBase64.length).toBeGreaterThan(64);
    expect(JSON.stringify(bundle)).not.toContain('BEGIN PRIVATE KEY');

    // Offline Ed25519 verification against pinned public key passes, and rejects tampered metadata
    expect(verifyOfflineHandoverBundleSignature(bundle, signingPubPem)).toBe(true);
    const tamperedBundle: SignedOfflineHandoverBundle = structuredClone(bundle);
    tamperedBundle.metadata.mailbox = 'attacker@evil.invalid';
    expect(verifyOfflineHandoverBundleSignature(tamperedBundle, signingPubPem)).toBe(false);

    // Offline RSA-OAEP unwrap + AES-256-GCM decrypt succeeds ONLY with offline custodian private keys
    const decryptedOps = decryptOfflineSectionWithPrivateKey(bundle.opsCipher, opsPrivPem);
    expect(decryptedOps.botId).toBe('b1');
    const decryptedSensitive = decryptOfflineSectionWithPrivateKey(
      bundle.sensitiveCipher,
      sensitivePrivPem,
    );
    expect(decryptedSensitive.reason).toBe('独立停用 Bot A 验证 Per-Bot fencing_epoch');
  });

  it('completes mail/draft/CAS/in_flight_unknown/calendar/private-revoke/contacts/cross-entity-migration and BFF-downtime recovery flows', async () => {
    const sharedStore = new InMemoryTransactionalStore();
    const sharedKernel = new InMemoryStalwartAdapter({
      trustedAuthservId: 'mx1.bot.acme.example',
    });

    const bff1 = await startTestBff({ store: sharedStore, kernel: sharedKernel });
    const jar1 = new HttpCookieJarClient();
    await loginWithJar(bff1.baseUrl, jar1, 'zhangwei', 'TorchLink#2026');
    const adapter1 = new HttpDataAdapter({
      baseUrl: `${bff1.baseUrl}/api/v1`,
      fetchImpl: jar1.fetchImpl,
    });

    // Three-field draft overrides + CAS + in_flight_unknown 0 retries + manual reconcile
    const draft = await adapter1.saveDraft({
      id: 'draft_e2e_2',
      mode: 'new',
      senderMode: 'human',
      to: 'sales@starlight.example',
      subject: 'PCS 询价',
      body: '请提供不含税报价。',
      attachments: [],
      perVendorOverrides: {
        'sales@starlight.example': {
          subject: 'PCS 询价',
          body: '恒星专属正文',
          attachments: [],
          customized: true,
          subjectCustomized: false,
          bodyCustomized: true,
          attachmentsCustomized: false,
          systemChecked: true,
          humanConfirmed: true,
          needsRecheck: false,
        },
      },
    });
    expect(draft.perVendorOverrides?.['sales@starlight.example']?.bodyCustomized).toBe(true);

    const pre = await adapter1.preSendCheck({
      draftId: 'draft_e2e_2',
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: 'PCS 询价',
      body: '请提供不含税报价。',
      attachments: [],
    });
    const freeze = pre.isolatedPreviews[0].approvalFreeze!;

    // Plaintext override rejected (400)
    const badRaw = await jar1.fetchImpl(
      `${bff1.baseUrl}/api/v1/mail/actions/${encodeURIComponent(freeze.actionId)}/send`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
        body: JSON.stringify({
          approval_id: freeze.approvalId,
          expected_binding_digest: freeze.bindingDigest,
          idempotency_key: 'idem_bad_raw',
          body: '非法明文篡改',
        }),
      },
    );
    expect(badRaw.status).toBe(400);

    // in_flight_unknown -> 0 auto-retries -> manual reconcile confirmed_not_sent permanently voids token
    sharedKernel.simulateNextSubmissionDisconnect(true, false);
    const beforeAttempts = sharedKernel.getSubmissionAttemptCount();
    const unknownSend = await adapter1.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_unknown_single',
    });
    expect(unknownSend.actions[0].state).toBe('in_flight_unknown');
    expect(sharedKernel.getSubmissionAttemptCount()).toBe(beforeAttempts + 1);

    const reconciled = await adapter1.manualReconcileMailAction(freeze.actionId, {
      finding: 'confirmed_not_sent',
      checkedBy: '张伟',
      note: 'Sent 目录无记录且经外置核验确认未发',
    });
    expect(reconciled.oldApprovalTokenVoided).toBe(true);
    const replayVoided = await adapter1.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_replay_voided',
    });
    expect(replayVoided.blocked).toBe(true);

    // Calendar private stripping + dynamic week_start candidate windows + revoke -> unknown
    const week = await adapter1.getCalendarWeek('2026-12-21');
    const privBlocks = week.events.filter(isPrivateFreeBusyBlock);
    expect(privBlocks.length).toBe(2);
    expect(() => PrivateFreeBusyBlockSchema.parse(privBlocks[0])).not.toThrow();
    expect(JSON.stringify(week)).not.toContain('医院');

    const dynamicPreview = await adapter1.getExternalAvailabilityPreview({
      contactId: 'c_starlight',
      weekStart: '2027-01-04',
    });
    expect(dynamicPreview.slots[0].date).toBe('2027-01-06');

    const revokedCal = await adapter1.setPrivateCalendarAuth('revoked');
    expect(revokedCal.events.filter(isPrivateFreeBusyBlock)).toHaveLength(0);
    const previewAfterRevoke = await adapter1.getExternalAvailabilityPreview({
      contactId: 'c_starlight',
    });
    expect(previewAfterRevoke.slots.some((s) => s.availability === 'unknown')).toBe(true);
    expect(previewAfterRevoke.slots.some((s) => s.availability === 'available')).toBe(false);

    // Cross-legal-entity migration forces brand-new internal_agent_id + brand-new mailbox
    const migRes = await jar1.fetchImpl(`${bff1.baseUrl}/api/v1/bots/b1/migrate-legal-entity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
      body: JSON.stringify({
        targetLegalEntityId: 'le_demo_branch',
        targetOrgName: '示例企业北京子公司',
        targetSubdomain: 'bot.branch.acme.example',
        newBotName: '示例企业北京采购岗｜询价助手',
      }),
    });
    expect(migRes.status).toBe(200);
    const migBody = (await migRes.json()) as {
      enforcedNewIdentity: boolean;
      enforcedNewMailbox: boolean;
    };
    expect(migBody.enforcedNewIdentity).toBe(true);
    expect(migBody.enforcedNewMailbox).toBe(true);

    // BFF downtime decoupling: shut down BFF #1, deliver inbound mail directly to Stalwart kernel, restart BFF #2
    await adapter1.takeoverMailThread('m1', '停机前接管');
    await bff1.ctx.app.close();
    activeServers.pop();

    sharedKernel.receiveInboundExternalEmail({
      id: 'kmsg_down_02',
      rfc822MessageId: '<supplier-down-02@starlight.example>',
      fromName: '恒星电气 · 销售部',
      fromEmail: 'sales@starlight.example',
      toEmail: 'procurement@bot.acme.example',
      subject: 'BFF 停机期间入站来信',
      bodyText: '主控停机期间仍成功落盘。',
      sentAtIso: '2026-12-17T10:25:00.000Z',
      attachments: [],
      rawHeaders: [
        {
          name: 'Authentication-Results',
          value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
        },
        {
          name: 'Authentication-Results',
          value: 'forged.invalid; spf=pass; dkim=pass; dmarc=pass',
        },
      ],
    });

    const bff2 = await startTestBff({ store: sharedStore, kernel: sharedKernel });
    const jar2 = new HttpCookieJarClient();
    await loginWithJar(bff2.baseUrl, jar2, 'zhangwei', 'TorchLink#2026');
    const adapter2 = new HttpDataAdapter({
      baseUrl: `${bff2.baseUrl}/api/v1`,
      fetchImpl: jar2.fetchImpl,
    });
    const threadsAfter = await adapter2.listMailThreads();
    expect(threadsAfter.some((t) => t.subject === 'BFF 停机期间入站来信')).toBe(true);
    expect((await adapter2.getMailThread('m1'))?.humanTakenOver).toBe(true);
  });

  it('covers all 9 red-team negative & isolation assertions (local HTTP + in-memory store/emulator; not live infra)', async () => {
    const opsRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const sensitiveRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const signingEd = crypto.generateKeyPairSync('ed25519');
    const opsPubPem = opsRsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const opsPrivPem = opsRsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const sensitivePubPem = sensitiveRsa.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const sensitivePrivPem = sensitiveRsa.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString();
    const signingPubPem = signingEd.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const signingPrivPem = signingEd.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString();

    const { baseUrl, store, kernel } = await startTestBff({
      security: {
        botGatewaySharedSecret: 'redteam-closing-secret-32-chars-ok',
        handoverOpsPublicKeyPem: opsPubPem,
        handoverSensitivePublicKeyPem: sensitivePubPem,
        handoverSigningPrivateKeyPem: signingPrivPem,
        handoverSigningPublicKeyPem: signingPubPem,
      },
    });

    const opJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, opJar, 'zhangwei', 'TorchLink#2026');
    const opAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: opJar.fetchImpl,
    });

    const opsJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, opsJar, 'opsadmin', 'OpsAdmin#2026');
    const opsAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: opsJar.fetchImpl,
    });

    // Save a draft in Shanghai entity first so cross-entity isolation can verify drafts are hidden too
    await opAdapter.saveDraft({
      id: 'draft_shanghai_only',
      mode: 'new',
      senderMode: 'human',
      to: 'sales@starlight.example',
      subject: '上海法人专属底价草稿',
      body: '仅上海法人可见。',
      attachments: [],
    });

    // 1. ops_admin 403 across ALL write endpoints (mail/drafts/calendar/contacts/bots)
    await expect(
      opsAdapter.saveDraft({
        id: 'd_ops_1',
        mode: 'new',
        senderMode: 'human',
        to: 'sales@starlight.example',
        subject: 'ops',
        body: 'ops',
        attachments: [],
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(opsAdapter.deleteDraft('draft_shanghai_only')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.updateMailThreads(['m1'], { unread: false })).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(opsAdapter.takeoverMailThread('m1')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(
      opsAdapter.preSendCheck({
        senderMode: 'human',
        recipients: ['sales@starlight.example'],
        subject: 'x',
        body: 'y',
        attachments: [],
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(
      opsAdapter.sendMailAction('act_any', {
        approval_id: 'apr_any',
        expected_binding_digest: 'sha256-bind:0000',
        idempotency_key: 'idem_ops',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(
      opsAdapter.manualReconcileMailAction('act_any', {
        finding: 'confirmed_not_sent',
        checkedBy: 'ops',
        note: 'ops',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(opsAdapter.setPrivateCalendarAuth('revoked')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    for (const mode of ['create', 'reschedule', 'decline', 'cancel'] as const) {
      await expect(
        opsAdapter.validateAndSendCalendarProposal({
          mode,
          eventId: 'ev_work_1',
          title: 'ops cal',
          attendeeEmail: 'sales@starlight.example',
          date: '2026-12-23',
          startTime: '11:00',
          endTime: '11:30',
          timezone: 'GMT+8',
        }),
      ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    }
    await expect(
      opsAdapter.addContactIdentifier('c_beichen', {
        email: 'ops@beichen.example',
        effectiveFrom: '2026-12-20',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(
      opsAdapter.reviewContactIdentifier('c_beichen', 'id_bc_1', 'unlink'),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(
      opsAdapter.createBot({
        name: 'ops bot',
        role: 'ops',
        mailbox: 'ops-bot@bot.acme.example',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(opsAdapter.approveBot('b2')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(
      opsAdapter.stopAndHandoverBot('b1', { successorType: 'none' }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(opsAdapter.acceptHandover('b1')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    await expect(
      opsAdapter.bindNationalAic('b1', {
        aicCode: 'CN-ARSP-2026-000111',
        arspIssuer: 'ARSP',
        arspCredentialRef: 'CERT-111',
      }),
    ).rejects.toMatchObject({ code: '403_FORBIDDEN', status: 403 });
    await expect(opsAdapter.updateAcpsSandbox('b1', '1.2.156.3088.1')).rejects.toMatchObject({
      code: '403_FORBIDDEN',
      status: 403,
    });
    const opsMigrateRes = await opsJar.fetchImpl(`${baseUrl}/api/v1/bots/b1/migrate-legal-entity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
      body: JSON.stringify({
        targetLegalEntityId: 'le_demo_branch',
        targetOrgName: '示例企业北京子公司',
        targetSubdomain: 'bot.branch.acme.example',
        newBotName: '非法迁移',
      }),
    });
    expect(opsMigrateRes.status).toBe(403);

    // 2. Active Bot stale fencing_epoch rejected WITHOUT stopping the Bot
    const staleGwRes = await fetch(`${baseUrl}/api/v1/internal/bot-gateway/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-bot-gateway-token': 'redteam-closing-secret-32-chars-ok',
      },
      body: JSON.stringify({ botId: 'b1', fencingEpoch: 11, action: 'read_sync_health' }),
    });
    expect(staleGwRes.status).toBe(403);
    expect(((await staleGwRes.json()) as { blockedBy: string }).blockedBy).toBe(
      'fencing_epoch_mismatch',
    );

    const activeBotPre = await opAdapter.preSendCheck({
      senderMode: 'bot',
      botId: 'b1',
      recipients: ['sales@starlight.example'],
      subject: '活跃 Bot 旧代际测试',
      body: '请确认技术参数。',
      attachments: [],
    });
    const activeBotFreeze = activeBotPre.isolatedPreviews[0].approvalFreeze!;
    expect(activeBotFreeze.fencingEpoch).toBe(12);
    const staleEpochSend = await opAdapter.sendMailAction(activeBotFreeze.actionId, {
      approval_id: activeBotFreeze.approvalId,
      expected_binding_digest: activeBotFreeze.bindingDigest,
      idempotency_key: 'idem_active_bot_stale_epoch',
      fencing_epoch: 11,
    });
    expect(staleEpochSend.blocked).toBe(true);
    expect(staleEpochSend.message).toContain('fencing_epoch');

    // 3. High-risk promise frozen thread blocks BOTH pre-send-check AND send
    const frozenPreCheck = await opAdapter.preSendCheck({
      threadId: 'm2',
      senderMode: 'human',
      recipients: ['quote@beichen.example'],
      subject: 'Re: 排产留货',
      body: '常规回复测试',
      attachments: [],
    });
    expect(frozenPreCheck.canSendImmediately).toBe(false);
    expect(frozenPreCheck.highRiskDualApproval?.cannotAutoRelease).toBe(true);

    // Freeze clean approval on m1, then mark m1 highRiskPause before send -> send MUST be blocked!
    const m1Pre = await opAdapter.preSendCheck({
      threadId: 'm1',
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: 'Re: 报价澄清',
      body: '请补充质保说明。',
      attachments: [],
    });
    const m1Freeze = m1Pre.isolatedPreviews[0].approvalFreeze!;
    const shanghaiScope = {
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    };
    const m1Thread = (await store.getMailThread(shanghaiScope, 'm1'))!;
    m1Thread.highRiskPause = {
      triggeredPhrase: '锁货',
      friendlyNotice: '已触发高危冻结',
      routedTo: ['采购总监 李明', '法务部'],
      originalQuote: '“锁货”',
      managerApproved: false,
      legalApproved: false,
    };
    await store.saveMailThread(shanghaiScope, m1Thread);
    const frozenSendBlocked = await opAdapter.sendMailAction(m1Freeze.actionId, {
      approval_id: m1Freeze.approvalId,
      expected_binding_digest: m1Freeze.bindingDigest,
      idempotency_key: 'idem_send_on_frozen_thread',
    });
    expect(frozenSendBlocked.blocked).toBe(true);
    expect(frozenSendBlocked.message).toContain('高危冻结');

    // 4. Normal send succeeds -> CAS replay of SAME approval_id with NEW idempotency_key is rejected
    const sentBeforeCas = kernel.getSentEmails().length;
    const normalSendOk = await opAdapter.sendMailAction(activeBotFreeze.actionId, {
      approval_id: activeBotFreeze.approvalId,
      expected_binding_digest: activeBotFreeze.bindingDigest,
      idempotency_key: 'idem_normal_cas_1',
      fencing_epoch: 12,
    });
    expect(normalSendOk.blocked).toBe(false);
    expect(normalSendOk.actions[0].state).toBe('accepted_by_provider');
    expect(kernel.getSentEmails().length).toBe(sentBeforeCas + 1);

    const casReplayRejected = await opAdapter.sendMailAction(activeBotFreeze.actionId, {
      approval_id: activeBotFreeze.approvalId,
      expected_binding_digest: activeBotFreeze.bindingDigest,
      idempotency_key: 'idem_normal_cas_replay_2',
      fencing_epoch: 12,
    });
    expect(casReplayRejected.blocked).toBe(true);
    expect(casReplayRejected.message).toContain('已被消费');
    expect(kernel.getSentEmails().length).toBe(sentBeforeCas + 1);

    // 5. Partial revocation unconfirmed channels explicitly maintain status === 'unknown' & never claim "全部停用"
    kernel.setUnconfirmedRevocationChannels(['active_session', 'forwarding_filter_rule']);
    const rawStopRes = await opJar.fetchImpl(`${baseUrl}/api/v1/bots/b1/stop-and-handover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
      body: JSON.stringify({ successorType: 'none', reason: '部分通道未知验证' }),
    });
    expect(rawStopRes.status).toBe(200);
    const rawStopBody = (await rawStopRes.json()) as {
      overallRevocationStatus: string;
      packageMetadata: { encryptedPackageDownloadUrl: string };
      revocations: Array<{ channelType: string; state: string; status: string }>;
    };
    expect(rawStopBody.overallRevocationStatus).toBe('unknown_channels_pending');
    expect(
      rawStopBody.revocations.find((c) => c.channelType === 'active_session')?.status,
    ).toBe('unknown');
    expect(
      rawStopBody.revocations.find((c) => c.channelType === 'forwarding_filter_rule')?.status,
    ).toBe('unknown');
    expect(
      rawStopBody.revocations.find((c) => c.channelType === 'app_password')?.status,
    ).toBe('confirmed');
    expect(JSON.stringify(rawStopBody)).not.toContain('全部停用');

    const rawRevListRes = await opJar.fetchImpl(`${baseUrl}/api/v1/bots/b1/revocations`);
    const rawRevList = (await rawRevListRes.json()) as Array<{
      channelType: string;
      status: string;
    }>;
    expect(rawRevList.find((c) => c.channelType === 'active_session')?.status).toBe('unknown');
    const b1AfterStop = (await opAdapter.listBots()).find((b) => b.id === 'b1')!;
    expect(b1AfterStop.status).toBe('revoking');
    expect(b1AfterStop.since).not.toContain('全部停用');

    // 6. Private calendar revoke physically clears persisted cache + external preview returns 'unknown'
    const weekBeforeRevoke = await opAdapter.getCalendarWeek('2026-12-21');
    expect(weekBeforeRevoke.events.filter(isPrivateFreeBusyBlock)).toHaveLength(2);
    expect(await store.getPrivateFreeBusyCache('prn_demo_zhangwei')).toHaveLength(2);

    const weekAfterRevoke = await opAdapter.setPrivateCalendarAuth('revoked');
    expect(weekAfterRevoke.events.filter(isPrivateFreeBusyBlock)).toHaveLength(0);
    expect(await store.getPrivateFreeBusyCache('prn_demo_zhangwei')).toHaveLength(0);

    const extPreviewAfterRevoke = await opAdapter.getExternalAvailabilityPreview({
      contactId: 'c_starlight',
    });
    expect(extPreviewAfterRevoke.privateAuthRevoked).toBe(true);
    expect(extPreviewAfterRevoke.slots.some((s) => s.availability === 'unknown')).toBe(true);
    expect(extPreviewAfterRevoke.slots.some((s) => s.availability === 'available')).toBe(false);

    // 8. Offline .tlpkg separates Ed25519 signing key vs offline RSA-OAEP decryption keys & online server cannot decrypt
    const pkgRes = await opJar.fetchImpl(
      `${baseUrl}${rawStopBody.packageMetadata.encryptedPackageDownloadUrl}`,
    );
    expect(pkgRes.status).toBe(200);
    const tlpkg = (await pkgRes.json()) as SignedOfflineHandoverBundle;
    expect(tlpkg.quorumDescriptor.onlineSigningKeyRole).toBe('ed25519_metadata_attestation_only');
    expect(tlpkg.quorumDescriptor.offlineDecryptionKeyRole).toBe(
      'rsa_oaep_2of3_custodian_offline_only',
    );
    expect(tlpkg.quorumDescriptor.onlineDecryptionPrivateKeyStored).toBe(false);
    expect(JSON.stringify(tlpkg)).not.toContain(opsPrivPem);
    expect(JSON.stringify(tlpkg)).not.toContain(sensitivePrivPem);

    // Online BFF endpoint rejects decryption (403), and BFF's Ed25519 signing key CANNOT decrypt opsCipher/sensitiveCipher
    const onlineDecryptAttempt = await opJar.fetchImpl(`${baseUrl}/api/v1/handovers/decrypt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
      body: JSON.stringify({ packageId: tlpkg.metadata.packageId }),
    });
    expect(onlineDecryptAttempt.status).toBe(403);
    expect(() => decryptOfflineSectionWithPrivateKey(tlpkg.opsCipher, signingPrivPem)).toThrow();
    expect(() =>
      decryptOfflineSectionWithPrivateKey(tlpkg.sensitiveCipher, signingPrivPem),
    ).toThrow();
    // Offline verification + offline RSA private key decryption succeeds
    expect(verifyOfflineHandoverBundleSignature(tlpkg, signingPubPem)).toBe(true);
    expect(decryptOfflineSectionWithPrivateKey(tlpkg.opsCipher, opsPrivPem).botId).toBe('b1');
    expect(decryptOfflineSectionWithPrivateKey(tlpkg.sensitiveCipher, sensitivePrivPem).reason).toBe(
      '部分通道未知验证',
    );

    // 9. Cross-legal-entity migration: actual comparison of new internal_agent_id & mailbox + real target-entity isolation
    const migRes = await opJar.fetchImpl(`${baseUrl}/api/v1/bots/b1/migrate-legal-entity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TorchLink-Client': 'web-v2.0' },
      body: JSON.stringify({
        targetLegalEntityId: 'le_demo_branch',
        targetOrgName: '示例企业北京子公司',
        targetSubdomain: 'bot.branch.acme.example',
        newBotName: '示例企业北京采购岗｜独立新助手',
      }),
    });
    expect(migRes.status).toBe(200);
    const migBody = (await migRes.json()) as {
      newBot: { id: string; internalId: string; mailbox: string; status: string };
    };
    expect(migBody.newBot.internalId).not.toBe(b1AfterStop.internalId);
    expect(migBody.newBot.mailbox).not.toBe(b1AfterStop.mailbox);
    expect(migBody.newBot.mailbox).toContain('@bot.branch.acme.example');
    expect(migBody.newBot.status).toBe('pending_approval');

    // Log in as Beijing legal entity principal -> sees ONLY newBot; old Shanghai threads, drafts, contacts are invisible!
    const bjJar = new HttpCookieJarClient();
    await loginWithJar(baseUrl, bjJar, 'beijing_lead', 'Beijing#2026');
    const bjAdapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: bjJar.fetchImpl,
    });
    const bjBots = await bjAdapter.listBots();
    expect(bjBots.map((b) => b.id)).toEqual([migBody.newBot.id]);
    expect(await bjAdapter.listMailThreads()).toHaveLength(0);
    expect(await bjAdapter.getMailThread('m1')).toBeNull();
    expect(await bjAdapter.listDrafts()).toHaveLength(0);
    expect(await bjAdapter.listContacts()).toHaveLength(0);
  });
});
