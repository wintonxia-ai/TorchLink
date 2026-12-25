// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { signHostAssertionJwt } from '../src/auth/host-assertion';
import { StalwartKernelAdapter } from '../src/kernel/stalwart-kernel-adapter';
import { createBffServer } from '../src/server';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';
import {
  buildHostAssertionShadowUsername,
  HOST_ASSERTION_SHADOW_PASSWORD_HASH,
  type PrincipalRecord,
} from '../src/store/types';

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

describe('V2.12 Host Assertion SSO Safe JIT Shadow Principal & Full Send Loop Hardening', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn();
    }
  });

  async function startMockStalwartServer(mailboxAuthMap: Record<string, { accountId: string; email: string }>) {
    const submittedEmails: Array<{ from: string; to: string; subject: string }> = [];

    const server = http.createServer((req, res) => {
      const authHeader = String(req.headers.authorization || '');
      const acct = mailboxAuthMap[authHeader];
      if (!acct) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      if (req.url === '/.well-known/jmap' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${(server.address() as { port: number }).port}/jmap/`,
            primaryAccounts: { 'urn:ietf:params:jmap:mail': acct.accountId },
          }),
        );
        return;
      }

      if (req.url === '/jmap/' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
            methodCalls: Array<[string, Record<string, unknown>, string]>;
          };
          const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
          for (const [name, args, callId] of parsed.methodCalls) {
            if (name === 'Identity/get') {
              methodResponses.push([
                'Identity/get',
                {
                  accountId: acct.accountId,
                  list: [{ id: `id_${acct.accountId}`, email: acct.email }],
                },
                callId,
              ]);
            } else if (name === 'Mailbox/get') {
              methodResponses.push([
                'Mailbox/get',
                {
                  accountId: acct.accountId,
                  list: [
                    { id: `${acct.accountId}_inbox`, role: 'inbox', name: 'INBOX' },
                    { id: `${acct.accountId}_sent`, role: 'sent', name: 'Sent' },
                    { id: `${acct.accountId}_drafts`, role: 'drafts', name: 'Drafts' },
                    { id: `${acct.accountId}_junk`, role: 'junk', name: 'Junk' },
                  ],
                },
                callId,
              ]);
            } else if (name === 'Email/query') {
              methodResponses.push([
                'Email/query',
                { accountId: acct.accountId, ids: [] },
                callId,
              ]);
            } else if (name === 'Email/get') {
              methodResponses.push([
                'Email/get',
                { accountId: acct.accountId, list: [] },
                callId,
              ]);
            } else if (name === 'Email/set') {
              const createMap = (args.create ?? {}) as Record<
                string,
                { subject?: string; to?: Array<{ email: string }> }
              >;
              const created: Record<string, { id: string }> = {};
              for (const [k, v] of Object.entries(createMap)) {
                created[k] = { id: `em_${Date.now()}_${k}` };
                submittedEmails.push({
                  from: acct.email,
                  to: v.to?.[0]?.email ?? '',
                  subject: v.subject ?? '',
                });
              }
              methodResponses.push(['Email/set', { accountId: acct.accountId, created }, callId]);
            } else if (name === 'EmailSubmission/set') {
              const createMap = (args.create ?? {}) as Record<string, unknown>;
              const created: Record<string, { id: string }> = {};
              for (const k of Object.keys(createMap)) {
                created[k] = { id: `sub_${Date.now()}_${k}` };
              }
              methodResponses.push([
                'EmailSubmission/set',
                { accountId: acct.accountId, created },
                callId,
              ]);
            }
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ methodResponses }));
        });
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    closers.push(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });
    const { port } = server.address() as { port: number };
    return { port, submittedEmails };
  }

  it('first-time Host Assertion SSO user (org_acme_prod / qa-lead@company.example) completes full drafts -> pre-send-check -> send -> calendar loop with JIT shadow principal persisted and ZERO FK errors', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-prod-v212';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_prod_mail';
    const principalId = 'd06b0001-45d2-4734-bfc1-b01a1423193d';

    const qaLeadAuth = `Basic ${Buffer.from('qa-lead:lead-secret').toString('base64')}`;
    const { port, submittedEmails } = await startMockStalwartServer({
      [qaLeadAuth]: { accountId: 'acc_qa_lead', email: 'qa-lead@company.example' },
    });

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [{ tenantId, legalEntityId }],
    });
    // Confirm principal does NOT exist before first SSO request
    expect(await store.findPrincipalById(principalId)).toBeNull();

    const kernel = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: `Basic ${Buffer.from('default:default-secret').toString('base64')}`,
      serviceAuthByMailbox: {
        'qa-lead@company.example': qaLeadAuth,
      },
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mail.company.example',
    });

    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const signJwt = (extra: Record<string, unknown> = {}) => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: principalId,
          tenantId,
          legalEntityId,
          projectId,
          roles: ['manager'],
          name: '甲',
          email: 'qa-lead@company.example',
          iat: t,
          exp: t + 45,
          jti: `jti_${crypto.randomUUID()}`,
          ...extra,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // 1. GET /api/v1/auth/session -> 200 and JIT shadow principal is persisted in `principals`
    const sessionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': signJwt() },
    });
    expect(sessionRes.statusCode).toBe(200);
    expect(sessionRes.json().user.principal_id).toBe(principalId);
    expect(sessionRes.json().user.mailboxAddress).toBe('qa-lead@company.example');

    const shadowRow = await store.findPrincipalById(principalId);
    expect(shadowRow).not.toBeNull();
    expect(shadowRow?.tenant_id).toBe(tenantId);
    expect(shadowRow?.legal_entity_id).toBe(legalEntityId);
    expect(shadowRow?.username).toBe(buildHostAssertionShadowUsername(tenantId, principalId));
    expect(shadowRow?.passwordHash).toBe(HOST_ASSERTION_SHADOW_PASSWORD_HASH);
    expect(shadowRow?.status).toBe('active');

    // 2. POST /api/v1/mail/drafts -> 200
    const draftRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/drafts',
      headers: { 'x-torchlink-host-assertion': signJwt() },
      payload: {
        id: 'draft_v212_qa_lead_01',
        mode: 'new',
        senderMode: 'human',
        to: 'sales@starlight.example',
        subject: 'V2.12 实网发信闭环验证',
        body: '您好，请提供 500kW 储能变流器技术参数与含税报价。',
        attachments: [],
      },
    });
    expect(draftRes.statusCode).toBe(200);
    expect(draftRes.json().id).toBe('draft_v212_qa_lead_01');

    // 3. POST /api/v1/mail/actions/pre-send-check -> 200 (writes approval_snapshots)
    const preSendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: { 'x-torchlink-host-assertion': signJwt() },
      payload: {
        draftId: 'draft_v212_qa_lead_01',
        senderMode: 'human',
        recipients: ['sales@starlight.example'],
        subject: 'V2.12 实网发信闭环验证',
        body: '您好，请提供 500kW 储能变流器技术参数与含税报价。',
        attachments: [],
      },
    });
    expect(preSendRes.statusCode).toBe(200);
    const preSendBody = preSendRes.json();
    expect(preSendBody.canSendImmediately).toBe(true);
    const freeze = preSendBody.primaryFreeze;
    expect(freeze).toBeTruthy();

    // Verify frozen approval references the persisted shadow principal
    const storedApproval = await store.getFrozenApprovalByActionId(
      { tenantId, legalEntityId, projectId },
      freeze.actionId,
    );
    expect(storedApproval?.principalId).toBe(principalId);

    // 4. POST /api/v1/mail/actions/:actionId/send -> 200 (outbox + threads + audit + Stalwart)
    const sendRes = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${encodeURIComponent(freeze.actionId)}/send`,
      headers: { 'x-torchlink-host-assertion': signJwt() },
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        idempotency_key: `idem_v212_${Date.now()}`,
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(sendRes.statusCode).toBe(200);
    const sendBody = sendRes.json();
    expect(sendBody.blocked).toBe(false);
    expect(sendBody.actions).toHaveLength(1);
    expect(sendBody.createdThreads).toHaveLength(1);
    expect(submittedEmails).toHaveLength(1);
    expect(submittedEmails[0]).toMatchObject({
      from: 'qa-lead@company.example',
      to: 'sales@starlight.example',
      subject: 'V2.12 实网发信闭环验证',
    });

    // Verify outbox + mail_threads + audit_event_chain persisted
    const outbox = await store.findOutboxByActionId(
      { tenantId, legalEntityId, projectId },
      freeze.actionId,
    );
    expect(outbox).not.toBeNull();
    const threadsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: { 'x-torchlink-host-assertion': signJwt() },
    });
    expect(threadsRes.statusCode).toBe(200);
    expect(
      (threadsRes.json() as Array<{ subject: string }>).some(
        (t) => t.subject === 'V2.12 实网发信闭环验证',
      ),
    ).toBe(true);

    // 5. Calendar read + write routes (private_calendar_auth, calendar_delegations, calendar_events) -> 200
    const calEventsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/calendar/events',
      headers: { 'x-torchlink-host-assertion': signJwt() },
    });
    expect(calEventsRes.statusCode).toBe(200);

    const calAuthRes = await app.inject({
      method: 'POST',
      url: '/api/v1/calendar/private-auth',
      headers: { 'x-torchlink-host-assertion': signJwt() },
      payload: { state: 'revoked' },
    });
    expect(calAuthRes.statusCode).toBe(200);

    const calDelegateRes = await app.inject({
      method: 'PUT',
      url: '/api/v1/calendar/delegate',
      headers: { 'x-torchlink-host-assertion': signJwt() },
      payload: { delegateBotId: null },
    });
    expect(calDelegateRes.statusCode).toBe(200);
  });

  it('P0 security: shadow principal can NEVER log in via POST /api/v1/auth/login with any password', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-prod-v212-pwd';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const principalId = 'd06b0001-45d2-4734-bfc1-b01a1423193d';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [{ tenantId, legalEntityId }],
    });
    const { app } = await createBffServer({
      store,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const t = nowSec();
    const jwt = signHostAssertionJwt(
      {
        sub: principalId,
        tenantId,
        legalEntityId,
        projectId: 'space:sp_1',
        roles: ['manager'],
        email: 'qa-lead@company.example',
        iat: t,
        exp: t + 45,
        jti: `jti_pwd_${crypto.randomUUID()}`,
      },
      { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
    );

    const sessRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': jwt },
    });
    expect(sessRes.statusCode).toBe(200);

    const shadowUsername = buildHostAssertionShadowUsername(tenantId, principalId);
    for (const candidatePassword of [
      HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      'TorchLink#2026',
      'password',
      '123456',
      ' ',
    ]) {
      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        headers: { 'x-torchlink-client': 'torchlink-web-standalone' },
        payload: {
          username: shadowUsername,
          password: candidatePassword,
        },
      });
      expect(loginRes.statusCode).toBe(401);
    }
  });

  it('P0 security: enforces unregistered tenant fail-closed (403), cross-tenant principal_id collision fail-closed (403), disabled principal fail-closed (403), and zero overwrite of standalone principals', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-prod-v212-sec';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [
        { tenantId, legalEntityId },
        { tenantId: 'org_other_corp', legalEntityId: 'le_default_org_other_corp' },
      ],
    });

    // Seed cross-tenant victim principal in org_other_corp
    const victimPrincipal: PrincipalRecord = {
      userId: 'prn_victim_other_tenant',
      principal_id: 'prn_victim_other_tenant',
      tenant_id: 'org_other_corp',
      legal_entity_id: 'le_default_org_other_corp',
      project_id: 'default',
      username: 'victim_other',
      passwordSalt: 'salt_victim',
      passwordHash: crypto.scryptSync('Victim#2026', 'salt_victim', 32).toString('hex'),
      name: '他方主体',
      title: '管理员',
      orgName: '他方企业',
      avatarText: '他',
      primaryRole: 'manager',
      roles: ['manager'],
      authorized_project_ids: ['default'],
      mailboxId: 'mbx_victim',
      mailboxAddress: 'victim@other-corp.example',
      corp_email: 'victim@other-corp.example',
      emp_no: 'OC-01',
      oidc_subject: 'prn_victim_other_tenant',
      status: 'active',
    };
    store.upsertPrincipal(victimPrincipal);

    // Seed disabled principal in org_acme_prod
    const disabledPrincipal: PrincipalRecord = {
      ...victimPrincipal,
      userId: 'prn_disabled_in_prod',
      principal_id: 'prn_disabled_in_prod',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      username: 'sso:org_acme_prod:prn_disabled_in_prod',
      passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      oidc_subject: 'prn_disabled_in_prod',
      status: 'disabled',
    };
    store.upsertPrincipal(disabledPrincipal);

    const { app } = await createBffServer({
      store,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const signFor = (claims: Record<string, unknown>) => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          projectId: 'space:sp_sec',
          roles: ['manager'],
          iat: t,
          exp: t + 45,
          jti: `jti_sec_${crypto.randomUUID()}`,
          ...claims,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // 1. Unregistered tenant -> fail-closed 403, NEVER auto-created
    const badTenantRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'usr_unregistered_tenant',
          tenantId: 'org_unregistered_evil',
          legalEntityId: 'le_evil',
        }),
      },
    });
    expect(badTenantRes.statusCode).toBe(403);
    expect(badTenantRes.json().reason).toBe('tenant_not_found');
    expect(await store.findPrincipalById('usr_unregistered_tenant')).toBeNull();

    // 2. Cross-tenant principal_id collision -> fail-closed 403, victim row untouched
    const collisionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'prn_victim_other_tenant',
          tenantId,
          legalEntityId,
          name: '篡改名称',
          email: 'attacker@company.example',
        }),
      },
    });
    expect(collisionRes.statusCode).toBe(403);
    expect(collisionRes.json().reason).toBe('cross_tenant_collision');
    const victimAfter = await store.findPrincipalById('prn_victim_other_tenant');
    expect(victimAfter?.tenant_id).toBe('org_other_corp');
    expect(victimAfter?.name).toBe('他方主体');
    expect(victimAfter?.mailboxAddress).toBe('victim@other-corp.example');

    // 3. Same-tenant disabled principal -> fail-closed 403, stays disabled (NEVER resurrected)
    const disabledRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'prn_disabled_in_prod',
          tenantId,
          legalEntityId,
        }),
      },
    });
    expect(disabledRes.statusCode).toBe(403);
    expect(disabledRes.json().reason).toBe('principal_disabled');
    expect((await store.findPrincipalById('prn_disabled_in_prod'))?.status).toBe('disabled');

    // 4. Existing standalone principal (`prn_demo_zhangwei`) accessed via Host Assertion ->
    // succeeds with JWT roles authoritative AND standalone password/username/roles/status untouched!
    const zhangweiBefore = await store.findPrincipalById('prn_demo_zhangwei');
    expect(zhangweiBefore).not.toBeNull();
    const standaloneSsoRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'prn_demo_zhangwei',
          tenantId: 'tnt_demo_acme',
          legalEntityId: 'le_demo_hq',
          roles: ['operator'],
          name: '张伟SSO',
        }),
      },
    });
    expect(standaloneSsoRes.statusCode).toBe(200);
    const zhangweiAfter = await store.findPrincipalById('prn_demo_zhangwei');
    expect(zhangweiAfter?.passwordSalt).toBe(zhangweiBefore?.passwordSalt);
    expect(zhangweiAfter?.passwordHash).toBe(zhangweiBefore?.passwordHash);
    expect(zhangweiAfter?.username).toBe('zhangwei');
    expect(zhangweiAfter?.roles).toEqual(zhangweiBefore?.roles);
    expect(zhangweiAfter?.status).toBe('active');

    // Standalone password login still works after SSO access!
    const standaloneLoginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      headers: { 'x-torchlink-client': 'torchlink-web-standalone' },
      payload: { username: 'zhangwei', password: 'TorchLink#2026' },
    });
    expect(standaloneLoginRes.statusCode).toBe(200);
  });

  it('concurrency: 10 parallel requests for a brand-new Host Assertion SSO user all succeed idempotently with zero 500s', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-prod-v212-conc';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_conc';
    const principalId = 'd06b0009-conc-4734-bfc1-b01a1423193d';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [{ tenantId, legalEntityId }],
    });
    const { app } = await createBffServer({
      store,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const signJwt = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: principalId,
          tenantId,
          legalEntityId,
          projectId,
          roles: ['manager'],
          name: '并发测试用户',
          email: 'conc-user@company.example',
          iat: t,
          exp: t + 45,
          jti: `jti_conc_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    const requests = [
      ...Array.from({ length: 4 }, () =>
        app.inject({
          method: 'GET',
          url: '/api/v1/auth/session',
          headers: { 'x-torchlink-host-assertion': signJwt() },
        }),
      ),
      ...Array.from({ length: 3 }, () =>
        app.inject({
          method: 'GET',
          url: '/api/v1/mail/threads',
          headers: { 'x-torchlink-host-assertion': signJwt() },
        }),
      ),
      ...Array.from({ length: 3 }, (_, idx) =>
        app.inject({
          method: 'POST',
          url: '/api/v1/mail/drafts',
          headers: { 'x-torchlink-host-assertion': signJwt() },
          payload: {
            id: `draft_conc_${idx}`,
            mode: 'new',
            senderMode: 'human',
            to: 'sales@starlight.example',
            subject: `并发草稿 ${idx}`,
            body: '并发测试正文',
            attachments: [],
          },
        }),
      ),
    ];

    const responses = await Promise.all(requests);
    for (const res of responses) {
      expect(res.statusCode).toBe(200);
    }

    const persisted = await store.findPrincipalById(principalId);
    expect(persisted).not.toBeNull();
    expect(persisted?.passwordHash).toBe(HOST_ASSERTION_SHADOW_PASSWORD_HASH);
  });

  it('[P0-1] isolates same-tenant case-variant sub (usr_AbC vs usr_abc) into two distinct shadow principals with zero cross-overwrite, and fail-closes username-only collision & multi-principal ambiguity with 403', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-prod-v212-p01';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_p01';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [{ tenantId, legalEntityId }],
    });

    const { app } = await createBffServer({
      store,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const signFor = (claims: Record<string, unknown>) => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          tenantId,
          legalEntityId,
          projectId,
          roles: ['manager'],
          iat: t,
          exp: t + 45,
          jti: `jti_p01_${crypto.randomUUID()}`,
          ...claims,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // 1. Same-tenant case-variant subjects (`usr_AbC` vs `usr_abc`) -> two separate shadow rows, zero mix-up or overwrite!
    const upperRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'usr_AbC',
          name: '用户大写AbC',
          email: 'abc-upper@company.example',
        }),
      },
    });
    expect(upperRes.statusCode).toBe(200);
    expect(upperRes.json().user.principal_id).toBe('usr_AbC');
    expect(upperRes.json().user.mailboxAddress).toBe('abc-upper@company.example');

    const lowerRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: 'usr_abc',
          name: '用户小写abc',
          email: 'abc-lower@company.example',
        }),
      },
    });
    expect(lowerRes.statusCode).toBe(200);
    expect(lowerRes.json().user.principal_id).toBe('usr_abc');
    expect(lowerRes.json().user.mailboxAddress).toBe('abc-lower@company.example');

    const rowUpper = await store.findPrincipalById('usr_AbC');
    const rowLower = await store.findPrincipalById('usr_abc');
    expect(rowUpper).not.toBeNull();
    expect(rowLower).not.toBeNull();
    expect(rowUpper?.username).toBe(buildHostAssertionShadowUsername(tenantId, 'usr_AbC'));
    expect(rowLower?.username).toBe(buildHostAssertionShadowUsername(tenantId, 'usr_abc'));
    expect(rowUpper?.username.toLowerCase()).not.toBe(rowLower?.username.toLowerCase());
    expect(rowUpper?.name).toBe('用户大写AbC');
    expect(rowUpper?.mailboxAddress).toBe('abc-upper@company.example');
    expect(rowLower?.name).toBe('用户小写abc');
    expect(rowLower?.mailboxAddress).toBe('abc-lower@company.example');

    // 2. Existing same-tenant record colliding ONLY on `username` (authoritative columns do NOT match) ->
    // strictly fail-closed 403 (`principal_identity_conflict`), ZERO overwrite!
    const targetSub = 'usr_collision_target';
    const targetShadowUsername = buildHostAssertionShadowUsername(tenantId, targetSub);
    store.upsertPrincipal({
      userId: 'usr_unrelated_holder',
      principal_id: 'prn_unrelated_holder',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      project_id: 'default',
      username: targetShadowUsername,
      passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      name: '既有主体不被覆盖',
      title: '负责人',
      orgName: '示例企业',
      avatarText: '既',
      primaryRole: 'manager',
      roles: ['manager'],
      authorized_project_ids: ['default'],
      mailboxId: 'mbx_holder',
      mailboxAddress: 'holder@company.example',
      corp_email: 'holder@company.example',
      emp_no: 'H-01',
      oidc_subject: 'usr_unrelated_holder',
      status: 'active',
    });

    const usernameOnlyCollisionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: targetSub,
          name: '试图覆盖他人',
          email: 'hijack@company.example',
        }),
      },
    });
    expect(usernameOnlyCollisionRes.statusCode).toBe(403);
    expect(usernameOnlyCollisionRes.json().reason).toBe('principal_identity_conflict');

    const holderAfter = await store.findPrincipalById('prn_unrelated_holder');
    expect(holderAfter?.name).toBe('既有主体不被覆盖');
    expect(holderAfter?.mailboxAddress).toBe('holder@company.example');
    expect(await store.findPrincipalById(targetSub)).toBeNull();

    // 3. Multi-principal ambiguity in same tenant: two distinct `principal_id` rows where row A matches `user_id`
    // and row B matches `oidc_subject` -> strictly fail-closed 403 (`principal_identity_conflict`), ZERO overwrite!
    const ambiguousSub = 'usr_ambiguous_01';
    store.upsertPrincipal({
      userId: ambiguousSub,
      principal_id: 'prn_ambig_a',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      project_id: 'default',
      username: 'ambig_a',
      passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      name: '主体A',
      title: '经办',
      orgName: '示例企业',
      avatarText: 'A',
      primaryRole: 'operator',
      roles: ['operator'],
      authorized_project_ids: ['default'],
      mailboxId: 'mbx_a',
      mailboxAddress: 'a@company.example',
      corp_email: 'a@company.example',
      emp_no: 'A-1',
      oidc_subject: 'oidc_other_a',
      status: 'active',
    });
    store.upsertPrincipal({
      userId: 'usr_other_b',
      principal_id: 'prn_ambig_b',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      project_id: 'default',
      username: 'ambig_b',
      passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      name: '主体B',
      title: '经办',
      orgName: '示例企业',
      avatarText: 'B',
      primaryRole: 'operator',
      roles: ['operator'],
      authorized_project_ids: ['default'],
      mailboxId: 'mbx_b',
      mailboxAddress: 'b@company.example',
      corp_email: 'b@company.example',
      emp_no: 'B-1',
      oidc_subject: ambiguousSub,
      status: 'active',
    });

    const ambiguousRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: {
        'x-torchlink-host-assertion': signFor({
          sub: ambiguousSub,
          name: '不应覆盖任一主体',
          email: 'overwrite@company.example',
        }),
      },
    });
    expect(ambiguousRes.statusCode).toBe(403);
    expect(ambiguousRes.json().reason).toBe('principal_identity_conflict');

    expect((await store.findPrincipalById('prn_ambig_a'))?.mailboxAddress).toBe('a@company.example');
    expect((await store.findPrincipalById('prn_ambig_b'))?.mailboxAddress).toBe('b@company.example');
  });
});
