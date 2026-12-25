// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildHostAssertionPrincipal,
  deriveFriendlyMailboxFallbackName,
  isTechnicalIdentifierName,
  MAX_HUMAN_DISPLAY_NAME_LENGTH,
  sanitizeHumanDisplayName,
  sanitizeSenderDisplayName,
  signHostAssertionJwt,
} from '../src/auth/host-assertion';
import { InMemoryStalwartAdapter } from '../src/kernel/in-memory-stalwart-adapter';
import { parseTrustedInboundAuthResults } from '../src/kernel/private-calendar-sanitizer';
import { StalwartKernelAdapter } from '../src/kernel/stalwart-kernel-adapter';
import { isAuthenticLocalInternalDelivery } from '../src/routes/mail';
import { createBffServer } from '../src/server';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';
import { PgBffStore, type PgPoolLike } from '../src/store/pg-store';
import { HOST_ASSERTION_SHADOW_PASSWORD_HASH, type PrincipalRecord } from '../src/store/types';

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

function signSvixHeaders(secretRaw: string, svixId: string, timestampSec: number, rawBody: string) {
  const secretBytes = Buffer.from(secretRaw, 'utf8');
  const webhookSecret = `whsec_${secretBytes.toString('base64')}`;
  const sig = crypto
    .createHmac('sha256', secretBytes)
    .update(`${svixId}.${timestampSec}.${rawBody}`, 'utf8')
    .digest('base64');
  return {
    webhookSecret,
    headers: {
      'svix-id': svixId,
      'svix-timestamp': String(timestampSec),
      'svix-signature': `v1,${sig}`,
      'content-type': 'application/json',
    },
  };
}

function makePrincipal(overrides: Partial<PrincipalRecord>): PrincipalRecord {
  return {
    userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    tenant_id: 'org_acme_prod',
    legal_entity_id: 'le_default_org_acme_prod',
    project_id: 'space:sp_prod_mail',
    username: 'qa_lead',
    passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
    passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
    name: '甲',
    title: '审批负责人',
    orgName: '示例企业生产组织',
    avatarText: '甲',
    primaryRole: 'manager',
    roles: ['manager'],
    authorized_project_ids: ['space:sp_prod_mail'],
    mailboxId: 'mbx_qa_lead',
    mailboxAddress: 'qa-lead@company.example',
    corp_email: 'qa-lead@company.example',
    emp_no: 'QA-001',
    oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    status: 'active',
    ...overrides,
  };
}

describe('V2.13 真实姓名防裸 UUID（含32位Hex/内嵌UUID）、并发影子防回退与同企业内部直投 Fail-Closed 防伪造', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn();
    }
  });

  it('Host Assertion 姓名提取遵循 displayName > name > userName，彻底拦截 36/32 位 Hex UUID、内嵌 UUID、行分隔符与超长输入，且并发回退请求不覆盖影子行已有真实姓名「甲」', async () => {
    const uuidSub = 'd06b0001-45d2-4734-bfc1-b01a1423193d';
    const hex32Uuid = 'd06b000145d24734bfc1b01a1423193d';
    const baseClaims = {
      sub: uuidSub,
      tenantId: 'org_acme_prod',
      legalEntityId: 'le_default_org_acme_prod',
      projectId: 'space:sp_prod_mail',
      roles: ['manager' as const],
      email: 'qa-lead@company.example',
      iat: nowSec(),
      exp: nowSec() + 45,
      jti: 'jti-name-1',
    };

    // P1-1 & P2-2 checks
    expect(isTechnicalIdentifierName(uuidSub)).toBe(true);
    expect(isTechnicalIdentifierName(hex32Uuid)).toBe(true);
    expect(isTechnicalIdentifierName(`${hex32Uuid}（qa-lead@company.example）`)).toBe(true);
    expect(isTechnicalIdentifierName(`user ${uuidSub}`)).toBe(true);
    expect(isTechnicalIdentifierName(`member ${hex32Uuid}`)).toBe(true);
    expect(isTechnicalIdentifierName('local-user-0')).toBe(true);
    expect(isTechnicalIdentifierName('usr_12345')).toBe(true);
    expect(isTechnicalIdentifierName(`${uuidSub} (qa-lead@company.example)`)).toBe(true);
    expect(isTechnicalIdentifierName('甲\u2028乙')).toBe(true);
    expect(isTechnicalIdentifierName('甲\u2029乙')).toBe(true);
    expect(isTechnicalIdentifierName('甲')).toBe(false);

    expect(sanitizeHumanDisplayName(hex32Uuid)).toBeNull();
    expect(sanitizeHumanDisplayName(`user ${uuidSub}`)).toBeNull();
    expect(sanitizeHumanDisplayName('甲\u2028注入')).toBeNull();
    const veryLongName = '张'.repeat(120);
    const boundedName = sanitizeHumanDisplayName(veryLongName);
    expect(boundedName).toHaveLength(MAX_HUMAN_DISPLAY_NAME_LENGTH);
    expect(Array.from(sanitizeSenderDisplayName(veryLongName, 'qa-lead@company.example'))).toHaveLength(
      MAX_HUMAN_DISPLAY_NAME_LENGTH,
    );
    // Truncating a 120-char string whose first 80 code points equal subjectId must re-check & fall back
    const craftedSub = 'sub-80-char-tech-id';
    expect(
      sanitizeSenderDisplayName(
        `${craftedSub}${' '.repeat(70)}中文后缀`,
        'qa-lead@company.example',
        craftedSub,
      ),
    ).toBe('qa-lead');

    expect(deriveFriendlyMailboxFallbackName('qa-lead@company.example')).toBe('qa-lead');
    expect(deriveFriendlyMailboxFallbackName(`${uuidSub}@company.example`)).toBe('企业成员');
    expect(deriveFriendlyMailboxFallbackName(`${hex32Uuid}@company.example`)).toBe('企业成员');
    expect(sanitizeSenderDisplayName(`${uuidSub} (qa-lead@company.example)`, 'qa-lead@company.example')).toBe(
      'qa-lead',
    );
    expect(sanitizeSenderDisplayName(`${hex32Uuid}（qa-lead@company.example）`, 'qa-lead@company.example')).toBe(
      'qa-lead',
    );
    expect(sanitizeSenderDisplayName(`user ${uuidSub}`, 'qa-lead@company.example')).toBe('qa-lead');

    // 1. displayName > name > userName precedence
    const p1 = buildHostAssertionPrincipal({
      ...baseClaims,
      displayName: '甲',
      name: '备选名',
      userName: '第三顺位',
    });
    expect(p1.name).toBe('甲');
    expect(p1.avatarText).toBe('甲');

    // 2. When JWT passes 36-char UUID, 32-hex UUID, or embedded UUID -> NEVER falls back to sub UUID!
    const pNoName = buildHostAssertionPrincipal({
      ...baseClaims,
      displayName: hex32Uuid,
      name: `user ${uuidSub}`,
      userName: 'usr_qa_lead',
    });
    expect(pNoName.name).toBe('qa-lead');
    expect(pNoName.name).not.toContain(uuidSub);
    expect(pNoName.name).not.toContain(hex32Uuid);
    expect(pNoName.avatarText).toBe('q');

    // 3. When mailbox local-part is also a UUID -> gracefully falls back to "企业成员"
    const pUuidMailbox = buildHostAssertionPrincipal({
      ...baseClaims,
      email: undefined,
    });
    expect(pUuidMailbox.name).toBe('企业成员');
    expect(pUuidMailbox.name).not.toContain(uuidSub);

    // 4. Shadow principal starts without displayName -> stored as `qa-lead`, later JWT sends `displayName: '甲'` ->
    //    auto-updates shadow row display_name & avatar_text; THEN a concurrent fallback-only request
    //    (passing name='qa-lead' without real displayName) MUST NOT overwrite '甲' back to 'qa-lead' (P2-4)!
    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [
        { tenantId: 'org_acme_prod', legalEntityId: 'le_default_org_acme_prod' },
      ],
    });
    const firstBuilt = buildHostAssertionPrincipal({ ...baseClaims });
    expect((await store.ensureHostAssertionShadowPrincipal(firstBuilt)).ok).toBe(true);
    const afterFirst = await store.findPrincipalById(uuidSub);
    expect(afterFirst?.name).toBe('qa-lead');
    expect(afterFirst?.avatarText).toBe('q');

    const secondBuilt = buildHostAssertionPrincipal(
      { ...baseClaims, displayName: '甲', jti: 'jti-name-2' },
      afterFirst,
    );
    expect((await store.ensureHostAssertionShadowPrincipal(secondBuilt)).ok).toBe(true);
    const afterSecond = await store.findPrincipalById(uuidSub);
    expect(afterSecond?.name).toBe('甲');
    expect(afterSecond?.avatarText).toBe('甲');
    expect(afterSecond?.passwordHash).toBe(HOST_ASSERTION_SHADOW_PASSWORD_HASH);

    // Simulate concurrent request that missed `findPrincipalBySubjectInScope` and built fallback 'qa-lead'
    const concurrentFallback = buildHostAssertionPrincipal(
      { ...baseClaims, jti: 'jti-name-3' },
      null,
    );
    expect(concurrentFallback.name).toBe('qa-lead');
    expect((await store.ensureHostAssertionShadowPrincipal(concurrentFallback)).ok).toBe(true);
    const afterConcurrent = await store.findPrincipalById(uuidSub);
    expect(afterConcurrent?.name).toBe('甲');
    expect(afterConcurrent?.avatarText).toBe('甲');
  });

  it('发信链路：传入 displayName="甲" 时 RFC 5322 From 头使用「甲」，未传或传裸 UUID 时绝不以裸 UUID 作发件人名', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-v213';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_prod_mail';
    const subLead = 'd06b0001-45d2-4734-bfc1-b01a1423193d';
    const subNoName = 'd06b0002-45d2-4734-bfc1-b01a1423193e';

    const capturedFromHeaders: Array<{ name?: string; email: string }> = [];
    const qaLeadAuth = `Basic ${Buffer.from('qa-lead:secret1').toString('base64')}`;
    const qaNoNameAuth = `Basic ${Buffer.from('qa-noname:secret2').toString('base64')}`;

    const mockStalwart = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      const acct =
        auth === qaLeadAuth
          ? { accountId: 'acc_lead', email: 'qa-lead@company.example' }
          : auth === qaNoNameAuth
            ? { accountId: 'acc_noname', email: 'qa-noname@company.example' }
            : null;
      if (!acct) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.url === '/.well-known/jmap' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${(mockStalwart.address() as { port: number }).port}/jmap/`,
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
                { accountId: acct.accountId, list: [{ id: `id_${acct.accountId}`, email: acct.email }] },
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
              methodResponses.push(['Email/query', { accountId: acct.accountId, ids: [] }, callId]);
            } else if (name === 'Email/get') {
              methodResponses.push(['Email/get', { accountId: acct.accountId, list: [] }, callId]);
            } else if (name === 'Email/set') {
              const createMap = (args.create ?? {}) as Record<
                string,
                { from?: Array<{ name?: string; email: string }> }
              >;
              const created: Record<string, { id: string }> = {};
              for (const [k, v] of Object.entries(createMap)) {
                created[k] = { id: `em_${k}` };
                if (v.from?.[0]) capturedFromHeaders.push(v.from[0]);
              }
              methodResponses.push(['Email/set', { accountId: acct.accountId, created }, callId]);
            } else if (name === 'EmailSubmission/set') {
              const createMap = (args.create ?? {}) as Record<string, unknown>;
              const created: Record<string, { id: string }> = {};
              for (const k of Object.keys(createMap)) {
                created[k] = { id: `sub_${k}` };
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

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    closers.push(async () => {
      await new Promise<void>((resolve) => mockStalwart.close(() => resolve()));
    });
    const { port } = mockStalwart.address() as { port: number };

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [{ tenantId, legalEntityId }],
    });
    const kernel = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: `Basic ${Buffer.from('default:x').toString('base64')}`,
      serviceAuthByMailbox: {
        'qa-lead@company.example': qaLeadAuth,
        'qa-noname@company.example': qaNoNameAuth,
      },
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mail.company.example',
    });

    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem } },
    });
    closers.push(async () => {
      await app.close();
    });

    const signJwt = (extra: Record<string, unknown>) => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          tenantId,
          legalEntityId,
          projectId,
          roles: ['manager'],
          iat: t,
          exp: t + 45,
          jti: `jti_${crypto.randomUUID()}`,
          ...extra,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // Case 1: JWT carries displayName='甲'
    const pre1 = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: subLead,
          displayName: '甲',
          email: 'qa-lead@company.example',
        }),
      },
      payload: {
        senderMode: 'human',
        recipients: ['qa-member1@company.example'],
        subject: '甲发给乙的真实姓名测试',
        body: '您好，请查收本企业内部同步邮件。',
        attachments: [],
      },
    });
    expect(pre1.statusCode).toBe(200);
    const freeze1 = pre1.json().primaryFreeze;
    const send1 = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${encodeURIComponent(freeze1.actionId)}/send`,
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: subLead,
          displayName: '甲',
          email: 'qa-lead@company.example',
        }),
      },
      payload: {
        approval_id: freeze1.approvalId,
        expected_binding_digest: freeze1.bindingDigest,
        idempotency_key: `idem_v213_lead_${Date.now()}`,
        fencing_epoch: freeze1.fencingEpoch,
      },
    });
    expect(send1.statusCode).toBe(200);
    expect(capturedFromHeaders[0]).toEqual({ name: '甲', email: 'qa-lead@company.example' });
    expect(send1.json().createdThreads[0].messages[0].senderDisplay).toBe('甲（qa-lead@company.example）');
    expect(send1.json().createdThreads[0].messages[0].rfcMessageId).toMatch(/^<tl-act-/);

    // Case 2: JWT passes raw UUID as displayName -> MUST NOT send UUID in RFC 5322 From or senderDisplay!
    const pre2 = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: subNoName,
          displayName: subNoName,
          email: 'qa-noname@company.example',
        }),
      },
      payload: {
        senderMode: 'human',
        recipients: ['qa-member1@company.example'],
        subject: '无真实姓名防裸 UUID 发信测试',
        body: '测试无 displayName 时不泄露 36 位 UUID。',
        attachments: [],
      },
    });
    expect(pre2.statusCode).toBe(200);
    const freeze2 = pre2.json().primaryFreeze;
    const send2 = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${encodeURIComponent(freeze2.actionId)}/send`,
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: subNoName,
          displayName: subNoName,
          email: 'qa-noname@company.example',
        }),
      },
      payload: {
        approval_id: freeze2.approvalId,
        expected_binding_digest: freeze2.bindingDigest,
        idempotency_key: `idem_v213_noname_${Date.now()}`,
        fencing_epoch: freeze2.fencingEpoch,
      },
    });
    expect(send2.statusCode).toBe(200);
    expect(capturedFromHeaders[1].email).toBe('qa-noname@company.example');
    expect(capturedFromHeaders[1].name).toBe('qa-noname');
    expect(JSON.stringify(capturedFromHeaders[1])).not.toContain(subNoName);
    expect(send2.json().createdThreads[0].messages[0].senderDisplay).not.toContain(subNoName);
  });

  it('同企业内部直投正向实证（适配自建真实 Stalwart JMAP 零 Received/零 Authentication-Results）：具备 BFF 同租户已发溯源或唯一最外层 auth=pass 精准判「内部往来 / 本企业成员 / 本企业内部 Bot」', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-v213-internal';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_prod_mail';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [
        { tenantId, legalEntityId },
        { tenantId: 'org_other_corp', legalEntityId: 'le_default_org_other_corp' },
      ],
    });
    store.upsertPrincipal(
      makePrincipal({
        principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        name: '甲',
        mailboxAddress: 'qa-lead@company.example',
        corp_email: 'qa-lead@company.example',
      }),
    );
    await store.saveBot({
      tenantId,
      legalEntityId,
      projectId,
      stalwartAccountId: 'tl-bot-prod-01',
      fencingEpoch: 1,
      record: {
        id: 'bot_prod_01',
        name: '生产采购协同 Bot',
        status: 'active',
        internalId: 'TL-PROD-01',
        org: '示例企业生产组织',
        role: '采购协同',
        mailbox: 'rfq-bot@company.example',
        approver: '甲',
        since: '2026-12-20 已启用',
        nationalAicSlot: { status: 'unassigned', note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'company.example',
          verificationLevel: 'E2',
          selfAssertedNote: '企业自述',
          knownRevocationHistory: [],
        },
        allowed: ['一般询价'],
        forbidden: ['禁止下单'],
        changes: [],
      },
    });

    const kernel = new InMemoryStalwartAdapter({ trustedAuthservId: 'mail.company.example' });
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem },
        botGatewaySharedSecret: 'v213-bot-gateway-secret',
      },
    });
    closers.push(async () => {
      await app.close();
    });

    const signJwt = (sub: string, displayName: string, email: string, role: 'manager' | 'operator') => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub,
          displayName,
          email,
          tenantId,
          legalEntityId,
          projectId,
          roles: [role],
          iat: t,
          exp: t + 45,
          jti: `jti_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // 1. Real E2E flow: 甲 sends to 乙 through BFF -> creates server-side mail_send_outbox + approval_snapshots!
    const preRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: {
        'x-torchlink-host-assertion': signJwt(
          'd06b0001-45d2-4734-bfc1-b01a1423193d',
          '甲',
          'qa-lead@company.example',
          'manager',
        ),
      },
      payload: {
        senderMode: 'human',
        recipients: ['qa-member1@company.example'],
        subject: '自建邮局模拟：甲直投乙',
        body: '乙你好，这是同企业真实本地直投邮件。',
        attachments: [],
      },
    });
    expect(preRes.statusCode).toBe(200);
    const freeze = preRes.json().primaryFreeze;
    const sendRes = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${encodeURIComponent(freeze.actionId)}/send`,
      headers: {
        'x-torchlink-host-assertion': signJwt(
          'd06b0001-45d2-4734-bfc1-b01a1423193d',
          '甲',
          'qa-lead@company.example',
          'manager',
        ),
      },
      payload: {
        approval_id: freeze.approvalId,
        expected_binding_digest: freeze.bindingDigest,
        idempotency_key: `idem_v213_live_${Date.now()}`,
        fencing_epoch: freeze.fencingEpoch,
      },
    });
    expect(sendRes.statusCode).toBe(200);
    const sentRecord = kernel.getSentEmails()[0]!;

    // 2. Real Bot Gateway send: internal Bot sends to 乙 -> creates outgoing mail_threads provenance!
    const botSendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { 'x-bot-gateway-token': 'v213-bot-gateway-secret' },
      payload: {
        botId: 'bot_prod_01',
        fencingEpoch: 1,
        action: 'send_email',
        params: {
          to: ['qa-member1@company.example'],
          subject: '本企业内部 Bot 直投通知',
          bodyText: '已完成内部报价单整理。',
        },
      },
    });
    expect(botSendRes.statusCode).toBe(200);
    const botMsgId = botSendRes.json().result.messageId as string;

    // Simulate exact Self-hosted Stalwart v0.13.3 local JMAP delivery headers: ZERO Received, ZERO Authentication-Results!
    kernel.receiveInboundExternalEmail({
      id: 'eaaaaab',
      rfc822MessageId: sentRecord.rfc822MessageId,
      fromName: 'd06b0001-45d2-4734-bfc1-b01a1423193d (qa-lead@company.example)',
      fromEmail: 'qa-lead@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      senderEmail: null,
      toEmail: 'qa-member1@company.example',
      subject: '自建邮局模拟：甲直投乙',
      bodyText: '乙你好，这是同企业真实本地直投邮件。',
      sentAtIso: '2026-12-23T02:10:00.000Z',
      attachments: [],
      rawHeaders: [
        { name: 'Delivered-To', value: 'qa-member1@company.example' },
        { name: 'From', value: '甲 <qa-lead@company.example>' },
        { name: 'To', value: 'qa-member1@company.example' },
        { name: 'Message-ID', value: sentRecord.rfc822MessageId },
      ],
    });

    // Bot Gateway local delivery with exact Self-hosted Stalwart zero-Received headers + verified provenance
    kernel.receiveInboundExternalEmail({
      id: 'in_local_bot_1',
      rfc822MessageId: botMsgId,
      fromName: '生产采购协同 Bot',
      fromEmail: 'rfq-bot@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      senderEmail: null,
      toEmail: 'qa-member1@company.example',
      subject: '本企业内部 Bot 直投通知',
      bodyText: '已完成内部报价单整理。',
      sentAtIso: '2026-12-23T02:12:00.000Z',
      attachments: [],
      rawHeaders: [
        { name: 'From', value: '生产采购协同 Bot <rfq-bot@company.example>' },
        { name: 'To', value: 'qa-member1@company.example' },
        { name: 'Message-ID', value: botMsgId },
      ],
    });

    // Positive Evidence B: single outermost trusted Authentication-Results with auth=pass + local loopback hop
    kernel.receiveInboundExternalEmail({
      id: 'in_local_authpass',
      rfc822MessageId: '<local-auth-pass-01@company.example>',
      fromName: '甲',
      fromEmail: 'qa-lead@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      senderEmail: null,
      toEmail: 'qa-member1@company.example',
      subject: '正向证据B：唯一最外层 auth=pass',
      bodyText: '经可信 Stalwart 认证提交。',
      sentAtIso: '2026-12-23T02:13:00.000Z',
      attachments: [],
      rawHeaders: [
        { name: 'Authentication-Results', value: 'mail.company.example; auth=pass' },
        { name: 'Received', value: 'from client ([127.0.0.1]) by mail.company.example with ESMTPSA id s1' },
        { name: 'From', value: '甲 <qa-lead@company.example>' },
      ],
    });

    const listRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: {
        'x-torchlink-host-assertion': signJwt(
          'd06b0002-0000-4000-8000-000000000002',
          '乙',
          'qa-member1@company.example',
          'operator',
        ),
      },
    });
    expect(listRes.statusCode).toBe(200);
    const threads = listRes.json() as Array<{
      subject: string;
      fromName: string;
      verifyLabel: string;
      verificationLevel: string;
      labels: Array<{ id: string; name: string }>;
      messages: Array<{ senderDisplay: string }>;
    }>;

    const fromLead = threads.find((t) => t.subject === '自建邮局模拟：甲直投乙');
    expect(fromLead?.fromName).toBe('甲');
    expect(fromLead?.messages[0].senderDisplay).toBe('甲');
    expect(fromLead?.labels).toEqual([{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]);
    expect(fromLead?.verifyLabel).toBe('本企业成员');
    expect(fromLead?.verificationLevel).toBe('E2');

    const fromBot = threads.find((t) => t.subject === '本企业内部 Bot 直投通知');
    expect(fromBot?.labels).toEqual([{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]);
    expect(fromBot?.verifyLabel).toBe('本企业内部 Bot');
    expect(fromBot?.verificationLevel).toBe('E2');

    const fromAuthPass = threads.find((t) => t.subject === '正向证据B：唯一最外层 auth=pass');
    expect(fromAuthPass?.labels).toEqual([{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]);
    expect(fromAuthPass?.verifyLabel).toBe('本企业成员');
    expect(fromAuthPass?.verificationLevel).toBe('E2');

    // Cross-tenant or wrong-recipient provenance check MUST strictly return false!
    expect(
      await store.hasVerifiedInternalOutboundProvenance(
        { tenantId: 'org_other_corp', legalEntityId: 'le_default_org_other_corp' },
        {
          messageId: sentRecord.rfc822MessageId,
          senderEmail: 'qa-lead@company.example',
          recipientEmail: 'qa-member1@company.example',
        },
      ),
    ).toBe(false);
    expect(
      await store.hasVerifiedInternalOutboundProvenance(
        { tenantId, legalEntityId },
        {
          messageId: sentRecord.rfc822MessageId,
          senderEmail: 'qa-lead@company.example',
          recipientEmail: 'wrong-recipient@company.example',
        },
      ),
    ).toBe(false);
  });

  it('P0/P1 全量对抗性安全回归：空头无溯源、EHLO localhost、UTF8SMTP、双重 AR 注入、多 From/双 From/空 Return-Path/不匹配 Sender、外部 E1 不升格 E2、跨租户与 Resend Webhook 全部严格拦截', async () => {
    const key = generateEd25519Keypair();
    const kid = 'torchling-v213-sec';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_prod_mail';
    const trustedMx = 'company.example';

    const store = new InMemoryTransactionalStore({
      strictTenantCheck: true,
      registeredTenants: [
        { tenantId, legalEntityId },
        { tenantId: 'org_other_corp', legalEntityId: 'le_default_org_other_corp' },
      ],
    });
    store.upsertPrincipal(
      makePrincipal({
        principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        name: '甲',
        mailboxAddress: 'qa-lead@company.example',
        corp_email: 'qa-lead@company.example',
      }),
    );
    store.upsertPrincipal(
      makePrincipal({
        principal_id: 'd06b0002-0000-4000-8000-000000000002',
        userId: 'd06b0002-0000-4000-8000-000000000002',
        username: 'qa_member1',
        name: '乙',
        mailboxId: 'mbx_qa_member1',
        mailboxAddress: 'qa-member1@company.example',
        corp_email: 'qa-member1@company.example',
      }),
    );

    const kernel = new InMemoryStalwartAdapter({ trustedAuthservId: trustedMx });

    // Direct unit checks on every P0/P1 adversarial bypass vector
    const runGate = (
      rawHeaders: Array<{ name: string; value: string }>,
      meta?: Parameters<typeof isAuthenticLocalInternalDelivery>[4],
    ) =>
      isAuthenticLocalInternalDelivery(
        rawHeaders,
        'qa-lead@company.example',
        parseTrustedInboundAuthResults(rawHeaders, trustedMx),
        trustedMx,
        meta,
      );

    // P0-1: Empty headers WITHOUT verified outbound provenance -> MUST be false (fail-closed!)
    expect(runGate([], { hasVerifiedOutboundProvenance: false })).toBe(false);
    expect(runGate([])).toBe(false);

    // P0-2a: EHLO localhost bypass attack -> MUST be false!
    expect(
      runGate(
        [
          {
            name: 'Received',
            value: 'from localhost (unknown [203.0.113.55]) by company.example with ESMTP id abc123',
          },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // P0-2b: RFC 6531 UTF8SMTP bypass attack -> MUST be false!
    expect(
      runGate(
        [
          {
            name: 'Received',
            value: 'from relay.evil.com ([198.51.100.7]) by company.example with UTF8SMTP id u1',
          },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // P0-2c: Multi-hop Received (even if first hop looks local) -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'Received', value: 'from internal ([127.0.0.1]) by company.example with ESMTPSA' },
          { name: 'Received', value: 'from external.attacker ([203.0.113.9]) by mx.evil.com with ESMTP' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1 },
      ),
    ).toBe(false);

    // P0-3a: Double Authentication-Results (external outer + inner spoofed `company.example; auth=pass`) -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'external.mx; spf=pass' },
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1 },
      ),
    ).toBe(false);

    // P0-3b: Duplicate same-trustedAuthservId Authentication-Results -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'company.example; spf=pass; dkim=pass; dmarc=pass' },
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1 },
      ),
    ).toBe(false);

    // P0-3c: Inner Authentication-Results placed AFTER a Received header -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Received', value: 'from localhost ([127.0.0.1]) by company.example with JMAP' },
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1 },
      ),
    ).toBe(false);

    // P0-4a: Multi-address From header -> MUST be false!
    expect(
      runGate(
        [
          { name: 'From', value: 'qa-lead@company.example, attacker@evil.com' },
        ],
        { fromCount: 2, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);
    expect(
      runGate(
        [
          { name: 'From', value: 'qa-lead@company.example, attacker@evil.com' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // P0-4b: Duplicate From headers -> MUST be false!
    expect(
      runGate(
        [
          { name: 'From', value: 'qa-lead@company.example' },
          { name: 'From', value: 'attacker@evil.com' },
        ],
        { fromCount: 1, rawFromHeaderCount: 2, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // P0-4c: Empty bounce Return-Path: <> -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Return-Path', value: '<>' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // P0-4d: Mismatched Sender header / JMAP sender -> MUST be false!
    expect(
      runGate(
        [
          { name: 'Sender', value: 'attacker@evil.com' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);
    expect(
      runGate([{ name: 'From', value: 'qa-lead@company.example' }], {
        fromCount: 1,
        rawFromHeaderCount: 1,
        senderEmail: 'attacker@evil.com',
        hasVerifiedOutboundProvenance: true,
      }),
    ).toBe(false);

    // P1-2: External SMTP passing SPF+DKIM+DMARC (e1Eligible=true) MUST NOT escalate to E2 internal!
    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'company.example; spf=pass; dkim=pass; dmarc=pass' },
          {
            name: 'Received',
            value: 'from mail.external-relay.com ([203.0.113.77]) by company.example with ESMTPS',
          },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: false },
      ),
    ).toBe(false);

    // End-to-end BFF verification: External SMTP with spf=pass/dkim=pass/dmarc=pass stays E1 外部来信,
    // and empty-header spoofed mail without provenance stays E0 外部来信!
    kernel.receiveInboundExternalEmail({
      id: 'atk_e1_no_escalate',
      rfc822MessageId: '<atk-e1-ext-smtp@company.example>',
      fromName: '甲',
      fromEmail: 'qa-lead@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      toEmail: 'qa-member1@company.example',
      subject: 'P1-2测试：外部SMTP域认证通过不可升格E2',
      bodyText: '经由外部中继到达，必须保持 E1 外部来信。',
      sentAtIso: '2026-12-23T02:20:00.000Z',
      attachments: [],
      rawHeaders: [
        { name: 'Authentication-Results', value: 'company.example; spf=pass; dkim=pass; dmarc=pass' },
        { name: 'Received', value: 'from relay.partner.com ([203.0.113.88]) by company.example with ESMTPS' },
        { name: 'From', value: '甲 <qa-lead@company.example>' },
      ],
    });
    kernel.receiveInboundExternalEmail({
      id: 'atk_empty_no_provenance',
      rfc822MessageId: '<forged-empty-headers@company.example>',
      fromName: '甲',
      fromEmail: 'qa-lead@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      toEmail: 'qa-member1@company.example',
      subject: 'P0-1测试：空头无溯源严禁判内部',
      bodyText: '未经 BFF 发信溯源的空头邮件必须标外部。',
      sentAtIso: '2026-12-23T02:21:00.000Z',
      attachments: [],
      rawHeaders: [],
    });

    // Resend Inbound Webhook carrying spoofed `From: qa-lead@company.example`
    const svixTimestamp = Math.floor(Date.now() / 1000);
    const webhookBody = JSON.stringify({
      type: 'email.received',
      created_at: new Date().toISOString(),
      data: { email_id: 're_spoof_v213_02', to: ['qa-member1@company.example'] },
    });
    const { webhookSecret, headers: svixHeaders } = signSvixHeaders(
      'v213-resend-secret-key-2',
      'msg_svix_v213_spoof_02',
      svixTimestamp,
      webhookBody,
    );

    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem } },
      inboundWebhook: {
        webhookSecret,
        resendApiKey: 're_test_key_v213',
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              id: 're_spoof_v213_02',
              from: '甲 <qa-lead@company.example>',
              to: ['qa-member1@company.example'],
              subject: 'Resend 外部 Webhook 冒充内部同事',
              text: '通过 Resend 外部入站冒充甲发信。',
              created_at: '2026-12-23T02:25:00.000Z',
              message_id: '<resend-spoof-v213-2@resend.dev>',
              headers: {},
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        nowSecProvider: () => svixTimestamp,
      },
    });
    closers.push(async () => {
      await app.close();
    });

    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/api/v1/webhooks/resend/inbound',
          headers: svixHeaders,
          payload: webhookBody,
        })
      ).statusCode,
    ).toBe(200);

    const t = nowSec();
    const member1Jwt = signHostAssertionJwt(
      {
        sub: 'd06b0002-0000-4000-8000-000000000002',
        displayName: '乙',
        email: 'qa-member1@company.example',
        tenantId,
        legalEntityId,
        projectId,
        roles: ['operator'],
        iat: t,
        exp: t + 45,
        jti: `jti_${crypto.randomUUID()}`,
      },
      { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
    );

    const listRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: { 'x-torchlink-host-assertion': member1Jwt },
    });
    expect(listRes.statusCode).toBe(200);
    const threads = listRes.json() as Array<{
      subject: string;
      verifyLabel: string;
      verificationLevel: string;
      labels: Array<{ id: string; name: string }>;
    }>;

    // P1-2: External SMTP stays E1 外部来信
    const e1Thread = threads.find((x) => x.subject === 'P1-2测试：外部SMTP域认证通过不可升格E2');
    expect(e1Thread?.verificationLevel).toBe('E1');
    expect(e1Thread?.verifyLabel).toBe('域认证通过 · 代表权未核实');
    expect(e1Thread?.labels.some((l) => l.id === 'tag-inbound')).toBe(true);
    expect(e1Thread?.labels.some((l) => l.id === 'tag-internal')).toBe(false);

    // P0-1: Empty headers without provenance stays E0 外部来信
    const emptyThread = threads.find((x) => x.subject === 'P0-1测试：空头无溯源严禁判内部');
    expect(emptyThread?.verificationLevel).toBe('E0');
    expect(emptyThread?.verifyLabel).toBe('普通邮箱（未核验）');
    expect(emptyThread?.labels.some((l) => l.id === 'tag-inbound')).toBe(true);

    // Resend webhook stays E0 外部来信
    const resendThread = threads.find((x) => x.subject === 'Resend 外部 Webhook 冒充内部同事');
    expect(resendThread?.verificationLevel).toBe('E0');
    expect(resendThread?.labels.some((l) => l.id === 'tag-inbound')).toBe(true);
    expect(resendThread?.labels.some((l) => l.id === 'tag-internal')).toBe(false);
  });

  it('PgBffStore SQL 严格参数化：findActiveInternalSenderByEmailInLegalEntity、hasVerifiedInternalOutboundProvenance 及并发影子防回退', async () => {
    const queries: Array<{ text: string; values: unknown[] }> = [];
    const pool: PgPoolLike = {
      async query(text: string, values: unknown[] = []) {
        queries.push({ text, values });
        if (text.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (text.includes('SELECT principal_id, user_id, tenant_id')) {
          // Existing shadow row already has real name '甲'
          return {
            rows: [
              {
                principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
                user_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
                tenant_id: 'org_acme_prod',
                legal_entity_id: 'le_default_org_acme_prod',
                username: 'sso:org_acme_prod:d06b0001-45d2-4734-bfc1-b01a1423193d:12345678',
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                display_name: '甲',
                title: '审批负责人',
                avatar_text: '甲',
                mailbox_id: 'mbx_qa_lead',
                mailbox_address: 'qa-lead@company.example',
                corp_email: 'qa-lead@company.example',
                oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
      async connect() {
        throw new Error('not used');
      },
      async end() {},
    };
    const pgStore = new PgBffStore(pool);

    // 1. Active internal sender SQL
    expect(
      await pgStore.findActiveInternalSenderByEmailInLegalEntity(
        'org_acme_prod',
        'le_default_org_acme_prod',
        'QA-Lead@Company.example',
      ),
    ).toBeNull();
    expect(queries[0].text).toContain('p.tenant_id = $1');
    expect(queries[0].text).toContain('p.legal_entity_id = $2');
    expect(queries[0].text).toContain("p.status = 'active'");
    expect(queries[1].text).toContain("b.lifecycle_state = 'active'");

    // 2. Outbound provenance SQL strictly enforces (tenant_id, legal_entity_id) + accepted_by_provider
    queries.length = 0;
    expect(
      await pgStore.hasVerifiedInternalOutboundProvenance(
        { tenantId: 'org_acme_prod', legalEntityId: 'le_default_org_acme_prod' },
        {
          messageId: '<tl-act-act_1797990391110_0_99c42a8b@company.example>',
          senderEmail: 'QA-Lead@Company.example',
          recipientEmail: 'QA-Member1@Company.example',
        },
      ),
    ).toBe(false);
    expect(queries).toHaveLength(3);
    expect(queries[0].text).toContain('FROM mail_send_outbox o');
    expect(queries[0].text).toContain("o.state = 'accepted_by_provider'");
    expect(queries[0].values).toEqual([
      'org_acme_prod',
      'le_default_org_acme_prod',
      'tl-act-act_1797990391110_0_99c42a8b@company.example',
      'qa-lead@company.example',
      'qa-member1@company.example',
    ]);
    expect(queries[1].text).toContain('FROM mail_messages m');
    expect(queries[2].text).toContain('FROM mail_threads t');

    // 3. P2-4: Concurrent fallback-only request carrying 'qa-lead' does NOT emit UPDATE overwriting '甲'
    queries.length = 0;
    const ensureRes = await pgStore.ensureHostAssertionShadowPrincipal(
      makePrincipal({ name: 'qa-lead', avatarText: 'q' }),
    );
    expect(ensureRes.ok).toBe(true);
    expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
  });
});
