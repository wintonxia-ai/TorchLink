// @vitest-environment node
import crypto from 'node:crypto';
import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildHostAssertionPrincipal,
  extractNormalizedMailboxFromClaims,
  normalizeValidMailboxEmail,
  signHostAssertionJwt,
} from '../src/auth/host-assertion';
import { createBffServer } from '../src/server';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';
import { StalwartKernelAdapter } from '../src/kernel/stalwart-kernel-adapter';
import type { PrincipalRecord } from '../src/store/types';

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

function makePrincipalRecord(overrides: Partial<PrincipalRecord>): PrincipalRecord {
  return {
    userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    tenant_id: 'org_acme_prod',
    legal_entity_id: 'le_default_org_acme_prod',
    project_id: 'default',
    username: 'qa_lead',
    passwordSalt: '',
    passwordHash: '',
    name: '甲',
    title: '测试负责人',
    orgName: '示例企业生产组织',
    avatarText: '甲',
    primaryRole: 'manager',
    roles: ['manager'],
    authorized_project_ids: [],
    mailboxId: 'mbx_qa_lead',
    mailboxAddress: 'qa-lead@company.example',
    corp_email: 'qa-lead@company.example',
    emp_no: 'QA-001',
    oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
    status: 'active',
    ...overrides,
  };
}

describe('V2.11 Host Assertion Mailbox Resolution & org_acme_prod Regression', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn();
    }
  });

  it('normalizes valid email claims with strict precedence mailboxAddress > mailbox > email > userEmail > corpEmail and rejects invalid values', () => {
    expect(normalizeValidMailboxEmail('  QA-Lead@Company.EXAMPLE  ')).toBe('qa-lead@company.example');
    expect(normalizeValidMailboxEmail('not-an-email')).toBeNull();
    expect(normalizeValidMailboxEmail('foo@localhost')).toBeNull();
    expect(normalizeValidMailboxEmail('bad@a.com\r\nBcc:evil@b.com')).toBeNull();
    expect(normalizeValidMailboxEmail('\r\nqa-lead@company.example')).toBeNull();
    expect(normalizeValidMailboxEmail('qa-lead@company.example\r\n')).toBeNull();
    expect(normalizeValidMailboxEmail('\nqa-lead@company.example\r')).toBeNull();
    expect(normalizeValidMailboxEmail('\x00qa-lead@company.example')).toBeNull();
    expect(normalizeValidMailboxEmail('a b@company.example')).toBeNull();
    expect(normalizeValidMailboxEmail('   ')).toBeNull();

    const baseClaims = {
      sub: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
      tenantId: 'org_acme_prod',
      legalEntityId: 'le_default_org_acme_prod',
      projectId: 'space:sp_prod_01',
      roles: ['manager' as const],
      iat: nowSec(),
      exp: nowSec() + 45,
      jti: 'jti-1',
    };

    // Strict precedence checks
    expect(
      extractNormalizedMailboxFromClaims({
        ...baseClaims,
        mailboxAddress: '  First@Company.example ',
        mailbox: 'second@company.example',
        email: 'third@company.example',
        userEmail: 'fourth@company.example',
        corpEmail: 'fifth@company.example',
      }),
    ).toBe('first@company.example');

    expect(
      extractNormalizedMailboxFromClaims({
        ...baseClaims,
        mailboxAddress: 'invalid-address',
        mailbox: '  Second@Company.example ',
        email: 'third@company.example',
      }),
    ).toBe('second@company.example');

    expect(
      extractNormalizedMailboxFromClaims({
        ...baseClaims,
        mailboxAddress: 'bad@localhost',
        mailbox: 'evil@a.com\nX-Inject:1',
        email: '  QA-Lead@Company.example ',
        userEmail: 'fallback@company.example',
      }),
    ).toBe('qa-lead@company.example');

    expect(
      extractNormalizedMailboxFromClaims({
        ...baseClaims,
        userEmail: '  QA-Member1@Company.example  ',
        corpEmail: 'corp@company.example',
      }),
    ).toBe('qa-member1@company.example');

    expect(
      extractNormalizedMailboxFromClaims({
        ...baseClaims,
        corpEmail: '  QA-Member2@Company.example  ',
      }),
    ).toBe('qa-member2@company.example');

    // Invalid claim with no fallback -> falls back cleanly to synthetic unprovisioned address (never trusts invalid string!)
    const builtInvalid = buildHostAssertionPrincipal({
      ...baseClaims,
      mailboxAddress: 'evil@a.com\r\nBcc:victim@b.com',
      email: 'not-an-email',
    });
    expect(builtInvalid.mailboxAddress).toBe(
      'd06b0001-45d2-4734-bfc1-b01a1423193d@company.example',
    );
  });

  it('resolves mailbox from same-tenant principals table by principal_id / user_id / oidc_subject across dynamic spaces while strictly blocking cross-tenant and disabled records', async () => {
    const store = new InMemoryTransactionalStore();
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';

    // 1. Bound by principal_id (with project_id='default', simulating PG authorized_project_ids='{}')
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        userId: 'usr_internal_qa_lead',
        oidc_subject: null,
        project_id: 'default',
        mailboxId: 'mbx_qa_lead',
        mailboxAddress: 'QA-Lead@Company.example',
      }),
    );

    // 2. Bound by user_id (different from principal_id)
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'prn_member_1',
        userId: 'd06b0002-0000-4000-8000-000000000002',
        oidc_subject: null,
        username: 'qa_member1',
        name: '乙',
        mailboxId: 'mbx_qa_member1',
        mailboxAddress: 'qa-member1@company.example',
      }),
    );

    // 3. Bound by oidc_subject
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'prn_member_2',
        userId: 'usr_internal_member_2',
        oidc_subject: 'd06b0003-0000-4000-8000-000000000003',
        username: 'qa_member2',
        name: '丙',
        mailboxId: 'mbx_qa_member2',
        mailboxAddress: 'qa-member2@company.example',
      }),
    );

    // 4. Cross-tenant principal with overlapping subject -> MUST NEVER be returned for org_acme_prod!
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b9999-cross-tenant-sub',
        userId: 'd06b9999-cross-tenant-sub',
        oidc_subject: 'd06b9999-cross-tenant-sub',
        tenant_id: 'org_other_tenant',
        legal_entity_id: 'le_default_org_other_tenant',
        username: 'other_tenant_user',
        mailboxId: 'mbx_other_secret',
        mailboxAddress: 'secret@other-tenant.com',
      }),
    );

    // 5. Same tenant, DIFFERENT legal_entity_id -> MUST NEVER be returned!
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b8888-other-le-sub',
        userId: 'd06b8888-other-le-sub',
        oidc_subject: 'd06b8888-other-le-sub',
        tenant_id: tenantId,
        legal_entity_id: 'le_subsidiary_beijing',
        username: 'other_le_user',
        mailboxId: 'mbx_other_le',
        mailboxAddress: 'subsidiary@company.example',
      }),
    );

    // 6. Disabled principal in same tenant -> MUST NEVER be returned!
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b7777-disabled-sub',
        userId: 'd06b7777-disabled-sub',
        oidc_subject: 'd06b7777-disabled-sub',
        username: 'disabled_user',
        mailboxAddress: 'disabled@company.example',
        status: 'disabled',
      }),
    );

    const foundByPrincipalId = await store.findPrincipalBySubjectInScope(
      tenantId,
      legalEntityId,
      'd06b0001-45d2-4734-bfc1-b01a1423193d',
    );
    expect(foundByPrincipalId?.mailboxAddress).toBe('QA-Lead@Company.example');

    const foundByUserId = await store.findPrincipalBySubjectInScope(
      tenantId,
      legalEntityId,
      'd06b0002-0000-4000-8000-000000000002',
    );
    expect(foundByUserId?.mailboxAddress).toBe('qa-member1@company.example');

    const foundByOidc = await store.findPrincipalBySubjectInScope(
      tenantId,
      legalEntityId,
      'd06b0003-0000-4000-8000-000000000003',
    );
    expect(foundByOidc?.mailboxAddress).toBe('qa-member2@company.example');

    expect(
      await store.findPrincipalBySubjectInScope(
        tenantId,
        legalEntityId,
        'd06b9999-cross-tenant-sub',
      ),
    ).toBeNull();
    expect(
      await store.findPrincipalBySubjectInScope(tenantId, legalEntityId, 'd06b8888-other-le-sub'),
    ).toBeNull();
    expect(
      await store.findPrincipalBySubjectInScope(tenantId, legalEntityId, 'd06b7777-disabled-sub'),
    ).toBeNull();

    // Verify buildHostAssertionPrincipal matches across dynamic Torchling space projectId
    // while keeping projectId and roles strictly authoritative from JWT
    const builtLead = buildHostAssertionPrincipal(
      {
        sub: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        tenantId,
        legalEntityId,
        projectId: 'space:sp_dynamic_workspace_42',
        roles: ['operator'],
        iat: nowSec(),
        exp: nowSec() + 45,
        jti: 'jti-lead-1',
      },
      foundByPrincipalId,
    );
    expect(builtLead.mailboxAddress).toBe('qa-lead@company.example');
    expect(builtLead.mailboxId).toBe('mbx_qa_lead');
    expect(builtLead.project_id).toBe('space:sp_dynamic_workspace_42');
    expect(builtLead.authorized_project_ids).toEqual(['space:sp_dynamic_workspace_42']);
    expect(builtLead.primaryRole).toBe('operator');
    expect(builtLead.roles).toEqual(['operator']);
  });

  it('E2E HTTP + Stalwart: resolves qa-lead@company.example via JWT email/userEmail/mailboxAddress OR same-tenant principals fallback (sync-health=synced & inbox synced), while alice@acme.example stays fail-closed', async () => {
    const prodKey = generateEd25519Keypair();
    const KID = 'torchling-prod-v211';
    const tenantId = 'org_acme_prod';
    const legalEntityId = 'le_default_org_acme_prod';
    const projectId = 'space:sp_prod_mail';

    const qaLeadAuth = `Basic ${Buffer.from('qa-lead:lead-secret').toString('base64')}`;
    const qaMember1Auth = `Basic ${Buffer.from('qa-member1:m1-secret').toString('base64')}`;
    const defaultAuth = `Basic ${Buffer.from('procurement:proc-secret').toString('base64')}`;

    const accountByAuth: Record<
      string,
      {
        accountId: string;
        email: string;
        inboundEmail?: {
          id: string;
          messageId: string;
          fromName: string;
          fromEmail: string;
          subject: string;
          body: string;
        };
      }
    > = {
      [qaLeadAuth]: {
        accountId: 'acc_qa_lead',
        email: 'qa-lead@company.example',
        inboundEmail: {
          id: 'em_qa_lead_1',
          messageId: 'msg-qa-lead-001@vendor.example',
          fromName: '恒星电气',
          fromEmail: 'sales@starlight.example',
          subject: '甲（qa-lead）真实收件箱验证邮件',
          body: '请查收最新 500kW 储能变流器技术参数与报价。',
        },
      },
      [qaMember1Auth]: {
        accountId: 'acc_qa_member1',
        email: 'qa-member1@company.example',
        inboundEmail: {
          id: 'em_qa_member1_1',
          messageId: 'msg-qa-member1-001@vendor.example',
          fromName: '北辰能源',
          fromEmail: 'quote@beichen.example',
          subject: '乙（qa-member1）真实收件箱验证邮件',
          body: '北辰能源报价已发送至 qa-member1@company.example。',
        },
      },
      [defaultAuth]: {
        accountId: 'acc_procurement_default',
        email: 'procurement@company.example',
        inboundEmail: {
          id: 'em_proc_secret',
          messageId: 'msg-proc-secret@internal.example',
          fromName: '默认采购总箱',
          fromEmail: 'secret@internal.example',
          subject: '绝不可串信给未开箱用户的默认账号邮件',
          body: '机密内容：绝不可泄露给 alice@acme.example 或未绑定用户。',
        },
      },
    };

    const mockStalwart = http.createServer((req, res) => {
      const authHeader = String(req.headers.authorization || '');
      const acct = accountByAuth[authHeader];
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
          for (const [name, , callId] of parsed.methodCalls) {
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
                {
                  accountId: acct.accountId,
                  ids: acct.inboundEmail ? [acct.inboundEmail.id] : [],
                },
                callId,
              ]);
            } else if (name === 'Email/get') {
              const e = acct.inboundEmail;
              methodResponses.push([
                'Email/get',
                {
                  accountId: acct.accountId,
                  list: e
                    ? [
                        {
                          id: e.id,
                          messageId: [e.messageId],
                          from: [{ name: e.fromName, email: e.fromEmail }],
                          to: [{ email: acct.email }],
                          subject: e.subject,
                          receivedAt: '2026-12-23T02:00:00.000Z',
                          textBody: [{ partId: '1' }],
                          bodyValues: { '1': { value: e.body } },
                          attachments: [],
                          headers: [
                            {
                              name: 'Authentication-Results',
                              value: 'mail.company.example; spf=pass; dkim=pass; dmarc=pass',
                            },
                          ],
                        },
                      ]
                    : [],
                },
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

    const store = new InMemoryTransactionalStore();
    // Seed 甲 in org_acme_prod principals table (NO email in Torchling JWT!)
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        tenant_id: tenantId,
        legal_entity_id: legalEntityId,
        project_id: 'default',
        mailboxId: 'mbx_qa_lead',
        mailboxAddress: 'qa-lead@company.example',
      }),
    );
    // Cross-tenant trap with same sub as an unbound prod user -> MUST NEVER leak!
    store.upsertPrincipal(
      makePrincipalRecord({
        principal_id: 'd06b9999-unbound-in-prod',
        userId: 'd06b9999-unbound-in-prod',
        oidc_subject: 'd06b9999-unbound-in-prod',
        tenant_id: 'org_other_corp',
        legal_entity_id: 'le_default_org_other_corp',
        username: 'trap_other_corp',
        mailboxId: 'mbx_trap',
        mailboxAddress: 'qa-lead@company.example',
      }),
    );

    const kernel = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: defaultAuth,
      serviceAuthByMailbox: {
        'qa-lead@company.example': qaLeadAuth,
        'qa-member1@company.example': qaMember1Auth,
      },
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mail.company.example',
    });

    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionPublicKeysByKid: { [KID]: prodKey.publicKeyPem },
      },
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
        { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID },
      );
    };

    // Case A: Exact Torchling V1.11.5.1 JWT (NO email claim at all, only sub=UUID) -> resolved via same-tenant principals table!
    const meLeadRes = await app.inject({
      method: 'GET',
      url: '/api/v1/session/me',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        }),
      },
    });
    expect(meLeadRes.statusCode).toBe(200);
    expect(meLeadRes.json().mailboxAddress).toBe('qa-lead@company.example');
    expect(meLeadRes.json().mailboxId).toBe('mbx_qa_lead');

    const syncLeadRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_qa_lead/sync-health',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        }),
      },
    });
    expect(syncLeadRes.statusCode).toBe(200);
    const syncLeadBody = syncLeadRes.json();
    expect(syncLeadBody.overallState).toBe('synced');
    expect(syncLeadBody.mailboxAddress).toBe('qa-lead@company.example');
    expect(syncLeadBody.directories).toHaveLength(4);
    expect(syncLeadBody.directories.every((d: { state: string }) => d.state === 'synced')).toBe(
      true,
    );

    const threadsLeadRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
        }),
      },
    });
    expect(threadsLeadRes.statusCode).toBe(200);
    const leadThreads = threadsLeadRes.json() as Array<{ subject: string }>;
    expect(leadThreads.some((t) => t.subject === '甲（qa-lead）真实收件箱验证邮件')).toBe(true);
    expect(leadThreads.some((t) => t.subject.includes('默认账号邮件'))).toBe(false);

    // Case B: JWT carrying `userEmail` (uppercase + spaces) for 乙 -> normalized & synced!
    const syncMember1Res = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_placeholder/sync-health',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'usr_qa_member1_no_db_row',
          userEmail: '  QA-Member1@Company.EXAMPLE  ',
          projectId: 'space:sp_member1',
        }),
      },
    });
    expect(syncMember1Res.statusCode).toBe(200);
    expect(syncMember1Res.json().overallState).toBe('synced');
    expect(syncMember1Res.json().mailboxAddress).toBe('qa-member1@company.example');

    const threadsMember1Res = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'usr_qa_member1_no_db_row',
          email: 'qa-member1@company.example',
          projectId: 'space:sp_member1',
        }),
      },
    });
    expect(threadsMember1Res.statusCode).toBe(200);
    const member1Threads = threadsMember1Res.json() as Array<{ subject: string }>;
    expect(member1Threads.some((t) => t.subject === '乙（qa-member1）真实收件箱验证邮件')).toBe(
      true,
    );

    // Case C: Cross-tenant principals trap (sub exists in org_other_corp, NOT org_acme_prod) ->
    // V2.12 fail-closed: MUST reject cross-tenant principal_id collision with 403 and NEVER leak qa-lead@company.example!
    const crossTenantSyncRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_any/sync-health',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'd06b9999-unbound-in-prod',
          projectId: 'space:sp_trap',
        }),
      },
    });
    expect(crossTenantSyncRes.statusCode).toBe(403);
    expect(crossTenantSyncRes.json().code).toBe('403_FORBIDDEN');
    expect(crossTenantSyncRes.json().reason).toBe('cross_tenant_collision');

    // Case C2: Genuine unbound user in org_acme_prod (no cross-tenant collision, no email claim) ->
    // 200 with fail-closed unprovisioned sync status (ZERO leakage of default account!)
    const unboundSyncRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_any/sync-health',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'd06b9999-fresh-unbound-prod',
          projectId: 'space:sp_unbound',
        }),
      },
    });
    expect(unboundSyncRes.statusCode).toBe(200);
    expect(unboundSyncRes.json().overallState).toBe('error');
    expect(unboundSyncRes.json().mailboxAddress).toBe('d06b9999-fresh-unbound-prod@company.example');
    expect(unboundSyncRes.json().summaryText).toContain('尚未开通企业邮局');

    // Case D: External unprovisioned mailbox alice@acme.example -> stays fail-closed, ZERO cross-mailbox leakage!
    const xwtSyncRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_xwt/sync-health',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'usr_admin_xwt',
          email: 'alice@acme.example',
          projectId: 'space:sp_xwt',
        }),
      },
    });
    expect(xwtSyncRes.statusCode).toBe(200);
    expect(xwtSyncRes.json().overallState).toBe('error');
    expect(xwtSyncRes.json().mailboxAddress).toBe('alice@acme.example');
    expect(xwtSyncRes.json().summaryText).toContain('尚未开通企业邮局');

    const xwtThreadsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: {
        'x-torchlink-host-assertion': signJwt({
          sub: 'usr_admin_xwt',
          email: 'alice@acme.example',
          projectId: 'space:sp_xwt',
        }),
      },
    });
    expect(xwtThreadsRes.statusCode).toBe(200);
    expect(xwtThreadsRes.json()).toEqual([]);
  });
});
