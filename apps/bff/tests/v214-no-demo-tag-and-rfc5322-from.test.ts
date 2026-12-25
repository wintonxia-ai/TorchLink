// @vitest-environment node
import crypto from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { signHostAssertionJwt } from '../src/auth/host-assertion';
import { InMemoryStalwartAdapter } from '../src/kernel/in-memory-stalwart-adapter';
import { parseTrustedInboundAuthResults } from '../src/kernel/private-calendar-sanitizer';
import {
  extractStrictSingleRfc5322Email,
  isAuthenticLocalInternalDelivery,
} from '../src/routes/mail';
import { createBffServer } from '../src/server';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';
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
    orgName: '通用企业组织',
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

describe('V2.14 清除默认演示业务标签与 RFC 5322 From 头严格提取加固', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn();
    }
  });

  it('任务 1：动态 space:* 租户下普通内部发信与外部发信在已发送/收件列表中均为 0「储能变流器询价」误打业务标签', async () => {
    const key = generateEd25519Keypair();
    const kid = 'v214-no-demo-tag-key';
    const tenantId = 'org_generic_prod';
    const legalEntityId = 'le_default_org_generic_prod';
    const projectId = 'space:sp_generic_workspace_01';

    const store = new InMemoryTransactionalStore();
    store.upsertPrincipal(
      makePrincipal({
        tenant_id: tenantId,
        legal_entity_id: legalEntityId,
        project_id: projectId,
        authorized_project_ids: [projectId],
        principal_id: 'u_jia_001',
        userId: 'u_jia_001',
        username: 'qa_lead',
        name: '甲',
        mailboxId: 'mbx_qa_lead',
        mailboxAddress: 'qa-lead@company.example',
        corp_email: 'qa-lead@company.example',
      }),
    );
    store.upsertPrincipal(
      makePrincipal({
        tenant_id: tenantId,
        legal_entity_id: legalEntityId,
        project_id: projectId,
        authorized_project_ids: [projectId],
        principal_id: 'u_yi_002',
        userId: 'u_yi_002',
        username: 'qa_member1',
        name: '乙',
        mailboxId: 'mbx_qa_member1',
        mailboxAddress: 'qa-member1@company.example',
        corp_email: 'qa-member1@company.example',
      }),
    );

    const kernel = new InMemoryStalwartAdapter({ trustedAuthservId: 'company.example' });
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionPublicKeysByKid: { [kid]: key.publicKeyPem } },
    });
    closers.push(async () => {
      await app.close();
    });

    const signYiJwt = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: 'u_yi_002',
          displayName: '乙',
          email: 'qa-member1@company.example',
          tenantId,
          legalEntityId,
          projectId,
          roles: ['operator'],
          iat: t,
          exp: t + 60,
          jti: `jti_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };
    const signJiaJwt = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: 'u_jia_001',
          displayName: '甲',
          email: 'qa-lead@company.example',
          tenantId,
          legalEntityId,
          projectId,
          roles: ['manager'],
          iat: t,
          exp: t + 60,
          jti: `jti_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: key.privateKeyPem, kid },
      );
    };

    // 乙 sends two ordinary internal test emails to 甲 + one ordinary external email
    const sendCases = [
      { to: 'qa-lead@company.example', subject: '内部测试邮件 1', body: '你好，这是一封普通内部测试邮件。' },
      { to: 'qa-lead@company.example', subject: '内部测试邮件 2', body: '第二封普通内部同步，不含任何业务关键词。' },
      { to: 'partner@external-corp.example', subject: '日常日程确认', body: '请问明天下午三点方便通话吗？' },
    ];

    for (let idx = 0; idx < sendCases.length; idx += 1) {
      const sc = sendCases[idx]!;
      const preRes = await app.inject({
        method: 'POST',
        url: '/api/v1/mail/actions/pre-send-check',
        headers: { 'x-torchlink-host-assertion': signYiJwt() },
        payload: {
          senderMode: 'human',
          recipients: [sc.to],
          subject: sc.subject,
          body: sc.body,
          attachments: [],
        },
      });
      expect(preRes.statusCode).toBe(200);
      const pre = preRes.json() as {
        canSendImmediately: boolean;
        primaryFreeze: {
          actionId: string;
          approvalId: string;
          bindingDigest: string;
          fencingEpoch: number;
        };
      };
      expect(pre.canSendImmediately).toBe(true);

      const sendRes = await app.inject({
        method: 'POST',
        url: `/api/v1/mail/actions/${encodeURIComponent(pre.primaryFreeze.actionId)}/send`,
        headers: { 'x-torchlink-host-assertion': signYiJwt() },
        payload: {
          approval_id: pre.primaryFreeze.approvalId,
          expected_binding_digest: pre.primaryFreeze.bindingDigest,
          idempotency_key: `idem_v214_${idx}_${crypto.randomUUID()}`,
          fencing_epoch: pre.primaryFreeze.fencingEpoch,
        },
      });
      expect(sendRes.statusCode).toBe(200);
      const sentBody = sendRes.json() as {
        blocked: boolean;
        createdThreads: Array<{
          subject: string;
          labels: Array<{ id: string; name: string }>;
        }>;
      };
      expect(sentBody.blocked).toBe(false);
      expect(sentBody.createdThreads).toHaveLength(1);
      // MUST have empty labels — ZERO hardcoded demo business tag!
      expect(sentBody.createdThreads[0]!.labels).toEqual([]);
    }

    // Verify 乙's Sent list & All threads have ZERO 储能变流器询价 / tag-pcs
    const yiSentRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads?folder=sent',
      headers: { 'x-torchlink-host-assertion': signYiJwt() },
    });
    expect(yiSentRes.statusCode).toBe(200);
    const yiSentThreads = yiSentRes.json() as Array<{
      subject: string;
      labels: Array<{ id: string; name: string }>;
    }>;
    expect(yiSentThreads).toHaveLength(3);
    for (const thread of yiSentThreads) {
      expect(thread.labels).toEqual([]);
      expect(JSON.stringify(thread.labels)).not.toContain('储能变流器询价');
      expect(JSON.stringify(thread.labels)).not.toContain('tag-pcs');
    }

    // Deliver the two internal emails to 甲's inbox (including a legacy RFC 2047 display name with embedded email!)
    const sentRecords = kernel.getSentEmails();
    expect(sentRecords).toHaveLength(3);
    kernel.receiveInboundExternalEmail({
      id: 'in_v214_1',
      rfc822MessageId: sentRecords[0]!.rfc822MessageId,
      fromName: '乙',
      fromEmail: 'qa-member1@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      senderEmail: null,
      toEmail: 'qa-lead@company.example',
      subject: sendCases[0]!.subject,
      bodyText: sendCases[0]!.body,
      sentAtIso: '2026-12-23T06:20:00.000Z',
      attachments: [],
      rawHeaders: [
        { name: 'From', value: '乙 <qa-member1@company.example>' },
        { name: 'To', value: 'qa-lead@company.example' },
        { name: 'Message-ID', value: sentRecords[0]!.rfc822MessageId },
      ],
    });
    kernel.receiveInboundExternalEmail({
      id: 'in_v214_2',
      rfc822MessageId: sentRecords[1]!.rfc822MessageId,
      fromName: 'd06b0002-0000-4000-8000-000000000002（qa-member1@company.example）',
      fromEmail: 'qa-member1@company.example',
      fromCount: 1,
      rawFromHeaderCount: 1,
      senderEmail: null,
      toEmail: 'qa-lead@company.example',
      subject: sendCases[1]!.subject,
      bodyText: sendCases[1]!.body,
      sentAtIso: '2026-12-23T06:21:00.000Z',
      attachments: [],
      rawHeaders: [
        {
          name: 'From',
          value:
            '"=?utf-8?Q?d06b0002-0000-4000-8000-000000000002=EF=BC=88qa-member1@company.example=EF=BC=89?=" <qa-member1@company.example>',
        },
        { name: 'To', value: 'qa-lead@company.example' },
        { name: 'Message-ID', value: sentRecords[1]!.rfc822MessageId },
      ],
    });

    // Verify 甲's Inbox receives both internal emails cleanly without any demo vertical tag
    const jiaInboxRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads?folder=inbox',
      headers: { 'x-torchlink-host-assertion': signJiaJwt() },
    });
    expect(jiaInboxRes.statusCode).toBe(200);
    const jiaInboxThreads = jiaInboxRes.json() as Array<{
      subject: string;
      labels: Array<{ id: string; name: string }>;
    }>;
    expect(jiaInboxThreads.length).toBeGreaterThanOrEqual(2);
    for (const thread of jiaInboxThreads) {
      expect(thread.labels.some((l) => l.id === 'tag-pcs' || l.name.includes('储能变流器'))).toBe(
        false,
      );
      expect(thread.labels).toEqual([{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]);
    }
  });

  it('任务 3a：extractStrictSingleRfc5322Email 精确识别 RFC 2047 / 引号 / 注释内含邮箱的单发件人，并严格 fail-closed 拦截全部畸形与多地址变体', () => {
    // --- Legitimate single-mailbox From headers (MUST extract exact single normalized email) ---
    expect(
      extractStrictSingleRfc5322Email(
        '"=?utf-8?Q?d06b0001-45d2-4734-bfc1-b01a1423193d=EF=BC=88qa-lead@company.example=EF=BC=89?=" <qa-lead@company.example>',
      ),
    ).toBe('qa-lead@company.example');
    expect(
      extractStrictSingleRfc5322Email(
        '=?utf-8?Q?d06b0001-45d2=EF=BC=88qa-lead@company.example=EF=BC=89?= <qa-lead@company.example>',
      ),
    ).toBe('qa-lead@company.example');
    expect(
      extractStrictSingleRfc5322Email(
        '=?UTF-8?B?55Sy77yIcWEtbGVhZEB0b3JjaGxpbmcuY29t77yJ?= <qa-lead@company.example>',
      ),
    ).toBe('qa-lead@company.example');
    expect(
      extractStrictSingleRfc5322Email('"Alice (alice@company.example)" <alice@company.example>'),
    ).toBe('alice@company.example');
    expect(
      extractStrictSingleRfc5322Email(
        '"Alice \\"fake@evil.com\\" \\\\ Ops" <alice@company.example>',
      ),
    ).toBe('alice@company.example');
    expect(
      extractStrictSingleRfc5322Email('Alice (alice@company.example) <alice@company.example>'),
    ).toBe('alice@company.example');
    expect(
      extractStrictSingleRfc5322Email(
        'Alice (outer (nested@evil.com) comment) <alice@company.example>',
      ),
    ).toBe('alice@company.example');
    expect(
      extractStrictSingleRfc5322Email('qa-lead@company.example (Display other@evil.com)'),
    ).toBe('qa-lead@company.example');
    expect(extractStrictSingleRfc5322Email('qa-lead@company.example')).toBe('qa-lead@company.example');
    expect(
      extractStrictSingleRfc5322Email('"Alice (alice@company.example)"\r\n <alice@company.example>'),
    ).toBe('alice@company.example');
    expect(extractStrictSingleRfc5322Email('甲 <QA-LEAD@COMPANY.EXAMPLE>')).toBe(
      'qa-lead@company.example',
    );

    // --- Adversarial / malformed fail-closed rejections (ALL MUST return null) ---
    const mustReject: string[] = [
      // Unclosed quotes / escaped trailing quote
      '"Alice <qa-lead@company.example>',
      '"Alice\\" <qa-lead@company.example>',
      '"Alice" "Unclosed <qa-lead@company.example>',
      // Unclosed or stray angle brackets / nested angle brackets
      'Alice <qa-lead@company.example',
      'Alice qa-lead@company.example>',
      '<<qa-lead@company.example>>',
      '<>',
      // Unclosed or stray parentheses
      'Alice (alice@company.example <qa-lead@company.example>',
      'Alice (nested (inner@evil.com) <qa-lead@company.example>',
      'Alice alice@company.example) <qa-lead@company.example>',
      'Alice (trailing escape\\',
      // Comma-separated multi-address lists outside quotes/comments
      'qa-lead@company.example, attacker@evil.com',
      '"A" <qa-lead@company.example>, "B" <attacker@evil.com>',
      '"Alice" <qa-lead@company.example>,',
      ', <qa-lead@company.example>',
      // Multiple angle-bracketed addresses
      '<qa-lead@company.example> <attacker@evil.com>',
      '"A" <qa-lead@company.example> <attacker@evil.com>',
      // Bare email + angle-bracketed address (unquoted `@` outside quotes/comments/encoded-word)
      'qa-lead@company.example <attacker@evil.com>',
      'attacker@evil.com <qa-lead@company.example>',
      'a@x <qa-lead@company.example>',
      'qa-lead@company.example <qa-lead@company.example>',
      // Trailing tokens after `>`
      '<qa-lead@company.example> attacker@evil.com',
      '<qa-lead@company.example> "Extra"',
      '<qa-lead@company.example> =?utf-8?Q?extra?=',
      // RFC 5322 group syntax (populated or empty)
      'Team: qa-lead@company.example, attacker@evil.com;',
      'Team: qa-lead@company.example;',
      'Team:;',
      // Bare multi-token or encoded-word abuse
      'qa-lead@company.example attacker@evil.com',
      'Alice qa-lead@company.example',
      '=?utf-8?Q?qa-lead@company.example?=',
      '=?utf-8?Q?foo?=attacker@evil.com <qa-lead@company.example>',
      'attacker@evil.com=?utf-8?Q?foo?= <qa-lead@company.example>',
      // Obsolete source-route inside angle brackets
      '<@relay.evil.com:qa-lead@company.example>',
      // Raw CR/LF header injection / empty
      'qa-lead@company.example\r\nFrom: attacker@evil.com',
      'qa-lead@company.example\nFrom: attacker@evil.com',
      '',
      '   ',
    ];

    for (const bad of mustReject) {
      expect(extractStrictSingleRfc5322Email(bad), `Expected reject for: ${JSON.stringify(bad)}`).toBeNull();
    }
  });

  it('任务 3b：isAuthenticLocalInternalDelivery 放行单发件人含邮箱显示名，并 100% 拒绝所有多地址/畸形 From、多 From、畸形 Return-Path 与不匹配 Sender', () => {
    const trustedMx = 'company.example';
    const runGate = (
      rawHeaders: Array<{ name: string; value: string }>,
      fromEmail = 'qa-lead@company.example',
      meta: Parameters<typeof isAuthenticLocalInternalDelivery>[4] = {
        fromCount: 1,
        rawFromHeaderCount: 1,
        hasVerifiedOutboundProvenance: true,
      },
    ) =>
      isAuthenticLocalInternalDelivery(
        rawHeaders,
        fromEmail,
        parseTrustedInboundAuthResults(rawHeaders, trustedMx),
        trustedMx,
        meta,
      );

    // Legitimate single-mailbox From headers with `@domain` inside quoted / RFC 2047 / comment display name
    expect(
      runGate([
        {
          name: 'From',
          value:
            '"=?utf-8?Q?d06b0001-45d2-4734-bfc1-b01a1423193d=EF=BC=88qa-lead@company.example=EF=BC=89?=" <qa-lead@company.example>',
        },
      ]),
    ).toBe(true);

    expect(
      runGate([
        {
          name: 'From',
          value: '=?utf-8?Q?d06b0001-...=EF=BC=88qa-lead@company.example=EF=BC=89?= <qa-lead@company.example>',
        },
        { name: 'Return-Path', value: '<qa-lead@company.example>' },
        { name: 'Sender', value: '"Lead (qa-lead@company.example)" <qa-lead@company.example>' },
      ]),
    ).toBe(true);

    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          {
            name: 'From',
            value: '"Alice (alice@company.example)" <alice@company.example>',
          },
        ],
        'alice@company.example',
        { fromCount: 1, rawFromHeaderCount: 1, hasVerifiedOutboundProvenance: false },
      ),
    ).toBe(true);

    expect(
      runGate(
        [
          {
            name: 'From',
            value: 'Alice (alice@company.example) <alice@company.example>',
          },
        ],
        'alice@company.example',
      ),
    ).toBe(true);

    // Every adversarial/malformed From variant MUST fail closed even with provenance + auth=pass!
    const adversarialFroms = [
      '"Unclosed <qa-lead@company.example>',
      'Alice <qa-lead@company.example',
      'Alice qa-lead@company.example>',
      'Alice (unclosed <qa-lead@company.example>',
      'qa-lead@company.example, attacker@evil.com',
      '"A" <qa-lead@company.example>, "B" <attacker@evil.com>',
      '<qa-lead@company.example> <attacker@evil.com>',
      'attacker@evil.com <qa-lead@company.example>',
      'qa-lead@company.example <attacker@evil.com>',
      'Team: qa-lead@company.example, attacker@evil.com;',
      'Team:;',
    ];

    for (const badFrom of adversarialFroms) {
      expect(
        runGate([
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'From', value: badFrom },
        ]),
        `Expected isAuthenticLocalInternalDelivery=false for From=${JSON.stringify(badFrom)}`,
      ).toBe(false);
    }

    // Multiple From headers -> MUST fail closed
    expect(
      runGate(
        [
          { name: 'Authentication-Results', value: 'company.example; auth=pass' },
          { name: 'From', value: 'qa-lead@company.example' },
          { name: 'From', value: 'qa-lead@company.example' },
        ],
        'qa-lead@company.example',
        { fromCount: 1, rawFromHeaderCount: 2, hasVerifiedOutboundProvenance: true },
      ),
    ).toBe(false);

    // Malformed / mismatched Return-Path -> MUST fail closed
    for (const badRp of ['<>', '<qa-lead@company.example', 'qa-lead@company.example>', '<attacker@evil.com>', '<<qa-lead@company.example>>']) {
      expect(
        runGate([
          { name: 'From', value: 'qa-lead@company.example' },
          { name: 'Return-Path', value: badRp },
        ]),
        `Expected reject for Return-Path=${JSON.stringify(badRp)}`,
      ).toBe(false);
    }

    // Malformed / mismatched Sender -> MUST fail closed
    for (const badSender of [
      'attacker@evil.com',
      'qa-lead@company.example, attacker@evil.com',
      'a@x <qa-lead@company.example>',
      'Team:;',
    ]) {
      expect(
        runGate([
          { name: 'From', value: 'qa-lead@company.example' },
          { name: 'Sender', value: badSender },
        ]),
        `Expected reject for Sender=${JSON.stringify(badSender)}`,
      ).toBe(false);
    }
  });
});
