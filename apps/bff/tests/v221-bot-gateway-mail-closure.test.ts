// @vitest-environment node
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { MailThread } from '@torchlink/core-sdk';
import {
  createBffServer,
  extractPlainTextFromHtml,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  sanitizeOutgoingHtml,
  signHostAssertionJwt,
  StalwartKernelAdapter,
} from '../src';

const TEST_HS256_SECRET = 'torchlink-v221-bot-gateway-mail-closure-secret-32ch!';

function makeHostToken(scope: { tenantId: string; legalEntityId: string; projectId: string }) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: `usr_v221_${scope.tenantId}_${scope.legalEntityId}`,
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      roles: ['manager'],
      name: '企业管理员',
      orgName: '测试企业有限公司',
      iat: now,
      exp: now + 60,
      jti: `jti_v221_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

async function createAndIssueBot(
  app: Awaited<ReturnType<typeof createBffServer>>['app'],
  scope: { tenantId: string; legalEntityId: string; projectId: string },
  name: string,
  mailbox: string,
  role = '增长运营',
  approve = true,
): Promise<{ botId: string; credential?: string }> {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/v1/bots',
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    payload: { name, role, mailbox },
  });
  expect(createRes.statusCode).toBe(200);
  const botId = (createRes.json() as { id: string }).id;

  if (!approve) {
    return { botId };
  }

  const approveRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/approve`,
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
  });
  expect(approveRes.statusCode).toBe(200);

  const issueRes = await app.inject({
    method: 'POST',
    url: `/api/v1/bots/${botId}/gateway-token/issue`,
    headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    payload: { label: `v221-${name}` },
  });
  expect(issueRes.statusCode).toBe(200);
  const credential = (issueRes.json() as { gatewayToken: string }).gatewayToken;
  return { botId, credential };
}

function buildThread(overrides: Partial<MailThread> & { id: string }): MailThread {
  return {
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '合作方',
    fromEmail: 'partner@vendor.example',
    participants: ['partner@vendor.example', 'bot-a@company.example'],
    timeLabel: '10:00',
    subject: '合作沟通',
    snippet: '摘要内容',
    verificationLevel: 'E1',
    verifyLabel: '域认证通过 · 代表权未核实',
    botHandling: true,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: `msg_${overrides.id}`,
        outgoing: false,
        senderDisplay: '合作方',
        senderEmail: 'partner@vendor.example',
        to: ['bot-a@company.example'],
        cc: ['observer@vendor.example'],
        rfcMessageId: `<${overrides.id}@vendor.example>`,
        timeLabel: '10:00',
        sentAtIso: '2026-12-28T02:00:00.000Z',
        bodyText: '这是一封测试邮件正文。',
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
    ...overrides,
  };
}

describe('TorchLink V2.21 BFF: Bot Gateway Mail & Contacts Full Closure (Wave 1)', () => {
  it('supports update_thread (unread/archived/starred/pending/labels sanitization & audit) with strict cross-Bot/cross-human/cross-tenant 403/404 isolation', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = { tenantId: 'tnt_v221_upd', legalEntityId: 'le_v221_upd', projectId: 'proj_a' };
    const scopeOther = { tenantId: 'tnt_v221_other', legalEntityId: 'le_v221_other', projectId: 'proj_x' };

    try {
      const botA = await createAndIssueBot(app, scopeA, 'BotA', 'bot-a@company.example');
      const botB = await createAndIssueBot(app, scopeA, 'BotB', 'bot-b@company.example');

      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'm_upd_bot_a',
          botId: botA.botId,
          botName: 'BotA',
          participants: ['partner@vendor.example', 'bot-a@company.example'],
        }),
      );
      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'm_upd_bot_b',
          botId: botB.botId,
          botName: 'BotB',
          participants: ['partner@vendor.example', 'bot-b@company.example'],
        }),
      );
      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'm_upd_human',
          botId: undefined,
          botName: undefined,
          botHandling: false,
          participants: ['ceo@company.example', 'partner@vendor.example'],
        }),
      );
      await store.saveMailThread(
        scopeOther,
        buildThread({
          id: 'm_upd_other_tenant',
          botId: 'bot_other',
          participants: ['bot-other@other.example'],
        }),
      );

      // 1. Missing mutation fields -> 400
      const emptyUpdateRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'update_thread', params: { threadId: 'm_upd_bot_a' } },
      });
      expect(emptyUpdateRes.statusCode).toBe(400);

      // 2. >10 labels -> 400
      const tooManyLabelsRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'update_thread',
          params: {
            threadId: 'm_upd_bot_a',
            addLabels: Array.from({ length: 11 }, (_, idx) => `L${idx}`),
          },
        },
      });
      expect(tooManyLabelsRes.statusCode).toBe(400);

      // 3. Valid update: mark read, archived, starred, not pending, add sanitized labels (strips control chars & truncates length), remove label
      const longLabel = `  \x00\x07紧急跟进_${'A'.repeat(60)}  `;
      const updRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'update_thread',
          params: {
            threadId: 'm_upd_bot_a',
            unread: false,
            archived: true,
            starred: true,
            pending: false,
            addLabels: ['高优客户', longLabel],
            removeLabels: ['外部来信'],
          },
        },
      });
      expect(updRes.statusCode).toBe(200);
      const updResult = updRes.json().result as {
        threadId: string;
        folder: string;
        unread: boolean;
        archived: boolean;
        starred: boolean;
        pending: boolean;
        labels: Array<{ id: string; name: string }>;
      };
      expect(updResult.folder).toBe('archived');
      expect(updResult.unread).toBe(false);
      expect(updResult.archived).toBe(true);
      expect(updResult.starred).toBe(true);
      expect(updResult.pending).toBe(false);
      expect(updResult.labels.some((l) => l.name === '高优客户')).toBe(true);
      expect(updResult.labels.some((l) => l.name === '外部来信')).toBe(false);
      const sanitizedLong = updResult.labels.find((l) => l.name.startsWith('紧急跟进_'));
      expect(sanitizedLong).toBeDefined();
      expect(sanitizedLong!.name.length).toBeLessThanOrEqual(40);
      expect(/[\x00-\x1f\x7f]/.test(sanitizedLong!.name)).toBe(false);

      // Unarchive -> restores to inbox
      const unarchiveRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'update_thread',
          params: { threadId: 'm_upd_bot_a', archived: false },
        },
      });
      expect(unarchiveRes.statusCode).toBe(200);
      expect(unarchiveRes.json().result.folder).toBe('inbox');

      // Audit event recorded
      const audits = await store.listAuditEvents(scopeA);
      expect(audits.some((a) => a.eventType === 'bot_gateway.update_thread' && a.resourceId === 'm_upd_bot_a')).toBe(
        true,
      );

      // 4. Cross-Bot (403), human private thread (403), cross-tenant thread (404)
      for (const [tid, expectedStatus] of [
        ['m_upd_bot_b', 403],
        ['m_upd_human', 403],
        ['m_upd_other_tenant', 404],
      ] as const) {
        const res = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: { action: 'update_thread', params: { threadId: tid, unread: false } },
        });
        expect(res.statusCode).toBe(expectedStatus);
      }
    } finally {
      await app.close();
    }
  });

  it('closes full draft lifecycle: create_draft preserves sanitized bodyHtml, read_draft & delete_draft enforce strict isolation, send_email(draftId) auto-backfills without bypassing risk guardrail', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v221_drf', legalEntityId: 'le_v221_drf', projectId: 'proj_drf' };

    try {
      const botA = await createAndIssueBot(app, scope, 'BotA', 'bot-a@company.example');
      const botB = await createAndIssueBot(app, scope, 'BotB', 'bot-b@company.example');

      // Seed a human draft in same scope to test isolation
      await store.saveDraft(
        scope,
        {
          id: 'draft_human_private',
          mode: 'new',
          senderMode: 'human',
          to: 'secret@partner.example',
          subject: '人类机密草稿',
          body: '仅人类可见',
          attachments: [],
          updatedAt: new Date().toISOString(),
        },
        'prn_human_1',
      );

      // 1. create_draft with bodyHtml (dangerous <script> stripped, safe HTML kept)
      const createRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'create_draft',
          params: {
            to: ['buyer@partner.example'],
            cc: ['cc@partner.example'],
            subject: 'V2.21 富文本草稿测试',
            bodyText: '您好，请查阅本周进度。',
            bodyHtml: '<p>您好，请查阅<strong>本周进度</strong>。</p><script>alert(1)</script>',
          },
        },
      });
      expect(createRes.statusCode).toBe(200);
      const draftId = createRes.json().result.draftId as string;
      expect(createRes.json().result.bodyHtml).toContain('<strong>本周进度</strong>');
      expect(createRes.json().result.bodyHtml).not.toContain('<script>');

      // 2. read_draft returns full draft including sanitized bodyHtml
      const readRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_draft', params: { draftId } },
      });
      expect(readRes.statusCode).toBe(200);
      const draftData = readRes.json().result as {
        draftId: string;
        to: string[];
        cc: string[];
        subject: string;
        bodyText: string;
        bodyHtml: string;
        approvedByHuman: boolean;
        highRiskStatus: string;
      };
      expect(draftData.draftId).toBe(draftId);
      expect(draftData.to).toEqual(['buyer@partner.example']);
      expect(draftData.cc).toEqual(['cc@partner.example']);
      expect(draftData.bodyHtml).toContain('<strong>本周进度</strong>');
      expect(draftData.bodyHtml).not.toContain('<script>');
      expect(draftData.approvedByHuman).toBe(false);
      expect(draftData.highRiskStatus).toBe('none');

      // 3. Cross-Bot read_draft / delete_draft / send_email(draftId) -> 403; human draft -> 403
      for (const act of ['read_draft', 'delete_draft'] as const) {
        const crossBot = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botB.credential}` },
          payload: { action: act, params: { draftId } },
        });
        expect(crossBot.statusCode).toBe(403);

        const humanDraftRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: { action: act, params: { draftId: 'draft_human_private' } },
        });
        expect(humanDraftRes.statusCode).toBe(403);
      }

      // 4. send_email with ONLY draftId (omitting to/cc/subject/bodyText/bodyHtml) -> auto-backfills & sends & deletes draft!
      const sendByDraftRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'send_email', params: { draftId } },
      });
      expect(sendByDraftRes.statusCode).toBe(200);
      expect(sendByDraftRes.json().result.to).toEqual(['buyer@partner.example']);
      expect(sendByDraftRes.json().result.cc).toEqual(['cc@partner.example']);
      expect(sendByDraftRes.json().result.subject).toBe('V2.21 富文本草稿测试');
      const sentRecords = kernel.getSentEmails();
      expect(sentRecords).toHaveLength(1);
      expect(sentRecords[0]!.bodyHtml).toContain('<strong>本周进度</strong>');

      // Draft auto-deleted after send
      const readAfterSend = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_draft', params: { draftId } },
      });
      expect(readAfterSend.statusCode).toBe(404);

      // 5. High-risk draft sent via send_email(draftId) MUST STILL trigger risk guardrail (never bypassed!)
      const riskyDraftRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'create_draft',
          params: {
            to: ['vendor@partner.example'],
            subject: '付款账号变更通知',
            bodyText: '请立即打款并变更收款账号至新账户。',
            bodyHtml: '<p>请<strong>变更收款账号</strong></p>',
          },
        },
      });
      const riskyDraftId = riskyDraftRes.json().result.draftId as string;

      const blockedSendRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'send_email', params: { draftId: riskyDraftId } },
      });
      expect(blockedSendRes.statusCode).toBe(200);
      expect(blockedSendRes.json().blockedByRiskPolicy).toBe(true);
      expect(kernel.getSentEmails()).toHaveLength(1); // still 1 — NOT sent!

      // read_draft exposes highRiskStatus & pauseReason & triggeredPhrase
      const readRiskyRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_draft', params: { draftId: riskyDraftId } },
      });
      expect(readRiskyRes.statusCode).toBe(200);
      expect(readRiskyRes.json().result.highRiskStatus).toBe('blocked_for_review');
      expect(readRiskyRes.json().result.pauseReason).toBeTruthy();
      expect(readRiskyRes.json().result.triggeredPhrase).toBeTruthy();

      // 6. delete_draft deletes Bot-owned draft and writes audit event
      const delRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'delete_draft', params: { draftId: riskyDraftId } },
      });
      expect(delRes.statusCode).toBe(200);
      expect(delRes.json().result.deleted).toBe(true);

      const audits = await store.listAuditEvents(scope);
      expect(
        audits.some((a) => a.eventType === 'bot_gateway.delete_draft' && a.resourceId === riskyDraftId),
      ).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('projects active same-legal-entity internal_bot peers in list_contacts while hiding disabled/pending Bots and isolating cross-legal-entity/cross-tenant entities', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeMain = { tenantId: 'tnt_v221_cnt', legalEntityId: 'le_shanghai', projectId: 'proj_1' };
    const scopeSameLeOtherProj = { tenantId: 'tnt_v221_cnt', legalEntityId: 'le_shanghai', projectId: 'proj_2' };
    const scopeOtherLe = { tenantId: 'tnt_v221_cnt', legalEntityId: 'le_beijing', projectId: 'proj_1' };

    try {
      const botSelf = await createAndIssueBot(app, scopeMain, '增长助手', 'growth@sh.example', '增长运营');
      const botPeer = await createAndIssueBot(
        app,
        scopeSameLeOtherProj,
        '法务审核官',
        'legal-review@sh.example',
        '合同法务审核',
      );
      await createAndIssueBot(app, scopeMain, '待审批Bot', 'pending@sh.example', '待审', false);
      await createAndIssueBot(app, scopeOtherLe, '北京法务Bot', 'legal@bj.example', '法务');

      await store.saveContact(scopeMain, {
        id: 'cnt_vendor_1',
        group: 'vendor',
        kind: 'person',
        name: '王经理',
        org: '华星供应链有限公司',
        roleLabel: '销售总监',
        identifiers: [
          {
            id: 'id_v1',
            email: 'wang@huaxing.example',
            status: 'primary',
            effectiveFrom: '2026-01-01',
            verifiedByReview: true,
          },
        ],
        regularPhones: [],
        verificationLevel: 'E1',
        verifyLabel: '已核验供应商',
        verifyEvidence: [],
        tags: ['核心供应商'],
        note: '储能核心供应商',
      });

      // 1. type='internal_bot' returns active peer Bot (excluding self, pending, and other legal entity)
      const intRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botSelf.credential}` },
        payload: {
          action: 'list_contacts',
          params: { type: 'internal_bot', search: '法务', limit: 20 },
        },
      });
      expect(intRes.statusCode).toBe(200);
      const intContacts = intRes.json().result.contacts as Array<{
        internalBotId?: string;
        primaryEmail: string;
        group: string;
      }>;
      expect(intContacts).toHaveLength(1);
      expect(intContacts[0]!.internalBotId).toBe(botPeer.botId);
      expect(intContacts[0]!.primaryEmail).toBe('legal-review@sh.example');
      expect(intContacts[0]!.group).toBe('internal_bot');

      // 2. type='external' excludes internal_bot
      const extRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botSelf.credential}` },
        payload: {
          action: 'list_contacts',
          params: { type: 'external', search: '华星', limit: 100 },
        },
      });
      expect(extRes.statusCode).toBe(200);
      const extContacts = extRes.json().result.contacts as Array<{ primaryEmail: string; group: string }>;
      expect(extContacts).toHaveLength(1);
      expect(extContacts[0]!.primaryEmail).toBe('wang@huaxing.example');
      expect(extContacts[0]!.group).toBe('vendor');
    } finally {
      await app.close();
    }
  });

  it('extracts plain text safely from HTML-only Stalwart inbound emails (O(N), strips script/style/noscript/head, ReDoS-proof) and verifies same-enterprise E2 internal delivery on Bot inbound sync', async () => {
    // 1. Direct O(N) anti-ReDoS test on 300KB adversarial malformed unclosed HTML
    const adversarialHtml = `${'<div data-x="1" '.repeat(15_000)}<script>var evil = 1;</script><p>真实正文 &amp; 报价 &lt;100万&gt;</p><style>.a{color:red}</style>`;
    const startMs = Date.now();
    const extracted = extractPlainTextFromHtml(adversarialHtml);
    const elapsedMs = Date.now() - startMs;
    expect(elapsedMs).toBeLessThan(300);
    expect(extracted).toContain('真实正文 & 报价 <100万>');
    expect(extracted).not.toContain('evil');
    expect(extracted).not.toContain('color:red');

    // 2. StalwartKernelAdapter.listInboundMessages requests htmlBody + fetchHTMLBodyValues + limit=50 + cc
    let capturedQueryLimit = 0;
    let capturedGetArgs: Record<string, unknown> = {};
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/.well-known/jmap')) {
        return new Response(
          JSON.stringify({
            apiUrl: 'http://127.0.0.1:8080/jmap/',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_1' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        methodCalls: Array<[string, Record<string, unknown>, string]>;
      };
      const responses: Array<[string, Record<string, unknown>, string]> = [];
      for (const [method, args, callId] of reqBody.methodCalls) {
        if (method === 'Mailbox/get') {
          responses.push(['Mailbox/get', { list: [{ id: 'mb_inbox', role: 'inbox' }] }, callId]);
        } else if (method === 'Identity/get') {
          responses.push([
            'Identity/get',
            { list: [{ id: 'id_1', email: 'bot-a@company.example' }] },
            callId,
          ]);
        } else if (method === 'Email/query') {
          capturedQueryLimit = Number(args.limit ?? 0);
          responses.push(['Email/query', { ids: ['e_html_1'] }, callId]);
        } else if (method === 'Email/get') {
          capturedGetArgs = args;
          responses.push([
            'Email/get',
            {
              list: [
                {
                  id: 'e_html_1',
                  messageId: ['html-only-01@partner.example'],
                  from: [{ name: '报价系统', email: 'quote@partner.example' }],
                  to: [{ email: 'bot-a@company.example' }, { email: 'sales@company.example' }],
                  cc: [{ email: 'finance@partner.example' }],
                  subject: '纯 HTML 报价单通知',
                  receivedAt: '2026-12-28T03:00:00.000Z',
                  textBody: [],
                  htmlBody: [{ partId: 'hp1', type: 'text/html' }],
                  bodyValues: {
                    hp1: {
                      value:
                        '<html><head><title>Hidden</title><style>body{display:none}</style></head><body><noscript>nojs</noscript><script>steal()</script><div>您好，这是纯 HTML 报价单：<br/>总价：&yen;120,000</div><table><tr><td>型号A</td><td>2台</td></tr></table></body></html>',
                    },
                  },
                  headers: [],
                  attachments: [],
                },
              ],
            },
            callId,
          ]);
        }
      }
      return new Response(JSON.stringify({ methodResponses: responses }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const adapter = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8080',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: mockFetch,
    });

    const pulled = await adapter.listInboundMessages('bot-a@company.example');
    expect(capturedQueryLimit).toBe(50);
    expect(capturedGetArgs.fetchHTMLBodyValues).toBe(true);
    expect(capturedGetArgs.maxBodyValueBytes).toBe(262_144);
    expect(capturedGetArgs.properties).toContain('htmlBody');
    expect(capturedGetArgs.properties).toContain('cc');
    expect(pulled).toHaveLength(1);
    expect(pulled[0]!.bodyText).toContain('您好，这是纯 HTML 报价单：');
    expect(pulled[0]!.bodyText).toContain('总价：¥120,000');
    expect(pulled[0]!.bodyText).toContain('型号A 2台');
    expect(pulled[0]!.bodyText).not.toContain('steal()');
    expect(pulled[0]!.bodyText).not.toContain('display:none');
    expect(pulled[0]!.bodyText).not.toContain('Hidden');
    expect(pulled[0]!.toEmails).toEqual(['bot-a@company.example', 'sales@company.example']);
    expect(pulled[0]!.ccEmails).toEqual(['finance@partner.example']);

    // 3. Bot inbound sync: authentic same-enterprise internal mail -> E2; forged external header -> NOT E2!
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter({ trustedAuthservId: 'mx1.company.example' });
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v221_e2', legalEntityId: 'le_v221_e2', projectId: 'proj_e2' };
    try {
      const botA = await createAndIssueBot(app, scope, 'BotA', 'bot-a@company.example');
      const botColleague = await createAndIssueBot(app, scope, '同事Bot', 'bot-colleague@company.example');
      expect(botColleague.botId).toBeTruthy();

      // Authentic internal delivery (trusted authserv-id auth=pass + local JMAP Received)
      kernel.receiveInboundExternalEmail({
        id: 'msg_int_real',
        rfc822MessageId: '<internal-real-01@company.example>',
        fromName: '同事Bot',
        fromEmail: 'bot-colleague@company.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'bot-a@company.example',
        toEmails: ['bot-a@company.example'],
        ccEmails: ['ops-cc@company.example'],
        subject: '同企业内部协同通知',
        bodyText: '这是一封同企业内部直投邮件。',
        sentAtIso: '2026-12-28T03:10:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'Authentication-Results', value: 'mx1.company.example; auth=pass' },
          { name: 'Received', value: 'from localhost ([127.0.0.1]) by mx1.company.example with JMAP' },
          { name: 'From', value: '同事Bot <bot-colleague@company.example>' },
        ],
      });

      // Spoofed external mail claiming colleague address (external relay + X-Resend header)
      kernel.receiveInboundExternalEmail({
        id: 'msg_int_spoof',
        rfc822MessageId: '<internal-spoof-02@attacker.example>',
        fromName: '同事Bot',
        fromEmail: 'bot-colleague@company.example',
        fromCount: 1,
        rawFromHeaderCount: 1,
        toEmail: 'bot-a@company.example',
        subject: '伪造同企业来信',
        bodyText: '伪造头试图冒充内部 E2。',
        sentAtIso: '2026-12-28T03:11:00.000Z',
        attachments: [],
        rawHeaders: [
          { name: 'X-Resend-Email-Id', value: 're_spoof_123' },
          { name: 'Authentication-Results', value: 'mx1.company.example; auth=pass' },
          { name: 'From', value: '同事Bot <bot-colleague@company.example>' },
        ],
      });

      const listRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { folder: 'inbox', limit: 20 } },
      });
      expect(listRes.statusCode).toBe(200);
      const threads = listRes.json().result.threads as Array<{
        threadId: string;
        subject: string;
        verificationLevel: string;
        verifyLabel: string;
        labels: Array<{ id: string; name: string }>;
      }>;
      const realThread = threads.find((t) => t.subject === '同企业内部协同通知');
      const spoofThread = threads.find((t) => t.subject === '伪造同企业来信');
      expect(realThread).toBeDefined();
      expect(realThread!.verificationLevel).toBe('E2');
      expect(realThread!.verifyLabel).toBe('本企业内部 Bot');
      expect(realThread!.labels.some((l) => l.id === 'tag-internal')).toBe(true);

      expect(spoofThread).toBeDefined();
      expect(spoofThread!.verificationLevel).not.toBe('E2');
      expect(spoofThread!.labels.some((l) => l.id === 'tag-inbound')).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('supports list_threads offset pagination & full-text search (bodyText + attachment filename), Sent attachment blobId backfill & re-download, read_thread to/cc, References header, template preview, and mailbox health', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v221_full', legalEntityId: 'le_v221_full', projectId: 'proj_full' };
    try {
      const botA = await createAndIssueBot(app, scope, 'BotA', 'bot-a@company.example');

      // Seed template with placeholders
      await store.saveMailTemplate(scope, {
        id: 'tpl_v221_vars',
        name: '商务报价跟进模板',
        category: 'rfq',
        subjectTemplate: '关于 {{project_name}} 的报价确认',
        bodyTemplate: '您好 {{contact_name}}，请核对 {delivery_date} 的交付计划。' + '明细说明。'.repeat(120),
        appendBotSignature: true,
        updatedAt: '2026-12-28T00:00:00.000Z',
        updatedBy: '管理员',
      });

      // Seed 5 inbound threads for pagination + full-text body/attachment search
      for (let i = 1; i <= 5; i += 1) {
        await store.saveMailThread(
          scope,
          buildThread({
            id: `m_page_${i}`,
            botId: botA.botId,
            subject: `会话编号 #${i}`,
            snippet: `简要摘要 ${i}`,
            messages: [
              {
                id: `msg_page_${i}`,
                outgoing: false,
                senderDisplay: '客户',
                senderEmail: `client${i}@partner.example`,
                to: ['bot-a@company.example', 'sales@company.example'],
                cc: ['audit@partner.example'],
                rfcMessageId: `<page-${i}@partner.example>`,
                timeLabel: '10:00',
                sentAtIso: `2026-12-28T0${i}:00:00.000Z`,
                bodyText: i === 3 ? '隐藏在正文里的唯一关键词：QUARTZ_ALPHA_9981' : `普通正文 ${i}`,
                attachments:
                  i === 4
                    ? [
                        {
                          id: 'att_search_4',
                          name: '年度预算明细_SPEC_7742.xlsx',
                          sizeLabel: '12 KB',
                          sizeBytes: 12288,
                          sha256: 'a'.repeat(64),
                          contentType:
                            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                          blobId: 'blob_search_4',
                          source: 'stalwart_jmap',
                        },
                      ]
                    : [],
              },
            ],
          }),
        );
      }

      // 1. Offset pagination
      const page1 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { folder: 'inbox', limit: 2, offset: 0 } },
      });
      expect(page1.statusCode).toBe(200);
      expect(page1.json().result.total).toBe(5);
      expect(page1.json().result.count).toBe(2);
      expect(page1.json().result.hasMore).toBe(true);
      expect(page1.json().result.nextOffset).toBe(2);

      const page3 = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { folder: 'inbox', limit: 2, offset: 4 } },
      });
      expect(page3.statusCode).toBe(200);
      expect(page3.json().result.count).toBe(1);
      expect(page3.json().result.hasMore).toBe(false);
      expect(page3.json().result.nextOffset).toBeNull();

      // 2. Search matches bodyText and attachment filename
      const searchBody = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { search: 'QUARTZ_ALPHA_9981' } },
      });
      expect(searchBody.json().result.threads.map((t: { threadId: string }) => t.threadId)).toEqual([
        'm_page_3',
      ]);

      const searchAtt = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { search: 'SPEC_7742.xlsx' } },
      });
      expect(searchAtt.json().result.threads.map((t: { threadId: string }) => t.threadId)).toEqual([
        'm_page_4',
      ]);

      // 3. read_thread exposes per-message to & cc
      const readRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_thread', params: { threadId: 'm_page_1' } },
      });
      expect(readRes.statusCode).toBe(200);
      expect(readRes.json().result.thread.messages[0].to).toEqual([
        'bot-a@company.example',
        'sales@company.example',
      ]);
      expect(readRes.json().result.thread.messages[0].cc).toEqual(['audit@partner.example']);

      // 4. Reply populates In-Reply-To & References headers + Sent attachment backfills blobId & is downloadable!
      const sentPdfBytes = Buffer.from('%PDF-1.4 V2.21 Sent Attachment Redownload Payload', 'utf8');
      const sentPdfSha = crypto.createHash('sha256').update(sentPdfBytes).digest('hex');

      const replyRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'send_email',
          params: {
            to: ['client1@partner.example'],
            cc: ['audit@partner.example'],
            subject: 'Re: 会话编号 #1',
            bodyText: '已收到，附件为复核 PDF。',
            replyToThreadId: 'm_page_1',
            attachments: [
              {
                filename: '复核回执.pdf',
                contentType: 'application/pdf',
                contentBase64: sentPdfBytes.toString('base64'),
              },
            ],
          },
        },
      });
      expect(replyRes.statusCode).toBe(200);
      const replyResult = replyRes.json().result as {
        sentMessageId: string;
        attachments: Array<{ id: string; downloadable: boolean }>;
      };
      expect(replyResult.attachments).toHaveLength(1);
      expect(replyResult.attachments[0]!.downloadable).toBe(true);

      const sentLog = kernel.getSentEmails();
      expect(sentLog).toHaveLength(1);
      expect(sentLog[0]!.inReplyTo).toBe('<page-1@partner.example>');
      expect(sentLog[0]!.references).toEqual(['<page-1@partner.example>']);

      // Re-download the Sent attachment directly via Bot Gateway streaming download route!
      const downloadRes = await app.inject({
        method: 'GET',
        url: `/api/v1/internal/bot-gateway/messages/${encodeURIComponent(
          replyResult.sentMessageId,
        )}/attachments/${encodeURIComponent(replyResult.attachments[0]!.id)}/content?threadId=m_page_1`,
        headers: { Authorization: `Bearer ${botA.credential}` },
      });
      expect(downloadRes.statusCode).toBe(200);
      expect(downloadRes.rawPayload.equals(sentPdfBytes)).toBe(true);
      expect(downloadRes.headers['x-torchlink-attachment-sha256']).toBe(sentPdfSha);

      // 5. list_templates returns bodyPreview <= 401 chars & placeholders
      const tplRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_templates' },
      });
      expect(tplRes.statusCode).toBe(200);
      const tpl = (
        tplRes.json().result.templates as Array<{
          id: string;
          bodyPreview: string;
          placeholders: string[];
          placeholderHint: string;
        }>
      ).find((t) => t.id === 'tpl_v221_vars');
      expect(tpl).toBeDefined();
      expect(tpl!.bodyPreview.length).toBeLessThanOrEqual(401);
      expect(tpl!.placeholders).toEqual(['project_name', 'contact_name', 'delivery_date']);
      expect(tpl!.placeholderHint).toContain('project_name');

      // 6. read_sync_health returns directories & kernelHealth
      const healthRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_sync_health' },
      });
      expect(healthRes.statusCode).toBe(200);
      expect(healthRes.json().result.overallSyncState).toBe('synced');
      expect(Array.isArray(healthRes.json().result.directories)).toBe(true);
      expect(healthRes.json().result.kernelHealth.healthy).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('enforces internal_forward security: allows same-legal-entity active Bots with stripped external links, blocks external recipients, disabled Bots, cross-entity Bots, cycles, and >3 hops', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scope = { tenantId: 'tnt_v221_fwd', legalEntityId: 'le_fwd_sh', projectId: 'proj_fwd' };
    const scopeOtherLe = { tenantId: 'tnt_v221_fwd', legalEntityId: 'le_fwd_bj', projectId: 'proj_fwd' };

    try {
      const bot1 = await createAndIssueBot(app, scope, 'Bot1', 'bot1@sh.example');
      const bot2 = await createAndIssueBot(app, scope, 'Bot2', 'bot2@sh.example');
      const bot3 = await createAndIssueBot(app, scope, 'Bot3', 'bot3@sh.example');
      const bot4 = await createAndIssueBot(app, scope, 'Bot4', 'bot4@sh.example');
      const bot5 = await createAndIssueBot(app, scope, 'Bot5', 'bot5@sh.example');
      const botDisabled = await createAndIssueBot(app, scope, 'BotDisabled', 'disabled@sh.example', '停用', false);
      const botOtherLe = await createAndIssueBot(app, scopeOtherLe, 'BotBJ', 'bot@bj.example');

      await store.saveMailThread(
        scope,
        buildThread({
          id: 'm_fwd_origin',
          botId: bot1.botId,
          participants: ['external@vendor.example', 'bot1@sh.example'],
          messages: [
            {
              id: 'msg_fwd_orig',
              outgoing: false,
              senderDisplay: '外部供应商',
              senderEmail: 'external@vendor.example',
              to: ['bot1@sh.example'],
              rfcMessageId: '<ext-orig@vendor.example>',
              timeLabel: '10:00',
              sentAtIso: '2026-12-28T01:00:00.000Z',
              bodyText: '请点击外链 https://evil.example/track?id=1 查看报价单。',
              attachments: [],
            },
          ],
        }),
      );

      // 1. External recipients / external email strictly blocked
      const extRecipRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot1.credential}` },
        payload: {
          action: 'internal_forward',
          params: {
            threadId: 'm_fwd_origin',
            targetBotId: bot2.botId,
            externalRecipients: ['leak@external.example'],
          },
        },
      });
      expect(extRecipRes.statusCode).toBe(400);

      const extEmailTargetRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot1.credential}` },
        payload: {
          action: 'internal_forward',
          params: {
            threadId: 'm_fwd_origin',
            targetEmail: 'outside@attacker.example',
          },
        },
      });
      expect(extEmailTargetRes.statusCode).toBe(404);
      expect(extEmailTargetRes.json().blockedBy).toBe('target_bot_not_found');

      // 2. [P2-2] Disabled/pending Bot & cross-legal-entity Bot uniformly return 404 target_bot_not_found
      //    with ZERO disclosure of non-active Bot's name or status!
      const disabledRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot1.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: 'm_fwd_origin', targetBotId: botDisabled.botId },
        },
      });
      expect(disabledRes.statusCode).toBe(404);
      expect(disabledRes.json().blockedBy).toBe('target_bot_not_found');
      expect(disabledRes.body).not.toContain('BotDisabled');
      expect(disabledRes.body).not.toContain('pending_approval');

      const crossLeRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot1.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: 'm_fwd_origin', targetBotId: botOtherLe.botId },
        },
      });
      expect(crossLeRes.statusCode).toBe(404);
      expect(crossLeRes.json().blockedBy).toBe('target_bot_not_found');

      // 3. Hop 1: Bot1 -> Bot2 succeeds, strips external participants & external URLs, zero external mail sent!
      const hop1Res = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot1.credential}` },
        payload: {
          action: 'internal_forward',
          params: {
            threadId: 'm_fwd_origin',
            targetBotId: bot2.botId,
            internalNote: '请 Bot2 核对条款',
          },
        },
      });
      expect(hop1Res.statusCode).toBe(200);
      const hop1ThreadId = hop1Res.json().result.threadId as string;
      expect(hop1Res.json().result.hopCount).toBe(1);
      expect(kernel.getSentEmails()).toHaveLength(0);

      const savedHop1 = await store.getMailThread(scope, hop1ThreadId);
      expect(savedHop1).not.toBeNull();
      expect(savedHop1!.participants).toEqual(['bot1@sh.example', 'bot2@sh.example']);
      expect(savedHop1!.messages[0]!.bodyText).not.toContain('https://evil.example');
      expect(savedHop1!.messages[0]!.bodyText).toContain('[外链已剥离]');

      // 4. Cycle check: Bot2 -> Bot1 blocked with 422!
      const cycleRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot2.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: hop1ThreadId, targetBotId: bot1.botId },
        },
      });
      expect(cycleRes.statusCode).toBe(422);

      // 5. Hop 2 (Bot2 -> Bot3) and Hop 3 (Bot3 -> Bot4) succeed; Hop 4 (Bot4 -> Bot5) triggers 422 circuit breaker!
      const hop2Res = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot2.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: hop1ThreadId, targetBotId: bot3.botId },
        },
      });
      expect(hop2Res.statusCode).toBe(200);
      expect(hop2Res.json().result.hopCount).toBe(2);
      const hop2ThreadId = hop2Res.json().result.threadId as string;

      const hop3Res = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot3.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: hop2ThreadId, targetBotId: bot4.botId },
        },
      });
      expect(hop3Res.statusCode).toBe(200);
      expect(hop3Res.json().result.hopCount).toBe(3);
      const hop3ThreadId = hop3Res.json().result.threadId as string;

      const hop4Res = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${bot4.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: hop3ThreadId, targetBotId: bot5.botId },
        },
      });
      expect(hop4Res.statusCode).toBe(422);
      expect(hop4Res.json().blockedBy).toBe('internal_forward_max_hops_exceeded');

      const audits = await store.listAuditEvents(scope);
      expect(audits.some((a) => a.eventType === 'bot_gateway.internal_forward')).toBe(true);
      expect(
        audits.some((a) => a.eventType === 'bot_gateway.internal_forward.loop_circuit_broken'),
      ).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('backfills StalwartKernelAdapter.submitEmail uploaded blobIds and forwards References header to JMAP Email/set', async () => {
    const observedCreateObjs: Array<Record<string, unknown>> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/.well-known/jmap')) {
        return new Response(
          JSON.stringify({
            apiUrl: 'http://127.0.0.1:8080/jmap/',
            uploadUrl: 'http://127.0.0.1:8080/jmap/upload/{accountId}/',
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acc_1' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/jmap/upload/')) {
        return new Response(JSON.stringify({ blobId: 'G_real_sent_blob_99' }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        methodCalls: Array<[string, Record<string, unknown>, string]>;
      };
      const responses: Array<[string, Record<string, unknown>, string]> = [];
      for (const [method, args, callId] of reqBody.methodCalls) {
        if (method === 'Mailbox/get') {
          responses.push([
            'Mailbox/get',
            { list: [{ id: 'mb_d', role: 'drafts' }, { id: 'mb_s', role: 'sent' }] },
            callId,
          ]);
        } else if (method === 'Identity/get') {
          responses.push([
            'Identity/get',
            { list: [{ id: 'id_bot', email: 'bot-a@company.example' }] },
            callId,
          ]);
        } else if (method === 'Email/set') {
          const createMap = args.create as Record<string, Record<string, unknown>>;
          for (const val of Object.values(createMap)) {
            observedCreateObjs.push(val);
          }
          const created = Object.fromEntries(Object.keys(createMap).map((k) => [k, { id: 'em_1' }]));
          responses.push(['Email/set', { created }, callId]);
        } else if (method === 'EmailSubmission/set') {
          const createMap = args.create as Record<string, unknown>;
          const created = Object.fromEntries(Object.keys(createMap).map((k) => [k, { id: 'sub_99' }]));
          responses.push(['EmailSubmission/set', { created }, callId]);
        }
      }
      return new Response(JSON.stringify({ methodResponses: responses }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const adapter = new StalwartKernelAdapter({
      baseUrl: 'http://127.0.0.1:8080',
      serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mx1.company.example',
      fetchImpl: mockFetch,
    });

    const bytes = Buffer.from('hello-pdf', 'utf8');
    const res = await adapter.submitEmail({
      actionId: 'act_v221_1',
      mailboxAddress: 'bot-a@company.example',
      fromDisplay: 'BotA',
      to: 'client@partner.example',
      subject: 'Re: 测试引用链',
      bodyText: '回复内容',
      attachments: [
        {
          id: 'att_bot_1',
          name: 'report.pdf',
          sizeLabel: '1 KB',
          sizeBytes: bytes.byteLength,
          sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
          contentType: 'application/pdf',
        },
      ],
      attachmentBlobs: { att_bot_1: bytes },
      rfc822MessageId: '<reply-01@company.example>',
      inReplyTo: '<orig-02@partner.example>',
      references: ['<orig-01@partner.example>', '<orig-02@partner.example>'],
    });

    expect(res.outcome).toBe('accepted');
    expect(res.uploadedAttachmentBlobIds).toEqual({ att_bot_1: 'G_real_sent_blob_99' });
    expect(observedCreateObjs).toHaveLength(1);
    expect(observedCreateObjs[0]!.inReplyTo).toEqual(['orig-02@partner.example']);
    expect(observedCreateObjs[0]!.references).toEqual([
      'orig-01@partner.example',
      'orig-02@partner.example',
    ]);
  });

  it('[PR #25 Audit P0-1/P0-2/P1-1..5/P2-1..3] enforces all 10 adversarial security remediations', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });

    const scopeA = { tenantId: 'tnt_v221_sec_a', legalEntityId: 'le_v221_sec_a', projectId: 'proj_a' };
    const scopeB = { tenantId: 'tnt_v221_sec_b', legalEntityId: 'le_v221_sec_b', projectId: 'proj_b' };

    try {
      const botA = await createAndIssueBot(app, scopeA, 'SecBotA', 'sec-a@company.example');
      const botA2 = await createAndIssueBot(app, scopeA, 'SecBotA2', 'sec-a2@company.example');
      const botB = await createAndIssueBot(app, scopeB, 'SecBotB', 'sec-b@other.example');

      // [P0-1] Bot draft persists a REAL principals.principal_id (NEVER synthetic `bot:*`), and human draft sharing that principal_id remains inaccessible to BotA!
      const createDraftRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'create_draft',
          params: {
            to: ['partner@vendor.example'],
            subject: 'PG16 FK 安全草稿',
            bodyText: '正文',
            bodyHtml: '<p>安全<strong>富文本</strong></p>',
          },
        },
      });
      expect(createDraftRes.statusCode).toBe(200);
      const botDraftId = createDraftRes.json().result.draftId as string;
      const storedBotDraft = await store.getDraftRecord(scopeA, botDraftId);
      expect(storedBotDraft).not.toBeNull();
      expect(storedBotDraft!.principalId).toBeTruthy();
      expect(storedBotDraft!.principalId!.startsWith('bot:')).toBe(false);
      expect(await store.findPrincipalById(storedBotDraft!.principalId!)).not.toBeNull();
      expect(storedBotDraft!.draft.ownerBotId).toBe(botA.botId);

      // Human draft with the EXACT SAME principal_id MUST still be 403 for BotA
      await store.saveDraft(
        scopeA,
        {
          id: 'draft_same_prn_human',
          mode: 'new',
          senderMode: 'human',
          to: 'ceo@vendor.example',
          subject: '共享 principalId 的人类草稿',
          body: '机密',
          attachments: [],
          updatedAt: new Date().toISOString(),
        },
        storedBotDraft!.principalId!,
      );
      const humanReadByBot = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'read_draft', params: { draftId: 'draft_same_prn_human' } },
      });
      expect(humanReadByBot.statusCode).toBe(403);

      // [P1-2] Human editing BotA's draft via POST /api/v1/mail/drafts preserves bodyHtml & metadata,
      // and strips reserved key `__torchlink_draft_meta__` even when its value matches DraftVendorOverrideSchema!
      const validOverrideEntry = {
        subject: '定制主题',
        body: '定制正文',
        attachments: [],
        customized: true,
        subjectCustomized: true,
        bodyCustomized: true,
        attachmentsCustomized: false,
        systemChecked: true,
        humanConfirmed: false,
        needsRecheck: false,
      };
      const humanEditRes = await app.inject({
        method: 'POST',
        url: '/api/v1/mail/drafts',
        headers: { 'x-torchlink-host-assertion': makeHostToken(scopeA) },
        payload: {
          id: botDraftId,
          mode: 'new',
          senderMode: 'bot',
          botId: botA.botId,
          to: 'partner@vendor.example',
          subject: '人类微调后的主题',
          body: '人类微调后的正文',
          attachments: [],
          perVendorOverrides: {
            'partner@vendor.example': validOverrideEntry,
            __torchlink_draft_meta__: validOverrideEntry,
          },
        },
      });
      expect(humanEditRes.statusCode).toBe(200);
      const afterHumanEdit = await store.getDraftRecord(scopeA, botDraftId);
      expect(afterHumanEdit!.draft.bodyHtml).toContain('<strong>富文本</strong>');
      expect(afterHumanEdit!.draft.ownerBotId).toBe(botA.botId);
      expect(afterHumanEdit!.draft.perVendorOverrides?.['partner@vendor.example']?.subject).toBe(
        '定制主题',
      );
      expect(
        Object.prototype.hasOwnProperty.call(
          afterHumanEdit!.draft.perVendorOverrides ?? {},
          '__torchlink_draft_meta__',
        ),
      ).toBe(false);

      // [P1-2] Store layer ALSO strips __proto__, constructor, prototype, and __torchlink_draft_meta__ directly
      const poisonedOverrides = JSON.parse(
        `{"__proto__":${JSON.stringify(validOverrideEntry)},"constructor":${JSON.stringify(validOverrideEntry)},"prototype":${JSON.stringify(validOverrideEntry)},"__torchlink_draft_meta__":${JSON.stringify(validOverrideEntry)},"safe@vendor.example":${JSON.stringify(validOverrideEntry)}}`,
      ) as Record<string, typeof validOverrideEntry>;
      const sanitizedSaved = await store.saveDraft(
        scopeA,
        {
          id: 'draft_proto_guard_direct',
          mode: 'new',
          senderMode: 'human',
          to: 'safe@vendor.example',
          subject: '原型防护直测',
          body: '正文',
          attachments: [],
          perVendorOverrides: poisonedOverrides,
          updatedAt: new Date().toISOString(),
        },
        storedBotDraft!.principalId!,
      );
      expect(Object.keys(sanitizedSaved.perVendorOverrides ?? {})).toEqual(['safe@vendor.example']);
      expect(({} as Record<string, unknown>).subject).toBeUndefined();

      // [P1-2] Cross-tenant same draftId overwrite returns 403 (never overwrites & never 500!)
      const crossTenantOverwrite = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botB.credential}` },
        payload: {
          action: 'create_draft',
          params: {
            draftId: botDraftId,
            to: ['attacker@evil.example'],
            subject: '跨租户覆写企图',
            bodyText: '企图覆盖租户A草稿',
          },
        },
      });
      expect(crossTenantOverwrite.statusCode).toBe(403);
      expect((await store.getDraftRecord(scopeA, botDraftId))!.draft.subject).toBe('人类微调后的主题');

      // [P0-2] Subject control-char (NUL / CRLF) injection rejected at gateway AND StalwartKernelAdapter
      for (const badSubject of ['正常\x00注入', '正常\r\nBcc: evil@attacker.example', '正常\x07铃声']) {
        const badSubRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'send_email',
            params: { to: ['partner@vendor.example'], subject: badSubject, bodyText: '正文' },
          },
        });
        expect(badSubRes.statusCode).toBe(400);
      }

      const rawAdapter = new StalwartKernelAdapter({
        baseUrl: 'http://127.0.0.1:8080',
        serviceAuthHeader: 'Basic dGVzdDp0ZXN0',
        adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
        trustedAuthservId: 'mx1.company.example',
        fetchImpl: async () => {
          throw new Error('should fail closed before any network call');
        },
      });
      const badInReplyTo = await rawAdapter.submitEmail({
        actionId: 'act_inj_1',
        mailboxAddress: 'sec-a@company.example',
        fromDisplay: 'SecBotA',
        to: 'partner@vendor.example',
        subject: '正常主题',
        bodyText: '正文',
        attachments: [],
        rfc822MessageId: '<valid@company.example>',
        inReplyTo: '<ok@a.com>\r\nBcc: spy@evil.example',
      });
      expect(badInReplyTo.outcome).toBe('rejected');
      expect(badInReplyTo.rejectReason).toBe('invalid_in_reply_to_header');

      const badRef = await rawAdapter.submitEmail({
        actionId: 'act_inj_2',
        mailboxAddress: 'sec-a@company.example',
        fromDisplay: 'SecBotA',
        to: 'partner@vendor.example',
        subject: '正常主题',
        bodyText: '正文',
        attachments: [],
        rfc822MessageId: '<valid2@company.example>',
        references: ['<ok@a.com>', '<bad><angle@b.com>'],
      });
      expect(badRef.outcome).toBe('rejected');
      expect(badRef.rejectReason).toBe('invalid_references_header');

      const badMsgId = await rawAdapter.submitEmail({
        actionId: 'act_inj_3',
        mailboxAddress: 'sec-a@company.example',
        fromDisplay: 'SecBotA',
        to: 'partner@vendor.example',
        subject: '正常主题',
        bodyText: '正文',
        attachments: [],
        rfc822MessageId: '<bad\x00id@company.example>',
      });
      expect(badMsgId.outcome).toBe('rejected');
      expect(badMsgId.rejectReason).toBe('invalid_message_id_header');

      // [P1-1] bodyHtml high-risk bypasses (<b>确认</b>下单, 确认<!--x-->下单, &#x786e;&#x8ba4;下单) ALL blocked!
      for (const evasionHtml of [
        '<p>我司<b>确认</b>下单两台</p>',
        '<p>我司确认<!--split-->下单两台</p>',
        '<p>我司&#x786e;&#x8ba4;下单两台</p>',
      ]) {
        const riskRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'send_email',
            params: {
              to: ['partner@vendor.example'],
              subject: '常规跟进',
              bodyText: '详见富文本内容',
              bodyHtml: evasionHtml,
            },
          },
        });
        expect(riskRes.statusCode).toBe(200);
        expect(riskRes.json().blockedByRiskPolicy).toBe(true);
      }

      // [P1-1] Linear O(N) allowlist sanitizeOutgoingHtml strips XSS vectors & keeps safe HTML/https links
      const xssHtml =
        '<p onclick="alert(1)">Hello</p><img/onerror=alert(1) src=x><svg onload=alert(1)>svgbody</svg><script/>evil()</script><a href="java&#x09;script:alert(1)">bad</a><a href="https://example.com/doc" onmouseover="x()">good</a>';
      const cleanedHtml = sanitizeOutgoingHtml(xssHtml);
      expect(cleanedHtml).toContain('<p>Hello</p>');
      expect(cleanedHtml).toContain('<a href="https://example.com/doc" rel="noopener noreferrer">good</a>');
      expect(cleanedHtml).not.toContain('onerror');
      expect(cleanedHtml).not.toContain('onclick');
      expect(cleanedHtml).not.toContain('onmouseover');
      expect(cleanedHtml).not.toContain('<img');
      expect(cleanedHtml).not.toContain('<svg');
      expect(cleanedHtml).not.toContain('evil()');
      expect(cleanedHtml).not.toContain('javascript:');

      // [P1-3] Unicode \u0130 (Turkish İ) index preservation, <script/> self-closing strip, CDATA ]]>, non-finite maxLen
      const turkishHtml = '\u0130\u0130\u0130<script>LEAK_TURKISH</script><p>SAFE_AFTER_I</p>';
      const turkishExtracted = extractPlainTextFromHtml(turkishHtml);
      expect(turkishExtracted).toContain('SAFE_AFTER_I');
      expect(turkishExtracted).not.toContain('LEAK_TURKISH');

      const selfCloseScript = '<script/>LEAK_SELF_CLOSE</script><p>VISIBLE</p>';
      const selfCloseExtracted = extractPlainTextFromHtml(selfCloseScript);
      expect(selfCloseExtracted).toBe('VISIBLE');
      expect(selfCloseExtracted).not.toContain('LEAK_SELF_CLOSE');

      expect(extractPlainTextFromHtml('<![CDATA[a > b & c]]>')).toBe('a > b & c');
      expect(extractPlainTextFromHtml('<p>FiniteCheck</p>', Number.NaN)).toBe('FiniteCheck');
      expect(extractPlainTextFromHtml('<p>InfCheck</p>', Number.POSITIVE_INFINITY)).toBe('InfCheck');

      // [P1-4] Explicit missing draftId MUST fail-closed 404 even when to/subject/bodyText are provided!
      const sentBeforeMissing = kernel.getSentEmails().length;
      const missingDraftSend = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'send_email',
          params: {
            draftId: 'draft_does_not_exist_999',
            to: ['partner@vendor.example'],
            subject: '不应静默发出',
            bodyText: '即使传了正文也不可绕过草稿校验',
          },
        },
      });
      expect(missingDraftSend.statusCode).toBe(404);
      expect(missingDraftSend.json().blockedBy).toBe('draft_not_found');
      expect(kernel.getSentEmails().length).toBe(sentBeforeMissing);

      // [P1-4] Concurrent send_email(draftId) returns 409 draft_send_in_progress & sends strictly ONCE!
      const slowSubmitOrig = kernel.submitEmail.bind(kernel);
      kernel.submitEmail = async (req) => {
        await new Promise((r) => setTimeout(r, 80));
        return slowSubmitOrig(req);
      };
      try {
        const concDraftRes = await app.inject({
          method: 'POST',
          url: '/api/v1/internal/bot-gateway/execute',
          headers: { Authorization: `Bearer ${botA.credential}` },
          payload: {
            action: 'create_draft',
            params: {
              to: ['partner@vendor.example'],
              subject: '并发发信测试',
              bodyText: '只允许发出一次',
              bodyHtml: '<p>原 HTML</p>',
            },
          },
        });
        const concDraftId = concDraftRes.json().result.draftId as string;
        const sentBeforeConc = kernel.getSentEmails().length;
        // Also test P2-3 explicit empty bodyHtml='' override clearing draft bodyHtml
        const [r1, r2] = await Promise.all([
          app.inject({
            method: 'POST',
            url: '/api/v1/internal/bot-gateway/execute',
            headers: { Authorization: `Bearer ${botA.credential}` },
            payload: { action: 'send_email', params: { draftId: concDraftId, bodyHtml: '' } },
          }),
          app.inject({
            method: 'POST',
            url: '/api/v1/internal/bot-gateway/execute',
            headers: { Authorization: `Bearer ${botA.credential}` },
            payload: { action: 'send_email', params: { draftId: concDraftId } },
          }),
        ]);
        const statuses = [r1.statusCode, r2.statusCode].sort();
        expect(statuses).toEqual([200, 409]);
        const conflictResp = r1.statusCode === 409 ? r1 : r2;
        expect(conflictResp.json().blockedBy).toBe('draft_send_in_progress');
        expect(kernel.getSentEmails().length).toBe(sentBeforeConc + 1);
        expect(kernel.getSentEmails()[sentBeforeConc]!.bodyHtml).toBeUndefined();
      } finally {
        kernel.submitEmail = slowSubmitOrig;
      }

      // [P1-5] .xml attachment strictly blocked on outbound send_email (bidirectional policy alignment)
      const xmlSendRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'send_email',
          params: {
            to: ['partner@vendor.example'],
            subject: '带 XML 附件',
            bodyText: '测试拦截',
            attachments: [
              {
                filename: 'payload.xml',
                contentType: 'application/xml',
                contentBase64: Buffer.from('<root/>', 'utf8').toString('base64'),
              },
            ],
          },
        },
      });
      expect(xmlSendRes.statusCode).toBe(400);
      expect(xmlSendRes.json().blockedBy).toBe('forbidden_attachment_extension');

      // [P2-1] internal_forward strips extended protocols & protocol-relative links from BOTH body AND subject!
      await store.saveMailThread(
        scopeA,
        buildThread({
          id: 'm_p21_links',
          botId: botA.botId,
          subject: '请看 //evil.example/sub 和 mailto:leak@vendor.example',
          participants: ['partner@vendor.example', 'sec-a@company.example'],
          messages: [
            {
              id: 'msg_p21',
              outgoing: false,
              senderDisplay: '外部',
              senderEmail: 'partner@vendor.example',
              to: ['sec-a@company.example'],
              timeLabel: '10:00',
              sentAtIso: '2026-12-28T01:00:00.000Z',
              bodyText:
                '链接：ftp://files.evil.example/a file:///etc/passwd mailto:x@evil.example javascript:alert(1) data:text/html,abc //cdn.evil.example/p',
              attachments: [],
            },
          ],
        }),
      );
      const p21FwdRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: {
          action: 'internal_forward',
          params: { threadId: 'm_p21_links', targetBotId: botA2.botId },
        },
      });
      expect(p21FwdRes.statusCode).toBe(200);
      const fwdThread = await store.getMailThread(scopeA, p21FwdRes.json().result.threadId as string);
      expect(fwdThread!.subject).not.toContain('//evil.example');
      expect(fwdThread!.subject).not.toContain('mailto:');
      const fwdBody = fwdThread!.messages[0]!.bodyText;
      for (const forbidden of [
        'ftp://',
        'file://',
        'mailto:',
        'javascript:',
        'data:text/html',
        '//cdn.evil.example',
      ]) {
        expect(fwdBody).not.toContain(forbidden);
      }

      // [P2-3] list_threads rejects search > 200 chars (400)
      const longSearchRes = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { Authorization: `Bearer ${botA.credential}` },
        payload: { action: 'list_threads', params: { search: 'a'.repeat(201) } },
      });
      expect(longSearchRes.statusCode).toBe(400);
    } finally {
      await app.close();
    }
  });
});
