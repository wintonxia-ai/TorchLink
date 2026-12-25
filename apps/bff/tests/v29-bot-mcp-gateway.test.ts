// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  PgBffStore,
  signHostAssertionJwt,
  type PgClientLike,
  type PgPoolLike,
} from '../src';

const TEST_HS256_SECRET = 'torchlink-v29-bot-mcp-gateway-secret-32chars!';
const TEST_GATEWAY_SECRET = 'torchlink-v29-legacy-shared-secret-32chars!';

function makeHostToken(params: {
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  sub?: string;
  roles?: Array<'operator' | 'manager' | 'ops_admin'>;
  name?: string;
  orgName?: string;
}) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: params.sub ?? 'usr_mgr_v29',
      tenantId: params.tenantId,
      legalEntityId: params.legalEntityId,
      projectId: params.projectId,
      roles: params.roles ?? ['manager'],
      name: params.name ?? '夏文涛',
      orgName: params.orgName ?? '示例企业有限公司',
      iat: now,
      exp: now + 60,
      jti: `jti_v29_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

describe('TorchLink V2.9: Per-Bot Least-Privilege Gateway Credentials & Complete Email Loop', () => {
  const scope = {
    tenantId: 'tnt_v29_nexus',
    legalEntityId: 'le_v29_nexus',
    projectId: 'proj_v29_growth',
  };

  it('enforces manager-only issuance, SHA-256-only persistence, automatic rotation revocation, and zero plaintext in idempotency/audit', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
        botGatewaySharedSecret: TEST_GATEWAY_SECRET,
      },
    });

    // 1. Create pending Bot
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: {
        name: 'GrowthBot增长运营官',
        role: '增长运营与生态合作',
        mailbox: 'growth-bot@company.example',
        externalBotId: 'cuid_growth_bot_growth',
      },
    });
    expect(createRes.statusCode).toBe(200);
    const bot = createRes.json();

    // Pending Bot cannot be issued a gateway credential (409)
    const pendingIssue = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: { label: 'orca-win' },
    });
    expect(pendingIssue.statusCode).toBe(409);

    // 2. Approve Bot -> active
    const approveRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/approve`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    });
    expect(approveRes.statusCode).toBe(200);

    // 3. Operator & ops_admin are strictly forbidden (403)
    const opIssue = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken({
          ...scope,
          sub: 'usr_op_v29',
          roles: ['operator'],
        }),
      },
      payload: {},
    });
    expect(opIssue.statusCode).toBe(403);

    const opsIssue = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken({
          ...scope,
          sub: 'usr_ops_v29',
          roles: ['ops_admin'],
        }),
      },
      payload: {},
    });
    expect(opsIssue.statusCode).toBe(403);

    // 4. Manager issues first Per-Bot credential with Idempotency-Key
    const idemKey = 'idem_v29_issue_01';
    const issue1Res = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken(scope),
        'idempotency-key': idemKey,
      },
      payload: { label: 'orca-mcp-primary' },
    });
    expect(issue1Res.statusCode).toBe(200);
    const issued1 = issue1Res.json();
    expect(issued1.gatewayToken).toMatch(/^tlbot_/);
    expect(issued1.tokenHint).toContain('****');
    expect(issued1.revokedPreviousCount).toBe(0);

    // Idempotent replay MUST NOT return or store plaintext gatewayToken
    const replayRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken(scope),
        'idempotency-key': idemKey,
      },
      payload: { label: 'orca-mcp-primary' },
    });
    expect(replayRes.statusCode).toBe(200);
    expect(replayRes.json().gatewayToken).toBeUndefined();
    expect(replayRes.json().gatewayTokenRedacted).toBe(true);

    // Store persists ONLY SHA-256 hex digest, ZERO plaintext in credentials, bot record, or audit events
    const storedCreds = await store.listBotGatewayCredentials(scope, bot.id);
    expect(storedCreds).toHaveLength(1);
    const expectedSha = crypto
      .createHash('sha256')
      .update(issued1.gatewayToken, 'utf8')
      .digest('hex');
    expect(storedCreds[0]!.tokenSha256).toBe(expectedSha);
    expect(JSON.stringify(storedCreds)).not.toContain(issued1.gatewayToken);

    const audits = await store.listAuditEvents(scope);
    expect(JSON.stringify(audits)).not.toContain(issued1.gatewayToken);

    const getBotRes = await app.inject({
      method: 'GET',
      url: `/api/v1/bots/${bot.id}`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    });
    expect(getBotRes.statusCode).toBe(200);
    expect(getBotRes.json().mcpGatewayCredential.tokenHint).toBe(issued1.tokenHint);
    expect(getBotRes.body).not.toContain(issued1.gatewayToken);

    // 5. Rotate credential -> previous token auto-revoked immediately!
    const issue2Res = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: { label: 'orca-mcp-rotated' },
    });
    expect(issue2Res.statusCode).toBe(200);
    const issued2 = issue2Res.json();
    expect(issued2.revokedPreviousCount).toBe(1);
    expect(issued2.gatewayToken).not.toBe(issued1.gatewayToken);

    // Old credential immediately fails with 401
    const oldCredUse = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${issued1.gatewayToken}` },
      payload: { action: 'whoami' },
    });
    expect(oldCredUse.statusCode).toBe(401);
    expect(oldCredUse.json().blockedBy).toBe('bot_credential_revoked');

    // New credential succeeds
    const newCredUse = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${issued2.gatewayToken}` },
      payload: { action: 'whoami' },
    });
    expect(newCredUse.statusCode).toBe(200);
    expect(newCredUse.json().result.mailboxAddress).toBe('growth-bot@company.example');

    await app.close();
  });

  it('executes full Bot mail loop (whoami, create_draft, send_email, list_threads, read_thread, list_templates), blocks risk commitments, blocks cross-Bot spoofing, and revokes instantly on stop-and-handover', async () => {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
        botGatewaySharedSecret: TEST_GATEWAY_SECRET,
      },
    });

    // Seed enterprise template in scope
    const tplRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/templates',
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: {
        name: 'GrowthBot 品牌合作函',
        category: 'general',
        subjectTemplate: '【合作交流】GrowthBot 增长合作方案',
        bodyTemplate: '您好，诚邀交流合作方案。',
        appendBotSignature: true,
      },
    });
    expect(tplRes.statusCode).toBe(200);
    const template = tplRes.json();

    // Create & approve Bot A (GrowthBot增长运营官) and Bot B (peer)
    const botA = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/bots',
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: {
          name: 'GrowthBot增长运营官',
          role: '增长运营',
          mailbox: 'growth-bot@company.example',
        },
      })
    ).json();
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/bots/${botA.id}/approve`,
          headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        })
      ).statusCode,
    ).toBe(200);

    const botB = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/bots',
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: {
          name: '合规法务助手 Bot B',
          role: '法务协同',
          mailbox: 'legal-bot-b@company.example',
        },
      })
    ).json();
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/bots/${botB.id}/approve`,
          headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        })
      ).statusCode,
    ).toBe(200);

    // Seed a Bot B exclusive thread to verify cross-Bot isolation
    await store.saveMailThread(scope, {
      id: 'm_bot_b_secret_thread',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [],
      fromName: '外部律所',
      fromEmail: 'partner@lawfirm.example',
      participants: ['partner@lawfirm.example', 'legal-bot-b@company.example'],
      timeLabel: '09:30',
      subject: 'Bot B 机密法务意见',
      snippet: '仅供 Bot B 阅读',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过',
      botHandling: true,
      botId: botB.id,
      botName: botB.name,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_b_1',
          outgoing: false,
          senderDisplay: '外部律所',
          senderEmail: 'partner@lawfirm.example',
          timeLabel: '09:30',
          sentAtIso: new Date().toISOString(),
          bodyText: '绝密条款，Bot A 严禁访问',
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: 'ok',
        currentStatus: 'ok',
        coverageGap: 'none',
        inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
      },
    });

    // Issue Per-Bot credential for Bot A
    const issuedA = (
      await app.inject({
        method: 'POST',
        url: `/api/v1/bots/${botA.id}/gateway-token/issue`,
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: { label: 'mcp-test' },
      })
    ).json();
    const authHeaders = { 'x-bot-credential': issuedA.gatewayToken };

    // 1. Impersonation attempt (Bot A credential passing Bot B's botId) -> 403!
    const spoofRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { botId: botB.id, action: 'whoami' },
    });
    expect(spoofRes.statusCode).toBe(403);
    expect(spoofRes.json().blockedBy).toBe('bot_credential_scope_mismatch');

    // 2. list_templates
    const listTplRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'list_templates' },
    });
    expect(listTplRes.statusCode).toBe(200);
    expect(listTplRes.json().result.templates.some((t: { id: string }) => t.id === template.id)).toBe(true);

    // 3. create_draft -> send_email to owner@partner-mail.example
    const draftRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: {
        action: 'create_draft',
        params: {
          to: ['owner@partner-mail.example'],
          subject: 'GrowthBot 增长运营初步思路',
          bodyText: '您好，附上本期增长合作思路文档摘要。',
          templateId: template.id,
        },
      },
    });
    expect(draftRes.statusCode).toBe(200);
    const draftId = draftRes.json().result.draftId as string;
    expect(draftId).toBeTruthy();

    // Draft appears when listing folder='drafts'
    const draftListRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'list_threads', params: { folder: 'drafts' } },
    });
    expect(draftListRes.statusCode).toBe(200);
    expect(draftListRes.json().result.drafts.some((d: { draftId: string }) => d.draftId === draftId)).toBe(true);

    // Send email via kernelAdapter.submitEmail using exact Bot A mailboxAddress
    const sendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: {
        action: 'send_email',
        params: {
          to: ['owner@partner-mail.example'],
          subject: 'GrowthBot 增长运营初步思路',
          bodyText: '您好，附上本期增长合作思路与合作介绍，期待回复。',
          draftId,
        },
      },
    });
    expect(sendRes.statusCode).toBe(200);
    const sendJson = sendRes.json();
    expect(sendJson.allowed).toBe(true);
    expect(sendJson.result.from).toBe('growth-bot@company.example');
    expect(sendJson.result.to).toEqual(['owner@partner-mail.example']);
    expect(sendJson.result.deliveryStatus).toBe('accepted');
    const sentThreadId = sendJson.result.threadId as string;

    const kernelSent = kernel.getSentEmails();
    expect(kernelSent).toHaveLength(1);
    expect(kernelSent[0]!.mailboxAddress).toBe('growth-bot@company.example');
    expect(kernelSent[0]!.to).toBe('owner@partner-mail.example');

    // 4. list_threads & read_thread (owned OK, Bot B thread 403)
    const listRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'list_threads', params: { folder: 'all', limit: 20 } },
    });
    expect(listRes.statusCode).toBe(200);
    const listedIds = listRes.json().result.threads.map((t: { threadId: string }) => t.threadId);
    expect(listedIds).toContain(sentThreadId);
    expect(listedIds).not.toContain('m_bot_b_secret_thread');

    const readOwnRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'read_thread', params: { threadId: sentThreadId } },
    });
    expect(readOwnRes.statusCode).toBe(200);
    expect(readOwnRes.json().result.untrustedExternalContent).toBe(true);
    expect(readOwnRes.json().result.promptInjectionWarning).toContain('不可信');

    const readOtherRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'read_thread', params: { threadId: 'm_bot_b_secret_thread' } },
    });
    expect(readOtherRes.statusCode).toBe(403);
    expect(readOtherRes.json().blockedBy).toBe('bot_thread_ownership_mismatch');

    // Cross-Bot create_draft replyToThreadId -> 403
    const crossDraftRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: {
        action: 'create_draft',
        params: {
          to: ['partner@lawfirm.example'],
          subject: 'Re: 越权草稿',
          bodyText: 'attempt',
          replyToThreadId: 'm_bot_b_secret_thread',
        },
      },
    });
    expect(crossDraftRes.statusCode).toBe(403);

    // 5. High-risk commitment phrase -> fail-closed blocked & auto-saved as draft (NO kernel send!)
    const riskySendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: {
        action: 'send_email',
        params: {
          to: ['owner@partner-mail.example'],
          subject: '紧急安排排产与留货确认',
          bodyText: '我们同意先留货 50 台并变更收款账号。',
        },
      },
    });
    expect(riskySendRes.statusCode).toBe(200);
    const riskyJson = riskySendRes.json();
    expect(riskyJson.allowed).toBe(false);
    expect(riskyJson.blockedByRiskPolicy).toBe(true);
    expect(riskyJson.draftId).toBeTruthy();
    expect(kernel.getSentEmails()).toHaveLength(1); // still 1 — NOT sent!

    // 6. Validation guards: invalid email / empty subject -> 400
    const badEmailRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: {
        action: 'send_email',
        params: { to: ['not-an-email'], subject: 'Hi', bodyText: 'Hello' },
      },
    });
    expect(badEmailRes.statusCode).toBe(400);

    // 7. Stop Bot A -> instant revocation (next call immediately 401/403)
    const stopRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${botA.id}/stop-and-handover`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: { successorType: 'none', reason: 'V2.9 秒级撤权演练' },
    });
    expect(stopRes.statusCode).toBe(200);

    const afterStopRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: authHeaders,
      payload: { action: 'whoami' },
    });
    expect([401, 403]).toContain(afterStopRes.statusCode);

    await app.close();
  });

  it('validates 007_v29_bot_mcp_credentials.sql idempotency and PgBffStore parameterized SQL coverage including atomic revocation', async () => {
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/007_v29_bot_mcp_credentials.sql'),
      'utf8',
    );
    expect(migrationSql).toContain('BEGIN;');
    expect(migrationSql).toContain('COMMIT;');
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS bot_gateway_credentials');
    expect(migrationSql).toContain('char_length(token_sha256) = 64');
    expect(migrationSql).toContain("position('****' in token_hint) > 0");
    expect(migrationSql).toContain('CREATE INDEX IF NOT EXISTS idx_bot_gateway_credentials_bot_isolation');
    expect(migrationSql).toContain('CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_gateway_credentials_one_active');
    expect(migrationSql).toContain('(tenant_id, legal_entity_id, project_id, bot_id)');
    expect(migrationSql).toContain('WHERE revoked_at IS NULL');

    let mockBotLifecycleState = 'active';
    let mockBotFencingEpoch = 3;
    const queries: Array<{ text: string; values: unknown[] }> = [];
    const exec = async (text: string, values: unknown[] = []) => {
      const normalized = text.replace(/\s+/g, ' ').trim();
      queries.push({ text: normalized, values });
      if (normalized.includes('SELECT lifecycle_state, fencing_epoch FROM bot_identities')) {
        return {
          rows: [
            {
              lifecycle_state: mockBotLifecycleState,
              fencing_epoch: mockBotFencingEpoch,
            },
          ],
          rowCount: 1,
        };
      }
      if (normalized.includes('UPDATE bot_identities SET lifecycle_state')) {
        return {
          rows: [
            {
              bot_id: 'b_pg_v29',
              tenant_id: scope.tenantId,
              legal_entity_id: scope.legalEntityId,
              project_id: scope.projectId,
              internal_agent_id: 'TL-AGT-V29',
              name: 'PG Bot',
              role_title: '增长运营',
              mailbox_address: 'growth-bot@company.example',
              stalwart_account_id: 'tl-agt-v29',
              lifecycle_state: 'revoking',
              fencing_epoch: 2,
              approver_label: 'Manager',
              since_label: 'now',
              record_json: {
                id: 'b_pg_v29',
                name: 'PG Bot',
                status: 'revoking',
                internalId: 'TL-AGT-V29',
                org: 'Org',
                role: '增长运营',
                mailbox: 'growth-bot@company.example',
                approver: 'Manager',
                since: 'now',
                nationalAicSlot: { status: 'unassigned', note: 'n/a' },
                acpsSandbox: { formatValid: false, note: 'n/a' },
                e2PublicCard: {
                  publisherDomain: 'company.example',
                  verificationLevel: 'E2',
                  selfAssertedNote: 'self',
                  knownRevocationHistory: [],
                },
                allowed: [],
                forbidden: [],
                changes: [],
              },
            },
          ],
          rowCount: 1,
        };
      }
      if (normalized.includes('FROM bot_gateway_credentials WHERE token_sha256')) {
        return {
          rows: [
            {
              credential_id: 'bgc_pg_1',
              bot_id: 'b_pg_v29',
              tenant_id: scope.tenantId,
              legal_entity_id: scope.legalEntityId,
              project_id: scope.projectId,
              token_sha256: 'a'.repeat(64),
              token_hint: 'tlbot_****1234',
              fencing_epoch: 1,
              label: 'default',
              issued_by: 'prn_mgr',
              issued_at: '2026-12-21T09:00:00.000Z',
              expires_at: null,
              last_used_at: null,
              revoked_at: null,
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 1 };
    };
    const client: PgClientLike = { query: exec, release: () => {} };
    const pool: PgPoolLike = { query: exec, connect: async () => client, end: async () => {} };
    const pgStore = new PgBffStore(pool);

    const sha = 'a'.repeat(64);
    const issued = await pgStore.issueBotGatewayCredentialAtomic({
      credentialId: 'bgc_pg_1',
      botId: 'b_pg_v29',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      tokenSha256: sha,
      tokenHint: 'tlbot_****1234',
      fencingEpoch: 1, // intentionally stale input -> MUST be overridden by live locked epoch (3)
      label: 'default',
      issuedBy: 'prn_mgr',
      issuedAt: '2026-12-21T09:00:00.000Z',
    });
    expect(issued.ok).toBe(true);
    if (issued.ok) {
      expect(issued.credential.tokenSha256).toBe(sha);
      expect(issued.credential.fencingEpoch).toBe(3);
    }
    expect(
      queries.some(
        (q) =>
          q.text.includes('SELECT lifecycle_state, fencing_epoch FROM bot_identities') &&
          q.text.includes('FOR UPDATE'),
      ),
    ).toBe(true);
    expect(queries.some((q) => q.text.includes('INSERT INTO bot_gateway_credentials'))).toBe(true);
    // P1-1: Never executes stale UPDATE/INSERT on bot_identities during issue
    expect(queries.some((q) => q.text.includes('INSERT INTO bot_identities'))).toBe(false);

    // Locked row is revoking -> fail-closed bot_not_active + ROLLBACK
    mockBotLifecycleState = 'revoking';
    const rejectedIssue = await pgStore.issueBotGatewayCredentialAtomic({
      credentialId: 'bgc_pg_2',
      botId: 'b_pg_v29',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      tokenSha256: 'b'.repeat(64),
      tokenHint: 'tlbot_****5678',
      fencingEpoch: 3,
      label: 'default',
      issuedBy: 'prn_mgr',
      issuedAt: '2026-12-21T09:00:01.000Z',
    });
    expect(rejectedIssue.ok).toBe(false);
    if (!rejectedIssue.ok) {
      expect(rejectedIssue.reason).toBe('bot_not_active');
    }

    const lookedUp = await pgStore.findBotGatewayCredentialBySha256(sha);
    expect(lookedUp?.credentialId).toBe('bgc_pg_1');

    await pgStore.listBotGatewayCredentials(scope, 'b_pg_v29');
    await pgStore.touchBotGatewayCredentialLastUsed('bgc_pg_1', '2026-12-21T09:01:00.000Z');
    await pgStore.revokeBotGatewayCredentials(scope, 'b_pg_v29', '2026-12-21T09:02:00.000Z');

    const revRes = await pgStore.beginBotRevocationAtomic(
      scope,
      'b_pg_v29',
      '2026-12-21T09:03:00.000Z',
    );
    expect(revRes).not.toBeNull();
    expect(revRes!.revokedGatewayCredentialCount).toBe(1);
    expect(
      queries.some(
        (q) =>
          q.text.includes('UPDATE bot_gateway_credentials SET revoked_at = $5') &&
          q.values[0] === 'b_pg_v29',
      ),
    ).toBe(true);
  });

  it('covers P1-1 no stale saveBot, P1-3 partial multi-recipient rejection, P2-1/P2-2/P2-5 revoke endpoint, scope/epoch tampering, CRLF/limit/expiry/mixed-header, inReplyTo, and HTML risk scanning >100k', async () => {
    const store = new InMemoryTransactionalStore();
    const baseKernel = new InMemoryStalwartAdapter();
    let saveBotCallsDuringCredOps = 0;
    let trackSaveBot = false;
    const origSaveBot = store.saveBot.bind(store);
    store.saveBot = async (bot) => {
      if (trackSaveBot) saveBotCallsDuringCredOps += 1;
      return origSaveBot(bot);
    };

    // Custom kernel wrapper that rejects a specific recipient to verify P1-3 partial_rejected
    const origSubmit = baseKernel.submitEmail.bind(baseKernel);
    baseKernel.submitEmail = async (req) => {
      if (req.to === 'bounce@rejected.example') {
        return {
          outcome: 'rejected',
          rfc822MessageId: req.rfc822MessageId,
          detail: '550 5.1.1 recipient mailbox rejected',
        };
      }
      return origSubmit(req);
    };

    const { app } = await createBffServer({
      store,
      kernel: baseKernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
        botGatewaySharedSecret: TEST_GATEWAY_SECRET,
      },
    });

    const bot = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/bots',
        headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        payload: {
          name: 'P1P2 回归验证 Bot',
          role: '增长运营',
          mailbox: 'p1p2-growth@company.example',
        },
      })
    ).json();
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/bots/${bot.id}/approve`,
          headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
        })
      ).statusCode,
    ).toBe(200);

    // P1-1: Issuing & revoking gateway tokens MUST NOT call store.saveBot (no stale row overwrite)
    trackSaveBot = true;
    const issueRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/issue`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
      payload: { label: 'edge-test' },
    });
    expect(issueRes.statusCode).toBe(200);
    const credToken = issueRes.json().gatewayToken as string;
    expect(saveBotCallsDuringCredOps).toBe(0);

    // Scope & fencingEpoch tampering -> 403
    for (const tampered of [
      { tenantId: 'other_tenant', action: 'whoami' },
      { legalEntityId: 'other_le', action: 'whoami' },
      { projectId: 'other_proj', action: 'whoami' },
      { fencingEpoch: 99, action: 'whoami' },
    ]) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: { authorization: `Bearer ${credToken}` },
        payload: tampered,
      });
      expect(res.statusCode).toBe(403);
    }

    // Mixed headers: invalid per-Bot credential + valid legacy shared token -> MUST fail-closed 401 (no fallback!)
    const mixedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: {
        authorization: 'Bearer tlbot_invalid_credential_0000',
        'x-bot-gateway-token': TEST_GATEWAY_SECRET,
      },
      payload: { botId: bot.id, fencingEpoch: 1, action: 'whoami' },
    });
    expect(mixedRes.statusCode).toBe(401);
    expect(mixedRes.json().blockedBy).toBe('invalid_bot_credential');

    // CRLF subject & >20 recipients -> 400
    const crlfRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: {
        action: 'send_email',
        params: { to: ['ok@example.com'], subject: 'Bad\r\nBcc: evil@example.com', bodyText: 'hi' },
      },
    });
    expect(crlfRes.statusCode).toBe(400);

    const tooManyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: {
        action: 'send_email',
        params: {
          to: Array.from({ length: 21 }, (_, i) => `u${i}@example.com`),
          subject: 'Too many',
          bodyText: 'hi',
        },
      },
    });
    expect(tooManyRes.statusCode).toBe(400);

    // P2-2: High-risk keyword placed AFTER 100k chars in bodyHtml MUST still be caught (200k scan window)
    const longHtmlWithTailRisk = `<p>${'a'.repeat(110_000)} 同意留货</p>`;
    const tailRiskRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: {
        action: 'send_email',
        params: {
          to: ['ok@example.com'],
          subject: '长 HTML 风险探测',
          bodyText: '普通摘要文本',
          bodyHtml: longHtmlWithTailRisk,
        },
      },
    });
    expect(tailRiskRes.statusCode).toBe(200);
    expect(tailRiskRes.json().blockedByRiskPolicy).toBe(true);
    expect(baseKernel.getSentEmails()).toHaveLength(0);

    // P1-3: Multi-recipient partial rejection -> deliveryStatus === 'partial_rejected' + full submissions
    const partialRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: {
        action: 'send_email',
        params: {
          to: ['good@example.com', 'bounce@rejected.example'],
          subject: '多收件人测试',
          bodyText: '普通业务通知',
          bodyHtml:
            '<div>安全正文<iframe src="https://evil.test"></iframe><embed src="x"/><a href="vbscript:msgbox(1)">link</a></div>',
        },
      },
    });
    expect(partialRes.statusCode).toBe(200);
    const partialJson = partialRes.json().result;
    expect(partialJson.deliveryStatus).toBe('partial_rejected');
    expect(partialJson.acceptedRecipients).toEqual(['good@example.com']);
    expect(partialJson.rejectedRecipients).toHaveLength(1);
    expect(partialJson.rejectedRecipients[0].to).toBe('bounce@rejected.example');
    expect(partialJson.submissions).toHaveLength(2);
    // P2-2: sanitizeOutgoingHtml stripped iframe/embed/vbscript
    const sent1 = baseKernel.getSentEmails()[0]!;
    expect(sent1.bodyHtml).not.toContain('<iframe');
    expect(sent1.bodyHtml).not.toContain('<embed');
    expect(sent1.bodyHtml).not.toContain('vbscript:');

    // P2-2: Reply to existing thread passes inReplyTo header to kernel.submitEmail
    const replyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: {
        action: 'send_email',
        params: {
          to: ['good@example.com'],
          subject: 'Re: 多收件人测试',
          bodyText: '继续跟进',
          replyToThreadId: partialJson.threadId,
        },
      },
    });
    expect(replyRes.statusCode).toBe(200);
    expect(baseKernel.getSentEmails()[1]!.inReplyTo).toBe(partialJson.messageId);

    // Expired credential -> 401 bot_credential_expired
    const expiredRaw = `tlbot_expired_${crypto.randomBytes(16).toString('base64url')}`;
    const expiredSha = crypto.createHash('sha256').update(expiredRaw, 'utf8').digest('hex');
    await store.issueBotGatewayCredentialAtomic(
      {
        credentialId: 'bgc_expired_test',
        botId: bot.id,
        tenantId: scope.tenantId,
        legalEntityId: scope.legalEntityId,
        projectId: scope.projectId,
        tokenSha256: expiredSha,
        tokenHint: 'tlbot_****expr',
        fencingEpoch: 1,
        label: 'expired',
        issuedBy: 'usr_mgr_v29',
        issuedAt: '2026-01-01T00:00:00.000Z',
        expiresAt: '2026-01-02T00:00:00.000Z',
      },
      { revokeExisting: false },
    );
    const expiredRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${expiredRaw}` },
      payload: { action: 'whoami' },
    });
    expect(expiredRes.statusCode).toBe(401);
    expect(expiredRes.json().blockedBy).toBe('bot_credential_expired');

    // POST /api/v1/bots/:id/gateway-token/revoke HTTP E2E (operator/ops_admin 403, manager 200, no saveBot, instant 401)
    const opRevokeRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/revoke`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken({ ...scope, roles: ['operator'] }),
      },
    });
    expect(opRevokeRes.statusCode).toBe(403);

    const opsRevokeRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/revoke`,
      headers: {
        'x-torchlink-host-assertion': makeHostToken({ ...scope, roles: ['ops_admin'] }),
      },
    });
    expect(opsRevokeRes.statusCode).toBe(403);

    const mgrRevokeRes = await app.inject({
      method: 'POST',
      url: `/api/v1/bots/${bot.id}/gateway-token/revoke`,
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    });
    expect(mgrRevokeRes.statusCode).toBe(200);
    expect(mgrRevokeRes.json().revokedCount).toBeGreaterThanOrEqual(1);
    expect(saveBotCallsDuringCredOps).toBe(0);

    const postRevokeRes = await app.inject({
      method: 'POST',
      url: '/api/v1/internal/bot-gateway/execute',
      headers: { authorization: `Bearer ${credToken}` },
      payload: { action: 'whoami' },
    });
    expect(postRevokeRes.statusCode).toBe(401);
    expect(postRevokeRes.json().blockedBy).toBe('bot_credential_revoked');

    await app.close();
  });
});
