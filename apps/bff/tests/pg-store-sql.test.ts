// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { SELF_ASSERTED_ENTERPRISE_DISCLAIMER } from '@torchlink/core-sdk';
import { buildSignedOfflineHandoverBundle } from '../src/handover/handover-package';
import { PgBffStore, type PgClientLike, type PgPoolLike } from '../src/store/pg-store';
import {
  buildHostAssertionShadowUsername,
  HOST_ASSERTION_SHADOW_PASSWORD_HASH,
  type IsolationScope,
  type PrincipalRecord,
} from '../src/store/types';

interface RecordedQuery {
  text: string;
  values: unknown[];
}

function createMockPgPool(
  responder?: (sql: string, values: unknown[]) => { rows: Record<string, unknown>[]; rowCount: number },
): { pool: PgPoolLike; queries: RecordedQuery[] } {
  const queries: RecordedQuery[] = [];
  const exec = async (text: string, values: unknown[] = []) => {
    const normalized = text.replace(/\s+/g, ' ').trim();
    queries.push({ text: normalized, values });
    if (normalized === 'COMMIT' || normalized === 'ROLLBACK') return { command: normalized, rows: [], rowCount: 0 };
    if (responder) {
      return responder(normalized, values);
    }
    return { rows: [], rowCount: 0 };
  };

  const client: PgClientLike = {
    query: exec,
    release: () => {},
  };
  const pool: PgPoolLike = {
    query: exec,
    connect: async () => client,
    end: async () => {},
  };
  return { pool, queries };
}

describe('PgBffStore Complete Parameterized SQL Coverage (Zero Unimplemented Methods)', () => {
  const scope: IsolationScope = {
    tenantId: 'tnt_demo_acme',
    legalEntityId: 'le_demo_hq',
    projectId: 'RFQ-2026-041',
  };

  it('executes parameterized triple-scoped SQL across all 16 previously unimplemented methods, hashes session IDs, upserts private auth, and serializes audit chain with advisory lock', async () => {
    const { bundle } = buildSignedOfflineHandoverBundle({
      packageId: 'pkg_pg_test',
      createdAt: '2026-12-17T10:00:00.000Z',
      lastCompleteSyncAt: '10:00',
      revokedBotId: 'b1',
      revokedBotName: 'Bot 1',
      mailbox: 'rfq-01@bot.acme.example',
      pendingReplies: [],
      pendingDrafts: [],
      unknownSends: [],
      opsPayload: { ok: true },
      sensitivePayload: { secret: '123' },
    });

    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('INSERT INTO audit_event_chain')) {
        return { rows: [{ seq_id: 42 }], rowCount: 1 };
      }
      if (sql.includes('FROM handover_packages')) {
        return { rows: [{ bundle_json: bundle }], rowCount: 1 };
      }
      if (sql.includes('UPDATE bot_identities SET fencing_epoch')) {
        return { rows: [{ fencing_epoch: 13 }], rowCount: 1 };
      }
      if (sql.includes('SELECT fencing_epoch FROM bot_identities')) {
        return { rows: [{ fencing_epoch: 12 }], rowCount: 1 };
      }
      if (sql.includes('SELECT 1 FROM synced_inbound_messages')) {
        return { rows: [{ '?column?': 1 }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO bot_identities')) {
        return { rows: [{ bot_id: 'b1' }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO mail_threads')) {
        return { rows: [{ thread_id: 'm1' }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO compose_drafts')) {
        return { rows: [{ draft_id: 'd1' }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO calendar_events')) {
        return { rows: [{ event_id: 'ev1' }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    // 1. Session creation stores 64-char SHA-256 hash (NOT raw token!)
    const sess = await store.createSession({
      userId: 'u1',
      principal_id: 'prn_1',
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      username: 'zhangwei',
      passwordSalt: 's',
      passwordHash: 'h',
      name: '张伟',
      title: '采购',
      orgName: '示例企业',
      avatarText: '张',
      primaryRole: 'operator',
      roles: ['procurement_operator'],
      authorized_project_ids: [scope.projectId],
      mailboxId: 'mbx_1',
      mailboxAddress: 'p@bot.acme.example',
      corp_email: 'z@acme.example',
      emp_no: 'E1',
      oidc_subject: null,
      status: 'active',
    });
    const insertSessQuery = queries.find((q) => q.text.includes('INSERT INTO auth_sessions'))!;
    expect(String(insertSessQuery.values[0])).toHaveLength(64);
    expect(insertSessQuery.values[0]).not.toBe(sess.sessionId);

    // 2. All 16 previously throwing methods run real SQL cleanly with triple isolation
    await store.listMailThreads(scope);
    await store.getMailThread(scope, 'm1');
    await store.saveMailThread(scope, {
      id: 'm1',
      folder: 'inbox',
      unread: false,
      pending: false,
      starred: false,
      labels: [],
      fromName: 'A',
      fromEmail: 'a@example.com',
      participants: ['a@example.com'],
      timeLabel: '10:00',
      subject: 'Subj',
      snippet: 'Snip',
      verificationLevel: 'E1',
      verifyLabel: 'E1',
      botHandling: false,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [],
      securityDetails: {
        atSendTime: 'ok',
        currentStatus: 'ok',
        coverageGap: 'none',
        inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
      },
    });
    expect(await store.hasInboundMessageId(scope, '<m1@example.com>')).toBe(true);
    await store.markInboundMessageSynced(scope, '<m2@example.com>');

    await store.listDrafts(scope);
    await store.saveDraft(
      scope,
      {
        id: 'd1',
        mode: 'new',
        senderMode: 'human',
        to: 'a@example.com',
        subject: 'S',
        body: 'B',
        attachments: [],
        updatedAt: new Date().toISOString(),
      },
      'prn_1',
    );
    await store.deleteDraft(scope, 'd1');

    await store.listWorkCalendarEvents(scope);
    await store.saveWorkCalendarEvents(scope, [
      {
        id: 'ev1',
        layer: 'work',
        title: 'Meeting',
        date: '2026-12-23',
        startTime: '10:00',
        endTime: '11:00',
        timezone: 'GMT+8',
        status: 'confirmed',
        imip_partstat: 'ACCEPTED',
        confirmed_status: 'confirmed',
        statusLabel: 'Confirmed',
        detail: 'Detail',
        canSendEmail: true,
      },
    ]);
    await store.getReadOnlyDeadlines(scope);

    // setPrivateCalendarAuth uses INSERT ... ON CONFLICT DO UPDATE
    await store.setPrivateCalendarAuth('prn_1', 'revoked', scope);
    expect(
      queries.some(
        (q) =>
          q.text.includes('INSERT INTO private_calendar_auth') &&
          q.text.includes('ON CONFLICT (principal_id) DO UPDATE'),
      ),
    ).toBe(true);

    await store.listContacts(scope);
    await store.getContact(scope, 'c1');
    await store.saveContact(scope, {
      id: 'c1',
      group: 'vendor',
      kind: 'organization',
      name: '恒星',
      org: '恒星',
      identifiers: [
        {
          id: 'id1',
          email: 'sales@starlight.example',
          status: 'primary',
          effectiveFrom: '2026-01-01',
          verifiedByReview: true,
        },
      ],
      regularPhones: [],
      verificationLevel: 'E1',
      verifyLabel: 'E1',
      verifyEvidence: [],
      tags: [],
      note: '',
    });

    await store.listBots(scope);
    await store.getBot(scope, 'b1');
    await store.getBotByIdGlobal('b1');
    await store.saveBot({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      stalwartAccountId: 'tl-agt-01',
      fencingEpoch: 12,
      record: {
        id: 'b1',
        name: 'Bot 1',
        status: 'active',
        internalId: 'TL-AGT-01',
        org: '示例企业',
        role: '采购',
        mailbox: 'rfq-01@bot.acme.example',
        approver: '李明',
        since: 'now',
        nationalAicSlot: { status: 'unassigned', note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: 'self',
          knownRevocationHistory: [],
        },
        allowed: [],
        forbidden: [],
        changes: [],
      },
    });
    expect(await store.incrementBotFencingEpoch(scope, 'b1')).toBe(13);

    await store.saveHandoverBundle(scope, bundle);
    const loadedBundle = await store.getHandoverBundle(scope, 'pkg_pg_test');
    expect(loadedBundle?.metadata.packageId).toBe('pkg_pg_test');

    // 3. appendAuditEvent serializes concurrent writes via pg_advisory_xact_lock
    const audit = await store.appendAuditEvent({
      scope,
      actorPrincipalId: 'prn_1',
      eventType: 'test.audit',
      resourceType: 'bot',
      resourceId: 'b1',
      payload: { ok: true },
    });
    expect(audit.seqId).toBe(42);
    expect(queries.some((q) => q.text.includes('pg_advisory_xact_lock'))).toBe(true);

    // 4. consumeApprovalCas enforces triple scope + principal_id + binding_digest + fencing_epoch
    await store.consumeApprovalCas({
      scope,
      actorPrincipalId: 'prn_1',
      actionId: 'act_1',
      approvalId: 'apr_1',
      expectedBindingDigest: 'digest_1',
      expectedFencingEpoch: 12,
      nowIso: new Date().toISOString(),
    });
    const casQuery = queries.find((q) => q.text.includes('UPDATE approval_snapshots SET status'))!;
    expect(casQuery.text).toContain('tenant_id = $3');
    expect(casQuery.text).toContain('legal_entity_id = $4');
    expect(casQuery.text).toContain('project_id = $5');
    expect(casQuery.text).toContain('principal_id = $6');
  });

  it('covers all V2.1 PgBffStore parameterized SQL methods (enterprise_profiles, bot_binding_tokens SHA-256 only, mail_templates) and validates 002_v21_registry_templates.sql idempotency', async () => {
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/002_v21_registry_templates.sql'),
      'utf8',
    );
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS enterprise_profiles');
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS mail_templates');
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS bot_binding_tokens');
    expect(migrationSql).toContain('char_length(token_sha256) = 64');
    expect(migrationSql).toContain('ALTER TABLE bot_identities ADD COLUMN IF NOT EXISTS business_card_json JSONB');
    expect(migrationSql).toContain('ALTER TABLE bot_identities ADD COLUMN IF NOT EXISTS binding_meta_json JSONB');
    expect(migrationSql).toContain('uq_enterprise_profiles_subdomain_lower');
    expect(migrationSql).toContain('uq_bot_identities_mailbox_lower');
    expect(migrationSql).toContain('FROM tenants_legal_entities');
    expect(migrationSql).toContain('ON CONFLICT (tenant_id, legal_entity_id) DO NOTHING');

    let atomicUpdateRowCount = 1;
    let templateUpsertRowCount = 1;
    let botUpsertRowCount = 1;
    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('UPDATE bot_identities SET stalwart_account_id')) {
        return {
          rows: atomicUpdateRowCount === 1 ? [{ bot_id: 'b1' }] : [],
          rowCount: atomicUpdateRowCount,
        };
      }
      if (sql.includes('FROM tenants_legal_entities WHERE lower(bot_subdomain)')) {
        return {
          rows: [
            {
              tenant_id: scope.tenantId,
              legal_entity_id: scope.legalEntityId,
              org_name: '示例企业有限公司',
              bot_subdomain: 'bot.acme.example',
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.includes('INSERT INTO mail_templates')) {
        return {
          rows: templateUpsertRowCount === 1 ? [{ template_id: 'tpl_1' }] : [],
          rowCount: templateUpsertRowCount,
        };
      }
      if (sql.includes('INSERT INTO bot_identities')) {
        return {
          rows: botUpsertRowCount === 1 ? [{ bot_id: 'b1' }] : [],
          rowCount: botUpsertRowCount,
        };
      }
      if (sql.includes('UPDATE bot_binding_tokens')) {
        return { rows: [], rowCount: 2 };
      }
      if (sql.includes('DELETE FROM mail_templates')) {
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    await store.getEnterpriseProfile(scope.tenantId, scope.legalEntityId);
    await store.saveEnterpriseProfile(scope.tenantId, scope.legalEntityId, {
      orgName: '示例企业有限公司',
      legalEntityName: '示例企业有限公司（上海）',
      botSubdomain: 'bot.acme.example',
      officialWebsite: 'https://www.acme.example',
      independentVerifyPhone: '021-0000-0000',
      verifyPhoneSource: '官网总机',
      publicStatement: '对外公开简介',
      defaultBotBoundaryNote: '仅限询价与日程协调',
      publicDirectoryUrl: 'https://verify.bot.acme.example/enterprise-card',
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: new Date().toISOString(),
    });
    // P1-1: Cold-start fallback returns default EnterpriseProfile from tenants_legal_entities when enterprise_profiles is empty
    const coldStart = await store.findEnterpriseProfileBySubdomain('bot.acme.example');
    expect(coldStart?.profile.orgName).toBe('示例企业有限公司');
    expect(coldStart?.profile.botSubdomain).toBe('bot.acme.example');

    await store.listBotsByLegalEntity(scope.tenantId, scope.legalEntityId);
    await store.findBotByMailboxOrAccountGlobal('rfq-01@bot.acme.example', 'tl-agt-01');

    const sha64 = 'a'.repeat(64);
    const botEntityForAtomic = {
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      stalwartAccountId: 'tl-agt-01',
      fencingEpoch: 12,
      record: {
        id: 'b1',
        name: 'Bot 1',
        status: 'active' as const,
        internalId: 'TL-AGT-01',
        org: '示例企业',
        role: '采购',
        mailbox: 'rfq-01@bot.acme.example',
        approver: '李明',
        since: 'now',
        nationalAicSlot: { status: 'unassigned' as const, note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2' as const,
          selfAssertedNote: 'self',
          knownRevocationHistory: [],
        },
        allowed: [],
        forbidden: [],
        changes: [],
      },
    };
    const tokenForAtomic = {
      tokenId: 'btok_1',
      botId: 'b1',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      tokenSha256: sha64,
      tokenHint: 'tlb_****a9f2',
      fencingEpoch: 12,
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 86400000).toISOString(),
    };

    // P0-1: Atomic CAS commit succeeds when lifecycle_state='pending_approval' matches 1 row
    const atomicOk = await store.commitBotApprovalAtomic({
      scope,
      bot: botEntityForAtomic,
      bindingToken: tokenForAtomic,
    });
    expect(atomicOk.ok).toBe(true);
    expect(queries.some((q) => q.text.includes("lifecycle_state = 'pending_approval' RETURNING bot_id"))).toBe(true);

    // P0-1: Atomic CAS rolls back and returns already_processed when rowCount !== 1
    atomicUpdateRowCount = 0;
    const atomicConflict = await store.commitBotApprovalAtomic({
      scope,
      bot: botEntityForAtomic,
      bindingToken: tokenForAtomic,
    });
    expect(atomicConflict.ok).toBe(false);
    if (!atomicConflict.ok) {
      expect(atomicConflict.reason).toBe('already_processed');
    }
    expect(queries.some((q) => q.text === 'ROLLBACK')).toBe(true);

    await store.saveBotBindingToken(tokenForAtomic);
    await store.listBotBindingTokens(scope, 'b1');
    expect(await store.revokeBotBindingTokens(scope, 'b1', new Date().toISOString())).toBe(2);

    await store.listMailTemplates(scope);
    await store.getMailTemplate(scope, 'tpl_1');
    await store.saveMailTemplate(scope, {
      id: 'tpl_1',
      name: '首轮询价函',
      category: 'rfq',
      subjectTemplate: '询价',
      bodyTemplate: '正文',
      appendBotSignature: true,
      updatedAt: new Date().toISOString(),
      updatedBy: '张伟',
    });
    expect(await store.deleteMailTemplate(scope, 'tpl_1')).toBe(true);

    // P1-2: ON CONFLICT DO UPDATE with cross-scope mismatch (rowCount === 0) MUST throw explicit error!
    templateUpsertRowCount = 0;
    await expect(
      store.saveMailTemplate(scope, {
        id: 'tpl_1',
        name: '越权覆盖',
        category: 'rfq',
        subjectTemplate: 'S',
        bodyTemplate: 'B',
        appendBotSignature: false,
        updatedAt: new Date().toISOString(),
        updatedBy: '张伟',
      }),
    ).rejects.toThrow(/无权跨租户/);

    botUpsertRowCount = 0;
    await expect(store.saveBot(botEntityForAtomic)).rejects.toThrow(/无权跨租户/);

    expect(queries.some((q) => q.text.includes('INSERT INTO enterprise_profiles'))).toBe(true);
    expect(queries.some((q) => q.text.includes('INSERT INTO bot_binding_tokens'))).toBe(true);
    expect(queries.some((q) => q.text.includes('UPDATE bot_binding_tokens SET revoked_at'))).toBe(true);
    expect(queries.some((q) => q.text.includes('INSERT INTO mail_templates'))).toBe(true);
    expect(queries.some((q) => q.text.includes('DELETE FROM mail_templates'))).toBe(true);
  });

  it('[P0-2 + P1-1 + P1-4] validates 003_v22_visual_studio.sql idempotency & backfill, V2.2 PgBffStore SQL methods, atomic revocation transaction, and triple-scope RETURNING collision guards', async () => {
    const migration003 = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/003_v22_visual_studio.sql'),
      'utf8',
    );
    expect(migration003).toContain('ALTER TABLE mail_templates ADD COLUMN IF NOT EXISTS visual_design_json JSONB');
    expect(migration003).toContain('ALTER TABLE enterprise_profiles ADD COLUMN IF NOT EXISTS card_design_json JSONB');
    expect(migration003).toContain('CREATE TABLE IF NOT EXISTS bot_certificates');
    expect(migration003).toContain('ADD COLUMN IF NOT EXISTS owner_type TEXT NOT NULL DEFAULT \'human\'');
    expect(migration003).toContain("UPDATE calendar_events SET owner_type = 'bot' WHERE layer = 'bot' AND owner_type = 'human'");
    expect(migration003).toContain('CREATE TABLE IF NOT EXISTS calendar_delegations');
    expect(migration003).toContain('ALTER TABLE mail_threads ADD COLUMN IF NOT EXISTS internal_forward_meta_json JSONB');

    let certUpsertRowCount = 1;
    let calEventRowCount = 1;
    let draftRowCount = 1;
    let threadRowCount = 1;
    let revokeBotRowCount = 1;

    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('INSERT INTO bot_certificates')) {
        return { rows: certUpsertRowCount === 1 ? [{ cert_id: 'cert_1' }] : [], rowCount: certUpsertRowCount };
      }
      if (sql.includes('INSERT INTO calendar_events')) {
        return { rows: calEventRowCount === 1 ? [{ event_id: 'ev_1' }] : [], rowCount: calEventRowCount };
      }
      if (sql.includes('INSERT INTO compose_drafts')) {
        return { rows: draftRowCount === 1 ? [{ draft_id: 'd_1' }] : [], rowCount: draftRowCount };
      }
      if (sql.includes('INSERT INTO mail_threads')) {
        return { rows: threadRowCount === 1 ? [{ thread_id: 'm_1' }] : [], rowCount: threadRowCount };
      }
      if (sql.includes("UPDATE bot_identities SET lifecycle_state = 'revoking'")) {
        if (revokeBotRowCount !== 1) return { rows: [], rowCount: 0 };
        return {
          rows: [
            {
              bot_id: 'b1',
              tenant_id: scope.tenantId,
              legal_entity_id: scope.legalEntityId,
              project_id: scope.projectId,
              internal_agent_id: 'TL-AGT-01',
              display_name: 'Bot 1',
              role_title: '采购',
              org_name: '示例企业',
              mailbox_address: 'rfq-01@company.example',
              stalwart_account_id: 'tl-agt-01',
              lifecycle_state: 'revoking',
              fencing_epoch: 13,
              approver: '李明',
              since_label: 'now',
              revoked_at: '2026-12-18T10:00:00.000Z',
              national_aic_json: { status: 'unassigned', note: '' },
              acps_sandbox_json: { formatValid: false, note: '' },
              e2_public_card_json: {
                publisherDomain: 'company.example',
                verificationLevel: 'E2',
                selfAssertedNote: 'self',
                knownRevocationHistory: [],
              },
              allowed_json: [],
              forbidden_json: [],
              changes_json: [],
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.includes('UPDATE bot_binding_tokens SET revoked_at')) {
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes("UPDATE bot_certificates SET status = 'revoked'")) {
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes('UPDATE calendar_delegations SET delegate_bot_id = NULL')) {
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes('SELECT delegate_bot_id, updated_at FROM calendar_delegations')) {
        return {
          rows: [{ delegate_bot_id: 'b1', updated_at: '2026-12-18T10:00:00.000Z' }],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    const sampleCert = {
      certId: 'cert_1',
      botId: 'b1',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      serialNumber: 'AABBCCDD',
      algorithm: 'Ed25519' as const,
      subjectDn: 'CN=rfq-01@company.example',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----',
      certificatePem: '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----',
      privateKeyEnc: 'v1:a:b:c',
      sha256Fingerprint: 'AA:BB:CC:DD:EE:FF:00:11',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      status: 'active' as const,
    };

    // 1. Certificate upsert + lookup + revocation
    await store.saveBotCertificate(sampleCert);
    const certSql = queries.find((q) => q.text.includes('INSERT INTO bot_certificates'))!;
    expect(certSql.text).toContain('WHERE bot_certificates.tenant_id = EXCLUDED.tenant_id');
    expect(certSql.text).toContain('RETURNING cert_id');

    await store.getActiveBotCertificate(scope, 'b1');
    await store.getLatestBotCertificate(scope, 'b1');
    expect(await store.revokeBotCertificates(scope, 'b1', '2026-12-18T10:00:00.000Z')).toBe(1);

    // 2. Calendar delegations CRUD
    const del = await store.getCalendarDelegation(scope, 'prn_1');
    expect(del.delegateBotId).toBe('b1');
    await store.setCalendarDelegation(scope, 'prn_1', 'b1');
    expect(await store.clearCalendarDelegationsForBot(scope, 'b1')).toBe(1);

    // 3. P1-1: beginBotRevocationAtomic runs inside a SINGLE BEGIN/COMMIT transaction
    const beginIdx = queries.length;
    const revRes = await store.beginBotRevocationAtomic(scope, 'b1', '2026-12-18T10:00:00.000Z');
    expect(revRes).not.toBeNull();
    expect(revRes!.bot.record.status).toBe('revoking');
    expect(revRes!.nextFencingEpoch).toBe(13);
    expect(revRes!.revokedBindingTokenCount).toBe(1);
    expect(revRes!.revokedCertCount).toBe(1);
    expect(revRes!.clearedDelegations).toBe(1);
    const txSlice = queries.slice(beginIdx).map((q) => q.text);
    expect(txSlice[0]).toBe('BEGIN');
    expect(txSlice[txSlice.length - 1]).toBe('COMMIT');
    expect(txSlice.some((s) => s.includes("lifecycle_state = 'revoking'"))).toBe(true);
    expect(txSlice.some((s) => s.includes('UPDATE bot_binding_tokens'))).toBe(true);
    expect(txSlice.some((s) => s.includes('UPDATE bot_certificates'))).toBe(true);
    expect(txSlice.some((s) => s.includes('UPDATE calendar_delegations'))).toBe(true);

    // Rollback & null when Bot not in scope
    revokeBotRowCount = 0;
    expect(await store.beginBotRevocationAtomic(scope, 'b_other_scope', '2026-12-18T10:00:00.000Z')).toBeNull();

    // 4. P0-2: Cross-scope ON CONFLICT collision (rowCount === 0) MUST throw on ALL 4 upserts!
    certUpsertRowCount = 0;
    await expect(store.saveBotCertificate(sampleCert)).rejects.toThrow(/无权跨租户/);

    calEventRowCount = 0;
    await expect(
      store.saveWorkCalendarEvents(scope, [
        {
          id: 'ev_1',
          layer: 'bot',
          title: '越权日程',
          date: '2026-12-23',
          startTime: '10:00',
          endTime: '11:00',
          timezone: 'GMT+8',
          status: 'confirmed',
          imip_partstat: 'ACCEPTED',
          confirmed_status: 'confirmed',
          statusLabel: 'Confirmed',
          detail: 'D',
          canSendEmail: true,
        },
      ]),
    ).rejects.toThrow(/无权跨租户/);
    const calSql = queries.find((q) => q.text.includes('INSERT INTO calendar_events'))!;
    expect(calSql.text).toContain('WHERE calendar_events.tenant_id = EXCLUDED.tenant_id');
    expect(calSql.text).toContain('RETURNING event_id');

    // Happy-path saveDraft with perVendorOverrides & botId verifies explicit ::jsonb/::timestamptz casts & EXCLUDED scope WHERE
    draftRowCount = 1;
    await store.saveDraft(
      scope,
      {
        id: 'd_pg_ok',
        mode: 'new',
        senderMode: 'bot',
        botId: 'b1',
        to: 'a@example.com, b@example.com',
        subject: 'PG 草稿回归测试',
        body: '正文内容',
        attachments: [
          {
            id: 'att_1',
            name: 'spec.pdf',
            sizeLabel: '12 KB',
            sha256: 'b'.repeat(64),
            contentType: 'application/pdf',
          },
        ],
        perVendorOverrides: {
          'a@example.com': {
            subject: 'A 专属询价',
            body: '仅给 A 的补充说明',
            attachments: [],
            customized: true,
            subjectCustomized: true,
            bodyCustomized: true,
            attachmentsCustomized: false,
            systemChecked: true,
            humanConfirmed: true,
            needsRecheck: false,
          },
        },
        updatedAt: '2026-12-18T10:00:00.000Z',
      },
      'prn_1',
    );
    const draftSql = queries.find((q) => q.text.includes('INSERT INTO compose_drafts'))!;
    expect(draftSql.text).toContain('$15::jsonb');
    expect(draftSql.text).toContain('$18::jsonb');
    expect(draftSql.text).toContain('$19::timestamptz');
    expect(draftSql.text).toContain('WHERE compose_drafts.tenant_id = EXCLUDED.tenant_id');
    expect(draftSql.text).toContain('RETURNING draft_id');

    draftRowCount = 0;
    await expect(
      store.saveDraft(
        scope,
        {
          id: 'd_1',
          mode: 'new',
          senderMode: 'human',
          to: '',
          subject: '',
          body: '',
          attachments: [],
          updatedAt: new Date().toISOString(),
        },
        'prn_1',
      ),
    ).rejects.toThrow(/无权跨租户/);

    threadRowCount = 0;
    await expect(
      store.saveMailThread(scope, {
        id: 'm_1',
        folder: 'inbox',
        unread: false,
        pending: false,
        starred: false,
        labels: [],
        fromName: 'A',
        fromEmail: 'a@example.com',
        participants: ['a@example.com'],
        timeLabel: '10:00',
        subject: 'S',
        snippet: 'Sn',
        verificationLevel: 'E1',
        verifyLabel: 'E1',
        botHandling: false,
        botQueuedAutoReplies: 0,
        humanTakenOver: false,
        noticeType: 'none',
        noticeText: '',
        messages: [],
        securityDetails: {
          atSendTime: 'ok',
          currentStatus: 'ok',
          coverageGap: 'none',
          inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
        },
      }),
    ).rejects.toThrow(/无权跨租户/);
  });

  it('covers V2.3 inbound_webhook_events & ingestInboundEmail parameterized SQL with triple isolation and validates 004_v23_inbound_webhooks.sql', async () => {
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/004_v23_inbound_webhooks.sql'),
      'utf8',
    );
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS inbound_webhook_events');
    expect(migrationSql).toContain('svix_id');
    expect(migrationSql).toContain('uq_inbound_webhook_provider_email');
    expect(migrationSql).toContain("WHERE provider_email_id IS NOT NULL AND status = 'ingested'");
    expect(migrationSql).toContain('idx_mail_messages_rfc_lookup');
    expect(migrationSql).toContain('idx_mail_send_outbox_rfc_lookup');

    const existingSentThreadRow = {
      thread_id: 'm_sent_pg_1',
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      mailbox_id: 'mbx_procurement',
      folder: 'sent',
      unread: false,
      pending: false,
      starred: false,
      labels_json: [],
      from_name: '发往 恒星电气',
      from_email: 'sales@starlight.example',
      participants_json: ['sales@starlight.example', 'procurement@bot.acme.example'],
      time_label: '10:00',
      subject: '500kW 储能变流器询价',
      snippet: '请提供最新报价',
      verification_level: 'E2',
      verify_label: '已发送',
      bot_handling: false,
      bot_id: null,
      bot_name: null,
      bot_queued_auto_replies: 0,
      human_taken_over: false,
      taken_over_by: null,
      taken_over_at: null,
      bot_draft_ready_json: null,
      high_risk_pause_json: null,
      pending_send_json: null,
      notice_type: 'none',
      notice_text: '',
      messages_json: [
        {
          id: 'msg_out_1',
          outgoing: true,
          senderDisplay: '张伟',
          senderEmail: 'procurement@bot.acme.example',
          timeLabel: '10:00',
          sentAtIso: '2026-12-18T10:00:00.000Z',
          bodyText: '请提供最新报价',
          attachments: [],
        },
      ],
      security_details_json: {
        atSendTime: 'ok',
        currentStatus: 'ok',
        coverageGap: 'none',
        inboundDomainCheck: { level: 'E2', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
      },
      internal_forward_meta_json: null,
    };

    let duplicateByEmail = false;
    let threadUpsertCount = 1;
    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes("FROM inbound_webhook_events WHERE provider = $1 AND provider_email_id = $2 AND status = 'ingested'")) {
        return duplicateByEmail
          ? {
              rows: [
                {
                  svix_id: 'svix_1',
                  provider: 'resend',
                  event_type: 'email.received',
                  provider_email_id: 'em_pg_1',
                  matched_thread_id: 'm_sent_pg_1',
                  status: 'ingested',
                  received_at: '2026-12-18T10:05:00.000Z',
                },
              ],
              rowCount: 1,
            }
          : { rows: [], rowCount: 0 };
      }
      if (sql.includes('INSERT INTO inbound_webhook_events')) {
        return { rows: [{ svix_id: 'svix_1' }], rowCount: 1 };
      }
      if (sql.includes('SELECT thread_id FROM mail_send_outbox')) {
        return { rows: [{ thread_id: 'm_sent_pg_1' }], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM mail_threads WHERE thread_id = $1')) {
        return { rows: [existingSentThreadRow], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO mail_threads')) {
        return {
          rows: threadUpsertCount === 1 ? [{ thread_id: 'm_sent_pg_1' }] : [],
          rowCount: threadUpsertCount,
        };
      }
      if (sql.includes('INSERT INTO mail_messages')) {
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    // 1. Claim webhook event -> claimed
    const claim1 = await store.claimInboundWebhookEvent({
      svixId: 'svix_1',
      provider: 'resend',
      eventType: 'email.received',
      providerEmailId: 'em_pg_1',
    });
    expect(claim1.state).toBe('claimed');
    const claimInsert = queries.find((q) => q.text.includes('INSERT INTO inbound_webhook_events'))!;
    expect(claimInsert.text).toContain("WHERE inbound_webhook_events.status <> 'ingested'");
    expect(claimInsert.values).toEqual(['svix_1', 'resend', 'email.received', 'em_pg_1']);

    // 2. Duplicate provider_email_id when status='ingested' -> duplicate
    duplicateByEmail = true;
    const claimDup = await store.claimInboundWebhookEvent({
      svixId: 'svix_2',
      provider: 'resend',
      eventType: 'email.received',
      providerEmailId: 'em_pg_1',
    });
    expect(claimDup.state).toBe('duplicate');

    // 3. ingestInboundEmail matches via triple-isolated mail_messages / mail_send_outbox, promotes sent -> inbox, inserts mail_messages
    const ingested = await store.ingestInboundEmail({
      scope,
      recipientKind: 'human',
      recipientMailbox: 'procurement@bot.acme.example',
      mailboxId: 'mbx_procurement',
      provider: 'resend',
      providerEmailId: 'em_pg_1',
      svixId: 'svix_1',
      rfcMessageId: '<reply-pg-1@starlight.example>',
      referencedMessageIds: ['<tl-act-123@bot.acme.example>'],
      fromName: '恒星销售',
      fromEmail: 'sales@starlight.example',
      to: ['procurement@bot.acme.example'],
      cc: [],
      subject: 'Re: 500kW 储能变流器询价',
      bodyText: '已附上含税报价，请查收。',
      snippet: '已附上含税报价，请查收。',
      sentAtIso: '2026-12-18T10:15:00.000Z',
      attachments: [],
    });
    expect(ingested.mergedIntoExistingThread).toBe(true);
    expect(ingested.matchStrategy).toBe('rfc_message_id');
    expect(ingested.thread.folder).toBe('inbox');
    expect(ingested.thread.unread).toBe(true);
    expect(ingested.thread.messages).toHaveLength(2);

    // Verify triple isolation on mail_messages lookup, mail_send_outbox lookup, mail_threads upsert, and mail_messages insert
    const msgLookup = queries.find((q) => q.text.includes('SELECT thread_id FROM mail_messages'))!;
    expect(msgLookup.text).toContain('tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3');
    expect(msgLookup.values.slice(0, 3)).toEqual([
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
    ]);

    const outboxLookup = queries.find((q) => q.text.includes('SELECT thread_id FROM mail_send_outbox'))!;
    expect(outboxLookup.text).toContain('tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3');

    const threadUpsert = queries.find((q) => q.text.includes('INSERT INTO mail_threads'))!;
    expect(threadUpsert.text).toContain('WHERE mail_threads.tenant_id = $2');
    expect(threadUpsert.text).toContain('AND mail_threads.legal_entity_id = $3');
    expect(threadUpsert.text).toContain('AND mail_threads.project_id = $4');

    const msgInsert = queries.find((q) => q.text.includes('INSERT INTO mail_messages'))!;
    expect(msgInsert.values[2]).toBe(scope.tenantId);
    expect(msgInsert.values[3]).toBe(scope.legalEntityId);
    expect(msgInsert.values[4]).toBe(scope.projectId);
    expect(msgInsert.values[5]).toBe('<reply-pg-1@starlight.example>');

    // 4. Finalize webhook event SQL
    await store.finalizeInboundWebhookEvent({
      svixId: 'svix_1',
      status: 'ingested',
      rfcMessageId: '<reply-pg-1@starlight.example>',
      recipientMailbox: 'procurement@bot.acme.example',
      matchedThreadId: ingested.thread.id,
      matchedMessageId: ingested.message.id,
      detail: 'ingested:rfc_message_id',
    });
    const finalizeQuery = queries.find((q) => q.text.includes('UPDATE inbound_webhook_events'))!;
    expect(finalizeQuery.values[0]).toBe('svix_1');
    expect(finalizeQuery.values[1]).toBe('ingested');

    // 5. Cross-scope collision on mail_threads upsert rolls back cleanly
    threadUpsertCount = 0;
    await expect(
      store.ingestInboundEmail({
        scope,
        recipientKind: 'human',
        recipientMailbox: 'procurement@bot.acme.example',
        mailboxId: 'mbx_procurement',
        provider: 'resend',
        providerEmailId: 'em_pg_2',
        svixId: 'svix_3',
        referencedMessageIds: ['<tl-act-123@bot.acme.example>'],
        fromName: '恒星销售',
        fromEmail: 'sales@starlight.example',
        to: ['procurement@bot.acme.example'],
        cc: [],
        subject: 'Re: 500kW 储能变流器询价',
        bodyText: '跨租户写入应被拒绝',
        snippet: '跨租户写入应被拒绝',
        sentAtIso: '2026-12-18T10:16:00.000Z',
        attachments: [],
      }),
    ).rejects.toThrow(/无权跨租户/);
  });

  it('covers V2.5 internal_idempotency_keys triple-scoped parameterized SQL and validates 005_v25_embed_contracts.sql', async () => {
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/005_v25_embed_contracts.sql'),
      'utf8',
    );
    expect(migrationSql).toContain('CREATE TABLE IF NOT EXISTS internal_idempotency_keys');
    expect(migrationSql).toContain('PRIMARY KEY (tenant_id, legal_entity_id, project_id, idempotency_key)');
    expect(migrationSql).toContain('route_key');
    expect(migrationSql).toContain('request_hash');
    expect(migrationSql).toContain('status_code');
    expect(migrationSql).toContain('response_json');

    const storedRow = {
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      idempotency_key: 'bot_01:approve:rev2',
      route_key: 'POST:/api/v1/bots/bot_01/approve',
      request_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      status_code: 200,
      response_json: { provisionedMailbox: 'rfq-01@company.example' },
      created_at: '2026-12-18T12:00:00.000Z',
    };

    let insertReturnsRow = true;
    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('INSERT INTO internal_idempotency_keys')) {
        return insertReturnsRow ? { rows: [storedRow], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      if (sql.includes('FROM internal_idempotency_keys')) {
        return { rows: [storedRow], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    // 1. Insert new triple-scoped idempotency key
    const saved = await store.saveInternalIdempotencyKey({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      idempotencyKey: 'bot_01:approve:rev2',
      routeKey: 'POST:/api/v1/bots/bot_01/approve',
      requestHash: storedRow.request_hash,
      statusCode: 200,
      responseJson: { provisionedMailbox: 'rfq-01@company.example' },
    });
    expect(saved.inserted).toBe(true);
    expect(saved.record.idempotencyKey).toBe('bot_01:approve:rev2');

    const insertSql = queries.find((q) => q.text.includes('INSERT INTO internal_idempotency_keys'))!;
    expect(insertSql.text).toContain(
      'ON CONFLICT (tenant_id, legal_entity_id, project_id, idempotency_key) DO NOTHING',
    );
    expect(insertSql.text).toContain('$8::jsonb');
    expect(insertSql.values.slice(0, 4)).toEqual([
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
      'bot_01:approve:rev2',
    ]);

    // 2. Lookup uses parameterized triple isolation WHERE clause
    const fetched = await store.getInternalIdempotencyKey(scope, 'bot_01:approve:rev2');
    expect(fetched?.statusCode).toBe(200);
    const selectSql = queries.find((q) => q.text.includes('FROM internal_idempotency_keys'))!;
    expect(selectSql.text).toContain(
      'WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND idempotency_key = $4',
    );
    expect(selectSql.values).toEqual([
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
      'bot_01:approve:rev2',
    ]);

    // 3. Conflict on duplicate insert falls back to existing stored record cleanly
    insertReturnsRow = false;
    const duplicate = await store.saveInternalIdempotencyKey({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      idempotencyKey: 'bot_01:approve:rev2',
      routeKey: 'POST:/api/v1/bots/bot_01/approve',
      requestHash: storedRow.request_hash,
      statusCode: 200,
      responseJson: { provisionedMailbox: 'rfq-01@company.example' },
    });
    expect(duplicate.inserted).toBe(false);
    expect(duplicate.record.statusCode).toBe(200);
  });

  it('covers V2.6 bot_identities.external_bot_id parameterized SQL read/write/triple-scoped filter & validates 006_v26_external_bot_id.sql', async () => {
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/bff/migrations/006_v26_external_bot_id.sql'),
      'utf8',
    );
    expect(migrationSql).toContain('BEGIN;');
    expect(migrationSql).toContain('COMMIT;');
    expect(migrationSql).toContain('ALTER TABLE bot_identities');
    expect(migrationSql).toContain('ADD COLUMN IF NOT EXISTS external_bot_id TEXT');
    expect(migrationSql).toContain('CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_identities_external_bot_id');
    expect(migrationSql).toContain('(tenant_id, legal_entity_id, project_id, external_bot_id)');
    expect(migrationSql).toContain('WHERE external_bot_id IS NOT NULL');

    const botRow = {
      bot_id: 'b_v26_pg_1',
      internal_agent_id: 'TL-AGT-V261',
      external_bot_id: 'cuid_pg_host_bot_01',
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      org_name: '示例企业',
      name: 'PG 映射测试 Bot',
      role_label: '询价专员',
      mailbox_address: 'pg-v26-01@bot.acme.example',
      stalwart_account_id: 'tl-agt-v261',
      lifecycle_state: 'active',
      fencing_epoch: 1,
      approver: '李明',
      since_label: '已启用',
      revoked_at: null,
      national_aic_json: { status: 'unassigned', note: '' },
      acps_sandbox_json: { formatValid: false, note: '' },
      e2_public_card_json: {
        publisherDomain: 'bot.acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: 'self',
        knownRevocationHistory: [],
      },
      allowed_json: ['询价'],
      forbidden_json: ['禁止签约'],
      changes_json: [],
      handover_json: null,
      business_card_json: null,
      binding_meta_json: null,
      national_aic_slots_json: null,
    };

    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('INSERT INTO bot_identities')) {
        return { rows: [{ bot_id: 'b_v26_pg_1' }], rowCount: 1 };
      }
      if (sql.includes('FROM bot_identities b')) {
        return { rows: [botRow], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);

    // 1. saveBot persists external_bot_id as parameterized value $25
    const saved = await store.saveBot({
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      stalwartAccountId: 'tl-agt-v261',
      fencingEpoch: 1,
      record: {
        id: 'b_v26_pg_1',
        externalBotId: '  cuid_pg_host_bot_01  ',
        name: 'PG 映射测试 Bot',
        status: 'active',
        internalId: 'TL-AGT-V261',
        org: '示例企业',
        role: '询价专员',
        mailbox: 'pg-v26-01@bot.acme.example',
        approver: '李明',
        since: '已启用',
        nationalAicSlot: { status: 'unassigned', note: '' },
        acpsSandbox: { formatValid: false, note: '' },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: 'self',
          knownRevocationHistory: [],
        },
        allowed: ['询价'],
        forbidden: ['禁止签约'],
        changes: [],
      },
    });
    expect(saved.record.externalBotId).toBe('cuid_pg_host_bot_01');
    const insertBotQuery = queries.find((q) => q.text.includes('INSERT INTO bot_identities'))!;
    expect(insertBotQuery.text).toContain('external_bot_id');
    expect(insertBotQuery.text).toContain('external_bot_id = EXCLUDED.external_bot_id');
    expect(insertBotQuery.values[24]).toBe('cuid_pg_host_bot_01');

    // 2. listBots(scope, { externalBotId }) enforces triple isolation + parameterized external_bot_id = $4
    const listed = await store.listBots(scope, { externalBotId: 'cuid_pg_host_bot_01' });
    expect(listed).toHaveLength(1);
    expect(listed[0].record.externalBotId).toBe('cuid_pg_host_bot_01');
    const filterListQuery = queries.find((q) => q.text.includes('AND b.external_bot_id = $4'))!;
    expect(filterListQuery.text).toContain('WHERE b.tenant_id = $1');
    expect(filterListQuery.text).toContain('AND b.legal_entity_id = $2');
    expect(filterListQuery.text).toContain('AND b.project_id = $3');
    expect(filterListQuery.values).toEqual([
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
      'cuid_pg_host_bot_01',
    ]);

    // 3. getBotByIdOrExternalId enforces triple isolation & deterministic priority (bot_id > internal_agent_id > external_bot_id)
    const resolved = await store.getBotByIdOrExternalId(scope, 'cuid_pg_host_bot_01');
    expect(resolved?.record.id).toBe('b_v26_pg_1');
    expect(resolved?.record.externalBotId).toBe('cuid_pg_host_bot_01');
    const lookupQuery = queries.find((q) =>
      q.text.includes('(b.bot_id = $4 OR b.internal_agent_id = $4 OR b.external_bot_id = $4)'),
    )!;
    expect(lookupQuery.text).toContain('WHERE b.tenant_id = $1');
    expect(lookupQuery.text).toContain('AND b.legal_entity_id = $2');
    expect(lookupQuery.text).toContain('AND b.project_id = $3');
    expect(lookupQuery.text).toContain('WHEN b.bot_id = $4 THEN 0');
    expect(lookupQuery.values).toEqual([
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
      'cuid_pg_host_bot_01',
    ]);
  });

  it('V2.11 findPrincipalBySubjectInScope strictly scopes SQL by (tenant_id, legal_entity_id, active) and matches principal_id / user_id / oidc_subject with deterministic priority', async () => {
    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('FROM principals p') && sql.includes('p.oidc_subject = $3')) {
        return {
          rows: [
            {
              principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
              user_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
              tenant_id: 'org_acme_prod',
              legal_entity_id: 'le_default_org_acme_prod',
              username: 'qa_lead',
              password_hash: '',
              display_name: '甲',
              title: '测试负责人',
              org_name: '示例企业生产组织',
              avatar_text: '甲',
              primary_role: 'manager',
              roles: ['manager'],
              authorized_project_ids: [],
              mailbox_id: 'mbx_qa_lead',
              mailbox_address: 'qa-lead@company.example',
              corp_email: 'qa-lead@company.example',
              emp_no: 'QA-001',
              oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
              status: 'active',
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);
    const resolved = await store.findPrincipalBySubjectInScope(
      'org_acme_prod',
      'le_default_org_acme_prod',
      'd06b0001-45d2-4734-bfc1-b01a1423193d',
    );
    expect(resolved).not.toBeNull();
    expect(resolved?.mailboxAddress).toBe('qa-lead@company.example');

    const sqlQuery = queries.find((q) => q.text.includes('p.oidc_subject = $3'))!;
    expect(sqlQuery.text).toContain('WHERE p.tenant_id = $1');
    expect(sqlQuery.text).toContain('AND p.legal_entity_id = $2');
    expect(sqlQuery.text).toContain("AND p.status = 'active'");
    expect(sqlQuery.text).toContain('(p.principal_id = $3 OR p.user_id = $3 OR p.oidc_subject = $3)');
    expect(sqlQuery.text).toContain('WHEN p.principal_id = $3 THEN 0');
    expect(sqlQuery.text).toContain('END, p.principal_id ASC');
    expect(sqlQuery.values).toEqual([
      'org_acme_prod',
      'le_default_org_acme_prod',
      'd06b0001-45d2-4734-bfc1-b01a1423193d',
    ]);

    // Blank subject returns null without hitting PG
    const blank = await store.findPrincipalBySubjectInScope(
      'org_acme_prod',
      'le_default_org_acme_prod',
      '   ',
    );
    expect(blank).toBeNull();
    expect(queries).toHaveLength(1);
  });

  it('V2.12 ensureHostAssertionShadowPrincipal enforces tenant existence, ON CONFLICT DO NOTHING idempotency, unverifiable shadow password sentinel, cross-tenant/disabled fail-closed guards, and zero overwrite of standalone principals', async () => {
    const samplePrincipal: PrincipalRecord = {
      userId: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
      principal_id: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
      tenant_id: 'org_acme_prod',
      legal_entity_id: 'le_default_org_acme_prod',
      project_id: 'space:sp_prod_mail',
      username: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
      passwordSalt: '',
      passwordHash: '',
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
      emp_no: 'HOST-D06B0001',
      oidc_subject: 'd06b0001-45d2-4734-bfc1-b01a1423193d',
      status: 'active',
    };

    // 1. Unregistered tenant -> fail-closed 403 tenant_not_found, NEVER inserts into tenants_legal_entities or principals
    {
      const { pool, queries } = createMockPgPool(() => ({ rows: [], rowCount: 0 }));
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.reason).toBe('tenant_not_found');
      }
      expect(queries.some((q) => q.text.includes('FROM tenants_legal_entities'))).toBe(true);
      expect(queries.some((q) => q.text.includes('INSERT INTO tenants_legal_entities'))).toBe(false);
      expect(queries.some((q) => q.text.includes('INSERT INTO principals'))).toBe(false);
    }

    // 2. First-time insert in valid tenant -> ON CONFLICT DO NOTHING + disabled password sentinel + scoped shadow username
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('INSERT INTO principals')) {
          return { rows: [{ principal_id: samplePrincipal.principal_id }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res).toEqual({
        ok: true,
        principalId: samplePrincipal.principal_id,
        created: true,
      });

      const insertQuery = queries.find((q) => q.text.includes('INSERT INTO principals'))!;
      const selectPrincipalQuery = queries.find((q) => q.text.includes('FROM principals'))!;
      expect(selectPrincipalQuery.text).toContain('OR username = $4');
      expect(selectPrincipalQuery.text).not.toContain('lower(username)');
      expect(insertQuery.text).toContain('ON CONFLICT DO NOTHING');
      expect(insertQuery.text).toContain('RETURNING principal_id');
      const expectedShadowUsername = buildHostAssertionShadowUsername(
        samplePrincipal.tenant_id,
        samplePrincipal.principal_id,
      );
      expect(expectedShadowUsername).toMatch(
        /^sso:org_acme_prod:d06b0001-45d2-4734-bfc1-b01a1423193d:[0-9a-f]{8}$/,
      );
      expect(buildHostAssertionShadowUsername('org_acme_prod', 'usr_AbC')).not.toBe(
        buildHostAssertionShadowUsername('org_acme_prod', 'usr_abc'),
      );
      expect(insertQuery.values[4]).toBe(expectedShadowUsername);
      expect(insertQuery.values[5]).toBe(HOST_ASSERTION_SHADOW_PASSWORD_HASH);
      expect(queries.some((q) => q.text.includes('INSERT INTO tenants_legal_entities'))).toBe(false);
    }

    // 2b. [P0-1] Username-only collision in same tenant -> fail-closed 403 principal_identity_conflict, ZERO INSERT/UPDATE
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          return {
            rows: [
              {
                principal_id: 'prn_other_same_tenant',
                user_id: 'usr_other_same_tenant',
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: buildHostAssertionShadowUsername(
                  samplePrincipal.tenant_id,
                  samplePrincipal.principal_id,
                ),
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                oidc_subject: 'oidc_other_same_tenant',
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.reason).toBe('principal_identity_conflict');
      }
      expect(queries.some((q) => q.text.includes('INSERT INTO principals'))).toBe(false);
      expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
    }

    // 2c. [P0-1] Multi-principal ambiguity in same tenant (2 distinct principal_ids) -> fail-closed 403, ZERO INSERT/UPDATE
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          return {
            rows: [
              {
                principal_id: 'prn_ambig_1',
                user_id: samplePrincipal.userId,
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: 'ambig_1',
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                oidc_subject: 'other_oidc_1',
                status: 'active',
              },
              {
                principal_id: 'prn_ambig_2',
                user_id: 'other_user_2',
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: 'ambig_2',
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                oidc_subject: samplePrincipal.oidc_subject,
                status: 'active',
              },
            ],
            rowCount: 2,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.reason).toBe('principal_identity_conflict');
      }
      expect(queries.some((q) => q.text.includes('INSERT INTO principals'))).toBe(false);
      expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
    }

    // 3. Cross-tenant collision -> fail-closed 403 cross_tenant_collision, zero INSERT/UPDATE
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          return {
            rows: [
              {
                principal_id: samplePrincipal.principal_id,
                user_id: samplePrincipal.userId,
                tenant_id: 'org_other_corp',
                legal_entity_id: 'le_default_org_other_corp',
                username: 'sso:org_other_corp:victim',
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.reason).toBe('cross_tenant_collision');
      }
      expect(queries.some((q) => q.text.includes('INSERT INTO principals'))).toBe(false);
      expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
    }

    // 4. Disabled same-tenant principal -> fail-closed 403 principal_disabled, NEVER resurrected
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          return {
            rows: [
              {
                principal_id: samplePrincipal.principal_id,
                user_id: samplePrincipal.userId,
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: 'sso:org_acme_prod:disabled',
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                status: 'disabled',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.reason).toBe('principal_disabled');
      }
      expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
    }

    // 5. Existing standalone principal (real salt:scrypt password_hash) -> zero UPDATE, credentials untouched
    {
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          return {
            rows: [
              {
                principal_id: 'prn_standalone_owner',
                user_id: 'usr_standalone_owner',
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: 'owner',
                password_hash: `salt_owner:${'a'.repeat(64)}`,
                display_name: '独立版管理员',
                title: '管理员',
                avatar_text: '管',
                mailbox_id: 'mbx_owner',
                mailbox_address: 'owner@company.example',
                corp_email: 'owner@company.example',
                oidc_subject: samplePrincipal.oidc_subject,
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal({
        ...samplePrincipal,
        principal_id: 'prn_standalone_owner',
      });
      expect(res).toEqual({ ok: true, principalId: 'prn_standalone_owner', created: false });
      expect(queries.some((q) => q.text.includes('UPDATE principals'))).toBe(false);
    }

    // 6. Concurrent ON CONFLICT DO NOTHING (rowCount=0) -> re-verifies tenant ownership & active status
    {
      let principalSelectCount = 0;
      const { pool, queries } = createMockPgPool((sql) => {
        if (sql.includes('FROM tenants_legal_entities')) {
          return { rows: [{ '?column?': 1 }], rowCount: 1 };
        }
        if (sql.includes('FROM principals')) {
          principalSelectCount += 1;
          if (principalSelectCount === 1) {
            return { rows: [], rowCount: 0 };
          }
          return {
            rows: [
              {
                principal_id: samplePrincipal.principal_id,
                user_id: samplePrincipal.userId,
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: buildHostAssertionShadowUsername(
                  samplePrincipal.tenant_id,
                  samplePrincipal.principal_id,
                ),
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        if (sql.includes('INSERT INTO principals')) {
          // Simulate concurrent insert winning the race
          return { rows: [], rowCount: 0 };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const res = await store.ensureHostAssertionShadowPrincipal(samplePrincipal);
      expect(res).toEqual({
        ok: true,
        principalId: samplePrincipal.principal_id,
        created: false,
      });
      expect(principalSelectCount).toBe(2);
      expect(queries.some((q) => q.text.includes('ON CONFLICT DO NOTHING'))).toBe(true);
    }

    // 7. Shadow password sentinel NEVER verifies on PgBffStore.verifyPrincipalPassword
    {
      const { pool } = createMockPgPool((sql) => {
        if (sql.includes('FROM principals p')) {
          return {
            rows: [
              {
                principal_id: samplePrincipal.principal_id,
                user_id: samplePrincipal.userId,
                tenant_id: samplePrincipal.tenant_id,
                legal_entity_id: samplePrincipal.legal_entity_id,
                username: buildHostAssertionShadowUsername(
                  samplePrincipal.tenant_id,
                  samplePrincipal.principal_id,
                ),
                password_hash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
                display_name: '甲',
                title: '审批负责人',
                org_name: '示例企业',
                avatar_text: '甲',
                primary_role: 'manager',
                roles: ['manager'],
                authorized_project_ids: [],
                mailbox_id: 'mbx_qa_lead',
                mailbox_address: 'qa-lead@company.example',
                corp_email: 'qa-lead@company.example',
                emp_no: null,
                oidc_subject: samplePrincipal.principal_id,
                status: 'active',
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      });
      const store = new PgBffStore(pool);
      const loaded = await store.findPrincipalByUsername(
        buildHostAssertionShadowUsername(samplePrincipal.tenant_id, samplePrincipal.principal_id),
      );
      expect(loaded).not.toBeNull();
      expect(loaded?.passwordSalt).toBe('');
      expect(loaded?.passwordHash).toBe('');
      expect(store.verifyPrincipalPassword(loaded!, '')).toBe(false);
      expect(store.verifyPrincipalPassword(loaded!, HOST_ASSERTION_SHADOW_PASSWORD_HASH)).toBe(false);
      expect(store.verifyPrincipalPassword(loaded!, 'TorchLink#2026')).toBe(false);
    }
  });

  it('V2.21 zero-migration PG16 compatibility: persists & restores draft bodyHtml and risk metadata inside existing compose_drafts.per_vendor_overrides_json without leaking internal meta key', async () => {
    let savedJsonbParam: string | null = null;
    const { pool, queries } = createMockPgPool((sql, values) => {
      if (sql.includes('SELECT principal_id') && sql.includes('FROM principals')) {
        return { rows: [{ principal_id: 'prn_real_human_owner' }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO compose_drafts')) {
        savedJsonbParam = typeof values?.[17] === 'string' ? values[17] : null;
        return { rows: [{ draft_id: 'd_v221_html' }], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM compose_drafts') ||
          (sql.includes('SELECT *, CASE WHEN pg_current_xact_id_if_assigned() IS NULL') &&
            sql.includes('END AS draft_version FROM compose_drafts') && sql.includes('WHERE draft_id = $1'))) {
        return {
          rows: [
            {
              draft_id: 'd_v221_html',
              tenant_id: 't1',
              legal_entity_id: 'le1',
              project_id: 'p1',
              principal_id: 'prn_real_human_owner',
              mode: 'new',
              thread_id: null,
              sender_mode: 'bot',
              bot_id: 'bot_1',
              to_addr: 'vendor@example.com',
              cc_addr: 'cc@example.com',
              subject: '富文本草稿',
              body: '纯文本正文',
              quoted_text: null,
              attachments_json: [],
              bot_originated: true,
              approved_by_human: false,
              per_vendor_overrides_json: savedJsonbParam ? JSON.parse(savedJsonbParam) : null,
              updated_at: '2026-12-28T02:00:00.000Z',
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);
    const scope = { tenantId: 't1', legalEntityId: 'le1', projectId: 'p1' };
    // [P0-1] Resolves real active principal_id in principals table (never synthetic bot:*)
    const ownerPrincipalId = await store.findActiveDraftOwnerPrincipalId('t1', 'le1');
    expect(ownerPrincipalId).toBe('prn_real_human_owner');

    const savedDraft = await store.saveDraft(
      scope,
      {
        id: 'd_v221_html',
        mode: 'new',
        senderMode: 'bot',
        botId: 'bot_1',
        ownerBotId: 'bot_1',
        to: 'vendor@example.com',
        cc: 'cc@example.com',
        subject: '富文本草稿',
        body: '纯文本正文',
        bodyHtml: '<p>富文本<strong>正文</strong></p>',
        highRiskStatus: 'blocked_for_review',
        pauseReason: '命中高危承诺护栏',
        triggeredPhrase: '确认下单',
        attachments: [],
        botOriginated: true,
        approvedByHuman: false,
        perVendorOverrides: JSON.parse(
          JSON.stringify({
            'vendor@example.com': {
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
            },
            __torchlink_draft_meta__: { polluted: true },
          }),
        ),
        updatedAt: '2026-12-28T02:00:00.000Z',
      },
      ownerPrincipalId!,
    );

    // Strictly reuses existing 001_init.sql columns (zero body_html column added) & writes real principal_id FK
    const insertSql = queries.find((q) => q.text.includes('INSERT INTO compose_drafts'))!;
    expect(insertSql.text).not.toContain('body_html');
    expect(insertSql.text).toContain('per_vendor_overrides_json');
    expect(insertSql.values?.[4]).toBe('prn_real_human_owner');
    expect(String(insertSql.values?.[4])).not.toMatch(/^bot:/);
    expect(savedJsonbParam).toBeTruthy();
    // [P1-2] saveDraft return value strips __torchlink_draft_meta__
    expect(
      Object.prototype.hasOwnProperty.call(
        savedDraft.perVendorOverrides ?? {},
        '__torchlink_draft_meta__',
      ),
    ).toBe(false);

    const loaded = await store.getDraftRecord(scope, 'd_v221_html');
    expect(queries.filter(q => q.text.includes('AS draft_version FROM compose_drafts'))).toHaveLength(1);
    expect(loaded).not.toBeNull();
    expect(loaded!.principalId).toBe('prn_real_human_owner');
    expect(loaded!.draft.ownerBotId).toBe('bot_1');
    expect(loaded!.draft.bodyHtml).toBe('<p>富文本<strong>正文</strong></p>');
    expect(loaded!.draft.highRiskStatus).toBe('blocked_for_review');
    expect(loaded!.draft.pauseReason).toBe('命中高危承诺护栏');
    expect(loaded!.draft.triggeredPhrase).toBe('确认下单');
    expect(loaded!.draft.perVendorOverrides?.['vendor@example.com']?.subject).toBe('定制主题');
    // Internal storage key MUST NEVER leak into perVendorOverrides
    expect(
      Object.prototype.hasOwnProperty.call(
        loaded!.draft.perVendorOverrides ?? {},
        '__torchlink_draft_meta__',
      ),
    ).toBe(false);
  });

  it('V2.22: listCalendarInvitationsByOrganizer executes parameterized triple-isolated SQL against 008 calendar_invitations/calendar_invitation_attendees with zero SQL migrations', async () => {
    const nowIso = '2027-01-15T02:00:00.000Z';
    const invRow = {
      invitation_id: 'calinv_pg_v222_1',
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      principal_id: 'prn_real_human_owner',
      organizer_email: 'growth-a@company.example',
      organizer_name: '商务增长官A',
      ical_uid: 'tl-ics-v222@company.example',
      sequence: 0,
      method: 'REQUEST',
      title: 'PG V2.22 日程邀约',
      description: '零迁移验证',
      location: '线上会议室',
      start_iso: '2027-01-15T02:00:00.000Z',
      end_iso: '2027-01-15T03:00:00.000Z',
      tzid: 'Asia/Shanghai',
      rrule: null,
      recurrence_id: null,
      preview_digest: 'b'.repeat(64),
      approval_ref: null,
      idempotency_key: 'idem-v222-pg-1',
      status: 'sent',
      created_at: nowIso,
      updated_at: nowIso,
    };
    const attRow = {
      invitation_id: 'calinv_pg_v222_1',
      tenant_id: scope.tenantId,
      legal_entity_id: scope.legalEntityId,
      project_id: scope.projectId,
      attendee_email: 'guest@external.example',
      attendee_name: '外部嘉宾',
      role: 'REQ-PARTICIPANT',
      is_external: true,
      delivery_status: 'sent',
      delivery_error: null,
      rfc_message_id: '<tl-ics-v222-0@company.example>',
      partstat: 'ACCEPTED',
      reply_sequence: 0,
      reply_comment: '准时参加',
      replied_at: nowIso,
      reply_message_id: '<reply-v222@external.example>',
      updated_at: nowIso,
    };

    const { pool, queries } = createMockPgPool((sql) => {
      if (sql.includes('SELECT COUNT(*)::int AS total FROM')) {
        return { rows: [{ total: 1 }], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM ( SELECT DISTINCT ON (ical_uid)')) {
        return { rows: [invRow], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM calendar_invitations')) {
        return { rows: [{ ...invRow, status: 'failed' }], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM calendar_invitation_attendees')) {
        return { rows: [attRow], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PgBffStore(pool);
    const page = await store.listCalendarInvitationsByOrganizer(scope, 'growth-a@company.example', {
      status: 'sent',
      fromIso: '2027-01-15T00:00:00.000Z',
      toIso: '2027-01-16T00:00:00.000Z',
      limit: 1000,
      offset: 0,
    });

    expect(page.total).toBe(1);
    expect(page.items).toHaveLength(1);
    expect(page.items[0]!.invitationId).toBe('calinv_pg_v222_1');
    expect(page.items[0]!.principalId).toBe('prn_real_human_owner');
    expect(page.items[0]!.attendees[0]!.partstat).toBe('ACCEPTED');

    // P1-1: Verify DISTINCT ON (ical_uid) deduplication runs INSIDE subquery BEFORE outer status & time-window filters!
    const countQuery = queries.find((q) => q.text.includes('SELECT COUNT(*)::int AS total FROM'));
    expect(countQuery).toBeDefined();
    expect(countQuery!.text).toContain('SELECT DISTINCT ON (ical_uid) * FROM calendar_invitations');
    expect(countQuery!.text).toContain("AND status <> 'failed'");
    expect(countQuery!.text).toContain('ORDER BY ical_uid, sequence DESC, updated_at DESC ) latest');
    const distinctIdx = countQuery!.text.indexOf('DISTINCT ON (ical_uid)');
    const outerWindowIdx = countQuery!.text.indexOf('end_iso::timestamptz > $6::timestamptz');
    expect(distinctIdx).toBeGreaterThan(-1);
    expect(outerWindowIdx).toBeGreaterThan(distinctIdx);
    expect(countQuery!.text).toContain('status = $5');
    expect(countQuery!.text).toContain('start_iso::timestamptz < $7::timestamptz');

    const pageQuery = queries.find((q) =>
      q.text.includes('SELECT * FROM ( SELECT DISTINCT ON (ical_uid)'),
    );
    expect(pageQuery).toBeDefined();
    expect(pageQuery!.values[7]).toBe(1000);

    const attQuery = queries.find((q) => q.text.includes('FROM calendar_invitation_attendees'));
    expect(attQuery).toBeDefined();
    expect(attQuery!.text).toContain('invitation_id = ANY($4::text[])');

    // Explicit status='failed' bypasses DISTINCT ON (status <> 'failed') so failed delivery logs stay inspectable
    const failedPage = await store.listCalendarInvitationsByOrganizer(
      scope,
      'growth-a@company.example',
      { status: 'failed', limit: 10, offset: 0 },
    );
    expect(failedPage.items).toHaveLength(1);
    expect(
      queries.some(
        (q) =>
          q.text.includes('SELECT * FROM calendar_invitations WHERE') &&
          !q.text.includes('DISTINCT ON') &&
          q.text.includes('status = $5'),
      ),
    ).toBe(true);
  });
});
