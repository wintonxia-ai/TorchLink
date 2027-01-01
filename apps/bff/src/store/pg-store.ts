import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { Pool, type QueryResult } from 'pg';
import {
  isPrivateFreeBusyBlock,
  normalizeExternalBotId,
  SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
  type CalendarEvent,
  type CalendarInvitationAttendeeRole,
  type CalendarInvitationDeliveryStatus,
  type CalendarInvitationMethod,
  type CalendarInvitationPartstat,
  type CalendarInvitationStatus,
  type ComposeDraft,
  type ContactIdentifier,
  type ContactRecord,
  type EnterpriseProfile,
  type MailTemplate,
  type MailThread,
  type PrivateCalendarAuthState,
  type PrivateFreeBusyBlock,
  type ReadOnlyDeadline,
  type SessionUser,
  type WorkCalendarEvent,
} from '@torchlink/core-sdk';
import { hashSessionId } from '../auth/security';
import {
  deriveFriendlyMailboxFallbackName,
  isFallbackMailboxPrefixName,
  sanitizeHumanDisplayName,
} from '../auth/host-assertion';
import type { BotCertificateStoredRecord } from '../crypto/bot-certificate';
import type { SignedOfflineHandoverBundle } from '../handover/handover-package';
import {
  buildHostAssertionShadowUsername,
  HOST_ASSERTION_SHADOW_PASSWORD_HASH,
  type ApplyCalendarInvitationReplyInput,
  type ApplyCalendarInvitationReplyResult,
  type AuditEventRecord,
  type BeginBotRevocationAtomicResult,
  type BffStore,
  type BotBindingTokenRecord,
  type BotEntity,
  type BotGatewayCredentialRecord,
  type CalendarInvitationAttendeeEntity,
  type CalendarInvitationEntity,
  type ClaimInboundWebhookInput,
  type ClaimInboundWebhookResult,
  type CommitBotApprovalAtomicInput,
  type CommitBotApprovalAtomicResult,
  type ConsumeApprovalCasInput,
  type ConsumeApprovalCasResult,
  type CreateCalendarInvitationResult,
  type EnsureHostAssertionShadowPrincipalResult,
  type FinalizeInboundWebhookInput,
  type FrozenApprovalEntity,
  type InboundWebhookEventRecord,
  type IngestInboundEmailInput,
  type IngestInboundEmailResult,
  type InternalIdempotencyRecord,
  type IssueBotGatewayCredentialAtomicResult,
  type IsolationScope,
  type ListBotsFilter,
  type OutboxActionEntity,
  type PrincipalRecord,
  type ResolvedInboundRecipient,
  type SessionRecord,
  type StoredDraftRecord,
} from './types';
import {
  applyInboundMessageToExistingThread,
  buildInboundMailMessage,
  createNewInboundThread,
  doesThreadMatchSubjectAndSender,
  normalizeRfcIdForLookup,
} from './inbound-helpers';
import {
  extractDraftOverridesAndMeta,
  sanitizeComposeDraftForReturn,
  serializeDraftOverridesAndMeta,
} from './draft-meta';

export interface PgClientLike {
  query(text: string, values?: unknown[]): Promise<Pick<QueryResult, 'rows' | 'rowCount'>>;
  release(destroy?: boolean): void;
}

export interface PgPoolLike {
  query(text: string, values?: unknown[]): Promise<Pick<QueryResult, 'rows' | 'rowCount'>>;
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

/**
 * Full PostgreSQL 16 Control-Plane Store (001_init.sql).
 * Zero unimplemented methods: every BffStore operation executes parameterized SQL
 * enforcing triple isolation (tenant_id, legal_entity_id, project_id), SHA-256 session hashing,
 * transactional single-use CAS, and pg_advisory_xact_lock audit chain serialization.
 */
export class PgBffStore implements BffStore {
  readonly backend = 'postgres' as const;
  private readonly pool: PgPoolLike;
  readonly notificationPool?: () => Pool;
  private readonly invalidations = new Set<(botId: string) => void>();

  onBotInvalidated(listener: (botId: string) => void) {
    this.invalidations.add(listener);
    return () => this.invalidations.delete(listener);
  }

  private invalidateBot(botId: string) {
    for (const notify of this.invalidations) {
      try {
        Promise.resolve(notify(botId)).catch(() => {});
      } catch {
        // A subscriber cannot roll back a committed change or block other listeners.
      }
    }
  }

  constructor(connectionStringOrPool: string | PgPoolLike) {
    this.pool =
      typeof connectionStringOrPool === 'string'
        ? new Pool({ connectionString: connectionStringOrPool })
        : connectionStringOrPool;
    if (typeof connectionStringOrPool === 'string') {
      this.notificationPool = () => new Pool({
        connectionString: connectionStringOrPool,
        max: 2,
        connectionTimeoutMillis: 150,
        statement_timeout: 150,
        lock_timeout: 50,
      });
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  async ping(): Promise<boolean> {
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch {
      return false;
    }
  }

  async findPrincipalByUsername(username: string): Promise<PrincipalRecord | null> {
    const res = await this.pool.query(
      `SELECT p.*, t.org_name
         FROM principals p
         JOIN tenants_legal_entities t
           ON t.tenant_id = p.tenant_id AND t.legal_entity_id = p.legal_entity_id
        WHERE lower(p.username) = lower($1) AND p.status = 'active'
        LIMIT 1`,
      [username],
    );
    const row = res.rows[0];
    return row ? mapPrincipalRow(row) : null;
  }

  async findPrincipalById(principalId: string): Promise<PrincipalRecord | null> {
    const res = await this.pool.query(
      `SELECT p.*, t.org_name
         FROM principals p
         JOIN tenants_legal_entities t
           ON t.tenant_id = p.tenant_id AND t.legal_entity_id = p.legal_entity_id
        WHERE p.principal_id = $1 AND p.status = 'active'
        LIMIT 1`,
      [principalId],
    );
    const row = res.rows[0];
    return row ? mapPrincipalRow(row) : null;
  }

  async findPrincipalBySubjectInScope(
    tenantId: string,
    legalEntityId: string,
    subject: string,
  ): Promise<PrincipalRecord | null> {
    const trimmed = subject.trim();
    if (!trimmed) return null;
    const res = await this.pool.query(
      `SELECT p.*, t.org_name
         FROM principals p
         LEFT JOIN tenants_legal_entities t
           ON t.tenant_id = p.tenant_id AND t.legal_entity_id = p.legal_entity_id
        WHERE p.tenant_id = $1
          AND p.legal_entity_id = $2
          AND p.status = 'active'
          AND (p.principal_id = $3 OR p.user_id = $3 OR p.oidc_subject = $3)
        ORDER BY CASE
          WHEN p.principal_id = $3 THEN 0
          WHEN p.user_id = $3 THEN 1
          ELSE 2
        END, p.principal_id ASC
        LIMIT 1`,
      [tenantId, legalEntityId, trimmed],
    );
    const row = res.rows[0];
    return row ? mapPrincipalRow(row) : null;
  }

  async findActiveDraftOwnerPrincipalId(
    tenantId: string,
    legalEntityId: string,
    preferredPrincipalId?: string,
  ): Promise<string | null> {
    const trimmedPreferred = preferredPrincipalId?.trim();
    if (trimmedPreferred && !trimmedPreferred.startsWith('bot:')) {
      const prefRes = await this.pool.query(
        `SELECT principal_id
           FROM principals
          WHERE principal_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND status = 'active'
          LIMIT 1`,
        [trimmedPreferred, tenantId, legalEntityId],
      );
      if (prefRes.rows[0]?.principal_id) {
        return String(prefRes.rows[0].principal_id);
      }
    }

    const res = await this.pool.query(
      `SELECT principal_id
         FROM principals
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND status = 'active'
        ORDER BY CASE primary_role
          WHEN 'manager' THEN 0
          WHEN 'operator' THEN 1
          ELSE 2
        END, principal_id ASC
        LIMIT 1`,
      [tenantId, legalEntityId],
    );
    return res.rows[0]?.principal_id ? String(res.rows[0].principal_id) : null;
  }

  async findActiveInternalSenderByEmailInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    email: string,
  ): Promise<
    | { kind: 'principal'; principal: PrincipalRecord }
    | { kind: 'bot'; bot: BotEntity }
    | null
  > {
    const normalized = email.trim().toLowerCase();
    if (!normalized) return null;

    const prnRes = await this.pool.query(
      `SELECT p.*, t.org_name
         FROM principals p
         LEFT JOIN tenants_legal_entities t
           ON t.tenant_id = p.tenant_id AND t.legal_entity_id = p.legal_entity_id
        WHERE p.tenant_id = $1
          AND p.legal_entity_id = $2
          AND p.status = 'active'
          AND (lower(p.mailbox_address) = lower($3) OR lower(p.corp_email) = lower($3))
        ORDER BY CASE WHEN lower(p.mailbox_address) = lower($3) THEN 0 ELSE 1 END, p.principal_id ASC
        LIMIT 1`,
      [tenantId, legalEntityId, normalized],
    );
    if (prnRes.rows[0]) {
      return { kind: 'principal', principal: mapPrincipalRow(prnRes.rows[0]) };
    }

    const botRes = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.tenant_id = $1
          AND b.legal_entity_id = $2
          AND b.lifecycle_state = 'active'
          AND lower(b.mailbox_address) = lower($3)
        LIMIT 1`,
      [tenantId, legalEntityId, normalized],
    );
    if (botRes.rows[0]) {
      return { kind: 'bot', bot: mapBotRow(botRes.rows[0]) };
    }

    return null;
  }

  async hasVerifiedInternalOutboundProvenance(
    scope: { tenantId: string; legalEntityId: string },
    params: { messageId: string; senderEmail: string; recipientEmail: string },
  ): Promise<boolean> {
    const normalizedMessageId = normalizeRfcIdForLookup(params.messageId);
    const normalizedSender = params.senderEmail.trim().toLowerCase();
    const normalizedRecipient = params.recipientEmail.trim().toLowerCase();
    if (!normalizedMessageId || !normalizedSender || !normalizedRecipient) {
      return false;
    }

    // 1. Check accepted mail_send_outbox paired with same-(tenant_id, legal_entity_id) approval_snapshots
    const outboxRes = await this.pool.query(
      `SELECT 1
         FROM mail_send_outbox o
         JOIN approval_snapshots a
           ON a.approval_id = o.approval_id
          AND a.action_id = o.action_id
          AND a.tenant_id = o.tenant_id
          AND a.legal_entity_id = o.legal_entity_id
        WHERE o.tenant_id = $1
          AND o.legal_entity_id = $2
          AND o.state = 'accepted_by_provider'
          AND lower(btrim(o.rfc822_message_id, '<> ')) = $3
          AND lower(a.mailbox_address) = $4
          AND (
            lower(o.recipient_email) = $5
            OR EXISTS (
              SELECT 1
                FROM jsonb_array_elements_text(COALESCE(a.cc_json, '[]'::jsonb)) AS cc_addr
               WHERE lower(cc_addr) = $5
            )
          )
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, normalizedMessageId, normalizedSender, normalizedRecipient],
    );
    if (Number(outboxRes.rowCount ?? 0) > 0) {
      return true;
    }

    // 2. Check outgoing rows in mail_messages joined with same-(tenant_id, legal_entity_id) mail_threads
    const msgRes = await this.pool.query(
      `SELECT 1
         FROM mail_messages m
         JOIN mail_threads t
           ON t.thread_id = m.thread_id
          AND t.tenant_id = m.tenant_id
          AND t.legal_entity_id = m.legal_entity_id
        WHERE m.tenant_id = $1
          AND m.legal_entity_id = $2
          AND m.outgoing = TRUE
          AND m.rfc822_message_id IS NOT NULL
          AND lower(btrim(m.rfc822_message_id, '<> ')) = $3
          AND lower(m.sender_email) = $4
          AND (t.pending_send_json IS NULL OR COALESCE(t.pending_send_json->>'state', '') = 'accepted_by_provider')
          AND EXISTS (
            SELECT 1
              FROM jsonb_array_elements_text(COALESCE(t.participants_json, '[]'::jsonb)) AS p_addr
             WHERE lower(p_addr) = $5
          )
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, normalizedMessageId, normalizedSender, normalizedRecipient],
    );
    if (Number(msgRes.rowCount ?? 0) > 0) {
      return true;
    }

    // 3. Check accepted outgoing messages in mail_threads.messages_json (covers Bot Gateway sends too)
    const threadRes = await this.pool.query(
      `SELECT 1
         FROM mail_threads t
        WHERE t.tenant_id = $1
          AND t.legal_entity_id = $2
          AND (t.pending_send_json IS NULL OR COALESCE(t.pending_send_json->>'state', '') = 'accepted_by_provider')
          AND EXISTS (
            SELECT 1
              FROM jsonb_array_elements(COALESCE(t.messages_json, '[]'::jsonb)) AS msg
             WHERE COALESCE((msg->>'outgoing')::boolean, FALSE) = TRUE
               AND lower(btrim(COALESCE(msg->>'rfcMessageId', ''), '<> ')) = $3
               AND lower(COALESCE(msg->>'senderEmail', '')) = $4
          )
          AND EXISTS (
            SELECT 1
              FROM jsonb_array_elements_text(COALESCE(t.participants_json, '[]'::jsonb)) AS p_addr
             WHERE lower(p_addr) = $5
          )
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, normalizedMessageId, normalizedSender, normalizedRecipient],
    );
    return Number(threadRes.rowCount ?? 0) > 0;
  }

  async ensureHostAssertionShadowPrincipal(
    principal: PrincipalRecord,
  ): Promise<EnsureHostAssertionShadowPrincipalResult> {
    const tenantId = principal.tenant_id.trim();
    const legalEntityId = principal.legal_entity_id.trim();
    const principalId = principal.principal_id.trim();
    const userId = principal.userId.trim();
    const oidcSubject = principal.oidc_subject?.trim() || userId;
    const shadowUsername = buildHostAssertionShadowUsername(tenantId, principalId);

    // 1. Strict tenant boundary: NEVER auto-create tenants_legal_entities rows; fail-closed if unregistered.
    const tenantRes = await this.pool.query(
      `SELECT 1 FROM tenants_legal_entities
        WHERE tenant_id = $1 AND legal_entity_id = $2
        LIMIT 1`,
      [tenantId, legalEntityId],
    );
    if (Number(tenantRes.rowCount ?? 0) !== 1) {
      return {
        ok: false,
        status: 403,
        code: '403_FORBIDDEN',
        reason: 'tenant_not_found',
        message: '目标租户或法人主体未在平台登记，已 fail-closed 拒绝宿主 SSO 断言',
      };
    }

    const inspectRows = (
      rows: Record<string, unknown>[],
    ):
      | { kind: 'none' }
      | { kind: 'reject'; result: EnsureHostAssertionShadowPrincipalResult }
      | { kind: 'active_same_tenant'; row: Record<string, unknown> } => {
      if (rows.length === 0) return { kind: 'none' };
      for (const row of rows) {
        if (String(row.tenant_id) !== tenantId || String(row.legal_entity_id) !== legalEntityId) {
          return {
            kind: 'reject',
            result: {
              ok: false,
              status: 403,
              code: '403_FORBIDDEN',
              reason: 'cross_tenant_collision',
              message: '主体标识已归属于其他租户或法人主体，严禁跨租户覆写或复用（fail-closed）',
            },
          };
        }
      }

      // Strictly require an unambiguous single principal matched via authoritative identity columns
      // (principal_id / user_id / oidc_subject). Any multi-principal ambiguity or username-only
      // collision MUST fail-closed with 403 and ZERO insert/update!
      const distinctAllIds = new Set(rows.map((r) => String(r.principal_id)));
      const authoritativeMatches = rows.filter(
        (r) =>
          String(r.principal_id) === principalId ||
          String(r.user_id) === userId ||
          (Boolean(oidcSubject) && String(r.oidc_subject ?? '') === oidcSubject),
      );
      const distinctAuthIds = new Set(authoritativeMatches.map((r) => String(r.principal_id)));

      if (
        rows.length !== 1 ||
        distinctAllIds.size !== 1 ||
        authoritativeMatches.length !== 1 ||
        distinctAuthIds.size !== 1
      ) {
        return {
          kind: 'reject',
          result: {
            ok: false,
            status: 403,
            code: '403_FORBIDDEN',
            reason: 'principal_identity_conflict',
            message: '检测到同租户多主体身份歧义或用户名冲突，已 fail-closed 拒绝访问（零覆写）',
          },
        };
      }

      const matched = authoritativeMatches[0]!;
      if (String(matched.status) !== 'active') {
        return {
          kind: 'reject',
          result: {
            ok: false,
            status: 403,
            code: '403_FORBIDDEN',
            reason: 'principal_disabled',
            message: '主体账号已被停用，已 fail-closed 拒绝宿主 SSO 访问',
          },
        };
      }
      return { kind: 'active_same_tenant', row: matched };
    };

    // 2. Check existing principal rows across all global unique keys (exact index match on username = $4)
    const existingRes = await this.pool.query(
      `SELECT principal_id, user_id, tenant_id, legal_entity_id, username, password_hash,
              display_name, title, avatar_text, mailbox_id, mailbox_address, corp_email, oidc_subject, status
         FROM principals
        WHERE principal_id = $1
           OR user_id = $2
           OR ($3::text IS NOT NULL AND oidc_subject = $3)
           OR username = $4`,
      [principalId, userId, oidcSubject, shadowUsername],
    );
    const inspected = inspectRows(existingRes.rows);
    if (inspected.kind === 'reject') {
      return inspected.result;
    }
    if (inspected.kind === 'active_same_tenant') {
      const matched = inspected.row;
      const isShadowRow = String(matched.password_hash ?? '') === HOST_ASSERTION_SHADOW_PASSWORD_HASH;
      if (isShadowRow) {
        // P2-4: Never let a concurrent fallback-only SSO request (carrying only mailbox prefix)
        // overwrite an already-persisted real display name on the shadow principal row.
        const matchedMailbox = String(matched.mailbox_address ?? '');
        const effectiveMailbox = principal.mailboxAddress || matchedMailbox;
        const existingCleanName = sanitizeHumanDisplayName(
          String(matched.display_name ?? ''),
          principalId,
        );
        const incomingCleanName = sanitizeHumanDisplayName(principal.name, principalId);
        const existingIsRealName =
          Boolean(existingCleanName) &&
          !isFallbackMailboxPrefixName(existingCleanName, matchedMailbox) &&
          !isFallbackMailboxPrefixName(existingCleanName, effectiveMailbox);
        const incomingIsFallbackOnly =
          !incomingCleanName || isFallbackMailboxPrefixName(incomingCleanName, effectiveMailbox);

        const displayName =
          existingIsRealName && incomingIsFallbackOnly
            ? existingCleanName!
            : incomingCleanName ??
              existingCleanName ??
              deriveFriendlyMailboxFallbackName(effectiveMailbox, principalId);
        const title = principal.title || '业务经办人';
        const matchedAvatar = String(matched.avatar_text ?? '');
        const avatarText =
          existingIsRealName && incomingIsFallbackOnly && matchedAvatar
            ? matchedAvatar
            : principal.name === displayName && principal.avatarText
              ? principal.avatarText
              : Array.from(displayName)[0] || 'U';
        const mailboxId = principal.mailboxId;
        const mailboxAddress = principal.mailboxAddress;
        const corpEmail = principal.corp_email || mailboxAddress;
        const metadataChanged =
          String(matched.display_name ?? '') !== displayName ||
          String(matched.title ?? '') !== title ||
          String(matched.avatar_text ?? '') !== avatarText ||
          String(matched.mailbox_id ?? '') !== mailboxId ||
          String(matched.mailbox_address ?? '') !== mailboxAddress ||
          String(matched.corp_email ?? '') !== corpEmail;
        if (metadataChanged) {
          // Guarded update: ONLY harmless display/mailbox metadata on active same-tenant shadow rows
          await this.pool.query(
            `UPDATE principals
                SET display_name = $4,
                    title = $5,
                    avatar_text = $6,
                    mailbox_id = $7,
                    mailbox_address = $8,
                    corp_email = $9
              WHERE principal_id = $1
                AND tenant_id = $2
                AND legal_entity_id = $3
                AND status = 'active'
                AND password_hash = $10`,
            [
              String(matched.principal_id),
              tenantId,
              legalEntityId,
              displayName,
              title,
              avatarText,
              mailboxId,
              mailboxAddress,
              corpEmail,
              HOST_ASSERTION_SHADOW_PASSWORD_HASH,
            ],
          );
        }
      }
      return { ok: true, principalId: String(matched.principal_id), created: false };
    }

    // 3. Concurrency-safe idempotent shadow insert (ON CONFLICT DO NOTHING avoids PG 23505 on parallel requests)
    const displayName =
      sanitizeHumanDisplayName(principal.name, principalId) ??
      deriveFriendlyMailboxFallbackName(principal.mailboxAddress, principalId);
    const title = principal.title || '业务经办人';
    const avatarText =
      principal.name === displayName && principal.avatarText
        ? principal.avatarText
        : Array.from(displayName)[0] || 'U';
    const insertRes = await this.pool.query(
      `INSERT INTO principals (
         principal_id, user_id, tenant_id, legal_entity_id, username, password_hash,
         display_name, title, avatar_text, primary_role, roles, authorized_project_ids,
         mailbox_id, mailbox_address, corp_email, emp_no, oidc_subject, status
       ) VALUES (
         $1, $2, $3, $4, $5, $6,
         $7, $8, $9, $10, $11::text[], $12::text[],
         $13, $14, $15, $16, $17, 'active'
       )
       ON CONFLICT DO NOTHING
       RETURNING principal_id`,
      [
        principalId,
        userId,
        tenantId,
        legalEntityId,
        shadowUsername,
        HOST_ASSERTION_SHADOW_PASSWORD_HASH,
        displayName,
        title,
        avatarText,
        principal.primaryRole,
        principal.roles,
        [],
        principal.mailboxId,
        principal.mailboxAddress,
        principal.corp_email || principal.mailboxAddress,
        principal.emp_no || null,
        oidcSubject,
      ],
    );
    if (Number(insertRes.rowCount ?? 0) === 1 && insertRes.rows[0]) {
      return { ok: true, principalId: String(insertRes.rows[0].principal_id), created: true };
    }

    // 4. Concurrent race lost ON CONFLICT DO NOTHING -> re-verify tenant ownership, identity unambiguity, and active status fail-closed
    const afterConflictRes = await this.pool.query(
      `SELECT principal_id, user_id, tenant_id, legal_entity_id, username, password_hash,
              display_name, title, avatar_text, mailbox_id, mailbox_address, corp_email, oidc_subject, status
         FROM principals
        WHERE principal_id = $1
           OR user_id = $2
           OR ($3::text IS NOT NULL AND oidc_subject = $3)
           OR username = $4`,
      [principalId, userId, oidcSubject, shadowUsername],
    );
    const postCheck = inspectRows(afterConflictRes.rows);
    if (postCheck.kind === 'reject') {
      return postCheck.result;
    }
    if (postCheck.kind === 'active_same_tenant') {
      return { ok: true, principalId: String(postCheck.row.principal_id), created: false };
    }
    return {
      ok: false,
      status: 403,
      code: '403_FORBIDDEN',
      reason: 'cross_tenant_collision',
      message: '宿主 SSO 影子主体并发落库校验未通过，已 fail-closed 拒绝访问',
    };
  }

  verifyPrincipalPassword(principal: PrincipalRecord, password: string): boolean {
    if (principal.status !== 'active') return false;
    if (!principal.passwordSalt || !principal.passwordHash) return false;
    if (
      principal.passwordSalt === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
      principal.passwordHash === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
      principal.passwordSalt.startsWith('!') ||
      principal.passwordHash.startsWith('!')
    ) {
      return false;
    }
    if (!/^[0-9a-f]{64}$/i.test(principal.passwordHash)) return false;
    const computed = crypto.scryptSync(password, principal.passwordSalt, 32);
    const expected = Buffer.from(principal.passwordHash, 'hex');
    return computed.length === expected.length && crypto.timingSafeEqual(computed, expected);
  }

  async createSession(principal: PrincipalRecord): Promise<SessionRecord> {
    const rawSessionId = `sess_${crypto.randomBytes(24).toString('hex')}`;
    const hashedSessionId = hashSessionId(rawSessionId);
    const csrfToken = crypto.randomBytes(16).toString('hex');
    const createdAt = new Date();
    const expiresAt = new Date(createdAt.getTime() + 8 * 60 * 60 * 1000);
    await this.pool.query(
      `INSERT INTO auth_sessions
        (session_id, principal_id, tenant_id, legal_entity_id, csrf_token, auth_mode, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, 'httponly_cookie', $6, $7)`,
      [
        hashedSessionId,
        principal.principal_id,
        principal.tenant_id,
        principal.legal_entity_id,
        csrfToken,
        expiresAt.toISOString(),
        createdAt.toISOString(),
      ],
    );
    return {
      sessionId: rawSessionId,
      principalId: principal.principal_id,
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      csrfToken,
      authMode: 'httponly_cookie',
      expiresAt: expiresAt.toISOString(),
      createdAt: createdAt.toISOString(),
    };
  }

  async getSession(rawSessionId: string): Promise<SessionRecord | null> {
    const hashedSessionId = hashSessionId(rawSessionId);
    const res = await this.pool.query(
      `SELECT * FROM auth_sessions
        WHERE session_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
        LIMIT 1`,
      [hashedSessionId],
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      sessionId: row.session_id,
      principalId: row.principal_id,
      tenantId: row.tenant_id,
      legalEntityId: row.legal_entity_id,
      csrfToken: row.csrf_token,
      authMode: 'httponly_cookie',
      expiresAt: new Date(row.expires_at).toISOString(),
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  async revokeSession(rawSessionId: string): Promise<void> {
    const hashedSessionId = hashSessionId(rawSessionId);
    await this.pool.query(
      `UPDATE auth_sessions SET revoked_at = NOW() WHERE session_id = $1`,
      [hashedSessionId],
    );
  }

  async toSessionUser(principal: PrincipalRecord): Promise<SessionUser> {
    const scope: IsolationScope = {
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      projectId: principal.project_id,
    };
    const epoch = await this.getSessionDisplayEpoch(scope);
    return {
      userId: principal.userId,
      principal_id: principal.principal_id,
      tenant_id: principal.tenant_id,
      roles: [...principal.roles],
      authorized_project_ids: [...principal.authorized_project_ids],
      auth_mode: 'httponly_cookie',
      active_bot_epoch: epoch,
      name: principal.name,
      title: principal.title,
      orgName: principal.orgName,
      mailboxId: principal.mailboxId,
      mailboxAddress: principal.mailboxAddress,
      avatarText: principal.avatarText,
      role: principal.primaryRole === 'manager' ? 'manager' : 'operator',
    };
  }

  async getHumanFencingEpoch(scope: IsolationScope): Promise<number> {
    const res = await this.pool.query(
      `SELECT fencing_epoch FROM human_fencing_epochs
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return Number(res.rows[0]?.fencing_epoch ?? 1);
  }

  async getBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number | null> {
    const res = await this.pool.query(
      `SELECT fencing_epoch FROM bot_identities
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    if (!res.rows[0]) return null;
    return Number(res.rows[0].fencing_epoch);
  }

  async incrementBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE bot_identities
          SET fencing_epoch = fencing_epoch + 1, updated_at = NOW()
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
      RETURNING fencing_epoch`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    if (!res.rows[0]) {
      throw new Error('未找到目标作用域内的 Bot');
    }
    this.invalidateBot(botId);
    return Number(res.rows[0].fencing_epoch);
  }

  async getSessionDisplayEpoch(scope: IsolationScope): Promise<number> {
    const res = await this.pool.query(
      `SELECT GREATEST(
         COALESCE((SELECT fencing_epoch FROM human_fencing_epochs WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3), 1),
         COALESCE((SELECT MAX(fencing_epoch) FROM bot_identities WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3), 1)
       ) AS epoch`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return Number(res.rows[0]?.epoch ?? 1);
  }

  /* ---- Mail Threads & Synced Inbound ---- */

  async listMailThreads(scope: IsolationScope): Promise<MailThread[]> {
    const res = await this.pool.query(
      `SELECT * FROM mail_threads
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY updated_at DESC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapMailThreadRow);
  }

  async getMailThread(scope: IsolationScope, threadId: string): Promise<MailThread | null> {
    const res = await this.pool.query(
      `SELECT * FROM mail_threads
        WHERE thread_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [threadId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapMailThreadRow(res.rows[0]) : null;
  }

  async saveMailThread(scope: IsolationScope, thread: MailThread): Promise<MailThread> {
    const res = await this.pool.query(
      `INSERT INTO mail_threads (
         thread_id, tenant_id, legal_entity_id, project_id, mailbox_id, folder, unread, pending, starred,
         labels_json, from_name, from_email, participants_json, time_label, subject, snippet,
         verification_level, verify_label, bot_handling, bot_id, bot_name, bot_queued_auto_replies,
         human_taken_over, taken_over_by, taken_over_at, bot_draft_ready_json, high_risk_pause_json,
         pending_send_json, notice_type, notice_text, messages_json, security_details_json,
         internal_forward_meta_json, updated_at
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,NOW()
       )
       ON CONFLICT (thread_id) DO UPDATE SET
         folder = EXCLUDED.folder,
         unread = EXCLUDED.unread,
         pending = EXCLUDED.pending,
         starred = EXCLUDED.starred,
         labels_json = EXCLUDED.labels_json,
         from_name = EXCLUDED.from_name,
         from_email = EXCLUDED.from_email,
         participants_json = EXCLUDED.participants_json,
         time_label = EXCLUDED.time_label,
         snippet = EXCLUDED.snippet,
         verify_label = EXCLUDED.verify_label,
         bot_handling = EXCLUDED.bot_handling,
         bot_id = EXCLUDED.bot_id,
         bot_name = EXCLUDED.bot_name,
         bot_queued_auto_replies = EXCLUDED.bot_queued_auto_replies,
         human_taken_over = EXCLUDED.human_taken_over,
         taken_over_by = EXCLUDED.taken_over_by,
         taken_over_at = EXCLUDED.taken_over_at,
         bot_draft_ready_json = EXCLUDED.bot_draft_ready_json,
         high_risk_pause_json = EXCLUDED.high_risk_pause_json,
         pending_send_json = EXCLUDED.pending_send_json,
         notice_type = EXCLUDED.notice_type,
         notice_text = EXCLUDED.notice_text,
         messages_json = EXCLUDED.messages_json,
         security_details_json = EXCLUDED.security_details_json,
         internal_forward_meta_json = EXCLUDED.internal_forward_meta_json,
         updated_at = NOW()
       WHERE mail_threads.tenant_id = $2
         AND mail_threads.legal_entity_id = $3
         AND mail_threads.project_id = $4
       RETURNING thread_id, updated_at`,
      [
        thread.id,
        scope.tenantId,
        scope.legalEntityId,
        scope.projectId,
        'mbx_default',
        thread.folder,
        thread.unread,
        thread.pending,
        thread.starred,
        JSON.stringify(thread.labels),
        thread.fromName,
        thread.fromEmail,
        JSON.stringify(thread.participants),
        thread.timeLabel,
        thread.subject,
        thread.snippet,
        thread.verificationLevel,
        thread.verifyLabel,
        thread.botHandling,
        thread.botId ?? null,
        thread.botName ?? null,
        thread.botQueuedAutoReplies,
        thread.humanTakenOver,
        thread.takenOverBy ?? null,
        thread.takenOverAt ?? null,
        thread.botDraftReady ? JSON.stringify(thread.botDraftReady) : null,
        thread.highRiskPause ? JSON.stringify(thread.highRiskPause) : null,
        thread.pendingSendAction ? JSON.stringify(thread.pendingSendAction) : null,
        thread.noticeType,
        thread.noticeText,
        JSON.stringify(thread.messages),
        JSON.stringify(thread.securityDetails),
        thread.internalForwardMeta ? JSON.stringify(thread.internalForwardMeta) : null,
      ],
    );
    if (Number(res.rowCount ?? 0) !== 1) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖该邮件会话');
    }
    const savedCopy = structuredClone(thread);
    const returnedUpdatedAt = res.rows[0]?.updated_at;
    if (returnedUpdatedAt instanceof Date) {
      savedCopy.updatedAt = returnedUpdatedAt.toISOString();
    } else if (typeof returnedUpdatedAt === 'string' && returnedUpdatedAt.trim().length > 0) {
      savedCopy.updatedAt = returnedUpdatedAt;
    } else if (!savedCopy.updatedAt) {
      savedCopy.updatedAt = new Date().toISOString();
    }
    return savedCopy;
  }

  async hasInboundMessageId(scope: IsolationScope, rfc822MessageId: string): Promise<boolean> {
    const res = await this.pool.query(
      `SELECT 1 FROM synced_inbound_messages
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND rfc822_message_id = $4
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, rfc822MessageId],
    );
    return (res.rowCount ?? 0) > 0;
  }

  async markInboundMessageSynced(scope: IsolationScope, rfc822MessageId: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO synced_inbound_messages (tenant_id, legal_entity_id, project_id, rfc822_message_id)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT DO NOTHING`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, rfc822MessageId],
    );
  }

  /* ---- Drafts ---- */

  async listDrafts(scope: IsolationScope): Promise<ComposeDraft[]> {
    const records = await this.listDraftRecords(scope);
    return records.map((r) => r.draft);
  }

  async listDraftRecords(scope: IsolationScope): Promise<StoredDraftRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM compose_drafts
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY updated_at DESC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map((row) => ({
      draft: mapDraftRow(row),
      principalId: row.principal_id ? String(row.principal_id) : undefined,
    }));
  }

  async getDraftRecord(scope: IsolationScope, draftId: string): Promise<StoredDraftRecord | null> {
    const stamp = `CASE WHEN current_setting('track_counts')='on' AND NOT pg_is_in_recovery() AND isfinite(updated_at)
      THEN jsonb_build_array(tenant_id,legal_entity_id,project_id,draft_id,principal_id,sender_mode,bot_id,
        extract(epoch from updated_at),xmin::text,current_database(),pg_postmaster_start_time(),inet_server_addr(),
        tableoid,pg_relation_filenode(tableoid),(SELECT relfrozenxid::text FROM pg_class WHERE oid=compose_drafts.tableoid),
        pg_stat_get_last_vacuum_time(tableoid),pg_stat_get_last_autovacuum_time(tableoid),
        trunc(pg_snapshot_xmax(pg_current_snapshot())::text::numeric/4294967296))::text END`;
    const res = await this.pool.query(
      `SELECT *, CASE WHEN pg_current_xact_id_if_assigned() IS NULL THEN ${stamp} END AS draft_version FROM compose_drafts
        WHERE draft_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [draftId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    const row = res.rows[0];
    if (!row) return null;
    const draft = mapDraftRow(row);
    const metadata = JSON.parse(JSON.stringify(serializeDraftOverridesAndMeta(draft)));
    const intact = isDeepStrictEqual(row.per_vendor_overrides_json ?? null, metadata);
    return {
      draft,
      principalId: row.principal_id ? String(row.principal_id) : undefined,
      consumeFrozen: async () => {
        const version = row.draft_version;
        row.draft_version = null;
        if (!version || !row.principal_id || row.thread_id || row.attachments_json?.length) return false;
        if (!intact || (row.attachments_json !== undefined && !Array.isArray(row.attachments_json))) return false;
        if (draft.perVendorOverrides || draft.quotedText || draft.highRiskStatus === 'blocked_for_review') return false;
        if (!row.tenant_id || !row.legal_entity_id || !row.project_id || !draftId) return false;
        if (row.sender_mode === 'bot' ? !row.bot_id : row.bot_id !== null) return false;
        const c = await this.pool.connect().catch(() => null);
        if (!c) return false;
        try {
          await c.query('BEGIN ISOLATION LEVEL READ COMMITTED');
          await c.query("SET LOCAL statement_timeout='2s'");
          await c.query('LOCK TABLE compose_drafts IN SHARE UPDATE EXCLUSIVE MODE NOWAIT');
          const sql = `DELETE FROM compose_drafts WHERE draft_id=$1 AND (bot_id IS NULL)=$3 AND ${stamp}=$2`;
          const { rowCount } = await c.query(sql, [draftId, version, row.sender_mode === 'human']);
          if (rowCount !== 0 && rowCount !== 1) throw Error();
          const commit = await c.query('COMMIT');
          return rowCount === 1 && 'command' in commit && commit.command === 'COMMIT';
        } catch {
          console.error('DRAFT_CONSUMPTION_UNCONFIRMED');
          await c.query('ROLLBACK').catch(() => undefined);
          return false;
        } finally { c.release() }
      },
    };
  }

  async saveDraft(
    scope: IsolationScope,
    draft: ComposeDraft,
    principalId = 'system',
  ): Promise<ComposeDraft> {
    const res = await this.pool.query(
      `INSERT INTO compose_drafts (
         draft_id, tenant_id, legal_entity_id, project_id, principal_id, mode, thread_id,
         sender_mode, bot_id, to_addr, cc_addr, subject, body, quoted_text, attachments_json,
         bot_originated, approved_by_human, per_vendor_overrides_json, updated_at
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16,$17,$18::jsonb,$19::timestamptz
       )
       ON CONFLICT (draft_id) DO UPDATE SET
         mode = EXCLUDED.mode,
         thread_id = EXCLUDED.thread_id,
         sender_mode = EXCLUDED.sender_mode,
         bot_id = EXCLUDED.bot_id,
         to_addr = EXCLUDED.to_addr,
         cc_addr = EXCLUDED.cc_addr,
         subject = EXCLUDED.subject,
         body = EXCLUDED.body,
         quoted_text = EXCLUDED.quoted_text,
         attachments_json = EXCLUDED.attachments_json,
         bot_originated = EXCLUDED.bot_originated,
         approved_by_human = EXCLUDED.approved_by_human,
         per_vendor_overrides_json = EXCLUDED.per_vendor_overrides_json,
         updated_at = EXCLUDED.updated_at
       WHERE compose_drafts.tenant_id = EXCLUDED.tenant_id
         AND compose_drafts.legal_entity_id = EXCLUDED.legal_entity_id
         AND compose_drafts.project_id = EXCLUDED.project_id
       RETURNING draft_id`,
      [
        draft.id,
        scope.tenantId,
        scope.legalEntityId,
        scope.projectId,
        principalId,
        draft.mode,
        draft.threadId ?? null,
        draft.senderMode,
        draft.senderMode === 'bot' && draft.botId?.trim() ? draft.botId.trim() : null,
        draft.to ?? '',
        draft.cc?.trim() ? draft.cc : null,
        draft.subject ?? '',
        draft.body ?? '',
        draft.quotedText ?? null,
        JSON.stringify(draft.attachments),
        Boolean(draft.botOriginated),
        Boolean(draft.approvedByHuman),
        (() => {
          const serialized = serializeDraftOverridesAndMeta(draft);
          return serialized ? JSON.stringify(serialized) : null;
        })(),
        draft.updatedAt,
      ],
    );
    if (Number(res.rowCount ?? 0) !== 1) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖该草稿');
    }
    return sanitizeComposeDraftForReturn(draft);
  }

  async deleteDraft(scope: IsolationScope, draftId: string): Promise<void> {
    await this.pool.query(
      `DELETE FROM compose_drafts
        WHERE draft_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4`,
      [draftId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
  }

  /* ---- Approvals & Outbox ---- */

  async consumeApprovalCas(input: ConsumeApprovalCasInput): Promise<ConsumeApprovalCasResult> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const res = await client.query(
        `UPDATE approval_snapshots
            SET status = 'consumed',
                cas_version = cas_version + 1,
                consumed_at = NOW()
          WHERE action_id = $1
            AND approval_id = $2
            AND tenant_id = $3
            AND legal_entity_id = $4
            AND project_id = $5
            AND principal_id = $6
            AND binding_digest = $7
            AND fencing_epoch = $8
            AND status = 'issued'
            AND expires_at > NOW()
        RETURNING *`,
        [
          input.actionId,
          input.approvalId,
          input.scope.tenantId,
          input.scope.legalEntityId,
          input.scope.projectId,
          input.actorPrincipalId,
          input.expectedBindingDigest,
          input.expectedFencingEpoch,
        ],
      );
      if (res.rowCount !== 1) {
        await client.query('ROLLBACK');
        return {
          ok: false,
          reason: 'already_consumed',
          message:
            'PostgreSQL CAS 审批消费校验未通过（作用域/主体不匹配、摘要不一致、已消费、已作废或 fencing_epoch 已过期）',
        };
      }
      await client.query('COMMIT');
      const row = res.rows[0];
      return {
        ok: true,
        approval: row.frozen_payload_json as FrozenApprovalEntity,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async voidFrozenApproval(scope: IsolationScope, actionId: string): Promise<void> {
    await this.pool.query(
      `UPDATE approval_snapshots
          SET status = 'voided', cas_version = cas_version + 1, voided_at = NOW()
        WHERE action_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4`,
      [actionId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
  }

  async saveFrozenApproval(approval: FrozenApprovalEntity): Promise<void> {
    const s = approval.freeze.bindingSnapshot;
    await this.pool.query(
      `INSERT INTO approval_snapshots (
         approval_id, action_id, tenant_id, legal_entity_id, project_id, principal_id,
         draft_id, thread_id, mailbox_address, sender_mode, bot_id, fencing_epoch,
         recipient_email, cc_json, subject, body_digest, attachments_digest, quoted_digest,
         isolated_thread_scope, binding_digest, frozen_payload_json, status, cas_version, expires_at
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24
       )`,
      [
        approval.freeze.approvalId,
        approval.freeze.actionId,
        approval.tenantId,
        approval.legalEntityId,
        approval.projectId,
        approval.principalId,
        approval.draftId ?? null,
        approval.threadId ?? null,
        s.mailboxAddress,
        s.senderMode,
        s.botId,
        s.fencingEpoch,
        s.recipientEmail,
        JSON.stringify(s.cc),
        s.subject,
        s.bodyDigest,
        s.attachmentsDigest,
        s.quotedDigest,
        s.isolatedThreadScope,
        approval.freeze.bindingDigest,
        JSON.stringify(approval),
        approval.status,
        approval.casVersion,
        approval.freeze.expiresAt,
      ],
    );
  }

  async getFrozenApprovalByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<FrozenApprovalEntity | null> {
    const res = await this.pool.query(
      `SELECT frozen_payload_json FROM approval_snapshots
        WHERE action_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [actionId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return (res.rows[0]?.frozen_payload_json as FrozenApprovalEntity | undefined) ?? null;
  }

  async findOutboxByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<OutboxActionEntity | null> {
    const res = await this.pool.query(
      `SELECT * FROM mail_send_outbox
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND idempotency_key = $4
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, idempotencyKey],
    );
    return res.rows[0] ? mapOutboxRow(res.rows[0]) : null;
  }

  async findOutboxByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<OutboxActionEntity | null> {
    const res = await this.pool.query(
      `SELECT * FROM mail_send_outbox
        WHERE action_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [actionId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapOutboxRow(res.rows[0]) : null;
  }

  async saveOutboxAction(entry: OutboxActionEntity): Promise<void> {
    await this.pool.query(
      `INSERT INTO mail_send_outbox (
         action_id, approval_id, idempotency_key, tenant_id, legal_entity_id, project_id,
         thread_id, recipient_email, subject, sender_display, sender_mode, bot_id,
         fencing_epoch, state, rfc822_message_id, stalwart_submission_id, auto_retry_count,
         requires_new_approval, reconcile_finding, reconciled_by, reconciled_at, status_detail
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,0,$17,$18,$19,$20,$21
       )
       ON CONFLICT (action_id) DO UPDATE SET
         state = EXCLUDED.state,
         stalwart_submission_id = EXCLUDED.stalwart_submission_id,
         requires_new_approval = EXCLUDED.requires_new_approval,
         reconcile_finding = EXCLUDED.reconcile_finding,
         reconciled_by = EXCLUDED.reconciled_by,
         reconciled_at = EXCLUDED.reconciled_at,
         status_detail = EXCLUDED.status_detail,
         updated_at = NOW()`,
      [
        entry.action.actionId,
        entry.approvalId,
        entry.idempotencyKey,
        entry.tenantId,
        entry.legalEntityId,
        entry.projectId,
        entry.action.threadId ?? null,
        entry.action.recipient,
        entry.action.subject,
        entry.action.senderDisplay,
        entry.action.senderMode,
        entry.action.botId ?? null,
        entry.fencingEpoch,
        entry.action.state,
        entry.rfc822MessageId,
        entry.stalwartSubmissionId ?? null,
        Boolean(entry.action.requiresNewApprovalOnNotSent),
        entry.reconcileFinding ?? null,
        entry.reconciledBy ?? null,
        entry.reconciledAt ?? null,
        entry.action.statusDetail,
      ],
    );
  }

  /* ---- Calendar & Private Free/Busy ---- */

  getCalendarWeekBounds(): { weekStart: string; weekEnd: string } {
    const nowGmt8 = new Date(Date.now() + 8 * 60 * 60 * 1000);
    const day = nowGmt8.getUTCDay();
    const diffToMonday = day === 0 ? -6 : 1 - day;
    const monday = new Date(nowGmt8);
    monday.setUTCDate(nowGmt8.getUTCDate() + diffToMonday);
    const sunday = new Date(monday);
    sunday.setUTCDate(monday.getUTCDate() + 6);
    return {
      weekStart: monday.toISOString().slice(0, 10),
      weekEnd: sunday.toISOString().slice(0, 10),
    };
  }

  async listWorkCalendarEvents(scope: IsolationScope): Promise<CalendarEvent[]> {
    const res = await this.pool.query(
      `SELECT * FROM calendar_events
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY event_date ASC, start_time ASC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapCalendarEventRow);
  }

  async saveWorkCalendarEvents(scope: IsolationScope, events: CalendarEvent[]): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      for (const ev of events) {
        if (isPrivateFreeBusyBlock(ev)) continue;
        const previousState =
          ev.previousStatus || ev.previousStatusLabel
            ? {
                previousStatus: ev.previousStatus,
                previousStatusLabel: ev.previousStatusLabel,
                previousImipPartstat: ev.previousImipPartstat,
                previousConfirmedStatus: ev.previousConfirmedStatus,
              }
            : null;
        const res = await client.query(
          `INSERT INTO calendar_events (
             event_id, tenant_id, legal_entity_id, project_id, layer, title, event_date,
             start_time, end_time, timezone, status, imip_partstat, confirmed_status,
             status_label, attendee_email, attendee_name, detail, can_send_email,
             original_event_id, previous_state_json, last_email_notification_json,
             owner_type, owner_bot_id, updated_at
           ) VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,NOW()
           )
           ON CONFLICT (event_id) DO UPDATE SET
             title = EXCLUDED.title,
             event_date = EXCLUDED.event_date,
             start_time = EXCLUDED.start_time,
             end_time = EXCLUDED.end_time,
             status = EXCLUDED.status,
             imip_partstat = EXCLUDED.imip_partstat,
             confirmed_status = EXCLUDED.confirmed_status,
             status_label = EXCLUDED.status_label,
             detail = EXCLUDED.detail,
             previous_state_json = EXCLUDED.previous_state_json,
             last_email_notification_json = EXCLUDED.last_email_notification_json,
             owner_type = EXCLUDED.owner_type,
             owner_bot_id = EXCLUDED.owner_bot_id,
             updated_at = NOW()
           WHERE calendar_events.tenant_id = EXCLUDED.tenant_id
             AND calendar_events.legal_entity_id = EXCLUDED.legal_entity_id
             AND calendar_events.project_id = EXCLUDED.project_id
           RETURNING event_id`,
          [
            ev.id,
            scope.tenantId,
            scope.legalEntityId,
            scope.projectId,
            ev.layer,
            ev.title,
            ev.date,
            ev.startTime,
            ev.endTime,
            ev.timezone,
            ev.status,
            ev.imip_partstat,
            ev.confirmed_status,
            ev.statusLabel,
            ev.attendeeEmail ?? null,
            ev.attendeeName ?? null,
            ev.detail,
            ev.canSendEmail,
            ev.originalEventId ?? null,
            previousState ? JSON.stringify(previousState) : null,
            ev.lastEmailNotification ? JSON.stringify(ev.lastEmailNotification) : null,
            ev.ownerType ?? (ev.layer === 'bot' ? 'bot' : 'human'),
            ev.ownerBotId?.trim() ? ev.ownerBotId.trim() : null,
          ],
        );
        if (Number(res.rowCount ?? 0) !== 1) {
          throw new Error('无权跨租户、跨法人或跨项目覆盖该日程事件');
        }
      }
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async getReadOnlyDeadlines(scope: IsolationScope): Promise<ReadOnlyDeadline[]> {
    const res = await this.pool.query(
      `SELECT * FROM read_only_deadlines
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY deadline_date ASC, deadline_time ASC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map((r) => ({
      id: String(r.deadline_id),
      title: String(r.title),
      date:
        r.deadline_date instanceof Date
          ? r.deadline_date.toISOString().slice(0, 10)
          : String(r.deadline_date).slice(0, 10),
      time: String(r.deadline_time),
      timezone: String(r.timezone),
      sourceLabel: String(r.source_label),
      source_system: String(r.source_system),
      writable: false as const,
      immutable: true as const,
    }));
  }

  async getPrivateCalendarAuth(principalId: string): Promise<PrivateCalendarAuthState> {
    const res = await this.pool.query(
      `SELECT auth_state FROM private_calendar_auth WHERE principal_id = $1 LIMIT 1`,
      [principalId],
    );
    return (res.rows[0]?.auth_state as PrivateCalendarAuthState | undefined) ?? 'authorized';
  }

  /**
   * Uses INSERT ... ON CONFLICT (principal_id) DO UPDATE so first-time revocations
   * persist reliably even when no prior row existed.
   */
  async setPrivateCalendarAuth(
    principalId: string,
    state: PrivateCalendarAuthState,
    scope?: IsolationScope,
  ): Promise<void> {
    if (state === 'revoked') {
      await this.clearPrivateFreeBusyCache(principalId);
    }
    if (scope) {
      await this.pool.query(
        `INSERT INTO private_calendar_auth (principal_id, tenant_id, legal_entity_id, auth_state, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (principal_id) DO UPDATE
           SET auth_state = EXCLUDED.auth_state, updated_at = NOW()`,
        [principalId, scope.tenantId, scope.legalEntityId, state],
      );
      return;
    }
    await this.pool.query(
      `INSERT INTO private_calendar_auth (principal_id, tenant_id, legal_entity_id, auth_state, updated_at)
       SELECT principal_id, tenant_id, legal_entity_id, $2, NOW()
         FROM principals WHERE principal_id = $1
       ON CONFLICT (principal_id) DO UPDATE
         SET auth_state = EXCLUDED.auth_state, updated_at = NOW()`,
      [principalId, state],
    );
  }

  async getPrivateFreeBusyCache(principalId: string): Promise<PrivateFreeBusyBlock[]> {
    const res = await this.pool.query(
      `SELECT block_id, event_date, start_time, end_time, timezone, busy_status, ingest_source
         FROM private_freebusy_cache WHERE principal_id = $1`,
      [principalId],
    );
    return res.rows.map((r) => ({
      id: r.block_id,
      layer: 'private' as const,
      date:
        r.event_date instanceof Date
          ? r.event_date.toISOString().slice(0, 10)
          : String(r.event_date).slice(0, 10),
      startTime: r.start_time,
      endTime: r.end_time,
      timezone: r.timezone,
      busyStatus: r.busy_status,
      source: r.ingest_source,
    }));
  }

  async setPrivateFreeBusyCache(
    principalId: string,
    blocks: PrivateFreeBusyBlock[],
  ): Promise<void> {
    await this.clearPrivateFreeBusyCache(principalId);
    for (const b of blocks) {
      await this.pool.query(
        `INSERT INTO private_freebusy_cache
          (block_id, tenant_id, legal_entity_id, principal_id, event_date, start_time, end_time, timezone, busy_status, ingest_source)
         SELECT $1, tenant_id, legal_entity_id, principal_id, $2, $3, $4, $5, $6, $7
           FROM principals WHERE principal_id = $8`,
        [b.id, b.date, b.startTime, b.endTime, b.timezone, b.busyStatus, b.source, principalId],
      );
    }
  }

  async clearPrivateFreeBusyCache(principalId: string): Promise<void> {
    await this.pool.query(`DELETE FROM private_freebusy_cache WHERE principal_id = $1`, [
      principalId,
    ]);
  }

  /* ---- Contacts ---- */

  async listContacts(scope: IsolationScope): Promise<ContactRecord[]> {
    const contactsRes = await this.pool.query(
      `SELECT * FROM contacts
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY created_at ASC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    if (contactsRes.rows.length === 0) return [];

    const idsRes = await this.pool.query(
      `SELECT * FROM contact_identifiers
        WHERE tenant_id = $1 AND legal_entity_id = $2
        ORDER BY created_at ASC`,
      [scope.tenantId, scope.legalEntityId],
    );
    const identsByContact = new Map<string, ContactIdentifier[]>();
    for (const row of idsRes.rows) {
      const cid = String(row.contact_id);
      const list = identsByContact.get(cid) ?? [];
      list.push(mapContactIdentifierRow(row));
      identsByContact.set(cid, list);
    }

    return contactsRes.rows.map((row) =>
      mapContactRow(row, identsByContact.get(String(row.contact_id)) ?? []),
    );
  }

  async getContact(scope: IsolationScope, contactId: string): Promise<ContactRecord | null> {
    const res = await this.pool.query(
      `SELECT * FROM contacts
        WHERE contact_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [contactId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    const row = res.rows[0];
    if (!row) return null;
    const idsRes = await this.pool.query(
      `SELECT * FROM contact_identifiers WHERE contact_id = $1 AND tenant_id = $2 AND legal_entity_id = $3`,
      [contactId, scope.tenantId, scope.legalEntityId],
    );
    return mapContactRow(row, idsRes.rows.map(mapContactIdentifierRow));
  }

  async saveContact(scope: IsolationScope, contact: ContactRecord): Promise<ContactRecord> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO contacts (
           contact_id, tenant_id, legal_entity_id, project_id, group_type, kind, name, org,
           role_label, independent_verify_phone_json, regular_phones_json, verification_level,
           verify_label, verify_evidence_json, tags_json, note, same_name_peer_ids_json
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17
         )
         ON CONFLICT (contact_id) DO UPDATE SET
           name = EXCLUDED.name,
           org = EXCLUDED.org,
           role_label = EXCLUDED.role_label,
           independent_verify_phone_json = EXCLUDED.independent_verify_phone_json,
           regular_phones_json = EXCLUDED.regular_phones_json,
           verification_level = EXCLUDED.verification_level,
           verify_label = EXCLUDED.verify_label,
           verify_evidence_json = EXCLUDED.verify_evidence_json,
           tags_json = EXCLUDED.tags_json,
           note = EXCLUDED.note,
           same_name_peer_ids_json = EXCLUDED.same_name_peer_ids_json`,
        [
          contact.id,
          scope.tenantId,
          scope.legalEntityId,
          scope.projectId,
          contact.group,
          contact.kind,
          contact.name,
          contact.org,
          contact.roleLabel ?? null,
          contact.independentVerificationPhone
            ? JSON.stringify(contact.independentVerificationPhone)
            : null,
          JSON.stringify(contact.regularPhones),
          contact.verificationLevel,
          contact.verifyLabel,
          JSON.stringify(contact.verifyEvidence),
          JSON.stringify(contact.tags),
          contact.note,
          JSON.stringify(contact.sameNamePeerIds ?? []),
        ],
      );

      await client.query(
        `DELETE FROM contact_identifiers WHERE contact_id = $1 AND tenant_id = $2 AND legal_entity_id = $3`,
        [contact.id, scope.tenantId, scope.legalEntityId],
      );
      for (const ident of contact.identifiers) {
        await client.query(
          `INSERT INTO contact_identifiers (
             identifier_id, contact_id, tenant_id, legal_entity_id, email, status,
             effective_from, effective_until, verified_by_review, note
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [
            ident.id,
            contact.id,
            scope.tenantId,
            scope.legalEntityId,
            ident.email,
            ident.status,
            ident.effectiveFrom,
            ident.effectiveUntil ?? null,
            ident.verifiedByReview,
            ident.note ?? null,
          ],
        );
      }
      await client.query('COMMIT');
      return structuredClone(contact);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  /* ---- Bots & Handover Packages ---- */

  async listBots(scope: IsolationScope, filter?: ListBotsFilter): Promise<BotEntity[]> {
    const externalBotId = normalizeExternalBotId(filter?.externalBotId);
    if (externalBotId) {
      const res = await this.pool.query(
        `SELECT b.*, t.org_name
           FROM bot_identities b
           JOIN tenants_legal_entities t
             ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
          WHERE b.tenant_id = $1
            AND b.legal_entity_id = $2
            AND b.project_id = $3
            AND b.external_bot_id = $4
          ORDER BY b.created_at DESC`,
        [scope.tenantId, scope.legalEntityId, scope.projectId, externalBotId],
      );
      return res.rows.map(mapBotRow);
    }
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.tenant_id = $1 AND b.legal_entity_id = $2 AND b.project_id = $3
        ORDER BY b.created_at DESC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapBotRow);
  }

  async listBotsByLegalEntity(tenantId: string, legalEntityId: string): Promise<BotEntity[]> {
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.tenant_id = $1 AND b.legal_entity_id = $2
        ORDER BY b.created_at DESC`,
      [tenantId, legalEntityId],
    );
    return res.rows.map(mapBotRow);
  }

  async getBot(scope: IsolationScope, botId: string): Promise<BotEntity | null> {
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.bot_id = $1 AND b.tenant_id = $2 AND b.legal_entity_id = $3 AND b.project_id = $4
        LIMIT 1`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapBotRow(res.rows[0]) : null;
  }

  async getBotByIdOrExternalId(
    scope: IsolationScope,
    idOrExternalId: string,
  ): Promise<BotEntity | null> {
    const target = idOrExternalId.trim();
    if (!target) return null;
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.tenant_id = $1
          AND b.legal_entity_id = $2
          AND b.project_id = $3
          AND (b.bot_id = $4 OR b.internal_agent_id = $4 OR b.external_bot_id = $4)
        ORDER BY
          CASE
            WHEN b.bot_id = $4 THEN 0
            WHEN b.internal_agent_id = $4 THEN 1
            ELSE 2
          END
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, target],
    );
    return res.rows[0] ? mapBotRow(res.rows[0]) : null;
  }

  async getBotByIdGlobal(botId: string): Promise<BotEntity | null> {
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE b.bot_id = $1
        LIMIT 1`,
      [botId],
    );
    return res.rows[0] ? mapBotRow(res.rows[0]) : null;
  }

  async findBotByMailboxOrAccountGlobal(
    mailboxAddress: string,
    stalwartAccountId?: string,
  ): Promise<BotEntity | null> {
    const res = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE lower(b.mailbox_address) = lower($1)
           OR ($2::text IS NOT NULL AND lower(b.stalwart_account_id) = lower($2))
        LIMIT 1`,
      [mailboxAddress, stalwartAccountId ?? null],
    );
    return res.rows[0] ? mapBotRow(res.rows[0]) : null;
  }

  async saveBot(bot: BotEntity): Promise<BotEntity> {
    const r = bot.record;
    const normalizedExternalBotId = normalizeExternalBotId(r.externalBotId);
    const res = await this.pool.query(
      `INSERT INTO bot_identities (
         bot_id, internal_agent_id, tenant_id, legal_entity_id, project_id, name, role_label,
         mailbox_address, stalwart_account_id, lifecycle_state, fencing_epoch, approver,
         since_label, revoked_at, national_aic_json, acps_sandbox_json, e2_public_card_json,
         allowed_json, forbidden_json, changes_json, handover_json,
         business_card_json, binding_meta_json, national_aic_slots_json, external_bot_id, updated_at
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,NOW()
       )
       ON CONFLICT (bot_id) DO UPDATE SET
         name = EXCLUDED.name,
         role_label = EXCLUDED.role_label,
         stalwart_account_id = EXCLUDED.stalwart_account_id,
         lifecycle_state = EXCLUDED.lifecycle_state,
         fencing_epoch = EXCLUDED.fencing_epoch,
         approver = EXCLUDED.approver,
         since_label = EXCLUDED.since_label,
         revoked_at = EXCLUDED.revoked_at,
         national_aic_json = EXCLUDED.national_aic_json,
         acps_sandbox_json = EXCLUDED.acps_sandbox_json,
         e2_public_card_json = EXCLUDED.e2_public_card_json,
         allowed_json = EXCLUDED.allowed_json,
         forbidden_json = EXCLUDED.forbidden_json,
         changes_json = EXCLUDED.changes_json,
         handover_json = EXCLUDED.handover_json,
         business_card_json = EXCLUDED.business_card_json,
         binding_meta_json = EXCLUDED.binding_meta_json,
         national_aic_slots_json = EXCLUDED.national_aic_slots_json,
         external_bot_id = EXCLUDED.external_bot_id,
         updated_at = NOW()
       WHERE bot_identities.tenant_id = EXCLUDED.tenant_id
         AND bot_identities.legal_entity_id = EXCLUDED.legal_entity_id
         AND bot_identities.project_id = EXCLUDED.project_id
       RETURNING bot_id`,
      [
        r.id,
        r.internalId,
        bot.tenantId,
        bot.legalEntityId,
        bot.projectId,
        r.name,
        r.role,
        r.mailbox,
        bot.stalwartAccountId,
        r.status,
        bot.fencingEpoch,
        r.approver,
        r.since,
        r.revokedAt ?? null,
        JSON.stringify(r.nationalAicSlot),
        JSON.stringify(r.acpsSandbox),
        JSON.stringify(r.e2PublicCard),
        JSON.stringify(r.allowed),
        JSON.stringify(r.forbidden),
        JSON.stringify(r.changes),
        r.handover ? JSON.stringify(r.handover) : null,
        r.businessCard ? JSON.stringify(r.businessCard) : null,
        r.torchlingBinding ? JSON.stringify(r.torchlingBinding) : null,
        r.nationalAicSlots ? JSON.stringify(r.nationalAicSlots) : null,
        normalizedExternalBotId ?? null,
      ],
    );
    if (Number(res.rowCount ?? 0) !== 1) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖该 Bot 身份记录');
    }
    const copy = structuredClone(bot);
    if (normalizedExternalBotId) {
      copy.record.externalBotId = normalizedExternalBotId;
    } else {
      delete copy.record.externalBotId;
    }
    return copy;
  }

  /* ---- V2.1: Enterprise Profile ---- */

  async getEnterpriseProfile(tenantId: string, legalEntityId: string): Promise<EnterpriseProfile> {
    const res = await this.pool.query(
      `SELECT * FROM enterprise_profiles
        WHERE tenant_id = $1 AND legal_entity_id = $2
        LIMIT 1`,
      [tenantId, legalEntityId],
    );
    if (res.rows[0]) {
      return mapEnterpriseProfileRow(res.rows[0]);
    }
    const leRes = await this.pool.query(
      `SELECT org_name, bot_subdomain
         FROM tenants_legal_entities
        WHERE tenant_id = $1 AND legal_entity_id = $2
        LIMIT 1`,
      [tenantId, legalEntityId],
    );
    const orgName = String(leRes.rows[0]?.org_name ?? '企业主体');
    const botSubdomain = String(leRes.rows[0]?.bot_subdomain ?? 'bot.company.example');
    return {
      orgName,
      legalEntityName: orgName,
      botSubdomain,
      officialWebsite: `https://${botSubdomain.replace(/^bot\./, 'www.')}`,
      independentVerifyPhone: '021-0000-0000',
      verifyPhoneSource: '企业官网公开总机',
      publicStatement: `${orgName} 业务协同 Bot 官方对外自述目录。`,
      defaultBotBoundaryNote: '仅限日常商务询价与日程协调，无权单方作出采购承诺或签署合同。',
      publicDirectoryUrl: `https://verify.${botSubdomain}/enterprise-card`,
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: new Date().toISOString(),
    };
  }

  async saveEnterpriseProfile(
    tenantId: string,
    legalEntityId: string,
    profile: EnterpriseProfile,
  ): Promise<EnterpriseProfile> {
    await this.pool.query(
      `INSERT INTO enterprise_profiles (
         tenant_id, legal_entity_id, org_name, legal_entity_name, bot_subdomain,
         official_website, independent_verify_phone, verify_phone_source,
         public_statement, default_bot_boundary_note, public_directory_url,
         self_asserted_disclaimer, card_design_json, updated_at
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW()
       )
       ON CONFLICT (tenant_id, legal_entity_id) DO UPDATE SET
         org_name = EXCLUDED.org_name,
         legal_entity_name = EXCLUDED.legal_entity_name,
         bot_subdomain = EXCLUDED.bot_subdomain,
         official_website = EXCLUDED.official_website,
         independent_verify_phone = EXCLUDED.independent_verify_phone,
         verify_phone_source = EXCLUDED.verify_phone_source,
         public_statement = EXCLUDED.public_statement,
         default_bot_boundary_note = EXCLUDED.default_bot_boundary_note,
         public_directory_url = EXCLUDED.public_directory_url,
         self_asserted_disclaimer = EXCLUDED.self_asserted_disclaimer,
         card_design_json = EXCLUDED.card_design_json,
         updated_at = NOW()`,
      [
        tenantId,
        legalEntityId,
        profile.orgName,
        profile.legalEntityName,
        profile.botSubdomain,
        profile.officialWebsite,
        profile.independentVerifyPhone,
        profile.verifyPhoneSource,
        profile.publicStatement,
        profile.defaultBotBoundaryNote,
        profile.publicDirectoryUrl,
        profile.selfAssertedDisclaimer,
        profile.cardDesign ? JSON.stringify(profile.cardDesign) : null,
      ],
    );
    return structuredClone(profile);
  }

  async findEnterpriseProfileBySubdomain(botSubdomain: string): Promise<{
    tenantId: string;
    legalEntityId: string;
    profile: EnterpriseProfile;
  } | null> {
    const res = await this.pool.query(
      `SELECT * FROM enterprise_profiles
        WHERE lower(bot_subdomain) = lower($1)
        LIMIT 1`,
      [botSubdomain],
    );
    const row = res.rows[0];
    if (row) {
      return {
        tenantId: String(row.tenant_id),
        legalEntityId: String(row.legal_entity_id),
        profile: mapEnterpriseProfileRow(row),
      };
    }

    // P1-1: Cold-start fallback to tenants_legal_entities so public enterprise card works immediately after PG upgrade
    const leRes = await this.pool.query(
      `SELECT tenant_id, legal_entity_id, org_name, bot_subdomain
         FROM tenants_legal_entities
        WHERE lower(bot_subdomain) = lower($1)
        LIMIT 1`,
      [botSubdomain],
    );
    const leRow = leRes.rows[0];
    if (!leRow) return null;

    const orgName = String(leRow.org_name ?? '企业主体');
    const resolvedSubdomain = String(leRow.bot_subdomain);
    return {
      tenantId: String(leRow.tenant_id),
      legalEntityId: String(leRow.legal_entity_id),
      profile: {
        orgName,
        legalEntityName: orgName,
        botSubdomain: resolvedSubdomain,
        officialWebsite: `https://${resolvedSubdomain.replace(/^bot\./, 'www.')}`,
        independentVerifyPhone: '021-0000-0000',
        verifyPhoneSource: '企业官网公开总机',
        publicStatement: `${orgName} 业务协同 Bot 官方对外自述目录。`,
        defaultBotBoundaryNote: '仅限日常商务询价与日程协调，无权单方作出采购承诺或签署合同。',
        publicDirectoryUrl: `https://verify.${resolvedSubdomain}/enterprise-card`,
        selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
        updatedAt: new Date().toISOString(),
      },
    };
  }

  /* ---- V2.1: One-Time Bot Binding Tokens (SHA-256 only) & Atomic Approval CAS ---- */

  async commitBotApprovalAtomic(
    input: CommitBotApprovalAtomicInput,
  ): Promise<CommitBotApprovalAtomicResult> {
    const client = await this.pool.connect();
    let discard = false;
    try {
      await client.query('BEGIN');
      const r = input.bot.record;
      const upd = await client.query(
        `UPDATE bot_identities
            SET stalwart_account_id = $5,
                lifecycle_state = 'active',
                approver = $6,
                since_label = $7,
                e2_public_card_json = $8,
                business_card_json = $9,
                binding_meta_json = $10,
                changes_json = $11,
                updated_at = NOW()
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
            AND ($12::bigint IS NULL OR (fencing_epoch=$12 AND lower(mailbox_address)=lower($13)))
            AND lifecycle_state = 'pending_approval'
          RETURNING bot_id`,
        [
          r.id,
          input.scope.tenantId,
          input.scope.legalEntityId,
          input.scope.projectId,
          input.bot.stalwartAccountId,
          r.approver,
          r.since,
          JSON.stringify(r.e2PublicCard),
          r.businessCard ? JSON.stringify(r.businessCard) : null,
          r.torchlingBinding ? JSON.stringify(r.torchlingBinding) : null,
          JSON.stringify(r.changes),
          input.outbound ? input.bot.fencingEpoch : null,
          r.mailbox,
        ],
      );
      if (Number(upd.rowCount ?? 0) !== 1) {
        await client.query('ROLLBACK');
        return {
          ok: false,
          reason: 'already_processed',
          message: '该 Bot 已被其他审批人处理或已不处于待批准状态，已原子拦截重复审批',
        };
      }

      if (input.outbound) {
        const { tenantId, legalEntityId, projectId } = input.scope;
        await client.query(
          `INSERT INTO internal_idempotency_keys
    (tenant_id,legal_entity_id,project_id,idempotency_key,route_key,request_hash,status_code,response_json)
  VALUES ($1,$2,$3,$4,'ogw/bind',$5,0,'{}')`,
          [tenantId, legalEntityId, projectId, input.outbound.idempotencyKey, input.outbound.requestHash]);
      }
      const tok = input.bindingToken;
      await client.query(
        `INSERT INTO bot_binding_tokens (
           token_id, bot_id, tenant_id, legal_entity_id, project_id,
           token_sha256, token_hint, fencing_epoch, issued_at, expires_at, revoked_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [
          tok.tokenId,
          tok.botId,
          tok.tenantId,
          tok.legalEntityId,
          tok.projectId,
          tok.tokenSha256,
          tok.tokenHint,
          tok.fencingEpoch,
          tok.issuedAt,
          tok.expiresAt,
          tok.revokedAt ?? null,
        ],
      );

      discard = true;
      const committed = await client.query('COMMIT');
      if (!('command' in committed) || committed.command !== 'COMMIT') throw Error('APPROVAL_UNCONFIRMED');
      discard = false;
      return { ok: true, bot: structuredClone(input.bot) };
    } catch (err) {
      try {
        const rollback = await client.query('ROLLBACK');
        if (!('command' in rollback) || rollback.command !== 'ROLLBACK') discard = true;
      } catch {
        discard = true;
      }
      if (discard) throw Error('APPROVAL_UNCONFIRMED');
      throw err;
    } finally {
      try {
        client.release(discard);
      } catch {
        throw Error('APPROVAL_UNCONFIRMED');
      }
    }
  }

  async saveBotBindingToken(token: BotBindingTokenRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO bot_binding_tokens (
         token_id, bot_id, tenant_id, legal_entity_id, project_id,
         token_sha256, token_hint, fencing_epoch, issued_at, expires_at, revoked_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [
        token.tokenId,
        token.botId,
        token.tenantId,
        token.legalEntityId,
        token.projectId,
        token.tokenSha256,
        token.tokenHint,
        token.fencingEpoch,
        token.issuedAt,
        token.expiresAt,
        token.revokedAt ?? null,
      ],
    );
  }

  async listBotBindingTokens(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotBindingTokenRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM bot_binding_tokens
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        ORDER BY issued_at DESC`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapBotBindingTokenRow);
  }

  async revokeBotBindingTokens(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    const res = await this.pool.query(
      `UPDATE bot_binding_tokens
          SET revoked_at = $5
        WHERE bot_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
          AND project_id = $4
          AND revoked_at IS NULL`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
    );
    return Number(res.rowCount ?? 0);
  }

  /* ---- V2.9: Per-Bot Least-Privilege MCP/Gateway Credentials (SHA-256 only) ---- */

  async issueBotGatewayCredentialAtomic(
    credential: BotGatewayCredentialRecord,
    options?: { revokeExisting?: boolean; revokedAtIso?: string },
  ): Promise<IssueBotGatewayCredentialAtomicResult> {
    if (credential.tokenSha256.length !== 64) {
      throw new Error('tokenSha256 必须为 64 位 SHA-256 十六进制摘要');
    }
    if (!credential.tokenHint.includes('****')) {
      throw new Error('tokenHint 必须脱敏掩码');
    }
    const revokeExisting = options?.revokeExisting !== false;
    const revokedAtIso = options?.revokedAtIso ?? credential.issuedAt;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // P1-1: Row-lock bot_identities inside the same transaction to serialize concurrent
      // issue/rotate/stop-and-handover and bind the credential strictly to live active state & fencing_epoch.
      const botRes = await client.query(
        `SELECT lifecycle_state, fencing_epoch
           FROM bot_identities
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
          FOR UPDATE`,
        [
          credential.botId,
          credential.tenantId,
          credential.legalEntityId,
          credential.projectId,
        ],
      );
      if (Number(botRes.rowCount ?? 0) !== 1 || !botRes.rows[0]) {
        await client.query('ROLLBACK');
        return {
          ok: false,
          reason: 'not_found',
          message: '未找到该 Bot',
        };
      }
      const liveState = String(botRes.rows[0].lifecycle_state ?? '');
      const liveEpoch = Number(botRes.rows[0].fencing_epoch ?? 0);
      if (liveState !== 'active' || !Number.isInteger(liveEpoch) || liveEpoch <= 0) {
        await client.query('ROLLBACK');
        return {
          ok: false,
          reason: 'bot_not_active',
          currentStatus: liveState || 'unknown',
          message: `仅运行中（active）的 Bot 可签发/轮换 MCP 网关凭据，当前状态为「${liveState || 'unknown'}」`,
        };
      }

      let revokedCount = 0;
      if (revokeExisting) {
        const revRes = await client.query(
          `UPDATE bot_gateway_credentials
              SET revoked_at = $5
            WHERE bot_id = $1
              AND tenant_id = $2
              AND legal_entity_id = $3
              AND project_id = $4
              AND revoked_at IS NULL`,
          [
            credential.botId,
            credential.tenantId,
            credential.legalEntityId,
            credential.projectId,
            revokedAtIso,
          ],
        );
        revokedCount = Number(revRes.rowCount ?? 0);
      }

      const effectiveCredential: BotGatewayCredentialRecord = {
        ...structuredClone(credential),
        fencingEpoch: liveEpoch,
      };
      await client.query(
        `INSERT INTO bot_gateway_credentials (
           credential_id, bot_id, tenant_id, legal_entity_id, project_id,
           token_sha256, token_hint, fencing_epoch, label, issued_by,
           issued_at, expires_at, last_used_at, revoked_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
        [
          effectiveCredential.credentialId,
          effectiveCredential.botId,
          effectiveCredential.tenantId,
          effectiveCredential.legalEntityId,
          effectiveCredential.projectId,
          effectiveCredential.tokenSha256,
          effectiveCredential.tokenHint,
          effectiveCredential.fencingEpoch,
          effectiveCredential.label,
          effectiveCredential.issuedBy,
          effectiveCredential.issuedAt,
          effectiveCredential.expiresAt ?? null,
          effectiveCredential.lastUsedAt ?? null,
          effectiveCredential.revokedAt ?? null,
        ],
      );
      const commit = await client.query('COMMIT');
      if (revokedCount && 'command' in commit && commit.command === 'COMMIT') {
        this.invalidateBot(effectiveCredential.botId);
      }
      return { ok: true, credential: effectiveCredential, revokedCount };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async findBotGatewayCredentialBySha256(
    tokenSha256: string,
  ): Promise<BotGatewayCredentialRecord | null> {
    if (!tokenSha256 || tokenSha256.length !== 64) return null;
    const res = await this.pool.query(
      `SELECT * FROM bot_gateway_credentials
        WHERE token_sha256 = $1
        LIMIT 1`,
      [tokenSha256],
    );
    return res.rows[0] ? mapBotGatewayCredentialRow(res.rows[0]) : null;
  }

  async listBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotGatewayCredentialRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM bot_gateway_credentials
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        ORDER BY issued_at DESC`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapBotGatewayCredentialRow);
  }

  async revokeBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    const res = await this.pool.query(
      `UPDATE bot_gateway_credentials
          SET revoked_at = $5
        WHERE bot_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
          AND project_id = $4
          AND revoked_at IS NULL`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
    );
    if (res.rowCount) this.invalidateBot(botId);
    return Number(res.rowCount ?? 0);
  }

  async touchBotGatewayCredentialLastUsed(
    credentialId: string,
    usedAtIso: string,
  ): Promise<void> {
    await this.pool.query(
      `UPDATE bot_gateway_credentials
          SET last_used_at = $2
        WHERE credential_id = $1`,
      [credentialId, usedAtIso],
    );
  }

  /* ---- V2.1: Mail Templates (triple-isolated) ---- */

  async listMailTemplates(scope: IsolationScope): Promise<MailTemplate[]> {
    const res = await this.pool.query(
      `SELECT * FROM mail_templates
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY updated_at DESC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map(mapMailTemplateRow);
  }

  async getMailTemplate(
    scope: IsolationScope,
    templateId: string,
  ): Promise<MailTemplate | null> {
    const res = await this.pool.query(
      `SELECT * FROM mail_templates
        WHERE template_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [templateId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapMailTemplateRow(res.rows[0]) : null;
  }

  async saveMailTemplate(
    scope: IsolationScope,
    template: MailTemplate,
  ): Promise<MailTemplate> {
    const res = await this.pool.query(
      `INSERT INTO mail_templates (
         template_id, tenant_id, legal_entity_id, project_id, name, category,
         subject_template, body_template, append_bot_signature, visual_design_json, updated_by, updated_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
       ON CONFLICT (template_id) DO UPDATE SET
         name = EXCLUDED.name,
         category = EXCLUDED.category,
         subject_template = EXCLUDED.subject_template,
         body_template = EXCLUDED.body_template,
         append_bot_signature = EXCLUDED.append_bot_signature,
         visual_design_json = EXCLUDED.visual_design_json,
         updated_by = EXCLUDED.updated_by,
         updated_at = NOW()
       WHERE mail_templates.tenant_id = EXCLUDED.tenant_id
         AND mail_templates.legal_entity_id = EXCLUDED.legal_entity_id
         AND mail_templates.project_id = EXCLUDED.project_id
       RETURNING template_id`,
      [
        template.id,
        scope.tenantId,
        scope.legalEntityId,
        scope.projectId,
        template.name,
        template.category,
        template.subjectTemplate,
        template.bodyTemplate,
        template.appendBotSignature,
        template.visualDesign ? JSON.stringify(template.visualDesign) : null,
        template.updatedBy,
      ],
    );
    if (Number(res.rowCount ?? 0) !== 1) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖邮件模板');
    }
    return structuredClone(template);
  }

  async deleteMailTemplate(scope: IsolationScope, templateId: string): Promise<boolean> {
    const res = await this.pool.query(
      `DELETE FROM mail_templates
        WHERE template_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4`,
      [templateId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return Number(res.rowCount ?? 0) > 0;
  }

  /* ---- V2.2: Standard X.509 / SSL Bot Certificates ---- */

  async saveBotCertificate(cert: BotCertificateStoredRecord): Promise<BotCertificateStoredRecord> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      if (cert.status === 'active') {
        await client.query(
          `UPDATE bot_certificates
              SET status = 'revoked', revoked_at = NOW()
            WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
              AND status = 'active' AND cert_id <> $5`,
          [cert.botId, cert.tenantId, cert.legalEntityId, cert.projectId, cert.certId],
        );
      }
      const upsertRes = await client.query(
        `INSERT INTO bot_certificates (
           cert_id, bot_id, tenant_id, legal_entity_id, project_id, serial_number, algorithm,
           subject_dn, public_key_pem, certificate_pem, private_key_enc, sha256_fingerprint,
           not_before, not_after, status, revoked_at
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16
         )
         ON CONFLICT (cert_id) DO UPDATE SET
           status = EXCLUDED.status,
           revoked_at = EXCLUDED.revoked_at
         WHERE bot_certificates.tenant_id = EXCLUDED.tenant_id
           AND bot_certificates.legal_entity_id = EXCLUDED.legal_entity_id
           AND bot_certificates.project_id = EXCLUDED.project_id
         RETURNING cert_id`,
        [
          cert.certId,
          cert.botId,
          cert.tenantId,
          cert.legalEntityId,
          cert.projectId,
          cert.serialNumber,
          cert.algorithm,
          cert.subjectDn,
          cert.publicKeyPem,
          cert.certificatePem,
          cert.privateKeyEnc,
          cert.sha256Fingerprint,
          cert.notBefore,
          cert.notAfter,
          cert.status,
          cert.revokedAt ?? null,
        ],
      );
      if (Number(upsertRes.rowCount ?? 0) !== 1) {
        throw new Error('无权跨租户、跨法人或跨项目覆盖该 Bot 加密证书');
      }
      await client.query('COMMIT');
      return structuredClone(cert);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async getActiveBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null> {
    const res = await this.pool.query(
      `SELECT * FROM bot_certificates
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
          AND status = 'active'
        ORDER BY created_at DESC LIMIT 1`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapBotCertificateRow(res.rows[0]) : null;
  }

  async getLatestBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null> {
    const res = await this.pool.query(
      `SELECT * FROM bot_certificates
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        ORDER BY created_at DESC LIMIT 1`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows[0] ? mapBotCertificateRow(res.rows[0]) : null;
  }

  async revokeBotCertificates(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    const res = await this.pool.query(
      `UPDATE bot_certificates
          SET status = 'revoked', revoked_at = $5
        WHERE bot_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
          AND status = 'active'`,
      [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
    );
    return Number(res.rowCount ?? 0);
  }

  /**
   * P1-1: Single PostgreSQL transaction atomically locking the Bot into 'revoking',
   * bumping fencing_epoch, revoking binding tokens & X.509 certificates, and clearing
   * calendar delegations BEFORE external kernel revocation runs.
   */
  async beginBotRevocationAtomic(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<BeginBotRevocationAtomicResult | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const botRes = await client.query(
        `UPDATE bot_identities
            SET lifecycle_state = 'revoking',
                fencing_epoch = fencing_epoch + 1,
                revoked_at = COALESCE(revoked_at, $5),
                updated_at = NOW()
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
            AND lifecycle_state NOT IN ('revoking','revoked')
          RETURNING *`,
        [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
      );
      if (Number(botRes.rowCount ?? 0) !== 1 || !botRes.rows[0]) {
        await client.query('ROLLBACK');
        return null;
      }

      const tokenRes = await client.query(
        `UPDATE bot_binding_tokens
            SET revoked_at = $5
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
            AND revoked_at IS NULL`,
        [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
      );

      const gwCredRes = await client.query(
        `UPDATE bot_gateway_credentials
            SET revoked_at = $5
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
            AND revoked_at IS NULL`,
        [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
      );

      const certRes = await client.query(
        `UPDATE bot_certificates
            SET status = 'revoked', revoked_at = $5
          WHERE bot_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
            AND status = 'active'`,
        [botId, scope.tenantId, scope.legalEntityId, scope.projectId, revokedAtIso],
      );

      const delRes = await client.query(
        `UPDATE calendar_delegations
            SET delegate_bot_id = NULL, updated_at = NOW()
          WHERE tenant_id = $1
            AND legal_entity_id = $2
            AND project_id = $3
            AND delegate_bot_id = $4`,
        [scope.tenantId, scope.legalEntityId, scope.projectId, botId],
      );

      const commit = await client.query('COMMIT');
      if ('command' in commit && commit.command === 'COMMIT') this.invalidateBot(botId);
      const mapped = mapBotRow(botRes.rows[0]);
      mapped.record.status = 'revoking';
      mapped.record.revokedAt = mapped.record.revokedAt ?? revokedAtIso;
      if (mapped.record.certificate) {
        mapped.record.certificate = {
          ...mapped.record.certificate,
          status: 'revoked',
          revokedAt: revokedAtIso,
        };
      }
      mapped.record.torchlingBinding = {
        ...(mapped.record.torchlingBinding ?? {}),
        status: 'revoked',
        revokedAt: revokedAtIso,
      };
      return {
        bot: mapped,
        nextFencingEpoch: mapped.fencingEpoch,
        revokedBindingTokenCount: Number(tokenRes.rowCount ?? 0),
        revokedGatewayCredentialCount: Number(gwCredRes.rowCount ?? 0),
        revokedCertCount: Number(certRes.rowCount ?? 0),
        clearedDelegations: Number(delRes.rowCount ?? 0),
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  /* ---- V2.2: Human-Leading-Multi-Bot Calendar Delegations ---- */

  async getCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }> {
    const res = await this.pool.query(
      `SELECT delegate_bot_id, updated_at FROM calendar_delegations
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND principal_id = $4
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, principalId],
    );
    const row = res.rows[0];
    if (!row) {
      return { delegateBotId: null, updatedAt: new Date().toISOString() };
    }
    return {
      delegateBotId: row.delegate_bot_id ? String(row.delegate_bot_id) : null,
      updatedAt: row.updated_at
        ? new Date(String(row.updated_at)).toISOString()
        : new Date().toISOString(),
    };
  }

  async setCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
    delegateBotId: string | null,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }> {
    const updatedAt = new Date().toISOString();
    await this.pool.query(
      `INSERT INTO calendar_delegations (
         tenant_id, legal_entity_id, project_id, principal_id, delegate_bot_id, updated_at
       ) VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (tenant_id, legal_entity_id, project_id, principal_id) DO UPDATE SET
         delegate_bot_id = EXCLUDED.delegate_bot_id,
         updated_at = EXCLUDED.updated_at`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, principalId, delegateBotId, updatedAt],
    );
    return { delegateBotId, updatedAt };
  }

  async clearCalendarDelegationsForBot(scope: IsolationScope, botId: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE calendar_delegations
          SET delegate_bot_id = NULL, updated_at = NOW()
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND delegate_bot_id = $4`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, botId],
    );
    return Number(res.rowCount ?? 0);
  }

  async saveHandoverBundle(
    scope: IsolationScope,
    bundle: SignedOfflineHandoverBundle,
  ): Promise<void> {
    const m = bundle.metadata;
    await this.pool.query(
      `INSERT INTO handover_packages (
         package_id, handover_id, bot_id, tenant_id, legal_entity_id, project_id, stopped_at,
         successor_type, acceptance_status, manifest_sha256, signature_fingerprint, quorum_policy,
         offline_cli_command, metadata_json, bundle_json, ops_cipher_blob_ref, sensitive_cipher_blob_ref
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,'none','not_assigned',$8,$9,$10,$11,$12,$13,$14,$15
       )
       ON CONFLICT (package_id) DO UPDATE SET
         metadata_json = EXCLUDED.metadata_json,
         bundle_json = EXCLUDED.bundle_json`,
      [
        m.packageId,
        `ho_${m.packageId}`,
        m.revokedBotId,
        scope.tenantId,
        scope.legalEntityId,
        scope.projectId,
        m.createdAt,
        m.manifestSha256,
        m.signatureFingerprint,
        m.quorumPolicy,
        m.offlineCliCommand,
        JSON.stringify(m),
        JSON.stringify(bundle),
        `inline://ops/${m.packageId}`,
        `inline://sensitive/${m.packageId}`,
      ],
    );
  }

  async getHandoverBundle(
    scope: IsolationScope,
    packageId: string,
  ): Promise<SignedOfflineHandoverBundle | null> {
    const res = await this.pool.query(
      `SELECT bundle_json FROM handover_packages
        WHERE package_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
        LIMIT 1`,
      [packageId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return (res.rows[0]?.bundle_json as SignedOfflineHandoverBundle | undefined) ?? null;
  }

  /* ---- V2.3: Inbound Webhook Idempotency, Recipient Routing & Thread-Merging Ingestion ---- */

  async claimInboundWebhookEvent(
    input: ClaimInboundWebhookInput,
  ): Promise<ClaimInboundWebhookResult> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const existingSvix = await client.query(
        `SELECT * FROM inbound_webhook_events WHERE svix_id = $1 LIMIT 1`,
        [input.svixId],
      );
      if (existingSvix.rows[0] && String(existingSvix.rows[0].status) === 'ingested') {
        await client.query('COMMIT');
        return { state: 'duplicate', existing: mapInboundWebhookEventRow(existingSvix.rows[0]) };
      }

      if (input.providerEmailId) {
        const existingEmail = await client.query(
          `SELECT * FROM inbound_webhook_events
            WHERE provider = $1 AND provider_email_id = $2 AND status = 'ingested'
            LIMIT 1`,
          [input.provider, input.providerEmailId],
        );
        if (existingEmail.rows[0]) {
          await client.query('COMMIT');
          return {
            state: 'duplicate',
            existing: mapInboundWebhookEventRow(existingEmail.rows[0]),
          };
        }
      }

      const upsert = await client.query(
        `INSERT INTO inbound_webhook_events
           (svix_id, provider, event_type, provider_email_id, status, detail, received_at)
         VALUES ($1, $2, $3, $4, 'processing', NULL, NOW())
         ON CONFLICT (svix_id) DO UPDATE SET
           event_type = EXCLUDED.event_type,
           provider_email_id = COALESCE(EXCLUDED.provider_email_id, inbound_webhook_events.provider_email_id),
           status = 'processing',
           detail = NULL,
           received_at = NOW()
         WHERE inbound_webhook_events.status <> 'ingested'
         RETURNING svix_id`,
        [input.svixId, input.provider, input.eventType, input.providerEmailId ?? null],
      );

      if (Number(upsert.rowCount ?? 0) === 0) {
        const dup = await client.query(
          `SELECT * FROM inbound_webhook_events WHERE svix_id = $1 LIMIT 1`,
          [input.svixId],
        );
        await client.query('COMMIT');
        return {
          state: 'duplicate',
          existing: dup.rows[0]
            ? mapInboundWebhookEventRow(dup.rows[0])
            : {
                svixId: input.svixId,
                provider: input.provider,
                eventType: input.eventType,
                providerEmailId: input.providerEmailId,
                status: 'ingested',
                receivedAt: new Date().toISOString(),
              },
        };
      }

      await client.query('COMMIT');
      return { state: 'claimed' };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async finalizeInboundWebhookEvent(input: FinalizeInboundWebhookInput): Promise<void> {
    await this.pool.query(
      `UPDATE inbound_webhook_events
          SET status = $2,
              rfc_message_id = COALESCE($3, rfc_message_id),
              recipient_mailbox = COALESCE($4, recipient_mailbox),
              matched_thread_id = COALESCE($5, matched_thread_id),
              matched_message_id = COALESCE($6, matched_message_id),
              detail = $7
        WHERE svix_id = $1`,
      [
        input.svixId,
        input.status,
        input.rfcMessageId ?? null,
        input.recipientMailbox ?? null,
        input.matchedThreadId ?? null,
        input.matchedMessageId ?? null,
        input.detail ?? null,
      ],
    );
  }

  async resolveInboundRecipients(candidateEmails: string[]): Promise<ResolvedInboundRecipient[]> {
    const normalizedCandidates: string[] = [];
    const seen = new Set<string>();
    for (const raw of candidateEmails) {
      const lower = raw.trim().toLowerCase();
      if (lower && !seen.has(lower)) {
        seen.add(lower);
        normalizedCandidates.push(lower);
      }
    }
    if (normalizedCandidates.length === 0) return [];

    const botsRes = await this.pool.query(
      `SELECT b.*, t.org_name
         FROM bot_identities b
         JOIN tenants_legal_entities t
           ON t.tenant_id = b.tenant_id AND t.legal_entity_id = b.legal_entity_id
        WHERE lower(b.mailbox_address) = ANY($1::text[])`,
      [normalizedCandidates],
    );
    const epochs = new Map<string, string>();
    const botByMailbox = new Map<string, BotEntity>();
    for (const row of botsRes.rows) {
      const bot = mapBotRow(row);
      epochs.set(bot.record.id, String(row.fencing_epoch));
      botByMailbox.set(bot.record.mailbox.trim().toLowerCase(), bot);
    }

    const principalsRes = await this.pool.query(
      `SELECT p.*, t.org_name
         FROM principals p
         JOIN tenants_legal_entities t
           ON t.tenant_id = p.tenant_id AND t.legal_entity_id = p.legal_entity_id
        WHERE lower(p.mailbox_address) = ANY($1::text[])
           OR lower(COALESCE(p.corp_email, '')) = ANY($1::text[])
        ORDER BY CASE WHEN p.primary_role = 'ops_admin' THEN 1 ELSE 0 END, p.created_at ASC`,
      [normalizedCandidates],
    );
    const principals = principalsRes.rows.map(mapPrincipalRow);

    const matched: ResolvedInboundRecipient[] = [];
    for (const email of normalizedCandidates) {
      const bot = botByMailbox.get(email);
      if (bot) {
        matched.push({
          kind: 'bot',
          scope: {
            tenantId: bot.tenantId,
            legalEntityId: bot.legalEntityId,
            projectId: bot.projectId,
          },
          recipientMailbox: bot.record.mailbox.trim().toLowerCase(),
          mailboxId: `mbx_${bot.record.id}`,
          recipientEpoch: epochs.get(bot.record.id),
          bot,
          botDisabledOrRevoked: bot.record.status !== 'active',
        });
        continue;
      }

      const exactPrincipal = principals.find(
        (p) => p.mailboxAddress.trim().toLowerCase() === email,
      );
      const corpPrincipal =
        exactPrincipal ??
        principals.find((p) => p.corp_email && p.corp_email.trim().toLowerCase() === email);
      if (corpPrincipal) {
        matched.push({
          kind: 'human',
          scope: {
            tenantId: corpPrincipal.tenant_id,
            legalEntityId: corpPrincipal.legal_entity_id,
            projectId: corpPrincipal.project_id,
          },
          recipientMailbox: email,
          mailboxId: corpPrincipal.mailboxId,
          principalId: corpPrincipal.principal_id,
        });
      }
    }

    return matched;
  }

  async ingestInboundEmail(input: IngestInboundEmailInput): Promise<IngestInboundEmailResult> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const normRefIds = input.referencedMessageIds
        .map(normalizeRfcIdForLookup)
        .filter(Boolean);

      let matchedThread: MailThread | null = null;
      let matchStrategy: IngestInboundEmailResult['matchStrategy'] = 'new_thread';

      // Priority 1: Triple-isolated RFC 5322 Message-ID match via mail_messages & mail_send_outbox
      if (normRefIds.length > 0) {
        let matchedThreadId: string | null = null;

        const msgHit = await client.query(
          `SELECT thread_id FROM mail_messages
            WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
              AND rfc822_message_id IS NOT NULL
              AND lower(btrim(rfc822_message_id, '<> ')) = ANY($4::text[])
            ORDER BY created_at DESC
            LIMIT 1`,
          [input.scope.tenantId, input.scope.legalEntityId, input.scope.projectId, normRefIds],
        );
        if (msgHit.rows[0]?.thread_id) {
          matchedThreadId = String(msgHit.rows[0].thread_id);
        }

        if (!matchedThreadId) {
          const outboxHit = await client.query(
            `SELECT thread_id FROM mail_send_outbox
              WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
                AND thread_id IS NOT NULL
                AND lower(btrim(rfc822_message_id, '<> ')) = ANY($4::text[])
              ORDER BY created_at DESC
              LIMIT 1`,
            [input.scope.tenantId, input.scope.legalEntityId, input.scope.projectId, normRefIds],
          );
          if (outboxHit.rows[0]?.thread_id) {
            matchedThreadId = String(outboxHit.rows[0].thread_id);
          }
        }

        if (matchedThreadId) {
          const threadRes = await client.query(
            `SELECT * FROM mail_threads
              WHERE thread_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
              LIMIT 1`,
            [
              matchedThreadId,
              input.scope.tenantId,
              input.scope.legalEntityId,
              input.scope.projectId,
            ],
          );
          if (threadRes.rows[0]) {
            matchedThread = mapMailThreadRow(threadRes.rows[0]);
            matchStrategy = 'rfc_message_id';
          }
        }
      }

      // Priority 2: Fallback by normalized subject + same external sender + same recipient mailbox in triple scope
      if (!matchedThread) {
        const recentRes = await client.query(
          `SELECT * FROM mail_threads
            WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
              AND folder <> 'drafts'
            ORDER BY updated_at DESC
            LIMIT 200`,
          [input.scope.tenantId, input.scope.legalEntityId, input.scope.projectId],
        );
        for (const row of recentRes.rows) {
          const candidate = mapMailThreadRow(row);
          if (doesThreadMatchSubjectAndSender(candidate, input)) {
            matchedThread = candidate;
            matchStrategy = 'subject_sender';
            break;
          }
        }
      }

      const message = buildInboundMailMessage(input);
      const mergedIntoExistingThread = Boolean(matchedThread);
      const originalBotId = matchedThread?.botId;
      const finalThread = matchedThread
        ? applyInboundMessageToExistingThread(matchedThread, message, input)
        : createNewInboundThread(message, input);

      const upsertThread = await client.query(
        `INSERT INTO mail_threads (
           thread_id, tenant_id, legal_entity_id, project_id, mailbox_id, folder, unread, pending, starred,
           labels_json, from_name, from_email, participants_json, time_label, subject, snippet,
           verification_level, verify_label, bot_handling, bot_id, bot_name, bot_queued_auto_replies,
           human_taken_over, taken_over_by, taken_over_at, bot_draft_ready_json, high_risk_pause_json,
           pending_send_json, notice_type, notice_text, messages_json, security_details_json,
           internal_forward_meta_json, updated_at
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,NOW()
         )
         ON CONFLICT (thread_id) DO UPDATE SET
           folder = EXCLUDED.folder,
           unread = EXCLUDED.unread,
           pending = EXCLUDED.pending,
           labels_json = EXCLUDED.labels_json,
           from_name = EXCLUDED.from_name,
           from_email = EXCLUDED.from_email,
           participants_json = EXCLUDED.participants_json,
           time_label = EXCLUDED.time_label,
           snippet = EXCLUDED.snippet,
           bot_handling = EXCLUDED.bot_handling,
           bot_id = EXCLUDED.bot_id,
           bot_name = EXCLUDED.bot_name,
           bot_queued_auto_replies = EXCLUDED.bot_queued_auto_replies,
           human_taken_over = EXCLUDED.human_taken_over,
           high_risk_pause_json = EXCLUDED.high_risk_pause_json,
           notice_type = EXCLUDED.notice_type,
           notice_text = EXCLUDED.notice_text,
           messages_json = EXCLUDED.messages_json,
           security_details_json = EXCLUDED.security_details_json,
           updated_at = NOW()
         WHERE mail_threads.tenant_id = $2
           AND mail_threads.legal_entity_id = $3
           AND mail_threads.project_id = $4
         RETURNING thread_id`,
        [
          finalThread.id,
          input.scope.tenantId,
          input.scope.legalEntityId,
          input.scope.projectId,
          input.mailboxId,
          finalThread.folder,
          finalThread.unread,
          finalThread.pending,
          finalThread.starred,
          JSON.stringify(finalThread.labels),
          finalThread.fromName,
          finalThread.fromEmail,
          JSON.stringify(finalThread.participants),
          finalThread.timeLabel,
          finalThread.subject,
          finalThread.snippet,
          finalThread.verificationLevel,
          finalThread.verifyLabel,
          finalThread.botHandling,
          finalThread.botId ?? null,
          finalThread.botName ?? null,
          finalThread.botQueuedAutoReplies,
          finalThread.humanTakenOver,
          finalThread.takenOverBy ?? null,
          finalThread.takenOverAt ?? null,
          finalThread.botDraftReady ? JSON.stringify(finalThread.botDraftReady) : null,
          finalThread.highRiskPause ? JSON.stringify(finalThread.highRiskPause) : null,
          finalThread.pendingSendAction ? JSON.stringify(finalThread.pendingSendAction) : null,
          finalThread.noticeType,
          finalThread.noticeText,
          JSON.stringify(finalThread.messages),
          JSON.stringify(finalThread.securityDetails),
          finalThread.internalForwardMeta ? JSON.stringify(finalThread.internalForwardMeta) : null,
        ],
      );

      if (Number(upsertThread.rowCount ?? 0) !== 1) {
        throw new Error('无权跨租户、跨法人或跨项目写入入站邮件会话');
      }

      const inserted = await client.query(
        `INSERT INTO mail_messages (
           message_id, thread_id, tenant_id, legal_entity_id, project_id,
           rfc822_message_id, outgoing, sender_display, sender_email, sender_bot_id,
           time_label, sent_at_iso, body_text, body_html, has_remote_images,
           attachments_json, security_snapshot_json
         ) VALUES (
           $1, $2, $3, $4, $5,
           $6, FALSE, $7, $8, NULL,
           $9, $10::timestamptz, $11, NULL, FALSE,
           $12::jsonb, $13::jsonb
         )
         ON CONFLICT DO NOTHING`,
        [
          message.id,
          finalThread.id,
          input.scope.tenantId,
          input.scope.legalEntityId,
          input.scope.projectId,
          input.rfcMessageId ?? null,
          message.senderDisplay,
          message.senderEmail,
          message.timeLabel,
          message.sentAtIso,
          message.bodyText,
          JSON.stringify(message.attachments),
          message.securitySnapshot ? JSON.stringify(message.securitySnapshot) : null,
        ],
      );

      const commit = await client.query('COMMIT');
      return {
        ...(inserted?.rowCount === 1 && commit && 'command' in commit && commit.command === 'COMMIT'
          ? { committedBotId: matchedThread ? originalBotId : finalThread.botId }
          : {}),
        thread: structuredClone(finalThread),
        message: structuredClone(message),
        mergedIntoExistingThread,
        matchStrategy,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async findResendInboundEmailIdsByMessages(
    scope: IsolationScope,
    candidates: ReadonlyArray<{ messageId: string; threadId?: string }>,
  ): Promise<Map<string, string>> {
    const result = new Map<string, string>();
    const uniqueMessageIds = Array.from(
      new Set(
        candidates
          .map((c) => c.messageId.trim())
          .filter((id) => id.length > 0),
      ),
    );
    if (uniqueMessageIds.length === 0) return result;

    // Priority 1: Triple-scoped join of `mail_messages` with `inbound_webhook_events`
    const primaryRes = await this.pool.query(
      `SELECT m.message_id, e.provider_email_id
         FROM mail_messages m
         JOIN inbound_webhook_events e
           ON e.provider = 'resend'
          AND e.status = 'ingested'
          AND e.provider_email_id IS NOT NULL
          AND e.matched_message_id = m.message_id
          AND (e.matched_thread_id IS NULL OR e.matched_thread_id = m.thread_id)
        WHERE m.tenant_id = $1
          AND m.legal_entity_id = $2
          AND m.project_id = $3
          AND m.message_id = ANY($4::text[])`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, uniqueMessageIds],
    );
    for (const row of primaryRes.rows) {
      const msgId = typeof row.message_id === 'string' ? row.message_id.trim() : '';
      const emailId = typeof row.provider_email_id === 'string' ? row.provider_email_id.trim() : '';
      if (msgId && emailId && !result.has(msgId)) {
        result.set(msgId, emailId);
      }
    }

    // Priority 2: Multi-scope fanout fallback via strictly triple-scoped `audit_event_chain`
    // joined with `mail_messages` so only messages existing in the caller's triple scope resolve.
    const remainingIds = uniqueMessageIds.filter((id) => !result.has(id));
    if (remainingIds.length > 0) {
      const auditRes = await this.pool.query(
        `SELECT m.message_id AS message_id,
                a.payload_json->>'providerEmailId' AS provider_email_id
           FROM audit_event_chain a
          INNER JOIN mail_messages m
             ON m.message_id = a.payload_json->>'messageId'
            AND m.tenant_id = $1
            AND m.legal_entity_id = $2
            AND m.project_id = $3
          WHERE a.tenant_id = $1
            AND a.legal_entity_id = $2
            AND a.project_id = $3
            AND a.event_type = 'mail.inbound.webhook_ingested'
            AND a.payload_json->>'provider' = 'resend'
            AND a.payload_json->>'messageId' = ANY($4::text[])
            AND NULLIF(btrim(COALESCE(a.payload_json->>'providerEmailId', '')), '') IS NOT NULL
          ORDER BY a.seq_id DESC`,
        [scope.tenantId, scope.legalEntityId, scope.projectId, remainingIds],
      );
      for (const row of auditRes.rows) {
        const msgId = typeof row.message_id === 'string' ? row.message_id.trim() : '';
        const emailId =
          typeof row.provider_email_id === 'string' ? row.provider_email_id.trim() : '';
        if (msgId && emailId && !result.has(msgId)) {
          result.set(msgId, emailId);
        }
      }
    }

    return result;
  }

  async backfillAttachmentMetadata(
    scope: IsolationScope,
    params: {
      threadId: string;
      messageId: string;
      attachmentId: string;
      patch: {
        sizeBytes?: number;
        sizeLabel?: string;
        sha256?: string;
        sha256Verified?: boolean;
        source?: 'resend';
        resendEmailId?: string;
      };
    },
  ): Promise<boolean> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const threadRes = await client.query(
        `SELECT messages_json FROM mail_threads
          WHERE thread_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4
          FOR UPDATE`,
        [params.threadId, scope.tenantId, scope.legalEntityId, scope.projectId],
      );
      const row = threadRes.rows[0];
      if (!row || !Array.isArray(row.messages_json)) {
        await client.query('ROLLBACK');
        return false;
      }

      const messages = structuredClone(row.messages_json) as MailThread['messages'];
      const targetMsg = messages.find((m) => m && m.id === params.messageId);
      if (!targetMsg || !Array.isArray(targetMsg.attachments)) {
        await client.query('ROLLBACK');
        return false;
      }
      const targetAtt = targetMsg.attachments.find((a) => a && a.id === params.attachmentId);
      if (!targetAtt) {
        await client.query('ROLLBACK');
        return false;
      }

      // [V2.24 P1-1] Immutability guard: once content SHA-256 is verified (`sha256Verified === true`),
      // strictly refuse overwriting `sha256`, `sizeBytes`, `sizeLabel`, or downgrading `sha256Verified` to `false`.
      const alreadyVerified = targetAtt.sha256Verified === true;
      if (alreadyVerified) {
        const incomingSha =
          typeof params.patch.sha256 === 'string' ? params.patch.sha256.trim().toLowerCase() : '';
        const existingSha =
          typeof targetAtt.sha256 === 'string' ? targetAtt.sha256.trim().toLowerCase() : '';
        if (
          params.patch.sha256Verified === false ||
          (incomingSha.length > 0 && existingSha.length > 0 && incomingSha !== existingSha) ||
          (typeof params.patch.sizeBytes === 'number' &&
            typeof targetAtt.sizeBytes === 'number' &&
            params.patch.sizeBytes !== targetAtt.sizeBytes)
        ) {
          await client.query('ROLLBACK');
          return false;
        }
        let filledMissingRef = false;
        if (params.patch.source && !targetAtt.source) {
          targetAtt.source = params.patch.source;
          filledMissingRef = true;
        }
        if (
          typeof params.patch.resendEmailId === 'string' &&
          params.patch.resendEmailId.trim() &&
          !targetAtt.resendEmailId
        ) {
          targetAtt.resendEmailId = params.patch.resendEmailId.trim();
          filledMissingRef = true;
        }
        if (!filledMissingRef) {
          await client.query('ROLLBACK');
          return false;
        }
      } else {
        if (typeof params.patch.sizeBytes === 'number') targetAtt.sizeBytes = params.patch.sizeBytes;
        if (typeof params.patch.sizeLabel === 'string' && params.patch.sizeLabel.trim()) {
          targetAtt.sizeLabel = params.patch.sizeLabel.trim();
        }
        if (typeof params.patch.sha256 === 'string' && params.patch.sha256.trim()) {
          targetAtt.sha256 = params.patch.sha256.trim().toLowerCase();
        }
        if (typeof params.patch.sha256Verified === 'boolean') {
          targetAtt.sha256Verified = params.patch.sha256Verified;
        }
        if (params.patch.source) {
          targetAtt.source = params.patch.source;
        }
        if (typeof params.patch.resendEmailId === 'string' && params.patch.resendEmailId.trim()) {
          targetAtt.resendEmailId = params.patch.resendEmailId.trim();
        }
      }

      await client.query(
        `UPDATE mail_threads
            SET messages_json = $5::jsonb
          WHERE thread_id = $1 AND tenant_id = $2 AND legal_entity_id = $3 AND project_id = $4`,
        [
          params.threadId,
          scope.tenantId,
          scope.legalEntityId,
          scope.projectId,
          JSON.stringify(messages),
        ],
      );

      await client.query(
        `UPDATE mail_messages
            SET attachments_json = $6::jsonb
          WHERE message_id = $1
            AND thread_id = $2
            AND tenant_id = $3
            AND legal_entity_id = $4
            AND project_id = $5`,
        [
          params.messageId,
          params.threadId,
          scope.tenantId,
          scope.legalEntityId,
          scope.projectId,
          JSON.stringify(targetMsg.attachments),
        ],
      );

      await client.query('COMMIT');
      return true;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  /* ---- Concurrency-Safe Hash-Chained Audit Log (pg_advisory_xact_lock) ---- */

  async appendAuditEvent(input: {
    scope: IsolationScope;
    actorPrincipalId: string;
    eventType: string;
    resourceType: string;
    resourceId: string;
    payload: Record<string, unknown>;
  }): Promise<AuditEventRecord> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Serialize concurrent appends per isolation scope to prevent hash-chain forks
      const lockKey = `${input.scope.tenantId}:${input.scope.legalEntityId}:${input.scope.projectId}`;
      await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [lockKey]);

      const prevRes = await client.query(
        `SELECT event_hash FROM audit_event_chain
          WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
          ORDER BY seq_id DESC LIMIT 1`,
        [input.scope.tenantId, input.scope.legalEntityId, input.scope.projectId],
      );
      const prevHash = prevRes.rows[0]?.event_hash ?? 'GENESIS_00000000000000000000000000000000';
      const createdAt = new Date().toISOString();
      const eventHash = crypto
        .createHash('sha256')
        .update(JSON.stringify({ ...input, prevHash, createdAt }))
        .digest('hex');

      const ins = await client.query(
        `INSERT INTO audit_event_chain
           (tenant_id, legal_entity_id, project_id, actor_principal_id, event_type, resource_type, resource_id, payload_json, prev_hash, event_hash, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         RETURNING seq_id`,
        [
          input.scope.tenantId,
          input.scope.legalEntityId,
          input.scope.projectId,
          input.actorPrincipalId,
          input.eventType,
          input.resourceType,
          input.resourceId,
          JSON.stringify(input.payload),
          prevHash,
          eventHash,
          createdAt,
        ],
      );
      await client.query('COMMIT');
      return {
        seqId: Number(ins.rows[0]?.seq_id ?? 1),
        tenantId: input.scope.tenantId,
        legalEntityId: input.scope.legalEntityId,
        projectId: input.scope.projectId,
        actorPrincipalId: input.actorPrincipalId,
        eventType: input.eventType,
        resourceType: input.resourceType,
        resourceId: input.resourceId,
        payload: input.payload,
        prevHash,
        eventHash,
        createdAt,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async listAuditEvents(scope: IsolationScope): Promise<AuditEventRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM audit_event_chain
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3
        ORDER BY seq_id ASC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return res.rows.map((r) => ({
      seqId: Number(r.seq_id),
      tenantId: r.tenant_id,
      legalEntityId: r.legal_entity_id,
      projectId: r.project_id,
      actorPrincipalId: r.actor_principal_id,
      eventType: r.event_type,
      resourceType: r.resource_type,
      resourceId: r.resource_id,
      payload: r.payload_json,
      prevHash: r.prev_hash,
      eventHash: r.event_hash,
      createdAt: new Date(r.created_at).toISOString(),
    }));
  }

  /* ---- V2.5: Organization Lifecycle Outbox Idempotency Keys (triple-isolated) ---- */

  async outboundSlots(scope: IsolationScope, keys: string[]) {
    const res = await this.pool.query(
      `WITH direct AS (SELECT * FROM internal_idempotency_keys
  WHERE tenant_id=$1 AND legal_entity_id=$2 AND project_id=$3 AND idempotency_key=ANY($4::text[]))
 SELECT * FROM direct UNION ALL SELECT * FROM internal_idempotency_keys
  WHERE tenant_id=$1 AND legal_entity_id=$2 AND project_id=$3 AND idempotency_key LIKE 'ogw:%'
    AND idempotency_key<>ALL($4::text[]) AND (response_json->>'root' IN (SELECT response_json->>'root' FROM direct)
    OR 'ogw:' || (response_json->>'root') = ANY($4::text[]))`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, keys]);
    return res.rows.map(mapInternalIdempotencyRow);
  }

  async reserveOutbound(scope: IsolationScope, keys: string[], digest: string, plan: { nonce: string }) {
    const c = await this.pool.connect();
    try {
      await c.query('BEGIN');
      const inserted = await c.query(
        `INSERT INTO internal_idempotency_keys
   (tenant_id,legal_entity_id,project_id,idempotency_key,route_key,request_hash,status_code,response_json)
 SELECT $1,$2,$3,k,'ogw/v2',$5,202,$6::jsonb
 FROM unnest($4::text[]) WITH ORDINALITY AS slots(k,pos) ORDER BY pos
 ON CONFLICT DO NOTHING RETURNING response_json->>'nonce' AS nonce`,
        [scope.tenantId, scope.legalEntityId, scope.projectId, keys, digest, JSON.stringify(plan)]);
      const won = inserted.rowCount === keys.length && inserted.rows.length === keys.length &&
        inserted.rows.every(r => r.nonce === plan.nonce);
      const result = await c.query(won ? 'COMMIT' : 'ROLLBACK');
      if (won && (!('command' in result) || result.command !== 'COMMIT')) throw Error('UNCONFIRMED');
      return won;
    } catch (error) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally { c.release(); }
  }

  async getInternalIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<InternalIdempotencyRecord | null> {
    const res = await this.pool.query(
      `SELECT tenant_id, legal_entity_id, project_id, idempotency_key, route_key,
              request_hash, status_code, response_json, created_at
         FROM internal_idempotency_keys
        WHERE tenant_id = $1 AND legal_entity_id = $2 AND project_id = $3 AND idempotency_key = $4`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, idempotencyKey],
    );
    return res.rows[0] ? mapInternalIdempotencyRow(res.rows[0]) : null;
  }

  async saveInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt'>,
  ): Promise<{ inserted: boolean; record: InternalIdempotencyRecord }> {
    const res = await this.pool.query(
      `INSERT INTO internal_idempotency_keys (
         tenant_id, legal_entity_id, project_id, idempotency_key,
         route_key, request_hash, status_code, response_json
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
       ON CONFLICT (tenant_id, legal_entity_id, project_id, idempotency_key) DO NOTHING
       RETURNING tenant_id, legal_entity_id, project_id, idempotency_key,
                 route_key, request_hash, status_code, response_json, created_at`,
      [
        record.tenantId,
        record.legalEntityId,
        record.projectId,
        record.idempotencyKey,
        record.routeKey,
        record.requestHash,
        record.statusCode,
        JSON.stringify(record.responseJson),
      ],
    );
    if (res.rows[0]) {
      return { inserted: true, record: mapInternalIdempotencyRow(res.rows[0]) };
    }
    const existing = await this.getInternalIdempotencyKey(
      {
        tenantId: record.tenantId,
        legalEntityId: record.legalEntityId,
        projectId: record.projectId,
      },
      record.idempotencyKey,
    );
    if (existing) {
      return { inserted: false, record: existing };
    }
    return {
      inserted: true,
      record: { ...structuredClone(record), createdAt: new Date().toISOString() },
    };
  }

  async claimInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt' | 'statusCode' | 'responseJson'>,
  ): Promise<{ claimed: true } | { claimed: false; existing: InternalIdempotencyRecord }> {
    const scope: IsolationScope = {
      tenantId: record.tenantId,
      legalEntityId: record.legalEntityId,
      projectId: record.projectId,
    };
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const res = await this.pool.query(
        `INSERT INTO internal_idempotency_keys (
           tenant_id, legal_entity_id, project_id, idempotency_key,
           route_key, request_hash, status_code, response_json
         ) VALUES ($1, $2, $3, $4, $5, $6, 0, '{}'::jsonb)
         ON CONFLICT (tenant_id, legal_entity_id, project_id, idempotency_key) DO NOTHING
         RETURNING tenant_id`,
        [
          record.tenantId,
          record.legalEntityId,
          record.projectId,
          record.idempotencyKey,
          record.routeKey,
          record.requestHash,
        ],
      );
      if (res.rows[0]) {
        return { claimed: true };
      }
      const existing = await this.getInternalIdempotencyKey(scope, record.idempotencyKey);
      if (existing) {
        return { claimed: false, existing };
      }
    }
    return {
      claimed: false,
      existing: {
        ...structuredClone(record),
        statusCode: 0,
        responseJson: {},
        createdAt: new Date().toISOString(),
      },
    };
  }

  async completeInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    statusCode: number;
    responseJson: unknown;
  }): Promise<void> {
    await this.pool.query(
      `UPDATE internal_idempotency_keys
          SET status_code = $5,
              response_json = $6::jsonb
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND idempotency_key = $4
          AND route_key = $7
          AND request_hash = $8
          AND status_code = 0`,
      [
        params.scope.tenantId,
        params.scope.legalEntityId,
        params.scope.projectId,
        params.idempotencyKey,
        params.statusCode,
        JSON.stringify(params.responseJson),
        params.routeKey,
        params.requestHash,
      ],
    );
  }

  async releaseInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
  }): Promise<void> {
    await this.pool.query(
      `DELETE FROM internal_idempotency_keys
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND idempotency_key = $4
          AND route_key = $5
          AND request_hash = $6
          AND status_code = 0`,
      [
        params.scope.tenantId,
        params.scope.legalEntityId,
        params.scope.projectId,
        params.idempotencyKey,
        params.routeKey,
        params.requestHash,
      ],
    );
  }

  async takeoverStaleInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    staleAfterMs: number;
  }): Promise<boolean> {
    const staleSeconds = Math.max(0.001, params.staleAfterMs / 1000);
    const res = await this.pool.query(
      `UPDATE internal_idempotency_keys
          SET route_key = $5,
              request_hash = $6,
              created_at = NOW(),
              response_json = '{}'::jsonb
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND idempotency_key = $4
          AND status_code = 0
          AND created_at < NOW() - ($7::double precision * INTERVAL '1 second')
       RETURNING idempotency_key`,
      [
        params.scope.tenantId,
        params.scope.legalEntityId,
        params.scope.projectId,
        params.idempotencyKey,
        params.routeKey,
        params.requestHash,
        staleSeconds,
      ],
    );
    return Number(res.rowCount ?? 0) === 1;
  }

  /* ---- V2.16: Batch RFC 5545/6047 Calendar Invitations & Monotonic PARTSTAT RSVP ---- */

  async createCalendarInvitationTransactional(
    invitation: CalendarInvitationEntity,
  ): Promise<CreateCalendarInvitationResult> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const lockKey = `calinv:${invitation.tenantId}:${invitation.legalEntityId}:${invitation.projectId}:${invitation.icalUid}`;
      await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [lockKey]);

      const dupCheck = await client.query(
        `SELECT sequence
           FROM calendar_invitations
          WHERE tenant_id = $1
            AND legal_entity_id = $2
            AND project_id = $3
            AND ical_uid = $4
            AND sequence = $5
            AND method = $6
            AND status <> 'failed'
          LIMIT 1`,
        [
          invitation.tenantId,
          invitation.legalEntityId,
          invitation.projectId,
          invitation.icalUid,
          invitation.sequence,
          invitation.method,
        ],
      );
      if (dupCheck.rows[0]) {
        await client.query('ROLLBACK');
        return {
          ok: false,
          reason: 'duplicate_version',
          latestSequence: Number(dupCheck.rows[0].sequence),
          message: `日程 UID「${invitation.icalUid}」的 SEQUENCE=${invitation.sequence} (${invitation.method}) 已存在，拒绝重复版本覆盖`,
        };
      }

      const latestRes = await client.query(
        `SELECT sequence
           FROM calendar_invitations
          WHERE tenant_id = $1
            AND legal_entity_id = $2
            AND project_id = $3
            AND ical_uid = $4
            AND status <> 'failed'
          ORDER BY sequence DESC
          LIMIT 1`,
        [invitation.tenantId, invitation.legalEntityId, invitation.projectId, invitation.icalUid],
      );
      if (latestRes.rows[0]) {
        const latestSequence = Number(latestRes.rows[0].sequence);
        if (invitation.sequence <= latestSequence) {
          await client.query('ROLLBACK');
          return {
            ok: false,
            reason: 'sequence_conflict',
            latestSequence,
            message: `日程 UID「${invitation.icalUid}」最新版本号为 SEQUENCE=${latestSequence}，新邀约必须严格大于当前版本（期望 >= ${latestSequence + 1}）`,
          };
        }
      }

      const normalizedOrganizer = invitation.organizerEmail.trim().toLowerCase();
      await client.query(
        `INSERT INTO calendar_invitations (
           invitation_id, tenant_id, legal_entity_id, project_id, principal_id,
           organizer_email, organizer_name, ical_uid, sequence, method,
           title, description, location, start_iso, end_iso, tzid,
           rrule, recurrence_id, preview_digest, approval_ref, idempotency_key,
           status, created_at, updated_at
         ) VALUES (
           $1, $2, $3, $4, $5,
           $6, $7, $8, $9, $10,
           $11, $12, $13, $14, $15, $16,
           $17, $18, $19, $20, $21,
           $22, $23::timestamptz, $24::timestamptz
         )`,
        [
          invitation.invitationId,
          invitation.tenantId,
          invitation.legalEntityId,
          invitation.projectId,
          invitation.principalId,
          normalizedOrganizer,
          invitation.organizerName,
          invitation.icalUid,
          invitation.sequence,
          invitation.method,
          invitation.title,
          invitation.description,
          invitation.location,
          invitation.startIso,
          invitation.endIso,
          invitation.tzid,
          invitation.rrule ?? null,
          invitation.recurrenceId ?? null,
          invitation.previewDigest,
          invitation.approvalRef ?? null,
          invitation.idempotencyKey ?? null,
          invitation.status,
          invitation.createdAt,
          invitation.updatedAt,
        ],
      );

      for (const att of invitation.attendees) {
        await client.query(
          `INSERT INTO calendar_invitation_attendees (
             invitation_id, tenant_id, legal_entity_id, project_id,
             attendee_email, attendee_name, role, is_external,
             delivery_status, delivery_error, rfc_message_id,
             partstat, reply_sequence, reply_comment, replied_at, reply_message_id, updated_at
           ) VALUES (
             $1, $2, $3, $4,
             $5, $6, $7, $8,
             $9, $10, $11,
             $12, $13, $14, $15::timestamptz, $16, $17::timestamptz
           )`,
          [
            invitation.invitationId,
            invitation.tenantId,
            invitation.legalEntityId,
            invitation.projectId,
            att.attendeeEmail.trim().toLowerCase(),
            att.attendeeName,
            att.role,
            att.isExternal,
            att.deliveryStatus,
            att.deliveryError ?? null,
            att.rfcMessageId ?? null,
            att.partstat,
            att.replySequence,
            att.replyComment ?? null,
            att.repliedAt ?? null,
            att.replyMessageId ?? null,
            att.updatedAt,
          ],
        );
      }

      await client.query('COMMIT');
      return {
        ok: true,
        invitation: structuredClone({
          ...invitation,
          organizerEmail: normalizedOrganizer,
          attendees: invitation.attendees.map((att) => ({
            ...att,
            attendeeEmail: att.attendeeEmail.trim().toLowerCase(),
          })),
        }),
      };
    } catch (err) {
      await client.query('ROLLBACK');
      const pgCode = (err as { code?: string } | null)?.code;
      if (pgCode === '23505') {
        return {
          ok: false,
          reason: 'duplicate_version',
          message: `日程 UID「${invitation.icalUid}」的 SEQUENCE=${invitation.sequence} (${invitation.method}) 发生并发版本冲突`,
        };
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async updateCalendarInvitationDeliveryResult(
    scope: IsolationScope,
    invitationId: string,
    params: {
      status: CalendarInvitationStatus;
      attendees: Array<{
        attendeeEmail: string;
        deliveryStatus: CalendarInvitationDeliveryStatus;
        deliveryError?: string | null;
        rfcMessageId?: string | null;
      }>;
    },
  ): Promise<CalendarInvitationEntity | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const upd = await client.query(
        `UPDATE calendar_invitations
            SET status = $5,
                updated_at = NOW()
          WHERE tenant_id = $1
            AND legal_entity_id = $2
            AND project_id = $3
            AND invitation_id = $4
          RETURNING *`,
        [scope.tenantId, scope.legalEntityId, scope.projectId, invitationId, params.status],
      );
      if (!upd.rows[0]) {
        await client.query('ROLLBACK');
        return null;
      }

      for (const att of params.attendees) {
        const saved = await client.query(
          `UPDATE calendar_invitation_attendees
              SET delivery_status = $6,
                  delivery_error = $7,
                  rfc_message_id = COALESCE($8, rfc_message_id),
                  updated_at = NOW()
            WHERE invitation_id = $1
              AND tenant_id = $2
              AND legal_entity_id = $3
              AND project_id = $4
              AND LOWER(attendee_email) = LOWER($5)`,
          [
            invitationId,
            scope.tenantId,
            scope.legalEntityId,
            scope.projectId,
            att.attendeeEmail.trim().toLowerCase(),
            att.deliveryStatus,
            att.deliveryError ?? null,
            att.rfcMessageId ?? null,
          ],
        );
        if (saved.rowCount !== 1) throw Error('DELIVERY_UNCONFIRMED');
      }

      const attRes = await client.query(
        `SELECT *
           FROM calendar_invitation_attendees
          WHERE invitation_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND project_id = $4
          ORDER BY attendee_email ASC`,
        [invitationId, scope.tenantId, scope.legalEntityId, scope.projectId],
      );

      await client.query('COMMIT');
      return mapCalendarInvitationRow(
        upd.rows[0] as Record<string, unknown>,
        attRes.rows as Record<string, unknown>[],
      );
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async getCalendarInvitationById(
    scope: IsolationScope,
    invitationId: string,
  ): Promise<CalendarInvitationEntity | null> {
    const res = await this.pool.query(
      `SELECT *
         FROM calendar_invitations
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND invitation_id = $4
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, invitationId],
    );
    if (!res.rows[0]) return null;
    const attRes = await this.pool.query(
      `SELECT *
         FROM calendar_invitation_attendees
        WHERE invitation_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
          AND project_id = $4
        ORDER BY attendee_email ASC`,
      [invitationId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return mapCalendarInvitationRow(
      res.rows[0] as Record<string, unknown>,
      attRes.rows as Record<string, unknown>[],
    );
  }

  async findCalendarInvitationByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<CalendarInvitationEntity | null> {
    const res = await this.pool.query(
      `SELECT *
         FROM calendar_invitations
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND idempotency_key = $4
        ORDER BY updated_at DESC
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, idempotencyKey],
    );
    if (!res.rows[0]) return null;
    const invitationId = String(res.rows[0].invitation_id);
    const attRes = await this.pool.query(
      `SELECT *
         FROM calendar_invitation_attendees
        WHERE invitation_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
          AND project_id = $4
        ORDER BY attendee_email ASC`,
      [invitationId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return mapCalendarInvitationRow(
      res.rows[0] as Record<string, unknown>,
      attRes.rows as Record<string, unknown>[],
    );
  }

  async previewVersions(scope: IsolationScope, organizer: string, uid: string, method: string, digest: string) {
    const result = await this.pool.query(
      `SELECT sequence FROM calendar_invitations
        WHERE tenant_id=$1 AND legal_entity_id=$2 AND project_id=$3
          AND organizer_email=$4 AND ical_uid=$5 AND method=$6 AND preview_digest=$7
        LIMIT 2`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, organizer, uid, method, digest.toLowerCase()],
    );
    return result.rows.map(row => Number(row.sequence));
  }

  async getLatestCalendarInvitationByUidInScope(
    scope: IsolationScope,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null> {
    const res = await this.pool.query(
      `SELECT *
         FROM calendar_invitations
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND ical_uid = $4
          AND status <> 'failed'
        ORDER BY sequence DESC, updated_at DESC
        LIMIT 1`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, icalUid],
    );
    if (!res.rows[0]) return null;
    const invitationId = String(res.rows[0].invitation_id);
    const attRes = await this.pool.query(
      `SELECT *
         FROM calendar_invitation_attendees
        WHERE invitation_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
          AND project_id = $4
        ORDER BY attendee_email ASC`,
      [invitationId, scope.tenantId, scope.legalEntityId, scope.projectId],
    );
    return mapCalendarInvitationRow(
      res.rows[0] as Record<string, unknown>,
      attRes.rows as Record<string, unknown>[],
    );
  }

  async findLatestActiveCalendarInvitationByUidInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    organizerEmail: string,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null> {
    const normalizedOrganizer = organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) return null;
    const res = await this.pool.query(
      `SELECT *
         FROM calendar_invitations
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND LOWER(organizer_email) = LOWER($3)
          AND ical_uid = $4
          AND status IN ('sent', 'partial_failed', 'cancelled')
        ORDER BY sequence DESC, updated_at DESC
        LIMIT 1`,
      [tenantId, legalEntityId, normalizedOrganizer, icalUid],
    );
    if (!res.rows[0]) return null;
    const invitationId = String(res.rows[0].invitation_id);
    const attRes = await this.pool.query(
      `SELECT *
         FROM calendar_invitation_attendees
        WHERE invitation_id = $1
          AND tenant_id = $2
          AND legal_entity_id = $3
        ORDER BY attendee_email ASC`,
      [invitationId, tenantId, legalEntityId],
    );
    return mapCalendarInvitationRow(
      res.rows[0] as Record<string, unknown>,
      attRes.rows as Record<string, unknown>[],
    );
  }

  async applyCalendarInvitationReplyPartstat(
    input: ApplyCalendarInvitationReplyInput,
  ): Promise<ApplyCalendarInvitationReplyResult> {
    const normalizedOrganizer = input.organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) {
      return { updated: false, reason: 'invitation_not_found' };
    }
    const normalizedEmail = input.attendeeEmail.trim().toLowerCase();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const invRes = await client.query(
        `SELECT *
           FROM calendar_invitations
          WHERE tenant_id = $1
            AND legal_entity_id = $2
            AND LOWER(organizer_email) = LOWER($3)
            AND ical_uid = $4
            AND status IN ('sent', 'partial_failed', 'cancelled')
          ORDER BY sequence DESC, updated_at DESC
          LIMIT 1`,
        [input.tenantId, input.legalEntityId, normalizedOrganizer, input.icalUid],
      );
      if (!invRes.rows[0]) {
        await client.query('ROLLBACK');
        return { updated: false, reason: 'invitation_not_found' };
      }

      const invitationId = String(invRes.rows[0].invitation_id);
      const updRes = await client.query(
        `UPDATE calendar_invitation_attendees
            SET partstat = $5,
                reply_sequence = $6,
                reply_comment = $7,
                replied_at = $8::timestamptz,
                reply_message_id = $9,
                updated_at = NOW()
          WHERE invitation_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
            AND LOWER(attendee_email) = LOWER($4)
            AND (
              $6 > reply_sequence
              OR ($6 = reply_sequence AND (replied_at IS NULL OR $8::timestamptz > replied_at))
            )
          RETURNING invitation_id`,
        [
          invitationId,
          input.tenantId,
          input.legalEntityId,
          normalizedEmail,
          input.partstat,
          input.incomingSequence,
          input.replyComment ?? null,
          input.repliedAtIso,
          input.replyMessageId,
        ],
      );

      if (Number(updRes.rowCount ?? 0) !== 1) {
        const checkAtt = await client.query(
          `SELECT reply_sequence
             FROM calendar_invitation_attendees
            WHERE invitation_id = $1
              AND tenant_id = $2
              AND legal_entity_id = $3
              AND LOWER(attendee_email) = LOWER($4)
            LIMIT 1`,
          [invitationId, input.tenantId, input.legalEntityId, normalizedEmail],
        );
        await client.query('ROLLBACK');
        if (!checkAtt.rows[0]) {
          return { updated: false, reason: 'attendee_not_found' };
        }
        return { updated: false, reason: 'stale_sequence' };
      }

      const touchInv = await client.query(
        `UPDATE calendar_invitations
            SET updated_at = NOW()
          WHERE invitation_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
          RETURNING *`,
        [invitationId, input.tenantId, input.legalEntityId],
      );
      const attRes = await client.query(
        `SELECT *
           FROM calendar_invitation_attendees
          WHERE invitation_id = $1
            AND tenant_id = $2
            AND legal_entity_id = $3
          ORDER BY attendee_email ASC`,
        [invitationId, input.tenantId, input.legalEntityId],
      );

      await client.query('COMMIT');
      return {
        updated: true,
        reason: 'updated',
        invitation: mapCalendarInvitationRow(
          (touchInv.rows[0] ?? invRes.rows[0]) as Record<string, unknown>,
          attRes.rows as Record<string, unknown>[],
        ),
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async listCalendarInvitationsByOrganizer(
    scope: IsolationScope,
    organizerEmail: string,
    options?: {
      status?: CalendarInvitationStatus;
      fromIso?: string;
      toIso?: string;
      limit?: number;
      offset?: number;
      latestOnly?: boolean;
    },
  ): Promise<{ items: CalendarInvitationEntity[]; total: number }> {
    const normalizedOrganizer = organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) {
      return { items: [], total: 0 };
    }

    const useLatestOnly = options?.latestOnly !== false && options?.status !== 'failed';
    const hasTimeWindow = Boolean(options?.fromIso && options?.toIso);
    const filterValues: unknown[] = [
      scope.tenantId,
      scope.legalEntityId,
      scope.projectId,
      normalizedOrganizer,
    ];
    const outerWhereParts: string[] = [];

    if (options?.status) {
      filterValues.push(options.status);
      outerWhereParts.push(`status = $${filterValues.length}`);
    }
    if (hasTimeWindow) {
      filterValues.push(options!.fromIso);
      const fromParam = `$${filterValues.length}`;
      filterValues.push(options!.toIso);
      const toParam = `$${filterValues.length}`;
      outerWhereParts.push(`end_iso::timestamptz > ${fromParam}::timestamptz`);
      outerWhereParts.push(`start_iso::timestamptz < ${toParam}::timestamptz`);
    }

    const fromSource = useLatestOnly
      ? `(
           SELECT DISTINCT ON (ical_uid) *
             FROM calendar_invitations
            WHERE tenant_id = $1
              AND legal_entity_id = $2
              AND project_id = $3
              AND LOWER(organizer_email) = LOWER($4)
              AND status <> 'failed'
            ORDER BY ical_uid, sequence DESC, updated_at DESC
         ) latest`
      : 'calendar_invitations';

    const effectiveWhereParts = useLatestOnly
      ? outerWhereParts
      : [
          'tenant_id = $1',
          'legal_entity_id = $2',
          'project_id = $3',
          'LOWER(organizer_email) = LOWER($4)',
          ...outerWhereParts,
        ];
    const outerWhereClause =
      effectiveWhereParts.length > 0 ? `WHERE ${effectiveWhereParts.join(' AND ')}` : '';
    const orderByClause = hasTimeWindow
      ? 'ORDER BY start_iso ASC, updated_at DESC, invitation_id DESC'
      : 'ORDER BY created_at DESC, invitation_id DESC';

    const countRes = await this.pool.query(
      `SELECT COUNT(*)::int AS total
         FROM ${fromSource}
        ${outerWhereClause}`,
      filterValues,
    );
    const total = Number(countRes.rows[0]?.total ?? 0);
    if (total === 0) {
      return { items: [], total: 0 };
    }

    const limit = Math.max(1, Math.min(1000, options?.limit ?? 20));
    const offset = Math.max(0, options?.offset ?? 0);
    const listValues = [...filterValues, limit, offset];
    const limitParam = `$${filterValues.length + 1}`;
    const offsetParam = `$${filterValues.length + 2}`;

    const invRes = await this.pool.query(
      `SELECT *
         FROM ${fromSource}
        ${outerWhereClause}
        ${orderByClause}
        LIMIT ${limitParam}
       OFFSET ${offsetParam}`,
      listValues,
    );
    if (invRes.rows.length === 0) {
      return { items: [], total };
    }

    const invitationIds = invRes.rows.map((r) => String(r.invitation_id));
    const attRes = await this.pool.query(
      `SELECT *
         FROM calendar_invitation_attendees
        WHERE tenant_id = $1
          AND legal_entity_id = $2
          AND project_id = $3
          AND invitation_id = ANY($4::text[])
        ORDER BY attendee_email ASC`,
      [scope.tenantId, scope.legalEntityId, scope.projectId, invitationIds],
    );

    const attendeesByInvId = new Map<string, Record<string, unknown>[]>();
    for (const row of attRes.rows as Record<string, unknown>[]) {
      const invId = String(row.invitation_id);
      const list = attendeesByInvId.get(invId) ?? [];
      list.push(row);
      attendeesByInvId.set(invId, list);
    }

    const items = (invRes.rows as Record<string, unknown>[]).map((row) => {
      const invId = String(row.invitation_id);
      return mapCalendarInvitationRow(row, attendeesByInvId.get(invId) ?? []);
    });
    return { items, total };
  }
}

/* ---- Row Mappers ---- */

function mapPrincipalRow(row: Record<string, unknown>): PrincipalRecord {
  const rawPasswordHash = String(row.password_hash ?? '');
  const isShadowPassword =
    !rawPasswordHash ||
    rawPasswordHash === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
    rawPasswordHash.startsWith('!') ||
    !rawPasswordHash.includes(':');
  const [salt = '', hash = ''] = isShadowPassword ? ['', ''] : rawPasswordHash.split(':');
  const projIds = (row.authorized_project_ids as string[] | undefined) ?? [];
  return {
    userId: String(row.user_id),
    principal_id: String(row.principal_id),
    tenant_id: String(row.tenant_id),
    legal_entity_id: String(row.legal_entity_id),
    project_id: projIds[0] ?? 'default',
    username: String(row.username),
    passwordSalt: salt,
    passwordHash: hash,
    name: String(row.display_name),
    title: String(row.title),
    orgName: String(row.org_name ?? ''),
    avatarText: String(row.avatar_text),
    primaryRole: row.primary_role as PrincipalRecord['primaryRole'],
    roles: (row.roles as string[]) ?? [],
    authorized_project_ids: projIds,
    mailboxId: String(row.mailbox_id),
    mailboxAddress: String(row.mailbox_address),
    corp_email: String(row.corp_email ?? ''),
    emp_no: String(row.emp_no ?? ''),
    oidc_subject: row.oidc_subject ? String(row.oidc_subject) : null,
    status: row.status as 'active' | 'disabled',
  };
}

function mapMailThreadRow(row: Record<string, unknown>): MailThread {
  return {
    id: String(row.thread_id),
    folder: row.folder as MailThread['folder'],
    unread: Boolean(row.unread),
    pending: Boolean(row.pending),
    starred: Boolean(row.starred),
    labels: (row.labels_json as MailThread['labels']) ?? [],
    fromName: String(row.from_name),
    fromEmail: String(row.from_email),
    participants: (row.participants_json as string[]) ?? [],
    timeLabel: String(row.time_label),
    subject: String(row.subject),
    snippet: String(row.snippet),
    verificationLevel: row.verification_level as MailThread['verificationLevel'],
    verifyLabel: String(row.verify_label),
    botHandling: Boolean(row.bot_handling),
    botId: row.bot_id ? String(row.bot_id) : undefined,
    botName: row.bot_name ? String(row.bot_name) : undefined,
    botQueuedAutoReplies: Number(row.bot_queued_auto_replies ?? 0),
    humanTakenOver: Boolean(row.human_taken_over),
    takenOverBy: row.taken_over_by ? String(row.taken_over_by) : undefined,
    takenOverAt: row.taken_over_at ? String(row.taken_over_at) : undefined,
    botDraftReady: (row.bot_draft_ready_json as MailThread['botDraftReady']) ?? undefined,
    highRiskPause: (row.high_risk_pause_json as MailThread['highRiskPause']) ?? undefined,
    pendingSendAction: (row.pending_send_json as MailThread['pendingSendAction']) ?? undefined,
    noticeType: (row.notice_type as MailThread['noticeType']) ?? 'none',
    noticeText: String(row.notice_text ?? ''),
    messages: (row.messages_json as MailThread['messages']) ?? [],
    securityDetails: row.security_details_json as MailThread['securityDetails'],
    internalForwardMeta:
      (row.internal_forward_meta_json as MailThread['internalForwardMeta']) ?? undefined,
    ...(row.updated_at instanceof Date
      ? { updatedAt: row.updated_at.toISOString() }
      : typeof row.updated_at === 'string' && row.updated_at.trim().length > 0
        ? { updatedAt: row.updated_at }
        : {}),
  };
}

function mapDraftRow(row: Record<string, unknown>): ComposeDraft {
  const { perVendorOverrides, meta } = extractDraftOverridesAndMeta(row.per_vendor_overrides_json);

  return {
    id: String(row.draft_id),
    mode: row.mode as ComposeDraft['mode'],
    threadId: row.thread_id ? String(row.thread_id) : undefined,
    senderMode: row.sender_mode as ComposeDraft['senderMode'],
    botId: row.bot_id ? String(row.bot_id) : undefined,
    ...(meta.ownerBotId ? { ownerBotId: meta.ownerBotId } : {}),
    to: String(row.to_addr ?? ''),
    cc: row.cc_addr ? String(row.cc_addr) : undefined,
    subject: String(row.subject ?? ''),
    body: String(row.body ?? ''),
    ...(meta.bodyHtml ? { bodyHtml: meta.bodyHtml } : {}),
    quotedText: row.quoted_text ? String(row.quoted_text) : undefined,
    attachments: Array.isArray(row.attachments_json)
      ? (row.attachments_json as ComposeDraft['attachments'])
      : [],
    updatedAt:
      row.updated_at instanceof Date
        ? row.updated_at.toISOString()
        : String(row.updated_at ?? new Date().toISOString()),
    botOriginated: Boolean(row.bot_originated),
    approvedByHuman: Boolean(row.approved_by_human),
    ...(meta.highRiskStatus ? { highRiskStatus: meta.highRiskStatus } : {}),
    ...(meta.pauseReason ? { pauseReason: meta.pauseReason } : {}),
    ...(meta.triggeredPhrase ? { triggeredPhrase: meta.triggeredPhrase } : {}),
    perVendorOverrides,
  };
}

function mapCalendarEventRow(row: Record<string, unknown>): WorkCalendarEvent {
  const prev = (row.previous_state_json as Record<string, unknown> | null) ?? null;
  return {
    id: String(row.event_id),
    layer: row.layer as 'work' | 'bot',
    title: String(row.title),
    date:
      row.event_date instanceof Date
        ? row.event_date.toISOString().slice(0, 10)
        : String(row.event_date).slice(0, 10),
    startTime: String(row.start_time),
    endTime: String(row.end_time),
    timezone: String(row.timezone),
    status: row.status as WorkCalendarEvent['status'],
    imip_partstat: row.imip_partstat as WorkCalendarEvent['imip_partstat'],
    confirmed_status: row.confirmed_status as WorkCalendarEvent['confirmed_status'],
    statusLabel: String(row.status_label),
    attendeeEmail: row.attendee_email ? String(row.attendee_email) : undefined,
    attendeeName: row.attendee_name ? String(row.attendee_name) : undefined,
    detail: String(row.detail ?? ''),
    canSendEmail: Boolean(row.can_send_email),
    originalEventId: row.original_event_id ? String(row.original_event_id) : undefined,
    previousStatus: prev?.previousStatus as WorkCalendarEvent['previousStatus'],
    previousStatusLabel: prev?.previousStatusLabel as string | undefined,
    previousImipPartstat: prev?.previousImipPartstat as WorkCalendarEvent['previousImipPartstat'],
    previousConfirmedStatus:
      prev?.previousConfirmedStatus as WorkCalendarEvent['previousConfirmedStatus'],
    lastEmailNotification:
      (row.last_email_notification_json as WorkCalendarEvent['lastEmailNotification']) ?? undefined,
    ownerType: (row.owner_type as 'human' | 'bot' | undefined) ?? (row.layer === 'bot' ? 'bot' : 'human'),
    ownerBotId: row.owner_bot_id ? String(row.owner_bot_id) : undefined,
  };
}

function mapContactIdentifierRow(row: Record<string, unknown>): ContactIdentifier {
  return {
    id: String(row.identifier_id),
    email: String(row.email),
    status: row.status as ContactIdentifier['status'],
    effectiveFrom: String(row.effective_from),
    effectiveUntil: row.effective_until ? String(row.effective_until) : undefined,
    verifiedByReview: Boolean(row.verified_by_review),
    note: row.note ? String(row.note) : undefined,
  };
}

function mapContactRow(
  row: Record<string, unknown>,
  identifiers: ContactIdentifier[],
): ContactRecord {
  const peers = (row.same_name_peer_ids_json as string[]) ?? [];
  return {
    id: String(row.contact_id),
    group: row.group_type as ContactRecord['group'],
    kind: row.kind as ContactRecord['kind'],
    name: String(row.name),
    org: String(row.org),
    roleLabel: row.role_label ? String(row.role_label) : undefined,
    identifiers,
    independentVerificationPhone:
      (row.independent_verify_phone_json as ContactRecord['independentVerificationPhone']) ??
      undefined,
    regularPhones: (row.regular_phones_json as string[]) ?? [],
    verificationLevel: row.verification_level as ContactRecord['verificationLevel'],
    verifyLabel: String(row.verify_label),
    verifyEvidence: (row.verify_evidence_json as string[]) ?? [],
    tags: (row.tags_json as string[]) ?? [],
    note: String(row.note ?? ''),
    sameNamePeerIds: peers.length > 0 ? peers : undefined,
  };
}

function mapBotRow(row: Record<string, unknown>): BotEntity {
  return {
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    stalwartAccountId: String(row.stalwart_account_id ?? row.internal_agent_id),
    fencingEpoch: Number(row.fencing_epoch ?? 1),
    record: {
      id: String(row.bot_id),
      ...(typeof row.external_bot_id === 'string' && row.external_bot_id.trim().length > 0
        ? { externalBotId: row.external_bot_id.trim() }
        : {}),
      name: String(row.name),
      status: row.lifecycle_state as BotEntity['record']['status'],
      internalId: String(row.internal_agent_id),
      org: String(row.org_name ?? ''),
      role: String(row.role_label),
      mailbox: String(row.mailbox_address),
      approver: String(row.approver),
      since: String(row.since_label),
      revokedAt: row.revoked_at ? new Date(String(row.revoked_at)).toISOString() : undefined,
      nationalAicSlot: row.national_aic_json as BotEntity['record']['nationalAicSlot'],
      acpsSandbox: row.acps_sandbox_json as BotEntity['record']['acpsSandbox'],
      e2PublicCard: row.e2_public_card_json as BotEntity['record']['e2PublicCard'],
      allowed: (row.allowed_json as string[]) ?? [],
      forbidden: (row.forbidden_json as string[]) ?? [],
      changes: (row.changes_json as string[]) ?? [],
      handover: (row.handover_json as BotEntity['record']['handover']) ?? undefined,
      businessCard: (row.business_card_json as BotEntity['record']['businessCard']) ?? undefined,
      torchlingBinding:
        (row.binding_meta_json as BotEntity['record']['torchlingBinding']) ?? undefined,
      nationalAicSlots:
        (row.national_aic_slots_json as BotEntity['record']['nationalAicSlots']) ?? undefined,
    },
  };
}

function mapEnterpriseProfileRow(row: Record<string, unknown>): EnterpriseProfile {
  return {
    orgName: String(row.org_name),
    legalEntityName: String(row.legal_entity_name),
    botSubdomain: String(row.bot_subdomain),
    officialWebsite: String(row.official_website),
    independentVerifyPhone: String(row.independent_verify_phone),
    verifyPhoneSource: String(row.verify_phone_source),
    publicStatement: String(row.public_statement),
    defaultBotBoundaryNote: String(row.default_bot_boundary_note),
    publicDirectoryUrl: String(row.public_directory_url),
    selfAssertedDisclaimer: String(row.self_asserted_disclaimer),
    cardDesign: (row.card_design_json as EnterpriseProfile['cardDesign']) ?? undefined,
    updatedAt: row.updated_at ? new Date(String(row.updated_at)).toISOString() : new Date().toISOString(),
  };
}

function mapBotBindingTokenRow(row: Record<string, unknown>): BotBindingTokenRecord {
  return {
    tokenId: String(row.token_id),
    botId: String(row.bot_id),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    tokenSha256: String(row.token_sha256),
    tokenHint: String(row.token_hint),
    fencingEpoch: Number(row.fencing_epoch ?? 1),
    issuedAt: new Date(String(row.issued_at)).toISOString(),
    expiresAt: new Date(String(row.expires_at)).toISOString(),
    revokedAt: row.revoked_at ? new Date(String(row.revoked_at)).toISOString() : undefined,
  };
}

function mapBotGatewayCredentialRow(row: Record<string, unknown>): BotGatewayCredentialRecord {
  return {
    credentialId: String(row.credential_id),
    botId: String(row.bot_id),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    tokenSha256: String(row.token_sha256),
    tokenHint: String(row.token_hint),
    fencingEpoch: Number(row.fencing_epoch ?? 1),
    label: String(row.label ?? 'default'),
    issuedBy: String(row.issued_by ?? ''),
    issuedAt: new Date(String(row.issued_at)).toISOString(),
    expiresAt: row.expires_at ? new Date(String(row.expires_at)).toISOString() : undefined,
    lastUsedAt: row.last_used_at ? new Date(String(row.last_used_at)).toISOString() : undefined,
    revokedAt: row.revoked_at ? new Date(String(row.revoked_at)).toISOString() : undefined,
  };
}

function mapMailTemplateRow(row: Record<string, unknown>): MailTemplate {
  return {
    id: String(row.template_id),
    name: String(row.name),
    category: row.category as MailTemplate['category'],
    subjectTemplate: String(row.subject_template),
    bodyTemplate: String(row.body_template),
    appendBotSignature: Boolean(row.append_bot_signature),
    visualDesign: (row.visual_design_json as MailTemplate['visualDesign']) ?? undefined,
    updatedAt: row.updated_at ? new Date(String(row.updated_at)).toISOString() : new Date().toISOString(),
    updatedBy: String(row.updated_by),
  };
}

function mapBotCertificateRow(row: Record<string, unknown>): BotCertificateStoredRecord {
  return {
    certId: String(row.cert_id),
    botId: String(row.bot_id),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    serialNumber: String(row.serial_number),
    algorithm: 'Ed25519',
    subjectDn: String(row.subject_dn),
    publicKeyPem: String(row.public_key_pem),
    certificatePem: String(row.certificate_pem),
    privateKeyEnc: String(row.private_key_enc),
    sha256Fingerprint: String(row.sha256_fingerprint),
    notBefore: new Date(String(row.not_before)).toISOString(),
    notAfter: new Date(String(row.not_after)).toISOString(),
    status: row.status as 'active' | 'revoked',
    revokedAt: row.revoked_at ? new Date(String(row.revoked_at)).toISOString() : undefined,
  };
}

function mapInboundWebhookEventRow(row: Record<string, unknown>): InboundWebhookEventRecord {
  return {
    svixId: String(row.svix_id),
    provider: String(row.provider ?? 'resend'),
    eventType: String(row.event_type),
    providerEmailId: row.provider_email_id ? String(row.provider_email_id) : undefined,
    rfcMessageId: row.rfc_message_id ? String(row.rfc_message_id) : undefined,
    recipientMailbox: row.recipient_mailbox ? String(row.recipient_mailbox) : undefined,
    matchedThreadId: row.matched_thread_id ? String(row.matched_thread_id) : undefined,
    matchedMessageId: row.matched_message_id ? String(row.matched_message_id) : undefined,
    status: row.status as InboundWebhookEventRecord['status'],
    detail: row.detail ? String(row.detail) : undefined,
    receivedAt: row.received_at
      ? new Date(String(row.received_at)).toISOString()
      : new Date().toISOString(),
  };
}

function mapInternalIdempotencyRow(row: Record<string, unknown>): InternalIdempotencyRecord {
  return {
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    idempotencyKey: String(row.idempotency_key),
    routeKey: String(row.route_key),
    requestHash: String(row.request_hash),
    statusCode: Number(row.status_code),
    responseJson: row.response_json,
    createdAt: row.created_at
      ? new Date(String(row.created_at)).toISOString()
      : new Date().toISOString(),
  };
}

function mapOutboxRow(row: Record<string, unknown>): OutboxActionEntity {
  return {
    action: {
      actionId: String(row.action_id),
      approvalId: String(row.approval_id),
      threadId: row.thread_id ? String(row.thread_id) : undefined,
      recipient: String(row.recipient_email),
      subject: String(row.subject),
      senderDisplay: String(row.sender_display),
      senderMode: row.sender_mode as 'human' | 'bot',
      botId: row.bot_id ? String(row.bot_id) : undefined,
      state: row.state as OutboxActionEntity['action']['state'],
      idempotencyKey: String(row.idempotency_key),
      createdAt: new Date(String(row.created_at)).toISOString(),
      statusDetail: String(row.status_detail),
      requiresNewApprovalOnNotSent: Boolean(row.requires_new_approval),
    },
    approvalId: String(row.approval_id),
    idempotencyKey: String(row.idempotency_key),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    fencingEpoch: Number(row.fencing_epoch),
    rfc822MessageId: String(row.rfc822_message_id),
    stalwartSubmissionId: row.stalwart_submission_id
      ? String(row.stalwart_submission_id)
      : undefined,
    autoRetryCount: 0,
    reconcileFinding: row.reconcile_finding as OutboxActionEntity['reconcileFinding'],
    reconciledBy: row.reconciled_by ? String(row.reconciled_by) : undefined,
    reconciledAt: row.reconciled_at ? new Date(String(row.reconciled_at)).toISOString() : undefined,
  };
}

function mapCalendarInvitationAttendeeRow(
  row: Record<string, unknown>,
): CalendarInvitationAttendeeEntity {
  return {
    invitationId: String(row.invitation_id),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    attendeeEmail: String(row.attendee_email).trim().toLowerCase(),
    attendeeName: String(row.attendee_name ?? ''),
    role: (String(row.role ?? 'REQ-PARTICIPANT') as CalendarInvitationAttendeeRole),
    isExternal: Boolean(row.is_external),
    deliveryStatus: String(row.delivery_status ?? 'pending') as CalendarInvitationDeliveryStatus,
    deliveryError: row.delivery_error ? String(row.delivery_error) : null,
    rfcMessageId: row.rfc_message_id ? String(row.rfc_message_id) : null,
    partstat: String(row.partstat ?? 'NEEDS-ACTION') as CalendarInvitationPartstat,
    replySequence: Number(row.reply_sequence ?? -1),
    replyComment: row.reply_comment ? String(row.reply_comment) : null,
    repliedAt: row.replied_at ? new Date(String(row.replied_at)).toISOString() : null,
    replyMessageId: row.reply_message_id ? String(row.reply_message_id) : null,
    updatedAt: row.updated_at
      ? new Date(String(row.updated_at)).toISOString()
      : new Date().toISOString(),
  };
}

function mapCalendarInvitationRow(
  row: Record<string, unknown>,
  attendeeRows: Record<string, unknown>[],
): CalendarInvitationEntity {
  return {
    invitationId: String(row.invitation_id),
    tenantId: String(row.tenant_id),
    legalEntityId: String(row.legal_entity_id),
    projectId: String(row.project_id),
    principalId: String(row.principal_id),
    organizerEmail: String(row.organizer_email).trim().toLowerCase(),
    organizerName: String(row.organizer_name ?? ''),
    icalUid: String(row.ical_uid),
    sequence: Number(row.sequence ?? 0),
    method: String(row.method) as CalendarInvitationMethod,
    title: String(row.title),
    description: String(row.description ?? ''),
    location: String(row.location ?? ''),
    startIso: String(row.start_iso),
    endIso: String(row.end_iso),
    tzid: String(row.tzid),
    rrule: row.rrule ? String(row.rrule) : null,
    recurrenceId: row.recurrence_id ? String(row.recurrence_id) : null,
    previewDigest: String(row.preview_digest),
    approvalRef: row.approval_ref ? String(row.approval_ref) : null,
    idempotencyKey: row.idempotency_key ? String(row.idempotency_key) : null,
    status: String(row.status) as CalendarInvitationStatus,
    createdAt: row.created_at
      ? new Date(String(row.created_at)).toISOString()
      : new Date().toISOString(),
    updatedAt: row.updated_at
      ? new Date(String(row.updated_at)).toISOString()
      : new Date().toISOString(),
    attendees: attendeeRows.map(mapCalendarInvitationAttendeeRow),
  };
}
