import crypto from 'node:crypto';
import type {
  BotIdentityRecord,
  CalendarEvent,
  CalendarInvitationAttendeeRole,
  CalendarInvitationDeliveryStatus,
  CalendarInvitationMethod,
  CalendarInvitationPartstat,
  CalendarInvitationStatus,
  ComposeDraft,
  ContactRecord,
  EnterpriseProfile,
  MailAttachment,
  MailMessage,
  MailTemplate,
  MailThread,
  PendingSendAction,
  PreSendApprovalFreeze,
  PrivateCalendarAuthState,
  PrivateFreeBusyBlock,
  ReadOnlyDeadline,
  SessionUser,
} from '@torchlink/core-sdk';
import type { SignedOfflineHandoverBundle } from '../handover/handover-package';
import type { BotCertificateStoredRecord } from '../crypto/bot-certificate';

export type PrimaryPrincipalRole = 'operator' | 'manager' | 'ops_admin';

/**
 * Unverifiable password_hash sentinel stored for Host Assertion JIT shadow principals.
 * Does NOT match `salt:scryptHex` format and is explicitly rejected by verifyPrincipalPassword(),
 * making standalone password login mathematically impossible for shadow rows.
 */
export const HOST_ASSERTION_SHADOW_PASSWORD_HASH = '!host_assertion_sso_only!';

/**
 * Constructs a globally unique, tenant-scoped, case-collision-proof username for Host Assertion
 * shadow principals with a deterministic case-sensitive SHA-256 suffix of `principalId`,
 * preventing case-variant `sub` collisions (e.g. `usr_AbC` vs `usr_abc`).
 */
export function buildHostAssertionShadowUsername(tenantId: string, principalId: string): string {
  const normalizedTenant = tenantId.trim();
  const normalizedPrincipal = principalId.trim();
  const digest = crypto
    .createHash('sha256')
    .update(normalizedPrincipal, 'utf8')
    .digest('hex')
    .slice(0, 8);
  return `sso:${normalizedTenant}:${normalizedPrincipal}:${digest}`;
}

export type EnsureHostAssertionShadowPrincipalResult =
  | {
      ok: true;
      principalId: string;
      created: boolean;
    }
  | {
      ok: false;
      status: 401 | 403;
      code: '401_UNAUTHENTICATED' | '403_FORBIDDEN';
      reason:
        | 'tenant_not_found'
        | 'cross_tenant_collision'
        | 'principal_disabled'
        | 'principal_identity_conflict';
      message: string;
    };

export interface PrincipalRecord {
  userId: string;
  principal_id: string;
  tenant_id: string;
  legal_entity_id: string;
  project_id: string;
  username: string;
  passwordSalt: string;
  passwordHash: string;
  name: string;
  title: string;
  orgName: string;
  avatarText: string;
  primaryRole: PrimaryPrincipalRole;
  roles: string[];
  authorized_project_ids: string[];
  mailboxId: string;
  mailboxAddress: string;
  /** Reserved for Stage 2 Torchling OIDC zero-rewrite cutover */
  corp_email: string;
  emp_no: string;
  oidc_subject: string | null;
  status: 'active' | 'disabled';
}

export interface SessionRecord {
  /** Stored hashed (SHA-256) in persistence; raw token returned only once in HttpOnly cookie */
  sessionId: string;
  principalId: string;
  tenantId: string;
  legalEntityId: string;
  csrfToken: string;
  authMode: 'httponly_cookie';
  expiresAt: string;
  revokedAt?: string;
  createdAt: string;
}

export interface BotEntity {
  record: BotIdentityRecord;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  stalwartAccountId: string;
  /** Per-Bot independent fencing_epoch: stopping Bot A never invalidates Bot B or human approvals */
  fencingEpoch: number;
}

export interface FrozenApprovalEntity {
  freeze: PreSendApprovalFreeze;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  principalId: string;
  draftId?: string;
  threadId?: string;
  recipientEmail: string;
  vendorName: string;
  subject: string;
  body: string;
  quotedText?: string;
  attachments: MailAttachment[];
  senderMode: 'human' | 'bot';
  botId?: string;
  status: 'issued' | 'consumed' | 'voided' | 'expired' | 'revoked';
  casVersion: number;
  consumedAt?: string;
  voidedAt?: string;
}

export interface OutboxActionEntity {
  action: PendingSendAction;
  approvalId: string;
  idempotencyKey: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  fencingEpoch: number;
  rfc822MessageId: string;
  stalwartSubmissionId?: string;
  /** Hard invariant: 0 auto-retries */
  autoRetryCount: 0;
  reconcileFinding?: 'confirmed_in_sent' | 'confirmed_not_sent';
  reconciledBy?: string;
  reconciledAt?: string;
}

export interface BotBindingTokenRecord {
  tokenId: string;
  botId: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  /** 64-char SHA-256 hex digest of raw token; NEVER store plaintext token */
  tokenSha256: string;
  /** Masked hint (e.g. tlb_****a9f2); NEVER contains raw token */
  tokenHint: string;
  fencingEpoch: number;
  issuedAt: string;
  expiresAt: string;
  revokedAt?: string;
}

export interface BotGatewayCredentialRecord {
  credentialId: string;
  botId: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  /** 64-char SHA-256 hex digest of raw tlbot_ credential; NEVER store plaintext */
  tokenSha256: string;
  /** Masked hint (e.g. tlbot_****a9f2); NEVER contains raw credential */
  tokenHint: string;
  fencingEpoch: number;
  label: string;
  issuedBy: string;
  issuedAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
  revokedAt?: string;
}

export type IssueBotGatewayCredentialAtomicResult =
  | { ok: true; credential: BotGatewayCredentialRecord; revokedCount: number }
  | { ok: false; reason: 'not_found' | 'bot_not_active'; currentStatus?: string; message: string };

export interface CommitBotApprovalAtomicInput {
  scope: IsolationScope;
  bot: BotEntity;
  outbound?: { idempotencyKey: string; requestHash: string };
  bindingToken: BotBindingTokenRecord;
}

export type CommitBotApprovalAtomicResult =
  | { ok: true; bot: BotEntity }
  | { ok: false; reason: 'not_found' | 'already_processed'; message: string };

export interface BeginBotRevocationAtomicResult {
  bot: BotEntity;
  nextFencingEpoch: number;
  revokedBindingTokenCount: number;
  revokedGatewayCredentialCount: number;
  revokedCertCount: number;
  clearedDelegations: number;
}

export interface AuditEventRecord {
  seqId: number;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  actorPrincipalId: string;
  eventType: string;
  resourceType: string;
  resourceId: string;
  payload: Record<string, unknown>;
  prevHash: string;
  eventHash: string;
  createdAt: string;
}

export interface IsolationScope {
  tenantId: string;
  legalEntityId: string;
  projectId: string;
}

export interface StoredDraftRecord {
  consumeFrozen?: () => Promise<boolean>;
  draft: ComposeDraft;
  principalId?: string;
}

export interface ListBotsFilter {
  externalBotId?: string;
}

export interface InternalIdempotencyRecord {
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  idempotencyKey: string;
  routeKey: string;
  requestHash: string;
  statusCode: number;
  responseJson: unknown;
  createdAt: string;
}

export type InboundWebhookStatus = 'processing' | 'ingested' | 'ignored' | 'failed';

export interface InboundWebhookEventRecord {
  svixId: string;
  provider: string;
  eventType: string;
  providerEmailId?: string;
  rfcMessageId?: string;
  recipientMailbox?: string;
  matchedThreadId?: string;
  matchedMessageId?: string;
  status: InboundWebhookStatus;
  detail?: string;
  receivedAt: string;
}

export interface ClaimInboundWebhookInput {
  svixId: string;
  provider: string;
  eventType: string;
  providerEmailId?: string;
}

export type ClaimInboundWebhookResult =
  | { state: 'claimed' }
  | { state: 'duplicate'; existing: InboundWebhookEventRecord };

export interface FinalizeInboundWebhookInput {
  svixId: string;
  status: Exclude<InboundWebhookStatus, 'processing'>;
  rfcMessageId?: string;
  recipientMailbox?: string;
  matchedThreadId?: string;
  matchedMessageId?: string;
  detail?: string;
}

export interface ResolvedInboundRecipient {
  kind: 'human' | 'bot';
  scope: IsolationScope;
  recipientMailbox: string;
  mailboxId: string;
  principalId?: string;
  bot?: BotEntity;
  botDisabledOrRevoked?: boolean;
  recipientEpoch?: string;
}

export interface IngestInboundEmailInput {
  scope: IsolationScope;
  recipientKind: 'human' | 'bot';
  recipientMailbox: string;
  mailboxId: string;
  bot?: BotEntity;
  botDisabledOrRevoked?: boolean;
  provider: string;
  providerEmailId: string;
  svixId: string;
  rfcMessageId?: string;
  referencedMessageIds: string[];
  fromName: string;
  fromEmail: string;
  to: string[];
  cc: string[];
  subject: string;
  bodyText: string;
  snippet: string;
  sentAtIso: string;
  attachments: MailAttachment[];
  authSummary?: {
    spf: 'pass' | 'fail' | 'none';
    dkim: 'pass' | 'fail' | 'none';
    dmarc: 'pass' | 'fail' | 'none';
    summary: string;
    e1Eligible: boolean;
  };
}

export interface IngestInboundEmailResult {
  committedBotId?: string;
  thread: MailThread;
  message: MailMessage;
  mergedIntoExistingThread: boolean;
  matchStrategy: 'rfc_message_id' | 'subject_sender' | 'new_thread';
}

export interface ConsumeApprovalCasInput {
  scope: IsolationScope;
  actorPrincipalId: string;
  actionId: string;
  approvalId: string;
  expectedBindingDigest: string;
  expectedFencingEpoch: number;
  nowIso: string;
}

export type ConsumeApprovalCasResult =
  | { ok: true; approval: FrozenApprovalEntity }
  | {
      ok: false;
      reason:
        | 'not_found'
        | 'scope_mismatch'
        | 'voided'
        | 'already_consumed'
        | 'digest_mismatch'
        | 'expired'
        | 'epoch_stale';
      message: string;
    };

export interface CalendarInvitationAttendeeEntity {
  invitationId: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  attendeeEmail: string;
  attendeeName: string;
  role: CalendarInvitationAttendeeRole;
  isExternal: boolean;
  deliveryStatus: CalendarInvitationDeliveryStatus;
  deliveryError?: string | null;
  rfcMessageId?: string | null;
  partstat: CalendarInvitationPartstat;
  replySequence: number;
  replyComment?: string | null;
  repliedAt?: string | null;
  replyMessageId?: string | null;
  updatedAt: string;
}

export interface CalendarInvitationEntity {
  invitationId: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  principalId: string;
  organizerEmail: string;
  organizerName: string;
  icalUid: string;
  sequence: number;
  method: CalendarInvitationMethod;
  title: string;
  description: string;
  location: string;
  startIso: string;
  endIso: string;
  tzid: string;
  rrule?: string | null;
  recurrenceId?: string | null;
  previewDigest: string;
  approvalRef?: string | null;
  idempotencyKey?: string | null;
  status: CalendarInvitationStatus;
  createdAt: string;
  updatedAt: string;
  attendees: CalendarInvitationAttendeeEntity[];
}

export type CreateCalendarInvitationResult =
  | { ok: true; invitation: CalendarInvitationEntity }
  | {
      ok: false;
      reason: 'sequence_conflict' | 'duplicate_version';
      latestSequence?: number;
      message: string;
    };

export interface ApplyCalendarInvitationReplyInput {
  tenantId: string;
  legalEntityId: string;
  organizerEmail: string;
  icalUid: string;
  attendeeEmail: string;
  partstat: CalendarInvitationPartstat;
  incomingSequence: number;
  replyComment?: string | null;
  repliedAtIso: string;
  replyMessageId: string;
}

export interface ApplyCalendarInvitationReplyResult {
  updated: boolean;
  reason: 'updated' | 'invitation_not_found' | 'attendee_not_found' | 'stale_sequence';
  invitation?: CalendarInvitationEntity;
}

/**
 * Storage contract implemented by both PgBffStore (PostgreSQL 16)
 * and InMemoryTransactionalStore (deterministic local E2E testing).
 * Every control-plane query enforces triple isolation: (tenantId, legalEntityId, projectId).
 */
export interface BffStore {
  readonly backend: 'memory' | 'postgres';

  ping(): Promise<boolean>;

  // Auth & Principals
  findPrincipalByUsername(username: string): Promise<PrincipalRecord | null>;
  findPrincipalById(principalId: string): Promise<PrincipalRecord | null>;
  /**
   * V2.11: Strictly tenant- & legal-entity-isolated principal lookup by `principal_id`, `user_id`,
   * or `oidc_subject` for Host Assertion mailbox binding fallback (zero cross-tenant leakage).
   */
  findPrincipalBySubjectInScope(
    tenantId: string,
    legalEntityId: string,
    subject: string,
  ): Promise<PrincipalRecord | null>;
  /**
   * V2.21 P0-1: Resolves a real active `principal_id` row in `principals` within `(tenantId, legalEntityId)`
   * so Bot-created `compose_drafts` satisfy PG16 FK `principal_id REFERENCES principals(principal_id)`
   * without writing synthetic `bot:*` values.
   */
  findActiveDraftOwnerPrincipalId(
    tenantId: string,
    legalEntityId: string,
    preferredPrincipalId?: string,
  ): Promise<string | null>;
  /**
   * V2.13: Strictly same-(tenant_id, legal_entity_id) active internal sender lookup by normalized email.
   * Checks active `principals` (`status = 'active'`) and active `bot_identities` (`lifecycle_state = 'active'`).
   * NEVER matches across tenants, across legal entities, or disabled/revoked identities.
   */
  findActiveInternalSenderByEmailInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    email: string,
  ): Promise<
    | { kind: 'principal'; principal: PrincipalRecord }
    | { kind: 'bot'; bot: BotEntity }
    | null
  >;
  /**
   * V2.13 P0-1: Server-side unforgeable same-(tenant_id, legal_entity_id) outbound provenance check.
   * Verifies that an accepted outbound message with the exact normalized RFC 5322 Message-ID,
   * sender mailbox, and target recipient was genuinely submitted through BFF within the same
   * `(tenant_id, legal_entity_id)`. Strictly fail-closed across tenants/legal entities.
   */
  hasVerifiedInternalOutboundProvenance(
    scope: { tenantId: string; legalEntityId: string },
    params: { messageId: string; senderEmail: string; recipientEmail: string },
  ): Promise<boolean>;
  /**
   * V2.12: Safely ensures a verified Host Assertion principal exists in `principals` so all
   * `REFERENCES principals(principal_id)` FKs succeed without PG 23503 or 23505 errors.
   * Security invariants (fail-closed):
   * - Never auto-creates unregistered `(tenant_id, legal_entity_id)` rows.
   * - Never overwrites or reuses a cross-tenant `principal_id` / `user_id` / `oidc_subject` collision.
   * - Never resurrects a disabled (`status !== 'active'`) principal.
   * - Stores unverifiable `HOST_ASSERTION_SHADOW_PASSWORD_HASH` sentinel so password login is impossible.
   * - Never mutates standalone principal credentials, username, roles, or status.
   */
  ensureHostAssertionShadowPrincipal(
    principal: PrincipalRecord,
  ): Promise<EnsureHostAssertionShadowPrincipalResult>;
  verifyPrincipalPassword(principal: PrincipalRecord, password: string): boolean;
  createSession(principal: PrincipalRecord): Promise<SessionRecord>;
  getSession(rawSessionId: string): Promise<SessionRecord | null>;
  revokeSession(rawSessionId: string): Promise<void>;
  toSessionUser(principal: PrincipalRecord): Promise<SessionUser>;

  // Per-Bot & Human Fencing Epochs
  getHumanFencingEpoch(scope: IsolationScope): Promise<number>;
  getBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number | null>;
  incrementBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number>;
  getSessionDisplayEpoch(scope: IsolationScope): Promise<number>;

  // Mail Threads & Drafts (triple-isolated)
  listMailThreads(scope: IsolationScope): Promise<MailThread[]>;
  getMailThread(scope: IsolationScope, threadId: string): Promise<MailThread | null>;
  saveMailThread(scope: IsolationScope, thread: MailThread): Promise<MailThread>;
  hasInboundMessageId(scope: IsolationScope, rfc822MessageId: string): Promise<boolean>;
  markInboundMessageSynced(scope: IsolationScope, rfc822MessageId: string): Promise<void>;

  listDrafts(scope: IsolationScope): Promise<ComposeDraft[]>;
  listDraftRecords(scope: IsolationScope): Promise<StoredDraftRecord[]>;
  getDraftRecord(scope: IsolationScope, draftId: string): Promise<StoredDraftRecord | null>;
  saveDraft(scope: IsolationScope, draft: ComposeDraft, principalId?: string): Promise<ComposeDraft>;
  deleteDraft(scope: IsolationScope, draftId: string): Promise<void>;

  // Approvals & Outbox (1:1 + CAS + Idempotency + triple-isolated)
  saveFrozenApproval(approval: FrozenApprovalEntity): Promise<void>;
  getFrozenApprovalByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<FrozenApprovalEntity | null>;
  consumeApprovalCas(input: ConsumeApprovalCasInput): Promise<ConsumeApprovalCasResult>;
  voidFrozenApproval(scope: IsolationScope, actionId: string): Promise<void>;

  findOutboxByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<OutboxActionEntity | null>;
  findOutboxByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<OutboxActionEntity | null>;
  saveOutboxAction(entry: OutboxActionEntity): Promise<void>;

  // Calendar & Private Free/Busy Cache (triple-isolated)
  getCalendarWeekBounds(): { weekStart: string; weekEnd: string };
  listWorkCalendarEvents(scope: IsolationScope): Promise<CalendarEvent[]>;
  saveWorkCalendarEvents(scope: IsolationScope, events: CalendarEvent[]): Promise<void>;
  getReadOnlyDeadlines(scope: IsolationScope): Promise<ReadOnlyDeadline[]>;
  getPrivateCalendarAuth(principalId: string): Promise<PrivateCalendarAuthState>;
  setPrivateCalendarAuth(
    principalId: string,
    state: PrivateCalendarAuthState,
    scope?: IsolationScope,
  ): Promise<void>;
  getPrivateFreeBusyCache(principalId: string): Promise<PrivateFreeBusyBlock[]>;
  setPrivateFreeBusyCache(principalId: string, blocks: PrivateFreeBusyBlock[]): Promise<void>;
  clearPrivateFreeBusyCache(principalId: string): Promise<void>;

  // Contacts (triple-isolated)
  listContacts(scope: IsolationScope): Promise<ContactRecord[]>;
  getContact(scope: IsolationScope, contactId: string): Promise<ContactRecord | null>;
  saveContact(scope: IsolationScope, contact: ContactRecord): Promise<ContactRecord>;

  // Bots & Handover Packages (triple-isolated)
  listBots(scope: IsolationScope, filter?: ListBotsFilter): Promise<BotEntity[]>;
  listBotsByLegalEntity(tenantId: string, legalEntityId: string): Promise<BotEntity[]>;
  getBot(scope: IsolationScope, botId: string): Promise<BotEntity | null>;
  getBotByIdOrExternalId(scope: IsolationScope, idOrExternalId: string): Promise<BotEntity | null>;
  getBotByIdGlobal(botId: string): Promise<BotEntity | null>;
  findBotByMailboxOrAccountGlobal(
    mailboxAddress: string,
    stalwartAccountId?: string,
  ): Promise<BotEntity | null>;
  saveBot(bot: BotEntity): Promise<BotEntity>;
  saveHandoverBundle(
    scope: IsolationScope,
    bundle: SignedOfflineHandoverBundle,
  ): Promise<void>;
  getHandoverBundle(
    scope: IsolationScope,
    packageId: string,
  ): Promise<SignedOfflineHandoverBundle | null>;

  // V2.1: Enterprise Profile & Public Directory Lookup
  getEnterpriseProfile(tenantId: string, legalEntityId: string): Promise<EnterpriseProfile>;
  saveEnterpriseProfile(
    tenantId: string,
    legalEntityId: string,
    profile: EnterpriseProfile,
  ): Promise<EnterpriseProfile>;
  findEnterpriseProfileBySubdomain(botSubdomain: string): Promise<{
    tenantId: string;
    legalEntityId: string;
    profile: EnterpriseProfile;
  } | null>;

  // V2.1: One-Time Bot Binding Tokens (SHA-256 digest only) & Atomic Approval CAS
  commitBotApprovalAtomic(
    input: CommitBotApprovalAtomicInput,
  ): Promise<CommitBotApprovalAtomicResult>;
  saveBotBindingToken(token: BotBindingTokenRecord): Promise<void>;
  listBotBindingTokens(scope: IsolationScope, botId: string): Promise<BotBindingTokenRecord[]>;
  revokeBotBindingTokens(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number>;

  // V2.9: Per-Bot Least-Privilege MCP/Gateway Credentials (SHA-256 digest only)
  issueBotGatewayCredentialAtomic(
    credential: BotGatewayCredentialRecord,
    options?: { revokeExisting?: boolean; revokedAtIso?: string },
  ): Promise<IssueBotGatewayCredentialAtomicResult>;
  findBotGatewayCredentialBySha256(
    tokenSha256: string,
  ): Promise<BotGatewayCredentialRecord | null>;
  listBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotGatewayCredentialRecord[]>;
  revokeBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number>;
  touchBotGatewayCredentialLastUsed(credentialId: string, usedAtIso: string): Promise<void>;

  // V2.1: Mail Templates (triple-isolated)
  listMailTemplates(scope: IsolationScope): Promise<MailTemplate[]>;
  getMailTemplate(scope: IsolationScope, templateId: string): Promise<MailTemplate | null>;
  saveMailTemplate(scope: IsolationScope, template: MailTemplate): Promise<MailTemplate>;
  deleteMailTemplate(scope: IsolationScope, templateId: string): Promise<boolean>;

  // V2.2: Standard X.509 / SSL Bot Certificates (privateKeyEnc strictly internal)
  saveBotCertificate(cert: BotCertificateStoredRecord): Promise<BotCertificateStoredRecord>;
  getActiveBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null>;
  getLatestBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null>;
  revokeBotCertificates(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number>;
  /**
   * P1-1: Atomically transitions bot lifecycle_state -> 'revoking', increments fencing_epoch,
   * revokes bot_binding_tokens & bot_certificates, and clears calendar_delegations inside ONE
   * transaction BEFORE calling external kernel revocation (eliminates concurrent issue/delegate race).
   */
  beginBotRevocationAtomic(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<BeginBotRevocationAtomicResult | null>;

  // V2.2: Human-Leading-Multi-Bot Calendar Delegations
  getCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }>;
  setCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
    delegateBotId: string | null,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }>;
  clearCalendarDelegationsForBot(scope: IsolationScope, botId: string): Promise<number>;

  // V2.3: Inbound Webhook Idempotency, Recipient Routing & Thread-Merging Ingestion
  claimInboundWebhookEvent(input: ClaimInboundWebhookInput): Promise<ClaimInboundWebhookResult>;
  finalizeInboundWebhookEvent(input: FinalizeInboundWebhookInput): Promise<void>;
  resolveInboundRecipients(candidateEmails: string[]): Promise<ResolvedInboundRecipient[]>;
  ingestInboundEmail(input: IngestInboundEmailInput): Promise<IngestInboundEmailResult>;
  /**
   * V2.24: Strictly triple-scoped batch lookup resolving Resend Receiving `provider_email_id`
   * for historical `msg_in_*` messages whose `attachments_json` predates `resendEmailId`.
   * Zero SQL migrations: queries existing `mail_messages`, `inbound_webhook_events`, and `audit_event_chain`.
   */
  findResendInboundEmailIdsByMessages(
    scope: IsolationScope,
    candidates: ReadonlyArray<{ messageId: string; threadId?: string }>,
  ): Promise<Map<string, string>>;
  /**
   * V2.24: Best-effort triple-scoped backfill of verified attachment metadata
   * (`sizeBytes`, `sizeLabel`, real content `sha256`, `sha256Verified`, `source`, `resendEmailId`)
   * inside existing JSONB columns (`mail_threads.messages_json` & `mail_messages.attachments_json`).
   */
  backfillAttachmentMetadata(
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
  ): Promise<boolean>;

  // V2.5 + V2.15: Organization Lifecycle & Atomic Idempotency Keys (triple-isolated, zero DB migration)
  getInternalIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<InternalIdempotencyRecord | null>;
  saveInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt'>,
  ): Promise<{ inserted: boolean; record: InternalIdempotencyRecord }>;
  /**
   * V2.15 Atomic reservation: inserts placeholder (status_code = 0) via ON CONFLICT DO NOTHING.
   * Returns `{ claimed: true }` only for the single winning concurrent caller; losers get `{ claimed: false, existing }`.
   */
  claimInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt' | 'statusCode' | 'responseJson'>,
  ): Promise<{ claimed: true } | { claimed: false; existing: InternalIdempotencyRecord }>;
  completeInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    statusCode: number;
    responseJson: unknown;
  }): Promise<void>;
  releaseInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
  }): Promise<void>;
  /**
   * V2.15 P1-2: Atomically takes over a stale in-progress placeholder (`status_code = 0` whose
   * `created_at` has exceeded `staleAfterMs`) without any SQL migration.
   * Returns `true` only for the single winning concurrent caller.
   */
  takeoverStaleInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    staleAfterMs: number;
    nowMs?: number;
  }): Promise<boolean>;

  // V2.16: Batch RFC 5545/6047 Calendar Invitations & Monotonic PARTSTAT RSVP
  createCalendarInvitationTransactional(
    invitation: CalendarInvitationEntity,
  ): Promise<CreateCalendarInvitationResult>;
  updateCalendarInvitationDeliveryResult(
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
  ): Promise<CalendarInvitationEntity | null>;
  getCalendarInvitationById(
    scope: IsolationScope,
    invitationId: string,
  ): Promise<CalendarInvitationEntity | null>;
  findCalendarInvitationByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<CalendarInvitationEntity | null>;
  getLatestCalendarInvitationByUidInScope(
    scope: IsolationScope,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null>;
  findLatestActiveCalendarInvitationByUidInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    organizerEmail: string,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null>;
  applyCalendarInvitationReplyPartstat(
    input: ApplyCalendarInvitationReplyInput,
  ): Promise<ApplyCalendarInvitationReplyResult>;
  listCalendarInvitationsByOrganizer(
    scope: IsolationScope,
    organizerEmail: string,
    options?: {
      status?: CalendarInvitationStatus;
      fromIso?: string;
      toIso?: string;
      limit?: number;
      offset?: number;
      /** V2.22 P1-1: Default true (except when status === 'failed'): deduplicate by ical_uid (max sequence) BEFORE applying outer time-window/status filters */
      latestOnly?: boolean;
    },
  ): Promise<{ items: CalendarInvitationEntity[]; total: number }>;

  // Hash-chained Audit Log (triple-isolated)
  appendAuditEvent(input: {
    scope: IsolationScope;
    actorPrincipalId: string;
    eventType: string;
    resourceType: string;
    resourceId: string;
    payload: Record<string, unknown>;
  }): Promise<AuditEventRecord>;
  listAuditEvents(scope: IsolationScope): Promise<AuditEventRecord[]>;
}
