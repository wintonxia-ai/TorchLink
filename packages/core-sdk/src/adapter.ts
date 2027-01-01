import type {
  ApproveBotResult,
  BindNationalAicRequest,
  BotCertificateHandshakeResult,
  BotCertificatePublicInfo,
  BotIdentityRecord,
  BotPublicCardPreview,
  CalendarDelegation,
  CalendarEvent,
  CalendarInvitationConfirmRequest,
  CalendarInvitationPreviewRequest,
  CalendarInvitationPreviewResponse,
  CalendarInvitationRecord,
  CalendarProposalRequest,
  CalendarProposalResult,
  CalendarRangeData,
  ComposeDraft,
  ContactGroup,
  ContactIdentifier,
  ContactRecord,
  ControlPlaneHealth,
  CreateBotApplicationInput,
  EnterpriseProfile,
  ExternalAvailabilityPreview,
  GenerateBusinessCardsRequest,
  GenerateBusinessCardsResponse,
  GenerateMailTemplateRequest,
  GenerateMailTemplateResponse,
  HandoverRecord,
  InternalForwardToBotRequest,
  InternalForwardToBotResult,
  IssueBotGatewayTokenResult,
  MailboxSyncHealth,
  MailFolderId,
  MailMessageRef,
  MailTemplate,
  MailThread,
  ManualReconcileRequest,
  ManualReconcileResult,
  MockScenarioId,
  MockScenarioMeta,
  PreSendCheckRequest,
  PreSendCheckResult,
  PrivateCalendarAuthState,
  PublicEnterpriseCard,
  RevocationChannelItem,
  SendMailActionPayload,
  SendMailActionResult,
  SessionUser,
  StopAndHandoverRequest,
  UpdateBotBusinessCardInput,
  UpdateEnterpriseProfileInput,
  UpsertMailTemplateInput,
} from './types';

export interface ListMailThreadsQuery {
  folder?: MailFolderId;
  search?: string;
  contactEmail?: string;
  confirmedEmailsOnly?: string[];
}

export interface UpdateMailThreadPatch {
  unread?: boolean;
  starred?: boolean;
  folder?: 'inbox' | 'archived';
  addLabel?: { id: string; name: string; color: string };
}

export interface CreateBotRequest {
  name: string;
  role: string;
  mailbox: string;
  allowed?: string[];
  externalBotId?: string;
}

export interface ListBotsQuery {
  externalBotId?: string;
}

export interface ExternalPreviewQuery {
  contactId?: string;
  inviteeEmail?: string;
  weekStart?: string;
}

export interface InboundWebhookState {
  etag: string;
  masked: string | null;
  enabled: boolean;
  lastStatus: number | null;
  lastErrorCategory: string | null;
}

/**
 * 11 项标准 DataAdapter / BFF REST 契约
 * mock-adapter 与 http-adapter 100% 同签名实现；严禁包含任何测试/故障注入参数
 */
export interface DataAdapter {
  readonly mode: 'mock' | 'http';

  // 1. GET /api/v1/session/me
  getSessionMe(): Promise<SessionUser>;

  // 2. GET /api/v1/health/control-plane
  getControlPlaneHealth(signal?: AbortSignal): Promise<ControlPlaneHealth>;

  // 3. GET /api/v1/mailboxes/{id}/sync-health
  getMailboxSyncHealth(mailboxId: string): Promise<MailboxSyncHealth>;

  // 4. GET/PATCH /api/v1/mail/threads + GET /api/v1/mail/threads/{id} + drafts
  listMailThreads(
    query?: ListMailThreadsQuery,
    options?: { signal?: AbortSignal },
  ): Promise<MailThread[]>;
  getMailThread(threadId: string, options?: { signal?: AbortSignal }): Promise<MailThread | null>;
  updateMailThreads(threadIds: string[], patch: UpdateMailThreadPatch): Promise<MailThread[]>;
  listDrafts(options?: { signal?: AbortSignal }): Promise<ComposeDraft[]>;
  saveDraft(draft: Omit<ComposeDraft, 'updatedAt'>): Promise<ComposeDraft>;
  deleteDraft(draftId: string): Promise<void>;

  // 5. POST /api/v1/mail/threads/{id}/takeover
  takeoverMailThread(threadId: string, reason?: string): Promise<MailThread>;

  // 6. POST /api/v1/mail/actions/pre-send-check & POST /api/v1/mail/actions/{action_id}/send
  preSendCheck(
    request: PreSendCheckRequest,
    options?: { signal?: AbortSignal },
  ): Promise<PreSendCheckResult>;
  sendMailAction(actionId: string, payload: SendMailActionPayload): Promise<SendMailActionResult>;

  // 7. POST /api/v1/mail/actions/{id}/manual-reconcile
  manualReconcileMailAction(
    actionId: string,
    request: ManualReconcileRequest,
  ): Promise<ManualReconcileResult>;

  // 8. GET /api/v1/calendar/week + private auth toggle
  getCalendarWeek(weekStart?: string): Promise<CalendarRangeData>;
  setPrivateCalendarAuth(state: PrivateCalendarAuthState): Promise<CalendarRangeData>;

  // 9. POST /api/v1/calendar/proposals/validate-and-send & GET /api/v1/calendar/external-preview?contact_id=
  validateAndSendCalendarProposal(
    request: CalendarProposalRequest,
  ): Promise<CalendarProposalResult>;
  getExternalAvailabilityPreview(query: ExternalPreviewQuery): Promise<ExternalAvailabilityPreview>;

  // 10. GET/POST /api/v1/contacts & identifiers
  listContacts(query?: { group?: ContactGroup; search?: string }): Promise<ContactRecord[]>;
  addContactIdentifier(
    contactId: string,
    payload: { email: string; effectiveFrom: string; note?: string },
  ): Promise<ContactRecord>;
  reviewContactIdentifier(
    contactId: string,
    identifierId: string,
    decision: 'approve_primary' | 'unlink',
  ): Promise<ContactRecord>;

  // 11. GET/POST /api/v1/bots / public-card-preview / stop-and-handover / revocations
  listBots(query?: ListBotsQuery, options?: { signal?: AbortSignal }): Promise<BotIdentityRecord[]>;
  listBotIdentities(query?: ListBotsQuery): Promise<BotIdentityRecord[]>;
  createBot(request: CreateBotRequest): Promise<BotIdentityRecord>;
  approveBot(botId: string): Promise<BotIdentityRecord>;
  bindNationalAic(botId: string, request: BindNationalAicRequest): Promise<BotIdentityRecord>;
  updateAcpsSandbox(botId: string, identifier: string): Promise<BotIdentityRecord>;
  getBotPublicCardPreview(botId: string): Promise<BotPublicCardPreview>;
  stopAndHandoverBot(botId: string, request: StopAndHandoverRequest): Promise<HandoverRecord>;
  acceptHandover(botId: string): Promise<HandoverRecord>;
  getBotRevocations(botId: string): Promise<RevocationChannelItem[]>;

  // 12. V2.1: Enterprise Profile & Public Enterprise Self-Asserted Card
  getEnterpriseProfile(): Promise<EnterpriseProfile>;
  updateEnterpriseProfile(input: UpdateEnterpriseProfileInput): Promise<EnterpriseProfile>;
  getPublicEnterpriseCardPreview(): Promise<PublicEnterpriseCard>;

  // 13. V2.1: Bot Online Application, Provisioning Approval & Business Card
  applyBotIdentity(input: CreateBotApplicationInput): Promise<BotIdentityRecord>;
  approveBotIdentity(botId: string): Promise<ApproveBotResult>;
  updateBotBusinessCard(
    botId: string,
    input: UpdateBotBusinessCardInput,
  ): Promise<BotIdentityRecord>;

  // 14. V2.1: Mail Templates CRUD
  listMailTemplates(): Promise<MailTemplate[]>;
  saveMailTemplate(input: UpsertMailTemplateInput): Promise<MailTemplate>;
  deleteMailTemplate(templateId: string): Promise<void>;

  // 15. V2.2: AI Dual-Engine Visual Studio
  generateMailTemplateWithAi(
    input: GenerateMailTemplateRequest,
  ): Promise<GenerateMailTemplateResponse>;
  generateBusinessCardsWithAi(
    input: GenerateBusinessCardsRequest,
  ): Promise<GenerateBusinessCardsResponse>;

  // 16. V2.2: Standard X.509 / SSL Bot Certificate & Cryptographic Handshake
  issueBotCertificate(botId: string): Promise<BotCertificatePublicInfo>;
  handshakeBotCertificate(
    botId: string,
    challenge: string,
  ): Promise<BotCertificateHandshakeResult>;

  // 17. V2.2: Internal Bot Forward (isolated new internal thread, max 3 hops)
  internalForwardToBot(
    input: InternalForwardToBotRequest,
  ): Promise<InternalForwardToBotResult>;

  // 18. V2.2: Human-Leading-Multi-Bot Calendar Delegation
  getCalendarDelegate(): Promise<CalendarDelegation>;
  setCalendarDelegate(delegateBotId: string | null): Promise<CalendarDelegation>;

  // 19. V2.9: Per-Bot Least-Privilege MCP Gateway Credential Issue/Rotate (manager-only)
  issueBotGatewayToken(
    botId: string,
    options?: { label?: string; expiresInDays?: number },
  ): Promise<IssueBotGatewayTokenResult>;

  inboundWebhook?(
    botId: string,
    method: 'GET' | 'PUT' | 'POST' | 'PATCH' | 'DELETE',
    signal: AbortSignal,
    etag?: string,
    url?: string,
  ): Promise<InboundWebhookState>;

  // 20. V2.15: Lightweight Single-Message Reference & Attachment Content URL Helper
  getMailMessageRef?(
    threadId: string,
    messageId: string,
    options?: { ifNoneMatch?: string; signal?: AbortSignal },
  ): Promise<
    | { notModified: true; etag?: string }
    | { notModified: false; messageRef: MailMessageRef; etag?: string }
    | null
  >;
  getMailAttachmentContentUrl?(
    threadId: string,
    messageId: string,
    attachmentId: string,
  ): string;
  fetchAttachmentContentStream?(
    threadId: string,
    messageId: string,
    attachmentId: string,
    options?: { signal?: AbortSignal; headers?: Record<string, string> },
  ): Promise<{
    stream: ReadableStream<Uint8Array> | null;
    contentType: string;
    contentDisposition: string | null;
    sha256: string | null;
    status: number;
  }>;

  // 21. V2.16: Batch RFC 5545/6047 ICS Calendar Invitations & RSVP Tracking
  previewCalendarInvitation?(
    request: CalendarInvitationPreviewRequest,
  ): Promise<CalendarInvitationPreviewResponse>;
  confirmCalendarInvitation?(
    request: CalendarInvitationConfirmRequest,
    options: { idempotencyKey: string },
  ): Promise<CalendarInvitationRecord>;
  getCalendarInvitation?(
    invitationId: string,
    options?: { syncReplies?: boolean; signal?: AbortSignal },
  ): Promise<CalendarInvitationRecord | null>;
}

/** 仅在 dataMode === 'mock' 可用的演练场景与故障演练控制接口（生产包编译期剔除） */
export interface MockScenarioController {
  getAvailableScenarios(): MockScenarioMeta[];
  getCurrentScenario(): MockScenarioId;
  setScenario(scenarioId: MockScenarioId): void;
  setControlPlaneOffline(offline: boolean): void;
  setSimulateNextSendUnknown(enabled: boolean): void;
  getSimulateNextSendUnknown(): boolean;
  setSimulateE2Unreachable(enabled: boolean): void;
  getSimulateE2Unreachable(): boolean;
}

export function isMockScenarioController(
  adapter: DataAdapter,
): adapter is DataAdapter & MockScenarioController {
  return adapter.mode === 'mock' && 'setScenario' in adapter;
}

export type TorchLinkDataAdapter = DataAdapter;

export type { CalendarEvent, ContactIdentifier };
