import { z } from 'zod';
import {
  ApproveBotResultSchema,
  BindNationalAicRequestSchema,
  BotCertificateHandshakeResultSchema,
  BotCertificatePublicInfoSchema,
  BotIdentityRecordSchema,
  BotPublicCardPreviewSchema,
  CalendarDelegationSchema,
  CalendarInvitationConfirmRequestSchema,
  CalendarInvitationPreviewRequestSchema,
  CalendarInvitationPreviewResponseSchema,
  CalendarInvitationRecordSchema,
  CalendarProposalResultSchema,
  CalendarRangeDataSchema,
  ComposeDraftSchema,
  ContactRecordSchema,
  ControlPlaneHealthSchema,
  CreateBotApplicationInputSchema,
  EnterpriseProfileSchema,
  ExternalAvailabilityPreviewSchema,
  GenerateBusinessCardsRequestSchema,
  GenerateBusinessCardsResponseSchema,
  GenerateMailTemplateRequestSchema,
  GenerateMailTemplateResponseSchema,
  GATEWAY_FORBIDDEN_FALLBACK_MESSAGE,
  HandoverRecordSchema,
  InternalForwardToBotRequestSchema,
  InternalForwardToBotResultSchema,
  IssueBotGatewayTokenResultSchema,
  MailboxSyncHealthSchema,
  MailMessageRefSchema,
  MailTemplateSchema,
  MailThreadSchema,
  ManualReconcileResultSchema,
  normalizeExternalBotId,
  PreSendCheckResultSchema,
  PublicEnterpriseCardSchema,
  RevocationChannelItemSchema,
  SendMailActionPayloadSchema,
  SendMailActionResultSchema,
  SessionUserSchema,
  TorchLinkHttpError,
  UpdateBotBusinessCardInputSchema,
  UpdateEnterpriseProfileInputSchema,
  UpsertMailTemplateInputSchema,
  validateSingleAttendeeEmail,
  type ApproveBotResult,
  type BindNationalAicRequest,
  type BotCertificateHandshakeResult,
  type BotCertificatePublicInfo,
  type BotIdentityRecord,
  type BotPublicCardPreview,
  type CalendarDelegation,
  type CalendarInvitationConfirmRequest,
  type CalendarInvitationPreviewRequest,
  type CalendarInvitationPreviewResponse,
  type CalendarInvitationRecord,
  type CalendarProposalRequest,
  type CalendarProposalResult,
  type CalendarRangeData,
  type ComposeDraft,
  type ContactGroup,
  type ContactRecord,
  type ControlPlaneHealth,
  type CreateBotApplicationInput,
  type CreateBotRequest,
  type DataAdapter,
  type EnterpriseProfile,
  type ExternalAvailabilityPreview,
  type ExternalPreviewQuery,
  type GenerateBusinessCardsRequest,
  type GenerateBusinessCardsResponse,
  type GenerateMailTemplateRequest,
  type GenerateMailTemplateResponse,
  type HandoverRecord,
  type InternalForwardToBotRequest,
  type InternalForwardToBotResult,
  type IssueBotGatewayTokenResult,
  type ListBotsQuery,
  type ListMailThreadsQuery,
  type MailboxSyncHealth,
  type MailMessageRef,
  type MailTemplate,
  type MailThread,
  type ManualReconcileRequest,
  type ManualReconcileResult,
  type PreSendCheckRequest,
  type PreSendCheckResult,
  type PrivateCalendarAuthState,
  type PublicEnterpriseCard,
  type RevocationChannelItem,
  type SendMailActionPayload,
  type SendMailActionResult,
  type SessionUser,
  type StopAndHandoverRequest,
  type TorchLinkHttpErrorDetails,
  type UpdateBotBusinessCardInput,
  type UpdateEnterpriseProfileInput,
  type UpdateMailThreadPatch,
  type UpsertMailTemplateInput,
} from '@torchlink/core-sdk';

export const TORCHLINK_STANDALONE_CLIENT_HEADER = 'torchlink-web-standalone';

export interface AuthSessionController {
  login(input: { username: string; password: string }): Promise<SessionUser>;
  logout(): Promise<void>;
}

export function isAuthSessionController(
  adapter: DataAdapter,
): adapter is DataAdapter & AuthSessionController {
  const candidate = adapter as Partial<AuthSessionController>;
  return typeof candidate.login === 'function' && typeof candidate.logout === 'function';
}

const webhookState = z.object({
  masked: z.literal('********').nullable(),
  enabled: z.boolean(),
  lastStatus: z.number().int().min(200).max(599).nullable(),
  lastErrorCategory: z.enum(['key', 'policy', 'dns', 'tls', 'network', 'timeout', 'redirect', 'http']).nullable(),
}).strict();

const AuthLoginResponseSchema = z.object({
  authenticated: z.literal(true),
  csrfToken: z.string().min(1),
  user: SessionUserSchema,
});

export interface HttpDataAdapterOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * 阶段一真实 BFF REST 适配层（P0-3 / P0-5 / P0-7 / E-P1-5 强化版）：
 * - 全程 credentials: 'include'（HttpOnly Cookie），绝不读写 LocalStorage / SessionStorage 或可读 Cookie
 * - 零故障模拟参数、零演练开关
 * - 全部 11 项接口 + 独立版会话认证接口强制 Zod 运行时响应校验 + AbortController 超时 + 结构化 TorchLinkHttpError
 * - 仅在包含 body 时携带 Content-Type: application/json；写方法携带受控客户端标识头及内存态 CSRF 令牌
 */
export class HttpDataAdapter implements DataAdapter, AuthSessionController {
  readonly mode = 'http' as const;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  #csrfToken: string | null = null;
  readonly inboundWebhook?: DataAdapter['inboundWebhook'];

  constructor(options: HttpDataAdapterOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '/api/v1').replace(/\/$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 10000;
    const { location } = globalThis as { location?: { origin: string } };
    if (location &&
        (this.baseUrl === '/api/v1' || this.baseUrl === `${location.origin}/api/v1`)) {
      this.inboundWebhook = async (botId, method, signal, etag, url) => {
        if (!/^[A-Za-z0-9_-]{1,128}$/.test(botId)) throw 400;
        const path = `/bots/${botId}/inbound-webhook${method === 'POST' ? '/test' : ''}`;
        const headers = new Headers();
        if (method !== 'GET') {
          if (!this.#csrfToken || !etag) throw 403;
          headers.set('X-CSRF-Token', this.#csrfToken);
          headers.set('If-Match', etag);
        }
        const data = method === 'PUT' ? { url } : method === 'PATCH' ? { enabled: false } : undefined;
        if (data) headers.set('Content-Type', 'application/json');
        try {
          const init = {
            method,
            headers,
            signal: AbortSignal.any([signal, AbortSignal.timeout(this.timeoutMs)]),
            mode: 'same-origin',
            credentials: 'same-origin',
            cache: 'no-store',
            redirect: 'error',
            referrerPolicy: 'no-referrer',
            body: JSON.stringify(data),
          } as const;
          const response = await this.fetchImpl(this.baseUrl + path, init);
          if (response.status !== 200) throw response.status;
          const token = response.headers.get('etag');
          if (!token || !/^"[a-f0-9]{64}"$/.test(token)) throw 500;
          return { etag: token, ...webhookState.parse(await response.json()) };
        } catch (code) {
          throw typeof code === 'number' ? code : 503;
        }
      };
    }
  }

  private async buildHttpErrorFromResponse(
    response: Response,
    path: string,
    method: string,
  ): Promise<TorchLinkHttpError> {
    const contentType = response.headers.get('content-type') ?? '';
    let rawText = '';
    try {
      rawText = await response.text();
    } catch {
      rawText = '';
    }

    let isStructuredJson = false;
    let serverMessage: string | undefined;
    let serverCode: string | undefined;
    let serverReason: string | undefined;
    if (rawText.trim()) {
      try {
        const parsedBody = JSON.parse(rawText) as unknown;
        if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
          isStructuredJson = true;
          const obj = parsedBody as { message?: unknown; code?: unknown; reason?: unknown };
          if (typeof obj.message === 'string' && obj.message.trim()) {
            serverMessage = obj.message.trim();
          }
          if (typeof obj.code === 'string' && obj.code.trim()) {
            serverCode = obj.code.trim();
          }
          if (typeof obj.reason === 'string' && obj.reason.trim()) {
            serverReason = obj.reason.trim();
          }
        }
      } catch {
        // Non-JSON response body (e.g. upstream WAF/Nginx 403 HTML page)
      }
    }

    const isHtmlResponse =
      !isStructuredJson &&
      (/text\/html|application\/xhtml/i.test(contentType) ||
        /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]/i.test(rawText));

    const errorDetails: TorchLinkHttpErrorDetails = {
      path,
      method,
      contentType: contentType || undefined,
      isStructuredJson,
      isGatewayBlock: !isStructuredJson,
      isHtmlResponse,
      serverCode,
      reason: serverReason,
    };

    if (response.status === 401) {
      this.#csrfToken = null;
      return new TorchLinkHttpError(
        '401_UNAUTHENTICATED',
        serverMessage || '登录状态已失效，请重新登录',
        401,
        errorDetails,
      );
    }
    if (response.status === 403) {
      return new TorchLinkHttpError(
        '403_FORBIDDEN',
        serverMessage ||
          (isHtmlResponse || !isStructuredJson
            ? GATEWAY_FORBIDDEN_FALLBACK_MESSAGE
            : '当前账号无此操作权限'),
        403,
        errorDetails,
      );
    }
    return new TorchLinkHttpError(
      'HTTP_ERROR',
      serverMessage || `请求失败 (${response.status})`,
      response.status,
      errorDetails,
    );
  }

  private async request<T>(
    path: string,
    schema: z.ZodType<T, z.ZodTypeDef, unknown> | null,
    init: RequestInit = {},
  ): Promise<T> {
    const controller = new AbortController();
    const externalSignal = init.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);

    const method = (init.method ?? 'GET').toUpperCase();
    const isWriteMethod =
      method === 'POST' || method === 'PATCH' || method === 'PUT' || method === 'DELETE';

    const headers: Record<string, string> = {
      'X-TorchLink-Client': TORCHLINK_STANDALONE_CLIENT_HEADER,
      ...(init.headers as Record<string, string> | undefined),
    };
    if (isWriteMethod && this.#csrfToken && !('X-CSRF-Token' in headers)) {
      headers['X-CSRF-Token'] = this.#csrfToken;
    }
    if (init.body !== undefined && !('Content-Type' in headers)) {
      headers['Content-Type'] = 'application/json';
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        ...init,
        signal: controller.signal,
        credentials: 'include',
        headers,
      });
    } catch (err) {
      if (timedOut) {
        throw new TorchLinkHttpError('TIMEOUT', '控制面请求超时，请检查网络连接', undefined, err);
      }
      if (externalSignal?.aborted) {
        const abortErr = new Error('Request aborted');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      throw new TorchLinkHttpError('NETWORK_ERROR', '网络连接失败，无法到达控制面服务', undefined, err);
    } finally {
      clearTimeout(timeoutId);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }

    if (!response.ok) {
      throw await this.buildHttpErrorFromResponse(response, path, method);
    }

    const headerCsrf = response.headers.get('x-csrf-token');
    if (headerCsrf && headerCsrf.trim()) {
      this.#csrfToken = headerCsrf.trim();
    }

    if (response.status === 204 || schema === null) {
      return undefined as T;
    }

    let rawJson: unknown;
    try {
      rawJson = await response.json();
    } catch (err) {
      throw new TorchLinkHttpError('SCHEMA_MISMATCH', '服务端返回非合法 JSON 响应', response.status, err);
    }

    if (
      path === '/session/me' &&
      rawJson &&
      typeof rawJson === 'object' &&
      'csrfToken' in rawJson &&
      typeof (rawJson as { csrfToken?: unknown }).csrfToken === 'string' &&
      (rawJson as { csrfToken: string }).csrfToken.trim()
    ) {
      this.#csrfToken = (rawJson as { csrfToken: string }).csrfToken.trim();
    }

    const parsed = schema.safeParse(rawJson);
    if (!parsed.success) {
      throw new TorchLinkHttpError(
        'SCHEMA_MISMATCH',
        '服务端返回数据结构与客户端安全契约不匹配',
        response.status,
        parsed.error.issues,
      );
    }
    return parsed.data;
  }

  // 0. POST /api/v1/auth/login & POST /api/v1/auth/logout (独立版会话认证控制器)
  async login(input: { username: string; password: string }): Promise<SessionUser> {
    this.#csrfToken = null;
    const result = await this.request('/auth/login', AuthLoginResponseSchema, {
      method: 'POST',
      body: JSON.stringify({
        username: input.username,
        password: input.password,
      }),
    });
    this.#csrfToken = result.csrfToken;
    return result.user;
  }

  async logout(): Promise<void> {
    try {
      await this.request('/auth/logout', null, {
        method: 'POST',
      });
    } finally {
      this.#csrfToken = null;
    }
  }

  // 1. GET /api/v1/session/me
  getSessionMe(): Promise<SessionUser> {
    return this.request('/session/me', SessionUserSchema);
  }

  // 2. GET /api/v1/health/control-plane
  getControlPlaneHealth(signal?: AbortSignal): Promise<ControlPlaneHealth> {
    return this.request('/health/control-plane', ControlPlaneHealthSchema, { signal });
  }

  // 3. GET /api/v1/mailboxes/{id}/sync-health
  getMailboxSyncHealth(mailboxId: string): Promise<MailboxSyncHealth> {
    return this.request(
      `/mailboxes/${encodeURIComponent(mailboxId)}/sync-health`,
      MailboxSyncHealthSchema,
    );
  }

  // 4. GET/PATCH /api/v1/mail/threads + GET /api/v1/mail/threads/{id} + drafts
  listMailThreads(
    query?: ListMailThreadsQuery,
    options?: { signal?: AbortSignal },
  ): Promise<MailThread[]> {
    const params = new URLSearchParams();
    if (query?.folder) params.set('folder', query.folder);
    if (query?.search) params.set('search', query.search);
    if (query?.contactEmail) params.set('contactEmail', query.contactEmail);
    if (query?.confirmedEmailsOnly?.length) {
      params.set('confirmedEmailsOnly', query.confirmedEmailsOnly.join(','));
    }
    const qs = params.toString();
    return this.request(`/mail/threads${qs ? `?${qs}` : ''}`, z.array(MailThreadSchema), {
      signal: options?.signal,
    });
  }

  getMailThread(
    threadId: string,
    options?: { signal?: AbortSignal },
  ): Promise<MailThread | null> {
    return this.request(`/mail/threads/${encodeURIComponent(threadId)}`, MailThreadSchema.nullable(), {
      signal: options?.signal,
    });
  }

  updateMailThreads(threadIds: string[], patch: UpdateMailThreadPatch): Promise<MailThread[]> {
    return this.request('/mail/threads', z.array(MailThreadSchema), {
      method: 'PATCH',
      body: JSON.stringify({ threadIds, patch }),
    });
  }

  listDrafts(options?: { signal?: AbortSignal }): Promise<ComposeDraft[]> {
    return this.request('/mail/drafts', z.array(ComposeDraftSchema), { signal: options?.signal });
  }

  saveDraft(draft: Omit<ComposeDraft, 'updatedAt'>): Promise<ComposeDraft> {
    // Bug-3 fix: Normalize empty/human botId and ensure non-empty draft id before sending over HTTP
    const normalizedPayload = {
      ...draft,
      id: draft.id?.trim() || `draft_${Date.now()}`,
      mode: draft.mode || 'new',
      threadId: draft.threadId?.trim() ? draft.threadId.trim() : undefined,
      senderMode: draft.senderMode || 'human',
      to: draft.to ?? '',
      subject: draft.subject ?? '',
      body: draft.body ?? '',
      botId: draft.senderMode === 'bot' && draft.botId?.trim() ? draft.botId.trim() : undefined,
      cc: draft.cc?.trim() ? draft.cc.trim() : undefined,
      quotedText: draft.quotedText?.trim() ? draft.quotedText : undefined,
      attachments: draft.attachments ?? [],
      perVendorOverrides:
        draft.perVendorOverrides && Object.keys(draft.perVendorOverrides).length > 0
          ? draft.perVendorOverrides
          : undefined,
    };
    return this.request('/mail/drafts', ComposeDraftSchema, {
      method: 'POST',
      body: JSON.stringify(normalizedPayload),
    });
  }

  deleteDraft(draftId: string): Promise<void> {
    return this.request(`/mail/drafts/${encodeURIComponent(draftId)}`, null, {
      method: 'DELETE',
    });
  }

  // 5. POST /api/v1/mail/threads/{id}/takeover
  takeoverMailThread(threadId: string, reason?: string): Promise<MailThread> {
    return this.request(`/mail/threads/${encodeURIComponent(threadId)}/takeover`, MailThreadSchema, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  }

  // 6. POST /api/v1/mail/actions/pre-send-check & POST /api/v1/mail/actions/{action_id}/send
  preSendCheck(
    request: PreSendCheckRequest,
    options?: { signal?: AbortSignal },
  ): Promise<PreSendCheckResult> {
    return this.request('/mail/actions/pre-send-check', PreSendCheckResultSchema, {
      method: 'POST',
      body: JSON.stringify(request),
      signal: options?.signal,
    });
  }

  sendMailAction(actionId: string, payload: SendMailActionPayload): Promise<SendMailActionResult> {
    // P0-5：严格校验仅发送已冻结审批凭据，不直传明文正文/收件人
    const validated = SendMailActionPayloadSchema.parse(payload);
    return this.request(
      `/mail/actions/${encodeURIComponent(actionId)}/send`,
      SendMailActionResultSchema,
      {
        method: 'POST',
        body: JSON.stringify(validated),
      },
    );
  }

  // 7. POST /api/v1/mail/actions/{id}/manual-reconcile
  manualReconcileMailAction(
    actionId: string,
    request: ManualReconcileRequest,
  ): Promise<ManualReconcileResult> {
    return this.request(
      `/mail/actions/${encodeURIComponent(actionId)}/manual-reconcile`,
      ManualReconcileResultSchema,
      {
        method: 'POST',
        body: JSON.stringify(request),
      },
    );
  }

  // 8. GET /api/v1/calendar/week
  getCalendarWeek(weekStart?: string): Promise<CalendarRangeData> {
    const qs = weekStart ? `?weekStart=${encodeURIComponent(weekStart)}` : '';
    return this.request(`/calendar/week${qs}`, CalendarRangeDataSchema);
  }

  setPrivateCalendarAuth(state: PrivateCalendarAuthState): Promise<CalendarRangeData> {
    return this.request('/calendar/private-auth', CalendarRangeDataSchema, {
      method: 'POST',
      body: JSON.stringify({ state }),
    });
  }

  // 9. POST /api/v1/calendar/proposals/validate-and-send & GET /api/v1/calendar/external-preview?contact_id=
  async validateAndSendCalendarProposal(
    request: CalendarProposalRequest,
  ): Promise<CalendarProposalResult> {
    // P0-2：客户端同样强拦多邮箱地址
    const attendeeCheck = validateSingleAttendeeEmail(request.attendeeEmail);
    if (!attendeeCheck.valid) {
      throw new Error(attendeeCheck.error);
    }
    return this.request('/calendar/proposals/validate-and-send', CalendarProposalResultSchema, {
      method: 'POST',
      body: JSON.stringify({ ...request, attendeeEmail: attendeeCheck.email }),
    });
  }

  getExternalAvailabilityPreview(
    query: ExternalPreviewQuery,
  ): Promise<ExternalAvailabilityPreview> {
    const params = new URLSearchParams();
    if (query.contactId) params.set('contact_id', query.contactId);
    if (query.inviteeEmail) params.set('invitee_email', query.inviteeEmail);
    if (query.weekStart) params.set('week_start', query.weekStart);
    const qs = params.toString();
    return this.request(
      `/calendar/external-preview${qs ? `?${qs}` : ''}`,
      ExternalAvailabilityPreviewSchema,
    );
  }

  // 10. GET/POST /api/v1/contacts & identifiers
  listContacts(query?: {
    group?: ContactGroup;
    search?: string;
  }): Promise<ContactRecord[]> {
    const params = new URLSearchParams();
    if (query?.group) params.set('group', query.group);
    if (query?.search) params.set('search', query.search);
    const qs = params.toString();
    return this.request(`/contacts${qs ? `?${qs}` : ''}`, z.array(ContactRecordSchema));
  }

  addContactIdentifier(
    contactId: string,
    payload: { email: string; effectiveFrom: string; note?: string },
  ): Promise<ContactRecord> {
    return this.request(
      `/contacts/${encodeURIComponent(contactId)}/identifiers`,
      ContactRecordSchema,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  reviewContactIdentifier(
    contactId: string,
    identifierId: string,
    decision: 'approve_primary' | 'unlink',
  ): Promise<ContactRecord> {
    return this.request(
      `/contacts/${encodeURIComponent(contactId)}/identifiers/${encodeURIComponent(identifierId)}/review`,
      ContactRecordSchema,
      {
        method: 'POST',
        body: JSON.stringify({ decision }),
      },
    );
  }

  // 11. GET/POST /api/v1/bots / public-card-preview / stop-and-handover / revocations
  listBots(query?: ListBotsQuery, options?: { signal?: AbortSignal }): Promise<BotIdentityRecord[]> {
    const params = new URLSearchParams();
    const externalBotId = normalizeExternalBotId(query?.externalBotId);
    if (externalBotId) {
      params.set('externalBotId', externalBotId);
    }
    const qs = params.toString();
    return this.request(`/bots${qs ? `?${qs}` : ''}`, z.array(BotIdentityRecordSchema), {
      signal: options?.signal,
    });
  }

  listBotIdentities(query?: ListBotsQuery): Promise<BotIdentityRecord[]> {
    return this.listBots(query);
  }

  createBot(request: CreateBotRequest): Promise<BotIdentityRecord> {
    const normalizedExternalBotId = normalizeExternalBotId(request.externalBotId);
    if (normalizedExternalBotId && normalizedExternalBotId.length > 128) {
      return Promise.reject(new Error('externalBotId 长度最多 128 个字符'));
    }
    const payload: CreateBotRequest = {
      ...request,
      externalBotId: normalizedExternalBotId,
    };
    return this.request('/bots', BotIdentityRecordSchema, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async approveBot(botId: string): Promise<BotIdentityRecord> {
    const result = await this.approveBotIdentity(botId);
    return result.bot;
  }

  async approveBotIdentity(botId: string): Promise<ApproveBotResult> {
    return this.request(`/bots/${encodeURIComponent(botId)}/approve`, ApproveBotResultSchema, {
      method: 'POST',
    });
  }

  async bindNationalAic(
    botId: string,
    request: BindNationalAicRequest,
  ): Promise<BotIdentityRecord> {
    const parsed = BindNationalAicRequestSchema.safeParse(request);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '正式身份编码或 ARSP 凭证校验未通过');
    }
    return this.request(
      `/bots/${encodeURIComponent(botId)}/national-aic`,
      BotIdentityRecordSchema,
      {
        method: 'POST',
        body: JSON.stringify(parsed.data),
      },
    );
  }

  updateAcpsSandbox(botId: string, identifier: string): Promise<BotIdentityRecord> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/acps-sandbox`,
      BotIdentityRecordSchema,
      {
        method: 'POST',
        body: JSON.stringify({ identifier }),
      },
    );
  }

  getBotPublicCardPreview(botId: string): Promise<BotPublicCardPreview> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/public-card-preview`,
      BotPublicCardPreviewSchema,
    );
  }

  stopAndHandoverBot(botId: string, request: StopAndHandoverRequest): Promise<HandoverRecord> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/stop-and-handover`,
      HandoverRecordSchema,
      {
        method: 'POST',
        body: JSON.stringify(request),
      },
    );
  }

  acceptHandover(botId: string): Promise<HandoverRecord> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/handover/accept`,
      HandoverRecordSchema,
      {
        method: 'POST',
      },
    );
  }

  getBotRevocations(botId: string): Promise<RevocationChannelItem[]> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/revocations`,
      z.array(RevocationChannelItemSchema),
    );
  }

  // 12. V2.1: Enterprise Profile & Public Enterprise Self-Asserted Card
  getEnterpriseProfile(): Promise<EnterpriseProfile> {
    return this.request('/enterprise/profile', EnterpriseProfileSchema);
  }

  updateEnterpriseProfile(input: UpdateEnterpriseProfileInput): Promise<EnterpriseProfile> {
    const parsed = UpdateEnterpriseProfileInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '企业名片配置校验未通过');
    }
    return this.request('/enterprise/profile', EnterpriseProfileSchema, {
      method: 'PUT',
      body: JSON.stringify(parsed.data),
    });
  }

  async getPublicEnterpriseCardPreview(): Promise<PublicEnterpriseCard> {
    const profile = await this.getEnterpriseProfile();
    return this.request(
      `/public/enterprise-card/${encodeURIComponent(profile.botSubdomain)}`,
      PublicEnterpriseCardSchema,
    );
  }

  // 13. V2.1: Bot Online Application & Business Card
  applyBotIdentity(input: CreateBotApplicationInput): Promise<BotIdentityRecord> {
    const parsed = CreateBotApplicationInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'Bot 申请参数校验未通过');
    }
    return this.request('/bots/applications', BotIdentityRecordSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  updateBotBusinessCard(
    botId: string,
    input: UpdateBotBusinessCardInput,
  ): Promise<BotIdentityRecord> {
    const parsed = UpdateBotBusinessCardInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'Bot 电子名片校验未通过');
    }
    return this.request(
      `/bots/${encodeURIComponent(botId)}/business-card`,
      BotIdentityRecordSchema,
      {
        method: 'PATCH',
        body: JSON.stringify(parsed.data),
      },
    );
  }

  // 14. V2.1: Mail Templates CRUD
  listMailTemplates(): Promise<MailTemplate[]> {
    return this.request('/mail/templates', z.array(MailTemplateSchema));
  }

  saveMailTemplate(input: UpsertMailTemplateInput): Promise<MailTemplate> {
    const parsed = UpsertMailTemplateInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '邮件模板参数校验未通过');
    }
    if (parsed.data.id) {
      return this.request(
        `/mail/templates/${encodeURIComponent(parsed.data.id)}`,
        MailTemplateSchema,
        {
          method: 'PUT',
          body: JSON.stringify(parsed.data),
        },
      );
    }
    return this.request('/mail/templates', MailTemplateSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  deleteMailTemplate(templateId: string): Promise<void> {
    return this.request(`/mail/templates/${encodeURIComponent(templateId)}`, null, {
      method: 'DELETE',
    });
  }

  // 15. V2.2: AI Dual-Engine Visual Studio
  generateMailTemplateWithAi(
    input: GenerateMailTemplateRequest,
  ): Promise<GenerateMailTemplateResponse> {
    const parsed = GenerateMailTemplateRequestSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'AI 模板生成参数无效');
    }
    return this.request('/ai/generate-mail-template', GenerateMailTemplateResponseSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  generateBusinessCardsWithAi(
    input: GenerateBusinessCardsRequest,
  ): Promise<GenerateBusinessCardsResponse> {
    const parsed = GenerateBusinessCardsRequestSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || 'AI 名片生成参数无效');
    }
    return this.request('/ai/generate-business-cards', GenerateBusinessCardsResponseSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  // 16. V2.2: Standard X.509 / SSL Bot Certificate & Cryptographic Handshake
  issueBotCertificate(botId: string): Promise<BotCertificatePublicInfo> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/certificate/issue`,
      BotCertificatePublicInfoSchema,
      { method: 'POST' },
    );
  }

  handshakeBotCertificate(
    botId: string,
    challenge: string,
  ): Promise<BotCertificateHandshakeResult> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/certificate/handshake`,
      BotCertificateHandshakeResultSchema,
      {
        method: 'POST',
        body: JSON.stringify({ challenge }),
      },
    );
  }

  // 17. V2.2: Internal Bot Forward
  internalForwardToBot(
    input: InternalForwardToBotRequest,
  ): Promise<InternalForwardToBotResult> {
    const parsed = InternalForwardToBotRequestSchema.safeParse(input);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message || '内部转发参数无效');
    }
    return this.request('/mail/actions/internal-forward', InternalForwardToBotResultSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  // 18. V2.2: Human-Leading-Multi-Bot Calendar Delegation
  getCalendarDelegate(): Promise<CalendarDelegation> {
    return this.request('/calendar/delegate', CalendarDelegationSchema);
  }

  setCalendarDelegate(delegateBotId: string | null): Promise<CalendarDelegation> {
    return this.request('/calendar/delegate', CalendarDelegationSchema, {
      method: 'PUT',
      body: JSON.stringify({ delegateBotId }),
    });
  }

  // 19. V2.9: Per-Bot Least-Privilege MCP Gateway Credential Issue/Rotate (manager-only)
  issueBotGatewayToken(
    botId: string,
    options?: { label?: string; expiresInDays?: number },
  ): Promise<IssueBotGatewayTokenResult> {
    return this.request(
      `/bots/${encodeURIComponent(botId)}/gateway-token/issue`,
      IssueBotGatewayTokenResultSchema,
      {
        method: 'POST',
        body: JSON.stringify(options ?? {}),
      },
    );
  }

  // 20. V2.15: Lightweight Single-Message Reference (supports ETag / 304 Not Modified)
  async getMailMessageRef(
    threadId: string,
    messageId: string,
    options?: { ifNoneMatch?: string; signal?: AbortSignal },
  ): Promise<
    | { notModified: true; etag?: string }
    | { notModified: false; messageRef: MailMessageRef; etag?: string }
    | null
  > {
    const path = `/mail/threads/${encodeURIComponent(threadId)}/messages/${encodeURIComponent(messageId)}`;
    const controller = new AbortController();
    const externalSignal = options?.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);

    const headers: Record<string, string> = {
      'X-TorchLink-Client': TORCHLINK_STANDALONE_CLIENT_HEADER,
      ...(options?.ifNoneMatch ? { 'If-None-Match': options.ifNoneMatch } : {}),
    };

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: 'GET',
        signal: controller.signal,
        credentials: 'include',
        headers,
      });
    } catch (err) {
      if (timedOut) {
        throw new TorchLinkHttpError('TIMEOUT', '控制面请求超时，请检查网络连接', undefined, err);
      }
      if (externalSignal?.aborted) {
        const abortErr = new Error('Request aborted');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      throw new TorchLinkHttpError('NETWORK_ERROR', '网络连接失败，无法到达控制面服务', undefined, err);
    } finally {
      clearTimeout(timeoutId);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }

    if (response.status === 304) {
      return { notModified: true, etag: response.headers.get('etag') ?? undefined };
    }
    if (response.status === 404) {
      return null;
    }
    if (!response.ok) {
      throw await this.buildHttpErrorFromResponse(response, path, 'GET');
    }

    const rawJson = (await response.json()) as unknown;
    const parsed = MailMessageRefSchema.safeParse(rawJson);
    if (!parsed.success) {
      throw new TorchLinkHttpError(
        'SCHEMA_MISMATCH',
        '单消息轻查返回结构与安全契约不匹配',
        response.status,
        parsed.error.issues,
      );
    }
    return {
      notModified: false,
      messageRef: parsed.data,
      etag: response.headers.get('etag') ?? parsed.data.etag,
    };
  }

  getMailAttachmentContentUrl(threadId: string, messageId: string, attachmentId: string): string {
    return `${this.baseUrl}/mail/threads/${encodeURIComponent(threadId)}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}/content`;
  }

  /**
   * Server-side/proxy streaming helper for attachment download (NOT called by frontend mail.saveAttachment).
   */
  async fetchAttachmentContentStream(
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
  }> {
    const url = this.getMailAttachmentContentUrl(threadId, messageId, attachmentId);
    const response = await this.fetchImpl(url, {
      method: 'GET',
      credentials: 'include',
      signal: options?.signal,
      headers: {
        'X-TorchLink-Client': TORCHLINK_STANDALONE_CLIENT_HEADER,
        ...(options?.headers ?? {}),
      },
    });
    if (!response.ok) {
      throw new TorchLinkHttpError(
        response.status === 401
          ? '401_UNAUTHENTICATED'
          : response.status === 403
            ? '403_FORBIDDEN'
            : 'HTTP_ERROR',
        `附件流式下载失败 (${response.status})`,
        response.status,
      );
    }
    return {
      stream: response.body,
      contentType: response.headers.get('content-type') ?? 'application/octet-stream',
      contentDisposition: response.headers.get('content-disposition'),
      sha256: response.headers.get('x-torchlink-attachment-sha256'),
      status: response.status,
    };
  }

  // 21. V2.16: Batch RFC 5545/6047 ICS Calendar Invitations & RSVP Tracking
  previewCalendarInvitation(
    request: CalendarInvitationPreviewRequest,
  ): Promise<CalendarInvitationPreviewResponse> {
    const parsed = CalendarInvitationPreviewRequestSchema.safeParse(request);
    if (!parsed.success) {
      return Promise.reject(
        new Error(parsed.error.issues[0]?.message || '批量日程邀约预览参数校验未通过'),
      );
    }
    return this.request('/calendar/invitations/preview', CalendarInvitationPreviewResponseSchema, {
      method: 'POST',
      body: JSON.stringify(parsed.data),
    });
  }

  confirmCalendarInvitation(
    request: CalendarInvitationConfirmRequest,
    options: { idempotencyKey: string },
  ): Promise<CalendarInvitationRecord> {
    const idempotencyKey = options?.idempotencyKey?.trim();
    if (!idempotencyKey) {
      return Promise.reject(new Error('确认发送批量日程邀约必须提供非空 idempotencyKey'));
    }
    const parsed = CalendarInvitationConfirmRequestSchema.safeParse(request);
    if (!parsed.success) {
      return Promise.reject(
        new Error(parsed.error.issues[0]?.message || '批量日程邀约确认参数校验未通过'),
      );
    }
    return this.request('/calendar/invitations/confirm', CalendarInvitationRecordSchema, {
      method: 'POST',
      headers: {
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify(parsed.data),
    });
  }

  async getCalendarInvitation(
    invitationId: string,
    options?: { syncReplies?: boolean; signal?: AbortSignal },
  ): Promise<CalendarInvitationRecord | null> {
    const qs = options?.syncReplies ? '?syncReplies=1' : '';
    try {
      return await this.request(
        `/calendar/invitations/${encodeURIComponent(invitationId)}${qs}`,
        CalendarInvitationRecordSchema,
        { signal: options?.signal },
      );
    } catch (err) {
      if (err instanceof TorchLinkHttpError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }
}
