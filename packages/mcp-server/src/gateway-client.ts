import crypto from 'node:crypto';
import {
  DEFAULT_MAX_DOWNLOAD_BYTES,
  redactSensitiveText,
  type TorchLinkMcpConfig,
} from './config';

export interface AttachmentDownloadStreamHandle {
  response: Response;
  contentType: string;
  rawFilename?: string;
  expectedSha256?: string;
  contentLength?: number;
  idleTimeoutMs: number;
  abort: () => void;
}

export function parseFilenameFromContentDisposition(headerValue: string | null): string | undefined {
  if (!headerValue) return undefined;

  // Prefer RFC 5987 filename*=UTF-8''...
  const extMatch = headerValue.match(/filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;\r\n]+)/i);
  if (extMatch?.[1]) {
    const rawEncoded = extMatch[1].trim().replace(/^"(.*)"$/, '$1');
    try {
      const decoded = decodeURIComponent(rawEncoded);
      if (decoded.trim().length > 0) return decoded;
    } catch {
      if (rawEncoded.trim().length > 0) return rawEncoded;
    }
  }

  // Fallback to quoted or token filename="..."
  const quotedMatch = headerValue.match(/(?:^|;)\s*filename\s*=\s*"([^"\r\n]*)"/i);
  if (quotedMatch?.[1] && quotedMatch[1].trim().length > 0) {
    return quotedMatch[1];
  }
  const tokenMatch = headerValue.match(/(?:^|;)\s*filename\s*=\s*([^;\r\n]+)/i);
  if (tokenMatch?.[1] && tokenMatch[1].trim().length > 0) {
    return tokenMatch[1].trim();
  }
  return undefined;
}

export interface GatewayExecuteResponse {
  allowed?: boolean;
  blockedByRiskPolicy?: boolean;
  requiresHumanApproval?: boolean;
  attachmentsNotTransmitted?: boolean;
  attachmentsNotice?: string;
  blockedBy?: string;
  triggeredPhrase?: string;
  reason?: string;
  draftId?: string;
  action?: string;
  botId?: string;
  fencingEpoch?: number;
  untrustedExternalContent?: boolean;
  result?: Record<string, unknown>;
  code?: string;
  message?: string;
}

export class GatewayHttpError extends Error {
  readonly statusCode: number;
  readonly blockedBy?: string;
  readonly errorCode?: string;

  constructor(message: string, statusCode: number, blockedBy?: string, errorCode?: string) {
    super(message);
    this.name = 'GatewayHttpError';
    this.statusCode = statusCode;
    this.blockedBy = blockedBy;
    this.errorCode = errorCode;
  }
}

export class TorchLinkGatewayClient {
  private readonly config: TorchLinkMcpConfig;
  private readonly secrets: string[];

  constructor(config: TorchLinkMcpConfig) {
    this.config = config;
    this.secrets = [config.botCredential ?? '', config.gatewayToken ?? ''].filter(Boolean);
  }

  getConfigFilePath(): string | undefined {
    return this.config.configFilePath;
  }

  getMaxDownloadBytes(): number {
    return this.config.maxDownloadBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES;
  }

  /**
   * Returns a non-secret, filesystem-safe per-Bot namespace derived via SHA-256
   * so raw credentials NEVER appear in default download directory paths.
   */
  getBotDownloadNamespace(): string {
    const seed = this.config.botCredential || this.config.botId || this.config.bffUrl || 'default';
    const digest = crypto.createHash('sha256').update(seed, 'utf8').digest('hex').slice(0, 12);
    return `bot_${digest}`;
  }

  async openAttachmentDownloadStream(params: {
    messageId: string;
    attachmentId: string;
    threadId?: string;
  }): Promise<AttachmentDownloadStreamHandle> {
    const messageId = params.messageId.trim();
    const attachmentId = params.attachmentId.trim();
    const threadId = params.threadId?.trim() || undefined;

    const query = threadId ? `?threadId=${encodeURIComponent(threadId)}` : '';
    const endpoint =
      `${this.config.bffUrl}/api/v1/internal/bot-gateway/messages/` +
      `${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}/content${query}`;

    const headers: Record<string, string> = {
      Accept: 'application/octet-stream, application/json',
      'X-TorchLink-Client': 'torchlink-mcp-server/2.9.0',
    };

    if (this.config.botCredential) {
      headers.Authorization = `Bearer ${this.config.botCredential}`;
    } else if (this.config.gatewayToken) {
      headers['x-bot-gateway-token'] = this.config.gatewayToken;
      if (this.config.botId) headers['x-bot-id'] = this.config.botId;
      if (this.config.fencingEpoch) {
        headers['x-bot-fencing-epoch'] = String(this.config.fencingEpoch);
      }
      if (this.config.tenantId) headers['x-tenant-id'] = this.config.tenantId;
      if (this.config.legalEntityId) headers['x-legal-entity-id'] = this.config.legalEntityId;
      if (this.config.projectId) headers['x-project-id'] = this.config.projectId;
    }

    const headerTimeoutMs = Math.max(this.config.timeoutMs, 30_000);
    const idleTimeoutMs = Math.max(this.config.timeoutMs, 30_000);
    const controller = new AbortController();
    const headerTimer = setTimeout(() => controller.abort(), headerTimeoutMs);

    let res: Response;
    try {
      res = await fetch(endpoint, {
        method: 'GET',
        redirect: 'error',
        headers,
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(headerTimer);
      const isAbort = err instanceof Error && err.name === 'AbortError';
      const rawMsg = isAbort
        ? `下载附件请求 TorchLink BFF 超时（>${headerTimeoutMs}ms）`
        : `下载附件时无法连接 TorchLink BFF：${err instanceof Error ? err.message : '网络异常'}`;
      throw new GatewayHttpError(redactSensitiveText(rawMsg, this.secrets), 0, 'network_error');
    } finally {
      clearTimeout(headerTimer);
    }

    if (!res.ok) {
      let payload: Record<string, unknown> = {};
      try {
        const rawText = await res.text();
        if (rawText.trim().length > 0) {
          try {
            payload = JSON.parse(rawText) as Record<string, unknown>;
          } catch {
            payload = { message: rawText.slice(0, 300) };
          }
        }
      } catch {
        // ignore body read error on non-2xx
      }
      const serverMsg =
        typeof payload.message === 'string' && payload.message.trim().length > 0
          ? payload.message.trim()
          : `HTTP ${res.status}`;
      const safeMsg = redactSensitiveText(serverMsg, this.secrets);
      const prefix =
        res.status === 401
          ? '鉴权失败（401）：凭据无效、已吊销或已过期。'
          : res.status === 403
            ? '权限被拒绝（403）：'
            : res.status === 404
              ? '未找到目标附件（404）：'
              : res.status === 409
                ? '附件不可下载（409）：'
                : res.status === 413
                  ? '附件体积超限（413）：'
                  : res.status === 429
                    ? '下载频率超限（429）：'
                    : `下载附件失败（HTTP ${res.status}）：`;
      const blockedBy =
        typeof payload.blockedBy === 'string'
          ? payload.blockedBy
          : typeof payload.reason === 'string'
            ? payload.reason
            : undefined;
      throw new GatewayHttpError(
        `${prefix}${safeMsg}`,
        res.status,
        blockedBy,
        typeof payload.code === 'string' ? payload.code : undefined,
      );
    }

    const rawContentLength = res.headers.get('content-length');
    let contentLength: number | undefined;
    if (rawContentLength !== null && rawContentLength.trim().length > 0) {
      const parsedLen = Number(rawContentLength.trim());
      if (Number.isFinite(parsedLen) && parsedLen >= 0) {
        contentLength = Math.floor(parsedLen);
      }
    }

    const rawContentType = res.headers.get('content-type') || 'application/octet-stream';
    const contentType = rawContentType.split(';')[0]?.trim().toLowerCase() || 'application/octet-stream';
    const rawFilename = parseFilenameFromContentDisposition(res.headers.get('content-disposition'));
    const rawExpectedShaHeader = res.headers.get('x-torchlink-attachment-sha256');
    const expectedSha256 =
      typeof rawExpectedShaHeader === 'string'
        ? rawExpectedShaHeader.trim().toLowerCase()
        : undefined;

    return {
      response: res,
      contentType,
      rawFilename,
      expectedSha256,
      contentLength,
      idleTimeoutMs,
      abort: () => controller.abort(),
    };
  }

  async execute(
    action: string,
    params?: Record<string, unknown>,
  ): Promise<GatewayExecuteResponse> {
    const endpoint = `${this.config.bffUrl}/api/v1/internal/bot-gateway/execute`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-TorchLink-Client': 'torchlink-mcp-server/2.9.0',
    };

    const body: Record<string, unknown> = {
      action,
      ...(params ? { params } : {}),
    };

    if (this.config.botCredential) {
      headers.Authorization = `Bearer ${this.config.botCredential}`;
    } else if (this.config.gatewayToken) {
      headers['x-bot-gateway-token'] = this.config.gatewayToken;
      body.botId = this.config.botId;
      body.fencingEpoch = this.config.fencingEpoch;
      if (this.config.tenantId) body.tenantId = this.config.tenantId;
      if (this.config.legalEntityId) body.legalEntityId = this.config.legalEntityId;
      if (this.config.projectId) body.projectId = this.config.projectId;
    }

    const hasAttachments =
      Array.isArray(params?.attachments) && params.attachments.length > 0;
    const effectiveTimeoutMs = hasAttachments
      ? Math.max(this.config.timeoutMs, 45_000)
      : this.config.timeoutMs;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);

    let res: Response;
    try {
      res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const isAbort = err instanceof Error && err.name === 'AbortError';
      const rawMsg = isAbort
        ? `请求 TorchLink BFF 超时（>${effectiveTimeoutMs}ms）`
        : `无法连接 TorchLink BFF：${err instanceof Error ? err.message : '网络异常'}`;
      throw new GatewayHttpError(redactSensitiveText(rawMsg, this.secrets), 0, 'network_error');
    } finally {
      clearTimeout(timer);
    }

    let payload: GatewayExecuteResponse = {};
    const rawText = await res.text();
    if (rawText.trim().length > 0) {
      try {
        payload = JSON.parse(rawText) as GatewayExecuteResponse;
      } catch {
        payload = { message: rawText.slice(0, 300) };
      }
    }

    if (!res.ok) {
      const serverMsg =
        typeof payload.message === 'string' && payload.message.trim().length > 0
          ? payload.message.trim()
          : `HTTP ${res.status}`;
      const safeMsg = redactSensitiveText(serverMsg, this.secrets);
      const prefix =
        res.status === 401
          ? '鉴权失败（401）：凭据无效、已吊销或已过期。'
          : res.status === 403
            ? '权限被拒绝（403）：'
            : res.status === 404
              ? '未找到目标资源（404）：'
              : res.status === 409
                ? '状态冲突（409）：'
                : res.status === 413
                  ? '附件或请求体积超限（413）：'
                  : res.status === 422
                    ? '业务规则拦截（422）：'
                    : res.status === 423
                      ? '自动外发锁拦截（423）：'
                      : `网关请求失败（HTTP ${res.status}）：`;
      throw new GatewayHttpError(
        `${prefix}${safeMsg}`,
        res.status,
        typeof payload.blockedBy === 'string'
          ? payload.blockedBy
          : typeof payload.reason === 'string'
            ? payload.reason
            : undefined,
        typeof payload.code === 'string' ? payload.code : undefined,
      );
    }

    return payload;
  }
}
