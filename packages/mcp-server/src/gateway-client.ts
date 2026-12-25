import { redactSensitiveText, type TorchLinkMcpConfig } from './config';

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
                  : `网关请求失败（HTTP ${res.status}）：`;
      throw new GatewayHttpError(
        `${prefix}${safeMsg}`,
        res.status,
        typeof payload.blockedBy === 'string' ? payload.blockedBy : undefined,
        typeof payload.code === 'string' ? payload.code : undefined,
      );
    }

    return payload;
  }
}
