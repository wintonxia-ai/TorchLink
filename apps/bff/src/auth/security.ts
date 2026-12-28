import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { BffStore, IsolationScope, PrincipalRecord, SessionRecord } from '../store/types';
import {
  buildHostAssertionPrincipal,
  HOST_ASSERTION_HEADER,
  HostAssertionReplayCache,
  verifyHostAssertionJwt,
} from './host-assertion';

export const SESSION_COOKIE_NAME = 'tl_session';

export interface AuthContext {
  session: SessionRecord;
  principal: PrincipalRecord;
  scope: IsolationScope;
  authSource?: 'cookie_session' | 'host_assertion';
}

export interface SecurityOptions {
  allowedOrigins?: string[];
  cookieSecure?: boolean;
  /** Required for /api/v1/internal/bot-gateway/execute; missing secret fails closed */
  botGatewaySharedSecret?: string;
  /** V2.5: HS256 shared secret for server-to-server X-TorchLink-Host-Assertion JWT */
  hostAssertionSecret?: string;
  /** V2.5: Legacy single Ed25519 PEM public key for server-to-server X-TorchLink-Host-Assertion JWT */
  hostAssertionPublicKeyPem?: string;
  /** V2.10: Multi-kid Ed25519 PEM public key map for server-to-server X-TorchLink-Host-Assertion JWT */
  hostAssertionPublicKeysByKid?: Record<string, string>;
  /** V2.10: Disable fallback to single public key when JWT header omits kid */
  hostAssertionDisableKidlessFallback?: boolean;
  /** V2.10: Optional strict allowlist for JWT `iss` claim */
  hostAssertionAllowedIssuers?: string[];
  /** V2.10: Optional strict allowlist for JWT `aud` claim */
  hostAssertionAllowedAudiences?: string[];
  /** V2.5: Single-use JTI anti-replay cache (auto-created per BFF server instance) */
  hostAssertionReplayCache?: HostAssertionReplayCache;
  /** External RSA public key PEM for wrapping handover ops.cipher DEK (ZERO private key in BFF) */
  handoverOpsPublicKeyPem?: string;
  /** External RSA public key PEM for wrapping handover sensitive.cipher DEK (2-of-3 quorum) */
  handoverSensitivePublicKeyPem?: string;
  /** Fixed Ed25519 signing keypair for detached metadata signatures (offline verification) */
  handoverSigningPrivateKeyPem?: string;
  handoverSigningPublicKeyPem?: string;
  /**
   * When true, autonomous Bot outbound sends via `/api/v1/internal/bot-gateway/execute`
   * (`send_email` / `reply_thread` / `send_reply`, plus external `confirm_calendar_invitation`)
   * are fail-closed blocked (HTTP 423) and email sends are saved as drafts for human review
   * until unlocked after restart reconciliation.
   */
  autoSendLockedOnBoot?: boolean;
}

/**
 * Resolves `BFF_AUTO_SEND_LOCKED_ON_BOOT` fail-closed:
 * - Explicit `'true'` -> `true`
 * - Explicit `'false'` -> `false`
 * - Unset -> `true` when `NODE_ENV === 'production'`, otherwise `false`
 */
export function resolveAutoSendLockedOnBoot(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.BFF_AUTO_SEND_LOCKED_ON_BOOT?.trim().toLowerCase();
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  return env.NODE_ENV === 'production';
}

const fallbackReplayCache = new HostAssertionReplayCache();

function getReplayCache(options: SecurityOptions): HostAssertionReplayCache {
  if (!options.hostAssertionReplayCache) {
    options.hostAssertionReplayCache = new HostAssertionReplayCache();
  }
  return options.hostAssertionReplayCache ?? fallbackReplayCache;
}

async function resolveHostAssertionContext(
  rawHeader: string | string[],
  store: BffStore,
  options: SecurityOptions,
): Promise<
  | { ok: true; context: AuthContext }
  | {
      ok: false;
      status: 401 | 403 | 503;
      code: '401_UNAUTHENTICATED' | '403_FORBIDDEN' | 'HTTP_ERROR';
      reason?: string;
      message: string;
    }
> {
  if (typeof rawHeader !== 'string' || rawHeader.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      message: '宿主 SSO 断言头格式无效',
    };
  }

  const verified = verifyHostAssertionJwt(
    rawHeader,
    {
      hostAssertionSecret: options.hostAssertionSecret,
      hostAssertionPublicKeyPem: options.hostAssertionPublicKeyPem,
      hostAssertionPublicKeysByKid: options.hostAssertionPublicKeysByKid,
      hostAssertionDisableKidlessFallback: options.hostAssertionDisableKidlessFallback,
      hostAssertionAllowedIssuers: options.hostAssertionAllowedIssuers,
      hostAssertionAllowedAudiences: options.hostAssertionAllowedAudiences,
    },
    getReplayCache(options),
  );
  if (!verified.ok) {
    return {
      ok: false,
      status: verified.status,
      code: verified.code,
      message: verified.message,
    };
  }

  const { claims } = verified;
  const existing = await store.findPrincipalBySubjectInScope(
    claims.tenantId,
    claims.legalEntityId,
    claims.sub,
  );
  let enterpriseOrgName: string | null = null;
  if (!claims.orgName) {
    try {
      const profile = await store.getEnterpriseProfile(claims.tenantId, claims.legalEntityId);
      const candidate = profile?.orgName?.trim();
      if (candidate && candidate !== '未命名企业' && candidate !== '企业主体') {
        enterpriseOrgName = candidate;
      }
    } catch {
      enterpriseOrgName = null;
    }
  }
  const principal = buildHostAssertionPrincipal(claims, existing, enterpriseOrgName);
  const ensured = await store.ensureHostAssertionShadowPrincipal(principal);
  if (!ensured.ok) {
    return {
      ok: false,
      status: ensured.status,
      code: ensured.code,
      reason: ensured.reason,
      message: ensured.message,
    };
  }
  if (ensured.principalId !== principal.principal_id) {
    principal.principal_id = ensured.principalId;
  }
  const scope: IsolationScope = {
    tenantId: principal.tenant_id,
    legalEntityId: principal.legal_entity_id,
    projectId: principal.project_id,
  };
  const session: SessionRecord = {
    sessionId: `host_assertion:${claims.jti}`,
    principalId: principal.principal_id,
    tenantId: scope.tenantId,
    legalEntityId: scope.legalEntityId,
    csrfToken: `host_assertion_${claims.jti}`,
    authMode: 'httponly_cookie',
    createdAt: new Date(claims.iat * 1000).toISOString(),
    expiresAt: new Date(claims.exp * 1000).toISOString(),
  };

  return {
    ok: true,
    context: {
      session,
      principal,
      scope,
      authSource: 'host_assertion',
    },
  };
}

export function hashSessionId(rawSessionId: string): string {
  return crypto.createHash('sha256').update(rawSessionId, 'utf8').digest('hex');
}

export function timingSafeSecretEqual(provided: string, expected: string): boolean {
  const digestA = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

export function isOpsAdmin(principal: PrincipalRecord): boolean {
  return principal.primaryRole === 'ops_admin' || principal.roles.includes('ops_admin');
}

export function isApprovalManager(principal: PrincipalRecord): boolean {
  return (
    principal.primaryRole === 'manager' ||
    principal.roles.includes('procurement_manager') ||
    principal.roles.includes('approval_lead')
  );
}

export function isAllowedOrigin(origin: string | undefined, allowedOrigins?: string[]): boolean {
  if (!origin) return true;
  if (allowedOrigins && allowedOrigins.length > 0) {
    return allowedOrigins.includes(origin);
  }
  try {
    const parsed = new URL(origin);
    return (
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname.endsWith('.acme.example')
    );
  } catch {
    return false;
  }
}

/**
 * Enforces allowlisted Origin + custom client/CSRF header on public mutating auth endpoints
 * (/api/v1/auth/login and /api/v1/auth/logout).
 */
export function enforceAuthEndpointCsrfAndOrigin(
  request: FastifyRequest,
  reply: FastifyReply,
  options: SecurityOptions,
  expectedCsrfToken?: string,
): boolean {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, options.allowedOrigins)) {
    reply.code(403).send({
      code: '403_FORBIDDEN',
      message: '请求来源（Origin）不在受信任白名单内，已触发 CSRF/Origin 防护拦截',
    });
    return false;
  }

  const csrfHeader = request.headers['x-csrf-token'];
  const clientHeader = request.headers['x-torchlink-client'];
  const csrfMatched =
    expectedCsrfToken !== undefined &&
    typeof csrfHeader === 'string' &&
    timingSafeSecretEqual(csrfHeader, expectedCsrfToken);
  const customClientHeaderPresent =
    typeof clientHeader === 'string' && clientHeader.trim().length > 0;

  if (!csrfMatched && !customClientHeaderPresent) {
    reply.code(403).send({
      code: '403_FORBIDDEN',
      message: '认证写操作必须携带受控客户端标识头或有效 CSRF 令牌',
    });
    return false;
  }
  return true;
}

/**
 * Attempts to resolve an authenticated context without sending an error response
 * (used for /api/v1/health where unauthenticated requests get minimal liveness only).
 */
export async function tryAuthenticateRequest(
  request: FastifyRequest,
  store: BffStore,
  options: SecurityOptions,
): Promise<AuthContext | null> {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, options.allowedOrigins)) {
    return null;
  }

  const hostAssertionHeader = request.headers[HOST_ASSERTION_HEADER];
  if (hostAssertionHeader !== undefined) {
    const resolved = await resolveHostAssertionContext(hostAssertionHeader, store, options);
    return resolved.ok ? resolved.context : null;
  }

  const sessionId = request.cookies?.[SESSION_COOKIE_NAME];
  if (!sessionId) return null;

  const session = await store.getSession(sessionId);
  if (!session) return null;

  const principal = await store.findPrincipalById(session.principalId);
  if (!principal || principal.status !== 'active') return null;

  return {
    session,
    principal,
    scope: {
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      projectId: principal.project_id,
    },
    authSource: 'cookie_session',
  };
}

export async function authenticateRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  store: BffStore,
  options: SecurityOptions,
): Promise<AuthContext | null> {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, options.allowedOrigins)) {
    reply.code(403).send({
      code: '403_FORBIDDEN',
      message: '请求来源（Origin）不在受信任白名单内，已触发 CSRF/Origin 防护拦截',
    });
    return null;
  }

  // V2.5: Server-to-server signed Host SSO Assertion channel (fail-closed; NEVER trusts raw x-tenant-id/x-user-id)
  const hostAssertionHeader = request.headers[HOST_ASSERTION_HEADER];
  if (hostAssertionHeader !== undefined) {
    const resolved = await resolveHostAssertionContext(hostAssertionHeader, store, options);
    if (!resolved.ok) {
      reply.code(resolved.status).send({
        code: resolved.code,
        ...(resolved.reason ? { reason: resolved.reason } : {}),
        message: resolved.message,
      });
      return null;
    }
    return resolved.context;
  }

  const sessionId = request.cookies?.[SESSION_COOKIE_NAME];
  if (!sessionId) {
    reply.code(401).send({
      code: '401_UNAUTHENTICATED',
      message: '未登录或 HttpOnly 会话 Cookie 缺失，请先登录',
    });
    return null;
  }

  const session = await store.getSession(sessionId);
  if (!session) {
    reply.code(401).send({
      code: '401_UNAUTHENTICATED',
      message: '登录会话已失效或已登出，请重新登录',
    });
    return null;
  }

  // CSRF defense on mutating HTTP methods
  const method = request.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    const csrfHeader = request.headers['x-csrf-token'];
    const clientHeader = request.headers['x-torchlink-client'];
    const csrfMatched =
      typeof csrfHeader === 'string' && timingSafeSecretEqual(csrfHeader, session.csrfToken);
    const customClientHeaderPresent =
      typeof clientHeader === 'string' && clientHeader.trim().length > 0;

    if (!csrfMatched && !customClientHeaderPresent) {
      reply.code(403).send({
        code: '403_FORBIDDEN',
        message: '缺少合法 CSRF 令牌或受控客户端标识头，已拦截写操作',
      });
      return null;
    }
  }

  const principal = await store.findPrincipalById(session.principalId);
  if (!principal || principal.status !== 'active') {
    reply.code(401).send({
      code: '401_UNAUTHENTICATED',
      message: '主体账号不可用或已被禁用',
    });
    return null;
  }

  return {
    session,
    principal,
    scope: {
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      projectId: principal.project_id,
    },
    authSource: 'cookie_session',
  };
}

/**
 * Hard RBAC control: ops_admin is strictly forbidden (403 Forbidden) from reading
 * mail bodies, attachments, commercial pricing quotes, drafts, or calendar details.
 */
export function forbidOpsAdminSensitiveRead(
  auth: AuthContext,
  reply: FastifyReply,
  resourceLabel: string,
): boolean {
  if (isOpsAdmin(auth.principal)) {
    reply.code(403).send({
      code: '403_FORBIDDEN',
      message: `运维管理员（ops_admin）物理禁止读取${resourceLabel}、邮件正文、附件及商业底价敏感字段`,
    });
    return true;
  }
  return false;
}
