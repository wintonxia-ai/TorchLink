import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  ControlPlaneHealthSchema,
  MailboxSyncHealthSchema,
  SessionUserSchema,
  type EscapeHatchProviderCard,
} from '@torchlink/core-sdk';
import {
  authenticateRequest,
  enforceAuthEndpointCsrfAndOrigin,
  SESSION_COOKIE_NAME,
  tryAuthenticateRequest,
  type SecurityOptions,
} from '../auth/security';
import type { SelfHostedMailKernelAdapter } from '../kernel/types';
import type { BffStore } from '../store/types';

export interface AuthHealthRouteDeps {
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  security: SecurityOptions;
  escapeCardOverride?: EscapeHatchProviderCard;
}

const LoginBodySchema = z.object({
  username: z.string().trim().min(1),
  password: z.string().min(1),
});

export function buildSelfHostedEscapeCard(override?: EscapeHatchProviderCard): EscapeHatchProviderCard {
  if (override) return override;
  const webmailUrl =
    process.env.BFF_ESCAPE_WEBMAIL_URL?.trim() ||
    'https://escape-webmail.zone-b.company.example/roundcube/';
  const adminConsoleUrl =
    process.env.BFF_ESCAPE_ADMIN_URL?.trim() ||
    'https://mail-admin.zone-a.company.example:8080/';
  return {
    providerName: '自建 Stalwart 邮局 · 备故障域独立人工逃生入口（Zone-B）',
    webmailUrl,
    adminConsoleUrl,
    emergencySteps: [
      '控制面（BFF）离线不代表自建 Stalwart 邮局已停收或 Bot 已停发；主备故障域进程物理隔离，25 端口持续收信 0 退信。',
      '主站不可用时，值班人可在 15 分钟内通过备故障域独立只读逃生入口（直连备站本地可读副本，不依赖主站 mx1、BFF 与炬灵登录）核查故障期新信与历史原文、期限、冻结及在途记录，并在 30 分钟内经客户自有 SmartHost 从原岗位地址安全人工回复。',
      '极端灾难需还原历史交接上下文时，请从异地对象存储下载签名加密包并用离线 torchlink-handover-cli（2-of-3 门限）解密；本逃生卡零明文密码、零私钥、零底价信息。',
    ],
    cachedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
    note: '双故障域独立逃生卡（零明文凭据 · 含离线 torchlink-handover-cli 指引）',
  };
}

export function registerAuthAndHealthRoutes(
  app: FastifyInstance,
  deps: AuthHealthRouteDeps,
): void {
  const { store, kernel, security } = deps;
  const escapeCard = buildSelfHostedEscapeCard(deps.escapeCardOverride);

  // Stage 1 standalone login -> enforces allowlisted Origin + client/CSRF header, sets HttpOnly Cookie
  app.post('/api/v1/auth/login', async (request, reply) => {
    if (!enforceAuthEndpointCsrfAndOrigin(request, reply, security)) return;

    const parsed = LoginBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '请输入用户名与密码',
      });
    }

    const principal = await store.findPrincipalByUsername(parsed.data.username);
    if (!principal || !store.verifyPrincipalPassword(principal, parsed.data.password)) {
      return reply.code(401).send({
        code: '401_UNAUTHENTICATED',
        message: '用户名或密码错误',
      });
    }

    const session = await store.createSession(principal);
    const sessionUser = await store.toSessionUser(principal);

    reply.setCookie(SESSION_COOKIE_NAME, session.sessionId, {
      httpOnly: true,
      sameSite: 'lax',
      secure: security.cookieSecure ?? false,
      path: '/',
      maxAge: 8 * 60 * 60,
    });

    await store.appendAuditEvent({
      scope: {
        tenantId: principal.tenant_id,
        legalEntityId: principal.legal_entity_id,
        projectId: principal.project_id,
      },
      actorPrincipalId: principal.principal_id,
      eventType: 'auth.login',
      resourceType: 'session',
      resourceId: 'session_created',
      payload: {
        username: principal.username,
        primaryRole: principal.primaryRole,
        authMode: 'httponly_cookie',
      },
    });

    return reply.code(200).send({
      authenticated: true,
      csrfToken: session.csrfToken,
      oidcReadyProfile: {
        corp_email: principal.corp_email,
        emp_no: principal.emp_no,
        oidc_subject: principal.oidc_subject,
      },
      user: SessionUserSchema.parse(sessionUser),
    });
  });

  // Logout -> enforces allowlisted Origin + CSRF/client header
  app.post('/api/v1/auth/logout', async (request, reply) => {
    const rawSessionId = request.cookies?.[SESSION_COOKIE_NAME];
    const existing = rawSessionId ? await store.getSession(rawSessionId) : null;
    if (!enforceAuthEndpointCsrfAndOrigin(request, reply, security, existing?.csrfToken)) return;

    if (rawSessionId) {
      await store.revokeSession(rawSessionId);
    }
    reply.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    return reply.code(200).send({ authenticated: false, message: '已安全退出登录' });
  });

  app.get('/api/v1/auth/session', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    const sessionUser = await store.toSessionUser(auth.principal);
    const authMode = auth.authSource === 'host_assertion' ? 'host_assertion' : 'httponly_cookie';
    sessionUser.auth_mode = authMode;
    return reply.code(200).send({
      authenticated: true,
      auth_mode: authMode,
      csrfToken: auth.session.csrfToken,
      primaryRole: auth.principal.primaryRole,
      oidcReadyProfile: {
        corp_email: auth.principal.corp_email,
        emp_no: auth.principal.emp_no,
        oidc_subject: auth.principal.oidc_subject,
      },
      user: SessionUserSchema.parse(sessionUser),
    });
  });

  // 1. GET /api/v1/session/me (HttpDataAdapter contract; returns csrfToken to rehydrate memory after F5 refresh)
  app.get('/api/v1/session/me', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    const sessionUser = await store.toSessionUser(auth.principal);
    if (auth.authSource === 'host_assertion') {
      sessionUser.auth_mode = 'host_assertion';
    }
    reply.header('X-CSRF-Token', auth.session.csrfToken);
    return reply.code(200).send({
      ...SessionUserSchema.parse(sessionUser),
      csrfToken: auth.session.csrfToken,
    });
  });

  // 2a. GET /api/v1/health
  // Unauthenticated callers ONLY receive minimal liveness status ({ status: 'ok' | 'degraded' });
  // internal topology (admin URLs, directory watermarks, trustedAuthservId) requires authentication.
  app.get('/api/v1/health', async (request, reply) => {
    const [dbOk, kernelProbe] = await Promise.all([store.ping(), kernel.probeHealth()]);
    const auth = await tryAuthenticateRequest(request, store, security);

    if (!auth) {
      return reply.code(200).send({
        status: dbOk && kernelProbe.healthy ? 'ok' : 'degraded',
      });
    }

    let watermarks: Awaited<ReturnType<SelfHostedMailKernelAdapter['getDirectoryWatermarks']>> = [];
    try {
      watermarks = await kernel.getDirectoryWatermarks(auth.principal.mailboxAddress);
    } catch {
      watermarks = [];
    }
    const overallStatus = dbOk && kernelProbe.healthy ? 'healthy' : 'degraded';

    return reply.code(200).send({
      status: overallStatus,
      checkedAt: new Date().toISOString(),
      controlPlane: {
        status: dbOk ? 'healthy' : 'degraded',
        storageBackend: store.backend,
        processDecoupledFromMailKernel: true,
      },
      mailKernel: {
        kernelId: kernel.kernelId,
        kernelName: kernelProbe.kernelName,
        protocol: kernelProbe.protocol,
        status: kernelProbe.healthy ? 'healthy' : 'offline',
        latencyMs: kernelProbe.latencyMs,
        detail: kernelProbe.detail,
        trustedAuthservId: kernel.trustedAuthservId,
      },
      directoryWatermarks: watermarks,
      escapeCard,
      offlineHandoverCliGuide: {
        commandTemplate:
          'torchlink-handover-cli decrypt --package <pkg>.tlpkg --shares 2-of-3 --key-file /secure/offline-custodian.key --out ./handover-review/',
        containsPlaintextSecrets: false,
      },
    });
  });

  // 2b. GET /api/v1/health/control-plane (Authenticated HttpDataAdapter contract; prevents unauthenticated admin URL disclosure)
  app.get('/api/v1/health/control-plane', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const [dbOk, kernelProbe] = await Promise.all([store.ping(), kernel.probeHealth()]);
    const status = dbOk && kernelProbe.healthy ? 'healthy' : 'degraded';
    const payload = ControlPlaneHealthSchema.parse({
      status,
      lastHeartbeatAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      latencyMs: kernelProbe.latencyMs,
      offlineMessage:
        status === 'healthy'
          ? undefined
          : '控制面或自建邮局内核存在降级，请参考备故障域独立人工逃生卡核查',
      escapeCard,
    });
    return reply.code(200).send(payload);
  });

  // 3. GET /api/v1/mailboxes/:id/sync-health (HttpDataAdapter contract; ops_admin allowed)
  app.get<{ Params: { id: string } }>(
    '/api/v1/mailboxes/:id/sync-health',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      const syncHealth = await kernel.getMailboxSyncHealth(
        request.params.id,
        auth.principal.mailboxAddress,
      );
      return reply.code(200).send(MailboxSyncHealthSchema.parse(syncHealth));
    },
  );
}
