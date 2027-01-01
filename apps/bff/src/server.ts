import { GatewayBackedKernelAdapter, type Publisher } from './kernel/gateway';
import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import type { EscapeHatchProviderCard } from '@torchlink/core-sdk';
import { isAllowedOrigin, type SecurityOptions } from './auth/security';
import {
  HostAssertionReplayCache,
  validateHostAssertionKeyConfig,
} from './auth/host-assertion';
import { InMemoryStalwartAdapter } from './kernel/in-memory-stalwart-adapter';
import type { SelfHostedMailKernelAdapter } from './kernel/types';
import { registerBotInbound } from './routes/bot-inbound';
import { WebhookStore } from './store/bot-inbound-webhooks';
import { PgBffStore } from './store/pg-store';
import { BotInbound } from './webhooks/bot-inbound';
import { decodeSvixSecret } from './webhooks/svix-verify';
import { registerAiRoutes } from './routes/ai';
import { registerAuthAndHealthRoutes } from './routes/auth-health';
import { registerBotGatewayRoutes } from './routes/bot-gateway';
import { registerBotRoutes } from './routes/bots';
import { registerCalendarRoutes } from './routes/calendar';
import { registerContactsRoutes } from './routes/contacts';
import { registerEnterpriseRoutes } from './routes/enterprise';
import {
  registerInboundWebhookRoutes,
  type InboundWebhookConfig,
} from './routes/inbound-webhook';
import { registerMailRoutes } from './routes/mail';
import { InMemoryTransactionalStore } from './store/in-memory-store';
import type { BffStore } from './store/types';
import {
  InboundMailWebhookDispatcher,
  type InboundMailWebhookDispatcherOptions,
} from './webhooks/inbound-mail-notifier';
import { ResendInboundClient } from './webhooks/resend-inbound-client';

export interface CreateBffServerOptions {
  store?: BffStore;
  kernel?: SelfHostedMailKernelAdapter;
  security?: SecurityOptions;
  escapeCardOverride?: EscapeHatchProviderCard;
  /** Optional custom fetch injected into AI routes for deterministic testing (P1-5) */
  aiFetchImpl?: typeof fetch;
  /** Optional V2.3 inbound webhook configuration (Resend Receiving + Svix HMAC-SHA256) */
  inboundWebhook?: InboundWebhookConfig;
  /** Optional V2.23 per-mailbox real-time outbound webhook push dispatcher or options */
  inboundMailNotifier?: InboundMailWebhookDispatcher | InboundMailWebhookDispatcherOptions;
  /** V2.15: Max allowed attachment download bytes (default 25 MiB = 26214400) */
  maxAttachmentDownloadBytes?: number;
  /** V2.15: Per-(tenantId, principalId) sliding-window attachment download limit per minute (default 60) */
  attachmentDownloadRateLimitPerMin?: number;
  /** V2.15 P1-2: Lease timeout (ms) for stale status_code=0 idempotency placeholders (default 120_000) */
  idempotencyInProgressTtlMs?: number;
  publishMailbox?: Publisher;
  logger?: boolean;
}

export interface BffServerContext {
  app: FastifyInstance;
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  inboundMailNotifier?: InboundMailWebhookDispatcher;
}

/**
 * Creates the TorchLink BFF Fastify server exposing all 11 @torchlink/http-adapter
 * REST contract groups, Stage 1 HttpOnly Cookie auth (OIDC-ready), hard RBAC (ops_admin 403),
 * Bot zero-direct-credential gateway, and pluggable Stalwart JMAP/CalDAV/Management kernel.
 *
 * Security invariants:
 * - Strict CORS allowlist (disallowed Origins NEVER receive Allow-Origin/Allow-Credentials)
 * - Zero role-switch endpoints in production
 * - Zero test/fault-injection endpoints exposed over HTTP
 * - Zero private keys stored or accepted for online handover decryption
 */
export async function createBffServer(
  options: CreateBffServerOptions = {},
): Promise<BffServerContext> {
  const store = options.store ?? new InMemoryTransactionalStore();
  const kernel = await GatewayBackedKernelAdapter(store, options.kernel ?? new InMemoryStalwartAdapter());
  const enabled = /^(1|true)$/i.test(process.env.BFF_W25_ENABLED ?? '');
  const active = enabled && !options.inboundMailNotifier &&
    !process.env.BFF_BOT_INBOUND_WEBHOOK_MAP_JSON?.trim();
  const inboundMailNotifier = enabled ? undefined :
    options.inboundMailNotifier instanceof InboundMailWebhookDispatcher
      ? options.inboundMailNotifier
      : options.inboundMailNotifier
        ? new InboundMailWebhookDispatcher({
            ...options.inboundMailNotifier,
            store: options.inboundMailNotifier.store ?? store,
          })
        : undefined;
  const validatedHostAssertionKeys = options.security
    ? validateHostAssertionKeyConfig(options.security)
    : {};
  const security: SecurityOptions = {
    ...options.security,
    autoSendLockedOnBoot:
      options.security?.autoSendLockedOnBoot ??
      process.env.BFF_AUTO_SEND_LOCKED_ON_BOOT?.trim().toLowerCase() === 'true',
    ...(validatedHostAssertionKeys.hostAssertionPublicKeyPem
      ? { hostAssertionPublicKeyPem: validatedHostAssertionKeys.hostAssertionPublicKeyPem }
      : {}),
    ...(validatedHostAssertionKeys.hostAssertionPublicKeysByKid
      ? { hostAssertionPublicKeysByKid: validatedHostAssertionKeys.hostAssertionPublicKeysByKid }
      : {}),
    hostAssertionReplayCache:
      options.security?.hostAssertionReplayCache ?? new HostAssertionReplayCache(),
  };

  const resendInboundClient = new ResendInboundClient({
    apiKey: options.inboundWebhook?.resendApiKey,
    apiKeyFile: options.inboundWebhook?.resendApiKeyFile,
    baseUrl: options.inboundWebhook?.resendApiBaseUrl,
    fetchImpl: options.inboundWebhook?.fetchImpl,
    downloadFetchImpl: options.inboundWebhook?.downloadFetchImpl,
    dnsLookup: options.inboundWebhook?.dnsLookup,
    allowUnsafeLoopbackForTest: options.inboundWebhook?.allowUnsafeLoopbackForTest,
    timeoutMs: options.inboundWebhook?.timeoutMs,
  });

  const ready = () => active && Boolean(decodeSvixSecret(options.inboundWebhook?.webhookSecret)) &&
    resendInboundClient.canNotify();
  const notificationStore = store instanceof PgBffStore && store.notificationPool
    ? new WebhookStore(store.notificationPool())
    : undefined;
  if (active) await notificationStore?.prepare();
  const notifications = notificationStore ? new BotInbound(notificationStore, ready) : undefined;
  const app = Fastify({
    logger: options.logger ? {
      serializers: {
        req: (request: { method: string }) => ({ method: request.method }),
        res: (reply: { statusCode: number }) => ({ statusCode: reply.statusCode }),
        err: () => ({ type: 'Error', message: '', stack: '' }),
      },
    } : false,
  });

  const unsubscribe = store instanceof PgBffStore && notifications
    ? store.onBotInvalidated(botId => notifications.cancel(botId))
    : undefined;
  app.addHook('preClose', async () => {
    unsubscribe?.();
    await notifications?.close();
  });
  app.addHook('onClose', async () => {
    resendInboundClient.close();
    if (inboundMailNotifier) {
      inboundMailNotifier.close();
    }
  });

  await app.register(cookie);

  // Strict allowlist CORS + security headers: NEVER reflect disallowed Origins
  app.addHook('onSend', async (request, reply, payload) => {
    const origin = request.headers.origin;
    if (origin && isAllowedOrigin(origin, security.allowedOrigins)) {
      reply.header('Access-Control-Allow-Origin', origin);
      reply.header('Access-Control-Allow-Credentials', 'true');
      reply.header(
        'Access-Control-Expose-Headers',
        'X-CSRF-Token,Content-Disposition,X-TorchLink-Attachment-Sha256,ETag,Retry-After',
      );
      reply.header('Vary', 'Origin');
    } else if (origin) {
      reply.removeHeader('Access-Control-Allow-Origin');
      reply.removeHeader('Access-Control-Allow-Credentials');
      reply.header('Vary', 'Origin');
    }
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    return payload;
  });

  // Preflight OPTIONS strictly rejects disallowed Origins with 403 and zero CORS headers
  app.options('*', async (request, reply) => {
    const origin = request.headers.origin;
    if (origin && !isAllowedOrigin(origin, security.allowedOrigins)) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: 'CORS 预检被拒绝：请求来源（Origin）不在受信任白名单内',
      });
    }
    if (origin) {
      reply.header('Access-Control-Allow-Origin', origin);
      reply.header('Access-Control-Allow-Credentials', 'true');
      reply.header('Access-Control-Allow-Methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS');
      reply.header(
        'Access-Control-Allow-Headers',
        'Content-Type,X-TorchLink-Client,X-CSRF-Token,Idempotency-Key,If-None-Match',
      );
      reply.header(
        'Access-Control-Expose-Headers',
        'X-CSRF-Token,Content-Disposition,X-TorchLink-Attachment-Sha256,ETag,Retry-After',
      );
      reply.header('Vary', 'Origin');
    }
    return reply.code(204).send();
  });

  registerAuthAndHealthRoutes(app, {
    store,
    kernel,
    security,
    escapeCardOverride: options.escapeCardOverride,
  });
  registerMailRoutes(app, {
    store,
    kernel,
    security,
    resendInboundClient,
    maxAttachmentDownloadBytes: options.maxAttachmentDownloadBytes,
    attachmentDownloadRateLimitPerMin: options.attachmentDownloadRateLimitPerMin,
    idempotencyInProgressTtlMs: options.idempotencyInProgressTtlMs,
    inboundMailNotifier,
  });
  registerCalendarRoutes(app, {
    store,
    kernel,
    security,
    idempotencyInProgressTtlMs: options.idempotencyInProgressTtlMs,
    inboundMailNotifier,
  });
  registerContactsRoutes(app, { store, security });
  registerEnterpriseRoutes(app, { store, security });
  registerBotRoutes(app, {
    publishMailbox: options.publishMailbox,
    store,
    kernel,
    security,
    idempotencyInProgressTtlMs: options.idempotencyInProgressTtlMs,
  });
  registerBotGatewayRoutes(app, {
    store,
    kernel,
    security,
    resendInboundClient,
    maxAttachmentDownloadBytes: options.maxAttachmentDownloadBytes,
    attachmentDownloadRateLimitPerMin: options.attachmentDownloadRateLimitPerMin,
    idempotencyInProgressTtlMs: options.idempotencyInProgressTtlMs,
    inboundMailNotifier,
  });
  registerAiRoutes(app, { store, security, fetchImpl: options.aiFetchImpl });
  await registerBotInbound(app, store, security, notifications);
  await registerInboundWebhookRoutes(app, {
    store,
    config: options.inboundWebhook,
    resendInboundClient,
    notifications: active ? notifications : undefined,
    inboundMailNotifier,
  });

  return {
    app,
    store,
    kernel,
    ...(inboundMailNotifier ? { inboundMailNotifier } : {}),
  };
}
