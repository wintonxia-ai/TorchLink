import fs from 'node:fs';
import { loadHostAssertionVerificationConfigFromEnv } from './auth/host-assertion';
import { resolveAutoSendLockedOnBoot } from './auth/security';
import { validateCertEncryptionKeyStartup } from './crypto/bot-certificate';
import {
  parseStalwartServiceAuthByMailboxJson,
  StalwartKernelAdapter,
} from './kernel/stalwart-kernel-adapter';
import { InMemoryStalwartAdapter } from './kernel/in-memory-stalwart-adapter';
import { PgBffStore } from './store/pg-store';
import { InMemoryTransactionalStore } from './store/in-memory-store';
import { parseAttachmentDownloadConfigFromEnv } from './routes/mail';
import { createBffServer } from './server';
import { parseInboundMailWebhookConfigFromEnv } from './webhooks/inbound-mail-notifier';

function readOptionalPem(filePath?: string): string | undefined {
  if (!filePath) return undefined;
  return fs.readFileSync(filePath, 'utf8');
}

async function main(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';
  const botGatewaySharedSecret = process.env.BFF_BOT_GATEWAY_SECRET?.trim();
  if (isProd && (!botGatewaySharedSecret || botGatewaySharedSecret.length < 16)) {
    throw new Error(
      'Fail-closed startup abort: BFF_BOT_GATEWAY_SECRET (>=16 chars) is required in production.',
    );
  }
  // P0-1: Fail-closed if NODE_ENV=production or DATABASE_URL is configured without a persistent >=32-char cert key
  validateCertEncryptionKeyStartup(process.env);

  const port = Number(process.env.BFF_PORT ?? 8787);
  const host = process.env.BFF_HOST ?? '127.0.0.1';

  const store = process.env.DATABASE_URL
    ? new PgBffStore(process.env.DATABASE_URL)
    : new InMemoryTransactionalStore();

  let caldavPrincipalMap: Record<string, string> | undefined;
  if (process.env.STALWART_CALDAV_PRINCIPAL_MAP) {
    try {
      const parsed = JSON.parse(process.env.STALWART_CALDAV_PRINCIPAL_MAP) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        caldavPrincipalMap = Object.fromEntries(
          Object.entries(parsed as Record<string, unknown>).filter(
            (entry): entry is [string, string] => typeof entry[1] === 'string' && entry[1].trim().length > 0,
          ),
        );
      }
    } catch {
      caldavPrincipalMap = undefined;
    }
  }

  // P2-3: Fail-closed startup parse for non-empty STALWART_SERVICE_AUTH_BY_MAILBOX_JSON (never silently swallow errors)
  let serviceAuthByMailbox: Record<string, string> | undefined;
  if (process.env.STALWART_SERVICE_AUTH_BY_MAILBOX_JSON?.trim()) {
    serviceAuthByMailbox = parseStalwartServiceAuthByMailboxJson(
      process.env.STALWART_SERVICE_AUTH_BY_MAILBOX_JSON,
    );
  }

  const kernel = process.env.STALWART_BASE_URL
    ? new StalwartKernelAdapter({
        baseUrl: process.env.STALWART_BASE_URL,
        serviceAuthHeader: process.env.STALWART_SERVICE_AUTH_HEADER ?? '',
        serviceAuthByMailbox,
        adminAuthHeader: process.env.STALWART_ADMIN_AUTH_HEADER ?? '',
        trustedAuthservId: process.env.STALWART_TRUSTED_AUTHSERV_ID ?? 'mx1.bot.company.example',
        caldavPrincipalMap,
      })
    : new InMemoryStalwartAdapter();

  // V2.10: Strict fail-closed startup parse & Ed25519 validation for single + multi-kid Host Assertion keys
  const hostAssertionConfig = loadHostAssertionVerificationConfigFromEnv(process.env);
  // V2.15: Strict fail-closed startup validation for attachment download size & rate limit config
  const attachmentDownloadConfig = parseAttachmentDownloadConfigFromEnv(process.env);
  // V2.23: Strict fail-closed startup validation for per-mailbox outbound inbound-mail webhooks
  const inboundMailWebhookConfig = /^(1|true)$/i.test(process.env.BFF_W25_ENABLED ?? '')
    ? undefined
    : parseInboundMailWebhookConfigFromEnv(process.env);

  const { app } = await createBffServer({
    store,
    kernel,
    maxAttachmentDownloadBytes: attachmentDownloadConfig.maxAttachmentDownloadBytes,
    attachmentDownloadRateLimitPerMin: attachmentDownloadConfig.attachmentDownloadRateLimitPerMin,
    ...(inboundMailWebhookConfig ? { inboundMailNotifier: inboundMailWebhookConfig } : {}),
    security: {
      cookieSecure: process.env.BFF_COOKIE_SECURE === 'true',
      autoSendLockedOnBoot: resolveAutoSendLockedOnBoot(process.env),
      allowedOrigins: process.env.BFF_ALLOWED_ORIGINS
        ? process.env.BFF_ALLOWED_ORIGINS.split(',').map((s) => s.trim())
        : undefined,
      botGatewaySharedSecret,
      hostAssertionSecret: hostAssertionConfig.hostAssertionSecret,
      hostAssertionPublicKeyPem: hostAssertionConfig.hostAssertionPublicKeyPem,
      hostAssertionPublicKeysByKid: hostAssertionConfig.hostAssertionPublicKeysByKid,
      hostAssertionDisableKidlessFallback: hostAssertionConfig.hostAssertionDisableKidlessFallback,
      hostAssertionAllowedIssuers: hostAssertionConfig.hostAssertionAllowedIssuers,
      hostAssertionAllowedAudiences: hostAssertionConfig.hostAssertionAllowedAudiences,
      handoverOpsPublicKeyPem: readOptionalPem(process.env.HANDOVER_OPS_PUBLIC_KEY_PATH),
      handoverSensitivePublicKeyPem: readOptionalPem(
        process.env.HANDOVER_SENSITIVE_PUBLIC_KEY_PATH,
      ),
      handoverSigningPrivateKeyPem: readOptionalPem(
        process.env.HANDOVER_SIGNING_PRIVATE_KEY_PATH,
      ),
      handoverSigningPublicKeyPem: readOptionalPem(process.env.HANDOVER_SIGNING_PUBLIC_KEY_PATH),
    },
    inboundWebhook: {
      webhookSecret: process.env.RESEND_WEBHOOK_SECRET,
      resendApiKey: process.env.RESEND_API_KEY,
      resendApiKeyFile: process.env.RESEND_API_KEY_FILE,
      resendApiBaseUrl: process.env.RESEND_API_BASE_URL,
    },
    logger: true,
  });

  await app.listen({ port, host });
  app.log.info(
    `TorchLink BFF listening on http://${host}:${port} (store=${store.backend}, kernel=${kernel.kernelId})`,
  );
}

void main();
