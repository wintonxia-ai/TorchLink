import type { FastifyInstance } from 'fastify';
import { hash } from '../crypto/inbound-url';
import { isValidResendProviderId } from '../utils/attachment-security';
import { extractStrictSingleRfc5322Email as address } from '../utils/inbound-verification';
import { validateAndNormalizeRfcMessageId } from '../utils/mail-header-security';
import type { BotInbound } from '../webhooks/bot-inbound';
import type { BffStore, IsolationScope, ResolvedInboundRecipient } from '../store/types';
import type { DnsLookupFn, InboundMailWebhookDispatcher } from '../webhooks/inbound-mail-notifier';
import {
  extractEmailsList,
  ResendInboundClient,
  ResendInboundClientError,
} from '../webhooks/resend-inbound-client';
import { verifySvixWebhookSignature } from '../webhooks/svix-verify';

export interface InboundWebhookConfig {
  webhookSecret?: string;
  resendApiKey?: string;
  resendApiKeyFile?: string;
  resendApiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  /** Optional custom fetch for Resend attachment `download_url` in unit tests */
  downloadFetchImpl?: typeof fetch;
  /** Optional custom DNS lookup for deterministic SSRF/DNS-rebinding tests */
  dnsLookup?: DnsLookupFn;
  /** Code-only test escape hatch allowing loopback HTTP mock servers in unit tests */
  allowUnsafeLoopbackForTest?: boolean;
  timeoutMs?: number;
  nowSecProvider?: () => number;
}

export interface InboundWebhookRouteDeps {
  store: BffStore;
  config?: InboundWebhookConfig;
  resendInboundClient?: ResendInboundClient;
  notifications?: BotInbound;
  inboundMailNotifier?: InboundMailWebhookDispatcher;
}

interface ResendWebhookEnvelope {
  type?: unknown;
  created_at?: unknown;
  data?: Record<string, unknown>;
}

function dedupeEmailsOrdered(lists: string[][]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const list of lists) {
    for (const raw of list) {
      const lower = raw.trim().toLowerCase();
      if (lower && !seen.has(lower)) {
        seen.add(lower);
        result.push(lower);
      }
    }
  }
  return result;
}

function dedupeRecipientsByScope(
  recipients: ResolvedInboundRecipient[],
): ResolvedInboundRecipient[] {
  const seenScope = new Set<string>();
  const deduped: ResolvedInboundRecipient[] = [];
  for (const rec of recipients) {
    const scopeKey = `${rec.scope.tenantId}::${rec.scope.legalEntityId}::${rec.scope.projectId}`;
    if (!seenScope.has(scopeKey)) {
      seenScope.add(scopeKey);
      deduped.push(rec);
    }
  }
  return deduped;
}

function extractInboundAuthSummary(rawHeaders: Record<string, string>): {
  spf: 'pass' | 'fail' | 'none';
  dkim: 'pass' | 'fail' | 'none';
  dmarc: 'pass' | 'fail' | 'none';
  summary: string;
  e1Eligible: boolean;
} {
  const authHeader = rawHeaders['authentication-results'] ?? '';
  const matchMechanism = (name: 'spf' | 'dkim' | 'dmarc'): 'pass' | 'fail' | 'none' => {
    const re = new RegExp(`\\b${name}=(pass|fail|softfail|hardfail|permerror)\\b`, 'i');
    const m = authHeader.match(re);
    if (!m) return 'none';
    return m[1].toLowerCase() === 'pass' ? 'pass' : 'fail';
  };

  const spf = matchMechanism('spf');
  const dkim = matchMechanism('dkim');
  const dmarc = matchMechanism('dmarc');
  const e1Eligible = spf === 'pass' && dkim === 'pass' && dmarc === 'pass';

  return {
    spf,
    dkim,
    dmarc,
    e1Eligible,
    summary: e1Eligible
      ? 'SPF/DKIM/DMARC 域认证通过（代表权仍需独立核实）。'
      : '已通过签名入站校验落箱（发件方域认证或代表权未经第三方核验）。',
  };
}

/**
 * Registers `POST /api/v1/webhooks/resend/inbound` inside an isolated Fastify encapsulated plugin.
 * - Captures raw unparsed string body ONLY inside this plugin scope (never affects other JSON routes)
 * - Strictly authenticated by Svix HMAC-SHA256 signature (zero Cookie/CSRF/authenticateRequest)
 * - Fail-closed HTTP 503 when signing secret is unconfigured
 * - Retry-safe idempotency: transient 5xx/network upstream failures return HTTP 502 and mark `failed`
 */
export async function registerInboundWebhookRoutes(
  app: FastifyInstance,
  deps: InboundWebhookRouteDeps,
): Promise<void> {
  const { store, config, inboundMailNotifier } = deps;

  const inboundClient =
    deps.resendInboundClient ??
    new ResendInboundClient({
      apiKey: config?.resendApiKey,
      apiKeyFile: config?.resendApiKeyFile,
      baseUrl: config?.resendApiBaseUrl,
      fetchImpl: config?.fetchImpl,
      downloadFetchImpl: config?.downloadFetchImpl,
      dnsLookup: config?.dnsLookup,
      allowUnsafeLoopbackForTest: config?.allowUnsafeLoopbackForTest,
      timeoutMs: config?.timeoutMs,
    });

  await app.register(async function resendInboundWebhookPlugin(instance) {
    // Scoped strictly to this encapsulated plugin: preserve exact raw string for Svix HMAC verification
    instance.addContentTypeParser(
      'application/json',
      { parseAs: 'string' },
      (_request, body, done) => {
        done(null, typeof body === 'string' ? body : body.toString('utf8'));
      },
    );

    instance.post('/api/v1/webhooks/resend/inbound', async (request, reply) => {
      const rawBody =
        typeof request.body === 'string'
          ? request.body
          : Buffer.isBuffer(request.body)
            ? request.body.toString('utf8')
            : '';

      // 1. Verify Svix HMAC-SHA256 signature over exact raw body BEFORE JSON.parse
      const verified = verifySvixWebhookSignature({
        webhookSecret: config?.webhookSecret,
        headers: request.headers as Record<string, string | string[] | undefined>,
        rawBody,
        nowSec: config?.nowSecProvider ? config.nowSecProvider() : undefined,
      });

      if (!verified.ok) {
        return reply.code(verified.statusCode).send({
          ok: false,
          code: verified.code,
          message: verified.message,
        });
      }

      // 2. Parse verified JSON body
      let envelope: ResendWebhookEnvelope;
      try {
        const parsed = JSON.parse(rawBody) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reply.code(400).send({
            ok: false,
            code: 'INVALID_PAYLOAD',
            message: 'Webhook 请求体必须是合法的 JSON 对象',
          });
        }
        envelope = parsed as ResendWebhookEnvelope;
      } catch {
        return reply.code(400).send({
          ok: false,
          code: 'INVALID_JSON',
          message: 'Webhook JSON 解析失败',
        });
      }

      const eventType = typeof envelope.type === 'string' ? envelope.type.trim() : '';
      if (!eventType) {
        return reply.code(400).send({
          ok: false,
          code: 'INVALID_EVENT_TYPE',
          message: '缺少有效的 Webhook 事件类型',
        });
      }

      // 3. Ignore non-email.received events cleanly with HTTP 200
      if (eventType !== 'email.received') {
        return reply.code(200).send({
          ok: true,
          ignored: true,
          eventType,
        });
      }

      const data =
        envelope.data && typeof envelope.data === 'object' && !Array.isArray(envelope.data)
          ? envelope.data
          : undefined;
      const providerEmailId =
        typeof data?.email_id === 'string' && data.email_id.trim()
          ? data.email_id.trim()
          : '';

      if (!providerEmailId) {
        return reply.code(400).send({
          ok: false,
          code: 'MISSING_EMAIL_ID',
          message: 'email.received 事件缺少 data.email_id',
        });
      }

      // 4. Idempotency claim (only status='ingested' blocks redelivery; failed attempts remain retryable)
      const claim = await store.claimInboundWebhookEvent({
        svixId: verified.svixId,
        provider: 'resend',
        eventType,
        providerEmailId,
      });

      if (claim.state === 'duplicate') {
        return reply.code(200).send({
          ok: true,
          duplicate: true,
          svixId: verified.svixId,
          emailId: providerEmailId,
          threadId: claim.existing.matchedThreadId,
        });
      }

      // 5. Fetch full inbound email content from Receiving API
      if (!inboundClient.hasConfiguredApiKey()) {
        await store.finalizeInboundWebhookEvent({
          svixId: verified.svixId,
          status: 'failed',
          detail: 'receiving_api_key_not_configured',
        });
        return reply.code(503).send({
          ok: false,
          code: 'CONFIG_NOT_READY',
          message: '入站拉信凭据未配置（fail-closed）',
        });
      }

      let email;
      try {
        email = await inboundClient.fetchReceivedEmail(providerEmailId);
      } catch (err) {
        const detail =
          err instanceof ResendInboundClientError
            ? `upstream_fetch_failed(status=${err.statusCode ?? 'network'}): ${err.message}`
            : `upstream_fetch_failed: ${err instanceof Error ? err.message : 'unknown'}`;

        await store.finalizeInboundWebhookEvent({
          svixId: verified.svixId,
          status: 'failed',
          detail,
        });

        return reply.code(502).send({
          ok: false,
          code: 'UPSTREAM_FETCH_FAILED',
          retryable: true,
          message: '拉取入站邮件正文失败，已标记待重试状态',
        });
      }

      // 6. Resolve recipient mailbox ownership (priority: received_for -> to -> cc)
      const webhookReceivedFor = extractEmailsList(data?.received_for);
      const webhookTo = extractEmailsList(data?.to);
      const webhookCc = extractEmailsList(data?.cc);

      const priorityReceivedFor = dedupeEmailsOrdered([email.receivedFor, webhookReceivedFor]);
      const fallbackToCc = dedupeEmailsOrdered([email.to, webhookTo, email.cc, webhookCc]);

      let matchedRecipients =
        priorityReceivedFor.length > 0
          ? await store.resolveInboundRecipients(priorityReceivedFor)
          : [];

      if (matchedRecipients.length === 0 && fallbackToCc.length > 0) {
        matchedRecipients = await store.resolveInboundRecipients(fallbackToCc);
      }

      const uniqueScopeTargets = dedupeRecipientsByScope(matchedRecipients);

      if (uniqueScopeTargets.length === 0) {
        await store.finalizeInboundWebhookEvent({
          svixId: verified.svixId,
          status: 'ignored',
          rfcMessageId: email.rfcMessageId,
          detail: 'unmatched_recipient',
        });
        return reply.code(200).send({
          ok: true,
          ignored: true,
          reason: 'unmatched_recipient',
        });
      }

      // 7. Ingest into each matched isolation scope with thread merging & audit trail
      const authSummary = extractInboundAuthSummary(email.rawHeaders);
      const ingestedResults: Array<{
        scopeKey: string;
        scope: IsolationScope;
        recipientMailbox: string;
        threadId: string;
        messageId: string;
        verificationLevel: 'E2' | 'E1' | 'E0';
        mergedIntoExistingThread: boolean;
        matchStrategy: string;
      }> = [];

      try {
        for (const target of uniqueScopeTargets) {
          const result = await store.ingestInboundEmail({
            scope: target.scope,
            recipientKind: target.kind,
            recipientMailbox: target.recipientMailbox,
            mailboxId: target.mailboxId,
            bot: target.bot,
            botDisabledOrRevoked: target.botDisabledOrRevoked,
            provider: 'resend',
            providerEmailId,
            svixId: verified.svixId,
            rfcMessageId: email.rfcMessageId,
            referencedMessageIds: email.referencedMessageIds,
            fromName: email.fromName,
            fromEmail: email.fromEmail,
            to: dedupeEmailsOrdered([email.to, webhookTo]),
            cc: dedupeEmailsOrdered([email.cc, webhookCc]),
            subject: email.subject,
            bodyText: email.bodyText,
            snippet: email.snippet,
            sentAtIso: email.createdAtIso,
            attachments: email.attachments,
            authSummary,
          });

          if (deps.notifications && result.committedBotId && matchedRecipients.length === 1) {
            try {
              const bot = target.bot?.record;
              const original = email.original;
              const { thread, message, matchStrategy } = result;
              const h = email.rawHeaders;
              const signed = Array.isArray(data?.to) ? data.to : [data?.to];
              const single = (v: unknown) => typeof v === 'string' && v.length <= 512 && address(v);
              const from = single(original?.from);
              const mailbox = target.recipientMailbox;
              const { tenantId, legalEntityId, projectId } = target.scope;
              if (
                envelope.type === 'email.received' && data?.email_id === providerEmailId &&
                isValidResendProviderId(providerEmailId) && original?.id === providerEmailId &&
                bot?.status === 'active' && target.kind === 'bot' && !target.botDisabledOrRevoked &&
                target.recipientEpoch && result.committedBotId === bot.id && thread.botId === bot.id &&
                mailbox === bot.mailbox.trim().toLowerCase() && target.mailboxId === `mbx_${bot.id}` &&
                signed.length && signed.length <= 64 && signed.every(value => single(value) === mailbox) &&
                from && from === email.fromEmail && from !== mailbox &&
                from.split('@')[1] !== mailbox.split('@')[1] &&
                from.split('@')[1] !== process.env.OGW_MESSAGE_ID_DOMAIN?.toLowerCase() &&
                (data.from === undefined || single(data.from) === from) &&
                (!('from' in h) || single(h.from) === from) &&
                !/^(mailer-daemon|postmaster|no-?reply|bounce|system)([+.-]|@)/i.test(from) &&
                ![original.returnPath, h['return-path']].some(v => v !== undefined && !single(v)) &&
                !original.excluded && (email.rfcMessageId?.length ?? 0) <= 258 &&
                ['message-id', 'auto-submitted', 'content-type', 'precedence'].every(
                  name => (h[name]?.length ?? 0) <= 4096,
                ) &&
                !/report|delivery-status|disposition-notification/i.test(h['content-type'] ?? '') &&
                !/auto|bulk|junk|list/i.test(h.precedence ?? '') &&
                (!('auto-submitted' in h) || /^no$/i.test(h['auto-submitted'])) &&
                (!email.rfcMessageId || validateAndNormalizeRfcMessageId(email.rfcMessageId)) &&
                (!h['message-id'] || validateAndNormalizeRfcMessageId(h['message-id']) ===
                  validateAndNormalizeRfcMessageId(email.rfcMessageId))
              ) {
                const times = [original.created, envelope.created_at];
                if ('created_at' in data) times.push(data.created_at);
                deps.notifications.tryOffer({
                  key: [tenantId, legalEntityId, projectId, bot.id],
                  epoch: target.recipientEpoch,
                  mailbox: hash(mailbox),
                  fresh: matchStrategy === 'new_thread',
                  threadId: thread.id,
                  messageId: message.id,
                  provider: providerEmailId,
                  times,
                });
              }
            } catch {
              // Notification failures cannot affect ingestion or finalization.
            }
          }

          // V2.23 P2-3: Record canonical bracketed RFC Message-ID in synced_inbound_messages (zero SQL migration)
          // so a BFF restart (clearing in-memory dedupCache) never causes Stalwart JMAP fallback to double-push.
          if (email.rfcMessageId) {
            const bareRfcId = email.rfcMessageId.trim().replace(/^<+/, '').replace(/>+$/, '').trim();
            if (bareRfcId) {
              try {
                await store.markInboundMessageSynced(target.scope, `<${bareRfcId}>`);
              } catch {
                // Best-effort cross-restart dedup marker; never block or fail Resend HTTP 200
              }
            }
          }

          await store.appendAuditEvent({
            scope: target.scope,
            actorPrincipalId: 'system:inbound_webhook',
            eventType: 'mail.inbound.webhook_ingested',
            resourceType: 'mail_thread',
            resourceId: result.thread.id,
            payload: {
              provider: 'resend',
              svixId: verified.svixId,
              providerEmailId,
              rfcMessageId: email.rfcMessageId ?? null,
              recipientMailbox: target.recipientMailbox,
              recipientKind: target.kind,
              botId: target.bot?.record.id ?? null,
              botDisabledOrRevoked: Boolean(target.botDisabledOrRevoked),
              mergedIntoExistingThread: result.mergedIntoExistingThread,
              matchStrategy: result.matchStrategy,
              messageId: result.message.id,
            },
          });

          const inboundMsgLevel = result.message.securitySnapshot?.inboundDomainCheck.level;
          const normalizedVerificationLevel: 'E2' | 'E1' | 'E0' =
            inboundMsgLevel === 'E2'
              ? 'E2'
              : inboundMsgLevel === 'E1' || authSummary.e1Eligible
                ? 'E1'
                : 'E0';

          ingestedResults.push({
            scopeKey: `${target.scope.tenantId}::${target.scope.legalEntityId}::${target.scope.projectId}`,
            scope: target.scope,
            recipientMailbox: target.recipientMailbox,
            threadId: result.thread.id,
            messageId: result.message.id,
            verificationLevel: normalizedVerificationLevel,
            mergedIntoExistingThread: result.mergedIntoExistingThread,
            matchStrategy: result.matchStrategy,
          });
        }
      } catch (err) {
        await store.finalizeInboundWebhookEvent({
          svixId: verified.svixId,
          status: 'failed',
          rfcMessageId: email.rfcMessageId,
          detail: `ingest_failed: ${err instanceof Error ? err.message : 'unknown'}`,
        });
        return reply.code(500).send({
          ok: false,
          code: 'INGEST_FAILED',
          message: '入站邮件落库失败',
        });
      }

      const primary = ingestedResults[0];
      await store.finalizeInboundWebhookEvent({
        svixId: verified.svixId,
        status: 'ingested',
        rfcMessageId: email.rfcMessageId,
        recipientMailbox: primary.recipientMailbox,
        matchedThreadId: primary.threadId,
        matchedMessageId: primary.messageId,
        detail: `ingested:${primary.matchStrategy}`,
      });

      // V2.23: Fire-and-forget real-time outbound webhook push for all newly ingested matched mailboxes
      if (inboundMailNotifier) {
        const ingestedByScope = new Map(ingestedResults.map((item) => [item.scopeKey, item]));
        const notifiedMailboxes = new Set<string>();
        for (const rec of matchedRecipients) {
          // V2.23 P2-5: Never wake disabled or revoked Bots via outbound webhook
          if (rec.botDisabledOrRevoked) continue;
          const scopeKey = `${rec.scope.tenantId}::${rec.scope.legalEntityId}::${rec.scope.projectId}`;
          const ingested = ingestedByScope.get(scopeKey);
          if (!ingested) continue;
          const normalizedMailbox = rec.recipientMailbox.trim().toLowerCase();
          if (!normalizedMailbox || notifiedMailboxes.has(normalizedMailbox)) continue;
          notifiedMailboxes.add(normalizedMailbox);
          try {
            inboundMailNotifier.notifyMailReceived({
              mailbox: normalizedMailbox,
              botId: rec.bot?.record.id ?? null,
              threadId: ingested.threadId,
              messageId: ingested.messageId,
              rfcMessageId: email.rfcMessageId ?? null,
              from: email.fromEmail,
              fromDisplayName: email.fromName,
              subject: email.subject,
              receivedAtIso: email.createdAtIso,
              attachmentCount: email.attachments.length,
              channel: 'resend_inbound',
              verificationLevel: ingested.verificationLevel,
              auditScope: rec.scope,
            });
          } catch {
            // Never block or fail Resend inbound HTTP 200 on outbound webhook errors
          }
        }
      }

      return reply.code(200).send({
        ok: true,
        ingested: true,
        threadId: primary.threadId,
        messageId: primary.messageId,
        merged: primary.mergedIntoExistingThread,
        matchStrategy: primary.matchStrategy,
        recipientMailbox: primary.recipientMailbox,
        ingestedCount: ingestedResults.length,
      });
    });
  });
}
