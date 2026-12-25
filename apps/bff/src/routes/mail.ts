import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  ComposeDraftSchema,
  computeDeterministicDigest,
  DraftVendorOverrideSchema,
  IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
  InternalForwardToBotRequestSchema,
  InternalForwardToBotResultSchema,
  MailAttachmentSchema,
  MailMessageRefSchema,
  MailTemplateSchema,
  MailThreadSchema,
  ManualReconcileResultSchema,
  PreSendCheckResultSchema,
  SendMailActionPayloadSchema,
  SendMailActionResultSchema,
  UpsertMailTemplateInputSchema,
  type ApprovalBindingSnapshot,
  type ComposeDraft,
  type IsolatedVendorPreview,
  type MailAttachment,
  type MailMessage,
  type MailTemplate,
  type MailThread,
  type PendingSendAction,
  type PreSendApprovalFreeze,
} from '@torchlink/core-sdk';
import {
  deriveFriendlyMailboxFallbackName,
  isTechnicalIdentifierName,
  normalizeValidMailboxEmail,
  sanitizeHumanDisplayName,
  sanitizeSenderDisplayName,
} from '../auth/host-assertion';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  isOpsAdmin,
  type AuthContext,
  type SecurityOptions,
} from '../auth/security';
import { parseTrustedInboundAuthResults } from '../kernel/private-calendar-sanitizer';
import { parseInboundIcsReply } from '../calendar/ics-engine';
import {
  isValidJmapBlobId,
  KernelBlobDownloadError,
  type ParsedInboundAuthResult,
  type SelfHostedMailKernelAdapter,
} from '../kernel/types';
import type { BffStore, BotEntity, IsolationScope, StoredDraftRecord } from '../store/types';
import { acquireIdempotencySlot, parseIdempotencyKeyHeader } from '../utils/idempotency';
import { isThreadOwnedByBot } from './bot-gateway';

export const DEFAULT_MAX_ATTACHMENT_DOWNLOAD_BYTES = 26_214_400; // 25 MiB
export const DEFAULT_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN = 60;
export const MAX_ATTACHMENT_RATE_WINDOW_ENTRIES = 10_000;
export const ATTACHMENT_DOWNLOAD_CSP_HEADER = "default-src 'none'; sandbox";

export interface AttachmentDownloadConfig {
  maxAttachmentDownloadBytes: number;
  attachmentDownloadRateLimitPerMin: number;
}

function parsePositiveIntegerEnvValue(
  raw: string | undefined,
  envName: string,
  defaultValue: number,
): number {
  if (raw === undefined || raw.trim().length === 0) {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Fail-closed startup abort: ${envName} 必须为正整数（收到「${raw}」）`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`Fail-closed startup abort: ${envName} 必须为安全正整数（收到「${raw}」）`);
  }
  return parsed;
}

/**
 * Fail-closed startup parser for V2.15 attachment download byte cap & sliding-window rate limit.
 */
export function parseAttachmentDownloadConfigFromEnv(
  env: Record<string, string | undefined>,
): AttachmentDownloadConfig {
  return {
    maxAttachmentDownloadBytes: parsePositiveIntegerEnvValue(
      env.BFF_MAX_ATTACHMENT_DOWNLOAD_BYTES,
      'BFF_MAX_ATTACHMENT_DOWNLOAD_BYTES',
      DEFAULT_MAX_ATTACHMENT_DOWNLOAD_BYTES,
    ),
    attachmentDownloadRateLimitPerMin: parsePositiveIntegerEnvValue(
      env.BFF_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN,
      'BFF_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN',
      DEFAULT_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN,
    ),
  };
}

export interface MailRouteDeps {
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  security: SecurityOptions;
  maxAttachmentDownloadBytes?: number;
  attachmentDownloadRateLimitPerMin?: number;
  idempotencyInProgressTtlMs?: number;
}

const HIGH_RISK_HOLD_REGEX = /(留货|排产|先留两台|锁货|确认下单|正式下单|同意留货)/;

const UpdateMailThreadsBodySchema = z.object({
  threadIds: z.array(z.string().min(1)).min(1),
  patch: z.object({
    unread: z.boolean().optional(),
    starred: z.boolean().optional(),
    folder: z.enum(['inbox', 'archived']).optional(),
    addLabel: z
      .object({ id: z.string(), name: z.string(), color: z.string() })
      .optional(),
  }),
});

// Bug-3 + V2.2 fix: Tolerate optional/null/empty draft fields cleanly and auto-generate draft id
// when blank so freshly-opened drafts, template-applied drafts, human drafts, Bot drafts, and
// multi-vendor override drafts never fail Zod or PostgreSQL bot_id FK validation.
const SaveDraftBodySchema = z.object({
  id: z.string().trim().nullable().optional(),
  mode: z
    .enum(['new', 'reply', 'reply_all', 'forward'])
    .nullable()
    .optional()
    .transform((v) => v ?? 'new'),
  threadId: z.string().nullable().optional(),
  senderMode: z
    .enum(['human', 'bot'])
    .nullable()
    .optional()
    .transform((v) => v ?? 'human'),
  botId: z.string().nullable().optional(),
  to: z
    .string()
    .nullable()
    .optional()
    .transform((v) => v ?? ''),
  cc: z.string().nullable().optional(),
  subject: z
    .string()
    .nullable()
    .optional()
    .transform((v) => v ?? ''),
  body: z
    .string()
    .nullable()
    .optional()
    .transform((v) => v ?? ''),
  quotedText: z.string().nullable().optional(),
  attachments: z
    .array(MailAttachmentSchema)
    .nullable()
    .optional()
    .transform((v) => v ?? []),
  botOriginated: z
    .boolean()
    .nullable()
    .optional()
    .transform((v) => (typeof v === 'boolean' ? v : undefined)),
  approvedByHuman: z
    .boolean()
    .nullable()
    .optional()
    .transform((v) => (typeof v === 'boolean' ? v : undefined)),
  perVendorOverrides: z
    .record(z.string(), DraftVendorOverrideSchema)
    .nullable()
    .optional()
    .transform((v) => (v && Object.keys(v).length > 0 ? v : undefined)),
});

const TakeoverBodySchema = z.object({
  reason: z.string().optional(),
});

const PreSendCheckBodySchema = z.object({
  draftId: z.string().optional(),
  threadId: z.string().optional(),
  senderMode: z.enum(['human', 'bot']),
  botId: z.string().optional(),
  recipients: z.array(z.string()),
  cc: z.array(z.string()).optional(),
  /** Explicitly reject hidden BCC if caller attempts to pass one */
  bcc: z.array(z.string()).optional(),
  subject: z.string(),
  body: z.string(),
  quotedText: z.string().optional(),
  attachments: z.array(MailAttachmentSchema),
  perVendorOverrides: z
    .record(
      z.string(),
      z.object({
        subject: z.string().optional(),
        body: z.string().optional(),
        attachments: z.array(MailAttachmentSchema).optional(),
      }),
    )
    .optional(),
});

// STRICT frozen-credential-only payload: rejects any plaintext recipient/subject/body override!
// V2.15: idempotency_key in body is optional when supplied via the `Idempotency-Key` HTTP header.
const StrictSendActionBodySchema = SendMailActionPayloadSchema.extend({
  idempotency_key: z.string().min(1).optional(),
}).strict();

const ManualReconcileBodySchema = z.object({
  finding: z.enum(['confirmed_in_sent', 'confirmed_not_sent']),
  checkedBy: z.string().trim().min(1),
  note: z.string().default(''),
});

function extractDomain(email: string): string {
  return email.trim().toLowerCase().split('@')[1] ?? '';
}

function buildDeterministicMessageId(actionId: string, mailboxAddress: string): string {
  const domain = extractDomain(mailboxAddress) || 'bot.acme.example';
  const safeId = actionId.replace(/[^a-zA-Z0-9._-]/g, '');
  return `<tl-act-${safeId}@${domain}>`;
}

/* ---- V2.15: Mailbox Visibility Isolation, Message Ref ETag/Revision & Attachment Security ---- */

const ACTIVE_DANGEROUS_MIME_TYPES = new Set([
  'text/html',
  'text/x-html',
  'application/xhtml+xml',
  'application/xhtml',
  'image/svg+xml',
  'image/svg',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/ecmascript',
  'application/ecmascript',
  'text/xml',
  'application/xml',
  'application/x-shockwave-flash',
]);

const SAFE_MIME_TYPE_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;
const HEX_SHA256_RE = /^[a-fA-F0-9]{64}$/;

/**
 * Downgrades active/dangerous or malformed MIME types (HTML, SVG, JS, XML, etc.) to
 * `application/octet-stream` so downloaded attachments can never execute active content.
 */
export function sanitizeAttachmentMimeType(raw?: string): string {
  if (typeof raw !== 'string') return 'application/octet-stream';
  const base = raw.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!base || /[\r\n\x00-\x1f\x7f]/.test(raw) || !SAFE_MIME_TYPE_RE.test(base)) {
    return 'application/octet-stream';
  }
  if (ACTIVE_DANGEROUS_MIME_TYPES.has(base)) {
    return 'application/octet-stream';
  }
  return base;
}

function isExplicitlyDangerousMimeType(raw?: string): boolean {
  if (typeof raw !== 'string' || raw.trim().length === 0) return false;
  if (/[\r\n\x00-\x1f\x7f]/.test(raw)) return true;
  const base = raw.split(';')[0]?.trim().toLowerCase() ?? '';
  return ACTIVE_DANGEROUS_MIME_TYPES.has(base);
}

/**
 * V2.15 P2-3: Dual-source MIME check across both stored attachment metadata and upstream JMAP
 * Content-Type. If EITHER source is an active/dangerous MIME type, force `application/octet-stream`.
 */
export function resolveSafeAttachmentMimeType(metaMime?: string, upstreamMime?: string): string {
  if (isExplicitlyDangerousMimeType(metaMime) || isExplicitlyDangerousMimeType(upstreamMime)) {
    return 'application/octet-stream';
  }
  const preferred =
    typeof metaMime === 'string' && metaMime.trim().length > 0 ? metaMime : upstreamMime;
  return sanitizeAttachmentMimeType(preferred);
}

/**
 * Builds an RFC 6266 / RFC 5987 safe `Content-Disposition: attachment` header,
 * stripping CR/LF, control characters, quotes, semicolons, and path separators.
 */
export function buildSafeContentDisposition(rawName?: string): string {
  const cleanedUnicode = (rawName ?? '')
    .replace(/[\r\n\x00-\x1f\x7f]/g, '')
    .replace(/[\/\\"'`;]/g, '_')
    .trim()
    .slice(0, 180);
  const safeName = cleanedUnicode || 'attachment';
  const asciiFallback =
    safeName
      .replace(/[^\x20-\x7e]/g, '_')
      .replace(/[^A-Za-z0-9._ -]/g, '_')
      .trim() || 'attachment';
  const utf8Encoded = encodeURIComponent(safeName).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
}

/**
 * Determines whether an attachment carries a genuine downloadable JMAP blobId
 * (rejecting sample/synthetic placeholder attachments or Resend records lacking a blob).
 */
export function isAttachmentDownloadable(att: MailAttachment): boolean {
  if (att.source === 'sample') return false;
  if (!att.blobId) return false;
  return isValidJmapBlobId(att.blobId);
}

/**
 * Strips HTML/style/script markup, normalizes whitespace, and truncates to <= maxLen characters.
 */
export function buildSanitizedMessageSnippet(
  bodyText?: string,
  bodyHtml?: string,
  maxLen = 280,
): string {
  const source =
    bodyText && bodyText.trim().length > 0
      ? bodyText
      : (bodyHtml ?? '')
          .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
          .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');
  const cleaned = source
    .replace(/<[^>]+>/g, ' ')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1))}…`;
}

function resolveThreadUpdatedAt(thread: MailThread): string {
  if (thread.updatedAt && thread.updatedAt.trim().length > 0) {
    return thread.updatedAt;
  }
  const lastMsg = thread.messages[thread.messages.length - 1];
  if (lastMsg?.sentAtIso && lastMsg.sentAtIso.trim().length > 0) {
    return lastMsg.sentAtIso;
  }
  return '1970-01-01T00:00:00.000Z';
}

export function computeThreadRevision(thread: MailThread): string {
  const updatedAt = resolveThreadUpdatedAt(thread);
  const canonical = JSON.stringify({
    threadId: thread.id,
    updatedAt,
    folder: thread.folder,
    unread: thread.unread,
    pending: thread.pending,
    starred: thread.starred,
    subject: thread.subject,
    messageIds: thread.messages.map((m) => m.id),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
}

export function computeMessageRevisionAndEtag(
  thread: MailThread,
  message: MailMessage,
): { updatedAt: string; revision: string; etag: string } {
  const updatedAt = resolveThreadUpdatedAt(thread);
  const canonical = JSON.stringify({
    threadId: thread.id,
    messageId: message.id,
    updatedAt,
    subject: thread.subject,
    rfcMessageId: message.rfcMessageId ?? '',
    senderEmail: message.senderEmail,
    senderDisplay: message.senderDisplay,
    sentAtIso: message.sentAtIso,
    bodyText: message.bodyText,
    attachments: message.attachments.map((a) => ({
      id: a.id,
      name: a.name,
      contentType: a.contentType,
      sizeBytes: a.sizeBytes ?? null,
      sha256: a.sha256,
      blobId: a.blobId ?? null,
    })),
  });
  const revision = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
  return {
    updatedAt,
    revision,
    etag: `W/"${revision}"`,
  };
}

function matchesIfNoneMatch(headerVal: string | string[] | undefined, etag: string): boolean {
  if (!headerVal) return false;
  const raw = Array.isArray(headerVal) ? headerVal.join(',') : headerVal;
  const normalizedTarget = etag.replace(/^W\//i, '').trim();
  for (const part of raw.split(',')) {
    const token = part.trim();
    if (!token) continue;
    if (token === '*') return true;
    if (token.replace(/^W\//i, '').trim() === normalizedTarget) {
      return true;
    }
  }
  return false;
}

/**
 * V2.15 Mailbox-Level Visibility Gate (`canPrincipalAccessThread`):
 * Enforces strict multi-member privacy isolation inside the same `space:*` / project scope.
 * Returns true ONLY if:
 *  1. Caller is NOT `ops_admin`, AND
 *  2. Either caller's own valid email (`mailboxAddress` or `corp_email`) participates in the thread, OR
 *  3. The thread belongs to an active `bot_identities` record in the same triple-isolated scope
 *     (matching `isThreadOwnedByBot`).
 */
export async function canPrincipalAccessThread(
  store: BffStore,
  auth: AuthContext,
  thread: MailThread,
  preloadedScopedBots?: BotEntity[],
): Promise<boolean> {
  if (isOpsAdmin(auth.principal)) {
    return false;
  }

  const callerEmails = new Set<string>();
  const primaryMailbox = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
  if (primaryMailbox) callerEmails.add(primaryMailbox);
  const corpEmail = normalizeValidMailboxEmail(auth.principal.corp_email);
  if (corpEmail) callerEmails.add(corpEmail);

  if (callerEmails.size > 0) {
    const threadEmails = new Set<string>();
    const fromNorm = normalizeValidMailboxEmail(thread.fromEmail);
    if (fromNorm) threadEmails.add(fromNorm);
    for (const p of thread.participants) {
      const norm = normalizeValidMailboxEmail(p);
      if (norm) threadEmails.add(norm);
    }
    for (const m of thread.messages) {
      const senderNorm = normalizeValidMailboxEmail(m.senderEmail);
      if (senderNorm) threadEmails.add(senderNorm);
    }
    if (thread.botDraftReady?.to) {
      const toNorm = normalizeValidMailboxEmail(thread.botDraftReady.to);
      if (toNorm) threadEmails.add(toNorm);
    }
    for (const email of callerEmails) {
      if (threadEmails.has(email)) {
        return true;
      }
    }
  }

  const scopedBots = preloadedScopedBots ?? (await store.listBots(auth.scope));
  for (const bot of scopedBots) {
    // Allow threads owned by active Bots in this triple-isolated scope, as well as
    // disabled/revoked/taken-over Bot handover threads belonging to this same scope
    // (never matches a colleague's personal mailbox).
    if (
      (bot.record.status === 'active' ||
        bot.record.status === 'revoking' ||
        bot.record.status === 'revoked' ||
        thread.humanTakenOver) &&
      isThreadOwnedByBot(thread, bot)
    ) {
      return true;
    }
  }

  return false;
}

/**
 * V2.15 P0-1: Draft ownership & visibility isolation gate (`canPrincipalAccessDraft`):
 * - Always denies `ops_admin`.
 * - If draft binds a `threadId` that exists in scope, caller MUST also pass `canPrincipalAccessThread`.
 * - Draft is visible ONLY if:
 *   1. `draftRecord.principalId === auth.principal.principal_id` (or owner's personal mailbox matches caller's), OR
 *   2. `draft.senderMode === 'bot'` and `draft.botId` is an active Bot in the current triple-isolated scope.
 */
export async function canPrincipalAccessDraft(
  store: BffStore,
  auth: AuthContext,
  draftRecord: StoredDraftRecord,
  preloadedScopedBots?: BotEntity[],
): Promise<boolean> {
  if (isOpsAdmin(auth.principal)) {
    return false;
  }

  const scopedBots = preloadedScopedBots ?? (await store.listBots(auth.scope));
  if (draftRecord.draft.threadId) {
    const linkedThread = await store.getMailThread(auth.scope, draftRecord.draft.threadId);
    if (linkedThread && !(await canPrincipalAccessThread(store, auth, linkedThread, scopedBots))) {
      return false;
    }
  }

  if (draftRecord.principalId && draftRecord.principalId === auth.principal.principal_id) {
    return true;
  }

  if (
    draftRecord.draft.senderMode === 'bot' &&
    draftRecord.draft.botId &&
    scopedBots.some((b) => b.record.status === 'active' && b.record.id === draftRecord.draft.botId)
  ) {
    return true;
  }

  if (draftRecord.principalId) {
    const callerPrimary = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
    const callerCorp = normalizeValidMailboxEmail(auth.principal.corp_email);
    const owner = await store.findPrincipalById(draftRecord.principalId);
    if (owner) {
      const ownerPrimary = normalizeValidMailboxEmail(owner.mailboxAddress);
      const ownerCorp = normalizeValidMailboxEmail(owner.corp_email);
      if (
        (callerPrimary && (callerPrimary === ownerPrimary || callerPrimary === ownerCorp)) ||
        (callerCorp && (callerCorp === ownerPrimary || callerCorp === ownerCorp))
      ) {
        return true;
      }
    }
  }

  return false;
}

async function resolveAttachmentDownloadMailbox(
  store: BffStore,
  auth: AuthContext,
  thread: MailThread,
): Promise<string> {
  const participantSet = new Set(
    thread.participants
      .map((p) => normalizeValidMailboxEmail(p))
      .filter((e): e is string => Boolean(e)),
  );
  const principalMailbox = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
  if (principalMailbox && participantSet.has(principalMailbox)) {
    return auth.principal.mailboxAddress;
  }
  const scopedBots = await store.listBots(auth.scope);
  for (const bot of scopedBots) {
    if (bot.record.status === 'active' && isThreadOwnedByBot(thread, bot)) {
      return bot.record.mailbox;
    }
  }
  const corpEmail = normalizeValidMailboxEmail(auth.principal.corp_email);
  if (corpEmail && participantSet.has(corpEmail)) {
    return auth.principal.corp_email;
  }
  return auth.principal.mailboxAddress;
}

const AUTH_FAIL_OR_NONE_TOKEN_RE =
  /\b(?:spf|dkim|dmarc|arc|auth)=(?:fail|softfail|hardfail|permerror|temperror|none)\b/i;
const AUTH_EXPLICIT_FAIL_RE =
  /\b(?:spf|dkim|dmarc|arc|auth)=(?:fail|softfail|hardfail|permerror|temperror)\b/i;
const RECEIVED_SPF_FAIL_RE = /^\s*(?:fail|softfail|permerror|temperror)\b/i;
const ALLOWED_LOCAL_RECEIVED_PROTOCOLS = new Set([
  'jmap',
  'lmtp',
  'local',
  'esmtpa',
  'esmtpsa',
  'smtpa',
  'smtpsa',
  'utf8smtpa',
  'utf8smtpsa',
]);
const RFC2047_ENCODED_WORD_AT_START_RE =
  /^=\?[A-Za-z0-9._-]+\?[QqBb]\?[^\s?<>",;:]+\?=/;

/**
 * V2.14 Strict Fail-Closed RFC 5322 Single-Mailbox `addr-spec` Extractor (for `From` / `Sender`):
 *
 * Accepts ONLY a single valid RFC 5322 `mailbox` (`display-name <addr-spec>` or bare `addr-spec`),
 * properly skipping `@domain` / specials inside:
 * - RFC 5322 quoted-string display names (`"..."` with `\"` / `\\` escapes)
 * - RFC 2047 encoded-words (`=?charset?Q/B?...?=`)
 * - RFC 5322 parenthesized comments (`(...)`, supporting nested comments and `\)` / `\\` escapes)
 *
 * Fail-closed rejections (all return `null`):
 * - Non-folding CR/LF header injection or ASCII control characters
 * - Unclosed `"`, unclosed `<` or stray `>`, unclosed `(` or stray `)`
 * - Unquoted `,`, `:`, `;` outside quotes/comments (blocks multi-address lists & RFC 5322 groups)
 * - Multiple `<addr-spec>` tokens or trailing non-comment tokens after `>`
 * - Any unquoted `@` in display-name before `<addr-spec>` (blocks bare-email + angle-addr like `a@x <b@y>`)
 * - Bare-email mode with multiple tokens, quotes, or encoded-words
 */
export function extractStrictSingleRfc5322Email(rawValue: string): string | null {
  if (typeof rawValue !== 'string') return null;

  // Reject ASCII control characters and bare CR/LF not followed by folding whitespace (SP/HTAB)
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(rawValue)) return null;
  if (/\r(?!\n[ \t])/.test(rawValue)) return null;
  if (/\n(?![ \t])/.test(rawValue)) return null;

  // Unfold valid RFC 5322 header folding whitespace
  const input = rawValue.replace(/\r?\n[ \t]+/g, ' ').trim();
  if (!input) return null;

  const len = input.length;
  let i = 0;
  let angleEmail: string | null = null;
  let sawQuotedDisplay = false;
  let sawEncodedWord = false;
  const bareTokensBeforeAngle: string[] = [];

  while (i < len) {
    const ch = input[i]!;

    // 1. Linear whitespace
    if (ch === ' ' || ch === '\t') {
      i += 1;
      continue;
    }

    // 2. Parenthesized comment `(...)` (supports nested comments & quoted-pair escapes)
    if (ch === '(') {
      let depth = 1;
      i += 1;
      while (i < len && depth > 0) {
        const c = input[i]!;
        if (c === '\\') {
          if (i + 1 >= len) return null;
          i += 2;
          continue;
        }
        if (c === '(') {
          depth += 1;
        } else if (c === ')') {
          depth -= 1;
        }
        i += 1;
      }
      if (depth !== 0) return null;
      continue;
    }

    // Stray closing parenthesis outside comment/quote -> reject
    if (ch === ')') return null;

    // After `<addr-spec>`, ONLY whitespace and comments are permitted
    if (angleEmail !== null) {
      return null;
    }

    // 3. List / RFC 5322 group separators outside quotes/comments -> strictly fail closed
    if (ch === ',' || ch === ':' || ch === ';') {
      return null;
    }

    // 4. Stray `>` outside `<...>` / quotes / comments -> reject
    if (ch === '>') return null;

    // 5. Quoted-string display-name `"..."` (supports `\"` and `\\` escapes)
    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < len) {
        const c = input[i]!;
        if (c === '\\') {
          if (i + 1 >= len) return null;
          i += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          i += 1;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      sawQuotedDisplay = true;
      continue;
    }

    // 6. Angle-bracketed `<addr-spec>`
    if (ch === '<') {
      const start = i + 1;
      let end = -1;
      let j = start;
      while (j < len) {
        const c = input[j]!;
        if (c === '>') {
          end = j;
          break;
        }
        if (
          c === '<' ||
          c === '"' ||
          c === '(' ||
          c === ')' ||
          c === ',' ||
          c === ':' ||
          c === ';' ||
          c === '\\'
        ) {
          return null;
        }
        j += 1;
      }
      if (end === -1) return null;
      const inner = input.slice(start, end).trim();
      if (!inner || /\s/.test(inner)) return null;
      const valid = normalizeValidMailboxEmail(inner);
      if (!valid) return null;
      angleEmail = valid;
      i = end + 1;
      continue;
    }

    // 7. RFC 2047 encoded-word `=?charset?Q/B?encoded-text?=` at token boundary
    if (ch === '=' && i + 1 < len && input[i + 1] === '?') {
      const rest = input.slice(i);
      const match = rest.match(RFC2047_ENCODED_WORD_AT_START_RE);
      if (match) {
        const afterIdx = i + match[0].length;
        const nextCh = afterIdx < len ? input[afterIdx] : '';
        if (
          !nextCh ||
          nextCh === ' ' ||
          nextCh === '\t' ||
          nextCh === '<' ||
          nextCh === '(' ||
          nextCh === '"'
        ) {
          sawEncodedWord = true;
          i = afterIdx;
          continue;
        }
        return null;
      }
    }

    // 8. Unquoted bare token
    const tokenStart = i;
    while (i < len) {
      const c = input[i]!;
      if (
        c === ' ' ||
        c === '\t' ||
        c === '<' ||
        c === '>' ||
        c === '(' ||
        c === ')' ||
        c === '"' ||
        c === ',' ||
        c === ':' ||
        c === ';'
      ) {
        break;
      }
      i += 1;
    }
    const token = input.slice(tokenStart, i);
    if (!token) return null;
    bareTokensBeforeAngle.push(token);
  }

  // Case A: Single `<addr-spec>` found -> reject any unquoted `@` in display-name
  if (angleEmail !== null) {
    for (const tok of bareTokensBeforeAngle) {
      if (tok.includes('@')) {
        return null;
      }
    }
    return angleEmail;
  }

  // Case B: No `<addr-spec>` -> MUST be a single pure bare `addr-spec`
  if (sawQuotedDisplay || sawEncodedWord || bareTokensBeforeAngle.length !== 1) {
    return null;
  }
  return normalizeValidMailboxEmail(bareTokensBeforeAngle[0]!);
}

function extractStrictSingleReturnPathEmail(rawValue: string): string | null {
  if (typeof rawValue !== 'string') return null;
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(rawValue)) return null;
  if (/\r(?!\n[ \t])/.test(rawValue)) return null;
  if (/\n(?![ \t])/.test(rawValue)) return null;

  const trimmed = rawValue.replace(/\r?\n[ \t]+/g, ' ').trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('<')) {
    if (!trimmed.endsWith('>')) return null;
    const inner = trimmed.slice(1, -1).trim();
    if (!inner || /[<>]/.test(inner) || /\s/.test(inner)) return null;
    return normalizeValidMailboxEmail(inner);
  }
  if (/[<>]/.test(trimmed)) return null;
  return normalizeValidMailboxEmail(trimmed);
}

function isLoopbackIpLiteral(rawIp: string): boolean {
  const cleaned = rawIp.trim().replace(/^ipv6:/i, '').toLowerCase();
  return cleaned === '127.0.0.1' || cleaned === '::1' || cleaned === '0:0:0:0:0:0:0:1';
}

/**
 * Structured Received-header validator (V2.13 P0-2):
 * - NEVER trusts client-controlled `from <ehlo>` text (blocks `EHLO localhost` bypass).
 * - Rejects multi-hop chains (>1 Received header).
 * - Requires exact `by <trustedAuthservId>` receiver match.
 * - Extracts EVERY IP literal (`[x.x.x.x]` / `[IPv6:...]` / bare IPv4 in comments) and rejects ANY non-loopback IP.
 * - Uses strict positive protocol allowlist (rejects unauthenticated `SMTP`, `ESMTP`, `SMTPS`, `ESMTPS`, `UTF8SMTP`, `UTF8SMTPS`, or missing `with`).
 */
function validateStructuredReceivedHeaders(
  receivedHeaders: string[],
  trustedAuthservId: string,
): { ok: boolean; hopCount: number } {
  if (receivedHeaders.length === 0) {
    return { ok: true, hopCount: 0 };
  }
  if (receivedHeaders.length > 1) {
    return { ok: false, hopCount: receivedHeaders.length };
  }

  const trustedHost = trustedAuthservId.trim().toLowerCase().replace(/\.$/, '');
  const unfolded = receivedHeaders[0]!.replace(/\s+/g, ' ').trim();

  // 1. Must be received directly `by <trustedAuthservId>`
  const byMatch = unfolded.match(/\bby\s+([^\s;(]+)/i);
  const byHost = byMatch?.[1]?.trim().toLowerCase().replace(/\.$/, '') ?? '';
  if (!byHost || !trustedHost || byHost !== trustedHost) {
    return { ok: false, hopCount: 1 };
  }

  // 2. Strict positive allowlist for `with <protocol>` (blocks ESMTP/SMTP/UTF8SMTP/UTF8SMTPS/missing)
  const withMatch = unfolded.match(/\bwith\s+([a-z0-9_-]+)/i);
  const protocol = withMatch?.[1]?.trim().toLowerCase() ?? '';
  if (!protocol || !ALLOWED_LOCAL_RECEIVED_PROTOCOLS.has(protocol)) {
    return { ok: false, hopCount: 1 };
  }

  // 3. Extract all bracketed IP literals and bare IPv4 literals inside parenthesized comments;
  //    ANY non-loopback IP immediately fails closed.
  const bracketMatches = [...unfolded.matchAll(/\[([^\]]+)\]/g)];
  let sawLoopbackIp = false;
  for (const bm of bracketMatches) {
    const token = bm[1]?.trim() ?? '';
    if (!token) return { ok: false, hopCount: 1 };
    if (!isLoopbackIpLiteral(token)) {
      return { ok: false, hopCount: 1 };
    }
    sawLoopbackIp = true;
  }

  const parenMatches = [...unfolded.matchAll(/\(([^)]*)\)/g)];
  for (const pm of parenMatches) {
    const inner = pm[1] ?? '';
    const bareIpv4s = inner.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
    for (const ip of bareIpv4s) {
      if (!isLoopbackIpLiteral(ip)) {
        return { ok: false, hopCount: 1 };
      }
      sawLoopbackIp = true;
    }
  }

  // For authenticated SMTP protocols (`esmtpa`/`esmtpsa`/`smtpa`/`smtpsa`/`utf8smtpa`/`utf8smtpsa`),
  // also require explicit loopback peer IP so external authenticated relays cannot spoof local direct delivery.
  const isPureLocalProtocol = protocol === 'jmap' || protocol === 'lmtp' || protocol === 'local';
  if (!isPureLocalProtocol && !sawLoopbackIp) {
    return { ok: false, hopCount: 1 };
  }

  return { ok: true, hopCount: 1 };
}

export interface LocalInternalDeliveryCheckMeta {
  fromCount?: number;
  rawFromHeaderCount?: number;
  senderEmail?: string | null;
  hasVerifiedOutboundProvenance?: boolean;
}

/**
 * V2.13 P0-1 / P0-2 / P0-3 / P0-4 / P1-2 Strict Fail-Closed Gate for Same-Enterprise Internal Mail:
 *
 * Negative fail-closed rejections (ALL enforced, zero exemptions):
 * 1. Single-sender & header consistency: `fromCount === 1`, `rawFromHeaderCount === 1`, single
 *    RFC 5322 From email matching `fromEmail`, non-empty matching `Return-Path` (if present),
 *    matching `Sender` header / JMAP `sender` (if present).
 * 2. Zero external webhook headers (`x-resend*`, `svix-*`).
 * 3. Structured `Received` validation: rejects `>1` hops, non-loopback IPs, unauthenticated
 *    `SMTP`/`ESMTP`/`UTF8SMTP`/`UTF8SMTPS`, or `by` != `trustedAuthservId` (NEVER trusts `EHLO localhost`).
 * 4. Single outermost `Authentication-Results`: rejects `>1` `Authentication-Results` headers
 *    (even if duplicated with `trustedAuthservId`), forged inner headers, `Received` before
 *    `Authentication-Results`, or any `spf`/`dkim`/`dmarc`/`arc`/`auth` failure.
 * 5. External SMTP `e1Eligible` NEVER upgrades to E2 internal delivery.
 *
 * Positive evidence (MUST satisfy Evidence A or Evidence B; otherwise strictly returns `false`):
 * - Evidence A (Self-hosted Stalwart JMAP direct local delivery): 0 `Received` headers, 0 `Authentication-Results`
 *   headers, AND `hasVerifiedOutboundProvenance === true` (server-side BFF same-tenant outbound match).
 * - Evidence B (Local trusted Stalwart auth=pass): exactly 1 outermost `Authentication-Results` header
 *   from `trustedAuthservId` with explicit `auth=pass` and zero `fail`/`none` tokens, plus valid local-only `Received`.
 */
export function isAuthenticLocalInternalDelivery(
  rawHeaders: Array<{ name: string; value: string }>,
  fromEmail: string,
  authResult: ParsedInboundAuthResult,
  trustedAuthservId: string,
  meta?: LocalInternalDeliveryCheckMeta,
): boolean {
  const normalizedFrom = normalizeValidMailboxEmail(fromEmail);
  if (!normalizedFrom) return false;

  // P0-4: Single-sender enforcement
  if (meta?.fromCount !== undefined && meta.fromCount !== 1) {
    return false;
  }
  if (meta?.rawFromHeaderCount !== undefined && meta.rawFromHeaderCount !== 1) {
    return false;
  }
  if (meta?.senderEmail) {
    const normalizedSenderField = normalizeValidMailboxEmail(meta.senderEmail);
    if (!normalizedSenderField || normalizedSenderField !== normalizedFrom) {
      return false;
    }
  }

  // P0-3 / P1-2: Explicit auth failures or forged headers immediately fail closed
  if (
    authResult.spf === 'fail' ||
    authResult.dkim === 'fail' ||
    authResult.dmarc === 'fail' ||
    authResult.forgedHeaderStripped
  ) {
    return false;
  }

  const trustedLower = trustedAuthservId.trim().toLowerCase().replace(/\.$/, '');
  const receivedHeaders: string[] = [];
  const authResultsHeaders: Array<{ index: number; value: string }> = [];
  const fromHeaders: string[] = [];
  const returnPathHeaders: string[] = [];
  const senderHeaders: string[] = [];
  let firstReceivedIndex = Number.POSITIVE_INFINITY;

  for (let idx = 0; idx < rawHeaders.length; idx += 1) {
    const h = rawHeaders[idx]!;
    const headerName = h.name.trim().toLowerCase();
    const headerVal = h.value.trim();

    // External webhook / relay headers -> fail closed
    if (headerName.startsWith('x-resend') || headerName.startsWith('svix-')) {
      return false;
    }

    if (headerName === 'from') {
      fromHeaders.push(headerVal);
    } else if (headerName === 'return-path') {
      returnPathHeaders.push(headerVal);
    } else if (headerName === 'sender') {
      senderHeaders.push(headerVal);
    } else if (headerName === 'received') {
      receivedHeaders.push(headerVal);
      if (idx < firstReceivedIndex) {
        firstReceivedIndex = idx;
      }
    } else if (headerName === 'authentication-results') {
      authResultsHeaders.push({ index: idx, value: headerVal });
    } else if (headerName === 'arc-authentication-results') {
      if (AUTH_EXPLICIT_FAIL_RE.test(headerVal)) {
        return false;
      }
    } else if (headerName === 'received-spf') {
      if (RECEIVED_SPF_FAIL_RE.test(headerVal)) {
        return false;
      }
    }
  }

  // P0-4 + V2.14: Strict RFC 5322 single-mailbox validation for raw From / Return-Path / Sender headers
  if (fromHeaders.length > 1) {
    return false;
  }
  if (fromHeaders.length === 1) {
    const parsedFromEmail = extractStrictSingleRfc5322Email(fromHeaders[0]!);
    if (!parsedFromEmail || parsedFromEmail !== normalizedFrom) {
      return false;
    }
  }

  if (returnPathHeaders.length > 1) {
    return false;
  }
  if (returnPathHeaders.length === 1) {
    // Empty bounce Return-Path: <>, unclosed brackets, or mismatched Return-Path -> reject
    const rpEmail = extractStrictSingleReturnPathEmail(returnPathHeaders[0]!);
    if (!rpEmail || rpEmail !== normalizedFrom) {
      return false;
    }
  }

  if (senderHeaders.length > 1) {
    return false;
  }
  if (senderHeaders.length === 1) {
    const parsedSenderEmail = extractStrictSingleRfc5322Email(senderHeaders[0]!);
    if (!parsedSenderEmail || parsedSenderEmail !== normalizedFrom) {
      return false;
    }
  }

  // P0-2: Structured Received header validation (zero EHLO localhost / UTF8SMTP bypass)
  const receivedCheck = validateStructuredReceivedHeaders(receivedHeaders, trustedAuthservId);
  if (!receivedCheck.ok) {
    return false;
  }

  // P0-3: Strictly forbid multiple Authentication-Results headers (even with same trustedAuthservId)
  if (authResultsHeaders.length > 1) {
    return false;
  }

  // Positive Evidence B: Single outermost Authentication-Results from trustedAuthservId with `auth=pass`
  // (no fail/none/forged tokens, no Received header preceding it, and strictly local-only Received hops)
  if (authResultsHeaders.length === 1) {
    const ar = authResultsHeaders[0]!;
    if (ar.index > firstReceivedIndex) {
      return false;
    }
    const firstToken = ar.value.split(/[\s;]/)[0]?.trim().toLowerCase().replace(/\.$/, '') ?? '';
    if (!firstToken || firstToken !== trustedLower) {
      return false;
    }
    if (AUTH_FAIL_OR_NONE_TOKEN_RE.test(ar.value)) {
      return false;
    }
    if (/\bauth=pass\b/i.test(ar.value)) {
      return true;
    }
    // P1-2: External MX Authentication-Results (even spf=pass/dkim=pass/dmarc=pass) NEVER escalates to E2 internal!
    return false;
  }

  // Positive Evidence A (Self-hosted Stalwart JMAP direct local delivery):
  // Zero Received hops + zero Authentication-Results headers + verified server-side BFF outbound provenance
  if (receivedCheck.hopCount === 0 && meta?.hasVerifiedOutboundProvenance === true) {
    return true;
  }

  // P0-1: Strictly fail-closed by default! Empty headers without server-side provenance return false.
  return false;
}

export async function syncInboundMessagesFromKernel(
  store: BffStore,
  kernel: SelfHostedMailKernelAdapter,
  scope: IsolationScope,
  mailboxAddress: string,
): Promise<void> {
  let inbound: Awaited<ReturnType<SelfHostedMailKernelAdapter['listInboundMessages']>>;
  try {
    inbound = await kernel.listInboundMessages(mailboxAddress);
  } catch {
    // External unprovisioned mailboxes (e.g., host admin external email) may not exist in Stalwart;
    // gracefully skip inbound pull so reading /api/v1/mail/threads NEVER returns 500.
    return;
  }
  // P1-1: Process inbound messages chronologically (oldest first) so Stalwart's `receivedAt DESC`
  // ordering never causes an older same-SEQUENCE reply to be evaluated after a newer reply.
  const orderedInbound = [...inbound].sort((a, b) => {
    const aMs = Date.parse(a.sentAtIso);
    const bMs = Date.parse(b.sentAtIso);
    const aSafe = Number.isFinite(aMs) ? aMs : 0;
    const bSafe = Number.isFinite(bMs) ? bMs : 0;
    return aSafe - bSafe;
  });

  const normalizedSyncOrganizerEmail = normalizeValidMailboxEmail(mailboxAddress);

  for (const msg of orderedInbound) {
    if (await store.hasInboundMessageId(scope, msg.rfc822MessageId)) {
      continue;
    }

    const normalizedFromEmail = msg.fromEmail.trim().toLowerCase();
    const authResult = parseTrustedInboundAuthResults(msg.rawHeaders, kernel.trustedAuthservId);

    // V2.13: Strictly same-(tenant_id, legal_entity_id) active internal sender lookup first,
    // then require unforgeable positive evidence (BFF same-tenant outbound provenance OR single
    // outermost trusted `auth=pass`) plus zero negative anti-spoofing violations.
    const candidateInternalSender = await store.findActiveInternalSenderByEmailInLegalEntity(
      scope.tenantId,
      scope.legalEntityId,
      normalizedFromEmail,
    );

    const hasVerifiedOutboundProvenance =
      candidateInternalSender !== null && Boolean(msg.rfc822MessageId?.trim())
        ? await store.hasVerifiedInternalOutboundProvenance(
            { tenantId: scope.tenantId, legalEntityId: scope.legalEntityId },
            {
              messageId: msg.rfc822MessageId,
              senderEmail: normalizedFromEmail,
              recipientEmail: mailboxAddress,
            },
          )
        : false;

    const internalSender =
      candidateInternalSender !== null &&
      isAuthenticLocalInternalDelivery(
        msg.rawHeaders,
        normalizedFromEmail,
        authResult,
        kernel.trustedAuthservId,
        {
          fromCount: msg.fromCount,
          rawFromHeaderCount: msg.rawFromHeaderCount,
          senderEmail: msg.senderEmail,
          hasVerifiedOutboundProvenance,
        },
      )
        ? candidateInternalSender
        : null;

    const isSameEnterpriseInternal = internalSender !== null;

    // Resolve clean human-readable sender name without ever exposing raw UUID / technical IDs
    const rawHeaderNameClean =
      msg.fromName &&
      msg.fromName.trim().toLowerCase() !== normalizedFromEmail &&
      !isTechnicalIdentifierName(msg.fromName)
        ? sanitizeSenderDisplayName(msg.fromName, normalizedFromEmail)
        : null;
    const directoryRealName =
      internalSender?.kind === 'principal'
        ? sanitizeHumanDisplayName(
            internalSender.principal.name,
            internalSender.principal.userId,
          )
        : internalSender?.kind === 'bot'
          ? sanitizeSenderDisplayName(internalSender.bot.record.name, normalizedFromEmail)
          : null;
    const resolvedFromName =
      rawHeaderNameClean ||
      directoryRealName ||
      sanitizeSenderDisplayName(msg.fromName, normalizedFromEmail);

    const verificationLevel: 'E0' | 'E1' | 'E2' = isSameEnterpriseInternal
      ? 'E2'
      : authResult.e1Eligible
        ? 'E1'
        : 'E0';
    const verifyLabel = isSameEnterpriseInternal
      ? internalSender.kind === 'bot'
        ? '本企业内部 Bot'
        : '本企业成员'
      : authResult.e1Eligible
        ? '域认证通过 · 代表权未核实'
        : '普通邮箱（未核验）';
    const threadLabels = isSameEnterpriseInternal
      ? [{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }]
      : [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }];
    const riskMatch = `${msg.subject}\n${msg.bodyText}`.match(HIGH_RISK_HOLD_REGEX);

    const securityDetails = isSameEnterpriseInternal
      ? {
          atSendTime: `收信时：本企业同法人内部直投（已核验发件人 ${normalizedFromEmail} 属于同租户活跃${
            internalSender.kind === 'bot' ? '内部 Bot' : '成员'
          }，无认证失败或外部伪造标记）。`,
          currentStatus: '当前：由自建 Stalwart 本地邮局直投落盘，经 BFF 同企业同法人身份核验入控。',
          coverageGap: '覆盖缺口：仅确认发件邮箱归属于本企业同法人主体；如涉及对外承诺或合同审批仍须按内部流程复核。',
          inboundDomainCheck: {
            level: 'E2' as const,
            spf: authResult.spf,
            dkim: authResult.dkim,
            dmarc: authResult.dmarc,
            summary: `本企业同法人内部往来（已核验 ${normalizedFromEmail} 属于当前企业同法人活跃${
              internalSender.kind === 'bot' ? '内部 Bot' : '成员'
            }，本地直投且无认证失败标记；原始域检 SPF=${authResult.spf}、DKIM=${authResult.dkim}、DMARC=${authResult.dmarc}）。`,
          },
        }
      : {
          atSendTime: `收信时：${authResult.summary}`,
          currentStatus: '当前：由自建 Stalwart 入站 MX 独立受理落盘，经 BFF 同步入控。',
          coverageGap: '覆盖缺口：对方内部转发、电话及微信沟通未收录。',
          inboundDomainCheck: {
            level: verificationLevel,
            spf: authResult.spf,
            dkim: authResult.dkim,
            dmarc: authResult.dmarc,
            summary: authResult.summary,
          },
        };

    const newThread: MailThread = {
      id: `m_in_${crypto
        .createHash('sha256')
        .update(`${scope.tenantId}:${scope.projectId}:${msg.rfc822MessageId}`)
        .digest('hex')
        .slice(0, 10)}`,
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: threadLabels,
      fromName: resolvedFromName,
      fromEmail: normalizedFromEmail,
      participants: [normalizedFromEmail, mailboxAddress],
      timeLabel: msg.sentAtIso.slice(11, 16),
      subject: msg.subject,
      snippet: msg.bodyText.slice(0, 64),
      verificationLevel,
      verifyLabel,
      botHandling: false,
      botId: internalSender?.kind === 'bot' ? internalSender.bot.record.id : undefined,
      botName: internalSender?.kind === 'bot' ? internalSender.bot.record.name : undefined,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      highRiskPause: riskMatch
        ? {
            triggeredPhrase: riskMatch[0],
            friendlyNotice: '检测到疑似留货或排产承诺，已冻结自动回复并交负责人与法务双控审核',
            routedTo: ['采购总监 李明', '法务部'],
            originalQuote: `“${riskMatch[0]}”`,
            managerApproved: false,
            legalApproved: false,
          }
        : undefined,
      noticeType: riskMatch ? 'warn' : 'none',
      noticeText: riskMatch ? '高危疑似承诺冻结：请人工复核，禁止自动放行。' : '',
      messages: [
        {
          id: msg.id,
          outgoing: false,
          senderDisplay: resolvedFromName,
          senderEmail: normalizedFromEmail,
          senderBotId: internalSender?.kind === 'bot' ? internalSender.bot.record.id : undefined,
          timeLabel: msg.sentAtIso.slice(11, 16),
          sentAtIso: msg.sentAtIso,
          bodyText: msg.bodyText,
          attachments: msg.attachments,
        },
      ],
      securityDetails,
    };

    await store.saveMailThread(scope, newThread);

    // V2.16: Process inbound RFC 5545/6047 METHOD:REPLY iMIP calendar parts with strict anti-spoofing
    if (msg.calendarParts && msg.calendarParts.length > 0) {
      const verifiedReplySender = (() => {
        const validFrom = normalizeValidMailboxEmail(normalizedFromEmail);
        if (!validFrom) return null;
        if (msg.fromCount !== undefined && msg.fromCount !== 1) return null;
        if (msg.rawFromHeaderCount !== undefined && msg.rawFromHeaderCount !== 1) return null;

        const fromHeaderVals = msg.rawHeaders
          .filter((h) => h.name.trim().toLowerCase() === 'from')
          .map((h) => h.value);
        if (fromHeaderVals.length > 1) return null;
        if (fromHeaderVals.length === 1) {
          const strictEmail = extractStrictSingleRfc5322Email(fromHeaderVals[0]!);
          if (!strictEmail || strictEmail !== validFrom) return null;
        }

        // Internal sender address: MUST pass local internal anti-spoofing gate (blocks external forging colleague)
        if (candidateInternalSender !== null) {
          return isSameEnterpriseInternal ? validFrom : null;
        }

        // External attendee: reject explicit SPF/DKIM/DMARC failures or forged Authentication-Results headers
        if (
          authResult.spf === 'fail' ||
          authResult.dkim === 'fail' ||
          authResult.dmarc === 'fail' ||
          authResult.forgedHeaderStripped
        ) {
          return null;
        }
        return validFrom;
      })();

      if (verifiedReplySender && normalizedSyncOrganizerEmail) {
        for (const calPart of msg.calendarParts) {
          const parsedReply = parseInboundIcsReply(calPart.content);
          if (!parsedReply.ok) continue;

          // HARD ANTI-SPOOFING REDLINE: Sender A may ONLY update Attendee A's own PARTSTAT, NEVER Attendee B!
          const matchedAttendee = parsedReply.attendees.find(
            (att) => att.email.toLowerCase() === verifiedReplySender,
          );
          if (!matchedAttendee) continue;

          // P0-1: Bind lookup strictly to current synced mailbox `organizerEmail`
          // P1-1: Prefer VEVENT DTSTAMP, falling back to msg.sentAtIso for same-SEQUENCE timestamp monotonicity
          const replyTimestampIso = parsedReply.replyDtstampIso ?? msg.sentAtIso;
          const applyRes = await store.applyCalendarInvitationReplyPartstat({
            tenantId: scope.tenantId,
            legalEntityId: scope.legalEntityId,
            organizerEmail: normalizedSyncOrganizerEmail,
            icalUid: parsedReply.uid,
            attendeeEmail: verifiedReplySender,
            partstat: matchedAttendee.partstat,
            incomingSequence: parsedReply.sequence,
            replyComment: parsedReply.comment ?? null,
            repliedAtIso: replyTimestampIso,
            replyMessageId: msg.rfc822MessageId,
          });

          if (applyRes.updated && applyRes.invitation) {
            await store.appendAuditEvent({
              scope: {
                tenantId: applyRes.invitation.tenantId,
                legalEntityId: applyRes.invitation.legalEntityId,
                projectId: applyRes.invitation.projectId,
              },
              actorPrincipalId: applyRes.invitation.principalId,
              eventType: 'calendar.invitation.reply_applied',
              resourceType: 'calendar_invitation',
              resourceId: applyRes.invitation.invitationId,
              payload: {
                icalUid: parsedReply.uid,
                organizerEmail: normalizedSyncOrganizerEmail,
                attendeeEmail: verifiedReplySender,
                partstat: matchedAttendee.partstat,
                incomingSequence: parsedReply.sequence,
                repliedAtIso: replyTimestampIso,
                replyMessageId: msg.rfc822MessageId,
              },
            });
          }
        }
      }
    }

    await store.markInboundMessageSynced(scope, msg.rfc822MessageId);
  }
}

export function registerMailRoutes(app: FastifyInstance, deps: MailRouteDeps): void {
  const { store, kernel, security, idempotencyInProgressTtlMs } = deps;
  const maxAttachmentDownloadBytes =
    deps.maxAttachmentDownloadBytes !== undefined
      ? (() => {
          if (
            !Number.isSafeInteger(deps.maxAttachmentDownloadBytes) ||
            deps.maxAttachmentDownloadBytes <= 0
          ) {
            throw new Error('Fail-closed: maxAttachmentDownloadBytes 必须为安全正整数');
          }
          return deps.maxAttachmentDownloadBytes;
        })()
      : DEFAULT_MAX_ATTACHMENT_DOWNLOAD_BYTES;
  const attachmentDownloadRateLimitPerMin =
    deps.attachmentDownloadRateLimitPerMin !== undefined
      ? (() => {
          if (
            !Number.isSafeInteger(deps.attachmentDownloadRateLimitPerMin) ||
            deps.attachmentDownloadRateLimitPerMin <= 0
          ) {
            throw new Error('Fail-closed: attachmentDownloadRateLimitPerMin 必须为安全正整数');
          }
          return deps.attachmentDownloadRateLimitPerMin;
        })()
      : DEFAULT_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN;

  // V2.15 P2-1: Bounded per-(tenantId, principalId) 60s sliding-window rate limiter with lazy/periodic sweep & cap
  const attachmentRateWindowMap = new Map<string, number[]>();
  let rateLimitOpsSinceSweep = 0;
  const sweepExpiredRateLimitBuckets = (cutoff: number) => {
    for (const [bucketKey, timestamps] of attachmentRateWindowMap.entries()) {
      const lastTs = timestamps[timestamps.length - 1];
      if (lastTs === undefined || lastTs <= cutoff) {
        attachmentRateWindowMap.delete(bucketKey);
      }
    }
  };
  const checkAttachmentDownloadRateLimit = (
    tenantId: string,
    principalId: string,
  ): { allowed: true } | { allowed: false; retryAfterSec: number } => {
    const key = `${tenantId}::${principalId}`;
    const now = Date.now();
    const cutoff = now - 60_000;
    rateLimitOpsSinceSweep += 1;
    if (
      rateLimitOpsSinceSweep >= 256 ||
      attachmentRateWindowMap.size >= MAX_ATTACHMENT_RATE_WINDOW_ENTRIES
    ) {
      rateLimitOpsSinceSweep = 0;
      sweepExpiredRateLimitBuckets(cutoff);
    }

    const prev = attachmentRateWindowMap.get(key);
    const active = prev ? prev.filter((ts) => ts > cutoff) : [];
    if (active.length === 0 && prev) {
      attachmentRateWindowMap.delete(key);
    }
    if (active.length >= attachmentDownloadRateLimitPerMin) {
      attachmentRateWindowMap.set(key, active);
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    if (!attachmentRateWindowMap.has(key) && attachmentRateWindowMap.size >= MAX_ATTACHMENT_RATE_WINDOW_ENTRIES) {
      const oldestKey = attachmentRateWindowMap.keys().next().value;
      if (oldestKey !== undefined) {
        attachmentRateWindowMap.delete(oldestKey);
      }
    }
    active.push(now);
    // Refresh insertion order for FIFO/LRU-like oldest-key eviction
    attachmentRateWindowMap.delete(key);
    attachmentRateWindowMap.set(key, active);
    return { allowed: true };
  };

  // 4a. GET /api/v1/mail/threads
  app.get<{
    Querystring: {
      folder?: string;
      search?: string;
      contactEmail?: string;
      confirmedEmailsOnly?: string;
    };
  }>('/api/v1/mail/threads', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件列表与正文')) return;

    const { folder, search, contactEmail, confirmedEmailsOnly } = request.query;
    // V2.13: Skip redundant inbound JMAP pull when switching directly to `sent` or `drafts`
    // so navigating to 「已发送」 right after sending is instantaneous with zero JMAP race.
    if (folder !== 'sent' && folder !== 'drafts') {
      await syncInboundMessagesFromKernel(
        store,
        kernel,
        auth.scope,
        auth.principal.mailboxAddress,
      );
    }

    const [allThreads, scopedBots] = await Promise.all([
      store.listMailThreads(auth.scope),
      store.listBots(auth.scope),
    ]);
    // V2.15 P0-1: Pre-filter threads by mailbox-level visibility (0 N+1 queries) so GET /mail/threads,
    // ?search=, and frontend pickMail NEVER return a colleague's private mailbox threads!
    const visibleThreads: MailThread[] = [];
    for (const thread of allThreads) {
      if (await canPrincipalAccessThread(store, auth, thread, scopedBots)) {
        visibleThreads.push(thread);
      }
    }

    const confirmedList = confirmedEmailsOnly
      ? confirmedEmailsOnly
          .split(',')
          .map((e) => e.trim().toLowerCase())
          .filter(Boolean)
      : [];
    const q = (search || '').trim().toLowerCase();

    const filtered = visibleThreads.filter((thread) => {
      if (confirmedList.length > 0) {
        const set = new Set(confirmedList);
        if (!thread.participants.some((p) => set.has(p.toLowerCase()))) return false;
      } else if (contactEmail) {
        const target = contactEmail.trim().toLowerCase();
        if (!thread.participants.some((p) => p.toLowerCase() === target)) return false;
      }

      if (q) {
        const searchable = [
          thread.fromName,
          thread.fromEmail,
          thread.subject,
          thread.snippet,
          thread.botName ?? '',
          ...thread.labels.map((l) => l.name),
          ...thread.messages.map((m) => `${m.senderDisplay} ${m.bodyText}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!searchable.includes(q)) return false;
      }

      if (!folder) return true;
      if (folder === 'inbox') return thread.folder === 'inbox';
      if (folder === 'pending') return thread.pending;
      if (folder === 'starred') return thread.starred;
      if (folder === 'sent') return thread.folder === 'sent';
      if (folder === 'drafts') return thread.folder === 'drafts';
      if (folder === 'archived') return thread.folder === 'archived';
      if (folder.startsWith('tag-')) {
        return thread.labels.some((l) => l.id === folder);
      }
      return true;
    });

    return reply.code(200).send(z.array(MailThreadSchema).parse(filtered));
  });

  // 4b. GET /api/v1/mail/threads/:id (V2.15: mailbox-level visibility isolation + updatedAt/revision)
  app.get<{ Params: { id: string } }>('/api/v1/mail/threads/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件正文与附件详情')) return;

    await syncInboundMessagesFromKernel(
      store,
      kernel,
      auth.scope,
      auth.principal.mailboxAddress,
    );

    const thread = await store.getMailThread(auth.scope, request.params.id);
    if (!thread) {
      return reply.code(200).send(null);
    }
    if (!(await canPrincipalAccessThread(store, auth, thread))) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        reason: 'mailbox_access_forbidden',
        message: '当前账号无权查看其他成员的个人邮件会话',
      });
    }
    const enriched: MailThread = {
      ...thread,
      updatedAt: resolveThreadUpdatedAt(thread),
      revision: computeThreadRevision(thread),
    };
    return reply.code(200).send(MailThreadSchema.parse(enriched));
  });

  // 4b-v215. GET /api/v1/mail/threads/:threadId/messages/:messageId
  // Lightweight authorized single-message reference (ZERO JMAP sync, ZERO full history, ZERO bodyHtml, ETag/304)
  app.get<{ Params: { threadId: string; messageId: string } }>(
    '/api/v1/mail/threads/:threadId/messages/:messageId',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '单封邮件轻查与摘要')) return;

      const thread = await store.getMailThread(auth.scope, request.params.threadId);
      if (!thread) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          reason: 'thread_not_found',
          message: '未在当前工作空间找到指定邮件会话',
        });
      }
      if (!(await canPrincipalAccessThread(store, auth, thread))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权查看其他成员的个人邮件消息',
        });
      }

      const message = thread.messages.find((m) => m.id === request.params.messageId);
      if (!message) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          reason: 'message_not_found',
          message: '未在该会话中找到指定邮件消息',
        });
      }

      const { updatedAt, revision, etag } = computeMessageRevisionAndEtag(thread, message);
      reply.header('ETag', etag);
      reply.header('Cache-Control', 'private, no-store');

      if (matchesIfNoneMatch(request.headers['if-none-match'], etag)) {
        return reply.code(304).send();
      }

      const isInternal =
        Boolean(thread.internalForwardMeta?.isInternalOnly) ||
        thread.labels.some((l) => l.id === 'tag-internal' || l.id === 'tag-internal-bot') ||
        thread.verifyLabel === '本企业成员' ||
        thread.verifyLabel === '本企业内部 Bot';

      const refPayload = MailMessageRefSchema.parse({
        threadId: thread.id,
        messageId: message.id,
        rfcMessageId: message.rfcMessageId ?? null,
        subject: thread.subject,
        senderDisplay: message.senderDisplay,
        senderEmail: message.senderEmail,
        sentAtIso: message.sentAtIso,
        snippet: buildSanitizedMessageSnippet(message.bodyText, message.bodyHtml, 280),
        trustLevel: thread.verificationLevel,
        isInternal,
        attachmentsMeta: message.attachments.map((att) => ({
          id: att.id,
          name: att.name,
          contentType: att.contentType,
          sizeLabel: att.sizeLabel,
          ...(typeof att.sizeBytes === 'number' ? { sizeBytes: att.sizeBytes } : {}),
          sha256: att.sha256,
          downloadable: isAttachmentDownloadable(att),
        })),
        updatedAt,
        revision,
        etag,
      });

      return reply.code(200).send(refPayload);
    },
  );

  // 4b-v215-att. GET /api/v1/mail/threads/:threadId/messages/:messageId/attachments/:attachmentId/content
  // Authorized streaming attachment download (ZERO DB migration, ZERO JMAP sync, strict mailbox isolation & MIME hardening)
  app.get<{ Params: { threadId: string; messageId: string; attachmentId: string } }>(
    '/api/v1/mail/threads/:threadId/messages/:messageId/attachments/:attachmentId/content',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '邮件附件字节流下载')) return;

      const rateCheck = checkAttachmentDownloadRateLimit(
        auth.scope.tenantId,
        auth.principal.principal_id,
      );
      if (!rateCheck.allowed) {
        reply.header('Retry-After', String(rateCheck.retryAfterSec));
        return reply.code(429).send({
          code: 'HTTP_ERROR',
          reason: 'rate_limit_exceeded',
          message: `附件下载请求过于频繁，请在 ${rateCheck.retryAfterSec} 秒后重试`,
        });
      }

      const thread = await store.getMailThread(auth.scope, request.params.threadId);
      if (!thread) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          reason: 'thread_not_found',
          message: '未在当前工作空间找到指定邮件会话',
        });
      }
      // Enforce mailbox-level visibility BEFORE checking messageId / attachmentId (zero existence oracle)
      if (!(await canPrincipalAccessThread(store, auth, thread))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权下载其他成员的个人邮件附件',
        });
      }

      const message = thread.messages.find((m) => m.id === request.params.messageId);
      if (!message) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          reason: 'message_not_found',
          message: '未在该会话中找到指定邮件消息',
        });
      }

      const attachment = message.attachments.find((a) => a.id === request.params.attachmentId);
      if (!attachment) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          reason: 'attachment_not_found',
          message: '未在该邮件消息中找到指定附件',
        });
      }

      if (!isAttachmentDownloadable(attachment)) {
        return reply.code(409).send({
          code: '409_CONFLICT',
          reason: 'attachment_not_downloadable',
          message: '该附件缺少有效的邮局内核 Blob 实体（如示例/无实体附件），无法下载原始内容',
        });
      }

      if (
        typeof attachment.sizeBytes === 'number' &&
        attachment.sizeBytes > maxAttachmentDownloadBytes
      ) {
        return reply.code(413).send({
          code: 'HTTP_ERROR',
          reason: 'attachment_too_large',
          message: `附件大小 (${attachment.sizeBytes} 字节) 超过允许下载上限 (${maxAttachmentDownloadBytes} 字节)`,
        });
      }

      const downloadMailbox = await resolveAttachmentDownloadMailbox(store, auth, thread);
      try {
        const blob = await kernel.downloadBlob({
          mailboxAddress: downloadMailbox,
          blobId: attachment.blobId!,
          name: attachment.name,
          contentType: attachment.contentType,
          maxBytes: maxAttachmentDownloadBytes,
        });

        const safeMime = resolveSafeAttachmentMimeType(attachment.contentType, blob.contentType);
        const contentDisposition = buildSafeContentDisposition(attachment.name);
        const applyAttachmentSecurityHeaders = (contentLength?: number) => {
          reply.header('Content-Type', safeMime);
          reply.header('Content-Disposition', contentDisposition);
          reply.header('X-Content-Type-Options', 'nosniff');
          reply.header('Content-Security-Policy', ATTACHMENT_DOWNLOAD_CSP_HEADER);
          reply.header('Cache-Control', 'private, no-store');
          if (typeof contentLength === 'number' && Number.isSafeInteger(contentLength) && contentLength >= 0) {
            reply.header('Content-Length', String(contentLength));
          }
          if (HEX_SHA256_RE.test(attachment.sha256)) {
            reply.header('X-TorchLink-Attachment-Sha256', attachment.sha256.toLowerCase());
          }
        };

        // V2.15 P1-1 Case 1: Known valid Content-Length <= maxBytes -> direct O(1)-memory streaming passthrough!
        if (
          typeof blob.contentLength === 'number' &&
          Number.isSafeInteger(blob.contentLength) &&
          blob.contentLength >= 0 &&
          blob.contentLength <= maxAttachmentDownloadBytes
        ) {
          applyAttachmentSecurityHeaders(blob.contentLength);
          blob.stream.once('error', () => {
            blob.abort();
            if (!reply.raw.destroyed) {
              reply.raw.destroy();
            }
          });
          reply.raw.once('close', () => {
            if (!reply.raw.writableEnded) {
              blob.abort();
            }
          });
          return reply.code(200).send(blob.stream);
        }

        // V2.15 P1-1 Case 2: Unknown length (chunked upstream without Content-Length) -> stream into
        // bounded temp file (~64 KiB constant RAM), abort + unlink + return clean JSON 413 on overflow,
        // otherwise stream back from temp file and guarantee idempotent unlink cleanup.
        const tempPath = path.join(
          os.tmpdir(),
          `torchlink-att-${Date.now()}-${crypto.randomBytes(8).toString('hex')}.tmp`,
        );
        let tempUnlinked = false;
        const unlinkTempFile = () => {
          if (tempUnlinked) return;
          tempUnlinked = true;
          void fs.promises.unlink(tempPath).catch(() => {});
        };

        let streamedBytes = 0;
        const writeStream = fs.createWriteStream(tempPath, { mode: 0o600 });
        const byteCounter = new Transform({
          transform(chunk, _encoding, callback) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            streamedBytes += buf.byteLength;
            if (streamedBytes > maxAttachmentDownloadBytes) {
              blob.abort();
              callback(
                new KernelBlobDownloadError(
                  'blob_too_large',
                  413,
                  'attachment_too_large',
                  `附件流式读取字节数超过允许下载上限 (${maxAttachmentDownloadBytes} 字节)`,
                ),
              );
              return;
            }
            callback(null, buf);
          },
        });

        try {
          await pipeline(blob.stream, byteCounter, writeStream);
        } catch (streamErr) {
          blob.abort();
          writeStream.destroy();
          await fs.promises.unlink(tempPath).catch(() => {});
          tempUnlinked = true;
          throw streamErr;
        }

        applyAttachmentSecurityHeaders(streamedBytes);
        const readStream = fs.createReadStream(tempPath);
        readStream.once('close', unlinkTempFile);
        readStream.once('error', () => {
          readStream.destroy();
          unlinkTempFile();
        });
        reply.raw.once('close', () => {
          if (!readStream.destroyed) {
            readStream.destroy();
          }
          unlinkTempFile();
        });
        return reply.code(200).send(readStream);
      } catch (err) {
        if (err instanceof KernelBlobDownloadError) {
          return reply.code(err.httpStatus).send({
            code:
              err.httpStatus === 403
                ? '403_FORBIDDEN'
                : err.httpStatus === 409
                  ? '409_CONFLICT'
                  : 'HTTP_ERROR',
            reason: err.reason,
            message: err.message,
          });
        }
        return reply.code(502).send({
          code: 'HTTP_ERROR',
          reason: 'attachment_upstream_error',
          message: `附件下载失败：${err instanceof Error ? err.message : 'upstream error'}`,
        });
      }
    },
  );

  // 4c. PATCH /api/v1/mail/threads
  app.patch('/api/v1/mail/threads', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件会话状态变更')) return;

    const parsed = UpdateMailThreadsBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '批量更新邮件会话参数无效',
      });
    }

    const scopedBots = await store.listBots(auth.scope);
    const targetThreads: MailThread[] = [];
    for (const tid of parsed.data.threadIds) {
      const thread = await store.getMailThread(auth.scope, tid);
      if (!thread) continue;
      if (!(await canPrincipalAccessThread(store, auth, thread, scopedBots))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权修改其他成员的个人邮件会话状态',
        });
      }
      targetThreads.push(thread);
    }

    const updated: MailThread[] = [];
    for (const thread of targetThreads) {
      if (typeof parsed.data.patch.unread === 'boolean') thread.unread = parsed.data.patch.unread;
      if (typeof parsed.data.patch.starred === 'boolean') {
        thread.starred = parsed.data.patch.starred;
      }
      if (parsed.data.patch.folder) thread.folder = parsed.data.patch.folder;
      if (
        parsed.data.patch.addLabel &&
        !thread.labels.some((l) => l.id === parsed.data.patch.addLabel!.id)
      ) {
        thread.labels.push(parsed.data.patch.addLabel);
      }
      await store.saveMailThread(auth.scope, thread);
      updated.push(thread);
    }

    return reply.code(200).send(z.array(MailThreadSchema).parse(updated));
  });

  // 4d. Drafts CRUD (V2.15 P0-1: full principal/active-Bot ownership & linked-thread visibility isolation)
  app.get('/api/v1/mail/drafts', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件草稿与报价内容')) return;

    const [draftRecords, scopedBots] = await Promise.all([
      store.listDraftRecords(auth.scope),
      store.listBots(auth.scope),
    ]);
    const visibleDrafts: ComposeDraft[] = [];
    for (const rec of draftRecords) {
      if (await canPrincipalAccessDraft(store, auth, rec, scopedBots)) {
        visibleDrafts.push(rec.draft);
      }
    }
    return reply.code(200).send(z.array(ComposeDraftSchema).parse(visibleDrafts));
  });

  app.post('/api/v1/mail/drafts', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件草稿保存')) return;

    const parsed = SaveDraftBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: `草稿数据结构无效：${parsed.error.issues[0]?.message ?? 'schema error'}`,
      });
    }

    const d = parsed.data;
    const resolvedDraftId =
      d.id && d.id.trim().length > 0
        ? d.id.trim()
        : `draft_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const scopedBots = await store.listBots(auth.scope);

    // V2.15 P0-1: Verify linked thread visibility & prevent overwriting another member's draft
    const trimmedThreadId = d.threadId?.trim() ? d.threadId.trim() : undefined;
    if (trimmedThreadId) {
      const targetThread = await store.getMailThread(auth.scope, trimmedThreadId);
      if (targetThread && !(await canPrincipalAccessThread(store, auth, targetThread, scopedBots))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权关联其他成员的个人邮件会话保存草稿',
        });
      }
    }
    const existingDraft = await store.getDraftRecord(auth.scope, resolvedDraftId);
    if (existingDraft && !(await canPrincipalAccessDraft(store, auth, existingDraft, scopedBots))) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        reason: 'draft_access_forbidden',
        message: '当前账号无权覆盖其他成员的邮件草稿',
      });
    }

    // Bug-3 fix: Normalize botId strictly (human mode -> undefined; empty string -> undefined; invalid botId -> undefined)
    let normalizedBotId: string | undefined;
    if (d.senderMode === 'bot' && d.botId && d.botId.trim().length > 0) {
      const botExists = await store.getBot(auth.scope, d.botId.trim());
      if (botExists) {
        normalizedBotId = botExists.record.id;
      }
    }

    try {
      const saved = await store.saveDraft(
        auth.scope,
        {
          id: resolvedDraftId,
          mode: d.mode,
          threadId: trimmedThreadId,
          senderMode: d.senderMode,
          botId: normalizedBotId,
          to: d.to ?? '',
          cc: d.cc?.trim() ? d.cc.trim() : undefined,
          subject: d.subject ?? '',
          body: d.body ?? '',
          quotedText: d.quotedText?.trim() ? d.quotedText : undefined,
          attachments: d.attachments ?? [],
          botOriginated: d.botOriginated,
          approvedByHuman: d.approvedByHuman,
          perVendorOverrides: d.perVendorOverrides,
          updatedAt: new Date().toISOString(),
        },
        auth.principal.principal_id,
      );
      return reply.code(200).send(ComposeDraftSchema.parse(saved));
    } catch (err) {
      const msg = err instanceof Error ? err.message : '草稿持久化失败';
      request.log.error({ err, draftId: resolvedDraftId }, 'POST /api/v1/mail/drafts failed');
      if (msg.includes('无权跨租户')) {
        return reply.code(409).send({ code: 'HTTP_ERROR', message: msg });
      }
      return reply.code(500).send({
        code: 'HTTP_ERROR',
        message: `草稿保存失败：${msg}`,
      });
    }
  });

  app.delete<{ Params: { id: string } }>('/api/v1/mail/drafts/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件草稿删除')) return;

    const existingDraft = await store.getDraftRecord(auth.scope, request.params.id);
    if (existingDraft && !(await canPrincipalAccessDraft(store, auth, existingDraft))) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        reason: 'draft_access_forbidden',
        message: '当前账号无权删除其他成员的邮件草稿',
      });
    }

    await store.deleteDraft(auth.scope, request.params.id);
    return reply.code(204).send();
  });

  // 5. POST /api/v1/mail/threads/:id/takeover
  app.post<{ Params: { id: string } }>(
    '/api/v1/mail/threads/:id/takeover',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '会话接管操作')) return;

      const parsed = TakeoverBodySchema.safeParse(request.body ?? {});
      const thread = await store.getMailThread(auth.scope, request.params.id);
      if (!thread) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未找到对应的邮件会话',
        });
      }
      if (!(await canPrincipalAccessThread(store, auth, thread))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权接管其他成员的个人邮件会话',
        });
      }

      thread.humanTakenOver = true;
      thread.botHandling = false;
      thread.botQueuedAutoReplies = 0;
      thread.takenOverBy = auth.principal.name;
      thread.takenOverAt = new Date().toISOString();
      if (thread.botDraftReady) {
        thread.botDraftReady.approvedToSend = false;
      }

      await store.saveMailThread(auth.scope, thread);
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'mail.thread.takeover',
        resourceType: 'mail_thread',
        resourceId: thread.id,
        payload: { reason: parsed.success ? parsed.data.reason : undefined },
      });

      return reply.code(200).send(MailThreadSchema.parse(thread));
    },
  );

  // 6a. POST /api/v1/mail/actions/pre-send-check
  app.post('/api/v1/mail/actions/pre-send-check', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '发信预审与内容检查')) return;

    const parsed = PreSendCheckBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '发信预审请求参数不合法',
      });
    }

    const req = parsed.data;
    if (req.bcc && req.bcc.length > 0) {
      return reply.code(200).send(
        PreSendCheckResultSchema.parse({
          canSendImmediately: false,
          isCrossVendorRfq: false,
          isolatedPreviews: [],
          blockedReason: '严禁使用隐藏密送（BCC），请逐家独立发信以保障供应商隔离边界',
        }),
      );
    }

    const recipients = req.recipients.map((r) => r.trim()).filter(Boolean);

    // Per-Bot fencing_epoch vs Human fencing_epoch & exact sender mailbox resolution
    // Human mode strictly uses auth.principal.mailboxAddress (e.g. qa-lead@company.example);
    // Bot mode strictly uses the approved active Bot's own mailbox (allowing external-email admins to send via Bot).
    let activeBotName: string | undefined;
    let targetFencingEpoch: number;
    let senderMailboxAddress = auth.principal.mailboxAddress;
    if (req.senderMode === 'bot') {
      const botEntity = req.botId ? await store.getBot(auth.scope, req.botId) : null;
      if (!botEntity) {
        return reply.code(200).send(
          PreSendCheckResultSchema.parse({
            canSendImmediately: false,
            isCrossVendorRfq: false,
            isolatedPreviews: [],
            botNotApprovedError: '请选择已获批准的运行中 Bot 身份',
            blockedReason: '所选 Bot 身份无效',
          }),
        );
      }
      if (botEntity.record.status !== 'active') {
        const reason =
          botEntity.record.status === 'pending_approval'
            ? `「${botEntity.record.name}」当前处于待批准状态，批准前不可代发邮件`
            : `「${botEntity.record.name}」已停用，不可再代发邮件`;
        return reply.code(200).send(
          PreSendCheckResultSchema.parse({
            canSendImmediately: false,
            isCrossVendorRfq: false,
            isolatedPreviews: [],
            botNotApprovedError: reason,
            blockedReason: reason,
          }),
        );
      }
      activeBotName = botEntity.record.name;
      targetFencingEpoch = botEntity.fencingEpoch;
      senderMailboxAddress = botEntity.record.mailbox;
    } else {
      targetFencingEpoch = await store.getHumanFencingEpoch(auth.scope);
    }

    // V2.15 P0-1: Enforce mailbox-level visibility on referenced threadId / draftId BEFORE probing highRiskPause
    let targetThreadForPreCheck: MailThread | null = null;
    if (req.threadId) {
      targetThreadForPreCheck = await store.getMailThread(auth.scope, req.threadId);
      if (
        targetThreadForPreCheck &&
        !(await canPrincipalAccessThread(store, auth, targetThreadForPreCheck))
      ) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权引用或探测其他成员的个人邮件会话',
        });
      }
    }
    if (req.draftId) {
      const referencedDraft = await store.getDraftRecord(auth.scope, req.draftId);
      if (referencedDraft && !(await canPrincipalAccessDraft(store, auth, referencedDraft))) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'draft_access_forbidden',
          message: '当前账号无权引用其他成员的邮件草稿执行发信预审',
        });
      }
    }

    // Fail-closed kernel provider_recheck against the exact sender mailbox
    const recheck = await kernel.providerRecheck(senderMailboxAddress);
    if (!recheck.ok) {
      return reply.code(200).send(
        PreSendCheckResultSchema.parse({
          canSendImmediately: false,
          isCrossVendorRfq: false,
          isolatedPreviews: [],
          blockedReason: recheck.detail.includes('尚未开通企业邮局发件身份')
            ? recheck.detail
            : `自建邮局内核预检失败（fail-closed）：${recheck.detail}`,
        }),
      );
    }

    // Check high-risk thread freeze
    if (req.threadId) {
      const targetThread = targetThreadForPreCheck;
      if (
        targetThread?.highRiskPause &&
        (!targetThread.highRiskPause.managerApproved || !targetThread.highRiskPause.legalApproved)
      ) {
        return reply.code(200).send(
          PreSendCheckResultSchema.parse({
            canSendImmediately: false,
            isCrossVendorRfq: false,
            isolatedPreviews: [],
            blockedReason: '该会话因疑似承诺已处于高危冻结状态，未获负责人与法务双控批准前禁止外发',
            highRiskDualApproval: {
              phrase: targetThread.highRiskPause.triggeredPhrase,
              friendlyMessage: targetThread.highRiskPause.friendlyNotice,
              originalQuote: targetThread.highRiskPause.originalQuote,
              routedTo: targetThread.highRiskPause.routedTo,
              cannotAutoRelease: true,
            },
          }),
        );
      }
    }

    const contacts = await store.listContacts(auth.scope);
    const lookupVendorName = (email: string): string => {
      const lower = email.toLowerCase();
      const found = contacts.find((c) =>
        c.identifiers.some((id) => id.email.toLowerCase() === lower),
      );
      return found ? found.name : email;
    };

    const distinctDomains = new Set(recipients.map(extractDomain).filter(Boolean));
    const isCrossVendorRfq =
      recipients.length >= 2 &&
      (distinctDomains.size >= 2 || /询价|报价|RFQ/i.test(`${req.subject} ${req.body}`));

    const combinedText = [
      req.subject,
      req.body,
      ...Object.values(req.perVendorOverrides ?? {}).map((o) => `${o.subject ?? ''} ${o.body ?? ''}`),
    ].join('\n');
    const riskMatch = combinedText.match(HIGH_RISK_HOLD_REGEX);

    const isolatedPreviews: IsolatedVendorPreview[] = [];

    for (let idx = 0; idx < recipients.length; idx += 1) {
      const email = recipients[idx];
      const override = req.perVendorOverrides?.[email];
      const subj = override?.subject !== undefined ? override.subject : req.subject;
      const body = override?.body !== undefined ? override.body : req.body;
      const attachments =
        override?.attachments !== undefined ? override.attachments : req.attachments;
      const vendorName = lookupVendorName(email);
      const localRisk = `${subj}\n${body}`.match(HIGH_RISK_HOLD_REGEX);

      const snapshot: ApprovalBindingSnapshot = {
        mailboxAddress: senderMailboxAddress,
        senderMode: req.senderMode,
        botId: req.senderMode === 'bot' ? (req.botId ?? null) : null,
        fencingEpoch: targetFencingEpoch,
        recipientEmail: email,
        cc: req.cc ? [...req.cc] : [],
        subject: subj || '(无主题)',
        bodyDigest: computeDeterministicDigest(body),
        attachmentsDigest: computeDeterministicDigest(
          attachments.map((a) => ({ name: a.name, sha256: a.sha256 })),
        ),
        quotedDigest: computeDeterministicDigest(req.quotedText ?? ''),
        isolatedThreadScope: isCrossVendorRfq
          ? `isolated_rfq:${email}`
          : req.threadId
            ? `thread:${req.threadId}`
            : `new:${email}`,
      };
      const bindingDigest = computeDeterministicDigest(snapshot);
      const rand = crypto.randomBytes(4).toString('hex');
      const actionId = `act_${Date.now()}_${idx}_${rand}`;
      const approvalId = `apr_${Date.now()}_${idx}_${rand}`;

      let approvalFreeze: PreSendApprovalFreeze | undefined;
      if (!riskMatch && !localRisk) {
        approvalFreeze = {
          actionId,
          approvalId,
          bindingDigest,
          fencingEpoch: targetFencingEpoch,
          expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
          recipientEmail: email,
          bindingSnapshot: snapshot,
        };
        await store.saveFrozenApproval({
          freeze: approvalFreeze,
          tenantId: auth.scope.tenantId,
          legalEntityId: auth.scope.legalEntityId,
          projectId: auth.scope.projectId,
          principalId: auth.principal.principal_id,
          draftId: req.draftId,
          threadId: req.threadId,
          recipientEmail: email,
          vendorName,
          subject: subj || '(无主题)',
          body,
          quotedText: req.quotedText,
          attachments,
          senderMode: req.senderMode,
          botId: req.senderMode === 'bot' ? req.botId : undefined,
          status: 'issued',
          casVersion: 0,
        });
      }

      isolatedPreviews.push({
        recipientEmail: email,
        vendorName,
        subject: subj,
        body,
        quotedText: req.quotedText,
        attachments,
        isolatedThreadTitle: `${vendorName} · 独立会话${activeBotName ? `（${activeBotName}）` : ''}`,
        highRiskMatch: localRisk
          ? {
              phrase: localRisk[0],
              reason: '疑似留货或排产承诺，需负责人与法务双控确认',
            }
          : undefined,
        systemChecked: !localRisk && !riskMatch,
        approvalFreeze,
      });
    }

    if (riskMatch) {
      return reply.code(200).send(
        PreSendCheckResultSchema.parse({
          canSendImmediately: false,
          isCrossVendorRfq,
          crossVendorBanner: isCrossVendorRfq
            ? `检测到跨供应商询价：将分别发送 ${recipients.length} 封 · 逐封查看（互不泄露地址、引文与附件）`
            : undefined,
          isolatedPreviews,
          blockedReason: '检测到疑似留货或排产承诺，已暂停发送并同步交负责人与法务审核',
          highRiskDualApproval: {
            phrase: riskMatch[0],
            friendlyMessage: '这句话可能表示同意留货，已暂停自动回复与直接发送',
            originalQuote: `“${riskMatch[0]}”`,
            routedTo: ['采购总监 李明', '法务部'],
            cannotAutoRelease: true,
          },
        }),
      );
    }

    return reply.code(200).send(
      PreSendCheckResultSchema.parse({
        canSendImmediately: recipients.length > 0,
        isCrossVendorRfq,
        crossVendorBanner: isCrossVendorRfq
          ? `检测到跨供应商询价：将分别发送 ${recipients.length} 封 · 逐封查看（互不泄露地址、引文与附件）`
          : undefined,
        isolatedPreviews,
        primaryFreeze: isolatedPreviews[0]?.approvalFreeze,
      }),
    );
  });

  // 6b. POST /api/v1/mail/actions/:actionId/send (Frozen credentials ONLY + triple-scoped CAS + per-Bot epoch + 0 auto-retries)
  app.post<{ Params: { actionId: string } }>(
    '/api/v1/mail/actions/:actionId/send',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '邮件外发执行')) return;

      const parsedHeaderKey = parseIdempotencyKeyHeader(request);
      if (!parsedHeaderKey.ok) {
        return reply.code(parsedHeaderKey.status).send({
          code: parsedHeaderKey.code,
          reason: parsedHeaderKey.reason,
          message: parsedHeaderKey.message,
        });
      }

      const parsed = StrictSendActionBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message:
            '发信接口仅接受已冻结审批凭据（approval_id / expected_binding_digest / idempotency_key / fencing_epoch），严禁直传明文正文或收件人覆盖审批快照',
        });
      }

      const headerIdempotencyKey = parsedHeaderKey.key;
      const bodyIdempotencyKey = parsed.data.idempotency_key;
      if (
        headerIdempotencyKey &&
        bodyIdempotencyKey &&
        headerIdempotencyKey !== bodyIdempotencyKey
      ) {
        return reply.code(409).send({
          code: '409_CONFLICT',
          reason: 'idempotency_key_conflict',
          message: 'Idempotency-Key 请求头与请求体 idempotency_key 不一致，已 fail-closed 拦截',
        });
      }

      const effectiveIdempotencyKey = headerIdempotencyKey ?? bodyIdempotencyKey;
      if (!effectiveIdempotencyKey) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          reason: 'missing_idempotency_key',
          message: '发信接口必须通过 Idempotency-Key 请求头或请求体 idempotency_key 提供幂等键',
        });
      }

      const payload = {
        ...parsed.data,
        idempotency_key: effectiveIdempotencyKey,
      };
      const actionId = request.params.actionId;

      const idem = headerIdempotencyKey
        ? await acquireIdempotencySlot({
            store,
            scope: auth.scope,
            request,
            reply,
            routeKey: `POST:/api/v1/mail/actions/${actionId}/send`,
            body: {
              approval_id: payload.approval_id,
              expected_binding_digest: payload.expected_binding_digest,
              fencing_epoch: payload.fencing_epoch,
              idempotency_key: effectiveIdempotencyKey,
            },
            explicitKey: headerIdempotencyKey,
            inProgressTtlMs: idempotencyInProgressTtlMs,
            beforeStaleTakeover: async () => {
              const committedOutbox = await store.findOutboxByIdempotencyKey(
                auth.scope,
                effectiveIdempotencyKey,
              );
              if (!committedOutbox) return null;
              return {
                statusCode: 200,
                body: SendMailActionResultSchema.parse({
                  actions: [committedOutbox.action],
                  createdThreads: [],
                  blocked: false,
                  message:
                    committedOutbox.action.state === 'in_flight_unknown'
                      ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE
                      : '该发送请求已提交，幂等保护已拦截重复发送',
                }),
              };
            },
          })
        : { handled: false as const, claim: null };
      if (idem.handled) return;

      try {
        // 1. Triple-scoped idempotency check
        const existingOutbox = await store.findOutboxByIdempotencyKey(
          auth.scope,
          payload.idempotency_key,
        );
        if (existingOutbox) {
          const replayBody = SendMailActionResultSchema.parse({
            actions: [existingOutbox.action],
            createdThreads: [],
            blocked: false,
            message:
              existingOutbox.action.state === 'in_flight_unknown'
                ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE
                : '该发送请求已提交，幂等保护已拦截重复发送',
          });
          await idem.claim?.complete(200, replayBody);
          return reply.code(200).send(replayBody);
        }

        // 2. Triple-scoped lookup of frozen approval (blocks cross-tenant & cross-project IDOR)
        const preLookup = await store.getFrozenApprovalByActionId(auth.scope, actionId);
        if (!preLookup) {
          return reply.code(403).send({
            code: '403_FORBIDDEN',
            message: '未在当前租户/法人/项目作用域内找到有效的预审冻结凭据（禁止跨作用域消费）',
          });
        }

        // 3. Determine target per-Bot or human fencing_epoch
        let currentTargetEpoch: number;
        if (preLookup.senderMode === 'bot') {
          const botEntity = preLookup.botId
            ? await store.getBot(auth.scope, preLookup.botId)
            : null;
          if (!botEntity || botEntity.record.status !== 'active') {
            return reply.code(200).send(
              SendMailActionResultSchema.parse({
                actions: [],
                createdThreads: [],
                blocked: true,
                message: '代发 Bot 已被停用或未获批准，已毫秒级拦截外发动作',
              }),
            );
          }
          currentTargetEpoch = botEntity.fencingEpoch;
        } else {
          currentTargetEpoch = await store.getHumanFencingEpoch(auth.scope);
        }

        if (payload.fencing_epoch !== undefined && payload.fencing_epoch !== currentTargetEpoch) {
          return reply.code(200).send(
            SendMailActionResultSchema.parse({
              actions: [],
              createdThreads: [],
              blocked: true,
              message: '发件授权代际（fencing_epoch）已过期，已阻断发送，请重新预审',
            }),
          );
        }

        // 4. Thread freeze check
        if (preLookup.threadId) {
          const existingThread = await store.getMailThread(auth.scope, preLookup.threadId);
          if (existingThread?.pendingSendAction?.state === 'in_flight_unknown') {
            return reply.code(200).send(
              SendMailActionResultSchema.parse({
                actions: [existingThread.pendingSendAction],
                createdThreads: [],
                blocked: true,
                message: IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
              }),
            );
          }
          if (
            existingThread?.highRiskPause &&
            (!existingThread.highRiskPause.managerApproved ||
              !existingThread.highRiskPause.legalApproved)
          ) {
            return reply.code(200).send(
              SendMailActionResultSchema.parse({
                actions: [],
                createdThreads: [],
                blocked: true,
                message: '所属会话处于疑似承诺高危冻结态，未获双控批准前禁止发送',
              }),
            );
          }
        }

        // 5. Triple-scoped + principal-verified single-use CAS consumption
        const cas = await store.consumeApprovalCas({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          actionId,
          approvalId: payload.approval_id,
          expectedBindingDigest: payload.expected_binding_digest,
          expectedFencingEpoch: currentTargetEpoch,
          nowIso: new Date().toISOString(),
        });

        if (!cas.ok) {
          if (cas.reason === 'scope_mismatch') {
            return reply.code(403).send({
              code: '403_FORBIDDEN',
              message: cas.message,
            });
          }
          return reply.code(200).send(
            SendMailActionResultSchema.parse({
              actions: [],
              createdThreads: [],
              blocked: true,
              message: cas.message,
            }),
          );
        }

        const approval = cas.approval;
        const botEntity =
          approval.senderMode === 'bot' && approval.botId
            ? await store.getBot(auth.scope, approval.botId)
            : null;

        // Double-check per-Bot or human fencing_epoch right before kernel call
        const epochBeforeSubmit =
          approval.senderMode === 'bot' && approval.botId
            ? await store.getBotFencingEpoch(auth.scope, approval.botId)
            : await store.getHumanFencingEpoch(auth.scope);
        if (epochBeforeSubmit !== approval.freeze.fencingEpoch) {
          return reply.code(200).send(
            SendMailActionResultSchema.parse({
              actions: [],
              createdThreads: [],
              blocked: true,
              message: '提交前二次代际校验检测到该 Bot 已停用，已阻断投递',
            }),
          );
        }

        const senderMailbox = approval.freeze.bindingSnapshot.mailboxAddress;
        const realPrincipalName = sanitizeHumanDisplayName(
          auth.principal.name,
          auth.principal.userId,
        );
        const cleanPrincipalName =
          realPrincipalName ??
          deriveFriendlyMailboxFallbackName(senderMailbox, auth.principal.userId);
        const senderDisplay =
          approval.senderMode === 'bot' && botEntity
            ? `${botEntity.record.name}（经${cleanPrincipalName}确认发出）`
            : realPrincipalName
              ? `${realPrincipalName}（${senderMailbox}）`
              : senderMailbox;
        const rfc5322FromDisplay =
          approval.senderMode === 'bot' && botEntity
            ? sanitizeSenderDisplayName(botEntity.record.name, senderMailbox)
            : realPrincipalName ?? (cleanPrincipalName !== '企业成员' ? cleanPrincipalName : '');

        const rfc822MessageId = buildDeterministicMessageId(
          approval.freeze.actionId,
          senderMailbox,
        );

        // 6. Submit to Self-Hosted Stalwart Kernel via JMAP (STRICTLY 0 AUTO-RETRIES)
        const kernelRes = await kernel.submitEmail({
          actionId: approval.freeze.actionId,
          mailboxAddress: senderMailbox,
          fromDisplay: rfc5322FromDisplay,
          to: approval.recipientEmail,
          cc: approval.freeze.bindingSnapshot.cc,
          subject: approval.subject,
          bodyText: approval.body,
          attachments: approval.attachments,
          rfc822MessageId,
        });

        if (kernelRes.outcome === 'rejected') {
          await store.voidFrozenApproval(auth.scope, approval.freeze.actionId);
          const isUnprovisionedIdentity =
            kernelRes.rejectReason === 'sender_identity_not_found' ||
            kernelRes.detail.includes('尚未开通企业邮局发件身份') ||
            kernelRes.detail.includes('精确匹配的 JMAP Identity');
          if (isUnprovisionedIdentity) {
            const senderAddr = approval.freeze.bindingSnapshot.mailboxAddress;
            return reply.code(422).send({
              code: 'HTTP_ERROR',
              reason: 'sender_identity_not_found',
              blocked: true,
              message:
                approval.senderMode === 'human'
                  ? `当前登录邮箱（${senderAddr}）尚未开通企业邮局发件身份，请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`
                  : `当前协作 Bot 邮箱（${senderAddr}）尚未在企业邮局开通有效发件身份，请联系管理员核查邮局开箱状态`,
            });
          }
          return reply.code(200).send(
            SendMailActionResultSchema.parse({
              actions: [],
              createdThreads: [],
              blocked: true,
              message: `邮局内核明确拒收（未发出，旧审批已作废）：${kernelRes.detail}`,
            }),
          );
        }

        const isUnknown = kernelRes.outcome === 'in_flight_unknown';
        const newThreadId = `m_sent_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
        const nowIso = new Date().toISOString();

        const action: PendingSendAction = {
          actionId: approval.freeze.actionId,
          approvalId: approval.freeze.approvalId,
          threadId: newThreadId,
          recipient: approval.recipientEmail,
          subject: approval.subject,
          senderDisplay,
          senderMode: approval.senderMode,
          botId: botEntity?.record.id,
          state: isUnknown ? 'in_flight_unknown' : 'accepted_by_provider',
          idempotencyKey: payload.idempotency_key,
          createdAt: nowIso,
          statusDetail: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : kernelRes.detail,
          requiresNewApprovalOnNotSent: isUnknown,
        };

        await store.saveOutboxAction({
          action,
          approvalId: approval.freeze.approvalId,
          idempotencyKey: payload.idempotency_key,
          tenantId: auth.scope.tenantId,
          legalEntityId: auth.scope.legalEntityId,
          projectId: auth.scope.projectId,
          fencingEpoch: approval.freeze.fencingEpoch,
          rfc822MessageId,
          stalwartSubmissionId: kernelRes.stalwartSubmissionId,
          autoRetryCount: 0,
        });

        const newThread: MailThread = {
          id: newThreadId,
          folder: 'sent',
          unread: false,
          pending: isUnknown,
          starred: false,
          labels: [],
          fromName: `发往 ${approval.vendorName}`,
          fromEmail: approval.recipientEmail,
          participants: [approval.recipientEmail, approval.freeze.bindingSnapshot.mailboxAddress],
          timeLabel: nowIso.slice(11, 16),
          subject: approval.subject,
          snippet: approval.body.slice(0, 64),
          verificationLevel: 'E2',
          verifyLabel: isUnknown ? '正在核对，请勿重发' : '已发送 · 自建内核已受理',
          botHandling: false,
          botId: botEntity?.record.id,
          botName: botEntity?.record.name,
          botQueuedAutoReplies: 0,
          humanTakenOver: false,
          pendingSendAction: isUnknown ? action : undefined,
          noticeType: isUnknown ? 'warn' : 'none',
          noticeText: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : '',
          messages: [
            {
              id: `msg_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
              outgoing: true,
              senderDisplay,
              senderEmail: approval.freeze.bindingSnapshot.mailboxAddress,
              senderBotId: botEntity?.record.id,
              rfcMessageId: rfc822MessageId,
              timeLabel: nowIso.slice(11, 16),
              sentAtIso: nowIso,
              bodyText: approval.body,
              attachments: approval.attachments,
            },
          ],
          securityDetails: {
            atSendTime: isUnknown
              ? `发信时：已通过 11 项审批绑定核验，确定性 Message-ID=${rfc822MessageId}，内核投递回执未知（0 自动重试）。`
              : `发信时：已通过 11 项审批绑定核验，确定性 Message-ID=${rfc822MessageId}，自建 Stalwart JMAP 已受理。`,
            currentStatus: isUnknown
              ? `当前：${IN_FLIGHT_UNKNOWN_HONEST_NOTICE}`
              : '当前：已由自建内核受理并移入 Sent（注：已发送不等于对端收件箱到达）。',
            coverageGap: '覆盖缺口：对方内部转发、电话及微信沟通未收录。',
            inboundDomainCheck: {
              level: 'E2',
              spf: 'pass',
              dkim: 'pass',
              dmarc: 'pass',
              summary: `企业自述发件声明（${
                extractDomain(approval.freeze.bindingSnapshot.mailboxAddress) || 'company.example'
              }，未经第三方核验）。`,
            },
          },
        };

        await store.saveMailThread(auth.scope, newThread);
        if (approval.draftId) {
          await store.deleteDraft(auth.scope, approval.draftId);
        }

        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: isUnknown ? 'mail.send.in_flight_unknown' : 'mail.send.accepted',
          resourceType: 'mail_send_outbox',
          resourceId: approval.freeze.actionId,
          payload: {
            approvalId: approval.freeze.approvalId,
            rfc822MessageId,
            stalwartSubmissionId: kernelRes.stalwartSubmissionId ?? null,
            autoRetryCount: 0,
          },
        });

        const sendResponse = SendMailActionResultSchema.parse({
          actions: [action],
          createdThreads: [newThread],
          blocked: false,
          message: isUnknown ? IN_FLIGHT_UNKNOWN_HONEST_NOTICE : '邮件已提交，自建邮局内核已受理',
        });
        await idem.claim?.complete(200, sendResponse);
        return reply.code(200).send(sendResponse);
      } finally {
        await idem.claim?.release();
      }
    },
  );

  // 7. POST /api/v1/mail/actions/:actionId/manual-reconcile (triple-scoped)
  app.post<{ Params: { actionId: string } }>(
    '/api/v1/mail/actions/:actionId/manual-reconcile',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '发送记录人工核验')) return;

      const parsed = ManualReconcileBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '人工核验参数无效',
        });
      }

      const actionId = request.params.actionId;
      const outbox = await store.findOutboxByActionId(auth.scope, actionId);
      if (!outbox) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未在当前租户/项目作用域内找到待核对的发送记录',
        });
      }

      const thread = outbox.action.threadId
        ? await store.getMailThread(auth.scope, outbox.action.threadId)
        : null;

      // V2.15 P0-1: Enforce mailbox-level ownership on manual-reconcile
      let reconcileAuthorized = false;
      if (thread) {
        reconcileAuthorized = await canPrincipalAccessThread(store, auth, thread);
      } else {
        const approvalRecord = await store.getFrozenApprovalByActionId(auth.scope, actionId);
        const callerPrimary = normalizeValidMailboxEmail(auth.principal.mailboxAddress);
        const callerCorp = normalizeValidMailboxEmail(auth.principal.corp_email);
        if (approvalRecord) {
          const senderMailboxNorm = normalizeValidMailboxEmail(
            approvalRecord.freeze.bindingSnapshot.mailboxAddress,
          );
          if (
            approvalRecord.principalId === auth.principal.principal_id ||
            (senderMailboxNorm &&
              (senderMailboxNorm === callerPrimary || senderMailboxNorm === callerCorp))
          ) {
            reconcileAuthorized = true;
          } else if (approvalRecord.senderMode === 'bot' && approvalRecord.botId) {
            const scopedBots = await store.listBots(auth.scope);
            reconcileAuthorized = scopedBots.some(
              (b) => b.record.status === 'active' && b.record.id === approvalRecord.botId,
            );
          }
        } else if (outbox.action.senderMode === 'bot' && outbox.action.botId) {
          const scopedBots = await store.listBots(auth.scope);
          reconcileAuthorized = scopedBots.some(
            (b) => b.record.status === 'active' && b.record.id === outbox.action.botId,
          );
        }
      }
      if (!reconcileAuthorized) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          reason: 'mailbox_access_forbidden',
          message: '当前账号无权核验其他成员的邮件发送记录',
        });
      }

      let reconcileMailbox = auth.principal.mailboxAddress;
      if (outbox.action.senderMode === 'bot' && outbox.action.botId) {
        const bot = await store.getBot(auth.scope, outbox.action.botId);
        if (bot?.record.mailbox) {
          reconcileMailbox = bot.record.mailbox;
        }
      }
      const seenInKernelSent = await kernel.hasMessageInSent(
        reconcileMailbox,
        outbox.rfc822MessageId,
      );

      if (parsed.data.finding === 'confirmed_in_sent') {
        outbox.action.state = 'accepted_by_provider';
        outbox.action.statusDetail = `经 ${parsed.data.checkedBy} 在自建邮局 Sent 目录人工核实已发出（${
          parsed.data.note || '已登记'
        }；内核 Message-ID 复核=${seenInKernelSent ? '命中' : '人工外置确认'}）`;
        outbox.reconcileFinding = 'confirmed_in_sent';
        outbox.reconciledBy = parsed.data.checkedBy;
        outbox.reconciledAt = new Date().toISOString();
        await store.saveOutboxAction(outbox);

        if (thread) {
          thread.pendingSendAction = outbox.action;
          thread.verifyLabel = '已发送 · 人工核验确认已发出';
          thread.noticeType = 'none';
          thread.noticeText = '';
          thread.pending = false;
          await store.saveMailThread(auth.scope, thread);
        }

        return reply.code(200).send(
          ManualReconcileResultSchema.parse({
            action: outbox.action,
            oldApprovalTokenVoided: false,
            requiresNewApproval: false,
            message: '已登记人工核验结果：自建邮局已发箱确认发出',
          }),
        );
      }

      // confirmed_not_sent -> PERMANENTLY VOID old approval token
      await store.voidFrozenApproval(auth.scope, actionId);
      outbox.action.state = 'reconciled_not_sent';
      outbox.action.requiresNewApprovalOnNotSent = true;
      outbox.action.statusDetail = `经 ${parsed.data.checkedBy} 核实自建邮局已发箱无此邮件（Message-ID=${outbox.rfc822MessageId}）；旧审批令牌已永久作废，如需重发须重新起草并走新审批。`;
      outbox.reconcileFinding = 'confirmed_not_sent';
      outbox.reconciledBy = parsed.data.checkedBy;
      outbox.reconciledAt = new Date().toISOString();
      await store.saveOutboxAction(outbox);

      if (thread) {
        thread.pendingSendAction = outbox.action;
        thread.verifyLabel = '已核对未发出 · 旧令牌已作废';
        thread.noticeType = 'blue';
        thread.noticeText =
          '已登记为未发出，旧审批令牌已永久作废；如需重新发送，请重新起草并新建审批。';
        await store.saveMailThread(auth.scope, thread);
      }

      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'mail.send.reconciled_not_sent_token_voided',
        resourceType: 'mail_send_outbox',
        resourceId: actionId,
        payload: {
          checkedBy: parsed.data.checkedBy,
          rfc822MessageId: outbox.rfc822MessageId,
          oldApprovalId: outbox.approvalId,
        },
      });

      return reply.code(200).send(
        ManualReconcileResultSchema.parse({
          action: outbox.action,
          oldApprovalTokenVoided: true,
          requiresNewApproval: true,
          message: '已确认未发出并永久作废旧审批令牌，请新建审批后再发送（不解锁旧令牌）',
        }),
      );
    },
  );

  // V2.1 Mail Templates CRUD (strict ops_admin 403 isolation + triple isolation + audit trail)
  const handleListMailTemplates = async (
    request: import('fastify').FastifyRequest,
    reply: import('fastify').FastifyReply,
  ) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件模板库')) return;

    const list = await store.listMailTemplates(auth.scope);
    return reply.code(200).send(z.array(MailTemplateSchema).parse(list));
  };
  app.get('/api/v1/mail/templates', handleListMailTemplates);
  // V2.10 compatibility alias for host integrations querying /api/v1/templates
  app.get('/api/v1/templates', handleListMailTemplates);

  app.post('/api/v1/mail/templates', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件模板创建')) return;

    const parsed = UpsertMailTemplateInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || '邮件模板参数无效',
      });
    }

    // P1-2: POST create endpoint ALWAYS generates a fresh server-side template_id (ignores any client-supplied id)
    const templateId = `tpl_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const record: MailTemplate = MailTemplateSchema.parse({
      id: templateId,
      name: parsed.data.name,
      category: parsed.data.category,
      subjectTemplate: parsed.data.subjectTemplate,
      bodyTemplate: parsed.data.bodyTemplate,
      appendBotSignature: parsed.data.appendBotSignature,
      visualDesign: parsed.data.visualDesign,
      updatedAt: new Date().toISOString(),
      updatedBy: auth.principal.name,
    });

    try {
      const saved = await store.saveMailTemplate(auth.scope, record);
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'mail_template.created',
        resourceType: 'mail_template',
        resourceId: saved.id,
        payload: { name: saved.name, category: saved.category },
      });
      return reply.code(200).send(MailTemplateSchema.parse(saved));
    } catch (err) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: err instanceof Error ? err.message : '无权保存该邮件模板',
      });
    }
  });

  app.put<{ Params: { id: string } }>('/api/v1/mail/templates/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件模板修改')) return;

    const parsed = UpsertMailTemplateInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || '邮件模板参数无效',
      });
    }

    const existing = await store.getMailTemplate(auth.scope, request.params.id);
    if (!existing) {
      return reply.code(404).send({
        code: 'HTTP_ERROR',
        message: '未在当前项目作用域内找到指定邮件模板',
      });
    }

    const record: MailTemplate = MailTemplateSchema.parse({
      id: request.params.id,
      name: parsed.data.name,
      category: parsed.data.category,
      subjectTemplate: parsed.data.subjectTemplate,
      bodyTemplate: parsed.data.bodyTemplate,
      appendBotSignature: parsed.data.appendBotSignature,
      visualDesign: parsed.data.visualDesign,
      updatedAt: new Date().toISOString(),
      updatedBy: auth.principal.name,
    });

    const saved = await store.saveMailTemplate(auth.scope, record);
    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'mail_template.updated',
      resourceType: 'mail_template',
      resourceId: saved.id,
      payload: { name: saved.name, category: saved.category },
    });
    return reply.code(200).send(MailTemplateSchema.parse(saved));
  });

  app.delete<{ Params: { id: string } }>('/api/v1/mail/templates/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '邮件模板删除')) return;

    const deleted = await store.deleteMailTemplate(auth.scope, request.params.id);
    if (!deleted) {
      return reply.code(404).send({
        code: 'HTTP_ERROR',
        message: '未在当前项目作用域内找到指定邮件模板',
      });
    }

    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'mail_template.deleted',
      resourceType: 'mail_template',
      resourceId: request.params.id,
      payload: {},
    });
    return reply.code(204).send();
  });

  // V2.2: POST /api/v1/mail/actions/internal-forward
  // Physically breaks external recipients, enforces same legal-entity active internal Bot,
  // and enforces <=3-hop + visitedBotIds loop circuit breaker (422).
  app.post('/api/v1/mail/actions/internal-forward', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '企业内部 Bot 转发')) return;

    const parsed = InternalForwardToBotRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || '内部转发参数无效',
      });
    }

    const req = parsed.data;
    if (req.externalRecipients && req.externalRecipients.length > 0) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: '企业内部转发严禁携带任何外部收件人或外部抄送，已强制拦截以防止信息泄露',
      });
    }

    const sourceThread = await store.getMailThread(auth.scope, req.sourceThreadId);
    if (!sourceThread) {
      return reply.code(404).send({
        code: 'HTTP_ERROR',
        message: '未在当前项目作用域内找到源邮件会话',
      });
    }
    if (!(await canPrincipalAccessThread(store, auth, sourceThread))) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        reason: 'mailbox_access_forbidden',
        message: '当前账号无权将其他成员的个人邮件会话转发给内部 Bot',
      });
    }

    // Strictly enforce same (tenantId, legalEntityId, projectId) active internal Bot
    const targetBot = await store.getBot(auth.scope, req.targetBotId);
    if (!targetBot) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: '目标 Bot 不属于当前企业法人与项目作用域，严禁跨法人或向外部主体执行内部转发',
      });
    }
    if (targetBot.record.status !== 'active') {
      return reply.code(409).send({
        code: 'HTTP_ERROR',
        message: `仅允许转发至运行中的本企业内部 Bot，目标「${targetBot.record.name}」当前状态为 ${targetBot.record.status}`,
      });
    }

    const prevHop = Math.max(sourceThread.internalForwardMeta?.hopCount ?? 0, req.hopCount ?? 0);
    const nextHop = prevHop + 1;
    const prevVisited = Array.from(
      new Set([
        ...(sourceThread.internalForwardMeta?.visitedBotIds ?? []),
        ...(req.visitedBotIds ?? []),
      ]),
    );

    if (nextHop > 3) {
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'mail.internal_forward.loop_circuit_broken',
        resourceType: 'mail_thread',
        resourceId: sourceThread.id,
        payload: {
          reason: 'max_hops_exceeded',
          attemptedHop: nextHop,
          targetBotId: targetBot.record.id,
          visitedBotIds: prevVisited,
        },
      });
      return reply.code(422).send({
        code: 'HTTP_ERROR',
        message: `防死循环熔断触发：内部转发跳数已超过上限（最多 3 跳，当前第 ${nextHop} 跳），已阻断转发并转人工处理`,
      });
    }

    if (prevVisited.includes(targetBot.record.id)) {
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'mail.internal_forward.loop_circuit_broken',
        resourceType: 'mail_thread',
        resourceId: sourceThread.id,
        payload: {
          reason: 'visited_bot_cycle_detected',
          attemptedHop: nextHop,
          targetBotId: targetBot.record.id,
          visitedBotIds: prevVisited,
        },
      });
      return reply.code(422).send({
        code: 'HTTP_ERROR',
        message: `防死循环熔断触发：检测到环路转发（${targetBot.record.name} 已在本次转发链中），已自动熔断并转人工处理`,
      });
    }

    const nowIso = new Date().toISOString();
    const visitedBotIds = [...prevVisited, targetBot.record.id];
    const lastMsg = sourceThread.messages[sourceThread.messages.length - 1];
    const excerpt = (lastMsg?.bodyText || sourceThread.snippet || '').slice(0, 500);
    const noteText = req.internalNote.trim() || '请基于以下内部转交摘要跟进核对。';
    const bodyText = [
      `【纯内部转交批注（第 ${nextHop}/3 跳 · 已物理隔离外部收件人）】`,
      noteText,
      '',
      `--- 源会话摘要（原主题：${sourceThread.subject}） ---`,
      excerpt,
    ].join('\n');

    const newThreadId = `m_int_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const internalThread: MailThread = {
      id: newThreadId,
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-internal-bot', name: '内部 Bot 转交', color: '#0284c7' }],
      fromName: `${auth.principal.name} → ${targetBot.record.name}`,
      fromEmail: auth.principal.mailboxAddress,
      // Physically isolated pure-internal participants: ZERO external addresses!
      participants: [auth.principal.mailboxAddress, targetBot.record.mailbox],
      timeLabel: nowIso.slice(11, 16),
      subject: `[内部转交] ${sourceThread.subject}`,
      snippet: noteText.slice(0, 64),
      verificationLevel: 'E2',
      verifyLabel: '本企业内部纯内链（已断外链）',
      botHandling: true,
      botId: targetBot.record.id,
      botName: targetBot.record.name,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'blue',
      noticeText: `纯内部新线程（第 ${nextHop}/3 跳）：已自动清空全部外部收件人，绝不外泄给外部供应商。`,
      messages: [
        {
          id: `msg_int_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
          outgoing: false,
          senderDisplay: `${auth.principal.name}（内部转交给 ${targetBot.record.name}）`,
          senderEmail: auth.principal.mailboxAddress,
          timeLabel: nowIso.slice(11, 16),
          sentAtIso: nowIso,
          bodyText,
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: `内部转交：已物理隔离外部地址，仅在 ${auth.principal.mailboxAddress} 与内部 Bot ${targetBot.record.mailbox} 之间创建纯内部新线程（第 ${nextHop}/3 跳）。`,
        currentStatus: '当前：纯内部协同线程，禁止自动外发至源线程外部收件人。',
        coverageGap: '覆盖缺口：本线程仅限本企业同法人内部协作使用。',
        inboundDomainCheck: {
          level: 'E2',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '本企业同法人内部转发（已物理断开外部收件人链）。',
        },
      },
      internalForwardMeta: {
        isInternalOnly: true,
        sourceThreadId: sourceThread.id,
        targetBotId: targetBot.record.id,
        targetBotName: targetBot.record.name,
        targetBotMailbox: targetBot.record.mailbox,
        hopCount: nextHop,
        maxHops: 3,
        visitedBotIds,
        externalRecipientsStripped: true,
      },
    };

    const savedThread = await store.saveMailThread(auth.scope, internalThread);
    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'mail.internal_forward_to_bot',
      resourceType: 'mail_thread',
      resourceId: savedThread.id,
      payload: {
        sourceThreadId: sourceThread.id,
        targetBotId: targetBot.record.id,
        targetBotMailbox: targetBot.record.mailbox,
        hopCount: nextHop,
        visitedBotIds,
        externalRecipientsStripped: true,
      },
    });

    return reply.code(200).send(
      InternalForwardToBotResultSchema.parse({
        thread: savedThread,
        hopCount: nextHop,
        maxHops: 3,
        visitedBotIds,
        externalRecipientsIsolated: true,
        message: `已纯内部转交给「${targetBot.record.name}」（第 ${nextHop}/3 跳，已自动隔离外部收件人）`,
      }),
    );
  });
}
