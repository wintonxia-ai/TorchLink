import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FastifyReply } from 'fastify';
import type { MailAttachment, MailMessage, MailThread } from '@torchlink/core-sdk';
import {
  isValidJmapBlobId,
  KernelBlobDownloadError,
  type SelfHostedMailKernelAdapter,
} from '../kernel/types';
import type { BffStore, IsolationScope } from '../store/types';
import {
  ResendAttachmentDownloadError,
  type ResendInboundClient,
} from '../webhooks/resend-inbound-client';
import {
  ATTACHMENT_DOWNLOAD_CSP_HEADER,
  buildSafeContentDisposition,
  formatAttachmentSizeLabel,
  HEX_SHA256_RE,
  isAttachmentDownloadable,
  isValidResendProviderId,
  resolveSafeAttachmentMimeType,
} from './attachment-security';

export type ResolvedAttachmentDownloadSource =
  | { kind: 'jmap'; blobId: string }
  | { kind: 'resend'; emailId: string; attachmentId: string };

/**
 * V2.24: Batch-resolves Resend `provider_email_id` for historical `msg_in_*` messages whose
 * attachments lack both `blobId` and `resendEmailId` (0 N+1 queries; skips DB entirely when
 * no historical candidate exists or Resend credentials are unconfigured).
 */
export async function resolveHistoricalResendEmailIdsForThreads(
  store: BffStore,
  scope: IsolationScope,
  threads: ReadonlyArray<MailThread>,
  resendInboundClient?: ResendInboundClient,
): Promise<Map<string, string>> {
  if (!resendInboundClient?.hasConfiguredApiKey()) {
    return new Map();
  }

  const candidates: Array<{ messageId: string; threadId: string }> = [];
  const seenMsgIds = new Set<string>();

  for (const thread of threads) {
    for (const msg of thread.messages) {
      if (seenMsgIds.has(msg.id)) continue;
      const needsLookup = msg.attachments.some(
        (att) =>
          att.source !== 'sample' &&
          !(att.blobId && isValidJmapBlobId(att.blobId)) &&
          !isValidResendProviderId(att.resendEmailId) &&
          isValidResendProviderId(att.id),
      );
      if (needsLookup) {
        seenMsgIds.add(msg.id);
        candidates.push({ messageId: msg.id, threadId: thread.id });
      }
    }
  }

  if (candidates.length === 0) {
    return new Map();
  }

  return store.findResendInboundEmailIdsByMessages(scope, candidates);
}

/**
 * Resolves the concrete authorized backing source for a single attachment (`jmap` or `resend`).
 * Enforces fail-closed validation on both JMAP blobId and Resend provider IDs.
 */
export async function resolveAttachmentDownloadSource(params: {
  store: BffStore;
  scope: IsolationScope;
  thread: MailThread;
  message: MailMessage;
  attachment: MailAttachment;
  resendInboundClient?: ResendInboundClient;
}): Promise<ResolvedAttachmentDownloadSource | null> {
  const { store, scope, thread, message, attachment, resendInboundClient } = params;
  if (attachment.source === 'sample') return null;

  if (attachment.blobId && isValidJmapBlobId(attachment.blobId)) {
    return { kind: 'jmap', blobId: attachment.blobId };
  }

  if (!resendInboundClient?.hasConfiguredApiKey()) {
    return null;
  }
  if (!isValidResendProviderId(attachment.id)) {
    return null;
  }

  let resendEmailId = isValidResendProviderId(attachment.resendEmailId)
    ? attachment.resendEmailId
    : undefined;

  if (!resendEmailId) {
    const resolvedMap = await store.findResendInboundEmailIdsByMessages(scope, [
      { messageId: message.id, threadId: thread.id },
    ]);
    const lookedUp = resolvedMap.get(message.id);
    if (isValidResendProviderId(lookedUp)) {
      resendEmailId = lookedUp;
    }
  }

  if (!resendEmailId) {
    return null;
  }

  return {
    kind: 'resend',
    emailId: resendEmailId,
    attachmentId: attachment.id,
  };
}

/**
 * Projects `downloadable` onto every attachment inside a `MailThread` without mutating the caller's copy.
 */
export function enrichThreadAttachmentsDownloadable(
  thread: MailThread,
  historicalEmailIdByMessage: ReadonlyMap<string, string>,
  resendDownloadEnabled: boolean,
): MailThread {
  return {
    ...thread,
    messages: thread.messages.map((msg) => {
      if (msg.attachments.length === 0) return msg;
      const fallbackEmailId = historicalEmailIdByMessage.get(msg.id);
      return {
        ...msg,
        attachments: msg.attachments.map((att) => ({
          ...att,
          downloadable: isAttachmentDownloadable(att, {
            resendEmailId: fallbackEmailId,
            resendDownloadEnabled,
          }),
        })),
      };
    }),
  };
}

export interface StreamAuthorizedAttachmentParams {
  reply: FastifyReply;
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  resendInboundClient?: ResendInboundClient;
  scope: IsolationScope;
  mailboxAddress: string;
  thread: MailThread;
  message: MailMessage;
  attachment: MailAttachment;
  maxAttachmentDownloadBytes: number;
  /** When true (Bot Gateway / MCP), always compute & emit a verified 64-hex X-TorchLink-Attachment-Sha256 */
  requireSha256Header: boolean;
  /** Include `blockedBy` alongside `reason` in error JSON bodies (Bot Gateway contract) */
  includeBlockedByInErrors?: boolean;
  /** Temp file prefix (distinguishes bot vs web downloads in tmpdir) */
  tempFilePrefix: string;
  /** Optional metadata-only audit hook called strictly BEFORE sending 200 bytes */
  onBeforeSendSuccess?: (meta: {
    sizeBytes: number;
    sha256Hex: string;
    safeMime: string;
    sourceKind: 'jmap' | 'resend';
    targetHost?: string;
  }) => Promise<void>;
}

function sendAttachmentError(
  reply: FastifyReply,
  statusCode: number,
  reason: string,
  message: string,
  includeBlockedBy: boolean,
) {
  const code =
    statusCode === 403
      ? '403_FORBIDDEN'
      : statusCode === 409
        ? '409_CONFLICT'
        : 'HTTP_ERROR';
  return reply.code(statusCode).send({
    code,
    ...(includeBlockedBy ? { blockedBy: reason } : {}),
    reason,
    message,
  });
}

/**
 * Shared authorized streaming attachment download handler for BOTH Bot Gateway/MCP and Web routes.
 * Supports:
 * 1. Stalwart JMAP blobs (O(1)-RAM direct passthrough when length & SHA-256 are verified; bounded 0o600 temp-file staging otherwise)
 * 2. Resend Receiving external inbound attachments (new + historical `msg_in_*` resolved via scoped ledger):
 *    - SSRF-hardened Pinned-IP `node:https` download with zero credentials leaked to `download_url`
 *    - Bounded 0o600 temp-file staging (~64 KiB constant RAM) enforcing `maxAttachmentDownloadBytes`
 *    - Computes exact real `Content-Length` & `X-TorchLink-Attachment-Sha256` over actual bytes
 *    - Best-effort backfills verified `sizeBytes`, `sizeLabel`, `sha256`, `sha256Verified`, `source`, `resendEmailId`
 *    - Preserves all MIME downgrade, Content-Disposition Bidi stripping, nosniff, CSP sandbox & Cache-Control guardrails
 */
export async function streamAuthorizedAttachmentReply(
  params: StreamAuthorizedAttachmentParams,
): Promise<unknown> {
  const {
    reply,
    store,
    kernel,
    resendInboundClient,
    scope,
    mailboxAddress,
    thread,
    message,
    attachment,
    maxAttachmentDownloadBytes,
    requireSha256Header,
    includeBlockedByInErrors = false,
    tempFilePrefix,
    onBeforeSendSuccess,
  } = params;

  const source = await resolveAttachmentDownloadSource({
    store,
    scope,
    thread,
    message,
    attachment,
    resendInboundClient,
  });

  if (!source) {
    return sendAttachmentError(
      reply,
      409,
      'attachment_not_downloadable',
      '该附件缺少有效的邮局内核 Blob 实体或外部入站附件引用（如示例/无实体附件），无法下载原始内容',
      includeBlockedByInErrors,
    );
  }

  if (
    typeof attachment.sizeBytes === 'number' &&
    attachment.sizeBytes > maxAttachmentDownloadBytes
  ) {
    return sendAttachmentError(
      reply,
      413,
      'attachment_too_large',
      `附件大小 (${attachment.sizeBytes} 字节) 超过允许下载上限 (${maxAttachmentDownloadBytes} 字节)`,
      includeBlockedByInErrors,
    );
  }

  const requestAbortController = new AbortController();
  const onClientAbort = () => {
    if (!reply.raw.writableEnded) {
      requestAbortController.abort();
    }
  };
  reply.raw.once('close', onClientAbort);

  try {
    let upstreamStream: import('node:stream').Readable;
    let upstreamContentType: string;
    let upstreamContentLength: number | undefined;
    let upstreamAbort: () => void;
    let targetHost: string | undefined;

    if (source.kind === 'jmap') {
      const blob = await kernel.downloadBlob({
        mailboxAddress,
        blobId: source.blobId,
        name: attachment.name,
        contentType: attachment.contentType,
        maxBytes: maxAttachmentDownloadBytes,
      });
      upstreamStream = blob.stream;
      upstreamContentType = blob.contentType;
      upstreamContentLength = blob.contentLength;
      upstreamAbort = blob.abort;
    } else {
      const resendDl = await resendInboundClient!.downloadReceivedAttachment({
        emailId: source.emailId,
        attachmentId: source.attachmentId,
        maxBytes: maxAttachmentDownloadBytes,
        signal: requestAbortController.signal,
      });
      upstreamStream = resendDl.stream;
      upstreamContentType = resendDl.contentType;
      upstreamContentLength = resendDl.contentLength;
      upstreamAbort = resendDl.abort;
      targetHost = resendDl.targetHost;
    }

    reply.raw.off('close', onClientAbort);

    const safeMime = resolveSafeAttachmentMimeType(
      attachment.contentType,
      upstreamContentType,
      attachment.name,
    );
    const contentDisposition = buildSafeContentDisposition(attachment.name);

    const applySecurityHeaders = (contentLength: number, sha256Hex: string) => {
      reply.header('Content-Type', safeMime);
      reply.header('Content-Disposition', contentDisposition);
      reply.header('X-Content-Type-Options', 'nosniff');
      reply.header('Content-Security-Policy', ATTACHMENT_DOWNLOAD_CSP_HEADER);
      reply.header('Cache-Control', 'private, no-store');
      reply.header('Content-Length', String(contentLength));
      if (HEX_SHA256_RE.test(sha256Hex)) {
        reply.header('X-TorchLink-Attachment-Sha256', sha256Hex.toLowerCase());
      }
    };

    const hasKnownValidLength =
      typeof upstreamContentLength === 'number' &&
      Number.isSafeInteger(upstreamContentLength) &&
      upstreamContentLength >= 0 &&
      upstreamContentLength <= maxAttachmentDownloadBytes;
    const hasValidStoredSha256 =
      HEX_SHA256_RE.test(attachment.sha256) && attachment.sha256Verified !== false;

    // Case 1 (JMAP only): Known valid Content-Length <= maxBytes AND verified SHA-256 (or Web JMAP passthrough)
    // -> direct O(1)-RAM passthrough!
    // NOTE: Resend external inbound attachments ALWAYS take Case 2 (bounded 0o600 temp-file staging)
    // so the real binary SHA-256 & exact Content-Length are cryptographically verified over actual bytes!
    if (
      source.kind === 'jmap' &&
      hasKnownValidLength &&
      (!requireSha256Header || hasValidStoredSha256)
    ) {
      const declaredLen = upstreamContentLength!;
      const normalizedSha256 = hasValidStoredSha256 ? attachment.sha256.toLowerCase() : '';
      if (onBeforeSendSuccess) {
        await onBeforeSendSuccess({
          sizeBytes: declaredLen,
          sha256Hex: normalizedSha256,
          safeMime,
          sourceKind: 'jmap',
        });
      }
      applySecurityHeaders(declaredLen, normalizedSha256);

      let streamedBytes = 0;
      const passthroughGuard = new Transform({
        transform(chunk, _encoding, callback) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          streamedBytes += buf.byteLength;
          if (streamedBytes > maxAttachmentDownloadBytes) {
            upstreamAbort();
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

      const abortAll = () => {
        upstreamAbort();
        if (!passthroughGuard.destroyed) {
          passthroughGuard.destroy();
        }
      };

      upstreamStream.once('error', () => {
        abortAll();
        if (!reply.raw.destroyed) {
          reply.raw.destroy();
        }
      });
      passthroughGuard.once('error', () => {
        upstreamAbort();
        if (!reply.raw.destroyed) {
          reply.raw.destroy();
        }
      });
      reply.raw.once('close', () => {
        if (!reply.raw.writableEnded) {
          abortAll();
        }
      });

      upstreamStream.pipe(passthroughGuard);
      return reply.code(200).send(passthroughGuard);
    }

    // Case 2: Resend external inbound OR JMAP with unknown length / unverified SHA-256 ->
    // stream into bounded 0o600 temp file (~64 KiB constant RAM) while computing real SHA-256 & byte count,
    // abort + unlink + return clean JSON 413 on overflow, otherwise backfill & stream back with idempotent unlink.
    const effectiveTempPrefix =
      source.kind === 'resend' ? 'torchlink-resend-att' : tempFilePrefix;
    const tempPath = path.join(
      os.tmpdir(),
      `${effectiveTempPrefix}-${Date.now()}-${crypto.randomBytes(16).toString('hex')}.tmp`,
    );
    let tempUnlinked = false;
    const unlinkTempFile = () => {
      if (tempUnlinked) return;
      void fs.promises
        .unlink(tempPath)
        .then(() => {
          tempUnlinked = true;
        })
        .catch((unlinkErr: NodeJS.ErrnoException) => {
          if (unlinkErr?.code === 'ENOENT') {
            tempUnlinked = true;
          }
        });
    };

    let streamedBytes = 0;
    const sha256Hasher = crypto.createHash('sha256');
    const writeStream = fs.createWriteStream(tempPath, { flags: 'wx', mode: 0o600 });
    const byteCounterAndHasher = new Transform({
      transform(chunk, _encoding, callback) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        streamedBytes += buf.byteLength;
        if (streamedBytes > maxAttachmentDownloadBytes) {
          upstreamAbort();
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
        sha256Hasher.update(buf);
        callback(null, buf);
      },
    });

    let clientDisconnectedDuringStage = false;
    const onClientCloseDuringStage = () => {
      if (!reply.raw.writableEnded) {
        clientDisconnectedDuringStage = true;
        upstreamAbort();
      }
    };
    reply.raw.once('close', onClientCloseDuringStage);

    try {
      await pipeline(upstreamStream, byteCounterAndHasher, writeStream);
    } catch (streamErr) {
      reply.raw.off('close', onClientCloseDuringStage);
      upstreamAbort();
      if (!writeStream.closed) {
        const closePromise = new Promise<void>((resolve) => {
          writeStream.once('close', () => resolve());
        });
        writeStream.destroy();
        await closePromise;
      }
      await fs.promises.unlink(tempPath).catch(() => {});
      tempUnlinked = true;
      if (clientDisconnectedDuringStage || reply.raw.destroyed || reply.raw.closed) {
        return;
      }
      throw streamErr;
    }
    reply.raw.off('close', onClientCloseDuringStage);

    if (clientDisconnectedDuringStage || reply.raw.destroyed || reply.raw.closed) {
      await fs.promises.unlink(tempPath).catch(() => {});
      tempUnlinked = true;
      return;
    }

    const computedSha256 = sha256Hasher.digest('hex');

    // [V2.24 P1-1] Fail-closed anti-tamper integrity check: once a real content SHA-256 has been
    // verified and persisted (`sha256Verified === true`), any mismatch on re-download MUST abort,
    // unlink the staged temp file, log a sanitized security alert, and refuse to backfill or serve bytes!
    if (
      attachment.sha256Verified === true &&
      typeof attachment.sha256 === 'string' &&
      HEX_SHA256_RE.test(attachment.sha256) &&
      computedSha256 !== attachment.sha256.toLowerCase()
    ) {
      await fs.promises.unlink(tempPath).catch(() => {});
      tempUnlinked = true;
      reply.log?.warn(
        {
          event: 'attachment.integrity_mismatch',
          sourceKind: source.kind,
          threadId: thread.id,
          messageId: message.id,
          attachmentId: attachment.id,
          ...(targetHost ? { targetHost } : {}),
        },
        'Blocked attachment download: computed SHA-256 does not match stored verified content SHA-256',
      );
      return sendAttachmentError(
        reply,
        502,
        'attachment_integrity_mismatch',
        '附件完整性校验失败：上游返回内容与已验证的 SHA-256 哈希不一致，已 fail-closed 拦截',
        includeBlockedByInErrors,
      );
    }

    // Best-effort metadata backfill for Resend inbound attachments (persists real sizeBytes, sha256, resendEmailId)
    if (source.kind === 'resend') {
      const needsBackfill =
        attachment.sha256Verified !== true ||
        attachment.source !== 'resend' ||
        attachment.resendEmailId !== source.emailId;
      if (needsBackfill) {
        await store
          .backfillAttachmentMetadata(scope, {
            threadId: thread.id,
            messageId: message.id,
            attachmentId: attachment.id,
            patch: {
              sizeBytes: streamedBytes,
              sizeLabel: formatAttachmentSizeLabel(streamedBytes),
              sha256: computedSha256,
              sha256Verified: true,
              source: 'resend',
              resendEmailId: source.emailId,
            },
          })
          .catch(() => {
            // Best-effort backfill: never fail an otherwise successful attachment download
          });
      }
    }

    if (onBeforeSendSuccess) {
      try {
        await onBeforeSendSuccess({
          sizeBytes: streamedBytes,
          sha256Hex: computedSha256,
          safeMime,
          sourceKind: source.kind,
          targetHost,
        });
      } catch (auditErr) {
        await fs.promises.unlink(tempPath).catch(() => {});
        tempUnlinked = true;
        throw auditErr;
      }
    }

    if (reply.raw.destroyed || reply.raw.closed) {
      await fs.promises.unlink(tempPath).catch(() => {});
      tempUnlinked = true;
      return;
    }

    applySecurityHeaders(streamedBytes, computedSha256);
    const readStream = fs.createReadStream(tempPath);
    readStream.once('close', unlinkTempFile);
    readStream.once('error', () => {
      readStream.destroy();
      unlinkTempFile();
    });
    reply.raw.once('close', () => {
      if (!readStream.closed) {
        readStream.destroy();
      } else {
        unlinkTempFile();
      }
    });
    return reply.code(200).send(readStream);
  } catch (err) {
    reply.raw.off('close', onClientAbort);
    if (err instanceof KernelBlobDownloadError) {
      return sendAttachmentError(
        reply,
        err.httpStatus,
        err.reason,
        err.message,
        includeBlockedByInErrors,
      );
    }
    if (err instanceof ResendAttachmentDownloadError) {
      return sendAttachmentError(
        reply,
        err.httpStatus,
        err.reason,
        err.message,
        includeBlockedByInErrors,
      );
    }
    return sendAttachmentError(
      reply,
      502,
      'attachment_upstream_error',
      '附件下载失败，外部或上游存储服务暂不可用',
      includeBlockedByInErrors,
    );
  }
}
