import { type MailAttachment } from '@torchlink/core-sdk';
import { isValidJmapBlobId } from '../kernel/types';

export const DEFAULT_MAX_ATTACHMENT_DOWNLOAD_BYTES = 26_214_400; // 25 MiB
export const DEFAULT_ATTACHMENT_DOWNLOAD_RATE_LIMIT_PER_MIN = 60;
export const MAX_ATTACHMENT_RATE_WINDOW_ENTRIES = 10_000;
export const ATTACHMENT_DOWNLOAD_CSP_HEADER = "default-src 'none'; sandbox";
export const HEX_SHA256_RE = /^[a-fA-F0-9]{64}$/;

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

const ACTIVE_DANGEROUS_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.xhtml',
  '.svg',
  '.js',
  '.mjs',
  '.xml',
  '.swf',
]);

const SAFE_MIME_TYPE_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;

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

function hasDangerousAttachmentExtension(rawName?: string): boolean {
  if (typeof rawName !== 'string') return false;
  const cleaned = rawName.trim().replace(/[\s.]+$/, '');
  if (!cleaned) return false;
  const lastDot = cleaned.lastIndexOf('.');
  if (lastDot <= 0) return false;
  const ext = cleaned.slice(lastDot).toLowerCase();
  return ACTIVE_DANGEROUS_EXTENSIONS.has(ext);
}

/**
 * Dual-source MIME + dangerous extension check across stored attachment metadata, upstream JMAP
 * Content-Type, and optional filename. If ANY source indicates active/dangerous content
 * (HTML/SVG/JS/XML/SWF), force `application/octet-stream`.
 */
export function resolveSafeAttachmentMimeType(
  metaMime?: string,
  upstreamMime?: string,
  filename?: string,
): string {
  if (
    isExplicitlyDangerousMimeType(metaMime) ||
    isExplicitlyDangerousMimeType(upstreamMime) ||
    hasDangerousAttachmentExtension(filename)
  ) {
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
 * Creates a bounded 60-second sliding-window rate limiter with lazy/periodic sweep & FIFO eviction.
 */
export function createAttachmentDownloadRateLimiter(limitPerMin: number) {
  const rateWindowMap = new Map<string, number[]>();
  let opsSinceSweep = 0;

  const sweepExpired = (cutoff: number) => {
    for (const [bucketKey, timestamps] of rateWindowMap.entries()) {
      const lastTs = timestamps[timestamps.length - 1];
      if (lastTs === undefined || lastTs <= cutoff) {
        rateWindowMap.delete(bucketKey);
      }
    }
  };

  return (key: string): { allowed: true } | { allowed: false; retryAfterSec: number } => {
    const now = Date.now();
    const cutoff = now - 60_000;
    opsSinceSweep += 1;
    if (opsSinceSweep >= 256 || rateWindowMap.size >= MAX_ATTACHMENT_RATE_WINDOW_ENTRIES) {
      opsSinceSweep = 0;
      sweepExpired(cutoff);
    }

    const prev = rateWindowMap.get(key);
    const active = prev ? prev.filter((ts) => ts > cutoff) : [];
    if (active.length === 0 && prev) {
      rateWindowMap.delete(key);
    }
    if (active.length >= limitPerMin) {
      rateWindowMap.set(key, active);
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    if (!rateWindowMap.has(key) && rateWindowMap.size >= MAX_ATTACHMENT_RATE_WINDOW_ENTRIES) {
      const oldestKey = rateWindowMap.keys().next().value;
      if (oldestKey !== undefined) {
        rateWindowMap.delete(oldestKey);
      }
    }
    active.push(now);
    rateWindowMap.delete(key);
    rateWindowMap.set(key, active);
    return { allowed: true };
  };
}
