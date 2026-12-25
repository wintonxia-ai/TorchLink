import crypto from 'node:crypto';
import fs from 'node:fs';
import type { MailAttachment } from '@torchlink/core-sdk';

export interface ResendInboundClientOptions {
  apiKey?: string;
  apiKeyFile?: string;
  baseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface ParsedInboundEmail {
  emailId: string;
  fromName: string;
  fromEmail: string;
  to: string[];
  cc: string[];
  receivedFor: string[];
  subject: string;
  bodyText: string;
  snippet: string;
  rfcMessageId?: string;
  inReplyTo?: string;
  references?: string;
  referencedMessageIds: string[];
  attachments: MailAttachment[];
  createdAtIso: string;
  rawHeaders: Record<string, string>;
}

export class ResendInboundClientError extends Error {
  readonly statusCode?: number;
  readonly retryable: boolean;

  constructor(message: string, options: { statusCode?: number; retryable: boolean }) {
    super(message);
    this.name = 'ResendInboundClientError';
    this.statusCode = options.statusCode;
    this.retryable = options.retryable;
  }
}

const DEFAULT_RESEND_BASE_URL = 'https://api.resend.com';
const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Loads the Resend Receiving API key from `apiKey` or `apiKeyFile` (trimmed, never logged).
 */
export function resolveResendApiKey(options: {
  apiKey?: string;
  apiKeyFile?: string;
}): string | undefined {
  const direct = options.apiKey?.trim();
  if (direct) return direct;
  const filePath = options.apiKeyFile?.trim();
  if (!filePath) return undefined;
  try {
    const content = fs.readFileSync(filePath, 'utf8').trim();
    return content.length > 0 ? content : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Parses an RFC 5322 address string such as `"张三 <ZhangSan@Vendor.COM>"` or `sales@vendor.com`
 * into `{ displayName, email }` with lowercased email.
 */
export function parseEmailAddress(raw: string): { displayName: string; email: string } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const angleMatch = trimmed.match(/^(.*?)<([^<>\s@]+@[^<>\s@]+)>\s*$/);
  if (angleMatch) {
    const rawName = angleMatch[1]
      .trim()
      .replace(/^["']+/, '')
      .replace(/["']+$/, '')
      .trim();
    const email = angleMatch[2].trim().toLowerCase();
    return {
      displayName: rawName || email.split('@')[0] || email,
      email,
    };
  }

  const directMatch = trimmed.match(/([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  if (directMatch) {
    const email = directMatch[1].trim().toLowerCase();
    return {
      displayName: email.split('@')[0] || email,
      email,
    };
  }

  return null;
}

function splitAddressList(raw: string): string[] {
  const items: string[] = [];
  let current = '';
  let inQuotes = false;
  let inAngle = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '"' && raw[i - 1] !== '\\') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === '<') inAngle = true;
      else if (ch === '>') inAngle = false;
      else if (ch === ',' && !inAngle) {
        if (current.trim()) items.push(current.trim());
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current.trim()) items.push(current.trim());
  return items;
}

/**
 * Extracts deduplicated lowercase email addresses from string or string[] fields.
 */
export function extractEmailsList(value: unknown): string[] {
  const rawList: string[] = [];
  if (typeof value === 'string') {
    rawList.push(...splitAddressList(value));
  } else if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === 'string') {
        rawList.push(...splitAddressList(item));
      } else if (item && typeof item === 'object' && typeof (item as { email?: unknown }).email === 'string') {
        rawList.push((item as { email: string }).email);
      }
    }
  }

  const seen = new Set<string>();
  const result: string[] = [];
  for (const entry of rawList) {
    const parsed = parseEmailAddress(entry);
    if (!parsed) continue;
    if (!seen.has(parsed.email)) {
      seen.add(parsed.email);
      result.push(parsed.email);
    }
  }
  return result;
}

/**
 * Normalizes an RFC 5322 Message-ID by trimming whitespace, stripping `<` / `>`, and lowercasing.
 */
export function normalizeRfcMessageId(raw: string): string {
  return raw
    .trim()
    .replace(/^<+/, '')
    .replace(/>+$/, '')
    .trim()
    .toLowerCase();
}

/**
 * Extracts deduplicated normalized Message-IDs from `In-Reply-To` (highest priority)
 * and `References` (most recent reference first).
 */
export function extractReferencedMessageIds(inReplyTo?: string, references?: string): string[] {
  const seen = new Set<string>();
  const ordered: string[] = [];

  const collect = (raw: string | undefined, reverseOrder: boolean) => {
    if (!raw || !raw.trim()) return;
    const angleMatches = Array.from(raw.matchAll(/<([^<>\s]+)>/g), (m) => m[1]);
    const tokens =
      angleMatches.length > 0
        ? angleMatches
        : raw
            .split(/[\s,]+/)
            .map((t) => t.trim())
            .filter(Boolean);
    const list = reverseOrder ? [...tokens].reverse() : tokens;
    for (const token of list) {
      const norm = normalizeRfcMessageId(token);
      if (norm && !seen.has(norm)) {
        seen.add(norm);
        ordered.push(norm);
      }
    }
  };

  collect(inReplyTo, false);
  collect(references, true);
  return ordered;
}

/**
 * Normalizes mail headers from either `{ [name]: value }` object or `[{ name, value }]` array
 * into a lowercase-keyed map.
 */
export function normalizeHeadersMap(headers: unknown): Record<string, string> {
  const map: Record<string, string> = {};
  if (!headers) return map;

  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (!item || typeof item !== 'object') continue;
      const name = (item as { name?: unknown }).name;
      const value = (item as { value?: unknown }).value;
      if (typeof name === 'string' && typeof value === 'string') {
        const key = name.trim().toLowerCase();
        if (key) {
          map[key] = map[key] ? `${map[key]}, ${value.trim()}` : value.trim();
        }
      }
    }
    return map;
  }

  if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
      const key = k.trim().toLowerCase();
      if (!key) continue;
      if (typeof v === 'string') {
        map[key] = v.trim();
      } else if (Array.isArray(v)) {
        const joined = v
          .filter((x): x is string => typeof x === 'string')
          .map((x) => x.trim())
          .filter(Boolean)
          .join(', ');
        if (joined) map[key] = joined;
      }
    }
  }
  return map;
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex: string) => {
      const cp = Number.parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const cp = Number.parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
}

/**
 * Strips `<script>`, `<style>`, embedded active tags, HTML comments, and markup tags from HTML
 * to produce clean, non-executable plain text for inbox display and snippets.
 */
export function stripHtmlToSafeText(html: string): string {
  if (!html) return '';
  let text = html;
  // Remove dangerous executable/style blocks completely (including their inner content)
  text = text
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, ' ')
    .replace(/<script\b[^>]*>[\s\S]*$/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript\s*>/gi, ' ')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe\s*>/gi, ' ')
    .replace(/<object\b[^>]*>[\s\S]*?<\/object\s*>/gi, ' ')
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg\s*>/gi, ' ')
    .replace(/<embed\b[^>]*\/?>/gi, ' ');

  // Preserve readable line breaks for block-level tags
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|li|tr|h[1-6]|blockquote|section|article)>/gi, '\n');

  // Strip all remaining HTML tags
  text = text.replace(/<[^>]*(?:>|$)/g, '');

  // Decode standard HTML entities
  text = decodeHtmlEntities(text);

  // Clean up whitespace while keeping paragraph breaks
  return text
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function formatByteSize(bytes: unknown): string {
  const num = typeof bytes === 'number' ? bytes : Number(bytes);
  if (!Number.isFinite(num) || num < 0) return '未知大小';
  if (num < 1024) return `${Math.round(num)} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1).replace(/\.0$/, '')} KB`;
  return `${(num / (1024 * 1024)).toFixed(1).replace(/\.0$/, '')} MB`;
}

function parseAttachmentsMetadata(emailId: string, rawAttachments: unknown): MailAttachment[] {
  if (!Array.isArray(rawAttachments)) return [];
  const results: MailAttachment[] = [];
  for (let idx = 0; idx < rawAttachments.length; idx += 1) {
    const item = rawAttachments[idx];
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const filename =
      typeof obj.filename === 'string' && obj.filename.trim()
        ? obj.filename.trim()
        : typeof obj.name === 'string' && obj.name.trim()
          ? obj.name.trim()
          : `attachment-${idx + 1}`;
    const contentType =
      typeof obj.content_type === 'string' && obj.content_type.trim()
        ? obj.content_type.trim()
        : typeof obj.contentType === 'string' && obj.contentType.trim()
          ? obj.contentType.trim()
          : 'application/octet-stream';
    const rawSize = obj.size;
    const sha256 =
      typeof obj.sha256 === 'string' && obj.sha256.trim()
        ? obj.sha256.trim()
        : crypto
            .createHash('sha256')
            .update(`${emailId}:${idx}:${filename}:${contentType}:${String(rawSize ?? '')}`)
            .digest('hex');
    const id =
      typeof obj.id === 'string' && obj.id.trim()
        ? obj.id.trim()
        : `att_${idx}_${sha256.slice(0, 8)}`;

    results.push({
      id,
      name: filename,
      contentType,
      sizeLabel: formatByteSize(rawSize),
      sha256,
    });
  }
  return results;
}

export class ResendInboundClient {
  private readonly apiKey?: string;
  private readonly apiKeyFile?: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ResendInboundClientOptions = {}) {
    this.apiKey = options.apiKey;
    this.apiKeyFile = options.apiKeyFile;
    this.baseUrl = (options.baseUrl?.trim() || DEFAULT_RESEND_BASE_URL).replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  hasConfiguredApiKey(): boolean {
    return Boolean(resolveResendApiKey({ apiKey: this.apiKey, apiKeyFile: this.apiKeyFile }));
  }

  async fetchReceivedEmail(emailId: string): Promise<ParsedInboundEmail> {
    const token = resolveResendApiKey({ apiKey: this.apiKey, apiKeyFile: this.apiKeyFile });
    if (!token) {
      throw new ResendInboundClientError('Inbound receiving API key is not configured', {
        statusCode: 503,
        retryable: true,
      });
    }

    const url = `${this.baseUrl}/emails/receiving/${encodeURIComponent(emailId)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Network error';
      throw new ResendInboundClientError(`Upstream receiving API request failed: ${msg}`, {
        retryable: true,
      });
    } finally {
      clearTimeout(timer);
    }

    if (!res.ok) {
      const retryable = res.status >= 500 || res.status === 429 || res.status === 408;
      throw new ResendInboundClientError(`Upstream receiving API returned HTTP ${res.status}`, {
        statusCode: res.status,
        retryable,
      });
    }

    let payload: Record<string, unknown>;
    try {
      const rawJson = (await res.json()) as unknown;
      if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
        throw new Error('Response payload is not a JSON object');
      }
      // Some endpoints wrap payload under { data: { ... } }
      const obj = rawJson as Record<string, unknown>;
      payload =
        obj.data && typeof obj.data === 'object' && !Array.isArray(obj.data)
          ? (obj.data as Record<string, unknown>)
          : obj;
    } catch (err) {
      throw new ResendInboundClientError(
        `Failed to parse upstream receiving API response: ${err instanceof Error ? err.message : 'invalid JSON'}`,
        { statusCode: 502, retryable: true },
      );
    }

    const rawFrom = typeof payload.from === 'string' ? payload.from : '';
    const parsedFrom = parseEmailAddress(rawFrom);
    const fromEmail = parsedFrom?.email ?? (rawFrom.trim().toLowerCase() || 'unknown@external.invalid');
    const fromName = parsedFrom?.displayName ?? fromEmail;

    const to = extractEmailsList(payload.to);
    const cc = extractEmailsList(payload.cc);
    const receivedFor = extractEmailsList(payload.received_for);

    const headersMap = normalizeHeadersMap(payload.headers);
    const rfcMessageIdRaw =
      (typeof payload.message_id === 'string' && payload.message_id.trim()) ||
      headersMap['message-id'];
    const rfcMessageId = rfcMessageIdRaw ? rfcMessageIdRaw.trim() : undefined;
    const inReplyTo = headersMap['in-reply-to'];
    const references = headersMap['references'];
    const referencedMessageIds = extractReferencedMessageIds(inReplyTo, references);

    const rawText = typeof payload.text === 'string' ? payload.text.trim() : '';
    const rawHtml = typeof payload.html === 'string' ? payload.html : '';
    const bodyText = rawText || stripHtmlToSafeText(rawHtml) || '（无正文内容）';
    const snippet = bodyText.replace(/\s+/g, ' ').trim().slice(0, 80);

    const subject =
      typeof payload.subject === 'string' && payload.subject.trim()
        ? payload.subject.trim()
        : '（无主题）';

    const createdAtRaw =
      typeof payload.created_at === 'string' && payload.created_at.trim()
        ? payload.created_at.trim()
        : new Date().toISOString();
    const createdAtDate = new Date(createdAtRaw);
    const createdAtIso = Number.isNaN(createdAtDate.getTime())
      ? new Date().toISOString()
      : createdAtDate.toISOString();

    const attachments = parseAttachmentsMetadata(emailId, payload.attachments);

    return {
      emailId: typeof payload.id === 'string' && payload.id.trim() ? payload.id.trim() : emailId,
      fromName,
      fromEmail,
      to,
      cc,
      receivedFor,
      subject,
      bodyText,
      snippet,
      rfcMessageId,
      inReplyTo,
      references,
      referencedMessageIds,
      attachments,
      createdAtIso,
      rawHeaders: headersMap,
    };
  }
}
