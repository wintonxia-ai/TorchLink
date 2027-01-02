import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Readable } from 'node:stream';
import type { MailAttachment } from '@torchlink/core-sdk';
import {
  formatAttachmentSizeLabel,
  isValidResendProviderId,
} from '../utils/attachment-security';
import {
  createPinnedLookupFunction,
  isBlockedIpAddress,
  isLoopbackHostOrIp,
  type DnsLookupFn,
  type ResolvedPinnedAddress,
} from './inbound-mail-notifier';

export interface ResendInboundClientOptions {
  apiKey?: string;
  apiKeyFile?: string;
  baseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  /**
   * Optional custom fetch for `download_url` binary download in deterministic unit tests.
   * When omitted (production default), `download_url` ALWAYS uses pinned-IP `node:https`
   * (eliminating DNS Rebinding TOCTOU).
   */
  downloadFetchImpl?: typeof fetch;
  /** Optional custom DNS lookup for deterministic SSRF/DNS-rebinding tests */
  dnsLookup?: DnsLookupFn;
  /**
   * Code-only test escape hatch allowing `http://127.0.0.1:<port>` / `[::1]` / `localhost`
   * mock servers in automated unit tests. NEVER read from any environment variable!
   */
  allowUnsafeLoopbackForTest?: boolean;
}

export interface ResendReceivedAttachmentMeta {
  id: string;
  filename: string;
  contentType: string;
  sizeBytes?: number;
  downloadUrl: string;
  expiresAt?: string;
}

export interface ResendAttachmentDownloadResult {
  stream: Readable;
  contentType: string;
  contentLength?: number;
  filename?: string;
  targetHost: string;
  abort: () => void;
}

export type ResendAttachmentDownloadErrorCode =
  | 'invalid_provider_id'
  | 'config_not_ready'
  | 'attachment_unavailable'
  | 'attachment_too_large'
  | 'ssrf_blocked'
  | 'redirect_blocked'
  | 'timeout'
  | 'upstream_error';

export class ResendAttachmentDownloadError extends Error {
  readonly code: ResendAttachmentDownloadErrorCode;
  readonly httpStatus: 400 | 404 | 409 | 413 | 502 | 503;
  readonly reason: string;
  readonly targetHost?: string;

  constructor(
    code: ResendAttachmentDownloadErrorCode,
    httpStatus: 400 | 404 | 409 | 413 | 502 | 503,
    reason: string,
    message: string,
    targetHost?: string,
  ) {
    super(message);
    this.name = 'ResendAttachmentDownloadError';
    this.code = code;
    this.httpStatus = httpStatus;
    this.reason = reason;
    this.targetHost = targetHost;
  }
}

export interface ParsedInboundEmail {
  original?: {
    id: unknown;
    created: unknown;
    from: string;
    returnPath: unknown;
    excluded: boolean;
  };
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

const ALLOWED_DOWNLOAD_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const HEX_SHA256_RE = /^[a-f0-9]{64}$/i;
const DEFAULT_ATTACHMENT_DOWNLOAD_TIMEOUT_MS = 30_000;

function stripIpv6Brackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
}

function parseNonNegativeSafeInt(raw: unknown): number | undefined {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? raw : undefined;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    const num = Number(raw.trim());
    return Number.isSafeInteger(num) && num >= 0 ? num : undefined;
  }
  return undefined;
}

function isRedirectFetchError(err: unknown): boolean {
  const inspect = (value: unknown): boolean => {
    if (!value || typeof value !== 'object') return false;
    const obj = value as { message?: unknown; code?: unknown };
    const msg = typeof obj.message === 'string' ? obj.message.toLowerCase() : '';
    const code = typeof obj.code === 'string' ? obj.code.toLowerCase() : '';
    return msg.includes('redirect') || code.includes('redirect');
  };
  if (inspect(err)) return true;
  if (err && typeof err === 'object' && 'cause' in err) {
    return inspect((err as { cause?: unknown }).cause);
  }
  return false;
}

function parseAttachmentsMetadata(emailId: string, rawAttachments: unknown): MailAttachment[] {
  if (!Array.isArray(rawAttachments)) return [];
  const validEmailId = isValidResendProviderId(emailId) ? emailId : undefined;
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
    const sizeBytes = parseNonNegativeSafeInt(rawSize);
    const hasExplicitSha256 =
      typeof obj.sha256 === 'string' && HEX_SHA256_RE.test(obj.sha256.trim());
    const sha256 = hasExplicitSha256
      ? (obj.sha256 as string).trim().toLowerCase()
      : crypto
          .createHash('sha256')
          .update(`${emailId}:${idx}:${filename}:${contentType}:${String(rawSize ?? '')}`)
          .digest('hex');
    const rawProviderAttId = typeof obj.id === 'string' && obj.id.trim() ? obj.id.trim() : '';
    const hasValidProviderAttId = isValidResendProviderId(rawProviderAttId);
    const id = rawProviderAttId || `att_${idx}_${sha256.slice(0, 8)}`;

    results.push({
      id,
      name: filename,
      contentType,
      sizeLabel: formatAttachmentSizeLabel(sizeBytes ?? rawSize),
      ...(sizeBytes !== undefined ? { sizeBytes } : {}),
      sha256,
      sha256Verified: hasExplicitSha256,
      source: 'resend',
      ...(validEmailId && hasValidProviderAttId ? { resendEmailId: validEmailId } : {}),
    });
  }
  return results;
}

export interface ValidatedAttachmentDownloadTarget {
  parsed: URL;
  targetHost: string;
  isHttps: boolean;
  portNum: number;
  pinnedAddresses: ResolvedPinnedAddress[];
}

/**
 * Validates a Resend pre-signed `download_url` strictly against SSRF & DNS Rebinding:
 * - HTTPS-only (port 443) unless code-only loopback test hatch is active
 * - Zero embedded `userinfo`
 * - Rejects private/loopback/link-local/CGNAT/ULA/RFC5737/RFC3849/Teredo/reserved IPs
 * - Resolves ALL A/AAAA DNS records before dialing and returns pinned validated IP list
 * - NEVER echoes full URL, path, query string, or tokens in thrown errors
 */
export async function validateAndResolveResendDownloadUrl(
  rawUrl: string,
  options: {
    dnsLookup: DnsLookupFn;
    allowUnsafeLoopbackForTest: boolean;
  },
): Promise<ValidatedAttachmentDownloadTarget> {
  if (typeof rawUrl !== 'string') {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址格式无效，已安全拦截',
    );
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址格式无效，已安全拦截',
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址解析失败，已安全拦截',
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址禁止包含认证凭据信息，已安全拦截',
    );
  }

  const rawHostname = parsed.hostname;
  if (!rawHostname || rawHostname.includes('%')) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址主机名无效，已安全拦截',
    );
  }

  const targetHost = stripIpv6Brackets(rawHostname.toLowerCase()).replace(/\.+$/, '');
  if (!targetHost) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址主机名无效，已安全拦截',
    );
  }

  const isLoopback = isLoopbackHostOrIp(targetHost);
  const allowLoopback = options.allowUnsafeLoopbackForTest && isLoopback;
  const isHttps = parsed.protocol === 'https:';

  if (!isHttps && !(allowLoopback && parsed.protocol === 'http:')) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址必须使用 HTTPS 协议，已安全拦截',
      targetHost,
    );
  }

  const portNum = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址端口无效，已安全拦截',
      targetHost,
    );
  }
  if (!allowLoopback && portNum !== 443) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址仅允许标准 HTTPS 443 端口，已安全拦截',
      targetHost,
    );
  }

  if ((targetHost === 'localhost' || targetHost.endsWith('.localhost')) && !allowLoopback) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址禁止指向本地或内网地址，已安全拦截',
      targetHost,
    );
  }

  const ipVer = net.isIP(targetHost);
  if (ipVer === 4 || ipVer === 6) {
    if (isBlockedIpAddress(targetHost, { allowLoopback })) {
      throw new ResendAttachmentDownloadError(
        'ssrf_blocked',
        502,
        'attachment_download_url_blocked',
        '外部附件下载地址指向受限内网或保留 IP，已安全拦截',
        targetHost,
      );
    }
    return {
      parsed,
      targetHost,
      isHttps,
      portNum,
      pinnedAddresses: [{ address: targetHost, family: ipVer }],
    };
  }

  if (!ALLOWED_DOWNLOAD_HOST_RE.test(targetHost)) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址域名格式无效，已安全拦截',
      targetHost,
    );
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await options.dnsLookup(targetHost);
  } catch {
    throw new ResendAttachmentDownloadError(
      'upstream_error',
      502,
      'attachment_upstream_error',
      '外部附件下载地址域名解析失败',
      targetHost,
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址无可用公网解析记录，已安全拦截',
      targetHost,
    );
  }

  const pinnedAddresses: ResolvedPinnedAddress[] = [];
  const seen = new Set<string>();
  for (const rec of records) {
    if (!rec || typeof rec.address !== 'string') {
      throw new ResendAttachmentDownloadError(
        'ssrf_blocked',
        502,
        'attachment_download_url_blocked',
        '外部附件下载地址 DNS 解析结果无效，已安全拦截',
        targetHost,
      );
    }
    const addr = rec.address.trim();
    const addrVer = net.isIP(addr.split('%')[0] ?? addr);
    if (addrVer !== 4 && addrVer !== 6) {
      throw new ResendAttachmentDownloadError(
        'ssrf_blocked',
        502,
        'attachment_download_url_blocked',
        '外部附件下载地址 DNS 解析结果无效，已安全拦截',
        targetHost,
      );
    }
    if (isBlockedIpAddress(addr, { allowLoopback })) {
      throw new ResendAttachmentDownloadError(
        'ssrf_blocked',
        502,
        'attachment_download_url_blocked',
        '外部附件下载地址解析命中受限内网或保留 IP（抗 DNS Rebinding 拦截）',
        targetHost,
      );
    }
    const key = `${addrVer}:${addr}`;
    if (!seen.has(key)) {
      seen.add(key);
      pinnedAddresses.push({ address: addr, family: addrVer });
    }
  }

  if (pinnedAddresses.length === 0) {
    throw new ResendAttachmentDownloadError(
      'ssrf_blocked',
      502,
      'attachment_download_url_blocked',
      '外部附件下载地址无合法公网 IP，已安全拦截',
      targetHost,
    );
  }

  return { parsed, targetHost, isHttps, portNum, pinnedAddresses };
}

export class ResendInboundClient {
  private readonly apiKey?: string;
  private readonly apiKeyFile?: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly downloadFetchImpl?: typeof fetch;
  private readonly dnsLookup: DnsLookupFn;
  private readonly allowUnsafeLoopbackForTest: boolean;
  private readonly activeControllers = new Set<AbortController>();
  private closed = false;

  constructor(options: ResendInboundClientOptions = {}) {
    this.apiKey = options.apiKey;
    this.apiKeyFile = options.apiKeyFile;
    this.baseUrl = (options.baseUrl?.trim() || DEFAULT_RESEND_BASE_URL).replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.downloadFetchImpl = options.downloadFetchImpl;
    this.dnsLookup =
      options.dnsLookup ??
      (async (hostname: string) => dns.lookup(hostname, { all: true, verbatim: true }));
    this.allowUnsafeLoopbackForTest = Boolean(options.allowUnsafeLoopbackForTest);
  }

  hasConfiguredApiKey(): boolean {
    return Boolean(resolveResendApiKey({ apiKey: this.apiKey, apiKeyFile: this.apiKeyFile }));
  }

  canNotify(): boolean {
    const fixed = this.baseUrl === DEFAULT_RESEND_BASE_URL;
    const local = this.allowUnsafeLoopbackForTest && process.env.NODE_ENV === 'test' &&
      /^http:\/\/127\.0\.0\.1:\d+$/.test(this.baseUrl);
    return (fixed || local) && this.hasConfiguredApiKey();
  }

  /**
   * Aborts all in-flight upstream API / attachment download requests cleanly on server shutdown.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const controller of this.activeControllers) {
      try {
        controller.abort();
      } catch {
        // Ignore already-aborted controller
      }
    }
    this.activeControllers.clear();
  }

  private assertValidResendApiBaseUrl(): string {
    let parsed: URL;
    try {
      parsed = new URL(this.baseUrl);
    } catch {
      throw new ResendAttachmentDownloadError(
        'config_not_ready',
        503,
        'config_not_ready',
        'Resend Receiving API 基础地址配置无效',
      );
    }
    if (parsed.username !== '' || parsed.password !== '') {
      throw new ResendAttachmentDownloadError(
        'config_not_ready',
        503,
        'config_not_ready',
        'Resend Receiving API 基础地址禁止包含凭据信息',
      );
    }
    const bareHost = stripIpv6Brackets(parsed.hostname.toLowerCase()).replace(/\.+$/, '');
    const allowLoopback = this.allowUnsafeLoopbackForTest && isLoopbackHostOrIp(bareHost);
    if (parsed.protocol !== 'https:' && !(allowLoopback && parsed.protocol === 'http:')) {
      throw new ResendAttachmentDownloadError(
        'config_not_ready',
        503,
        'config_not_ready',
        'Resend Receiving API 基础地址必须使用 HTTPS 协议',
      );
    }
    return this.baseUrl;
  }

  async fetchReceivedEmail(emailId: string): Promise<ParsedInboundEmail> {
    if (!isValidResendProviderId(emailId)) {
      throw new ResendInboundClientError('Invalid inbound email identifier', {
        statusCode: 400,
        retryable: false,
      });
    }
    const token = resolveResendApiKey({ apiKey: this.apiKey, apiKeyFile: this.apiKeyFile });
    if (!token) {
      throw new ResendInboundClientError('Inbound receiving API key is not configured', {
        statusCode: 503,
        retryable: true,
      });
    }

    const baseUrl = this.assertValidResendApiBaseUrl();
    const url = `${baseUrl}/emails/receiving/${encodeURIComponent(emailId)}`;
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref?.();

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method: 'GET',
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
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

      const resolvedEmailId =
        typeof payload.id === 'string' && payload.id.trim() ? payload.id.trim() : emailId;
      const attachments = parseAttachmentsMetadata(resolvedEmailId, payload.attachments);

      return {
        original: {
          id: payload.id,
          created: payload.created_at,
          from: rawFrom,
          excluded: Object.keys(headersMap).some(key =>
            /^(x-(auto|loop|failed-recipients|torchlink|internal|system)|resent-|feedback-id.+)/i.test(key),
          ),
          returnPath: payload.return_path,
        },
        emailId: resolvedEmailId,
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
    } catch (err) {
      if (err instanceof ResendInboundClientError) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : 'Network error';
      throw new ResendInboundClientError(`Upstream receiving API request failed: ${msg}`, {
        retryable: true,
      });
    } finally {
      clearTimeout(timer);
      this.activeControllers.delete(controller);
    }
  }

  /**
   * V2.24: Fetches fresh metadata & pre-signed `download_url` for a single Resend Receiving attachment.
   * Only sends `Authorization: Bearer <RESEND_API_KEY>` to the trusted `baseUrl` Resend API endpoint.
   * Never leaks API keys or pre-signed URLs in error messages.
   */
  async fetchReceivedAttachmentMeta(
    emailId: string,
    attachmentId: string,
    options?: { signal?: AbortSignal },
  ): Promise<ResendReceivedAttachmentMeta> {
    if (!isValidResendProviderId(emailId) || !isValidResendProviderId(attachmentId)) {
      throw new ResendAttachmentDownloadError(
        'invalid_provider_id',
        400,
        'invalid_attachment_reference',
        '外部附件标识格式不合法，已拒绝请求',
      );
    }
    if (this.closed) {
      throw new ResendAttachmentDownloadError(
        'upstream_error',
        503,
        'service_shutting_down',
        '服务正在关闭，已中止外部附件查询',
      );
    }
    const token = resolveResendApiKey({ apiKey: this.apiKey, apiKeyFile: this.apiKeyFile });
    if (!token) {
      throw new ResendAttachmentDownloadError(
        'config_not_ready',
        503,
        'config_not_ready',
        '外部入站附件拉取凭据未配置（fail-closed）',
      );
    }

    const baseUrl = this.assertValidResendApiBaseUrl();
    const url =
      `${baseUrl}/emails/receiving/${encodeURIComponent(emailId)}` +
      `/attachments/${encodeURIComponent(attachmentId)}`;

    const controller = new AbortController();
    this.activeControllers.add(controller);
    let timedOut = false;
    const onParentAbort = () => controller.abort();
    if (options?.signal) {
      if (options.signal.aborted) {
        controller.abort();
      } else {
        options.signal.addEventListener('abort', onParentAbort, { once: true });
      }
    }
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);
    timer.unref?.();

    try {
      let res: Response;
      try {
        res = await this.fetchImpl(url, {
          method: 'GET',
          redirect: 'error',
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: 'application/json',
          },
          signal: controller.signal,
        });
      } catch (err) {
        if (isRedirectFetchError(err)) {
          throw new ResendAttachmentDownloadError(
            'redirect_blocked',
            502,
            'attachment_upstream_error',
            '外部邮件服务商附件接口发生未授权重定向，已安全拦截',
          );
        }
        if (timedOut) {
          throw new ResendAttachmentDownloadError(
            'timeout',
            502,
            'attachment_upstream_timeout',
            '查询外部邮件服务商附件元数据超时',
          );
        }
        throw new ResendAttachmentDownloadError(
          'upstream_error',
          502,
          'attachment_upstream_error',
          '无法连接外部邮件服务商附件元数据接口',
        );
      }

      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel().catch(() => {});
        throw new ResendAttachmentDownloadError(
          'redirect_blocked',
          502,
          'attachment_upstream_error',
          '外部邮件服务商附件接口返回未授权重定向，已安全拦截',
        );
      }
      if (res.status === 404 || res.status === 410) {
        await res.body?.cancel().catch(() => {});
        throw new ResendAttachmentDownloadError(
          'attachment_unavailable',
          404,
          'attachment_not_found',
          '外部邮件服务商未找到该附件或附件已过期不可用',
        );
      }
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new ResendAttachmentDownloadError(
          'upstream_error',
          502,
          'attachment_upstream_error',
          `外部邮件服务商附件元数据接口返回异常状态（HTTP ${res.status}）`,
        );
      }

      let rawJson: unknown;
      try {
        rawJson = await res.json();
      } catch {
        throw new ResendAttachmentDownloadError(
          'upstream_error',
          502,
          'attachment_upstream_error',
          '外部邮件服务商附件元数据响应格式无效',
        );
      }

      if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
        throw new ResendAttachmentDownloadError(
          'upstream_error',
          502,
          'attachment_upstream_error',
          '外部邮件服务商附件元数据响应结构无效',
        );
      }
      const rootObj = rawJson as Record<string, unknown>;
      const obj =
        rootObj.data && typeof rootObj.data === 'object' && !Array.isArray(rootObj.data)
          ? (rootObj.data as Record<string, unknown>)
          : rootObj;

      const downloadUrl =
        typeof obj.download_url === 'string' && obj.download_url.trim().length > 0
          ? obj.download_url.trim()
          : '';
      if (!downloadUrl) {
        throw new ResendAttachmentDownloadError(
          'attachment_unavailable',
          409,
          'attachment_not_downloadable',
          '外部邮件服务商未返回有效的附件下载地址',
        );
      }

      const filename =
        typeof obj.filename === 'string' && obj.filename.trim()
          ? obj.filename.trim()
          : typeof obj.name === 'string' && obj.name.trim()
            ? obj.name.trim()
            : 'attachment';
      const contentType =
        typeof obj.content_type === 'string' && obj.content_type.trim()
          ? obj.content_type.trim()
          : 'application/octet-stream';
      const sizeBytes = parseNonNegativeSafeInt(obj.size);
      const expiresAt =
        typeof obj.expires_at === 'string' && obj.expires_at.trim()
          ? obj.expires_at.trim()
          : undefined;

      return {
        id: typeof obj.id === 'string' && obj.id.trim() ? obj.id.trim() : attachmentId,
        filename,
        contentType,
        ...(sizeBytes !== undefined ? { sizeBytes } : {}),
        downloadUrl,
        ...(expiresAt ? { expiresAt } : {}),
      };
    } finally {
      clearTimeout(timer);
      if (options?.signal) {
        options.signal.removeEventListener('abort', onParentAbort);
      }
      this.activeControllers.delete(controller);
    }
  }

  /**
   * V2.24: Opens an authorized, SSRF-hardened, Pinned-IP streaming download for a Resend Receiving attachment.
   * Security invariants:
   * - Validates emailId & attachmentId against strict allowlist before URL interpolation
   * - Fetches fresh pre-signed `download_url` from trusted Resend Receiving API (Bearer key ONLY here)
   * - Enforces `sizeBytes <= maxBytes` BEFORE touching `download_url` and again on `Content-Length`
   * - Strips ALL internal credentials (`Authorization`, `Cookie`) when fetching `download_url`
   * - Enforces HTTPS-only, port 443, zero userinfo, zero 3xx redirects, full DNS SSRF check, and
   *   Pinned-IP `node:https` dialing (zero DNS Rebinding TOCTOU)
   * - Full-lifecycle timeout & AbortController tracking across connect + headers + entire body read
   * - NEVER leaks API key or full `download_url` (path/query/signature) in errors
   */
  async downloadReceivedAttachment(params: {
    emailId: string;
    attachmentId: string;
    maxBytes: number;
    signal?: AbortSignal;
  }): Promise<ResendAttachmentDownloadResult> {
    const meta = await this.fetchReceivedAttachmentMeta(params.emailId, params.attachmentId, {
      signal: params.signal,
    });

    if (meta.sizeBytes !== undefined && meta.sizeBytes > params.maxBytes) {
      throw new ResendAttachmentDownloadError(
        'attachment_too_large',
        413,
        'attachment_too_large',
        `外部附件大小 (${meta.sizeBytes} 字节) 超过允许下载上限 (${params.maxBytes} 字节)`,
      );
    }

    const validatedTarget = await validateAndResolveResendDownloadUrl(meta.downloadUrl, {
      dnsLookup: this.dnsLookup,
      allowUnsafeLoopbackForTest: this.allowUnsafeLoopbackForTest,
    });

    const downloadTimeoutMs = Math.max(this.timeoutMs, DEFAULT_ATTACHMENT_DOWNLOAD_TIMEOUT_MS);
    const effectiveTimeoutMs = this.allowUnsafeLoopbackForTest ? this.timeoutMs : downloadTimeoutMs;

    if (this.downloadFetchImpl) {
      return this.openDownloadViaCustomFetch({
        fetchImpl: this.downloadFetchImpl,
        target: validatedTarget,
        meta,
        maxBytes: params.maxBytes,
        timeoutMs: effectiveTimeoutMs,
        parentSignal: params.signal,
      });
    }

    return this.openDownloadViaPinnedNodeTransport({
      target: validatedTarget,
      meta,
      maxBytes: params.maxBytes,
      timeoutMs: effectiveTimeoutMs,
      parentSignal: params.signal,
    });
  }

  private async openDownloadViaCustomFetch(params: {
    fetchImpl: typeof fetch;
    target: ValidatedAttachmentDownloadTarget;
    meta: ResendReceivedAttachmentMeta;
    maxBytes: number;
    timeoutMs: number;
    parentSignal?: AbortSignal;
  }): Promise<ResendAttachmentDownloadResult> {
    const { target, meta, maxBytes, timeoutMs, parentSignal } = params;
    const controller = new AbortController();
    this.activeControllers.add(controller);

    let timedOut = false;
    let cleanedUp = false;
    let nodeStream: Readable | null = null;

    const cleanup = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      clearTimeout(timer);
      if (parentSignal) {
        parentSignal.removeEventListener('abort', onParentAbort);
      }
      this.activeControllers.delete(controller);
    };

    const onParentAbort = () => controller.abort();
    if (parentSignal) {
      if (parentSignal.aborted) {
        controller.abort();
      } else {
        parentSignal.addEventListener('abort', onParentAbort, { once: true });
      }
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
      if (nodeStream && !nodeStream.destroyed) {
        nodeStream.destroy(
          new ResendAttachmentDownloadError(
            'timeout',
            502,
            'attachment_upstream_timeout',
            '下载外部附件超时，已安全中止连接',
            target.targetHost,
          ),
        );
      }
    }, timeoutMs);
    timer.unref?.();

    let res: Response;
    try {
      // Strictly ZERO Authorization / Cookie headers on pre-signed download_url!
      res = await params.fetchImpl(target.parsed.toString(), {
        method: 'GET',
        redirect: 'error',
        headers: {
          Accept: '*/*',
          'User-Agent': 'TorchLink-BFF-Attachment/1.0',
        },
        signal: controller.signal,
      });
    } catch (err) {
      cleanup();
      if (isRedirectFetchError(err)) {
        throw new ResendAttachmentDownloadError(
          'redirect_blocked',
          502,
          'attachment_download_redirect_blocked',
          '外部附件下载地址触发重定向，已按抗 SSRF 策略拦截',
          target.targetHost,
        );
      }
      if (timedOut) {
        throw new ResendAttachmentDownloadError(
          'timeout',
          502,
          'attachment_upstream_timeout',
          '下载外部附件超时',
          target.targetHost,
        );
      }
      throw new ResendAttachmentDownloadError(
        'upstream_error',
        502,
        'attachment_upstream_error',
        '下载外部附件连接失败',
        target.targetHost,
      );
    }

    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      cleanup();
      throw new ResendAttachmentDownloadError(
        'redirect_blocked',
        502,
        'attachment_download_redirect_blocked',
        '外部附件下载地址返回重定向响应，已按抗 SSRF 策略拦截',
        target.targetHost,
      );
    }
    if (res.status === 404 || res.status === 410) {
      await res.body?.cancel().catch(() => {});
      cleanup();
      throw new ResendAttachmentDownloadError(
        'attachment_unavailable',
        404,
        'attachment_not_found',
        '外部附件实体已不存在或下载链接已过期',
        target.targetHost,
      );
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      cleanup();
      throw new ResendAttachmentDownloadError(
        'upstream_error',
        502,
        'attachment_upstream_error',
        `外部附件内容拉取返回异常状态（HTTP ${res.status}）`,
        target.targetHost,
      );
    }

    const declaredLength = parseNonNegativeSafeInt(res.headers.get('content-length'));
    if (declaredLength !== undefined && declaredLength > maxBytes) {
      await res.body?.cancel().catch(() => {});
      cleanup();
      throw new ResendAttachmentDownloadError(
        'attachment_too_large',
        413,
        'attachment_too_large',
        `外部附件声明大小 (${declaredLength} 字节) 超过允许下载上限 (${maxBytes} 字节)`,
        target.targetHost,
      );
    }

    const stream = res.body
      ? Readable.fromWeb(res.body as unknown as import('node:stream/web').ReadableStream)
      : Readable.from([]);
    nodeStream = stream;
    stream.once('end', cleanup);
    stream.once('close', cleanup);
    stream.once('error', cleanup);

    const abort = () => {
      controller.abort();
      if (!stream.destroyed) {
        stream.destroy();
      }
      void res.body?.cancel().catch(() => {});
      cleanup();
    };

    return {
      stream,
      contentType: res.headers.get('content-type') || meta.contentType || 'application/octet-stream',
      contentLength: declaredLength ?? meta.sizeBytes,
      filename: meta.filename,
      targetHost: target.targetHost,
      abort,
    };
  }

  /**
   * Default production transport: Node native `node:https` (or `node:http` strictly in loopback test mode)
   * with pinned validated IP lookup (eliminates DNS Rebinding TOCTOU), TLS SNI + cert verification,
   * zero automatic redirects, zero Authorization/Cookie headers, and full-lifecycle timeout across body streaming.
   */
  private openDownloadViaPinnedNodeTransport(params: {
    target: ValidatedAttachmentDownloadTarget;
    meta: ResendReceivedAttachmentMeta;
    maxBytes: number;
    timeoutMs: number;
    parentSignal?: AbortSignal;
  }): Promise<ResendAttachmentDownloadResult> {
    const { target, meta, maxBytes, timeoutMs, parentSignal } = params;
    const { parsed, targetHost, isHttps, portNum, pinnedAddresses } = target;

    if (this.closed || parentSignal?.aborted) {
      return Promise.reject(
        new ResendAttachmentDownloadError(
          'upstream_error',
          502,
          'attachment_upstream_aborted',
          '外部附件下载已中止',
          targetHost,
        ),
      );
    }

    const defaultPort = isHttps ? '443' : '80';
    const hostHeader =
      parsed.port && parsed.port !== defaultPort ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
    const isIpLiteral = net.isIP(targetHost) !== 0;

    // Strictly ZERO Authorization / Cookie headers on pre-signed download_url!
    const requestOptions: https.RequestOptions = {
      protocol: parsed.protocol,
      hostname: targetHost,
      port: portNum,
      path: `${parsed.pathname}${parsed.search}`,
      method: 'GET',
      agent: false,
      headers: {
        Host: hostHeader,
        Accept: '*/*',
        'User-Agent': 'TorchLink-BFF-Attachment/1.0',
      },
      lookup: createPinnedLookupFunction(pinnedAddresses),
      ...(isHttps
        ? {
            rejectUnauthorized: true,
            ...(isIpLiteral ? {} : { servername: targetHost }),
          }
        : {}),
    };

    return new Promise<ResendAttachmentDownloadResult>((resolve, reject) => {
      const controller = new AbortController();
      this.activeControllers.add(controller);

      let headersSettled = false;
      let cleanedUp = false;
      let timedOut = false;
      let activeRes: http.IncomingMessage | null = null;

      const cleanup = () => {
        if (cleanedUp) return;
        cleanedUp = true;
        clearTimeout(timer);
        if (parentSignal) {
          parentSignal.removeEventListener('abort', onParentAbort);
        }
        controller.signal.removeEventListener('abort', onAbort);
        this.activeControllers.delete(controller);
      };

      const failBeforeHeaders = (err: ResendAttachmentDownloadError) => {
        if (headersSettled) return;
        headersSettled = true;
        cleanup();
        reject(err);
      };

      const req = isHttps ? https.request(requestOptions) : http.request(requestOptions);

      const onAbort = () => {
        const abortErr = timedOut
          ? new ResendAttachmentDownloadError(
              'timeout',
              502,
              'attachment_upstream_timeout',
              '下载外部附件超时，已安全中止连接',
              targetHost,
            )
          : new ResendAttachmentDownloadError(
              'upstream_error',
              502,
              'attachment_upstream_aborted',
              '外部附件下载连接已中止',
              targetHost,
            );
        if (activeRes && !activeRes.destroyed) {
          activeRes.destroy(abortErr);
        }
        if (!req.destroyed) {
          req.destroy();
        }
        failBeforeHeaders(abortErr);
        cleanup();
      };

      const onParentAbort = () => controller.abort();
      if (parentSignal) {
        parentSignal.addEventListener('abort', onParentAbort, { once: true });
      }
      controller.signal.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, timeoutMs);
      timer.unref?.();

      req.on('response', (res) => {
        activeRes = res;
        const status = res.statusCode ?? 0;

        // 3xx redirects are strictly forbidden (anti-open-redirect SSRF)
        if (status >= 300 && status < 400) {
          res.destroy();
          req.destroy();
          failBeforeHeaders(
            new ResendAttachmentDownloadError(
              'redirect_blocked',
              502,
              'attachment_download_redirect_blocked',
              '外部附件下载地址返回重定向响应，已按抗 SSRF 策略拦截',
              targetHost,
            ),
          );
          return;
        }

        if (status === 404 || status === 410) {
          res.destroy();
          req.destroy();
          failBeforeHeaders(
            new ResendAttachmentDownloadError(
              'attachment_unavailable',
              404,
              'attachment_not_found',
              '外部附件实体已不存在或下载链接已过期',
              targetHost,
            ),
          );
          return;
        }

        if (status < 200 || status >= 300) {
          res.destroy();
          req.destroy();
          failBeforeHeaders(
            new ResendAttachmentDownloadError(
              'upstream_error',
              502,
              'attachment_upstream_error',
              `外部附件内容拉取返回异常状态（HTTP ${status}）`,
              targetHost,
            ),
          );
          return;
        }

        const rawCl = res.headers['content-length'];
        const clStr = typeof rawCl === 'string' ? rawCl : Array.isArray(rawCl) ? rawCl[0] : undefined;
        const declaredLength = parseNonNegativeSafeInt(clStr);
        if (declaredLength !== undefined && declaredLength > maxBytes) {
          res.destroy();
          req.destroy();
          failBeforeHeaders(
            new ResendAttachmentDownloadError(
              'attachment_too_large',
              413,
              'attachment_too_large',
              `外部附件声明大小 (${declaredLength} 字节) 超过允许下载上限 (${maxBytes} 字节)`,
              targetHost,
            ),
          );
          return;
        }

        const rawCt = res.headers['content-type'];
        const ctStr =
          typeof rawCt === 'string'
            ? rawCt
            : Array.isArray(rawCt) && typeof rawCt[0] === 'string'
              ? rawCt[0]
              : meta.contentType || 'application/octet-stream';

        // Keep full-lifecycle timeout active until response stream fully ends/closes/errors!
        res.once('end', cleanup);
        res.once('close', cleanup);
        res.once('error', cleanup);

        headersSettled = true;
        resolve({
          stream: res,
          contentType: ctStr,
          contentLength: declaredLength ?? meta.sizeBytes,
          filename: meta.filename,
          targetHost,
          abort: () => {
            if (!res.destroyed) res.destroy();
            if (!req.destroyed) req.destroy();
            cleanup();
          },
        });
      });

      req.on('error', () => {
        // Never surface raw Node/TLS error messages (which might echo URL details)
        if (!headersSettled) {
          failBeforeHeaders(
            timedOut
              ? new ResendAttachmentDownloadError(
                  'timeout',
                  502,
                  'attachment_upstream_timeout',
                  '下载外部附件超时',
                  targetHost,
                )
              : new ResendAttachmentDownloadError(
                  'upstream_error',
                  502,
                  'attachment_upstream_error',
                  '外部附件下载连接失败',
                  targetHost,
                ),
          );
        }
      });

      req.end();
    });
  }
}
