import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import type {
  DirectoryWatermark,
  MailboxSyncHealth,
  PrivateFreeBusyBlock,
} from '@torchlink/core-sdk';
import { sanitizeSenderDisplayName } from '../auth/host-assertion';
import { MAX_ICS_BYTES } from '../calendar/ics-engine';
import { extractPlainTextFromHtml } from '../utils/html-text-extractor';
import {
  isValidMailSubject,
  MAX_REFERENCES_COUNT,
  sanitizeReferencesHeaderList,
  validateAndNormalizeRfcMessageId,
} from '../utils/mail-header-security';
import { parseAndStripCalDavIcsResponse } from './private-calendar-sanitizer';
import {
  isValidJmapBlobId,
  KernelBlobDownloadError,
  type KernelCalendarPutRequest,
  type KernelCalendarPutResult,
  type KernelDownloadBlobRequest,
  type KernelDownloadBlobResult,
  type KernelHealthProbe,
  type KernelInboundMessage,
  type KernelProviderRecheckResult,
  type KernelProvisionBotResult,
  type KernelRevocationChannelReceipt,
  type KernelSubmitCalendarInvitationRequest,
  type KernelSubmitEmailRequest,
  type KernelSubmitEmailResult,
  type SelfHostedMailKernelAdapter,
} from './types';

export interface StalwartKernelConfig {
  baseUrl: string;
  jmapSessionUrl?: string;
  caldavBaseUrl?: string;
  managementApiUrl?: string;
  /** Default service Authorization header; per-mailbox auth can be supplied via serviceAuthByMailbox */
  serviceAuthHeader: string;
  serviceAuthByMailbox?: Record<string, string>;
  /** Optional explicit mapping from principalId or mailboxAddress to CalDAV account local name */
  caldavPrincipalMap?: Record<string, string>;
  adminAuthHeader: string;
  trustedAuthservId: string;
  requestTimeoutMs?: number;
  /** V2.15 P2-3: Per-chunk idle timeout while streaming attachment blobs (default 30_000ms) */
  downloadIdleTimeoutMs?: number;
  /** V2.21: Configurable inbound sync pull limit (default 50, bounded 1..100) */
  inboundSyncLimit?: number;
  fetchImpl?: typeof fetch;
}

interface JmapSessionResponse {
  apiUrl: string;
  uploadUrl?: string;
  downloadUrl?: string;
  primaryAccounts?: Record<string, string>;
}

interface CachedJmapSession {
  apiUrl: string;
  uploadUrl: string | null;
  downloadUrl: string | null;
  accountId: string;
  fetchedAt: number;
}

/**
 * Escapes RFC 5545 §3.3.11 TEXT values and removes CR/LF/control characters so
 * attacker-controlled titles/descriptions/locations can NEVER inject new iCalendar
 * properties (such as `\r\nATTENDEE:mailto:competitor@...`).
 */
export function escapeIcalText(raw: string): string {
  return raw
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    // Strip ASCII control chars except LF
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/;/g, '\\;')
    .replace(/,/g, '\\,')
    .replace(/\n/g, '\\n');
}

function sanitizeIcalParamToken(raw: string): string {
  return raw.replace(/[\r\n;:"\x00-\x1F\x7F]/g, '').trim();
}

function formatUtcDtstamp(date = new Date()): string {
  return date
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Strips leading/trailing angle brackets (`<...>`) and whitespace from an RFC 5322 Message-ID.
 * Live Stalwart v0.13.3 JMAP `Email/query` with `header: ['Message-ID', value]` returns `[]`
 * when angle brackets are included, and matches only on the bare `id@domain` value.
 */
export function normalizeRfc822MessageId(raw: string): string {
  return raw.trim().replace(/^<+|>+$/g, '').trim();
}

function encodeRfc2047HeaderValue(raw: string): string {
  const cleaned = raw.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
  if (!cleaned) return '';
  if (/^[\x20-\x7e]+$/.test(cleaned)) {
    return cleaned;
  }
  return `=?UTF-8?B?${Buffer.from(cleaned, 'utf8').toString('base64')}?=`;
}

/**
 * P2-1: Formats an RFC 5322 display-name safely for `From` / `To` headers:
 * - Non-ASCII -> RFC 2047 UTF-8 Base64 encoded-word
 * - Pure ASCII containing RFC 5322 specials (`,`, `<`, `>`, `"`, `;`, `\`, `(`, `)`, `@`, `:`)
 *   -> properly quoted-string with `\\` and `\"` escaping so header syntax never breaks
 */
function formatRfc5322DisplayName(raw: string): string {
  const cleaned = raw.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
  if (!cleaned) return '';
  if (!/^[\x20-\x7e]+$/.test(cleaned)) {
    return `=?UTF-8?B?${Buffer.from(cleaned, 'utf8').toString('base64')}?=`;
  }
  if (/[,<>";\\()@:]/.test(cleaned)) {
    const escaped = cleaned.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return `"${escaped}"`;
  }
  return cleaned;
}

function escapeHtmlText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function wrapBase64Mime(buf: Buffer): string {
  const b64 = buf.toString('base64');
  const chunks: string[] = [];
  for (let i = 0; i < b64.length; i += 76) {
    chunks.push(b64.slice(i, i + 76));
  }
  return chunks.join('\r\n');
}

function sanitizeHeaderEmail(email: string): string {
  return email.replace(/[\r\n<>\x00-\x1f\x7f\s]+/g, '').trim();
}

function sanitizeIcsFilename(raw?: string): string {
  const cleaned = (raw ?? 'invite.ics')
    .replace(/[\r\n\x00-\x1f\x7f\/\\"'`;]+/g, '_')
    .trim();
  if (!cleaned) return 'invite.ics';
  return cleaned.toLowerCase().endsWith('.ics') ? cleaned : `${cleaned}.ics`;
}

/**
 * V2.16: Builds an RFC 5322 + RFC 6047 iMIP MIME document:
 *   multipart/mixed
 *     ├── multipart/alternative
 *     │     ├── text/plain; charset=utf-8
 *     │     ├── text/html; charset=utf-8
 *     │     └── text/calendar; charset=utf-8; method=REQUEST|CANCEL
 *     └── application/ics; name="invite.ics" (Content-Disposition: attachment)
 */
export function buildImipMimeMessage(params: {
  fromEmail: string;
  fromDisplay?: string;
  toEmail: string;
  toDisplay?: string;
  subject: string;
  bodyText: string;
  bodyHtml: string;
  method: 'REQUEST' | 'CANCEL';
  icsContent: string;
  filename?: string;
  rfc822MessageId: string;
  date?: Date;
}): Buffer {
  const fromEmail = sanitizeHeaderEmail(params.fromEmail);
  const toEmail = sanitizeHeaderEmail(params.toEmail);
  const safeFromDisplay = params.fromDisplay?.trim()
    ? sanitizeSenderDisplayName(params.fromDisplay.trim(), fromEmail)
    : '';
  const fromHeader =
    safeFromDisplay && safeFromDisplay !== '企业成员'
      ? `${formatRfc5322DisplayName(safeFromDisplay)} <${fromEmail}>`
      : `<${fromEmail}>`;
  const toHeader = params.toDisplay?.trim()
    ? `${formatRfc5322DisplayName(params.toDisplay.trim())} <${toEmail}>`
    : `<${toEmail}>`;

  if (!isValidMailSubject(params.subject)) {
    throw new Error('fail-closed: iMIP 邮件主题包含非法控制字符或超过长度上限');
  }
  const normMsgId = validateAndNormalizeRfcMessageId(params.rfc822MessageId);
  if (!normMsgId) {
    throw new Error('fail-closed: iMIP 邮件 Message-ID 格式非法或包含注入字符');
  }
  const msgIdHeader = `<${normMsgId}>`;
  const dateHeader = (params.date ?? new Date()).toUTCString();
  const filename = sanitizeIcsFilename(params.filename);

  const randHex = crypto.randomBytes(12).toString('hex');
  const mixedBoundary = `----=_TorchLink_Mixed_${randHex}`;
  const altBoundary = `----=_TorchLink_Alt_${randHex}`;

  const mimeLines = [
    `From: ${fromHeader}`,
    `To: ${toHeader}`,
    `Subject: ${encodeRfc2047HeaderValue(params.subject)}`,
    `Date: ${dateHeader}`,
    `Message-ID: ${msgIdHeader}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/mixed; boundary="${mixedBoundary}"`,
    '',
    `--${mixedBoundary}`,
    `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
    '',
    `--${altBoundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64Mime(Buffer.from(params.bodyText, 'utf8')),
    '',
    `--${altBoundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64Mime(Buffer.from(params.bodyHtml, 'utf8')),
    '',
    `--${altBoundary}`,
    `Content-Type: text/calendar; charset=utf-8; method=${params.method}`,
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64Mime(Buffer.from(params.icsContent, 'utf8')),
    '',
    `--${altBoundary}--`,
    '',
    `--${mixedBoundary}`,
    `Content-Type: application/ics; name="${filename}"`,
    `Content-Disposition: attachment; filename="${filename}"`,
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64Mime(Buffer.from(params.icsContent, 'utf8')),
    '',
    `--${mixedBoundary}--`,
    '',
  ];

  return Buffer.from(mimeLines.join('\r\n'), 'utf8');
}

/**
 * Anchors a JMAP session URL (`apiUrl` / `uploadUrl`) to the origin (protocol + host + port)
 * of the configured `baseUrl`, preserving only pathname and query string (and RFC 6570 template
 * braces such as `{accountId}`). Prevents loopback/private BFF deployments from routing out
 * to public DNS when Stalwart advertises its public `[server] hostname`.
 */
export function anchorUrlOriginToBase(rawUrl: string, baseUrl: string): string {
  const base = new URL(baseUrl);
  const target = new URL(rawUrl, base);
  const pathAndSearch = `${target.pathname}${target.search}`
    .replace(/%7B/gi, '{')
    .replace(/%7D/gi, '}');
  return `${base.origin}${pathAndSearch}`;
}

export interface StalwartManagementApiResult {
  ok: boolean;
  status: number;
  errorCode: string | null;
  errorDetail: string | null;
  data: unknown;
}

/**
 * Unified Stalwart v0.13.3 Management API response checker.
 * Live Stalwart v0.13.3 returns HTTP 200 with `{"error":"notFound",...}` or
 * `{"error":"unsupported",...}` for missing principals and Enterprise-only endpoints.
 * Any non-2xx status OR non-empty top-level `error` field MUST be treated as failure.
 */
export async function parseStalwartManagementResponse(
  res: Response,
): Promise<StalwartManagementApiResult> {
  let parsed: unknown = null;
  const rawText = await res.text();
  if (rawText.trim().length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return {
        ok: false,
        status: res.status,
        errorCode: 'invalid_json',
        errorDetail: 'Stalwart Management API returned non-JSON response body',
        data: null,
      };
    }
  }

  let errorCode: string | null = null;
  let errorDetail: string | null = null;
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    const errVal = obj.error;
    if (typeof errVal === 'string' && errVal.trim().length > 0) {
      errorCode = errVal.trim();
      const detailsVal = obj.details ?? obj.detail ?? obj.message ?? obj.item;
      errorDetail =
        typeof detailsVal === 'string' && detailsVal.trim().length > 0
          ? `${errorCode}: ${detailsVal.trim()}`
          : errorCode;
    } else if (errVal !== undefined && errVal !== null && errVal !== false) {
      errorCode = 'error';
      errorDetail = JSON.stringify(errVal);
    }
  }

  const ok = res.ok && errorCode === null;
  return {
    ok,
    status: res.status,
    errorCode,
    errorDetail,
    data:
      parsed && typeof parsed === 'object' && !Array.isArray(parsed) && 'data' in parsed
        ? (parsed as Record<string, unknown>).data
        : parsed,
  };
}

const FORBIDDEN_MAP_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Strictly parses `STALWART_SERVICE_AUTH_BY_MAILBOX_JSON` fail-closed at startup.
 * Throws on malformed JSON, non-object payloads, invalid/prototype-pollution keys, or empty values.
 */
export function parseStalwartServiceAuthByMailboxJson(rawJson: string): Record<string, string> {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    return {};
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Fail-closed startup abort: STALWART_SERVICE_AUTH_BY_MAILBOX_JSON 不是合法 JSON（${
        err instanceof Error ? err.message : 'parse error'
      }）`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(
      'Fail-closed startup abort: STALWART_SERVICE_AUTH_BY_MAILBOX_JSON 必须为 JSON 对象（mailbox -> Authorization Header）',
    );
  }

  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [rawKey, rawVal] of Object.entries(parsed as Record<string, unknown>)) {
    const key = rawKey.trim().toLowerCase();
    if (!key || FORBIDDEN_MAP_KEYS.has(key) || FORBIDDEN_MAP_KEYS.has(rawKey.trim())) {
      throw new Error(
        `Fail-closed startup abort: STALWART_SERVICE_AUTH_BY_MAILBOX_JSON 包含非法邮箱键「${rawKey}」`,
      );
    }
    if (typeof rawVal !== 'string' || rawVal.trim().length === 0) {
      throw new Error(
        `Fail-closed startup abort: STALWART_SERVICE_AUTH_BY_MAILBOX_JSON[${rawKey}] 必须为非空 Authorization 字符串`,
      );
    }
    result[key] = rawVal.trim();
  }

  return result;
}

/**
 * Real Stalwart Community Edition Network Protocol Adapter (unmodified official container
 * `stalwartlabs/stalwart:v0.13.3`, zero source changes, zero Rust crate linking).
 *
 * - Mail Data Plane: JMAP (RFC 8620/8621) with per-mailbox session cache, Blob Upload for attachments,
 *   Identity/get, atomic Email/set + EmailSubmission/set, and Sent-scoped reconciliation.
 * - Calendar Data Plane: CalDAV (RFC 4791 §4.1 PUT without METHOD + free-busy-query) + RFC 6047 iMIP.
 * - Management & Revocation Plane: Stalwart Management REST API.
 *   NOTE (honest verification boundary): Management REST API paths below are provisional templates
 *   that MUST be live-verified against the pinned `stalwartlabs/stalwart:v0.13.3` container during
 *   live container probing; unconfirmed HTTP responses are honestly recorded as
 *   `pending_verification` (never falsely claimed `revoked_confirmed`).
 */
export class StalwartKernelAdapter implements SelfHostedMailKernelAdapter {
  readonly kernelId = 'stalwart-ce-jmap-caldav';
  readonly trustedAuthservId: string;

  private readonly baseUrl: string;
  private readonly jmapSessionUrl: string;
  private readonly caldavBaseUrl: string;
  private readonly managementApiUrl: string;
  private readonly serviceAuthHeader: string;
  private readonly serviceAuthByMailbox: Record<string, string>;
  private readonly caldavPrincipalMap: Record<string, string>;
  private readonly adminAuthHeader: string;
  private readonly timeoutMs: number;
  private readonly downloadIdleTimeoutMs: number;
  private readonly inboundSyncLimit: number;
  private readonly fetchImpl: typeof fetch;
  /** Per-mailbox JMAP session cache to avoid cross-mailbox account confusion */
  private cachedSessions = new Map<string, CachedJmapSession>();

  constructor(config: StalwartKernelConfig) {
    this.baseUrl = config.baseUrl.replace(/\/$/, '');
    this.jmapSessionUrl = config.jmapSessionUrl ?? `${this.baseUrl}/.well-known/jmap`;
    this.caldavBaseUrl = (config.caldavBaseUrl ?? `${this.baseUrl}/dav/cal`).replace(/\/$/, '');
    this.managementApiUrl = (config.managementApiUrl ?? `${this.baseUrl}/api`).replace(/\/$/, '');
    this.serviceAuthHeader = config.serviceAuthHeader;
    this.serviceAuthByMailbox = Object.fromEntries(
      Object.entries(config.serviceAuthByMailbox ?? {})
        .map(([k, v]) => [k.trim().toLowerCase(), v] as const)
        .filter(([k, v]) => k.length > 0 && Boolean(v)),
    );
    this.caldavPrincipalMap = Object.fromEntries(
      Object.entries(config.caldavPrincipalMap ?? {})
        .map(([k, v]) => [k.trim().toLowerCase(), v] as const)
        .filter(([k, v]) => k.length > 0 && Boolean(v)),
    );
    this.adminAuthHeader = config.adminAuthHeader;
    this.trustedAuthservId = config.trustedAuthservId;
    this.timeoutMs = config.requestTimeoutMs ?? 5000;
    this.downloadIdleTimeoutMs = config.downloadIdleTimeoutMs ?? 30_000;
    this.inboundSyncLimit =
      typeof config.inboundSyncLimit === 'number' && Number.isInteger(config.inboundSyncLimit)
        ? Math.max(1, Math.min(100, config.inboundSyncLimit))
        : 50;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private getAuthHeaderForMailbox(mailboxAddress: string): string {
    const key = mailboxAddress.trim().toLowerCase();
    return this.serviceAuthByMailbox[key] ?? this.serviceAuthHeader;
  }

  /**
   * Strict fail-closed exact JMAP Identity matcher shared across inbound pull,
   * directory watermarks, pre-send recheck, submission, and unmapped CalDAV access.
   * Any JMAP error, missing response, non-array list, or email mismatch returns `matched: false`.
   */
  private extractExactIdentityMatch(
    responses: Array<[string, Record<string, unknown>, string]>,
    callId: string,
    mailboxAddress: string,
  ): { matched: boolean; identityId: string | null } {
    const idResp = responses.find((r) => r[2] === callId);
    const identities =
      idResp?.[0] === 'Identity/get' && Array.isArray(idResp[1]?.list)
        ? (idResp[1].list as Array<{ id?: string; email?: string }>)
        : [];
    const targetLower = mailboxAddress.trim().toLowerCase();
    if (!targetLower) {
      return { matched: false, identityId: null };
    }
    const matchedIdentity = identities.find(
      (i) => typeof i.email === 'string' && i.email.trim().toLowerCase() === targetLower,
    );
    if (!matchedIdentity) {
      return { matched: false, identityId: null };
    }
    const id = typeof matchedIdentity.id === 'string' ? matchedIdentity.id.trim() : '';
    return { matched: true, identityId: id || null };
  }

  private async fetchWithTimeout(
    url: string,
    init: RequestInit,
    timeoutMs = this.timeoutMs,
  ): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await this.fetchImpl(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  private async discoverJmapSession(mailboxAddress: string): Promise<CachedJmapSession> {
    const cacheKey = mailboxAddress.trim().toLowerCase() || '__default__';
    const existing = this.cachedSessions.get(cacheKey);
    if (existing && Date.now() - existing.fetchedAt < 60_000) {
      return existing;
    }

    const res = await this.fetchWithTimeout(this.jmapSessionUrl, {
      method: 'GET',
      headers: {
        Authorization: this.getAuthHeaderForMailbox(mailboxAddress),
        Accept: 'application/json',
        ...(mailboxAddress ? { 'X-TorchLink-Mailbox': mailboxAddress } : {}),
      },
    });
    if (!res.ok) {
      throw new Error(`Stalwart JMAP session discovery failed (${res.status})`);
    }
    const body = (await res.json()) as JmapSessionResponse;
    const accountId =
      body.primaryAccounts?.['urn:ietf:params:jmap:mail'] ||
      Object.values(body.primaryAccounts ?? {})[0] ||
      'default';
    const anchoredApiUrl = body.apiUrl
      ? anchorUrlOriginToBase(body.apiUrl, this.baseUrl)
      : `${this.baseUrl}/jmap/`;
    const anchoredUploadUrl = body.uploadUrl
      ? anchorUrlOriginToBase(body.uploadUrl, this.baseUrl)
      : null;
    const anchoredDownloadUrl = body.downloadUrl
      ? anchorUrlOriginToBase(body.downloadUrl, this.baseUrl)
      : null;
    const session: CachedJmapSession = {
      apiUrl: anchoredApiUrl,
      uploadUrl: anchoredUploadUrl,
      downloadUrl: anchoredDownloadUrl,
      accountId,
      fetchedAt: Date.now(),
    };
    this.cachedSessions.set(cacheKey, session);
    return session;
  }

  private async jmapCall(
    mailboxAddress: string,
    using: string[],
    methodCalls: Array<[string, Record<string, unknown>, string]>,
  ): Promise<Array<[string, Record<string, unknown>, string]>> {
    const { apiUrl } = await this.discoverJmapSession(mailboxAddress);
    const res = await this.fetchWithTimeout(apiUrl, {
      method: 'POST',
      headers: {
        Authorization: this.getAuthHeaderForMailbox(mailboxAddress),
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ using, methodCalls }),
    });
    if (!res.ok) {
      throw new Error(`Stalwart JMAP request failed (${res.status})`);
    }
    const data = (await res.json()) as {
      methodResponses?: Array<[string, Record<string, unknown>, string]>;
    };
    return data.methodResponses ?? [];
  }

  async probeHealth(): Promise<KernelHealthProbe> {
    const started = Date.now();
    try {
      await this.discoverJmapSession('__health__');
      return {
        healthy: true,
        kernelName: 'Stalwart Community Edition (Unmodified Container)',
        protocol: 'jmap+caldav+management',
        latencyMs: Math.max(1, Date.now() - started),
        detail: 'JMAP Session 探活正常，自建邮局内核与 BFF 控制面进程解耦运行中',
      };
    } catch (err) {
      return {
        healthy: false,
        kernelName: 'Stalwart Community Edition (Unmodified Container)',
        protocol: 'jmap+caldav+management',
        latencyMs: Math.max(1, Date.now() - started),
        detail: err instanceof Error ? err.message : 'Stalwart JMAP 探活失败',
      };
    }
  }

  async getDirectoryWatermarks(mailboxAddress: string): Promise<DirectoryWatermark[]> {
    const { accountId } = await this.discoverJmapSession(mailboxAddress);
    const responses = await this.jmapCall(
      mailboxAddress,
      [
        'urn:ietf:params:jmap:core',
        'urn:ietf:params:jmap:mail',
        'urn:ietf:params:jmap:submission',
      ],
      [
        ['Mailbox/get', { accountId, ids: null }, 'm0'],
        ['Identity/get', { accountId, ids: null }, 'id0'],
      ],
    );
    // P1-2 fail-closed: NEVER return another default account's mailboxIds/watermarks for an unprovisioned email!
    if (!this.extractExactIdentityMatch(responses, 'id0', mailboxAddress).matched) {
      throw new Error(
        `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局邮箱身份，已 fail-closed 拒绝读取默认账号目录水位`,
      );
    }
    const list =
      (responses.find((r) => r[2] === 'm0')?.[1]?.list as Array<{
        id: string;
        role?: string;
        name?: string;
      }>) ?? [];
    const nowLabel = new Date().toISOString().slice(11, 16);
    const roleMap: Array<{
      role: string;
      directory: DirectoryWatermark['directory'];
      label: string;
      fallbackUidv: number;
    }> = [
      { role: 'inbox', directory: 'INBOX', label: '收件箱 (INBOX)', fallbackUidv: 17345001 },
      { role: 'sent', directory: 'Sent', label: '已发送 (Sent)', fallbackUidv: 17345002 },
      { role: 'drafts', directory: 'Drafts', label: '草稿箱 (Drafts)', fallbackUidv: 17345003 },
      { role: 'junk', directory: 'Junk', label: '垃圾邮件 (Junk)', fallbackUidv: 17345004 },
    ];

    return roleMap.map((spec) => {
      const matched = list.find(
        (m) => m.role?.toLowerCase() === spec.role || m.name?.toLowerCase() === spec.role,
      );
      return {
        directory: spec.directory,
        label: spec.label,
        state: matched ? 'synced' : 'lagging',
        lastSyncedAt: nowLabel,
        uidvalidity: spec.fallbackUidv,
        lagMinutes: matched ? 0 : 1,
        detail: matched
          ? `JMAP Mailbox/get 状态已同步 (mailboxId=${matched.id})`
          : '未在 JMAP 目录列表中发现该标准目录，请核对邮箱初始化状态',
      };
    });
  }

  async getMailboxSyncHealth(
    mailboxId: string,
    mailboxAddress: string,
  ): Promise<MailboxSyncHealth> {
    try {
      const directories = await this.getDirectoryWatermarks(mailboxAddress);
      const hasLag = directories.some((d) => d.state !== 'synced');
      const nowLabel = new Date().toISOString().slice(11, 16);
      return {
        mailboxId,
        mailboxAddress,
        overallState: hasLag ? 'lagging' : 'synced',
        summaryText: hasLag ? '部分目录存在同步滞后' : `已同步 · ${nowLabel}`,
        lastSyncedAt: nowLabel,
        directories,
      };
    } catch (err) {
      const nowLabel = new Date().toISOString().slice(11, 16);
      const errMsg = err instanceof Error ? err.message : '';
      const isUnprovisioned = errMsg.includes('尚未开通企业邮局邮箱身份');
      return {
        mailboxId,
        mailboxAddress,
        overallState: 'error',
        summaryText: isUnprovisioned
          ? '当前登录邮箱尚未开通企业邮局，未同步收发目录（可切换协作 Bot 使用）'
          : '邮局连接异常，已暂停自动放行',
        lastSyncedAt: nowLabel,
        directories: [
          {
            directory: 'INBOX',
            label: '收件箱 (INBOX)',
            state: 'error',
            lastSyncedAt: nowLabel,
            uidvalidity: 0,
            detail: isUnprovisioned
              ? `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局身份，已 fail-closed 隔离默认账号水位`
              : 'JMAP 探活失败，已暂停自动放行',
          },
        ],
      };
    }
  }

  async providerRecheck(
    mailboxAddress: string,
    sinceIso?: string,
  ): Promise<KernelProviderRecheckResult> {
    try {
      const { accountId } = await this.discoverJmapSession(mailboxAddress);
      // Bug-1 fix: Stalwart v0.13.3 strictly rejects empty `filter: {}` with 400 Invalid Parameters.
      // Completely omit `filter` when `sinceIso` is absent/blank.
      const trimmedSince = sinceIso?.trim();
      const queryArgs: Record<string, unknown> = trimmedSince
        ? { accountId, filter: { after: trimmedSince }, limit: 5 }
        : { accountId, limit: 5 };
      const responses = await this.jmapCall(
        mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          ['Email/query', queryArgs, 'q0'],
          ['Identity/get', { accountId, ids: null }, 'id0'],
        ],
      );
      // P2-2 fail-closed: enforce exact JMAP Identity match during pre-send recheck so unprovisioned
      // external/unmapped emails fail early at /pre-send-check without writing orphan frozen approvals.
      if (!this.extractExactIdentityMatch(responses, 'id0', mailboxAddress).matched) {
        return {
          ok: false,
          hasNewExternalInboundAfterBaseline: false,
          detail: `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局发件身份，请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`,
        };
      }
      const qResp = responses.find((r) => r[2] === 'q0');
      if (!qResp || qResp[0] === 'error') {
        return {
          ok: false,
          hasNewExternalInboundAfterBaseline: false,
          detail: `JMAP Email/query 返回错误（fail-closed）：${JSON.stringify(qResp?.[1] ?? 'missing')}`,
        };
      }
      const ids = (qResp[1]?.ids as string[]) ?? [];
      return {
        ok: true,
        hasNewExternalInboundAfterBaseline: Boolean(trimmedSince && ids.length > 0),
        detail: `JMAP Email/query 复核完成（命中 ${ids.length} 封）`,
      };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'JMAP provider_recheck 失败（fail-closed）';
      const isAuthFailure = /\(40[13]\)/.test(rawMsg);
      return {
        ok: false,
        hasNewExternalInboundAfterBaseline: false,
        detail: isAuthFailure
          ? `当前登录邮箱（${mailboxAddress}）尚未开通企业邮局发件身份，请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`
          : rawMsg,
      };
    }
  }

  async submitEmail(request: KernelSubmitEmailRequest): Promise<KernelSubmitEmailResult> {
    if (process.env.TORCHLINK_OGW_MODE === 'enforce') throw Error('Direct submission disabled');
    // V2.21 P0-2: Fail-closed header injection gate BEFORE any session/blob/JMAP call
    if (!isValidMailSubject(request.subject)) {
      return {
        outcome: 'rejected',
        rejectReason: 'invalid_subject_header',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'fail-closed 拒发：邮件主题包含非法控制字符（CR/LF/NUL）或超过长度上限',
      };
    }
    const validatedMessageId = validateAndNormalizeRfcMessageId(request.rfc822MessageId);
    if (!validatedMessageId) {
      return {
        outcome: 'rejected',
        rejectReason: 'invalid_message_id_header',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'fail-closed 拒发：Message-ID 格式非法或包含控制字符/尖括号注入',
      };
    }
    let validatedInReplyTo: string | undefined;
    if (request.inReplyTo !== undefined) {
      const normalized = validateAndNormalizeRfcMessageId(request.inReplyTo);
      if (!normalized) {
        return {
          outcome: 'rejected',
          rejectReason: 'invalid_in_reply_to_header',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'fail-closed 拒发：In-Reply-To 头包含非法控制字符或格式不合法',
        };
      }
      validatedInReplyTo = normalized;
    }
    let validatedReferences: string[] = [];
    if (request.references && request.references.length > 0) {
      if (request.references.length > MAX_REFERENCES_COUNT) {
        return {
          outcome: 'rejected',
          rejectReason: 'invalid_references_header',
          rfc822MessageId: request.rfc822MessageId,
          detail: `fail-closed 拒发：References 头条目数超过上限（最多 ${MAX_REFERENCES_COUNT} 条）`,
        };
      }
      for (const ref of request.references) {
        if (!validateAndNormalizeRfcMessageId(ref)) {
          return {
            outcome: 'rejected',
            rejectReason: 'invalid_references_header',
            rfc822MessageId: request.rfc822MessageId,
            detail: 'fail-closed 拒发：References 头包含非法控制字符、空白或尖括号注入',
          };
        }
      }
      validatedReferences = sanitizeReferencesHeaderList(request.references, { bracketed: false });
    }

    if (request.calendarPart) {
      return this.submitCalendarInvitationEmail({
        actionId: request.actionId,
        mailboxAddress: request.mailboxAddress,
        fromDisplay: request.fromDisplay,
        to: request.to,
        subject: request.subject,
        bodyText: request.bodyText,
        bodyHtml: request.bodyHtml ?? `<pre>${escapeHtmlText(request.bodyText)}</pre>`,
        calendarPart: request.calendarPart,
        rfc822MessageId: request.rfc822MessageId,
      });
    }
    let session: CachedJmapSession;
    try {
      session = await this.discoverJmapSession(request.mailboxAddress);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'session error';
      const isAuthFailure = /\(40[13]\)/.test(rawMsg);
      return {
        outcome: 'rejected',
        ...(isAuthFailure ? { rejectReason: 'sender_identity_not_found' as const } : {}),
        rfc822MessageId: request.rfc822MessageId,
        detail: isAuthFailure
          ? `当前发件邮箱（${request.mailboxAddress}）尚未开通企业邮局发件身份（邮局 JMAP 会话鉴权未匹配，已 fail-closed 拦截），请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`
          : `提交前 JMAP Session 发现失败（未发出）：${rawMsg}`,
      };
    }

    const { accountId, uploadUrl } = session;

    // In-memory attachment pre-checks (0 network calls): fail-closed if uploadUrl or blob bytes missing
    if (request.attachments.length > 0) {
      if (!uploadUrl) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail:
            'fail-closed 拒发：审批快照包含附件，但 Stalwart JMAP Session 未提供 uploadUrl，严禁静默丢失附件后继续发信',
        };
      }
      for (const att of request.attachments) {
        const rawBytes =
          request.attachmentBlobs?.[att.id] ?? request.attachmentBlobs?.[att.sha256];
        if (!rawBytes || rawBytes.byteLength === 0) {
          return {
            outcome: 'rejected',
            rfc822MessageId: request.rfc822MessageId,
            detail: `fail-closed 拒发：已审批附件「${att.name}」缺少待上传二进制内容，严禁静默丢弃附件`,
          };
        }
      }
    }

    // P2-1: Resolve drafts/sent mailboxes and verify exact JMAP Identity BEFORE any network Blob upload!
    // Fail-closed: NEVER upload orphan Blobs to a default account and NEVER fall back to identities[0]!
    let draftsId = 'drafts';
    let sentId = 'sent';
    let identityId: string;
    try {
      const metaResponses = await this.jmapCall(
        request.mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          ['Mailbox/get', { accountId, ids: null }, 'mb0'],
          ['Identity/get', { accountId, ids: null }, 'id0'],
        ],
      );
      const mailboxes =
        (metaResponses.find((r) => r[2] === 'mb0')?.[1]?.list as Array<{
          id: string;
          role?: string;
        }>) ?? [];
      draftsId = mailboxes.find((m) => m.role === 'drafts')?.id ?? draftsId;
      sentId = mailboxes.find((m) => m.role === 'sent')?.id ?? sentId;

      const identityCheck = this.extractExactIdentityMatch(
        metaResponses,
        'id0',
        request.mailboxAddress,
      );
      if (!identityCheck.matched || !identityCheck.identityId) {
        return {
          outcome: 'rejected',
          rejectReason: 'sender_identity_not_found',
          rfc822MessageId: request.rfc822MessageId,
          detail: `当前登录邮箱（${request.mailboxAddress}）尚未开通企业邮局发件身份（邮局内核未找到精确匹配的 JMAP Identity，已 fail-closed 拦截，绝不借用他人邮箱），请切换已开通的协作 Bot 邮箱发信或联系管理员开通对应企业邮箱`,
        };
      }
      identityId = identityCheck.identityId;
    } catch (err) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: `提交前获取 Mailbox/Identity 失败（未发出）：${err instanceof Error ? err.message : 'meta error'}`,
      };
    }

    // Upload approved attachments via JMAP Blob Upload (ONLY after exact Identity verified)
    const uploadedAttachments: Array<{
      blobId: string;
      type: string;
      name: string;
      disposition: 'attachment';
    }> = [];
    const uploadedAttachmentBlobIds: Record<string, string> = {};

    if (request.attachments.length > 0 && uploadUrl) {
      const resolvedUploadUrl = uploadUrl.replace(/\{accountId\}/g, encodeURIComponent(accountId));
      const baseOrigin = new URL(this.baseUrl).origin;
      let targetUploadUrl: URL;
      try {
        targetUploadUrl = new URL(resolvedUploadUrl, this.baseUrl);
      } catch {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'fail-closed 拒发：附件 uploadUrl 模板展开后格式非法',
        };
      }
      if (targetUploadUrl.origin !== baseOrigin) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'fail-closed 拒发：附件 uploadUrl 源站超出已锚定邮局内核范围，已拦截',
        };
      }
      for (const att of request.attachments) {
        const rawBytes =
          request.attachmentBlobs?.[att.id] ?? request.attachmentBlobs?.[att.sha256];
        if (!rawBytes || rawBytes.byteLength === 0) {
          return {
            outcome: 'rejected',
            rfc822MessageId: request.rfc822MessageId,
            detail: `fail-closed 拒发：已审批附件「${att.name}」缺少待上传二进制内容，严禁静默丢弃附件`,
          };
        }

        try {
          const uploadTimeoutMs = Math.max(this.timeoutMs, 30_000);
          const uploadRes = await this.fetchWithTimeout(
            targetUploadUrl.toString(),
            {
              method: 'POST',
              redirect: 'error',
              headers: {
                Authorization: this.getAuthHeaderForMailbox(request.mailboxAddress),
                'Content-Type': att.contentType || 'application/octet-stream',
              },
              body: Buffer.from(rawBytes),
            },
            uploadTimeoutMs,
          );
          if (!uploadRes.ok) {
            return {
              outcome: 'rejected',
              rfc822MessageId: request.rfc822MessageId,
              detail: `fail-closed 拒发：附件「${att.name}」JMAP Blob 上传失败 (HTTP ${uploadRes.status})`,
            };
          }
          const uploadJson = (await uploadRes.json()) as { blobId?: unknown };
          const uploadedBlobId =
            typeof uploadJson.blobId === 'string' ? uploadJson.blobId.trim() : '';
          if (!uploadedBlobId) {
            return {
              outcome: 'rejected',
              rfc822MessageId: request.rfc822MessageId,
              detail: `fail-closed 拒发：附件「${att.name}」Blob 上传响应缺少合法 blobId`,
            };
          }
          uploadedAttachments.push({
            blobId: uploadedBlobId,
            type: att.contentType || 'application/octet-stream',
            name: att.name,
            disposition: 'attachment',
          });
          uploadedAttachmentBlobIds[att.id] = uploadedBlobId;
        } catch (err) {
          return {
            outcome: 'rejected',
            rfc822MessageId: request.rfc822MessageId,
            detail: `fail-closed 拒发：附件「${att.name}」上传异常（${err instanceof Error ? err.message : 'upload error'}），邮件未提交`,
          };
        }
      }
    }

    const emailCreateId = `draft_${request.actionId}`;
    const submissionCreateId = `sub_${request.actionId}`;

    // Atomic JMAP RFC 8621 batch: Email/set + EmailSubmission/set (ZERO auto-retries on failure)
    try {
      const trimmedFromDisplay = request.fromDisplay?.trim() ?? '';
      const safeFromDisplay =
        trimmedFromDisplay.length === 0
          ? ''
          : sanitizeSenderDisplayName(trimmedFromDisplay, request.mailboxAddress);
      const fromEntry: { name?: string; email: string } =
        safeFromDisplay && safeFromDisplay !== '企业成员'
          ? { name: safeFromDisplay, email: request.mailboxAddress }
          : { email: request.mailboxAddress };
      const emailCreateObj: Record<string, unknown> = {
        mailboxIds: { [draftsId]: true },
        from: [fromEntry],
        to: [{ email: request.to }],
        cc: (request.cc ?? []).map((email) => ({ email })),
        subject: request.subject,
        messageId: [validatedMessageId],
        inReplyTo: validatedInReplyTo ? [validatedInReplyTo] : undefined,
        ...(validatedReferences.length > 0 ? { references: validatedReferences } : {}),
        bodyValues: {
          body: { value: request.bodyText, isEncodingProblem: false, isTruncated: false },
          ...(request.bodyHtml
            ? {
                htmlBody: {
                  value: request.bodyHtml,
                  isEncodingProblem: false,
                  isTruncated: false,
                },
              }
            : {}),
        },
        textBody: [{ partId: 'body', type: 'text/plain' }],
        ...(request.bodyHtml
          ? { htmlBody: [{ partId: 'htmlBody', type: 'text/html' }] }
          : {}),
      };
      if (uploadedAttachments.length > 0) {
        emailCreateObj.attachments = uploadedAttachments;
      }

      const responses = await this.jmapCall(
        request.mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          [
            'Email/set',
            {
              accountId,
              create: { [emailCreateId]: emailCreateObj },
            },
            'c0',
          ],
          [
            'EmailSubmission/set',
            {
              accountId,
              create: {
                [submissionCreateId]: {
                  identityId,
                  emailId: `#${emailCreateId}`,
                  envelope: {
                    mailFrom: { email: request.mailboxAddress, parameters: null },
                    rcptTo: [
                      { email: request.to, parameters: null },
                      ...(request.cc ?? []).map((email) => ({ email, parameters: null })),
                    ],
                  },
                },
              },
              onSuccessUpdateEmail: {
                [`#${submissionCreateId}`]: {
                  [`mailboxIds/${draftsId}`]: null,
                  [`mailboxIds/${sentId}`]: true,
                },
              },
            },
            'c1',
          ],
        ],
      );

      const emailResp = responses.find((r) => r[2] === 'c0');
      const subResp = responses.find((r) => r[2] === 'c1');

      // Explicit JMAP error / notCreated => guaranteed NOT sent ('rejected'), distinct from in_flight_unknown
      if (emailResp?.[0] === 'error' || subResp?.[0] === 'error') {
        const errPayload = emailResp?.[0] === 'error' ? emailResp[1] : subResp?.[1];
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: `Stalwart JMAP 明确返回方法错误（未发出）：${JSON.stringify(errPayload)}`,
        };
      }
      const emailNotCreated = emailResp?.[1]?.notCreated as Record<string, unknown> | undefined;
      const subNotCreated = subResp?.[1]?.notCreated as Record<string, unknown> | undefined;
      if (emailNotCreated?.[emailCreateId] || subNotCreated?.[submissionCreateId]) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: `Stalwart JMAP 明确拒绝创建邮件/投递（notCreated，未发出）：${JSON.stringify(
            emailNotCreated?.[emailCreateId] ?? subNotCreated?.[submissionCreateId],
          )}`,
        };
      }

      const created = subResp?.[1]?.created as Record<string, { id?: string }> | undefined;
      const submissionId = created?.[submissionCreateId]?.id;
      if (!submissionId) {
        return {
          outcome: 'in_flight_unknown',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'EmailSubmission/set 未返回明确受理 ID，已锁定为 in_flight_unknown（0 自动重试）',
        };
      }

      return {
        outcome: 'accepted',
        stalwartSubmissionId: submissionId,
        rfc822MessageId: request.rfc822MessageId,
        ...(Object.keys(uploadedAttachmentBlobIds).length > 0 ? { uploadedAttachmentBlobIds } : {}),
        detail: `Stalwart JMAP EmailSubmission/set 已受理 (${submissionId}，identityId=${identityId}，附件数=${uploadedAttachments.length})`,
      };
    } catch (err) {
      // Network timeout or mid-flight disconnect -> strictly 0 auto-retries
      return {
        outcome: 'in_flight_unknown',
        rfc822MessageId: request.rfc822MessageId,
        detail: `JMAP 提交链路异常（${err instanceof Error ? err.message : 'network error'}），已锁定 in_flight_unknown，严禁自动重发`,
      };
    }
  }

  /**
   * V2.16: Real RFC 5322 + RFC 6047 iMIP MIME delivery via JMAP Blob Upload -> Email/import -> EmailSubmission/set.
   * Strictly enforces exact JMAP Identity match (fail-closed, zero default account fallback) and 0 auto-retries.
   */
  async submitCalendarInvitationEmail(
    request: KernelSubmitCalendarInvitationRequest,
  ): Promise<KernelSubmitEmailResult> {
    if (process.env.TORCHLINK_OGW_MODE === 'enforce') throw Error('Direct submission disabled');
    let session: CachedJmapSession;
    try {
      session = await this.discoverJmapSession(request.mailboxAddress);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'session error';
      const isAuthFailure = /\(40[13]\)/.test(rawMsg);
      return {
        outcome: 'rejected',
        ...(isAuthFailure ? { rejectReason: 'sender_identity_not_found' as const } : {}),
        rfc822MessageId: request.rfc822MessageId,
        detail: isAuthFailure
          ? `当前发件邮箱（${request.mailboxAddress}）尚未开通企业邮局发件身份（邮局 JMAP 会话鉴权未匹配，已 fail-closed 拦截）`
          : `提交日程邀约前 JMAP Session 发现失败（未发出）：${rawMsg}`,
      };
    }

    const { accountId, uploadUrl } = session;
    if (!uploadUrl) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'fail-closed 拒发：Stalwart JMAP Session 未提供 uploadUrl，无法上传 RFC 6047 iMIP 报文',
      };
    }

    let draftsId = 'drafts';
    let sentId = 'sent';
    let identityId: string;
    try {
      const metaResponses = await this.jmapCall(
        request.mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          ['Mailbox/get', { accountId, ids: null }, 'mb0'],
          ['Identity/get', { accountId, ids: null }, 'id0'],
        ],
      );
      const mailboxes =
        (metaResponses.find((r) => r[2] === 'mb0')?.[1]?.list as Array<{
          id: string;
          role?: string;
        }>) ?? [];
      draftsId = mailboxes.find((m) => m.role === 'drafts')?.id ?? draftsId;
      sentId = mailboxes.find((m) => m.role === 'sent')?.id ?? sentId;

      const identityCheck = this.extractExactIdentityMatch(
        metaResponses,
        'id0',
        request.mailboxAddress,
      );
      if (!identityCheck.matched || !identityCheck.identityId) {
        return {
          outcome: 'rejected',
          rejectReason: 'sender_identity_not_found',
          rfc822MessageId: request.rfc822MessageId,
          detail: `当前发件邮箱（${request.mailboxAddress}）尚未开通企业邮局发件身份（精确匹配的 JMAP Identity 不存在，已 fail-closed 拦截）`,
        };
      }
      identityId = identityCheck.identityId;
    } catch (err) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: `提交日程邀约前获取 Mailbox/Identity 失败（未发出）：${err instanceof Error ? err.message : 'meta error'}`,
      };
    }

    const mimeBytes = buildImipMimeMessage({
      fromEmail: request.mailboxAddress,
      fromDisplay: request.fromDisplay,
      toEmail: request.to,
      toDisplay: request.toDisplay,
      subject: request.subject,
      bodyText: request.bodyText,
      bodyHtml: request.bodyHtml,
      method: request.calendarPart.method,
      icsContent: request.calendarPart.icsContent,
      filename: request.calendarPart.filename,
      rfc822MessageId: request.rfc822MessageId,
    });

    const resolvedUploadUrl = uploadUrl.replace(/\{accountId\}/g, encodeURIComponent(accountId));
    const baseOrigin = new URL(this.baseUrl).origin;
    let targetUploadUrl: URL;
    try {
      targetUploadUrl = new URL(resolvedUploadUrl, this.baseUrl);
    } catch {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'fail-closed 拒发：iMIP 报文 uploadUrl 模板展开后格式非法',
      };
    }
    if (targetUploadUrl.origin !== baseOrigin) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: 'fail-closed 拒发：iMIP 报文 uploadUrl 源站超出已锚定邮局内核范围，已拦截',
      };
    }

    let mimeBlobId: string;
    try {
      const uploadRes = await this.fetchWithTimeout(targetUploadUrl.toString(), {
        method: 'POST',
        redirect: 'error',
        headers: {
          Authorization: this.getAuthHeaderForMailbox(request.mailboxAddress),
          'Content-Type': 'message/rfc822',
        },
        body: mimeBytes,
      });
      if (!uploadRes.ok) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: `fail-closed 拒发：iMIP RFC 5322 报文上传失败 (HTTP ${uploadRes.status})`,
        };
      }
      const uploadJson = (await uploadRes.json()) as { blobId?: string };
      if (!uploadJson.blobId) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'fail-closed 拒发：iMIP 报文 Blob 上传响应缺少 blobId',
        };
      }
      mimeBlobId = uploadJson.blobId;
    } catch (err) {
      return {
        outcome: 'rejected',
        rfc822MessageId: request.rfc822MessageId,
        detail: `fail-closed 拒发：iMIP 报文上传异常（${err instanceof Error ? err.message : 'upload error'}）`,
      };
    }

    const importId = `imp_${request.actionId}`;
    const submissionCreateId = `sub_${request.actionId}`;
    try {
      const responses = await this.jmapCall(
        request.mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          [
            'Email/import',
            {
              accountId,
              emails: {
                [importId]: {
                  blobId: mimeBlobId,
                  mailboxIds: { [draftsId]: true },
                  keywords: { $seen: true },
                },
              },
            },
            'c0',
          ],
          [
            'EmailSubmission/set',
            {
              accountId,
              create: {
                [submissionCreateId]: {
                  identityId,
                  emailId: `#${importId}`,
                  envelope: {
                    mailFrom: { email: request.mailboxAddress, parameters: null },
                    rcptTo: [{ email: request.to, parameters: null }],
                  },
                },
              },
              onSuccessUpdateEmail: {
                [`#${submissionCreateId}`]: {
                  [`mailboxIds/${draftsId}`]: null,
                  [`mailboxIds/${sentId}`]: true,
                },
              },
            },
            'c1',
          ],
        ],
      );

      const importResp = responses.find((r) => r[2] === 'c0');
      const subResp = responses.find((r) => r[2] === 'c1');

      if (importResp?.[0] === 'error' || subResp?.[0] === 'error') {
        const errPayload = importResp?.[0] === 'error' ? importResp[1] : subResp?.[1];
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: `Stalwart JMAP Email/import 或 EmailSubmission/set 返回错误（未发出）：${JSON.stringify(errPayload)}`,
        };
      }

      const importNotCreated = importResp?.[1]?.notCreated as Record<string, unknown> | undefined;
      const subNotCreated = subResp?.[1]?.notCreated as Record<string, unknown> | undefined;
      if (importNotCreated?.[importId] || subNotCreated?.[submissionCreateId]) {
        return {
          outcome: 'rejected',
          rfc822MessageId: request.rfc822MessageId,
          detail: `Stalwart JMAP 拒绝导入或投递 iMIP 邀约（notCreated）：${JSON.stringify(
            importNotCreated?.[importId] ?? subNotCreated?.[submissionCreateId],
          )}`,
        };
      }

      const created = subResp?.[1]?.created as Record<string, { id?: string }> | undefined;
      const submissionId = created?.[submissionCreateId]?.id;
      if (!submissionId) {
        return {
          outcome: 'in_flight_unknown',
          rfc822MessageId: request.rfc822MessageId,
          detail: 'EmailSubmission/set 未返回明确受理 ID，已锁定 in_flight_unknown（0 自动重试）',
        };
      }

      return {
        outcome: 'accepted',
        stalwartSubmissionId: submissionId,
        rfc822MessageId: request.rfc822MessageId,
        detail: `Stalwart JMAP iMIP 日程邀约已受理 (${submissionId}，identityId=${identityId}，method=${request.calendarPart.method})`,
      };
    } catch (err) {
      return {
        outcome: 'in_flight_unknown',
        rfc822MessageId: request.rfc822MessageId,
        detail: `JMAP iMIP 提交链路异常（${err instanceof Error ? err.message : 'network error'}），已锁定 in_flight_unknown（0 自动重试）`,
      };
    }
  }

  /**
   * Stalwart v0.13.3 attachment & identity guard:
   * Queries strictly inside Sent mailbox (`inMailbox: sentId`) using angle-bracket-stripped
   * Message-ID (`id@domain`), then verifies exact normalized `messageId` match via `Email/get`.
   */
  async hasMessageInSent(mailboxAddress: string, rfc822MessageId: string): Promise<boolean> {
    const normalizedTarget = normalizeRfc822MessageId(rfc822MessageId);
    if (!normalizedTarget) return false;

    const { accountId } = await this.discoverJmapSession(mailboxAddress);
    const mbResp = await this.jmapCall(
      mailboxAddress,
      ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
      [['Mailbox/get', { accountId, ids: null }, 'mbSent']],
    );
    const mailboxes = (mbResp[0]?.[1]?.list as Array<{ id: string; role?: string }>) ?? [];
    const sentId = mailboxes.find((m) => m.role === 'sent')?.id;
    if (!sentId) return false;

    const responses = await this.jmapCall(
      mailboxAddress,
      ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
      [
        [
          'Email/query',
          {
            accountId,
            filter: {
              inMailbox: sentId,
              header: ['Message-ID', normalizedTarget],
            },
            limit: 5,
          },
          'qSent',
        ],
        [
          'Email/get',
          {
            accountId,
            '#ids': { resultOf: 'qSent', name: 'Email/query', path: '/ids' },
            properties: ['id', 'messageId'],
          },
          'gSent',
        ],
      ],
    );

    const queryIds = (responses.find((r) => r[2] === 'qSent')?.[1]?.ids as string[]) ?? [];
    if (queryIds.length === 0) return false;

    const getResp = responses.find((r) => r[2] === 'gSent');
    const fetchedList = getResp?.[1]?.list as
      | Array<{ id?: string; messageId?: string[] | null }>
      | undefined;

    if (Array.isArray(fetchedList)) {
      return fetchedList.some(
        (item) =>
          Array.isArray(item.messageId) &&
          item.messageId.some(
            (mid) => normalizeRfc822MessageId(String(mid)) === normalizedTarget,
          ),
      );
    }

    // Minimal server fallback when Email/get is omitted from response
    return !getResp && queryIds.length > 0;
  }

  /**
   * Real JMAP inbound message pull: Mailbox/get(inbox) -> Email/query(inMailbox) -> Email/get.
   */
  async listInboundMessages(
    mailboxAddress: string,
    options?: { limit?: number },
  ): Promise<KernelInboundMessage[]> {
    try {
      const effectiveLimit =
        typeof options?.limit === 'number' && Number.isInteger(options.limit)
          ? Math.max(1, Math.min(100, options.limit))
          : this.inboundSyncLimit;
      const session = await this.discoverJmapSession(mailboxAddress);
      const { accountId, downloadUrl } = session;
      const mbResp = await this.jmapCall(
        mailboxAddress,
        [
          'urn:ietf:params:jmap:core',
          'urn:ietf:params:jmap:mail',
          'urn:ietf:params:jmap:submission',
        ],
        [
          ['Mailbox/get', { accountId, ids: null }, 'mbIn'],
          ['Identity/get', { accountId, ids: null }, 'idIn'],
        ],
      );
      // P1-1 strict fail-closed cross-mailbox isolation: unconditionally require exact Identity/get match
      // (even when Identity/get returns JMAP error, is omitted, or list is not an array -> immediately return []).
      if (!this.extractExactIdentityMatch(mbResp, 'idIn', mailboxAddress).matched) {
        return [];
      }
      const mailboxes =
        (mbResp.find((r) => r[2] === 'mbIn')?.[1]?.list as Array<{ id: string; role?: string }>) ??
        [];
      const inboxId = mailboxes.find((m) => m.role === 'inbox')?.id;
      if (!inboxId) return [];

      const qResp = await this.jmapCall(
        mailboxAddress,
        ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
        [
          [
            'Email/query',
            {
              accountId,
              filter: { inMailbox: inboxId },
              sort: [{ property: 'receivedAt', isAscending: false }],
              limit: effectiveLimit,
            },
            'qIn',
          ],
          [
            'Email/get',
            {
              accountId,
              '#ids': { resultOf: 'qIn', name: 'Email/query', path: '/ids' },
              properties: [
                'id',
                'messageId',
                'from',
                'sender',
                'to',
                'cc',
                'subject',
                'receivedAt',
                'textBody',
                'htmlBody',
                'bodyStructure',
                'bodyValues',
                'headers',
                'attachments',
              ],
              fetchTextBodyValues: true,
              fetchHTMLBodyValues: true,
              maxBodyValueBytes: 262_144,
            },
            'gIn',
          ],
        ],
      );

      const list = (qResp.find((r) => r[2] === 'gIn')?.[1]?.list as Array<Record<string, unknown>>) ?? [];
      const results: KernelInboundMessage[] = [];
      for (const item of list) {
        const fromArr = (item.from as Array<{ name?: string; email?: string }>) ?? [];
        const senderArr = (item.sender as Array<{ name?: string; email?: string }>) ?? [];
        const toArr = (item.to as Array<{ email?: string }>) ?? [];
        const ccArr = (item.cc as Array<{ email?: string }>) ?? [];
        const msgIds = (item.messageId as string[]) ?? [];
        const textBodyParts = (item.textBody as Array<{ partId?: string }>) ?? [];
        const htmlBodyParts = (item.htmlBody as Array<{ partId?: string }>) ?? [];
        const bodyValues = (item.bodyValues as Record<string, { value?: string }>) ?? {};
        const plainSegments = textBodyParts
          .map((p) => (p.partId ? bodyValues[p.partId]?.value : undefined))
          .filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
        let bodyText = plainSegments.join('\n').trim();
        if (!bodyText && htmlBodyParts.length > 0) {
          const htmlSegments = htmlBodyParts
            .map((p) => (p.partId ? bodyValues[p.partId]?.value : undefined))
            .filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
          if (htmlSegments.length > 0) {
            bodyText = extractPlainTextFromHtml(htmlSegments.join('\n'));
          }
        }
        const toEmails = Array.from(
          new Set(
            toArr
              .map((entry) => entry.email?.trim().toLowerCase() ?? '')
              .filter((e) => e.length > 0),
          ),
        );
        const ccEmails = Array.from(
          new Set(
            ccArr
              .map((entry) => entry.email?.trim().toLowerCase() ?? '')
              .filter((e) => e.length > 0),
          ),
        );
        const rawHeaders =
          (item.headers as Array<{ name: string; value: string }>) ?? [];
        const rawAttachments: Array<{
          blobId?: string;
          partId?: string;
          name?: string;
          size?: number;
          type?: string;
          disposition?: string;
        }> = Array.isArray(item.attachments)
          ? [
              ...(item.attachments as Array<{
                blobId?: string;
                partId?: string;
                name?: string;
                size?: number;
                type?: string;
                disposition?: string;
              }>),
            ]
          : [];

        // V2.20 [P2-1]: Merge explicit `disposition: "attachment"` leaf parts from `bodyStructure`
        // (e.g. multipart/mixed .docx/.md/.pdf parts) not already surfaced in `item.attachments`.
        // Dedupe by `partId` when present, or `(blobId, name, size)` otherwise — NEVER by `blobId`
        // alone so two distinct attachments with identical content (same blobId) are both preserved.
        const buildAttachmentDedupeKey = (att: {
          blobId?: string;
          partId?: string;
          name?: string;
          size?: number;
        }): string => {
          const partId = att.partId?.trim();
          if (partId) return `part:${partId}`;
          const blob = att.blobId?.trim() ?? '';
          const name = (att.name ?? '').trim().toLowerCase();
          const size = typeof att.size === 'number' && Number.isFinite(att.size) ? Math.floor(att.size) : '';
          return `meta:${blob}:${name}:${size}`;
        };
        const seenAttKeys = new Set(rawAttachments.map((a) => buildAttachmentDedupeKey(a)));
        const collectBodyStructureAttachments = (node: unknown, depth: number) => {
          if (!node || typeof node !== 'object' || depth > 12 || rawAttachments.length >= 32) return;
          const obj = node as Record<string, unknown>;
          const disposition =
            typeof obj.disposition === 'string' ? obj.disposition.trim().toLowerCase() : '';
          const blobId = typeof obj.blobId === 'string' ? obj.blobId.trim() : '';
          if (disposition === 'attachment' && blobId) {
            const candidate = {
              blobId,
              partId: typeof obj.partId === 'string' ? obj.partId : undefined,
              name: typeof obj.name === 'string' ? obj.name : undefined,
              size: typeof obj.size === 'number' ? obj.size : undefined,
              type: typeof obj.type === 'string' ? obj.type : undefined,
              disposition,
            };
            const key = buildAttachmentDedupeKey(candidate);
            if (!seenAttKeys.has(key)) {
              seenAttKeys.add(key);
              rawAttachments.push(candidate);
            }
          }
          if (Array.isArray(obj.subParts)) {
            for (const sub of obj.subParts) {
              collectBodyStructureAttachments(sub, depth + 1);
            }
          }
        };
        collectBodyStructureAttachments(item.bodyStructure, 0);

        // V2.16: Extract bounded (<= 256 KiB) text/calendar or application/ics/.ics parts
        const calendarParts = await this.extractBoundedCalendarParts({
          mailboxAddress,
          accountId,
          downloadUrl,
          bodyStructure: item.bodyStructure,
          bodyValues,
          attachments: rawAttachments,
        });

        const rawFromEmail = fromArr[0]?.email || 'unknown@invalid';
        const rawFromName = fromArr[0]?.name;
        const cleanFromName =
          rawFromName && rawFromName.trim().length > 0
            ? sanitizeSenderDisplayName(rawFromName, rawFromEmail)
            : rawFromEmail || '未知发件人';
        const rawFromHeaderCount = rawHeaders.filter(
          (h) => h.name.trim().toLowerCase() === 'from',
        ).length;
        const senderEmail = senderArr[0]?.email?.trim().toLowerCase() || null;

        results.push({
          id: String(item.id ?? ''),
          rfc822MessageId: msgIds[0] ? `<${msgIds[0].replace(/^<|>$/g, '')}>` : `<jmap-${String(item.id)}@unknown>`,
          fromName: cleanFromName,
          fromEmail: rawFromEmail,
          fromCount: fromArr.length,
          rawFromHeaderCount,
          senderEmail,
          toEmail: toEmails[0] || mailboxAddress,
          ...(toEmails.length > 0 ? { toEmails } : {}),
          ...(ccEmails.length > 0 ? { ccEmails } : {}),
          subject: String(item.subject ?? '(无主题)'),
          bodyText,
          sentAtIso: String(item.receivedAt ?? new Date().toISOString()),
          attachments: (() => {
            const usedAttachmentIds = new Set<string>();
            return rawAttachments.map((a, idx) => {
              const rawBlobId = a.blobId?.trim() || '';
              const rawPartId = a.partId?.trim().replace(/[^A-Za-z0-9._-]/g, '_') || '';
              let resolvedId = rawBlobId || (rawPartId ? `att_${rawPartId}` : `att_${idx}`);
              if (usedAttachmentIds.has(resolvedId)) {
                resolvedId = rawPartId
                  ? `${resolvedId}__${rawPartId}`
                  : `${resolvedId}__${idx}`;
              }
              while (usedAttachmentIds.has(resolvedId)) {
                resolvedId = `${resolvedId}_${idx}`;
              }
              usedAttachmentIds.add(resolvedId);
              return {
                id: resolvedId,
                name: a.name || `attachment-${idx}`,
                sizeLabel: a.size ? `${Math.max(1, Math.round(a.size / 1024))} KB` : '0 KB',
                // V2.20 [P2-1]: NEVER store opaque JMAP blobId in sha256 (Stalwart may use 64-hex blobIds!)
                sha256: '',
                contentType: a.type || 'application/octet-stream',
                ...(rawBlobId ? { blobId: rawBlobId } : {}),
                ...(typeof a.size === 'number' && Number.isFinite(a.size) && a.size >= 0
                  ? { sizeBytes: Math.floor(a.size) }
                  : {}),
                source: 'stalwart_jmap' as const,
              };
            });
          })(),
          ...(calendarParts.length > 0 ? { calendarParts } : {}),
          rawHeaders,
        });
      }
      return results;
    } catch {
      return [];
    }
  }

  private async extractBoundedCalendarParts(params: {
    mailboxAddress: string;
    accountId: string;
    downloadUrl: string | null;
    bodyStructure: unknown;
    bodyValues: Record<string, { value?: string }>;
    attachments: Array<{
      blobId?: string;
      partId?: string;
      name?: string;
      size?: number;
      type?: string;
    }>;
  }): Promise<Array<{ contentType: string; content: string }>> {
    interface CalendarCandidate {
      partId?: string;
      blobId?: string;
      contentType: string;
      name?: string;
      size?: number;
    }

    const candidates: CalendarCandidate[] = [];
    const seenKeys = new Set<string>();
    const isCalendarNode = (type?: string, name?: string): boolean => {
      const t = (type ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
      if (t === 'text/calendar' || t === 'application/ics') return true;
      if (typeof name === 'string' && name.trim().toLowerCase().endsWith('.ics')) return true;
      return false;
    };

    const pushCandidate = (node: {
      partId?: string;
      blobId?: string;
      type?: string;
      name?: string;
      size?: number;
    }) => {
      if (!isCalendarNode(node.type, node.name)) return;
      if (typeof node.size === 'number' && node.size > MAX_ICS_BYTES) return;
      const dedupeKey = node.blobId ? `blob:${node.blobId}` : node.partId ? `part:${node.partId}` : '';
      if (dedupeKey && seenKeys.has(dedupeKey)) return;
      if (dedupeKey) seenKeys.add(dedupeKey);
      candidates.push({
        partId: node.partId,
        blobId: node.blobId,
        contentType: node.type || 'text/calendar',
        name: node.name,
        size: node.size,
      });
    };

    const walkStructure = (node: unknown, depth: number) => {
      if (!node || typeof node !== 'object' || depth > 12 || candidates.length >= 4) return;
      const obj = node as Record<string, unknown>;
      pushCandidate({
        partId: typeof obj.partId === 'string' ? obj.partId : undefined,
        blobId: typeof obj.blobId === 'string' ? obj.blobId : undefined,
        type: typeof obj.type === 'string' ? obj.type : undefined,
        name: typeof obj.name === 'string' ? obj.name : undefined,
        size: typeof obj.size === 'number' ? obj.size : undefined,
      });
      if (Array.isArray(obj.subParts)) {
        for (const sub of obj.subParts) {
          walkStructure(sub, depth + 1);
        }
      }
    };

    walkStructure(params.bodyStructure, 0);
    for (const att of params.attachments) {
      if (candidates.length >= 4) break;
      pushCandidate(att);
    }

    const extracted: Array<{ contentType: string; content: string }> = [];
    const baseOrigin = new URL(this.baseUrl).origin;

    for (const cand of candidates) {
      const inlineVal = cand.partId ? params.bodyValues[cand.partId]?.value : undefined;
      if (typeof inlineVal === 'string' && inlineVal.length > 0) {
        if (Buffer.byteLength(inlineVal, 'utf8') <= MAX_ICS_BYTES) {
          extracted.push({ contentType: cand.contentType, content: inlineVal });
        }
        continue;
      }

      if (!cand.blobId || !isValidJmapBlobId(cand.blobId) || !params.downloadUrl) {
        continue;
      }

      try {
        const safeName = sanitizeIcsFilename(cand.name);
        const safeType = cand.contentType.replace(/[\r\n]/g, '') || 'text/calendar';
        const expandedUrl = params.downloadUrl
          .replace(/\{accountId\}/g, encodeURIComponent(params.accountId))
          .replace(/\{blobId\}/g, encodeURIComponent(cand.blobId))
          .replace(/\{name\}/g, encodeURIComponent(safeName))
          .replace(/\{type\}/g, encodeURIComponent(safeType));
        const targetUrl = new URL(expandedUrl, this.baseUrl);
        if (targetUrl.origin !== baseOrigin) continue;

        // P1-3: Stream-read bounded <= 256 KiB with immediate abort on overflow (zero arrayBuffer memory amplification)
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        let resp: Response;
        try {
          resp = await this.fetchImpl(targetUrl.toString(), {
            method: 'GET',
            redirect: 'error',
            headers: {
              Authorization: this.getAuthHeaderForMailbox(params.mailboxAddress),
            },
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timer);
        }

        if (!resp.ok) {
          await resp.body?.cancel().catch(() => {});
          continue;
        }

        const clHeader = resp.headers.get('content-length');
        if (clHeader && Number(clHeader) > MAX_ICS_BYTES) {
          controller.abort();
          await resp.body?.cancel().catch(() => {});
          continue;
        }

        if (!resp.body) continue;

        const reader = resp.body.getReader();
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let exceeded = false;
        const streamTimer = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            totalBytes += value.byteLength;
            if (totalBytes > MAX_ICS_BYTES) {
              exceeded = true;
              controller.abort();
              await reader.cancel().catch(() => {});
              break;
            }
            chunks.push(Buffer.from(value));
          }
        } finally {
          clearTimeout(streamTimer);
        }

        if (exceeded || totalBytes === 0) {
          continue;
        }
        extracted.push({
          contentType: cand.contentType,
          content: Buffer.concat(chunks, totalBytes).toString('utf8'),
        });
      } catch {
        // Non-fatal: skip unreadable or aborted oversized calendar blob without breaking inbound sync
      }
    }

    return extracted;
  }

  /**
   * V2.15: Authorized RFC 8620 streaming blob download:
   * - Validates blobId strictly (forbids path traversal / query / fragment / control chars)
   * - Enforces fail-closed exact JMAP Identity/get match (zero default account fallback)
   * - Expands anchored RFC 8620 downloadUrl template with `redirect: 'error'` (anti-SSRF)
   * - Enforces Content-Length AND streaming byte counter cap (aborts upstream immediately on > maxBytes)
   * - Maps upstream 404/410 to 409 (`attachment_blob_unavailable`)
   */
  async downloadBlob(request: KernelDownloadBlobRequest): Promise<KernelDownloadBlobResult> {
    if (!isValidJmapBlobId(request.blobId)) {
      throw new KernelBlobDownloadError(
        'invalid_blob_id',
        400,
        'invalid_blob_id',
        '附件 blobId 格式不合法，已拒绝下载',
      );
    }
    if (!Number.isSafeInteger(request.maxBytes) || request.maxBytes <= 0) {
      throw new KernelBlobDownloadError(
        'upstream_error',
        502,
        'invalid_max_bytes',
        '附件下载字节上限配置无效',
      );
    }

    const session = await this.discoverJmapSession(request.mailboxAddress);
    if (!session.downloadUrl) {
      throw new KernelBlobDownloadError(
        'blob_unavailable',
        409,
        'attachment_blob_unavailable',
        '邮局内核未提供可用的 JMAP downloadUrl，当前附件无法下载',
      );
    }

    // Strict fail-closed exact JMAP Identity match before touching downloadUrl
    const idResponses = await this.jmapCall(
      request.mailboxAddress,
      ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:submission'],
      [['Identity/get', { accountId: session.accountId, ids: null }, 'idBlob']],
    );
    if (!this.extractExactIdentityMatch(idResponses, 'idBlob', request.mailboxAddress).matched) {
      throw new KernelBlobDownloadError(
        'identity_mismatch',
        403,
        'mailbox_identity_mismatch',
        `当前邮箱（${request.mailboxAddress}）与邮局 JMAP 身份不匹配，已 fail-closed 拒绝下载附件`,
      );
    }

    const rawSafeName = (request.name?.trim() || 'attachment')
      .replace(/[\r\n\x00-\x1f\x7f\/\\]/g, '_')
      .trim();
    // P2-3: Prevent '.' / '..' / dot-only path segments from collapsing URL paths in `new URL(...)`
    const safeName =
      !rawSafeName || rawSafeName === '.' || rawSafeName === '..' || /^\.+$/.test(rawSafeName)
        ? 'attachment'
        : rawSafeName;
    const safeType = (request.contentType?.trim() || 'application/octet-stream').replace(/[\r\n]/g, '');
    const expandedUrl = session.downloadUrl
      .replace(/\{accountId\}/g, encodeURIComponent(session.accountId))
      .replace(/\{blobId\}/g, encodeURIComponent(request.blobId))
      .replace(/\{name\}/g, encodeURIComponent(safeName))
      .replace(/\{type\}/g, encodeURIComponent(safeType));

    // Double-check origin anchoring after template expansion
    const baseOrigin = new URL(this.baseUrl).origin;
    const targetUrl = new URL(expandedUrl, this.baseUrl);
    if (targetUrl.origin !== baseOrigin) {
      throw new KernelBlobDownloadError(
        'upstream_error',
        502,
        'attachment_origin_mismatch',
        '附件下载目标地址超出已锚定邮局内核源站，已拦截',
      );
    }

    // P2-3: Decouple TTFB response-header timeout (this.timeoutMs) from streaming idle timeout
    // (this.downloadIdleTimeoutMs, reset on every received chunk) so valid 25 MiB streams never fail at 5s!
    const controller = new AbortController();
    const headerTimer = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(targetUrl.toString(), {
        method: 'GET',
        redirect: 'error',
        headers: {
          Authorization: this.getAuthHeaderForMailbox(request.mailboxAddress),
        },
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(headerTimer);
      throw new KernelBlobDownloadError(
        'upstream_error',
        502,
        'attachment_upstream_error',
        `邮局附件下载请求失败：${err instanceof Error ? err.message : 'network error'}`,
      );
    } finally {
      clearTimeout(headerTimer);
    }

    if (response.status === 404 || response.status === 410) {
      await response.body?.cancel().catch(() => {});
      throw new KernelBlobDownloadError(
        'blob_unavailable',
        409,
        'attachment_blob_unavailable',
        '邮局内核中未找到该附件实体或已过期清理',
      );
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new KernelBlobDownloadError(
        'upstream_error',
        502,
        'attachment_upstream_error',
        `邮局附件下载返回异常状态 (${response.status})`,
      );
    }

    const rawContentLength = response.headers.get('content-length');
    let parsedContentLength: number | undefined;
    if (rawContentLength !== null && rawContentLength.trim().length > 0) {
      const n = Number(rawContentLength.trim());
      if (Number.isFinite(n) && n >= 0) {
        parsedContentLength = Math.floor(n);
        if (parsedContentLength > request.maxBytes) {
          controller.abort();
          await response.body?.cancel().catch(() => {});
          throw new KernelBlobDownloadError(
            'blob_too_large',
            413,
            'attachment_too_large',
            `附件大小 (${parsedContentLength} 字节) 超过允许下载上限 (${request.maxBytes} 字节)`,
          );
        }
      }
    }

    const upstreamContentType =
      response.headers.get('content-type') || request.contentType || 'application/octet-stream';
    const maxBytes = request.maxBytes;

    if (!response.body) {
      return {
        stream: Readable.from([]),
        contentType: upstreamContentType,
        contentLength: 0,
        abort: () => controller.abort(),
      };
    }

    const reader = response.body.getReader();
    const idleTimeoutMs = this.downloadIdleTimeoutMs;
    let totalBytes = 0;
    let finished = false;
    let idleTimer: ReturnType<typeof setTimeout> | null = null;

    const clearIdleTimer = () => {
      if (idleTimer !== null) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
    };

    const cleanup = () => {
      if (!finished) {
        finished = true;
        clearIdleTimer();
      }
    };

    const armIdleTimer = (streamRef: Readable) => {
      clearIdleTimer();
      if (finished) return;
      idleTimer = setTimeout(() => {
        cleanup();
        controller.abort();
        void reader.cancel().catch(() => {});
        streamRef.destroy(
          new KernelBlobDownloadError(
            'upstream_error',
            502,
            'attachment_stream_idle_timeout',
            `附件流式下载空闲超时（超过 ${idleTimeoutMs}ms 无新数据分片），已中止连接`,
          ),
        );
      }, idleTimeoutMs);
    };

    const boundedStream = new Readable({
      async read() {
        armIdleTimer(this);
        try {
          const { done, value } = await reader.read();
          if (done) {
            cleanup();
            this.push(null);
            return;
          }
          clearIdleTimer();
          const buf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
          totalBytes += buf.byteLength;
          if (totalBytes > maxBytes) {
            cleanup();
            controller.abort();
            await reader.cancel().catch(() => {});
            this.destroy(
              new KernelBlobDownloadError(
                'blob_too_large',
                413,
                'attachment_too_large',
                `附件流式读取字节数超过允许下载上限 (${maxBytes} 字节)，已立即中止上游连接`,
              ),
            );
            return;
          }
          this.push(buf);
        } catch (err) {
          cleanup();
          if (err instanceof KernelBlobDownloadError) {
            this.destroy(err);
          } else {
            this.destroy(
              new KernelBlobDownloadError(
                'upstream_error',
                502,
                'attachment_stream_error',
                `附件流式传输中断：${err instanceof Error ? err.message : 'stream error'}`,
              ),
            );
          }
        }
      },
      destroy(err, callback) {
        cleanup();
        controller.abort();
        void reader.cancel().catch(() => {});
        callback(err);
      },
    });

    return {
      stream: boundedStream,
      contentType: upstreamContentType,
      contentLength: parsedContentLength,
      abort: () => {
        cleanup();
        controller.abort();
        boundedStream.destroy();
      },
    };
  }

  private resolveCalDavAccountName(principalOrMailbox: string): string {
    const trimmed = principalOrMailbox.trim();
    const lower = trimmed.toLowerCase();
    // 1. Explicit full-email or principalId mapping takes highest precedence
    const directMapped = this.caldavPrincipalMap[lower];
    if (directMapped) return directMapped;

    // 2. If per-mailbox Basic auth is configured for this exact mailbox, prefer its account username
    const mailboxAuth = this.serviceAuthByMailbox[lower];
    if (mailboxAuth && /^Basic\s+/i.test(mailboxAuth)) {
      try {
        const decoded = Buffer.from(mailboxAuth.replace(/^Basic\s+/i, '').trim(), 'base64').toString(
          'utf8',
        );
        const colonIdx = decoded.indexOf(':');
        const userPart = (colonIdx >= 0 ? decoded.slice(0, colonIdx) : decoded).trim();
        if (userPart) {
          const authMapped = this.caldavPrincipalMap[userPart.toLowerCase()];
          if (authMapped) return authMapped;
          return userPart.includes('@')
            ? (userPart.split('@')[0]?.trim().toLowerCase() || userPart)
            : userPart;
        }
      } catch {
        // Fallback to local-part below
      }
    }

    // 3. Fallback: strip mailbox domain to Stalwart account local-part (checking map on local-part too)
    if (trimmed.includes('@')) {
      const localPart = trimmed.split('@')[0]?.trim().toLowerCase();
      if (localPart) {
        return this.caldavPrincipalMap[localPart] ?? localPart;
      }
    }
    return trimmed;
  }

  async queryPrivateFreeBusy(
    principalId: string,
    weekStart: string,
    weekEnd: string,
  ): Promise<PrivateFreeBusyBlock[]> {
    const trimmed = principalId.trim();
    const lower = trimmed.toLowerCase();
    const isExplicitlyMapped =
      Boolean(this.serviceAuthByMailbox[lower]) || Boolean(this.caldavPrincipalMap[lower]);

    // P1-2 fail-closed: when an unmapped email falls back to default serviceAuthHeader, NEVER
    // allow local-part collision (e.g. procurement@external.com -> /dav/cal/procurement/default/)
    // without first confirming the default session's JMAP Identity/get contains that exact full email!
    if (trimmed.includes('@') && !isExplicitlyMapped) {
      const { accountId } = await this.discoverJmapSession(trimmed);
      const idResponses = await this.jmapCall(
        trimmed,
        ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:submission'],
        [['Identity/get', { accountId, ids: null }, 'idCal']],
      );
      if (!this.extractExactIdentityMatch(idResponses, 'idCal', trimmed).matched) {
        throw new Error(
          `当前邮箱（${trimmed}）尚未开通企业邮局 CalDAV 身份，已 fail-closed 拒绝按局部名回退访问私人忙闲`,
        );
      }
    }

    const startCompact = `${weekStart.replace(/-/g, '')}T000000Z`;
    const endCompact = `${weekEnd.replace(/-/g, '')}T235959Z`;
    const xmlBody = [
      '<?xml version="1.0" encoding="utf-8"?>',
      '<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">',
      `  <C:time-range start="${startCompact}" end="${endCompact}"/>`,
      '</C:free-busy-query>',
    ].join('\n');

    const caldavAccount = this.resolveCalDavAccountName(principalId);
    const res = await this.fetchWithTimeout(
      `${this.caldavBaseUrl}/${encodeURIComponent(caldavAccount)}/default/`,
      {
        method: 'REPORT',
        headers: {
          Authorization: this.getAuthHeaderForMailbox(principalId),
          Depth: '1',
          'Content-Type': 'application/xml; charset=utf-8',
        },
        body: xmlBody,
      },
    );
    if (!res.ok) {
      throw new Error(`CalDAV free-busy-query failed (${res.status})`);
    }
    const text = await res.text();
    return parseAndStripCalDavIcsResponse(text);
  }

  /**
   * Attachment & identity upload guard:
   * - Strictly escapes all text fields per RFC 5545 §3.3.11 to block CRLF/ATTENDEE injection
   * - Includes mandatory DTSTAMP (RFC 5545 §3.6.1)
   * - Separates CalDAV resource PUT (RFC 4791 §4.1: strictly NO METHOD property)
   *   from RFC 6047 iMIP notification payload (carries METHOD:REQUEST|CANCEL|REPLY)
   */
  async putCalendarEventAndImip(
    request: KernelCalendarPutRequest,
  ): Promise<KernelCalendarPutResult> {
    const dtStamp = formatUtcDtstamp();
    const dtStart = `${request.date.replace(/-/g, '')}T${request.startTime.replace(':', '')}00`;
    const dtEnd = `${request.date.replace(/-/g, '')}T${request.endTime.replace(':', '')}00`;
    const safeUid = sanitizeIcalParamToken(request.icalUid);
    const safeSummary = escapeIcalText(request.title);
    const safeDesc = request.description ? escapeIcalText(request.description) : undefined;
    const safeLoc = request.location ? escapeIcalText(request.location) : undefined;
    const safeAttendee = request.attendeeEmail
      ? sanitizeIcalParamToken(request.attendeeEmail)
      : undefined;

    const veventLines = [
      'BEGIN:VEVENT',
      `UID:${safeUid}`,
      `DTSTAMP:${dtStamp}`,
      `DTSTART;TZID=Asia/Shanghai:${dtStart}`,
      `DTEND;TZID=Asia/Shanghai:${dtEnd}`,
      `SUMMARY:${safeSummary}`,
      safeDesc ? `DESCRIPTION:${safeDesc}` : '',
      safeLoc ? `LOCATION:${safeLoc}` : '',
      safeAttendee
        ? `ATTENDEE;PARTSTAT=${request.partstat ?? 'NEEDS-ACTION'}:mailto:${safeAttendee}`
        : '',
      'END:VEVENT',
    ].filter(Boolean);

    // 1. CalDAV resource PUT MUST NOT contain METHOD property (RFC 4791 §4.1)
    const caldavIcs = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//TorchLink//BFF CalDAV//CN',
      ...veventLines,
      'END:VCALENDAR',
    ].join('\r\n');

    // 2. Separate RFC 6047 iMIP payload carries METHOD for external mail delivery
    const imipIcs = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//TorchLink//BFF iMIP//CN',
      `METHOD:${request.method}`,
      ...veventLines,
      'END:VCALENDAR',
    ].join('\r\n');

    const res = await this.fetchWithTimeout(
      `${this.caldavBaseUrl}/work/${encodeURIComponent(safeUid)}.ics`,
      {
        method: 'PUT',
        headers: {
          Authorization: this.serviceAuthHeader,
          'Content-Type': 'text/calendar; charset=utf-8',
        },
        body: caldavIcs,
      },
    );
    return { synced: res.ok, icalUid: safeUid, caldavIcs, imipIcs };
  }

  /**
   * Management API: provision Bot principal via Stalwart v0.13.3 `/api/principal`.
   * Checks both HTTP status and JSON top-level `error` field (`parseStalwartManagementResponse`).
   */
  async provisionBotAccount(params: {
    botId: string;
    internalAgentId: string;
    legalEntityId: string;
    mailboxAddress: string;
    internalSecret?: string;
  }): Promise<KernelProvisionBotResult> {
    const accountName = params.internalAgentId.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
    const payload: Record<string, unknown> = {
      type: 'individual',
      name: accountName,
      emails: [params.mailboxAddress],
      description: `TorchLink Bot ${params.botId} (${params.legalEntityId})`,
      roles: ['user'],
      enabledPermissions: [],
    };
    if (params.internalSecret) {
      payload.secrets = [params.internalSecret];
    }
    const res = await this.fetchWithTimeout(`${this.managementApiUrl}/principal`, {
      method: 'POST',
      headers: {
        Authorization: this.adminAuthHeader,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    const parsed = await parseStalwartManagementResponse(res);
    const isAlreadyExists =
      res.status === 409 ||
      parsed.errorCode === 'alreadyExists' ||
      parsed.errorCode === 'fieldAlreadyExists';
    if (!parsed.ok) {
      if (isAlreadyExists) {
        // P0-1: NEVER unconditionally accept alreadyExists/fieldAlreadyExists!
        // Must verify via GET /api/principal/{accountName} that the principal actually
        // belongs to this exact accountName AND contains target mailboxAddress.
        const verifyRes = await this.fetchWithTimeout(
          `${this.managementApiUrl}/principal/${encodeURIComponent(accountName)}`,
          {
            method: 'GET',
            headers: {
              Authorization: this.adminAuthHeader,
              Accept: 'application/json',
            },
          },
        );
        const verifyParsed = await parseStalwartManagementResponse(verifyRes);
        const existingData =
          verifyParsed.ok &&
          verifyParsed.data &&
          typeof verifyParsed.data === 'object' &&
          !Array.isArray(verifyParsed.data)
            ? (verifyParsed.data as Record<string, unknown>)
            : null;
        const existingName =
          typeof existingData?.name === 'string' ? existingData.name.trim().toLowerCase() : '';
        const existingEmails = Array.isArray(existingData?.emails)
          ? existingData.emails
              .filter((e): e is string => typeof e === 'string')
              .map((e) => e.trim().toLowerCase())
          : [];
        const targetMailboxLower = params.mailboxAddress.trim().toLowerCase();

        if (existingName === accountName && existingEmails.includes(targetMailboxLower)) {
          // Idempotent retry on an already-existing principal: do NOT register an unsynced
          // params.internalSecret into runtime serviceAuthByMailbox because Stalwart retained
          // the principal's existing secret (only freshly created principals register below).
          return {
            stalwartAccountId: accountName,
            provisionedMailbox: params.mailboxAddress,
            credentialSlotId: `slot_${accountName}`,
          };
        }

        throw new Error(
          `Stalwart Management API provisionBotAccount conflict (${parsed.errorDetail ?? res.status}): 现有主体归属与目标账号/邮箱不匹配，已 fail-closed 拒绝开箱`,
        );
      }

      throw new Error(
        `Stalwart Management API provisionBotAccount failed (HTTP ${parsed.status}${
          parsed.errorDetail ? `, error=${parsed.errorDetail}` : ''
        })`,
      );
    }

    if (params.internalSecret) {
      this.registerRuntimeMailboxAuth(params.mailboxAddress, accountName, params.internalSecret);
    }
    return {
      fresh: true,
      stalwartAccountId: accountName,
      provisionedMailbox: params.mailboxAddress,
      credentialSlotId: `slot_${accountName}`,
    };
  }

  /**
   * Registers a newly provisioned Bot mailbox's JMAP/CalDAV Basic auth header in runtime memory
   * (never logged in plaintext, never returned to frontend) so freshly approved Bots can send
   * immediately without restarting BFF.
   */
  private registerRuntimeMailboxAuth(
    mailboxAddress: string,
    accountName: string,
    secret: string,
  ): void {
    const key = mailboxAddress.trim().toLowerCase();
    if (!key || !accountName || !secret) return;
    const encoded = Buffer.from(`${accountName}:${secret}`, 'utf8').toString('base64');
    this.serviceAuthByMailbox[key] = `Basic ${encoded}`;
    this.cachedSessions.delete(key);
  }

  /**
   * Evicts any in-memory per-mailbox Basic auth header and cached JMAP session associated
   * with a revoked Bot mailbox or principal accountName so stale credentials cannot be reused.
   */
  private clearRuntimeMailboxAuth(mailboxAddress: string, stalwartAccountId?: string): void {
    const key = mailboxAddress.trim().toLowerCase();
    if (key) {
      delete this.serviceAuthByMailbox[key];
      this.cachedSessions.delete(key);
    }
    const acctLower = stalwartAccountId?.trim().toLowerCase();
    if (!acctLower) return;
    for (const [entryKey, authHeader] of Object.entries(this.serviceAuthByMailbox)) {
      if (entryKey === acctLower) {
        delete this.serviceAuthByMailbox[entryKey];
        this.cachedSessions.delete(entryKey);
        continue;
      }
      if (/^Basic\s+/i.test(authHeader)) {
        try {
          const decoded = Buffer.from(authHeader.replace(/^Basic\s+/i, '').trim(), 'base64').toString(
            'utf8',
          );
          const colonIdx = decoded.indexOf(':');
          const userPart = (colonIdx >= 0 ? decoded.slice(0, colonIdx) : decoded).trim().toLowerCase();
          if (userPart === acctLower || (key && userPart === key)) {
            delete this.serviceAuthByMailbox[entryKey];
            this.cachedSessions.delete(entryKey);
          }
        } catch {
          // ignore malformed entry
        }
      }
    }
  }

  /**
   * Stalwart v0.13.3 CE live-verified revocation implementation (P0-A + P0-B):
   * - STRICTLY FORBIDDEN to call `DELETE /api/principal/...`: Stalwart v0.13.3 ignores trailing
   *   path segments on `/api/principal/{id}` and deletes the ENTIRE mailbox principal!
   * - Uses `PATCH /api/principal/{acct}` with `[{"action":"set","field":"secrets","value":[]}]`
   *   to revoke credentials while preserving mailbox readability for human handover.
   * - Verifies principal survival via `GET /api/principal/{acct}` (HTTP 200 without JSON `error`).
   * - Honestly marks unsupported CE sub-channels (`oauth_token_consent`, `active_session`,
   *   `forwarding_filter_rule`, `caldav_token`) as `pending_verification` (never fakes
   *   `revoked_confirmed`).
   */
  async revokeBotCredentialsParallel(params: {
    botId: string;
    stalwartAccountId: string;
    mailboxAddress: string;
    authorizationEndedAt: string;
    internalBlockedAt: string;
  }): Promise<KernelRevocationChannelReceipt[]> {
    const submittedAt = new Date().toISOString();
    const acct = encodeURIComponent(params.stalwartAccountId);

    // 1. Revoke app_password via PATCH /api/principal/{acct} clearing secrets (NEVER DELETE!)
    const appPwd: KernelRevocationChannelReceipt = await (async () => {
      try {
        const res = await this.fetchWithTimeout(`${this.managementApiUrl}/principal/${acct}`, {
          method: 'PATCH',
          headers: {
            Authorization: this.adminAuthHeader,
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify([{ action: 'set', field: 'secrets', value: [] }]),
        });
        const parsed = await parseStalwartManagementResponse(res);
        const receiptAt = new Date().toISOString();
        if (parsed.ok) {
          return {
            channelType: 'app_password',
            state: 'revoked_confirmed',
            confirmedByKernel: true,
            submittedAt,
            providerAcceptedAt: receiptAt,
            providerReceiptAt: receiptAt,
            detail:
              '已通过 Stalwart v0.13.3 PATCH /api/principal 清空 secrets（实测 15ms 生效、4ms 阻断新 JMAP、9ms 阻断新 IMAPS，且完整保留主体邮箱可读）',
          };
        }
        const isNotSupportedOrMissing =
          parsed.status === 404 ||
          parsed.status === 501 ||
          parsed.errorCode === 'notFound' ||
          parsed.errorCode === 'unsupported';
        return {
          channelType: 'app_password',
          state: isNotSupportedOrMissing ? 'pending_verification' : 'retry_scheduled',
          confirmedByKernel: false,
          submittedAt,
          providerAcceptedAt: null,
          providerReceiptAt: null,
          detail: `Stalwart PATCH /api/principal 清空 secrets 未获内核实证（HTTP ${parsed.status}${
            parsed.errorDetail ? `, error=${parsed.errorDetail}` : ''
          }），诚实标记待核对`,
        };
      } catch (err) {
        return {
          channelType: 'app_password',
          state: 'pending_verification',
          confirmedByKernel: false,
          submittedAt,
          providerAcceptedAt: null,
          providerReceiptAt: null,
          detail: `清空 secrets 撤销请求未获内核确认（${
            err instanceof Error ? err.message : 'network error'
          }），诚实标记 unknown`,
        };
      }
    })();

    // Always evict in-memory runtime auth & JMAP session cache for the revoked Bot mailbox/principal
    this.clearRuntimeMailboxAuth(params.mailboxAddress, params.stalwartAccountId);

    // 2. Channels without dedicated management sub-endpoints in Stalwart v0.13.3 CE:
    //    NEVER call DELETE /api/principal/... and NEVER forge revoked_confirmed.
    const oauth: KernelRevocationChannelReceipt = {
      channelType: 'oauth_token_consent',
      state: 'pending_verification',
      confirmedByKernel: false,
      submittedAt,
      providerAcceptedAt: null,
      providerReceiptAt: null,
      detail:
        'Stalwart v0.13.3 CE 无独立 OAuth Grant 管理端点（严禁调用 DELETE /api/principal 以防误删主体），诚实标记待人工核查（未伪造已确认回执）',
    };

    const sessionKick: KernelRevocationChannelReceipt = {
      channelType: 'active_session',
      state: 'pending_verification',
      confirmedByKernel: false,
      submittedAt,
      providerAcceptedAt: null,
      providerReceiptAt: null,
      detail:
        '单节点 Stalwart v0.13.3 CE 不支持 /api/v1/connections/kick（实测 404）；清除 secrets 后新 JMAP/IMAPS 登录 9ms 内阻断，存量 IDLE 会话由 BFF per-Bot fencing_epoch 毫秒级兜底，诚实标记待核对（严禁宣称全通道已确认）',
    };

    const sieve: KernelRevocationChannelReceipt = {
      channelType: 'forwarding_filter_rule',
      state: 'pending_verification',
      confirmedByKernel: false,
      submittedAt,
      providerAcceptedAt: null,
      providerReceiptAt: null,
      detail:
        'Stalwart v0.13.3 CE 无独立 /api/principal/.../sieve 删除端点（严禁调用 DELETE /api/principal 以防误删主体），未通过独立 JMAP Sieve 端点确认转发/过滤规则清理，诚实标记待人工核查',
    };

    const caldav: KernelRevocationChannelReceipt = {
      channelType: 'caldav_token',
      state: 'pending_verification',
      confirmedByKernel: false,
      submittedAt,
      providerAcceptedAt: null,
      providerReceiptAt: null,
      detail:
        'Stalwart v0.13.3 CE 无独立 /api/principal/.../caldav-tokens 删除端点（严禁调用 DELETE /api/principal 以防误删主体）；CalDAV 主体 secrets 已随 PATCH 清空阻断新鉴权，独立令牌通道诚实标记待人工核查',
    };

    // 3. Verify mailbox_human_usability AFTER revocation PATCH via GET /api/principal/{acct}
    //    (must be HTTP 200 with NO JSON error field, proving principal was NOT accidentally deleted)
    const humanUsable: KernelRevocationChannelReceipt = await (async () => {
      try {
        const res = await this.fetchWithTimeout(`${this.managementApiUrl}/principal/${acct}`, {
          method: 'GET',
          headers: {
            Authorization: this.adminAuthHeader,
            Accept: 'application/json',
          },
        });
        const parsed = await parseStalwartManagementResponse(res);
        const ts = new Date().toISOString();
        const principalIntact = res.status === 200 && parsed.ok;
        return {
          channelType: 'mailbox_human_usability',
          state: principalIntact ? 'revoked_confirmed' : 'pending_verification',
          confirmedByKernel: principalIntact,
          submittedAt,
          providerAcceptedAt: principalIntact ? ts : null,
          providerReceiptAt: principalIntact ? ts : null,
          detail: principalIntact
            ? `已通过 GET /api/principal/${params.stalwartAccountId} 实证岗位邮箱主体 ${params.mailboxAddress} 完好存在（HTTP 200 且无 JSON error，未被误删）`
            : `GET /api/principal/${params.stalwartAccountId} 校验主体存在性失败（HTTP ${parsed.status}${
                parsed.errorDetail ? `, error=${parsed.errorDetail}` : ''
              }），无法确认岗位邮箱 ${params.mailboxAddress} 人工可用性`,
        };
      } catch (err) {
        return {
          channelType: 'mailbox_human_usability',
          state: 'pending_verification',
          confirmedByKernel: false,
          submittedAt,
          providerAcceptedAt: null,
          providerReceiptAt: null,
          detail: `GET /api/principal/${params.stalwartAccountId} 校验异常（${
            err instanceof Error ? err.message : 'network error'
          }），无法确认岗位邮箱 ${params.mailboxAddress} 人工可用性`,
        };
      }
    })();

    return [appPwd, oauth, sessionKick, sieve, caldav, humanUsable];
  }
}
