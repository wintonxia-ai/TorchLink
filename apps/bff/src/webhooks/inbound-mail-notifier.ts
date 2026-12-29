import crypto from 'node:crypto';
import type * as dnsCore from 'node:dns';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { BffStore, IsolationScope } from '../store/types';

export type InboundMailWebhookChannel =
  | 'resend_inbound'
  | 'internal_mail'
  | 'internal_bot_gateway'
  | 'internal_forward'
  | 'stalwart_jmap_sync';

export type InboundMailVerificationLevel = 'E2' | 'E1' | 'E0';

export interface InboundMailWebhookTargetConfigObject {
  url: string;
  secret?: string;
  enabled?: boolean;
}

export type InboundMailWebhookTargetInput =
  | string
  | InboundMailWebhookTargetConfigObject;

export interface ValidatedWebhookTarget {
  mailbox: string;
  url: string;
  targetHost: string;
  secret?: string;
}

export interface ResolvedPinnedAddress {
  address: string;
  family: 4 | 6;
}

export interface InboundMailWebhookPayload {
  event: 'mail.received';
  version: '1';
  deliveryId: string;
  idempotencyKey: string;
  mailbox: string;
  botId: string | null;
  /**
   * Thread ID associated with this notification.
   * NOTE: For cross-project internal direct delivery (`internal_mail` / `internal_bot_gateway`),
   * `threadId` may reference the sender-side thread; woken consumer Bots should always call
   * `torchlink_list_threads(folder="inbox")` to fetch the latest threads/messages in their own inbox.
   */
  threadId: string;
  messageId: string;
  rfcMessageId: string | null;
  from: string;
  fromDisplayName: string;
  subject: string;
  receivedAtIso: string;
  attachmentCount: number;
  channel: InboundMailWebhookChannel;
  verificationLevel: InboundMailVerificationLevel;
}

export interface NotifyMailReceivedInput {
  mailbox: string;
  botId?: string | null;
  threadId: string;
  messageId: string;
  rfcMessageId?: string | null;
  from: string;
  fromDisplayName?: string | null;
  subject: string;
  receivedAtIso?: string;
  attachmentCount?: number;
  channel: InboundMailWebhookChannel;
  verificationLevel: InboundMailVerificationLevel;
  auditScope?: IsolationScope;
}

export type NotifyMailReceivedResult =
  | {
      enqueued: true;
      deliveryId: string;
      idempotencyKey: string;
      targetHost: string;
    }
  | {
      enqueued: false;
      reason:
        | 'closed'
        | 'unconfigured_mailbox'
        | 'self_sender'
        | 'duplicate'
        | 'queue_full';
    };

export type DnsLookupFn = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

export interface InboundMailWebhookDispatcherOptions {
  /** Mapping of lowercase mailbox -> URL string or `{ url, secret?, enabled? }` */
  targets?: Record<string, InboundMailWebhookTargetInput>;
  /** Optional host allowlist (exact domain or parent domain suffix match) */
  allowedHosts?: string[];
  /** Per-attempt HTTP timeout in ms (default 5000, clamped 1000..15000 in prod) */
  timeoutMs?: number;
  /** Max retries after initial attempt (default 3, clamped 0..5) */
  maxRetries?: number;
  /** Base backoff delay in ms for 3^n exponential backoff (default 1000 -> 1000, 3000, 9000) */
  retryBaseDelayMs?: number;
  /** Maximum Retry-After cap in ms for HTTP 429 (default 30000) */
  maxRetryAfterMs?: number;
  /** Bounded pending queue length (default 200) */
  maxQueueSize?: number;
  /** Bounded concurrent deliveries (default 4) */
  maxConcurrency?: number;
  /** Bounded TTL dedup map max entries (default 10000) */
  dedupMaxEntries?: number;
  /** Dedup TTL in ms (default 24h) */
  dedupTtlMs?: number;
  /** Max response body bytes to drain before cancelling stream (default 8192) */
  maxResponseDrainBytes?: number;
  /**
   * Code-only test escape hatch allowing `http://127.0.0.1:<port>` / `[::1]` / `localhost`
   * mock servers in automated unit tests. NEVER read from any environment variable!
   */
  allowUnsafeLoopbackForTest?: boolean;
  /** Optional BFF store for writing sanitized audit events */
  store?: BffStore;
  /**
   * Optional custom fetch implementation for deterministic unit testing.
   * When omitted (production default), the dispatcher uses Node's built-in `node:https`
   * (or `node:http` strictly in loopback test mode) with pinned validated IP lookup
   * to eliminate DNS Rebinding TOCTOU.
   */
  fetchImpl?: typeof fetch;
  /** Optional custom DNS lookup for deterministic SSRF/DNS-rebinding testing */
  dnsLookup?: DnsLookupFn;
  /** Optional clock provider for deterministic tests */
  nowMs?: () => number;
}

export interface ParsedInboundMailWebhookEnvConfig {
  targets: Record<string, InboundMailWebhookTargetConfigObject>;
  allowedHosts: string[];
  timeoutMs: number;
  maxRetries: number;
}

export const DEFAULT_INBOUND_WEBHOOK_TIMEOUT_MS = 5_000;
export const MIN_INBOUND_WEBHOOK_TIMEOUT_MS = 1_000;
export const MAX_INBOUND_WEBHOOK_TIMEOUT_MS = 15_000;

export const DEFAULT_INBOUND_WEBHOOK_MAX_RETRIES = 3;
export const MIN_INBOUND_WEBHOOK_MAX_RETRIES = 0;
export const MAX_INBOUND_WEBHOOK_MAX_RETRIES = 5;

export const DEFAULT_INBOUND_WEBHOOK_RETRY_BASE_DELAY_MS = 1_000;
export const DEFAULT_INBOUND_WEBHOOK_MAX_RETRY_AFTER_MS = 30_000;
export const DEFAULT_INBOUND_WEBHOOK_MAX_QUEUE_SIZE = 200;
export const DEFAULT_INBOUND_WEBHOOK_MAX_CONCURRENCY = 4;
export const DEFAULT_INBOUND_WEBHOOK_DEDUP_MAX_ENTRIES = 10_000;
export const DEFAULT_INBOUND_WEBHOOK_DEDUP_TTL_MS = 24 * 60 * 60 * 1_000;
export const DEFAULT_INBOUND_WEBHOOK_MAX_RESPONSE_DRAIN_BYTES = 8_192;

const MAX_SUBJECT_LENGTH = 200;
const MAX_DISPLAY_NAME_LENGTH = 120;
const MAILBOX_BASIC_RE = /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/;
const ALLOWED_HOST_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

type SafeWebhookErrorCode =
  | 'ssrf_blocked'
  | 'redirect_blocked'
  | 'timeout'
  | 'network_error'
  | 'http_4xx'
  | 'http_429'
  | 'http_5xx'
  | 'queue_full'
  | 'aborted_on_shutdown';

export class InboundWebhookConfigError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'InboundWebhookConfigError';
    this.code = code;
  }
}

/**
 * Redacts malformed or potentially secret-bearing config keys (e.g., swapped URL/mailbox keys)
 * so startup errors NEVER echo webhook URLs, tokens, or control characters.
 */
function sanitizeMailboxForLog(raw: string): string {
  if (
    raw.length === 0 ||
    raw.length > 64 ||
    raw.includes('://') ||
    /[\u0000-\u001f\u007f-\u009f\s]/.test(raw)
  ) {
    return '<redacted_invalid_key>';
  }
  return raw;
}

function clampInteger(value: number, min: number, max: number): number {
  const truncated = Math.trunc(value);
  if (truncated < min) return min;
  if (truncated > max) return max;
  return truncated;
}

function parseClampedIntegerEnv(
  raw: string | undefined,
  envName: string,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim().length === 0) {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new InboundWebhookConfigError(
      'invalid_integer_env',
      `Fail-closed startup abort: ${envName} must be an integer.`,
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) {
    throw new InboundWebhookConfigError(
      'invalid_integer_env',
      `Fail-closed startup abort: ${envName} must be a safe integer.`,
    );
  }
  return clampInteger(parsed, min, max);
}

/**
 * Strips leading/trailing whitespace and `<` / `>`, lowercasing for cross-path deduplication.
 */
export function normalizeCanonicalRfcMessageId(raw: string): string {
  return raw
    .trim()
    .replace(/^<+/, '')
    .replace(/>+$/, '')
    .trim()
    .toLowerCase();
}

/**
 * Strips C0 (`\u0000-\u001f`, `\u007f`) and C1 (`\u0080-\u009f`) control characters,
 * collapses whitespace to a single space, and truncates safely by Unicode code points
 * so Emoji / astral characters are never split into lone UTF-16 surrogates.
 */
export function sanitizeSingleLineText(raw: string, maxLen: number): string {
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  const codePoints = Array.from(cleaned);
  if (codePoints.length <= maxLen) return cleaned;
  return codePoints.slice(0, maxLen).join('');
}

/**
 * Computes `sha256=<hex>` HMAC-SHA256 signature over `${timestampSec}.${rawBody}`.
 */
export function signInboundMailWebhookPayload(
  secret: string,
  timestampSec: number | string,
  rawBody: string,
): string {
  const digest = crypto
    .createHmac('sha256', secret)
    .update(`${String(timestampSec)}.${rawBody}`, 'utf8')
    .digest('hex');
  return `sha256=${digest}`;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    octets.push(num);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isBlockedIpv4Octets(
  a: number,
  b: number,
  c: number,
  _d: number,
  options?: { allowLoopback?: boolean },
): boolean {
  // 0.0.0.0/8 ("this network" / unspecified)
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918 private)
  if (a === 10) return true;
  // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return !options?.allowLoopback;
  // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918 private)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 0) return true;
  // 192.0.2.0/24 (RFC 5737 TEST-NET-1)
  if (a === 192 && b === 0 && c === 2) return true;
  // 192.168.0.0/16 (RFC 1918 private)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 198.51.100.0/24 (RFC 5737 TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) return true;
  // 203.0.113.0/24 (RFC 5737 TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true;
  // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved & broadcast)
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  const withoutZone = raw.split('%')[0]?.trim().toLowerCase() ?? '';
  if (!withoutZone) return null;

  // Reject multiple `::`
  const doubleColonParts = withoutZone.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const groups: number[] = [];
    for (let idx = 0; idx < tokens.length; idx += 1) {
      const token = tokens[idx]!;
      if (allowIpv4Tail && idx === tokens.length - 1 && token.includes('.')) {
        const octets = parseIpv4Octets(token);
        if (!octets) return null;
        groups.push((octets[0] << 8) | octets[1]);
        groups.push((octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        groups.push(Number.parseInt(token, 16));
      }
    }
    return groups;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSide(doubleColonParts[0]!, true);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(doubleColonParts[0]!, false);
  const right = parseSide(doubleColonParts[1]!, true);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isIpv6LoopbackGroups(g: number[]): boolean {
  return (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0 &&
    g[6] === 0 &&
    g[7] === 1
  );
}

function isBlockedIpv6Groups(
  g: number[],
  options?: { allowLoopback?: boolean },
): boolean {
  // Unspecified `::`
  if (g.every((v) => v === 0)) return true;

  // Loopback `::1`
  if (isIpv6LoopbackGroups(g)) {
    return !options?.allowLoopback;
  }

  // IPv4-mapped `::ffff:0:0/96` (covers both `::ffff:10.0.0.1` and hex `::ffff:a00:1`)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0xffff
  ) {
    const a = (g[6]! >> 8) & 0xff;
    const b = g[6]! & 0xff;
    const c = (g[7]! >> 8) & 0xff;
    const d = g[7]! & 0xff;
    return isBlockedIpv4Octets(a, b, c, d, options);
  }

  // Deprecated IPv4-compatible `::/96` & IPv4-translated `::ffff:0:0:0/96`
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return true;
  }
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    const a = (g[6]! >> 8) & 0xff;
    const b = g[6]! & 0xff;
    const c = (g[7]! >> 8) & 0xff;
    const d = g[7]! & 0xff;
    return isBlockedIpv4Octets(a, b, c, d, options);
  }

  // NAT64 well-known prefix `64:ff9b::/96` and local-use `64:ff9b:1::/48`
  if (g[0] === 0x0064 && g[1] === 0xff9b) {
    if (g[2] === 0x0001) return true;
    if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      const a = (g[6]! >> 8) & 0xff;
      const b = g[6]! & 0xff;
      const c = (g[7]! >> 8) & 0xff;
      const d = g[7]! & 0xff;
      return isBlockedIpv4Octets(a, b, c, d, options);
    }
  }

  // Teredo `2001:0000::/32` & RFC 3849 Documentation `2001:0db8::/32`
  if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) {
    return true;
  }

  // 6to4 `2002::/16` (embeds IPv4 in g[1..2])
  if (g[0] === 0x2002) {
    const a = (g[1]! >> 8) & 0xff;
    const b = g[1]! & 0xff;
    const c = (g[2]! >> 8) & 0xff;
    const d = g[2]! & 0xff;
    if (isBlockedIpv4Octets(a, b, c, d, options)) return true;
  }

  // Unique Local Addresses `fc00::/7` (fc00:: - fdff::)
  if ((g[0]! & 0xfe00) === 0xfc00) return true;

  // Link-Local `fe80::/10` (fe80:: - febf::) and deprecated Site-Local `fec0::/10`
  if ((g[0]! & 0xffc0) === 0xfe80 || (g[0]! & 0xffc0) === 0xfec0) return true;

  // Multicast `ff00::/8`
  if ((g[0]! & 0xff00) === 0xff00) return true;

  // Discard-only `100::/64`
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

  return false;
}

function stripIpv6Brackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
}

export function isLoopbackHostOrIp(hostname: string): boolean {
  const bare = stripIpv6Brackets(hostname.trim().toLowerCase()).replace(/\.+$/, '');
  if (bare === 'localhost' || bare.endsWith('.localhost')) {
    return true;
  }
  const v4 = parseIpv4Octets(bare);
  if (v4) {
    return v4[0] === 127;
  }
  const v6 = parseIpv6Groups(bare);
  if (v6) {
    if (isIpv6LoopbackGroups(v6)) return true;
    if (
      v6[0] === 0 &&
      v6[1] === 0 &&
      v6[2] === 0 &&
      v6[3] === 0 &&
      v6[4] === 0 &&
      v6[5] === 0xffff
    ) {
      return ((v6[6]! >> 8) & 0xff) === 127;
    }
  }
  return false;
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback, link-local,
 * CGNAT, multicast, documentation/test-net, Teredo, or reserved range that MUST be blocked against SSRF.
 * Fails closed (`true`) if the string cannot be parsed as a valid IP.
 */
export function isBlockedIpAddress(
  rawIp: string,
  options?: { allowLoopback?: boolean },
): boolean {
  const bare = stripIpv6Brackets(rawIp.trim().toLowerCase());
  const ipVersion = net.isIP(bare.split('%')[0] ?? bare);
  if (ipVersion === 4) {
    const octets = parseIpv4Octets(bare);
    if (!octets) return true;
    return isBlockedIpv4Octets(octets[0], octets[1], octets[2], octets[3], options);
  }
  if (ipVersion === 6) {
    const groups = parseIpv6Groups(bare);
    if (!groups) return true;
    return isBlockedIpv6Groups(groups, options);
  }
  // Fail-closed on unparseable address
  return true;
}

export function normalizeAllowedHostsList(rawList: string[] | undefined): string[] {
  if (!rawList || rawList.length === 0) return [];
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const item of rawList) {
    const host = item.trim().toLowerCase().replace(/\.+$/, '');
    if (!host) continue;
    if (!ALLOWED_HOST_PATTERN.test(host)) {
      throw new InboundWebhookConfigError(
        'invalid_allowed_host',
        'Fail-closed startup abort: BFF_BOT_INBOUND_WEBHOOK_ALLOWED_HOSTS contains an invalid hostname entry.',
      );
    }
    if (!seen.has(host)) {
      seen.add(host);
      normalized.push(host);
    }
  }
  return normalized;
}

export function isHostInAllowlist(hostname: string, allowedHosts: string[]): boolean {
  if (allowedHosts.length === 0) return true;
  const normalized = stripIpv6Brackets(hostname.trim().toLowerCase()).replace(/\.+$/, '');
  for (const allowed of allowedHosts) {
    if (normalized === allowed || normalized.endsWith(`.${allowed}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Validates a webhook destination URL strictly without EVER echoing the URL path,
 * query parameters, credentials, or secrets in thrown errors.
 */
export function validateWebhookTargetUrl(
  rawUrl: string,
  options: {
    mailboxLabel: string;
    allowedHosts?: string[];
    allowUnsafeLoopbackForTest?: boolean;
  },
): { url: string; targetHost: string } {
  const safeMailbox = sanitizeMailboxForLog(options.mailboxLabel);
  const fail = (reason: string): never => {
    throw new InboundWebhookConfigError(
      reason,
      `Fail-closed webhook config error for mailbox "${safeMailbox}" (reason: ${reason}).`,
    );
  };

  if (typeof rawUrl !== 'string') {
    fail('url_not_string');
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    fail('url_malformed');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    fail('url_malformed');
  }

  if (parsed!.username !== '' || parsed!.password !== '') {
    fail('userinfo_forbidden');
  }

  const rawHostname = parsed!.hostname;
  if (!rawHostname || rawHostname.includes('%')) {
    fail('invalid_host');
  }

  const bareHost = stripIpv6Brackets(rawHostname.toLowerCase()).replace(/\.+$/, '');
  if (!bareHost) {
    fail('invalid_host');
  }

  const isLoopback = isLoopbackHostOrIp(bareHost);
  const allowLoopback = Boolean(options.allowUnsafeLoopbackForTest) && isLoopback;

  if (parsed!.protocol !== 'https:') {
    if (!(allowLoopback && parsed!.protocol === 'http:')) {
      fail('protocol_must_be_https');
    }
  }

  // Only allow standard HTTPS port 443 (or omitted port) unless explicit test loopback escape hatch is active
  if (parsed!.port !== '' && parsed!.port !== '443') {
    if (!allowLoopback) {
      fail('port_not_allowed');
    }
  }

  // Block localhost / *.localhost unless test loopback escape hatch is active
  if (bareHost === 'localhost' || bareHost.endsWith('.localhost')) {
    if (!allowLoopback) {
      fail('private_or_loopback_host_forbidden');
    }
  }

  // Static IP literal check (blocks 127.0.0.1, 10.x, 100.64.x, 169.254.x, [::1], [::ffff:10.0.0.1], etc.)
  const ipVer = net.isIP(bareHost);
  if (ipVer === 4 || ipVer === 6) {
    if (isBlockedIpAddress(bareHost, { allowLoopback })) {
      fail('private_or_loopback_ip_forbidden');
    }
  } else if (!ALLOWED_HOST_PATTERN.test(bareHost)) {
    fail('invalid_host');
  }

  const allowedHosts = options.allowedHosts ?? [];
  if (allowedHosts.length > 0 && !isHostInAllowlist(bareHost, allowedHosts)) {
    fail('host_not_in_allowlist');
  }

  return {
    url: parsed!.toString(),
    targetHost: bareHost,
  };
}

/**
 * Fail-closed environment parser for V2.23 inbound mail outbound webhook push.
 * - Returns `undefined` when `BFF_BOT_INBOUND_WEBHOOK_MAP_JSON` is unset or whitespace-only (silently disabled).
 * - Throws `InboundWebhookConfigError` on malformed JSON, invalid entry types, invalid URLs,
 *   non-HTTPS schemes, embedded userinfo, private/loopback/CGNAT/reserved IPs, or allowlist violations.
 * - NEVER echoes URL paths, query strings, secrets, or raw JSON in error messages!
 */
export function parseInboundMailWebhookConfigFromEnv(
  env: Record<string, string | undefined>,
): ParsedInboundMailWebhookEnvConfig | undefined {
  const rawMap = env.BFF_BOT_INBOUND_WEBHOOK_MAP_JSON;
  const allowedHostsRaw = env.BFF_BOT_INBOUND_WEBHOOK_ALLOWED_HOSTS?.trim();
  const allowedHosts = allowedHostsRaw
    ? normalizeAllowedHostsList(allowedHostsRaw.split(','))
    : [];
  const timeoutMs = parseClampedIntegerEnv(
    env.BFF_BOT_INBOUND_WEBHOOK_TIMEOUT_MS,
    'BFF_BOT_INBOUND_WEBHOOK_TIMEOUT_MS',
    DEFAULT_INBOUND_WEBHOOK_TIMEOUT_MS,
    MIN_INBOUND_WEBHOOK_TIMEOUT_MS,
    MAX_INBOUND_WEBHOOK_TIMEOUT_MS,
  );
  const maxRetries = parseClampedIntegerEnv(
    env.BFF_BOT_INBOUND_WEBHOOK_MAX_RETRIES,
    'BFF_BOT_INBOUND_WEBHOOK_MAX_RETRIES',
    DEFAULT_INBOUND_WEBHOOK_MAX_RETRIES,
    MIN_INBOUND_WEBHOOK_MAX_RETRIES,
    MAX_INBOUND_WEBHOOK_MAX_RETRIES,
  );

  if (rawMap === undefined || rawMap.trim().length === 0) {
    return undefined;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawMap);
  } catch {
    throw new InboundWebhookConfigError(
      'invalid_json',
      'Fail-closed startup abort: BFF_BOT_INBOUND_WEBHOOK_MAP_JSON is not valid JSON.',
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InboundWebhookConfigError(
      'invalid_map_root',
      'Fail-closed startup abort: BFF_BOT_INBOUND_WEBHOOK_MAP_JSON must be a JSON object mapping mailbox addresses to webhook configs.',
    );
  }

  const targets: Record<string, InboundMailWebhookTargetConfigObject> = {};
  for (const [rawKey, rawVal] of Object.entries(parsed as Record<string, unknown>)) {
    const normalizedMailbox = rawKey.trim().toLowerCase();
    const safeMailbox = sanitizeMailboxForLog(rawKey);
    if (!MAILBOX_BASIC_RE.test(normalizedMailbox)) {
      throw new InboundWebhookConfigError(
        'invalid_mailbox_key',
        `Fail-closed startup abort: invalid mailbox key "${safeMailbox}" in BFF_BOT_INBOUND_WEBHOOK_MAP_JSON.`,
      );
    }
    if (Object.prototype.hasOwnProperty.call(targets, normalizedMailbox)) {
      throw new InboundWebhookConfigError(
        'duplicate_mailbox_key',
        `Fail-closed startup abort: duplicate mailbox key "${safeMailbox}" in BFF_BOT_INBOUND_WEBHOOK_MAP_JSON.`,
      );
    }

    if (typeof rawVal === 'string') {
      const validated = validateWebhookTargetUrl(rawVal, {
        mailboxLabel: normalizedMailbox,
        allowedHosts,
        allowUnsafeLoopbackForTest: false,
      });
      targets[normalizedMailbox] = {
        url: validated.url,
        enabled: true,
      };
      continue;
    }

    if (!rawVal || typeof rawVal !== 'object' || Array.isArray(rawVal)) {
      throw new InboundWebhookConfigError(
        'invalid_target_entry',
        `Fail-closed startup abort: webhook config for mailbox "${safeMailbox}" must be a URL string or config object.`,
      );
    }

    const obj = rawVal as Record<string, unknown>;
    if (obj.enabled !== undefined && typeof obj.enabled !== 'boolean') {
      throw new InboundWebhookConfigError(
        'invalid_enabled_flag',
        `Fail-closed startup abort: "enabled" flag for mailbox "${safeMailbox}" must be a boolean.`,
      );
    }
    const enabled = obj.enabled ?? true;
    if (obj.secret !== undefined && typeof obj.secret !== 'string') {
      throw new InboundWebhookConfigError(
        'invalid_secret_type',
        `Fail-closed startup abort: "secret" for mailbox "${safeMailbox}" must be a string.`,
      );
    }
    if (!enabled) {
      continue;
    }
    if (typeof obj.url !== 'string') {
      throw new InboundWebhookConfigError(
        'missing_url',
        `Fail-closed startup abort: enabled webhook config for mailbox "${safeMailbox}" is missing a valid "url" string.`,
      );
    }
    const validated = validateWebhookTargetUrl(obj.url, {
      mailboxLabel: normalizedMailbox,
      allowedHosts,
      allowUnsafeLoopbackForTest: false,
    });
    const secret =
      typeof obj.secret === 'string' && obj.secret.trim().length > 0 ? obj.secret.trim() : undefined;
    targets[normalizedMailbox] = {
      url: validated.url,
      ...(secret ? { secret } : {}),
      enabled: true,
    };
  }

  return {
    targets,
    allowedHosts,
    timeoutMs,
    maxRetries,
  };
}

/**
 * Builds a Node `net.connect` / `https.request` compatible `lookup` callback pinned strictly
 * to the pre-validated `{ address, family }[]` records (zero second OS DNS resolution).
 * Supports both `{ all: true }` (Node 20/22+ AutoSelectFamily / happy eyeballs) and single-address callbacks.
 */
export function createPinnedLookupFunction(
  pinned: ReadonlyArray<ResolvedPinnedAddress>,
): net.LookupFunction {
  return ((
    _hostname: string,
    optionsOrCb:
      | dnsCore.LookupOptions
      | number
      | ((err: NodeJS.ErrnoException | null, address: string, family: number) => void),
    maybeCb?: (
      err: NodeJS.ErrnoException | null,
      address: string | dnsCore.LookupAddress[],
      family?: number,
    ) => void,
  ) => {
    const cb = typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb;
    if (typeof cb !== 'function') return;

    const opts: dnsCore.LookupOptions =
      typeof optionsOrCb === 'object' && optionsOrCb !== null
        ? optionsOrCb
        : typeof optionsOrCb === 'number'
          ? { family: optionsOrCb }
          : {};

    const requestedFamily = opts.family === 4 || opts.family === 6 ? opts.family : 0;
    const matched =
      requestedFamily === 0
        ? pinned
        : pinned.filter((entry) => entry.family === requestedFamily);

    process.nextTick(() => {
      if (matched.length === 0) {
        const err = Object.assign(
          new Error('No pre-validated pinned IP address available'),
          { code: 'ENOTFOUND' },
        ) as NodeJS.ErrnoException;
        if (opts.all) {
          (cb as unknown as (e: NodeJS.ErrnoException | null, a: dnsCore.LookupAddress[]) => void)(
            err,
            [],
          );
        } else {
          (cb as unknown as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(
            err,
            '',
            0,
          );
        }
        return;
      }

      if (opts.all) {
        const list: dnsCore.LookupAddress[] = matched.map((item) => ({
          address: item.address,
          family: item.family,
        }));
        (cb as unknown as (e: NodeJS.ErrnoException | null, a: dnsCore.LookupAddress[]) => void)(
          null,
          list,
        );
        return;
      }

      const first = matched[0]!;
      (cb as unknown as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(
        null,
        first.address,
        first.family,
      );
    });
  }) as net.LookupFunction;
}

/**
 * Builds Node `https.request` / `http.request` options with pinned IP lookup,
 * explicit `Host` header, TLS `servername` + `rejectUnauthorized: true`, and `agent: false`.
 */
export function buildPinnedRequestOptions(params: {
  target: ValidatedWebhookTarget;
  pinnedAddresses: ReadonlyArray<ResolvedPinnedAddress>;
  headers: Record<string, string>;
  rawBodyBytes: number;
  allowUnsafeLoopbackForTest: boolean;
}): { isHttps: boolean; requestOptions: https.RequestOptions } | null {
  const parsed = new URL(params.target.url);
  const isHttps = parsed.protocol === 'https:';
  const isAllowedTestHttp =
    !isHttps &&
    params.allowUnsafeLoopbackForTest &&
    parsed.protocol === 'http:' &&
    isLoopbackHostOrIp(params.target.targetHost);

  if (!isHttps && !isAllowedTestHttp) {
    return null;
  }

  const defaultPort = isHttps ? '443' : '80';
  const portNum = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return null;
  }
  if (!isAllowedTestHttp && portNum !== 443) {
    return null;
  }

  const hostHeader =
    parsed.port && parsed.port !== defaultPort
      ? `${parsed.hostname}:${parsed.port}`
      : parsed.hostname;

  const isIpLiteral = net.isIP(params.target.targetHost) !== 0;

  const requestOptions: https.RequestOptions = {
    protocol: parsed.protocol,
    hostname: params.target.targetHost,
    port: portNum,
    path: `${parsed.pathname}${parsed.search}`,
    method: 'POST',
    agent: false,
    headers: {
      Host: hostHeader,
      ...params.headers,
      'Content-Length': String(params.rawBodyBytes),
    },
    lookup: createPinnedLookupFunction(params.pinnedAddresses),
    ...(isHttps
      ? {
          rejectUnauthorized: true,
          ...(isIpLiteral ? {} : { servername: params.target.targetHost }),
        }
      : {}),
  };

  return { isHttps, requestOptions };
}

function parseRetryAfterHeaderMs(headerVal: string | null, nowMs: number, maxMs: number): number | null {
  if (!headerVal) return null;
  const trimmed = headerVal.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const sec = Number(trimmed);
    if (Number.isFinite(sec) && sec >= 0) {
      return Math.min(maxMs, sec * 1000);
    }
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.min(maxMs, Math.max(0, dateMs - nowMs));
  }
  return null;
}

function isRedirectError(err: unknown): boolean {
  const inspect = (value: unknown): boolean => {
    if (!value || typeof value !== 'object') return false;
    const obj = value as { name?: unknown; message?: unknown; code?: unknown };
    const msg = typeof obj.message === 'string' ? obj.message.toLowerCase() : '';
    const code = typeof obj.code === 'string' ? obj.code.toLowerCase() : '';
    if (msg.includes('redirect') || code.includes('redirect')) return true;
    return false;
  };
  if (inspect(err)) return true;
  if (err && typeof err === 'object' && 'cause' in err) {
    if (inspect((err as { cause?: unknown }).cause)) return true;
  }
  return false;
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = (err as { name?: unknown }).name;
  return name === 'AbortError' || name === 'TimeoutError';
}

function createAbortError(): Error {
  const err = new Error('Operation aborted');
  err.name = 'AbortError';
  return err;
}

/**
 * Drains a Fetch `Response` body with a strict byte cap AND full `AbortSignal` responsiveness:
 * even if the underlying `ReadableStream.read()` stalls indefinitely before `maxBytes`,
 * aborting `signal` immediately cancels the reader and rejects with `AbortError`.
 */
async function drainResponseBodyBounded(
  res: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<void> {
  if (!res.body) return;
  if (signal?.aborted) {
    await res.body.cancel().catch(() => {});
    throw createAbortError();
  }

  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let onAbort: (() => void) | null = null;

  try {
    reader = res.body.getReader();
    const activeReader = reader;

    const abortPromise = signal
      ? new Promise<never>((_resolve, reject) => {
          onAbort = () => {
            // Reject BEFORE cancelling reader so Promise.race never observes cancel's `{ done: true }` first!
            reject(createAbortError());
            void activeReader.cancel().catch(() => {});
          };
          if (signal.aborted) {
            onAbort();
          } else {
            signal.addEventListener('abort', onAbort, { once: true });
          }
        })
      : null;

    let total = 0;
    while (true) {
      if (signal?.aborted) {
        throw createAbortError();
      }
      const readPromise = activeReader.read();
      const { done, value } = abortPromise
        ? await Promise.race([readPromise, abortPromise])
        : await readPromise;
      if (signal?.aborted) {
        throw createAbortError();
      }
      if (done) break;
      total += value ? value.byteLength : 0;
      if (total >= maxBytes) {
        await activeReader.cancel().catch(() => {});
        break;
      }
    }
    if (signal?.aborted) {
      throw createAbortError();
    }
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw createAbortError();
    }
    // Non-abort stream drain errors after receiving status do not crash caller
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
    if (reader) {
      try {
        reader.releaseLock();
      } catch {
        // Already released
      }
    }
  }
}

type SingleAttemptTransportResult =
  | {
      ok: true;
      httpStatus: number;
      retryAfterHeader: string | null;
    }
  | {
      ok: false;
      httpStatus: number | null;
      errorCode: SafeWebhookErrorCode;
    };

interface QueuedWebhookJob {
  target: ValidatedWebhookTarget;
  payload: InboundMailWebhookPayload;
  rawBody: string;
  auditScope?: IsolationScope;
}

interface SleepHandle {
  timer: ReturnType<typeof setTimeout>;
  cancel: () => void;
}

/**
 * Centralized, non-blocking, fail-closed outbound webhook push engine for TorchLink V2.23.
 *
 * Security invariants:
 * - Zero SQL migrations; per-mailbox configuration via validated environment / options.
 * - Strict anti-SSRF & anti-DNS-rebinding TOCTOU: HTTPS-only, zero userinfo, port 443 only,
 *   pre-send DNS resolution validating ALL A/AAAA records + pinned-IP `node:https` dialer
 *   (`servername: targetHost`, `rejectUnauthorized: true`, `agent: false`, zero second DNS lookup).
 * - Strict anti-redirect & bounded response drain under full-attempt timeout/abort protection.
 * - Zero secret/URL-path leakage: errors and audit events ONLY emit `targetHost` and safe fixed error codes.
 * - Sanitized metadata-only JSON payload: zero `bodyText`, `bodyHtml`, attachment content, or credentials.
 * - Cross-path bounded TTL idempotency deduplication (`10,000` entries / `24h`) by `mailbox::canonicalMessageKey`.
 * - Bounded queue (`200`), bounded concurrency (`<=4`), exponential backoff retries (`429`/`5xx`/network/timeout only),
 *   and clean `close()` cancellation of all timers & in-flight `AbortController`s.
 */
export class InboundMailWebhookDispatcher {
  private readonly targets = new Map<string, ValidatedWebhookTarget>();
  private readonly allowedHosts: string[];
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly maxRetryAfterMs: number;
  private readonly maxQueueSize: number;
  private readonly maxConcurrency: number;
  private readonly dedupMaxEntries: number;
  private readonly dedupTtlMs: number;
  private readonly maxResponseDrainBytes: number;
  private readonly allowUnsafeLoopbackForTest: boolean;
  private readonly store?: BffStore;
  private readonly customFetchImpl?: typeof fetch;
  private readonly dnsLookup: DnsLookupFn;
  private readonly nowMs: () => number;

  private readonly dedupCache = new Map<string, number>();
  private readonly queue: QueuedWebhookJob[] = [];
  private activeWorkers = 0;
  private closed = false;
  private readonly activeControllers = new Set<AbortController>();
  private readonly activeSleeps = new Set<SleepHandle>();
  private readonly idleWaiters = new Set<() => void>();

  constructor(options: InboundMailWebhookDispatcherOptions = {}) {
    this.allowUnsafeLoopbackForTest = Boolean(options.allowUnsafeLoopbackForTest);
    this.allowedHosts = normalizeAllowedHostsList(options.allowedHosts);

    const minTimeout = this.allowUnsafeLoopbackForTest ? 20 : MIN_INBOUND_WEBHOOK_TIMEOUT_MS;
    this.timeoutMs = clampInteger(
      options.timeoutMs ?? DEFAULT_INBOUND_WEBHOOK_TIMEOUT_MS,
      minTimeout,
      MAX_INBOUND_WEBHOOK_TIMEOUT_MS,
    );
    this.maxRetries = clampInteger(
      options.maxRetries ?? DEFAULT_INBOUND_WEBHOOK_MAX_RETRIES,
      MIN_INBOUND_WEBHOOK_MAX_RETRIES,
      MAX_INBOUND_WEBHOOK_MAX_RETRIES,
    );
    this.retryBaseDelayMs = Math.max(
      0,
      Math.trunc(options.retryBaseDelayMs ?? DEFAULT_INBOUND_WEBHOOK_RETRY_BASE_DELAY_MS),
    );
    this.maxRetryAfterMs = Math.max(
      0,
      Math.trunc(options.maxRetryAfterMs ?? DEFAULT_INBOUND_WEBHOOK_MAX_RETRY_AFTER_MS),
    );
    this.maxQueueSize = Math.max(
      1,
      Math.trunc(options.maxQueueSize ?? DEFAULT_INBOUND_WEBHOOK_MAX_QUEUE_SIZE),
    );
    this.maxConcurrency = Math.max(
      1,
      Math.trunc(options.maxConcurrency ?? DEFAULT_INBOUND_WEBHOOK_MAX_CONCURRENCY),
    );
    this.dedupMaxEntries = Math.max(
      1,
      Math.trunc(options.dedupMaxEntries ?? DEFAULT_INBOUND_WEBHOOK_DEDUP_MAX_ENTRIES),
    );
    this.dedupTtlMs = Math.max(
      1_000,
      Math.trunc(options.dedupTtlMs ?? DEFAULT_INBOUND_WEBHOOK_DEDUP_TTL_MS),
    );
    this.maxResponseDrainBytes = Math.max(
      256,
      Math.trunc(options.maxResponseDrainBytes ?? DEFAULT_INBOUND_WEBHOOK_MAX_RESPONSE_DRAIN_BYTES),
    );

    this.store = options.store;
    this.customFetchImpl = options.fetchImpl;
    this.dnsLookup =
      options.dnsLookup ??
      (async (hostname: string) => dns.lookup(hostname, { all: true, verbatim: true }));
    this.nowMs = options.nowMs ?? (() => Date.now());

    if (options.targets) {
      for (const [rawKey, rawVal] of Object.entries(options.targets)) {
        const normalizedMailbox = rawKey.trim().toLowerCase();
        const safeMailbox = sanitizeMailboxForLog(rawKey);
        if (!MAILBOX_BASIC_RE.test(normalizedMailbox)) {
          throw new InboundWebhookConfigError(
            'invalid_mailbox_key',
            `Fail-closed webhook config error: invalid mailbox key "${safeMailbox}".`,
          );
        }
        if (this.targets.has(normalizedMailbox)) {
          throw new InboundWebhookConfigError(
            'duplicate_mailbox_key',
            `Fail-closed webhook config error: duplicate mailbox key "${safeMailbox}".`,
          );
        }
        if (typeof rawVal === 'string') {
          const validated = validateWebhookTargetUrl(rawVal, {
            mailboxLabel: normalizedMailbox,
            allowedHosts: this.allowedHosts,
            allowUnsafeLoopbackForTest: this.allowUnsafeLoopbackForTest,
          });
          this.targets.set(normalizedMailbox, {
            mailbox: normalizedMailbox,
            url: validated.url,
            targetHost: validated.targetHost,
          });
        } else {
          if (rawVal.enabled === false) {
            continue;
          }
          const validated = validateWebhookTargetUrl(rawVal.url, {
            mailboxLabel: normalizedMailbox,
            allowedHosts: this.allowedHosts,
            allowUnsafeLoopbackForTest: this.allowUnsafeLoopbackForTest,
          });
          const secret =
            typeof rawVal.secret === 'string' && rawVal.secret.trim().length > 0
              ? rawVal.secret.trim()
              : undefined;
          this.targets.set(normalizedMailbox, {
            mailbox: normalizedMailbox,
            url: validated.url,
            targetHost: validated.targetHost,
            ...(secret ? { secret } : {}),
          });
        }
      }
    }
  }

  hasMailbox(mailbox: string): boolean {
    if (this.closed || this.targets.size === 0) return false;
    return this.targets.has(mailbox.trim().toLowerCase());
  }

  get configuredMailboxCount(): number {
    return this.targets.size;
  }

  getStats(): {
    configuredMailboxes: number;
    queued: number;
    inFlight: number;
    dedupSize: number;
    closed: boolean;
  } {
    return {
      configuredMailboxes: this.targets.size,
      queued: this.queue.length,
      inFlight: this.activeWorkers,
      dedupSize: this.dedupCache.size,
      closed: this.closed,
    };
  }

  /**
   * Non-blocking fire-and-forget enqueue for a newly received/delivered mail event.
   * NEVER awaits outbound network I/O and NEVER throws on target failures.
   */
  notifyMailReceived(input: NotifyMailReceivedInput): NotifyMailReceivedResult {
    if (this.closed) {
      return { enqueued: false, reason: 'closed' };
    }

    const normalizedMailbox = input.mailbox.trim().toLowerCase();
    const target = this.targets.get(normalizedMailbox);
    if (!target) {
      return { enqueued: false, reason: 'unconfigured_mailbox' };
    }

    const normalizedFrom = input.from.trim().toLowerCase();
    if (normalizedFrom && normalizedFrom === normalizedMailbox) {
      return { enqueued: false, reason: 'self_sender' };
    }

    const rfcRaw =
      typeof input.rfcMessageId === 'string' && input.rfcMessageId.trim().length > 0
        ? input.rfcMessageId.trim()
        : null;
    const normalizedRfc = rfcRaw ? normalizeCanonicalRfcMessageId(rfcRaw) : '';
    const canonicalMessageKey = normalizedRfc || input.messageId.trim();
    const dedupKey = `${normalizedMailbox}::${canonicalMessageKey}`;

    // P2-2: Read-only duplicate check BEFORE queue_full check; never poison dedupCache on queue overflow!
    if (this.isDuplicateInCache(dedupKey)) {
      return { enqueued: false, reason: 'duplicate' };
    }

    const deliveryId = `whd_${crypto.randomBytes(12).toString('hex')}`;
    const idempotencyKey = crypto
      .createHash('sha256')
      .update(`${normalizedMailbox}:${canonicalMessageKey}`, 'utf8')
      .digest('hex');

    const parsedDate = input.receivedAtIso ? new Date(input.receivedAtIso) : new Date(this.nowMs());
    const receivedAtIso = Number.isNaN(parsedDate.getTime())
      ? new Date(this.nowMs()).toISOString()
      : parsedDate.toISOString();

    const safeDisplayName =
      sanitizeSingleLineText(
        input.fromDisplayName?.trim() || normalizedFrom,
        MAX_DISPLAY_NAME_LENGTH,
      ) || normalizedFrom;
    const safeSubject =
      sanitizeSingleLineText(input.subject ?? '', MAX_SUBJECT_LENGTH) || '（无主题）';

    // Strict metadata-only payload: ZERO bodyText, bodyHtml, attachment bytes, or credentials!
    const payload: InboundMailWebhookPayload = {
      event: 'mail.received',
      version: '1',
      deliveryId,
      idempotencyKey,
      mailbox: normalizedMailbox,
      botId: input.botId && input.botId.trim().length > 0 ? input.botId.trim() : null,
      threadId: input.threadId.trim(),
      messageId: input.messageId.trim(),
      rfcMessageId: rfcRaw,
      from: normalizedFrom,
      fromDisplayName: safeDisplayName,
      subject: safeSubject,
      receivedAtIso,
      attachmentCount: Math.max(0, Math.trunc(input.attachmentCount ?? 0)),
      channel: input.channel,
      verificationLevel: input.verificationLevel,
    };

    if (this.queue.length >= this.maxQueueSize) {
      void this.writeSanitizedAudit({
        eventType: 'inbound_webhook.failed',
        payload,
        targetHost: target.targetHost,
        attempts: 0,
        httpStatus: null,
        errorCode: 'queue_full',
        auditScope: input.auditScope,
      });
      return { enqueued: false, reason: 'queue_full' };
    }

    // Only record in dedupCache once confirmed accepted into the queue
    this.recordDedupKey(dedupKey);

    const rawBody = JSON.stringify(payload);
    this.queue.push({
      target,
      payload,
      rawBody,
      auditScope: input.auditScope,
    });

    this.pumpQueue();

    return {
      enqueued: true,
      deliveryId,
      idempotencyKey,
      targetHost: target.targetHost,
    };
  }

  /**
   * Resolves once the queue is empty and all in-flight deliveries have settled.
   * Useful for deterministic testing without arbitrary sleep delays.
   */
  waitForIdle(timeoutMs = 10_000): Promise<void> {
    if (this.queue.length === 0 && this.activeWorkers === 0) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const onIdle = () => {
        clearTimeout(timer);
        this.idleWaiters.delete(onIdle);
        resolve();
      };
      const timer = setTimeout(() => {
        this.idleWaiters.delete(onIdle);
        reject(new Error('InboundMailWebhookDispatcher.waitForIdle timed out'));
      }, timeoutMs);
      timer.unref?.();
      this.idleWaiters.add(onIdle);
    });
  }

  /**
   * Cleanly cancels all pending retry timers, aborts all in-flight HTTP requests (including
   * stalled response body drains), and drains queued jobs so Fastify shutdown / teardown never hangs.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.queue.length = 0;

    for (const handle of this.activeSleeps) {
      handle.cancel();
    }
    this.activeSleeps.clear();

    for (const controller of this.activeControllers) {
      try {
        controller.abort();
      } catch {
        // Ignore already-aborted controllers
      }
    }
    this.activeControllers.clear();
    this.notifyIdleWaitersIfIdle();
  }

  private isDuplicateInCache(dedupKey: string): boolean {
    const now = this.nowMs();
    const existingExpiry = this.dedupCache.get(dedupKey);
    if (existingExpiry === undefined) {
      return false;
    }
    if (existingExpiry > now) {
      return true;
    }
    this.dedupCache.delete(dedupKey);
    return false;
  }

  private recordDedupKey(dedupKey: string): void {
    const now = this.nowMs();
    if (this.dedupCache.size >= this.dedupMaxEntries) {
      for (const [key, expiresAt] of this.dedupCache) {
        if (expiresAt <= now) {
          this.dedupCache.delete(key);
        } else {
          break;
        }
      }
      while (this.dedupCache.size >= this.dedupMaxEntries) {
        const oldestKey = this.dedupCache.keys().next().value;
        if (oldestKey === undefined) break;
        this.dedupCache.delete(oldestKey);
      }
    }
    this.dedupCache.set(dedupKey, now + this.dedupTtlMs);
  }

  private notifyIdleWaitersIfIdle(): void {
    if (this.queue.length === 0 && this.activeWorkers === 0) {
      for (const waiter of this.idleWaiters) {
        waiter();
      }
      this.idleWaiters.clear();
    }
  }

  private pumpQueue(): void {
    while (!this.closed && this.activeWorkers < this.maxConcurrency && this.queue.length > 0) {
      const job = this.queue.shift();
      if (!job) break;
      this.activeWorkers += 1;
      void this.executeJob(job).finally(() => {
        this.activeWorkers -= 1;
        this.pumpQueue();
        this.notifyIdleWaitersIfIdle();
      });
    }
  }

  /**
   * Resolves and validates ALL target IP addresses before dialing.
   * Returns the validated pinned `{ address, family }[]` list, or `null` when blocked by SSRF/allowlist policy.
   */
  private async verifyTargetAddressBeforeSend(
    target: ValidatedWebhookTarget,
  ): Promise<ResolvedPinnedAddress[] | null> {
    const host = target.targetHost;
    const allowLoopback = this.allowUnsafeLoopbackForTest && isLoopbackHostOrIp(host);

    if (this.allowedHosts.length > 0 && !isHostInAllowlist(host, this.allowedHosts)) {
      return null;
    }

    const ipVer = net.isIP(host);
    if (ipVer === 4 || ipVer === 6) {
      if (isBlockedIpAddress(host, { allowLoopback })) {
        return null;
      }
      return [{ address: host, family: ipVer }];
    }

    // DNS Rebinding protection: resolve ALL A/AAAA addresses and validate EVERY record before dialing
    const records = await this.dnsLookup(host);
    if (!Array.isArray(records) || records.length === 0) {
      return null;
    }

    const pinned: ResolvedPinnedAddress[] = [];
    const seen = new Set<string>();
    for (const rec of records) {
      if (!rec || typeof rec.address !== 'string') return null;
      const addr = rec.address.trim();
      const addrVer = net.isIP(addr.split('%')[0] ?? addr);
      if (addrVer !== 4 && addrVer !== 6) return null;
      if (isBlockedIpAddress(addr, { allowLoopback })) {
        return null;
      }
      const key = `${addrVer}:${addr}`;
      if (!seen.has(key)) {
        seen.add(key);
        pinned.push({ address: addr, family: addrVer });
      }
    }

    return pinned.length > 0 ? pinned : null;
  }

  private computeBackoffMs(retryNumber: number): number {
    // retryNumber = 1 -> 1000ms, 2 -> 3000ms, 3 -> 9000ms (with default retryBaseDelayMs = 1000)
    return this.retryBaseDelayMs * Math.pow(3, Math.max(0, retryNumber - 1));
  }

  private sleepCancellable(ms: number): Promise<boolean> {
    if (this.closed) return Promise.resolve(false);
    if (ms <= 0) return Promise.resolve(true);

    return new Promise<boolean>((resolve) => {
      let settled = false;
      const handle: SleepHandle = {
        timer: setTimeout(() => {
          if (settled) return;
          settled = true;
          this.activeSleeps.delete(handle);
          resolve(!this.closed);
        }, ms),
        cancel: () => {
          if (settled) return;
          settled = true;
          clearTimeout(handle.timer);
          this.activeSleeps.delete(handle);
          resolve(false);
        },
      };
      handle.timer.unref?.();
      this.activeSleeps.add(handle);
    });
  }

  /**
   * Default production transport using Node's native `node:https` (or `node:http` strictly in loopback test mode)
   * with pinned validated IP lookup (eliminates DNS Rebinding TOCTOU), strict TLS SNI + cert verification,
   * zero automatic redirect following, and full-lifecycle AbortSignal timeout/shutdown handling across body drain.
   */
  private sendViaPinnedNodeTransport(params: {
    target: ValidatedWebhookTarget;
    pinnedAddresses: ReadonlyArray<ResolvedPinnedAddress>;
    headers: Record<string, string>;
    rawBody: string;
    signal: AbortSignal;
    isTimedOut: () => boolean;
  }): Promise<SingleAttemptTransportResult> {
    const rawBodyBuf = Buffer.from(params.rawBody, 'utf8');
    const built = buildPinnedRequestOptions({
      target: params.target,
      pinnedAddresses: params.pinnedAddresses,
      headers: params.headers,
      rawBodyBytes: rawBodyBuf.byteLength,
      allowUnsafeLoopbackForTest: this.allowUnsafeLoopbackForTest,
    });

    if (!built) {
      return Promise.resolve({ ok: false, httpStatus: null, errorCode: 'ssrf_blocked' });
    }

    if (params.signal.aborted) {
      return Promise.resolve({
        ok: false,
        httpStatus: null,
        errorCode: this.closed ? 'aborted_on_shutdown' : 'timeout',
      });
    }

    return new Promise<SingleAttemptTransportResult>((resolve) => {
      let settled = false;
      let activeRes: http.IncomingMessage | null = null;
      let bodyCapReached = false;
      const maxDrain = this.maxResponseDrainBytes;

      const finish = (result: SingleAttemptTransportResult) => {
        if (settled) return;
        settled = true;
        params.signal.removeEventListener('abort', onAbort);
        resolve(result);
      };

      const req = built.isHttps
        ? https.request(built.requestOptions)
        : http.request(built.requestOptions);

      const onAbort = () => {
        try {
          activeRes?.destroy();
        } catch {
          // Ignore destroy errors
        }
        try {
          req.destroy();
        } catch {
          // Ignore destroy errors
        }
        finish({
          ok: false,
          httpStatus: null,
          errorCode: this.closed ? 'aborted_on_shutdown' : params.isTimedOut() ? 'timeout' : 'aborted_on_shutdown',
        });
      };

      params.signal.addEventListener('abort', onAbort, { once: true });

      req.on('response', (res) => {
        activeRes = res;
        const status = res.statusCode ?? 0;
        const rawRetryAfter = res.headers['retry-after'];
        const retryAfterHeader =
          typeof rawRetryAfter === 'string'
            ? rawRetryAfter
            : Array.isArray(rawRetryAfter)
              ? (rawRetryAfter[0] ?? null)
              : null;

        // 3xx redirects are strictly forbidden & non-retryable
        if (status >= 300 && status < 400) {
          res.destroy();
          req.destroy();
          finish({ ok: false, httpStatus: status, errorCode: 'redirect_blocked' });
          return;
        }

        let drainedBytes = 0;
        res.on('data', (chunk: Buffer | string) => {
          if (settled) return;
          drainedBytes += typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.byteLength;
          if (drainedBytes >= maxDrain) {
            bodyCapReached = true;
            res.destroy();
            finish({ ok: true, httpStatus: status, retryAfterHeader });
          }
        });

        res.on('end', () => {
          finish({ ok: true, httpStatus: status, retryAfterHeader });
        });

        res.on('close', () => {
          if (settled) return;
          if (params.signal.aborted) {
            finish({
              ok: false,
              httpStatus: null,
              errorCode: this.closed ? 'aborted_on_shutdown' : 'timeout',
            });
          } else if (bodyCapReached || res.complete) {
            finish({ ok: true, httpStatus: status, retryAfterHeader });
          } else {
            finish({ ok: false, httpStatus: null, errorCode: 'network_error' });
          }
        });

        res.on('error', () => {
          if (settled) return;
          if (bodyCapReached) {
            finish({ ok: true, httpStatus: status, retryAfterHeader });
            return;
          }
          if (params.signal.aborted) {
            finish({
              ok: false,
              httpStatus: null,
              errorCode: this.closed ? 'aborted_on_shutdown' : 'timeout',
            });
            return;
          }
          finish({ ok: false, httpStatus: null, errorCode: 'network_error' });
        });
      });

      req.on('error', () => {
        if (settled || bodyCapReached) return;
        if (params.signal.aborted) {
          finish({
            ok: false,
            httpStatus: null,
            errorCode: this.closed ? 'aborted_on_shutdown' : 'timeout',
          });
          return;
        }
        // Never surface raw Node/TLS error messages (which may contain URL/host details)
        finish({ ok: false, httpStatus: null, errorCode: 'network_error' });
      });

      req.end(rawBodyBuf);
    });
  }

  private async sendViaCustomFetch(params: {
    fetchImpl: typeof fetch;
    target: ValidatedWebhookTarget;
    headers: Record<string, string>;
    rawBody: string;
    signal: AbortSignal;
    isTimedOut: () => boolean;
  }): Promise<SingleAttemptTransportResult> {
    let res: Response;
    try {
      res = await params.fetchImpl(params.target.url, {
        method: 'POST',
        headers: params.headers,
        body: params.rawBody,
        redirect: 'error',
        signal: params.signal,
      });
    } catch (err) {
      if (this.closed) {
        return { ok: false, httpStatus: null, errorCode: 'aborted_on_shutdown' };
      }
      if (isRedirectError(err)) {
        return { ok: false, httpStatus: null, errorCode: 'redirect_blocked' };
      }
      return {
        ok: false,
        httpStatus: null,
        errorCode: params.isTimedOut() || isAbortError(err) ? 'timeout' : 'network_error',
      };
    }

    const status = res.status;
    const retryAfterHeader = res.headers.get('retry-after');

    if (status >= 300 && status < 400) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, httpStatus: status, errorCode: 'redirect_blocked' };
    }

    try {
      await drainResponseBodyBounded(res, this.maxResponseDrainBytes, params.signal);
    } catch {
      return {
        ok: false,
        httpStatus: null,
        errorCode: this.closed ? 'aborted_on_shutdown' : 'timeout',
      };
    }

    return { ok: true, httpStatus: status, retryAfterHeader };
  }

  private async executeJob(job: QueuedWebhookJob): Promise<void> {
    const maxAttempts = 1 + this.maxRetries;
    let attempts = 0;
    let lastHttpStatus: number | null = null;
    let lastErrorCode: SafeWebhookErrorCode = 'network_error';

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      if (this.closed) {
        lastErrorCode = 'aborted_on_shutdown';
        break;
      }
      attempts = attempt;

      // 1. Pre-send anti-SSRF & anti-DNS-rebinding verification returning pinned validated IPs
      let pinnedAddresses: ResolvedPinnedAddress[] | null;
      try {
        pinnedAddresses = await this.verifyTargetAddressBeforeSend(job.target);
      } catch {
        // Transient DNS resolution failure -> retryable network_error
        lastHttpStatus = null;
        lastErrorCode = 'network_error';
        if (attempt < maxAttempts) {
          const ok = await this.sleepCancellable(this.computeBackoffMs(attempt));
          if (!ok) {
            lastErrorCode = 'aborted_on_shutdown';
            break;
          }
          continue;
        }
        break;
      }

      if (!pinnedAddresses || pinnedAddresses.length === 0) {
        lastHttpStatus = null;
        lastErrorCode = 'ssrf_blocked';
        // Security policy violation: NEVER retry
        break;
      }

      if (this.closed) {
        lastErrorCode = 'aborted_on_shutdown';
        break;
      }

      // 2. Build headers (fresh timestamp + HMAC signature when secret configured)
      const headers: Record<string, string> = {
        'Content-Type': 'application/json; charset=utf-8',
        'User-Agent': 'TorchLink-BFF-Webhook/1.0',
        'X-TorchLink-Event': 'mail.received',
        'X-TorchLink-Delivery-Id': job.payload.deliveryId,
        'X-TorchLink-Idempotency-Key': job.payload.idempotencyKey,
      };
      if (job.target.secret) {
        const tsSec = Math.floor(this.nowMs() / 1000);
        headers['X-TorchLink-Timestamp'] = String(tsSec);
        headers['X-TorchLink-Signature'] = signInboundMailWebhookPayload(
          job.target.secret,
          tsSec,
          job.rawBody,
        );
      }

      // 3. Dispatch HTTP POST under FULL-LIFECYCLE timeout + activeControllers protection
      //    (covers connect + write + headers + bounded response body drain!)
      const controller = new AbortController();
      this.activeControllers.add(controller);
      let timedOut = false;
      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, this.timeoutMs);
      timeoutTimer.unref?.();

      let transportRes: SingleAttemptTransportResult;
      try {
        transportRes = this.customFetchImpl
          ? await this.sendViaCustomFetch({
              fetchImpl: this.customFetchImpl,
              target: job.target,
              headers,
              rawBody: job.rawBody,
              signal: controller.signal,
              isTimedOut: () => timedOut,
            })
          : await this.sendViaPinnedNodeTransport({
              target: job.target,
              pinnedAddresses,
              headers,
              rawBody: job.rawBody,
              signal: controller.signal,
              isTimedOut: () => timedOut,
            });
      } finally {
        clearTimeout(timeoutTimer);
        this.activeControllers.delete(controller);
      }

      if (!transportRes.ok) {
        lastHttpStatus = transportRes.httpStatus;
        lastErrorCode = transportRes.errorCode;
        if (
          transportRes.errorCode === 'aborted_on_shutdown' ||
          transportRes.errorCode === 'redirect_blocked' ||
          transportRes.errorCode === 'ssrf_blocked'
        ) {
          break;
        }
        if (attempt < maxAttempts) {
          const ok = await this.sleepCancellable(this.computeBackoffMs(attempt));
          if (!ok) {
            lastErrorCode = 'aborted_on_shutdown';
            break;
          }
          continue;
        }
        break;
      }

      const status = transportRes.httpStatus;
      const retryAfterHeader = transportRes.retryAfterHeader;
      lastHttpStatus = status;

      // 2xx -> success!
      if (status >= 200 && status < 300) {
        await this.writeSanitizedAudit({
          eventType: 'inbound_webhook.dispatched',
          payload: job.payload,
          targetHost: job.target.targetHost,
          attempts,
          httpStatus: status,
          auditScope: job.auditScope,
        });
        return;
      }

      // 429 Too Many Requests -> retryable with bounded Retry-After or exponential backoff
      if (status === 429) {
        lastErrorCode = 'http_429';
        if (attempt < maxAttempts) {
          const retryAfterMs = parseRetryAfterHeaderMs(
            retryAfterHeader,
            this.nowMs(),
            this.maxRetryAfterMs,
          );
          const delayMs = retryAfterMs !== null ? retryAfterMs : this.computeBackoffMs(attempt);
          const ok = await this.sleepCancellable(delayMs);
          if (!ok) {
            lastErrorCode = 'aborted_on_shutdown';
            break;
          }
          continue;
        }
        break;
      }

      // Other 4xx -> non-retryable client error, stop immediately!
      if (status >= 400 && status < 500) {
        lastErrorCode = 'http_4xx';
        break;
      }

      // 5xx -> retryable with exponential backoff
      lastErrorCode = 'http_5xx';
      if (attempt < maxAttempts) {
        const ok = await this.sleepCancellable(this.computeBackoffMs(attempt));
        if (!ok) {
          lastErrorCode = 'aborted_on_shutdown';
          break;
        }
        continue;
      }
      break;
    }

    await this.writeSanitizedAudit({
      eventType: 'inbound_webhook.failed',
      payload: job.payload,
      targetHost: job.target.targetHost,
      attempts,
      httpStatus: lastHttpStatus,
      errorCode: lastErrorCode,
      auditScope: job.auditScope,
    });
  }

  private async writeSanitizedAudit(params: {
    eventType: 'inbound_webhook.dispatched' | 'inbound_webhook.failed';
    payload: InboundMailWebhookPayload;
    targetHost: string;
    attempts: number;
    httpStatus: number | null;
    errorCode?: SafeWebhookErrorCode;
    auditScope?: IsolationScope;
  }): Promise<void> {
    if (this.closed || !this.store || !params.auditScope) return;
    try {
      // Strictly sanitized audit payload: ONLY targetHost + metadata + safe enum errorCode.
      // NEVER write full URL, path, query string, secret, or email body!
      await this.store.appendAuditEvent({
        scope: params.auditScope,
        actorPrincipalId: 'system:inbound_webhook_dispatcher',
        eventType: params.eventType,
        resourceType: 'mail_thread',
        resourceId: params.payload.threadId,
        payload: {
          mailbox: params.payload.mailbox,
          botId: params.payload.botId,
          threadId: params.payload.threadId,
          messageId: params.payload.messageId,
          deliveryId: params.payload.deliveryId,
          targetHost: params.targetHost,
          attempts: params.attempts,
          httpStatus: params.httpStatus,
          channel: params.payload.channel,
          ...(params.errorCode ? { errorCode: params.errorCode } : {}),
        },
      });
    } catch {
      // Audit logging failure must never crash background webhook dispatch
    }
  }
}
