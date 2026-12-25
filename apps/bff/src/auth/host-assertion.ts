import crypto from 'node:crypto';
import fs from 'node:fs';
import { z } from 'zod';
import type { PrimaryPrincipalRole, PrincipalRecord } from '../store/types';

export const HOST_ASSERTION_HEADER = 'x-torchlink-host-assertion';
export const HOST_ASSERTION_MAX_TTL_SECONDS = 60;
export const HOST_ASSERTION_CLOCK_SKEW_SECONDS = 5;

export const ALLOWED_HOST_ASSERTION_ROLES = ['manager', 'operator', 'ops_admin'] as const;
export type HostAssertionRole = (typeof ALLOWED_HOST_ASSERTION_ROLES)[number];

const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const HostAssertionHeaderSchema = z.object({
  alg: z.enum(['HS256', 'EdDSA']),
  typ: z.string().optional(),
  kid: z
    .string()
    .refine((v) => v.trim().length > 0 && v === v.trim(), {
      message: 'JWT header kid 必须为不含首尾空白的非空字符串',
    })
    .optional(),
});

const HostAssertionClaimsSchema = z.object({
  sub: z.string().trim().min(1),
  tenantId: z.string().trim().min(1),
  legalEntityId: z.string().trim().min(1),
  projectId: z.string().trim().min(1),
  roles: z.array(z.enum(ALLOWED_HOST_ASSERTION_ROLES)).min(1),
  iat: z.number().int().finite(),
  exp: z.number().int().finite(),
  jti: z.string().trim().min(1),
  iss: z.string().trim().min(1).optional(),
  aud: z.union([z.string().trim().min(1), z.array(z.string().trim().min(1)).min(1)]).optional(),
  name: z.string().trim().min(1).optional(),
  displayName: z.string().trim().min(1).optional(),
  userName: z.string().trim().min(1).optional(),
  title: z.string().trim().min(1).optional(),
  orgName: z.string().trim().min(1).optional(),
  mailboxId: z.string().trim().min(1).optional(),
  mailboxAddress: z.string().optional(),
  mailbox: z.string().optional(),
  email: z.string().optional(),
  userEmail: z.string().optional(),
  corpEmail: z.string().optional(),
});

export type HostAssertionClaims = z.infer<typeof HostAssertionClaimsSchema>;

export interface HostAssertionVerificationConfig {
  /** HS256 shared secret (from BFF_HOST_ASSERTION_SECRET or BFF_HOST_ASSERTION_HS256_SECRET) */
  hostAssertionSecret?: string;
  /** Legacy single Ed25519 PEM public key (from BFF_HOST_ASSERTION_PUBLIC_KEY_PEM / BFF_HOST_ASSERTION_PUBLIC_KEY_PATH) */
  hostAssertionPublicKeyPem?: string;
  /** V2.10: Multi-kid Ed25519 PEM public key map (from BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON) */
  hostAssertionPublicKeysByKid?: Record<string, string>;
  /** V2.10: Explicitly disallow falling back to default single Ed25519 key when JWT header omits kid */
  hostAssertionDisableKidlessFallback?: boolean;
  /** Optional strict allowlist for JWT `iss` claim */
  hostAssertionAllowedIssuers?: string[];
  /** Optional strict allowlist for JWT `aud` claim */
  hostAssertionAllowedAudiences?: string[];
}

export type HostAssertionVerifyResult =
  | { ok: true; claims: HostAssertionClaims; kid?: string }
  | {
      ok: false;
      status: 401 | 503;
      code: '401_UNAUTHENTICATED' | 'HTTP_ERROR';
      reason:
        | 'not_configured'
        | 'malformed_jwt'
        | 'unsupported_alg'
        | 'missing_kid'
        | 'unknown_kid'
        | 'invalid_signature'
        | 'invalid_claims'
        | 'ttl_exceeded'
        | 'outside_time_window'
        | 'jti_replayed';
      message: string;
    };

/**
 * Validates that a PEM string is a genuine Ed25519 PUBLIC key (fail-closed).
 * Rejects empty input, malformed PEM, non-Ed25519 keys (RSA/EC), and private key PEMs
 * (Node's crypto.createPublicKey would otherwise derive a public key from a private key).
 */
export function validateEd25519PublicKeyPem(rawPem: string, sourceLabel: string): string {
  const normalized = rawPem.replace(/\\n/g, '\n').replace(/\r\n/g, '\n').trim();
  if (!normalized) {
    throw new Error(`Fail-closed startup abort: ${sourceLabel} Ed25519 公钥 PEM 为空`);
  }
  if (/-----BEGIN [^-]*PRIVATE KEY-----/i.test(normalized)) {
    throw new Error(
      `Fail-closed startup abort: ${sourceLabel} 检测到私钥 PEM，宿主断言验签仅允许配置 Ed25519 公钥`,
    );
  }
  let keyObj: crypto.KeyObject;
  try {
    keyObj = crypto.createPublicKey(normalized);
  } catch (err) {
    throw new Error(
      `Fail-closed startup abort: ${sourceLabel} 不是合法的公钥 PEM（${
        err instanceof Error ? err.message : 'invalid PEM'
      }）`,
    );
  }
  if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Fail-closed startup abort: ${sourceLabel} 必须为 Ed25519 公钥（当前检测类型：${
        keyObj.asymmetricKeyType ?? keyObj.type
      }）`,
    );
  }
  return normalized;
}

/**
 * Parses and strictly validates `BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON`.
 * Each map value may be either an inline Ed25519 public key PEM string or an absolute/readable file path.
 * Fails closed (throws Error) on malformed JSON, non-object payload, invalid kid, missing file, or non-Ed25519 PEM.
 */
export function parseHostAssertionPublicKeysJson(
  rawJson: string,
  options?: { readFileSync?: (filePath: string, encoding: 'utf8') => string },
): Record<string, string> {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    return {};
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON 不是合法 JSON（${
        err instanceof Error ? err.message : 'parse error'
      }）`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(
      'Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON 必须为非空 JSON 对象（kid -> PEM 或文件路径）',
    );
  }

  const readFile = options?.readFileSync ?? ((p: string, enc: 'utf8') => fs.readFileSync(p, enc));
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  const entries = Object.entries(parsed as Record<string, unknown>);

  for (const [rawKid, rawValue] of entries) {
    const kid = rawKid.trim();
    if (!kid || kid !== rawKid || FORBIDDEN_OBJECT_KEYS.has(kid)) {
      throw new Error(
        `Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON 包含非法 kid「${rawKid}」`,
      );
    }
    if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
      throw new Error(
        `Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON[${kid}] 必须为非空公钥 PEM 或文件路径`,
      );
    }

    const val = rawValue.trim();
    let pemContent: string;
    if (val.includes('-----BEGIN')) {
      pemContent = val;
    } else {
      try {
        pemContent = readFile(val, 'utf8');
      } catch (err) {
        throw new Error(
          `Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON[${kid}] 公钥文件读取失败（${val}：${
            err instanceof Error ? err.message : 'ENOENT'
          }）`,
        );
      }
    }

    result[kid] = validateEd25519PublicKeyPem(
      pemContent,
      `BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON[${kid}]`,
    );
  }

  return result;
}

/**
 * Validates programmatic `hostAssertionPublicKeyPem` / `hostAssertionPublicKeysByKid` config fail-closed.
 */
export function validateHostAssertionKeyConfig(config: HostAssertionVerificationConfig): {
  hostAssertionPublicKeyPem?: string;
  hostAssertionPublicKeysByKid?: Record<string, string>;
} {
  let validatedSingle: string | undefined;
  if (config.hostAssertionPublicKeyPem && config.hostAssertionPublicKeyPem.trim().length > 0) {
    validatedSingle = validateEd25519PublicKeyPem(
      config.hostAssertionPublicKeyPem,
      'hostAssertionPublicKeyPem',
    );
  }

  let validatedByKid: Record<string, string> | undefined;
  if (config.hostAssertionPublicKeysByKid) {
    const entries = Object.entries(config.hostAssertionPublicKeysByKid);
    if (entries.length > 0) {
      const cleanMap: Record<string, string> = Object.create(null) as Record<string, string>;
      for (const [rawKid, rawPem] of entries) {
        const kid = rawKid.trim();
        if (!kid || kid !== rawKid || FORBIDDEN_OBJECT_KEYS.has(kid)) {
          throw new Error(
            `Fail-closed startup abort: hostAssertionPublicKeysByKid 包含非法 kid「${rawKid}」`,
          );
        }
        if (typeof rawPem !== 'string' || rawPem.trim().length === 0) {
          throw new Error(
            `Fail-closed startup abort: hostAssertionPublicKeysByKid[${kid}] 公钥不能为空`,
          );
        }
        cleanMap[kid] = validateEd25519PublicKeyPem(
          rawPem,
          `hostAssertionPublicKeysByKid[${kid}]`,
        );
      }
      validatedByKid = cleanMap;
    }
  }

  return {
    hostAssertionPublicKeyPem: validatedSingle,
    hostAssertionPublicKeysByKid: validatedByKid,
  };
}

function parseCsvAllowlist(raw?: string): string[] | undefined {
  if (!raw) return undefined;
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return items.length > 0 ? items : undefined;
}

/**
 * Loads and strictly validates Host Assertion verification configuration from environment variables.
 * 100% backward compatible with BFF_HOST_ASSERTION_SECRET / BFF_HOST_ASSERTION_HS256_SECRET,
 * BFF_HOST_ASSERTION_PUBLIC_KEY_PEM / BFF_HOST_ASSERTION_PUBLIC_KEY_PATH,
 * and adds V2.10 multi-kid BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON (fail-closed on any invalid entry).
 */
export function loadHostAssertionVerificationConfigFromEnv(
  env: NodeJS.ProcessEnv,
  options?: { readFileSync?: (filePath: string, encoding: 'utf8') => string },
): HostAssertionVerificationConfig {
  const readFile = options?.readFileSync ?? ((p: string, enc: 'utf8') => fs.readFileSync(p, enc));

  const hostAssertionSecret =
    env.BFF_HOST_ASSERTION_SECRET?.trim() ||
    env.BFF_HOST_ASSERTION_HS256_SECRET?.trim() ||
    undefined;

  let hostAssertionPublicKeyPem: string | undefined;
  const inlinePem = env.BFF_HOST_ASSERTION_PUBLIC_KEY_PEM?.trim();
  const singlePath = env.BFF_HOST_ASSERTION_PUBLIC_KEY_PATH?.trim();
  if (inlinePem) {
    hostAssertionPublicKeyPem = validateEd25519PublicKeyPem(
      inlinePem,
      'BFF_HOST_ASSERTION_PUBLIC_KEY_PEM',
    );
  } else if (singlePath) {
    let filePem: string;
    try {
      filePem = readFile(singlePath, 'utf8');
    } catch (err) {
      throw new Error(
        `Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEY_PATH 读取失败（${singlePath}：${
          err instanceof Error ? err.message : 'ENOENT'
        }）`,
      );
    }
    hostAssertionPublicKeyPem = validateEd25519PublicKeyPem(
      filePem,
      `BFF_HOST_ASSERTION_PUBLIC_KEY_PATH(${singlePath})`,
    );
  }

  let hostAssertionPublicKeysByKid: Record<string, string> | undefined;
  const rawKeysJson = env.BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON;
  if (rawKeysJson !== undefined && rawKeysJson.trim().length > 0) {
    const parsedMap = parseHostAssertionPublicKeysJson(rawKeysJson, options);
    if (Object.keys(parsedMap).length === 0) {
      throw new Error(
        'Fail-closed startup abort: BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON 已配置但未包含任何 kid 公钥条目',
      );
    }
    hostAssertionPublicKeysByKid = parsedMap;
  }

  return {
    hostAssertionSecret,
    hostAssertionPublicKeyPem,
    hostAssertionPublicKeysByKid,
    hostAssertionDisableKidlessFallback:
      env.BFF_HOST_ASSERTION_DISABLE_KIDLESS_FALLBACK?.trim().toLowerCase() === 'true',
    hostAssertionAllowedIssuers: parseCsvAllowlist(env.BFF_HOST_ASSERTION_ALLOWED_ISSUERS),
    hostAssertionAllowedAudiences: parseCsvAllowlist(env.BFF_HOST_ASSERTION_ALLOWED_AUDIENCES),
  };
}

/**
 * Single-use JTI anti-replay cache with automatic expired-entry cleanup.
 */
export class HostAssertionReplayCache {
  private readonly entries = new Map<string, number>();

  private prune(nowMs: number): void {
    for (const [jti, expiresAtMs] of this.entries.entries()) {
      if (expiresAtMs <= nowMs) {
        this.entries.delete(jti);
      }
    }
  }

  /**
   * Records `jti` if not yet seen; returns false on replay.
   */
  consume(jti: string, expiresAtMs: number, nowMs = Date.now()): boolean {
    this.prune(nowMs);
    if (this.entries.has(jti)) {
      return false;
    }
    this.entries.set(jti, expiresAtMs);
    return true;
  }

  get size(): number {
    return this.entries.size;
  }
}

function base64UrlDecodeToBuffer(segment: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return null;
  try {
    return Buffer.from(segment, 'base64url');
  } catch {
    return null;
  }
}

function base64UrlDecodeJson(segment: string): unknown | null {
  const buf = base64UrlDecodeToBuffer(segment);
  if (!buf) return null;
  try {
    return JSON.parse(buf.toString('utf8')) as unknown;
  } catch {
    return null;
  }
}

/**
 * Utility for signing short-lived Host SSO Assertion JWTs (HS256 or Ed25519/EdDSA).
 * Used by server-side proxy integrations and automated security tests.
 */
export function signHostAssertionJwt(
  claims: Record<string, unknown>,
  options:
    | { alg: 'HS256'; secret: string; kid?: string }
    | { alg: 'EdDSA'; privateKeyPem: string; kid?: string },
): string {
  const headerObj: Record<string, string> = { alg: options.alg, typ: 'JWT' };
  if (options.kid && options.kid.trim().length > 0) {
    headerObj.kid = options.kid.trim();
  }
  const headerB64 = Buffer.from(JSON.stringify(headerObj), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;

  let sigBuf: Buffer;
  if (options.alg === 'HS256') {
    sigBuf = crypto.createHmac('sha256', options.secret).update(signingInput, 'utf8').digest();
  } else {
    sigBuf = crypto.sign(null, Buffer.from(signingInput, 'utf8'), options.privateKeyPem);
  }
  return `${signingInput}.${sigBuf.toString('base64url')}`;
}

/**
 * Verifies a server-to-server signed `X-TorchLink-Host-Assertion` JWT.
 * Security invariants:
 * - Fail-closed (503) if no HS256 secret or Ed25519 public key (single or multi-kid) is configured
 * - Strict algorithm allowlist: HS256 | EdDSA only (rejects alg=none or arbitrary algorithms)
 * - Strict fail-closed `kid` routing when multi-kid map (`hostAssertionPublicKeysByKid`) is configured:
 *   - Present `kid` MUST match an exact entry in `hostAssertionPublicKeysByKid` with ZERO cross-key fallback
 *   - Missing `kid` falls back to legacy single `hostAssertionPublicKeyPem` ONLY when configured and not disabled
 * - Cryptographic signature verified via node:crypto BEFORE trusting any claims
 * - Hard TTL ceiling: exp - iat <= 60s
 * - Time window: now in [iat - 5, exp + 5]
 * - Optional strict `iss` / `aud` allowlist enforcement
 * - Single-use jti replay protection (second use immediately returns 401)
 */
export function verifyHostAssertionJwt(
  rawToken: string,
  config: HostAssertionVerificationConfig,
  replayCache: HostAssertionReplayCache,
  nowMs = Date.now(),
): HostAssertionVerifyResult {
  const secret = config.hostAssertionSecret?.trim() || '';
  const publicKeyPem = config.hostAssertionPublicKeyPem?.trim() || '';
  const publicKeysByKid = config.hostAssertionPublicKeysByKid;
  const hasMultiKidMap = Boolean(
    publicKeysByKid && Object.keys(publicKeysByKid).length > 0,
  );

  if (!secret && !publicKeyPem && !hasMultiKidMap) {
    return {
      ok: false,
      status: 503,
      code: 'HTTP_ERROR',
      reason: 'not_configured',
      message: '宿主 SSO 断言验签密钥未配置（fail-closed 已拒绝断言请求）',
    };
  }

  const trimmed = rawToken.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'malformed_jwt',
      message: '宿主 SSO 断言 JWT 格式无效',
    };
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const headerRaw = base64UrlDecodeJson(headerB64);
  const headerParsed = HostAssertionHeaderSchema.safeParse(headerRaw);
  if (!headerParsed.success) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'unsupported_alg',
      message: '宿主 SSO 断言签名头无效或签名算法不受支持（仅允许 HS256 或 EdDSA）',
    };
  }

  const sigBuf = base64UrlDecodeToBuffer(sigB64);
  if (!sigBuf || sigBuf.length === 0) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'invalid_signature',
      message: '宿主 SSO 断言签名解码失败',
    };
  }

  const signingInput = `${headerB64}.${payloadB64}`;
  const alg = headerParsed.data.alg;
  const kid = headerParsed.data.kid;

  if (alg === 'HS256') {
    if (!secret) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_signature',
        message: '未配置 HS256 验签密钥，已拒绝 HS256 宿主断言',
      };
    }
    const expectedSig = crypto.createHmac('sha256', secret).update(signingInput, 'utf8').digest();
    if (sigBuf.length !== expectedSig.length || !crypto.timingSafeEqual(sigBuf, expectedSig)) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_signature',
        message: '宿主 SSO 断言 HS256 签名校验失败',
      };
    }
  } else {
    if (!publicKeyPem && !hasMultiKidMap) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_signature',
        message: '未配置 Ed25519 验签公钥，已拒绝 EdDSA 宿主断言',
      };
    }

    let selectedPublicKeyPem: string;
    if (hasMultiKidMap && publicKeysByKid) {
      if (kid !== undefined) {
        if (
          FORBIDDEN_OBJECT_KEYS.has(kid) ||
          !Object.prototype.hasOwnProperty.call(publicKeysByKid, kid)
        ) {
          return {
            ok: false,
            status: 401,
            code: '401_UNAUTHENTICATED',
            reason: 'unknown_kid',
            message: `宿主 SSO 断言 kid「${kid}」未在受信任公钥映射中注册，已 fail-closed 拒绝（零跨密钥回退）`,
          };
        }
        selectedPublicKeyPem = publicKeysByKid[kid]!;
      } else if (publicKeyPem && !config.hostAssertionDisableKidlessFallback) {
        selectedPublicKeyPem = publicKeyPem;
      } else {
        return {
          ok: false,
          status: 401,
          code: '401_UNAUTHENTICATED',
          reason: 'missing_kid',
          message: '宿主 SSO 断言缺少必选 kid 字段，多公钥模式下已 fail-closed 拒绝',
        };
      }
    } else {
      selectedPublicKeyPem = publicKeyPem;
    }

    let verified = false;
    try {
      const validatedPem = validateEd25519PublicKeyPem(
        selectedPublicKeyPem,
        kid ? `kid="${kid}"` : 'default',
      );
      const keyObj = crypto.createPublicKey(validatedPem);
      verified = crypto.verify(
        null,
        Buffer.from(signingInput, 'utf8'),
        keyObj,
        sigBuf,
      );
    } catch {
      verified = false;
    }
    if (!verified) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_signature',
        message: kid
          ? `宿主 SSO 断言 Ed25519 签名校验失败（kid=${kid}，已禁止跨密钥回退）`
          : '宿主 SSO 断言 Ed25519 签名校验失败',
      };
    }
  }

  const payloadRaw = base64UrlDecodeJson(payloadB64);
  const claimsParsed = HostAssertionClaimsSchema.safeParse(payloadRaw);
  if (!claimsParsed.success) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'invalid_claims',
      message: '宿主 SSO 断言缺少必选身份/三元作用域字段或包含非白名单角色',
    };
  }

  const claims = claimsParsed.data;

  // Optional strict `iss` allowlist check
  if (config.hostAssertionAllowedIssuers && config.hostAssertionAllowedIssuers.length > 0) {
    if (!claims.iss || !config.hostAssertionAllowedIssuers.includes(claims.iss)) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_claims',
        message: '宿主 SSO 断言签发方（iss）不在受信任白名单内',
      };
    }
  }

  // Optional strict `aud` allowlist check
  if (config.hostAssertionAllowedAudiences && config.hostAssertionAllowedAudiences.length > 0) {
    const tokenAuds = Array.isArray(claims.aud)
      ? claims.aud
      : typeof claims.aud === 'string'
        ? [claims.aud]
        : [];
    const audMatched = tokenAuds.some((a) => config.hostAssertionAllowedAudiences!.includes(a));
    if (!audMatched) {
      return {
        ok: false,
        status: 401,
        code: '401_UNAUTHENTICATED',
        reason: 'invalid_claims',
        message: '宿主 SSO 断言受众（aud）不在受信任白名单内',
      };
    }
  }

  const ttlSeconds = claims.exp - claims.iat;
  if (ttlSeconds <= 0 || ttlSeconds > HOST_ASSERTION_MAX_TTL_SECONDS) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'ttl_exceeded',
      message: `宿主 SSO 断言有效期必须在 1–${HOST_ASSERTION_MAX_TTL_SECONDS} 秒内（当前 ${ttlSeconds} 秒）`,
    };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (
    nowSec < claims.iat - HOST_ASSERTION_CLOCK_SKEW_SECONDS ||
    nowSec > claims.exp + HOST_ASSERTION_CLOCK_SKEW_SECONDS
  ) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'outside_time_window',
      message: '宿主 SSO 断言已过期或签发时间超出允许时钟偏差窗口',
    };
  }

  const replayExpiresAtMs = (claims.exp + HOST_ASSERTION_CLOCK_SKEW_SECONDS + 10) * 1000;
  if (!replayCache.consume(claims.jti, replayExpiresAtMs, nowMs)) {
    return {
      ok: false,
      status: 401,
      code: '401_UNAUTHENTICATED',
      reason: 'jti_replayed',
      message: '宿主 SSO 断言 jti 已使用（单次防重放拦截）',
    };
  }

  return { ok: true, claims, ...(kid ? { kid } : {}) };
}

/**
 * Derives primaryRole strictly from allowlisted assertion roles.
 * Fail-safe: if `ops_admin` is present, enforces `ops_admin` isolation so it can never bypass
 * sensitive-read or business-Bot approval blocks.
 */
export function resolvePrimaryRoleFromAssertion(roles: HostAssertionRole[]): PrimaryPrincipalRole {
  if (roles.includes('ops_admin')) return 'ops_admin';
  if (roles.includes('manager')) return 'manager';
  return 'operator';
}

const MAILBOX_LOCAL_PART_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;
const MAILBOX_DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAILBOX_TLD_RE = /^[a-z]{2,}$/;

/**
 * Strictly validates and normalizes an email/mailbox address (`trim().toLowerCase()`).
 * Rejects blank values, whitespace, control characters, header-injection characters,
 * invalid local-parts, bare hostnames without TLD, and overly long addresses.
 * Returns `null` for any invalid value so callers NEVER blindly trust malformed claims.
 */
export function normalizeValidMailboxEmail(raw?: string | null): string | null {
  if (typeof raw !== 'string') return null;
  // Strictly reject any CR/LF or ASCII control characters BEFORE trimming
  if (/[\r\n\x00-\x1F\x7F]/.test(raw)) return null;
  const normalized = raw.trim().toLowerCase();
  if (!normalized || normalized.length > 254) return null;
  if (/[\s\x00-\x1F\x7F<>,;:"\\()[\]]/.test(normalized)) return null;

  const atIdx = normalized.indexOf('@');
  if (atIdx <= 0 || atIdx !== normalized.lastIndexOf('@')) return null;

  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);
  if (local.length === 0 || local.length > 64 || domain.length < 3 || domain.length > 253) {
    return null;
  }
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return null;
  if (!MAILBOX_LOCAL_PART_RE.test(local)) return null;

  const labels = domain.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!MAILBOX_DOMAIN_LABEL_RE.test(label)) return null;
  }
  const tld = labels[labels.length - 1]!;
  if (!MAILBOX_TLD_RE.test(tld)) return null;

  return normalized;
}

/**
 * Extracts and validates the primary mailbox email from verified Host Assertion claims.
 * Strict precedence: `mailboxAddress` > `mailbox` > `email` > `userEmail` > `corpEmail`.
 * Invalid/malformed values are ignored (never blindly trusted) and fall through cleanly.
 */
export function extractNormalizedMailboxFromClaims(claims: HostAssertionClaims): string | null {
  const candidates = [
    claims.mailboxAddress,
    claims.mailbox,
    claims.email,
    claims.userEmail,
    claims.corpEmail,
  ];
  for (const candidate of candidates) {
    const valid = normalizeValidMailboxEmail(candidate);
    if (valid) return valid;
  }
  return null;
}

const DISPLAY_NAME_CONTROL_OR_LINE_SEP_RE = /[\r\n\x00-\x1F\x7F\u2028\u2029]/;
export const MAX_HUMAN_DISPLAY_NAME_LENGTH = 80;

const TECHNICAL_IDENTIFIER_PREFIX_RE =
  /^(?:local[-_]?user[-_]?|usr[-_]|user[-_]|uid[-_]|prn[-_]|acct[-_]|member[-_]|cuid[-_]|tl\d*[-_]|sso:)/i;
const UUID_EXACT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_UUID_EXACT_RE = /^[0-9a-f]{32}$/i;
const EMBEDDED_UUID_ANY_RE =
  /(?:^|[^0-9a-f])(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})(?=$|[^0-9a-f])/i;
const EMBEDDED_UUID_REPLACE_RE =
  /\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\b/gi;
const LEADING_UUID_WITH_EMAIL_RE =
  /^\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\s*(?:[(（<]\s*([^)）>]+?)\s*[)）>])?\s*$/i;
const LEADING_TECH_ID_WITH_EMAIL_RE =
  /^\s*((?:local[-_]?user[-_]?|usr[-_]|user[-_]|uid[-_]|prn[-_]|acct[-_]|member[-_]|cuid[-_]|tl\d*[-_])[a-z0-9._:@-]*)\s*(?:[(（<]\s*([^)）>]+?)\s*[)）>])?\s*$/i;

/**
 * Returns true when a candidate display name is blank, contains control/line-separator chars,
 * or looks like / embeds a technical identifier (36-char hyphenated UUID, 32-char bare hex UUID,
 * `local-user-*`, `usr_*`, raw `sub`, etc.).
 */
export function isTechnicalIdentifierName(
  raw?: string | null,
  subjectId?: string | null,
): boolean {
  if (typeof raw !== 'string') return true;
  if (DISPLAY_NAME_CONTROL_OR_LINE_SEP_RE.test(raw)) return true;
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (UUID_EXACT_RE.test(trimmed)) return true;
  if (HEX32_UUID_EXACT_RE.test(trimmed)) return true;
  if (TECHNICAL_IDENTIFIER_PREFIX_RE.test(trimmed)) return true;
  if (LEADING_UUID_WITH_EMAIL_RE.test(trimmed)) return true;
  if (LEADING_TECH_ID_WITH_EMAIL_RE.test(trimmed)) return true;
  if (EMBEDDED_UUID_ANY_RE.test(trimmed)) return true;
  const trimmedSub = subjectId?.trim();
  if (
    trimmedSub &&
    trimmed.toLowerCase() === trimmedSub.toLowerCase() &&
    /^[a-z0-9._:@-]+$/i.test(trimmed) &&
    /[\d_-]/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

/**
 * Sanitizes a human display name candidate.
 * Returns `null` if blank, contains control/line-separator characters (`\r`, `\n`, `\u2028`, `\u2029`),
 * or looks like / embeds a UUID/technical ID. Caps length to `MAX_HUMAN_DISPLAY_NAME_LENGTH` (80).
 */
export function sanitizeHumanDisplayName(
  raw?: string | null,
  subjectId?: string | null,
): string | null {
  if (typeof raw !== 'string') return null;
  if (DISPLAY_NAME_CONTROL_OR_LINE_SEP_RE.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed || isTechnicalIdentifierName(trimmed, subjectId)) {
    return null;
  }
  const chars = Array.from(trimmed);
  const bounded =
    chars.length > MAX_HUMAN_DISPLAY_NAME_LENGTH
      ? chars.slice(0, MAX_HUMAN_DISPLAY_NAME_LENGTH).join('').trim()
      : trimmed;
  if (!bounded || isTechnicalIdentifierName(bounded, subjectId)) {
    return null;
  }
  return bounded;
}

/**
 * Derives a clean, human-friendly fallback display name from a mailbox address
 * (e.g. `qa-lead@company.example` -> `qa-lead`), falling back to `企业成员` when
 * the local-part itself is empty or a raw UUID/technical ID. NEVER returns a raw UUID.
 */
export function deriveFriendlyMailboxFallbackName(
  mailboxAddress?: string | null,
  subjectId?: string | null,
): string {
  const normalizedEmail = normalizeValidMailboxEmail(mailboxAddress);
  if (normalizedEmail) {
    const localPart = normalizedEmail.split('@')[0]?.trim() ?? '';
    if (localPart && !isTechnicalIdentifierName(localPart, subjectId)) {
      return localPart;
    }
  }
  return '企业成员';
}

/**
 * Returns true when `name` is merely a synthetic fallback (generic `企业成员` or the bare
 * local-part prefix of `mailboxAddress`) rather than an authoritative human real name.
 * Used by `ensureHostAssertionShadowPrincipal` (P2-4) so concurrent fallback-only SSO requests
 * NEVER overwrite an already-stored real name (such as `甲`).
 */
export function isFallbackMailboxPrefixName(
  name?: string | null,
  mailboxAddress?: string | null,
): boolean {
  const trimmed = name?.trim() ?? '';
  if (!trimmed || trimmed === '企业成员') return true;
  const normalizedEmail = normalizeValidMailboxEmail(mailboxAddress);
  if (normalizedEmail) {
    const localPart = normalizedEmail.split('@')[0]?.trim() ?? '';
    if (localPart && trimmed.toLowerCase() === localPart.toLowerCase()) {
      return true;
    }
  }
  return false;
}

/**
 * Sanitizes a sender display name for RFC 5322 `From:` headers and persisted mail threads/messages.
 * Strips raw 36-char / 32-char hex UUIDs and technical user IDs (including `uuid (email)`,
 * `uuid（email）`, and embedded `user <uuid>` forms) so bare UUIDs are never exposed or stored.
 */
export function sanitizeSenderDisplayName(
  rawName?: string | null,
  email?: string | null,
  subjectId?: string | null,
): string {
  const normalizedEmail = normalizeValidMailboxEmail(email);
  if (typeof rawName === 'string' && !DISPLAY_NAME_CONTROL_OR_LINE_SEP_RE.test(rawName)) {
    const trimmed = rawName.trim();
    if (trimmed) {
      const uuidPair = trimmed.match(LEADING_UUID_WITH_EMAIL_RE);
      if (uuidPair) {
        const embeddedEmail = normalizeValidMailboxEmail(uuidPair[2]) ?? normalizedEmail;
        return deriveFriendlyMailboxFallbackName(embeddedEmail, subjectId);
      }
      const techPair = trimmed.match(LEADING_TECH_ID_WITH_EMAIL_RE);
      if (techPair) {
        const embeddedEmail = normalizeValidMailboxEmail(techPair[2]) ?? normalizedEmail;
        return deriveFriendlyMailboxFallbackName(embeddedEmail, subjectId);
      }
      let candidate = trimmed;
      if (EMBEDDED_UUID_ANY_RE.test(trimmed)) {
        const fallback = deriveFriendlyMailboxFallbackName(normalizedEmail, subjectId);
        // Strip embedded UUIDs (both 36-char hyphenated and 32-char bare hex); if only technical
        // prefix remains (e.g. `user <uuid>`), fall back cleanly to the friendly mailbox name.
        const stripped = trimmed
          .replace(EMBEDDED_UUID_REPLACE_RE, '')
          .replace(/\s{2,}/g, ' ')
          .trim();
        if (
          !stripped ||
          /^(?:user|usr|uid|member|acct|local[-_]?user|id)$/i.test(stripped) ||
          isTechnicalIdentifierName(stripped, subjectId)
        ) {
          return fallback;
        }
        candidate = trimmed.replace(EMBEDDED_UUID_REPLACE_RE, fallback);
      } else if (isTechnicalIdentifierName(trimmed, subjectId)) {
        return deriveFriendlyMailboxFallbackName(normalizedEmail, subjectId);
      }

      const chars = Array.from(candidate);
      const bounded =
        chars.length > MAX_HUMAN_DISPLAY_NAME_LENGTH
          ? chars.slice(0, MAX_HUMAN_DISPLAY_NAME_LENGTH).join('').trim()
          : candidate;
      if (!bounded || isTechnicalIdentifierName(bounded, subjectId)) {
        return deriveFriendlyMailboxFallbackName(normalizedEmail, subjectId);
      }
      return bounded;
    }
  }
  return deriveFriendlyMailboxFallbackName(normalizedEmail, subjectId);
}

/**
 * Extracts a validated human display name from verified Host Assertion claims.
 * Strict precedence: `displayName` > `name` > `userName`.
 * Rejects blank strings, control characters, UUIDs, and technical IDs.
 */
export function extractHumanDisplayNameFromClaims(claims: HostAssertionClaims): string | null {
  const candidates = [claims.displayName, claims.name, claims.userName];
  for (const candidate of candidates) {
    const clean = sanitizeHumanDisplayName(candidate, claims.sub);
    if (clean) return clean;
  }
  return null;
}

export function buildHostAssertionPrincipal(
  claims: HostAssertionClaims,
  existing?: PrincipalRecord | null,
  enterpriseOrgName?: string | null,
): PrincipalRecord {
  // Match existing principal binding strictly within the same authoritative (tenantId, legalEntityId)
  // and active status — NEVER cross-tenant or cross-legal-entity. Dynamic host space/project IDs
  // (e.g. Torchling `space:<spaceId>`) must not discard a valid tenant-scoped principal mailbox binding,
  // while `project_id`, `authorized_project_ids`, and `roles` remain strictly authoritative from JWT claims.
  const sameTenantExisting =
    existing &&
    existing.status === 'active' &&
    existing.tenant_id === claims.tenantId &&
    existing.legal_entity_id === claims.legalEntityId
      ? existing
      : null;

  const primaryRole = resolvePrimaryRoleFromAssertion(claims.roles);
  const sanitizedSub = claims.sub.replace(/[^a-zA-Z0-9._-]/g, '_').toLowerCase();
  const claimMailbox = extractNormalizedMailboxFromClaims(claims);
  const existingMailbox = normalizeValidMailboxEmail(sameTenantExisting?.mailboxAddress);
  const rawDefaultDomain = process.env.BFF_DEFAULT_MAILBOX_DOMAIN?.trim().toLowerCase() ?? '';
  const RFC1123_DOMAIN_RE =
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const defaultMailboxDomain = RFC1123_DOMAIN_RE.test(rawDefaultDomain)
    ? rawDefaultDomain
    : 'company.example';
  const mailboxAddress = claimMailbox ?? existingMailbox ?? `${sanitizedSub}@${defaultMailboxDomain}`;
  const mailboxId =
    claims.mailboxId ||
    (sameTenantExisting && (!claimMailbox || claimMailbox === existingMailbox)
      ? sameTenantExisting.mailboxId
      : undefined) ||
    `mbx_${sanitizedSub}`;
  const corpEmail =
    normalizeValidMailboxEmail(claims.email) ??
    normalizeValidMailboxEmail(claims.userEmail) ??
    normalizeValidMailboxEmail(claims.corpEmail) ??
    normalizeValidMailboxEmail(sameTenantExisting?.corp_email) ??
    mailboxAddress;

  // V2.13: Strict precedence `displayName > name > userName` -> existing real name -> friendly mailbox fallback.
  // NEVER assign raw `claims.sub` / UUID to `principal.name`!
  const claimDisplayName = extractHumanDisplayNameFromClaims(claims);
  const existingRealName = sanitizeHumanDisplayName(sameTenantExisting?.name, claims.sub);
  const displayName =
    claimDisplayName ??
    existingRealName ??
    deriveFriendlyMailboxFallbackName(mailboxAddress, claims.sub);

  const computedAvatar = Array.from(displayName)[0] || 'U';
  const avatarText =
    claimDisplayName ||
    !sameTenantExisting?.avatarText ||
    sameTenantExisting.name !== displayName
      ? computedAvatar
      : sameTenantExisting.avatarText;

  const normalizedEnterpriseOrgName =
    enterpriseOrgName &&
    enterpriseOrgName.trim().length > 0 &&
    enterpriseOrgName.trim() !== '未命名企业' &&
    enterpriseOrgName.trim() !== '企业主体'
      ? enterpriseOrgName.trim()
      : null;

  return {
    userId: claims.sub,
    principal_id: sameTenantExisting?.principal_id || claims.sub,
    tenant_id: claims.tenantId,
    legal_entity_id: claims.legalEntityId,
    project_id: claims.projectId,
    username: sameTenantExisting?.username || sanitizedSub,
    passwordSalt: '',
    passwordHash: '',
    name: displayName,
    title:
      claims.title ||
      sameTenantExisting?.title ||
      (primaryRole === 'manager'
        ? '审批负责人'
        : primaryRole === 'ops_admin'
          ? '运维管理员'
          : '业务经办人'),
    orgName:
      claims.orgName ||
      normalizedEnterpriseOrgName ||
      sameTenantExisting?.orgName ||
      claims.tenantId,
    avatarText,
    primaryRole,
    roles: [...claims.roles],
    authorized_project_ids: [claims.projectId],
    mailboxId,
    mailboxAddress,
    corp_email: corpEmail,
    emp_no: sameTenantExisting?.emp_no || `HOST-${sanitizedSub.slice(0, 8).toUpperCase()}`,
    oidc_subject: claims.sub,
    status: 'active',
  };
}
