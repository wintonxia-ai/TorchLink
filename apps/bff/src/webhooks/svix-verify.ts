import crypto from 'node:crypto';

export type SvixVerifyErrorCode =
  | 'CONFIG_NOT_READY'
  | 'MISSING_HEADERS'
  | 'INVALID_TIMESTAMP'
  | 'TIMESTAMP_OUT_OF_WINDOW'
  | 'INVALID_SIGNATURE';

export type SvixVerifyResult =
  | {
      ok: true;
      svixId: string;
      timestampSec: number;
    }
  | {
      ok: false;
      statusCode: 503 | 401;
      code: SvixVerifyErrorCode;
      message: string;
    };

export interface VerifySvixWebhookInput {
  webhookSecret?: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody: string;
  nowSec?: number;
  toleranceSec?: number;
}

const DEFAULT_REPLAY_TOLERANCE_SEC = 300;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Decodes a Svix signing secret in `whsec_<base64>` format into raw HMAC key bytes.
 * Returns null if missing or malformed so callers fail closed with HTTP 503.
 */
export function decodeSvixSecret(webhookSecret?: string): Buffer | null {
  const trimmed = webhookSecret?.trim();
  if (!trimmed || !trimmed.startsWith('whsec_')) {
    return null;
  }
  const encoded = trimmed.slice('whsec_'.length);
  if (!encoded || encoded.length % 4 !== 0 || !BASE64_PATTERN.test(encoded)) {
    return null;
  }
  const decoded = Buffer.from(encoded, 'base64');
  if (decoded.length === 0) {
    return null;
  }
  // Strict canonical base64 check to reject corrupted trailing bits
  if (decoded.toString('base64') !== encoded) {
    return null;
  }
  return decoded;
}

function getHeaderValue(
  headers: Record<string, string | string[] | undefined>,
  targetName: string,
): string | undefined {
  const lower = targetName.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== lower) continue;
    if (Array.isArray(value)) {
      return value[0]?.trim();
    }
    return value?.trim();
  }
  return undefined;
}

/**
 * Computes a Svix v1 signature (`v1,<base64>`) over `${svixId}.${timestampSec}.${rawBody}`.
 */
export function signSvixPayload(
  webhookSecret: string,
  svixId: string,
  timestampSec: number,
  rawBody: string,
): string {
  const key = decodeSvixSecret(webhookSecret);
  if (!key) {
    throw new Error('Invalid Svix webhook secret format (expected whsec_<base64>)');
  }
  const signedPayload = `${svixId}.${timestampSec}.${rawBody}`;
  const digest = crypto.createHmac('sha256', key).update(signedPayload, 'utf8').digest('base64');
  return `v1,${digest}`;
}

/**
 * Verifies a Svix webhook request using Node native `node:crypto` (`createHmac` + `timingSafeEqual`).
 * - Missing/malformed `webhookSecret` -> fail-closed 503 (`CONFIG_NOT_READY`)
 * - Missing `svix-id`/`svix-timestamp`/`svix-signature` -> 401 (`MISSING_HEADERS`)
 * - Invalid integer timestamp or outside +/- 300s replay window -> 401
 * - Signature mismatch against raw unparsed body -> 401 (`INVALID_SIGNATURE`)
 */
export function verifySvixWebhookSignature(input: VerifySvixWebhookInput): SvixVerifyResult {
  const secretKey = decodeSvixSecret(input.webhookSecret);
  if (!secretKey) {
    return {
      ok: false,
      statusCode: 503,
      code: 'CONFIG_NOT_READY',
      message: '入站签名密钥未配置或格式无效（fail-closed）',
    };
  }

  const svixId = getHeaderValue(input.headers, 'svix-id');
  const svixTimestamp = getHeaderValue(input.headers, 'svix-timestamp');
  const svixSignature = getHeaderValue(input.headers, 'svix-signature');

  if (!svixId || !svixTimestamp || !svixSignature) {
    return {
      ok: false,
      statusCode: 401,
      code: 'MISSING_HEADERS',
      message: '缺少必要的 Webhook 签名校验请求头（svix-id / svix-timestamp / svix-signature）',
    };
  }

  if (!/^\d+$/.test(svixTimestamp)) {
    return {
      ok: false,
      statusCode: 401,
      code: 'INVALID_TIMESTAMP',
      message: 'Webhook 时间戳格式非法',
    };
  }

  const timestampSec = Number.parseInt(svixTimestamp, 10);
  if (!Number.isSafeInteger(timestampSec)) {
    return {
      ok: false,
      statusCode: 401,
      code: 'INVALID_TIMESTAMP',
      message: 'Webhook 时间戳超出合法范围',
    };
  }

  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = input.toleranceSec ?? DEFAULT_REPLAY_TOLERANCE_SEC;
  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return {
      ok: false,
      statusCode: 401,
      code: 'TIMESTAMP_OUT_OF_WINDOW',
      message: 'Webhook 时间戳超出防重放安全窗口（±300秒）',
    };
  }

  const signedContent = `${svixId}.${svixTimestamp}.${input.rawBody}`;
  const expectedBase64 = crypto
    .createHmac('sha256', secretKey)
    .update(signedContent, 'utf8')
    .digest('base64');
  const expectedBuf = Buffer.from(expectedBase64, 'utf8');

  const signatureEntries = svixSignature.split(/\s+/).filter(Boolean);
  for (const entry of signatureEntries) {
    if (!entry.startsWith('v1,')) continue;
    const candidate = entry.slice(3);
    if (!candidate) continue;
    const candidateBuf = Buffer.from(candidate, 'utf8');
    if (
      candidateBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(candidateBuf, expectedBuf)
    ) {
      return { ok: true, svixId, timestampSec };
    }
  }

  return {
    ok: false,
    statusCode: 401,
    code: 'INVALID_SIGNATURE',
    message: 'Webhook 签名校验未通过',
  };
}
