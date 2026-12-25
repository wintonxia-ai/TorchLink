import crypto from 'node:crypto';
import {
  BotCertificateHandshakeResultSchema,
  BotCertificatePublicInfoSchema,
  type BotCertificateHandshakeResult,
  type BotCertificatePublicInfo,
} from '@torchlink/core-sdk';

export interface BotCertificateStoredRecord {
  certId: string;
  botId: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
  serialNumber: string;
  algorithm: 'Ed25519';
  subjectDn: string;
  publicKeyPem: string;
  certificatePem: string;
  /** AES-256-GCM encrypted PKCS#8 private key; NEVER exposed in API responses or logs */
  privateKeyEnc: string;
  sha256Fingerprint: string;
  notBefore: string;
  notAfter: string;
  status: 'active' | 'revoked';
  revokedAt?: string;
}

const PROCESS_FALLBACK_KEY = crypto.randomBytes(32);

export type BotCertificateCryptoErrorCode =
  | 'CERT_ENCRYPTION_KEY_MISSING'
  | 'CERT_KEY_DECRYPT_FAILED'
  | 'CERT_EXPIRED'
  | 'CERT_NOT_YET_VALID';

export class BotCertificateCryptoError extends Error {
  readonly code: BotCertificateCryptoErrorCode;

  constructor(code: BotCertificateCryptoErrorCode, message: string) {
    super(message);
    this.name = 'BotCertificateCryptoError';
    this.code = code;
  }
}

/**
 * P0-1 Fail-Closed Startup Guard:
 * In production (`NODE_ENV === 'production'`) or whenever a persistent PostgreSQL store
 * (`DATABASE_URL`) is configured, `BFF_CERT_ENCRYPTION_KEY` MUST be present and >= 32 chars.
 * Falling back to an ephemeral process-random key would permanently break persisted private keys
 * after a restart.
 */
export function validateCertEncryptionKeyStartup(
  env: NodeJS.ProcessEnv = process.env,
): void {
  const requiresPersistentKey =
    env.NODE_ENV === 'production' || Boolean(env.DATABASE_URL?.trim());
  if (!requiresPersistentKey) return;

  const configured = env.BFF_CERT_ENCRYPTION_KEY?.trim();
  if (!configured || configured.length < 32) {
    throw new BotCertificateCryptoError(
      'CERT_ENCRYPTION_KEY_MISSING',
      'Fail-closed startup abort: BFF_CERT_ENCRYPTION_KEY (>=32 chars) is required when NODE_ENV=production or DATABASE_URL is configured.',
    );
  }
}

function resolveEncryptionKey(): Buffer {
  const configured = process.env.BFF_CERT_ENCRYPTION_KEY?.trim();
  if (configured && configured.length >= 32) {
    return crypto.createHash('sha256').update(configured, 'utf8').digest();
  }
  if (process.env.NODE_ENV === 'production' || Boolean(process.env.DATABASE_URL?.trim())) {
    throw new BotCertificateCryptoError(
      'CERT_ENCRYPTION_KEY_MISSING',
      '证书私钥加密主密钥 BFF_CERT_ENCRYPTION_KEY 未配置或长度不足 32 字符（fail-closed）',
    );
  }
  if (configured && configured.length >= 16) {
    return crypto.createHash('sha256').update(configured, 'utf8').digest();
  }
  return PROCESS_FALLBACK_KEY;
}

function encryptPrivateKeyPem(privateKeyPem: string): string {
  const key = resolveEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(privateKeyPem, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`;
}

function decryptPrivateKeyPem(encoded: string): string {
  const parts = encoded.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new BotCertificateCryptoError(
      'CERT_KEY_DECRYPT_FAILED',
      '证书私钥密文格式无效，无法完成握手验签（请管理员重新轮换证书）',
    );
  }
  const key = resolveEncryptionKey();
  try {
    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    const ciphertext = Buffer.from(parts[3], 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new BotCertificateCryptoError(
      'CERT_KEY_DECRYPT_FAILED',
      '证书私钥解密失败：BFF_CERT_ENCRYPTION_KEY 不匹配或密文已损坏，请核查主密钥配置或重新轮换证书',
    );
  }
}

/* ---- Minimal Standards-Compliant ASN.1 DER X.509 v3 (Ed25519, RFC 8410) Builder ---- */

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bytes: Buffer): Buffer {
  let buf = bytes;
  while (buf.length > 1 && buf[0] === 0x00 && (buf[1] & 0x80) === 0) {
    buf = buf.subarray(1);
  }
  if (buf[0] & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(bytes: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), bytes]));
}

function derOid(oid: number[]): Buffer {
  const out: number[] = [oid[0] * 40 + oid[1]];
  for (let i = 2; i < oid.length; i += 1) {
    let val = oid[i];
    const encoded: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date: Date): Buffer {
  const yy = String(date.getUTCFullYear()).slice(-2);
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function buildRdnName(attrs: Array<{ oid: number[]; value: string }>): Buffer {
  return derSequence(
    attrs.map((a) => derSet([derSequence([derOid(a.oid), derUtf8String(a.value)])])),
  );
}

function derToPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

function formatColonFingerprint(der: Buffer): string {
  const hex = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
  return hex.match(/.{1,2}/g)?.join(':') ?? hex;
}

/**
 * Generates a real Ed25519 key pair and a standards-compliant self-signed X.509 v3 certificate
 * verifiable by OpenSSL and Node's native `crypto.X509Certificate`.
 */
export function issueBotX509Certificate(params: {
  botId: string;
  botName: string;
  orgName: string;
  mailbox: string;
  tenantId: string;
  legalEntityId: string;
  projectId: string;
}): {
  stored: BotCertificateStoredRecord;
  publicInfo: BotCertificatePublicInfo;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeySpkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const serialBytes = crypto.randomBytes(12);
  serialBytes[0] &= 0x7f; // positive ASN.1 INTEGER
  if (serialBytes[0] === 0) serialBytes[0] = 1;
  const serialNumber = serialBytes.toString('hex').toUpperCase();

  const now = new Date();
  const notBeforeDate = new Date(now.getTime() - 60_000);
  const notAfterDate = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

  const safeCn = params.mailbox.slice(0, 64);
  const safeOrg = (params.orgName || 'TorchLink Enterprise').slice(0, 64);
  const safeOu = (params.botName || params.botId).slice(0, 64);
  const subjectDn = `CN=${safeCn}, OU=${safeOu}, O=${safeOrg}`;

  // Ed25519 AlgorithmIdentifier OID: 1.3.101.112 (RFC 8410, no parameters)
  const ed25519AlgId = derSequence([derOid([1, 3, 101, 112])]);
  const nameDer = buildRdnName([
    { oid: [2, 5, 4, 10], value: safeOrg }, // O
    { oid: [2, 5, 4, 11], value: safeOu }, // OU
    { oid: [2, 5, 4, 3], value: safeCn }, // CN
  ]);

  // TBSCertificate (v3 = 2)
  const versionExplicit = derTag(0xa0, derInteger(Buffer.from([0x02])));
  const validity = derSequence([derUtcTime(notBeforeDate), derUtcTime(notAfterDate)]);

  const tbsCertificate = derSequence([
    versionExplicit,
    derInteger(serialBytes),
    ed25519AlgId,
    nameDer, // issuer (self-signed)
    validity,
    nameDer, // subject
    publicKeySpkiDer, // SubjectPublicKeyInfo (already DER SEQUENCE)
  ]);

  const signature = crypto.sign(null, tbsCertificate, privateKey);
  const certificateDer = derSequence([tbsCertificate, ed25519AlgId, derBitString(signature)]);
  const certificatePem = derToPem(certificateDer, 'CERTIFICATE');
  const sha256Fingerprint = formatColonFingerprint(certificateDer);

  const certId = `cert_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const stored: BotCertificateStoredRecord = {
    certId,
    botId: params.botId,
    tenantId: params.tenantId,
    legalEntityId: params.legalEntityId,
    projectId: params.projectId,
    serialNumber,
    algorithm: 'Ed25519',
    subjectDn,
    publicKeyPem,
    certificatePem,
    privateKeyEnc: encryptPrivateKeyPem(privateKeyPem),
    sha256Fingerprint,
    notBefore: notBeforeDate.toISOString(),
    notAfter: notAfterDate.toISOString(),
    status: 'active',
  };

  return {
    stored,
    publicInfo: toPublicBotCertificateInfo(stored),
  };
}

export function toPublicBotCertificateInfo(
  stored: BotCertificateStoredRecord,
): BotCertificatePublicInfo {
  return BotCertificatePublicInfoSchema.parse({
    certId: stored.certId,
    botId: stored.botId,
    serialNumber: stored.serialNumber,
    algorithm: stored.algorithm,
    subjectDn: stored.subjectDn,
    publicKeyPem: stored.publicKeyPem,
    certificatePem: stored.certificatePem,
    sha256Fingerprint: stored.sha256Fingerprint,
    notBefore: stored.notBefore,
    notAfter: stored.notAfter,
    status: stored.status,
    revokedAt: stored.revokedAt,
  });
}

/**
 * Performs a real cryptographic challenge-response signature & verification handshake
 * using the Bot's stored encrypted private key (sign) and public key / X.509 cert (verify).
 */
export function executeBotCertificateHandshake(
  stored: BotCertificateStoredRecord,
  challenge: string,
  nowDate = new Date(),
): BotCertificateHandshakeResult {
  const nowMs = nowDate.getTime();
  const notBeforeMs = Date.parse(stored.notBefore);
  const notAfterMs = Date.parse(stored.notAfter);
  if (Number.isFinite(notBeforeMs) && nowMs < notBeforeMs) {
    throw new BotCertificateCryptoError(
      'CERT_NOT_YET_VALID',
      `证书尚未生效（生效时间 ${stored.notBefore}），握手验证失败`,
    );
  }
  if (Number.isFinite(notAfterMs) && nowMs > notAfterMs) {
    throw new BotCertificateCryptoError(
      'CERT_EXPIRED',
      `证书已过期（到期时间 ${stored.notAfter}），握手验证失败，请由企业管理员轮换新证书`,
    );
  }

  const privateKeyPem = decryptPrivateKeyPem(stored.privateKeyEnc);
  const challengeBytes = Buffer.from(challenge, 'utf8');
  const signature = crypto.sign(null, challengeBytes, privateKeyPem);
  const verified = crypto.verify(null, challengeBytes, stored.publicKeyPem, signature);

  return BotCertificateHandshakeResultSchema.parse({
    verified,
    certId: stored.certId,
    botId: stored.botId,
    algorithm: stored.algorithm,
    sha256Fingerprint: stored.sha256Fingerprint,
    serialNumber: stored.serialNumber,
    challenge,
    signatureBase64: signature.toString('base64'),
    verifiedAt: nowDate.toISOString(),
  });
}
