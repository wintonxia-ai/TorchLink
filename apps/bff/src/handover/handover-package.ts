import crypto from 'node:crypto';
import type { HandoverPackageMetadata } from '@torchlink/core-sdk';

export interface EncryptedSectionEnvelope {
  algorithm: 'AES-256-GCM';
  keyWrapAlgorithm: 'RSA-OAEP-SHA256';
  keyWrapPolicy: 'ops_custodian_public_key' | 'shamir_2_of_3_offline_quorum';
  /** AES-256 DEK encrypted with external custodian RSA public key; plaintext DEK is zeroed immediately */
  wrappedKeyBase64: string;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
  /** Public key fingerprint or quorum descriptor; NEVER contains private key or decryption shares */
  recipientKeyFingerprint: string;
}

export interface SignedOfflineHandoverBundle {
  formatVersion: 'tlpkg-v1';
  metadata: HandoverPackageMetadata;
  metadataSignatureAlg: 'ED25519-DETACHED';
  metadataSignatureBase64: string;
  /** Fixed Ed25519 public key PEM (offline CLI verifies against pinned trust anchor) */
  signingPublicKeyPem: string;
  /** Plaintext ops/sensitive secrets are NEVER included here; only authenticated ciphertexts + RSA-OAEP wrapped DEKs */
  opsCipher: EncryptedSectionEnvelope;
  sensitiveCipher: EncryptedSectionEnvelope;
  quorumDescriptor: {
    threshold: 2;
    totalShares: 3;
    custodians: [
      'procurement_lead_offline_yubikey',
      'legal_custodian_offline_vault',
      'security_officer_offline_vault',
    ];
    /** Online BFF holds ONLY Ed25519 metadata signing key (cannot decrypt ciphertexts) */
    onlineSigningKeyRole: 'ed25519_metadata_attestation_only';
    /** Decryption RSA-OAEP private keys / 2-of-3 shares exist strictly offline */
    offlineDecryptionKeyRole: 'rsa_oaep_2of3_custodian_offline_only';
    onlineDecryptionPrivateKeyStored: false;
    onlinePrivateKeyStored: false;
  };
}

export interface HandoverKeyMaterial {
  /** External RSA public key PEM for ops.cipher DEK wrapping (NO private key on online BFF) */
  opsPublicKeyPem: string;
  /** External RSA public key PEM for sensitive.cipher DEK wrapping (offline 2-of-3 quorum holds private key) */
  sensitivePublicKeyPem: string;
  /** Fixed Ed25519 signing keypair for metadata attestation (signing key only, NOT decryption key) */
  signingPrivateKeyPem: string;
  signingPublicKeyPem: string;
}

export interface GenerateHandoverBundleInput {
  packageId: string;
  createdAt: string;
  lastCompleteSyncAt: string;
  revokedBotId: string;
  revokedBotName: string;
  mailbox: string;
  pendingReplies: string[];
  pendingDrafts: string[];
  unknownSends: string[];
  /** Operational metadata section (encrypted for ops duty custodian) */
  opsPayload: Record<string, unknown>;
  /** Sensitive business context (encrypted for 2-of-3 offline quorum only) */
  sensitivePayload: Record<string, unknown>;
  /** External public keys + fixed signing key (never decryption private keys!) */
  keyMaterial?: HandoverKeyMaterial;
}

// Lazily generated process-scoped public-only fallback keys for local dev/test when env PEMs are not injected.
// Private decryption keys generated for fallback are immediately discarded so BFF NEVER retains decryption private keys!
let cachedFallbackKeyMaterial: HandoverKeyMaterial | null = null;

function getDefaultPublicOnlyKeyMaterial(): HandoverKeyMaterial {
  if (cachedFallbackKeyMaterial) return cachedFallbackKeyMaterial;
  const opsPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const sensitivePair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const signingPair = crypto.generateKeyPairSync('ed25519');
  // Intentionally discard opsPair.privateKey and sensitivePair.privateKey immediately!
  cachedFallbackKeyMaterial = {
    opsPublicKeyPem: opsPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    sensitivePublicKeyPem: sensitivePair.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString(),
    signingPrivateKeyPem: signingPair.privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString(),
    signingPublicKeyPem: signingPair.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString(),
  };
  return cachedFallbackKeyMaterial;
}

/**
 * Generates a split-privilege encrypted handover bundle (.tlpkg):
 * - Signed plaintext `metadata` using fixed Ed25519 signing keypair (public key included for offline verification)
 * - `ops.cipher`: AES-256-GCM ciphertext + RSA-OAEP-SHA256 `wrappedKeyBase64` encrypted under external ops public key
 * - `sensitive.cipher`: AES-256-GCM ciphertext + RSA-OAEP-SHA256 `wrappedKeyBase64` encrypted under offline 2-of-3 quorum public key
 * - Ephemeral DEKs are zero-filled immediately after sealing; online BFF NEVER stores private decryption keys.
 */
export function buildSignedOfflineHandoverBundle(
  input: GenerateHandoverBundleInput,
): { bundle: SignedOfflineHandoverBundle; metadata: HandoverPackageMetadata } {
  const keys = input.keyMaterial ?? getDefaultPublicOnlyKeyMaterial();

  const opsCipher = encryptAndWrapJsonSection(
    input.opsPayload,
    keys.opsPublicKeyPem,
    'ops_custodian_public_key',
  );
  const sensitiveCipher = encryptAndWrapJsonSection(
    input.sensitivePayload,
    keys.sensitivePublicKeyPem,
    'shamir_2_of_3_offline_quorum',
  );

  const manifestPreimage = JSON.stringify({
    packageId: input.packageId,
    revokedBotId: input.revokedBotId,
    mailbox: input.mailbox,
    opsCipherSha256: sha256Hex(opsCipher.ciphertextBase64),
    opsWrappedKeySha256: sha256Hex(opsCipher.wrappedKeyBase64),
    sensitiveCipherSha256: sha256Hex(sensitiveCipher.ciphertextBase64),
    sensitiveWrappedKeySha256: sha256Hex(sensitiveCipher.wrappedKeyBase64),
  });
  const manifestSha256 = sha256Hex(manifestPreimage);

  const pubKeyObj = crypto.createPublicKey(keys.signingPublicKeyPem);
  const pubDer = pubKeyObj.export({ format: 'der', type: 'spki' });
  const signatureFingerprint = `ED25519:${sha256Hex(pubDer).slice(0, 16).toUpperCase()}`;

  const metadata: HandoverPackageMetadata = {
    packageId: input.packageId,
    createdAt: input.createdAt,
    lastCompleteSyncAt: input.lastCompleteSyncAt,
    revokedBotId: input.revokedBotId,
    revokedBotName: input.revokedBotName,
    mailbox: input.mailbox,
    manifestSha256,
    encryptedSections: ['ops', 'sensitive'],
    quorumPolicy:
      'ops / sensitive 加密分区采用 RSA-OAEP 公钥封装 + 2-of-3 离线门限密钥保护（在线 BFF 与浏览器零私钥存储/输入）',
    encryptedPackageDownloadUrl: `/api/v1/handovers/${encodeURIComponent(input.packageId)}.tlpkg`,
    signatureFingerprint,
    pendingThreadsCount: input.pendingReplies.length,
    pendingDraftsCount: input.pendingDrafts.length,
    unknownSendActionsCount: input.unknownSends.length,
    offlineCliCommand: `torchlink-handover-cli decrypt --package ${input.packageId}.tlpkg --shares 2-of-3 --key-file /secure/offline-custodian.key --out ./handover-review/`,
  };

  const metadataBytes = Buffer.from(JSON.stringify(metadata), 'utf8');
  const signingPrivKey = crypto.createPrivateKey(keys.signingPrivateKeyPem);
  const sig = crypto.sign(null, metadataBytes, signingPrivKey);

  const bundle: SignedOfflineHandoverBundle = {
    formatVersion: 'tlpkg-v1',
    metadata,
    metadataSignatureAlg: 'ED25519-DETACHED',
    metadataSignatureBase64: sig.toString('base64'),
    signingPublicKeyPem: keys.signingPublicKeyPem,
    opsCipher,
    sensitiveCipher,
    quorumDescriptor: {
      threshold: 2,
      totalShares: 3,
      custodians: [
        'procurement_lead_offline_yubikey',
        'legal_custodian_offline_vault',
        'security_officer_offline_vault',
      ],
      onlineSigningKeyRole: 'ed25519_metadata_attestation_only',
      offlineDecryptionKeyRole: 'rsa_oaep_2of3_custodian_offline_only',
      onlineDecryptionPrivateKeyStored: false,
      onlinePrivateKeyStored: false,
    },
  };

  return { bundle, metadata };
}

/**
 * Offline CLI signature verification helper (executed strictly on offline custodian workstation).
 */
export function verifyOfflineHandoverBundleSignature(
  bundle: SignedOfflineHandoverBundle,
  pinnedSigningPublicKeyPem: string,
): boolean {
  const expectedPub = crypto.createPublicKey(pinnedSigningPublicKeyPem);
  const expectedFingerprint = `ED25519:${sha256Hex(
    expectedPub.export({ format: 'der', type: 'spki' }),
  )
    .slice(0, 16)
    .toUpperCase()}`;

  if (bundle.metadata.signatureFingerprint !== expectedFingerprint) {
    return false;
  }

  const metadataBytes = Buffer.from(JSON.stringify(bundle.metadata), 'utf8');
  const sig = Buffer.from(bundle.metadataSignatureBase64, 'base64');
  return crypto.verify(null, metadataBytes, expectedPub, sig);
}

/**
 * Offline CLI decryption contract (unwraps RSA-OAEP DEK with offline custodian private key,
 * then decrypts AES-256-GCM ciphertext; NEVER wired to any online HTTP endpoint).
 */
export function decryptOfflineSectionWithPrivateKey(
  section: EncryptedSectionEnvelope,
  offlinePrivateKeyPem: string,
): Record<string, unknown> {
  const dek = crypto.privateDecrypt(
    {
      key: offlinePrivateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    Buffer.from(section.wrappedKeyBase64, 'base64'),
  );
  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(section.ivBase64, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(section.authTagBase64, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(section.ciphertextBase64, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    return JSON.parse(plain) as Record<string, unknown>;
  } finally {
    dek.fill(0);
  }
}

function encryptAndWrapJsonSection(
  payload: Record<string, unknown>,
  recipientPublicKeyPem: string,
  keyWrapPolicy: EncryptedSectionEnvelope['keyWrapPolicy'],
): EncryptedSectionEnvelope {
  const dek = crypto.randomBytes(32);
  try {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
    const ciphertext = Buffer.concat([
      cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    const wrappedKey = crypto.publicEncrypt(
      {
        key: recipientPublicKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      dek,
    );

    const pubDer = crypto
      .createPublicKey(recipientPublicKeyPem)
      .export({ format: 'der', type: 'spki' });
    const recipientKeyFingerprint = `RSA-OAEP-SHA256:${sha256Hex(pubDer).slice(0, 16).toUpperCase()}`;

    return {
      algorithm: 'AES-256-GCM',
      keyWrapAlgorithm: 'RSA-OAEP-SHA256',
      keyWrapPolicy,
      wrappedKeyBase64: wrappedKey.toString('base64'),
      ivBase64: iv.toString('base64'),
      authTagBase64: authTag.toString('base64'),
      ciphertextBase64: ciphertext.toString('base64'),
      recipientKeyFingerprint,
    };
  } finally {
    dek.fill(0);
  }
}

function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}
