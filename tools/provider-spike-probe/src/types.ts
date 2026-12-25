import fs from 'node:fs';
import path from 'node:path';
import type {
  ProbeTargetKind,
  ProviderAuthMode,
  ProviderId,
} from '@torchlink/core-sdk/provider-capability';

export type ProbeModuleName =
  | 'imap'
  | 'auth_headers'
  | 'smtp'
  | 'revocation'
  | 'caldav'
  | 'imip';

export const ALL_PROBE_MODULES: ProbeModuleName[] = [
  'imap',
  'auth_headers',
  'smtp',
  'revocation',
  'caldav',
  'imip',
];

export type RevokeMode = 'api' | 'interactive' | 'observe-only';

export interface AccountEndpointConfig {
  email: string;
  imapHost: string;
  imapPort: number;
  imapTls: boolean;
  smtpHost?: string;
  smtpPort?: number;
  smtpTls?: boolean;
  authSecret: string;
  authMode?: ProviderAuthMode;
}

export interface CalDavConfig {
  baseUrl: string;
  username: string;
  secret: string;
}

export interface OpenApiConfig {
  baseUrl: string;
  clientId: string;
  clientSecret: string;
  revokeEndpoint?: string;
  auditEndpoint?: string;
  freeBusyEndpoint?: string;
}

export interface ProbeConfig {
  runId: string;
  probeVersion: string;
  provider: ProviderId;
  tier: string;
  region: string;
  targetKind: ProbeTargetKind;
  authMode: ProviderAuthMode;
  modules: ProbeModuleName[];
  dryRun: boolean;
  outDir: string;
  batchLabel?: string;

  // Hard security guardrails
  allowedRecipientsRaw: string;
  allowedRecipients: string[];
  maxSendCount: number;
  minSendIntervalMs: number;
  connectTimeoutMs: number;
  cmdTimeoutMs: number;
  readonlyMaxRetries: number;
  enableDsnBounceProbe: boolean;
  dsnTestNonexistentAddr?: string;

  // Revocation options
  revokeMode: RevokeMode;
  observeWindowSec: number;

  // Account A (Primary tested Bot / member mailbox)
  accountA: AccountEndpointConfig;
  // Optional Account B (Comparison / cross-provider mailbox)
  accountB?: AccountEndpointConfig & { crossProvider: boolean };
  // Optional Public Mailbox comparison account (e.g. Tencent Exmail public mailbox vs member)
  publicMailboxAccount?: AccountEndpointConfig;
  // Optional CalDAV
  caldav?: CalDavConfig;
  // Optional OpenAPI
  openApi?: OpenApiConfig;

  // Trusted authserv-ids & explicit boundary proof for E1 checks
  trustedAuthservIds: string[];
  trustedBoundaryVerified: boolean;

  // Collected secrets & usernames for mandatory deep redaction across logs & reports
  secretsToRedact: string[];
  usernamesToRedact: string[];
}

export function parseDotEnv(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let value = trimmed.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    } else {
      const hashIdx = value.indexOf(' #');
      if (hashIdx !== -1) {
        value = value.slice(0, hashIdx).trim();
      }
    }
    if (key) {
      result[key] = value;
    }
  }
  return result;
}

export function loadEnvFile(envPath: string): Record<string, string> {
  const resolved = path.resolve(envPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Env file not found: ${resolved}`);
  }
  return parseDotEnv(fs.readFileSync(resolved, 'utf8'));
}

export function parseBoolEnv(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  return value.toLowerCase() === 'true' || value === '1';
}

export function parseIntEnv(value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}
