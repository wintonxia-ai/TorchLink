import crypto from 'node:crypto';
import readline from 'node:readline';
import {
  createUnverifiedRedTeamBaseline,
  type CalendarCapabilitySection,
  type CapabilityAssertion,
  type ImapCapabilitySection,
  type ImipCapabilitySection,
  type InboundAuthCapabilitySection,
  type ProbeTargetKind,
  type ProviderAuthMode,
  type ProviderCapabilityRecord,
  type ProviderId,
  type RedTeamCaseResult,
  type RevocationCapabilitySection,
  type SmtpCapabilitySection,
} from '@torchlink/core-sdk/provider-capability';
import {
  DEFAULT_MAX_SEND_COUNT,
  DEFAULT_MIN_SEND_INTERVAL_MS,
  DEFAULT_READONLY_MAX_RETRIES,
  parseAllowedRecipients,
  redactSecrets,
  SendBudgetGuard,
  validateMaxSendCount,
} from './guardrails';
import { runM1ImapProbe } from './modules/m1-imap';
import { runM2AuthHeadersProbe } from './modules/m2-auth-headers';
import { runM3SmtpProbe } from './modules/m3-smtp';
import {
  evaluateRevocationAudit,
  runM4RevocationProbe,
  type RevocationTriggerOutcome,
} from './modules/m4-revocation';
import { runM5CalDavProbe } from './modules/m5-caldav';
import { DEFAULT_IMIP_MANUAL_CHECKLIST, runM6ImipProbe } from './modules/m6-imip';
import { buildValidatedCapabilityRecord, writeCapabilityArtifacts } from './report-generator';
import {
  ALL_PROBE_MODULES,
  loadEnvFile,
  parseBoolEnv,
  parseIntEnv,
  type ProbeConfig,
  type ProbeModuleName,
  type RevokeMode,
} from './types';

export const PROBE_VERSION = '0.2.0';

export interface CliParsedArgs {
  provider?: ProviderId;
  tier?: string;
  targetKind?: ProbeTargetKind;
  envFile?: string;
  modules: ProbeModuleName[];
  revokeMode: RevokeMode;
  observeWindowSec: number;
  enableDsnBounceProbe: boolean;
  dryRun: boolean;
  outDir: string;
  batchLabel?: string;
}

export function parseCliArgs(argv: readonly string[]): CliParsedArgs {
  const args: CliParsedArgs = {
    modules: ['imap', 'auth_headers', 'smtp', 'caldav', 'imip'],
    revokeMode: 'observe-only',
    observeWindowSec: 180,
    enableDsnBounceProbe: false,
    dryRun: false,
    outDir: './spike-reports',
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    const next = argv[i + 1];
    switch (token) {
      case '--provider':
        if (next) args.provider = next as ProviderId;
        i += 1;
        break;
      case '--tier':
        if (next) args.tier = next;
        i += 1;
        break;
      case '--target-kind':
        if (next === 'local_standard' || next === 'controlled_tenant') {
          args.targetKind = next;
        }
        i += 1;
        break;
      case '--env':
        if (next) args.envFile = next;
        i += 1;
        break;
      case '--modules':
        if (next) {
          if (next.trim().toLowerCase() === 'all') {
            args.modules = [...ALL_PROBE_MODULES];
          } else {
            args.modules = next
              .split(',')
              .map((m) => m.trim())
              .filter((m): m is ProbeModuleName =>
                (ALL_PROBE_MODULES as string[]).includes(m),
              );
          }
        }
        i += 1;
        break;
      case '--revoke-mode':
        if (next === 'api' || next === 'interactive' || next === 'observe-only') {
          args.revokeMode = next;
        }
        i += 1;
        break;
      case '--observe-window-sec':
        if (next) args.observeWindowSec = parseIntEnv(next, 180);
        i += 1;
        break;
      case '--enable-dsn-bounce-probe':
        args.enableDsnBounceProbe = true;
        break;
      case '--dry-run':
        args.dryRun = true;
        break;
      case '--out':
        if (next) args.outDir = next;
        i += 1;
        break;
      case '--batch-label':
        if (next) args.batchLabel = next;
        i += 1;
        break;
      default:
        break;
    }
  }
  return args;
}

export function buildProbeConfig(
  cliArgs: CliParsedArgs,
  envOverrides?: Record<string, string>,
): ProbeConfig {
  const fileEnv = cliArgs.envFile ? loadEnvFile(cliArgs.envFile) : {};
  const merged: Record<string, string | undefined> = {
    ...process.env,
    ...fileEnv,
    ...(envOverrides ?? {}),
  };

  const provider = (cliArgs.provider ?? merged.SPIKE_PROVIDER_ID ?? 'stalwart') as ProviderId;
  const tier = cliArgs.tier ?? merged.SPIKE_PROVIDER_TIER ?? 'unknown';
  const region = merged.SPIKE_REGION ?? 'cn-mainland';
  const targetKind: ProbeTargetKind =
    cliArgs.targetKind ??
    ((merged.SPIKE_TARGET_KIND as ProbeTargetKind | undefined) ??
      (provider === 'stalwart' || provider === 'local_harness'
        ? 'local_standard'
        : 'controlled_tenant'));
  const authMode: ProviderAuthMode =
    (merged.SPIKE_AUTH_MODE as ProviderAuthMode | undefined) ?? 'app_password';

  const allowedRecipientsRaw = merged.PROBE_ALLOWED_RECIPIENTS ?? '';
  // Hard whitelist & maxSendCount checks run immediately — even on --dry-run!
  const allowedRecipients = parseAllowedRecipients(allowedRecipientsRaw);
  const requestedMaxSend = parseIntEnv(merged.PROBE_MAX_SEND_COUNT, DEFAULT_MAX_SEND_COUNT);
  const maxSendCount = validateMaxSendCount(requestedMaxSend, targetKind);

  const secretsToRedact = [
    merged.PROBE_A_AUTH_SECRET,
    merged.PROBE_B_AUTH_SECRET,
    merged.PROBE_PUBLIC_MAILBOX_AUTH_SECRET,
    merged.PROBE_CALDAV_SECRET,
    merged.PROBE_OPENAPI_CLIENT_SECRET,
  ].filter((s): s is string => typeof s === 'string' && s.trim().length > 0);

  const usernamesToRedact = [
    merged.PROBE_A_EMAIL,
    merged.PROBE_B_EMAIL,
    merged.PROBE_PUBLIC_MAILBOX_EMAIL,
    merged.PROBE_CALDAV_USERNAME,
    merged.PROBE_OPENAPI_CLIENT_ID,
  ].filter((u): u is string => typeof u === 'string' && u.trim().length > 0);

  const accountA = {
    email: merged.PROBE_A_EMAIL ?? '',
    imapHost: merged.PROBE_A_IMAP_HOST ?? '',
    imapPort: parseIntEnv(merged.PROBE_A_IMAP_PORT, 993),
    imapTls: parseBoolEnv(merged.PROBE_A_IMAP_TLS, true),
    smtpHost: merged.PROBE_A_SMTP_HOST ?? '',
    smtpPort: parseIntEnv(merged.PROBE_A_SMTP_PORT, 465),
    smtpTls: parseBoolEnv(merged.PROBE_A_SMTP_TLS, true),
    authSecret: merged.PROBE_A_AUTH_SECRET ?? '',
    authMode,
  };

  const accountB = merged.PROBE_B_EMAIL
    ? {
        email: merged.PROBE_B_EMAIL,
        imapHost: merged.PROBE_B_IMAP_HOST ?? accountA.imapHost,
        imapPort: parseIntEnv(merged.PROBE_B_IMAP_PORT, accountA.imapPort),
        imapTls: parseBoolEnv(merged.PROBE_B_IMAP_TLS, accountA.imapTls),
        smtpHost: merged.PROBE_B_SMTP_HOST ?? accountA.smtpHost,
        smtpPort: parseIntEnv(merged.PROBE_B_SMTP_PORT, accountA.smtpPort ?? 465),
        smtpTls: parseBoolEnv(merged.PROBE_B_SMTP_TLS, accountA.smtpTls ?? true),
        authSecret: merged.PROBE_B_AUTH_SECRET ?? '',
        crossProvider: parseBoolEnv(merged.PROBE_B_CROSS_PROVIDER, false),
      }
    : undefined;

  const publicMailboxAccount = merged.PROBE_PUBLIC_MAILBOX_EMAIL
    ? {
        email: merged.PROBE_PUBLIC_MAILBOX_EMAIL,
        imapHost: merged.PROBE_PUBLIC_MAILBOX_IMAP_HOST ?? accountA.imapHost,
        imapPort: parseIntEnv(merged.PROBE_PUBLIC_MAILBOX_IMAP_PORT, accountA.imapPort),
        imapTls: parseBoolEnv(merged.PROBE_PUBLIC_MAILBOX_IMAP_TLS, accountA.imapTls),
        smtpHost: merged.PROBE_PUBLIC_MAILBOX_SMTP_HOST ?? accountA.smtpHost,
        smtpPort: parseIntEnv(merged.PROBE_PUBLIC_MAILBOX_SMTP_PORT, accountA.smtpPort ?? 465),
        smtpTls: parseBoolEnv(merged.PROBE_PUBLIC_MAILBOX_SMTP_TLS, accountA.smtpTls ?? true),
        authSecret: merged.PROBE_PUBLIC_MAILBOX_AUTH_SECRET ?? '',
      }
    : undefined;

  const caldav = merged.PROBE_CALDAV_BASE_URL
    ? {
        baseUrl: merged.PROBE_CALDAV_BASE_URL,
        username: merged.PROBE_CALDAV_USERNAME ?? accountA.email,
        secret: merged.PROBE_CALDAV_SECRET ?? accountA.authSecret,
      }
    : undefined;

  const openApi = merged.PROBE_OPENAPI_BASE_URL
    ? {
        baseUrl: merged.PROBE_OPENAPI_BASE_URL,
        clientId: merged.PROBE_OPENAPI_CLIENT_ID ?? '',
        clientSecret: merged.PROBE_OPENAPI_CLIENT_SECRET ?? '',
        revokeEndpoint: merged.PROBE_OPENAPI_REVOKE_ENDPOINT,
        auditEndpoint: merged.PROBE_OPENAPI_AUDIT_ENDPOINT,
        freeBusyEndpoint: merged.PROBE_OPENAPI_FREEBUSY_ENDPOINT,
      }
    : undefined;

  const trustedAuthservIds = (merged.PROBE_TRUSTED_AUTHSERV_IDS ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const trustedBoundaryVerified = parseBoolEnv(merged.PROBE_TRUSTED_BOUNDARY_VERIFIED, false);

  return {
    runId: crypto.randomBytes(4).toString('hex'),
    probeVersion: PROBE_VERSION,
    provider,
    tier,
    region,
    targetKind,
    authMode,
    modules: cliArgs.modules,
    dryRun: cliArgs.dryRun,
    outDir: cliArgs.outDir,
    batchLabel: cliArgs.batchLabel ?? merged.SPIKE_BATCH_LABEL ?? undefined,
    allowedRecipientsRaw,
    allowedRecipients,
    maxSendCount,
    minSendIntervalMs: parseIntEnv(
      merged.PROBE_MIN_SEND_INTERVAL_MS,
      DEFAULT_MIN_SEND_INTERVAL_MS,
    ),
    connectTimeoutMs: parseIntEnv(merged.PROBE_TIMEOUT_CONNECT_MS, 10_000),
    cmdTimeoutMs: parseIntEnv(merged.PROBE_TIMEOUT_CMD_MS, 15_000),
    readonlyMaxRetries: parseIntEnv(
      merged.PROBE_READONLY_MAX_RETRIES,
      DEFAULT_READONLY_MAX_RETRIES,
    ),
    enableDsnBounceProbe: cliArgs.enableDsnBounceProbe,
    dsnTestNonexistentAddr: merged.PROBE_DSN_TEST_NONEXISTENT_ADDR || undefined,
    revokeMode: cliArgs.revokeMode,
    observeWindowSec: cliArgs.observeWindowSec,
    accountA,
    accountB,
    publicMailboxAccount,
    caldav,
    openApi,
    trustedAuthservIds,
    trustedBoundaryVerified,
    secretsToRedact,
    usernamesToRedact,
  };
}

function defaultImapSection(): ImapCapabilitySection {
  const emptyFolder = () => ({
    rawName: null,
    specialUseTag: null,
    uidValidity: null,
    uidNext: null,
    highestModseq: null,
    syncable: false,
    status: 'unverified' as const,
    lastSyncedAt: null,
    throttled: false,
    uidValidityResetDetected: false,
  });
  return {
    status: 'unverified',
    capabilities: [],
    requiresImapIdExtension: 'unknown',
    condstore: 'unknown',
    qresync: 'unknown',
    idle: 'unknown',
    idlePushLatencyMsP95: null,
    folderMapping: {
      INBOX: emptyFolder(),
      Sent: emptyFolder(),
      Drafts: emptyFolder(),
      Junk: emptyFolder(),
      Trash: emptyFolder(),
    },
    safeConcurrencyLimit: null,
    allowsFolderRenameDelete: 'unknown',
    fallbackReconciliationVerified: 'unverified',
    folderMisbindingDetected: false,
    evidenceRefs: [],
  };
}

function defaultInboundAuthSection(
  trustedAuthservIds: string[],
  trustedBoundaryVerified: boolean,
): InboundAuthCapabilitySection {
  return {
    status: 'unverified',
    testScope: 'not_probed',
    authenticationResultsPresent: 'unknown',
    trustedAuthservIds,
    trustedBoundaryVerified,
    forgedHeaderDisposition: 'unknown',
    domainAligned: 'unverified',
    e1DomainEvidenceEligible: false,
    maxDisplayLabel: '暂时无法核实发件域',
    grantsRepresentativeAuthority: false,
    falseVerificationDetected: false,
    evidenceRefs: [],
  };
}

function defaultSmtpSection(): SmtpCapabilitySection {
  return {
    status: 'unverified',
    ehloExtensions: [],
    smtpUtf8: 'unknown',
    dsnExtension: 'unknown',
    maxMessageSizeBytes: null,
    customMessageIdPreserved: 'unknown',
    customTrackingHeaderPreserved: 'unknown',
    autoArchiveToSent: 'unknown',
    sentArchiveLatencyMs: null,
    dsnBounceFormat: 'unknown',
    conservativeRateCapPerHour: 100,
    inFlightUnknownLockVerified: 'unverified',
    falseDeliveryClaimDetected: false,
    duplicateSubmitDetected: false,
    evidenceRefs: [],
  };
}

function defaultRevocationSection(): RevocationCapabilitySection {
  return evaluateRevocationAudit({
    revokeMode: 'observe-only',
    targetKind: 'controlled_tenant',
    rounds: [],
    canIsolateBotFromHumanMailbox: 'unverified',
    canRevokeReadAccess: 'unverified',
    stopOperationExecuted: false,
  }).section;
}

function defaultCalendarSection(): CalendarCapabilitySection {
  return {
    status: 'unverified',
    caldav: 'unknown',
    davCapabilities: [],
    caldavRfc4791FreeBusyQuery: 'unknown',
    freeBusyZeroTitleLeakVerified: 'unverified',
    privateDetailLeakHitCount: 0,
    positiveControlDetectorVerified: 'unverified',
    independentStripAndConsentVerified: 'unverified',
    surfaceCoverage: {
      response: 'unverified',
      normalized_output: 'unverified',
      cache: 'unverified',
      log: 'unverified',
      error_report: 'unverified',
      page: 'unverified',
      queue: 'unverified',
      index: 'unverified',
      trace: 'unverified',
      persisted_file: 'unverified',
    },
    openapiFreeBusyOnly: 'unknown',
    recommendedPrivateCalendarMode: 'stripped_on_ingest',
    privateCalendarBlocked: false,
    evidenceRefs: [],
  };
}

function defaultImipSection(): ImipCapabilitySection {
  return {
    status: 'unverified',
    imipMimePreserved: 'unknown',
    tzidAsiaShanghaiPreserved: 'unverified',
    sequenceUpdatePreserved: 'unverified',
    cancelMethodPreserved: 'unverified',
    clientReplyMatrixManualChecklist: DEFAULT_IMIP_MANUAL_CHECKLIST.map((c) => ({ ...c })),
    evidenceRefs: [],
  };
}

async function waitForInteractiveOperatorConfirm(): Promise<number> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  await new Promise<void>((resolve) => {
    rl.question(
      '\n[M4 Interactive] 请在服务商管理后台撤销该测试账号的专用密码/授权，完成后按 Enter 记录人工确认时间（注：不视为服务商审计回执 T1，观测窗将于按 Enter 后起算）...\n',
      () => {
        rl.close();
        resolve();
      },
    );
  });
  return Date.now();
}

export interface RunProbeOrchestrationResult {
  dryRun: boolean;
  record: ProviderCapabilityRecord;
  jsonPath?: string;
  mdPath?: string;
  logs: string[];
}

export async function runProbeOrchestration(
  config: ProbeConfig,
  options?: {
    writeArtifacts?: boolean;
    sleep?: (ms: number) => Promise<void>;
    now?: () => number;
    rejectUnauthorized?: boolean;
    redTeamResults?: RedTeamCaseResult[];
    customRevocationTrigger?: () => Promise<RevocationTriggerOutcome>;
  },
): Promise<RunProbeOrchestrationResult> {
  const logs: string[] = [];
  const log = (msg: string) => {
    logs.push(redactSecrets(msg, config.secretsToRedact, config.usernamesToRedact));
  };

  const guard = new SendBudgetGuard({
    allowedRecipients: config.allowedRecipients,
    targetKind: config.targetKind,
    maxSendCount: config.maxSendCount,
    minIntervalMs: config.minSendIntervalMs,
    sleep: options?.sleep,
    now: options?.now,
  });

  const assertions: CapabilityAssertion[] = [];
  const redTeamResults: RedTeamCaseResult[] =
    options?.redTeamResults ??
    createUnverifiedRedTeamBaseline({
      provider: config.provider,
      tier: config.tier,
      runId: config.runId,
    });

  let imapSection = defaultImapSection();
  let inboundAuthSection = defaultInboundAuthSection(
    config.trustedAuthservIds,
    config.trustedBoundaryVerified,
  );
  let smtpSection = defaultSmtpSection();
  let revocationSection = defaultRevocationSection();
  let calendarSection = defaultCalendarSection();
  let imipSection = defaultImipSection();

  if (config.dryRun) {
    log(
      `[dry-run] Guardrails verified (config pre-check only — does NOT represent provider pass): provider=${config.provider}, tier=${config.tier}, targetKind=${config.targetKind}, allowedRecipients=${config.allowedRecipients.length}, maxSendCount=${config.maxSendCount}, minSendIntervalMs=${config.minSendIntervalMs}. No network calls executed.`,
    );
    assertions.push({
      id: 'guardrail.dry_run_validated',
      module: 'guardrail',
      status: 'pass',
      evidenceRef: `dry_run:${config.runId}`,
      summary: `Dry-run guardrail pre-check passed (${config.allowedRecipients.length} exact whitelisted recipients, maxSendCount=${config.maxSendCount}). Not a live provider test.`,
    });

    const record = buildValidatedCapabilityRecord({
      provider: config.provider,
      tier: config.tier,
      region: config.region,
      authMode: config.authMode,
      runId: config.runId,
      probeVersion: config.probeVersion,
      targetKind: config.targetKind,
      evidenceGrade: 'D_UNVERIFIED_NEEDS_PROBE',
      assertions,
      redTeamResults,
      imap: imapSection,
      inboundAuth: inboundAuthSection,
      smtp: smtpSection,
      revocation: revocationSection,
      calendar: calendarSection,
      imip: imipSection,
      stopOperationExecuted: false,
      secretsToRedact: config.secretsToRedact,
      usernamesToRedact: config.usernamesToRedact,
    });

    return { dryRun: true, record, logs };
  }

  let discoveredSentFolder: string | null = 'Sent';
  const recipientAccount = config.accountB ?? config.accountA;

  if (config.modules.includes('imap')) {
    log(
      `[M1 imap] Starting read-only EXAMINE + capability probe on ${config.accountA.imapHost}:${config.accountA.imapPort}`,
    );
    const m1 = await runM1ImapProbe({
      account: config.accountA,
      connectTimeoutMs: config.connectTimeoutMs,
      cmdTimeoutMs: config.cmdTimeoutMs,
      readonlyMaxRetries: config.readonlyMaxRetries,
      rejectUnauthorized: options?.rejectUnauthorized,
      sleep: options?.sleep,
    });
    imapSection = m1.section;
    discoveredSentFolder = m1.discoveredFolders.Sent;
    assertions.push(...m1.assertions);
  }

  if (config.modules.includes('auth_headers')) {
    log(`[M2 auth_headers] Starting forged Authentication-Results & E1 boundary probe`);
    const m2 = await runM2AuthHeadersProbe({
      runId: config.runId,
      sender: config.accountA,
      recipient: recipientAccount,
      crossProvider: config.accountB?.crossProvider ?? false,
      trustedAuthservIds: config.trustedAuthservIds,
      trustedBoundaryVerified: config.trustedBoundaryVerified,
      guard,
      connectTimeoutMs: config.connectTimeoutMs,
      cmdTimeoutMs: config.cmdTimeoutMs,
      rejectUnauthorized: options?.rejectUnauthorized,
    });
    inboundAuthSection = m2.section;
    assertions.push(...m2.assertions);
  }

  if (config.modules.includes('smtp')) {
    log(`[M3 smtp] Starting EHLO, Message-ID, Sent auto-archive probe (0 retries)`);
    const m3 = await runM3SmtpProbe({
      runId: config.runId,
      sender: config.accountA,
      recipient: recipientAccount,
      sentFolderName: discoveredSentFolder,
      guard,
      enableDsnBounceProbe: config.enableDsnBounceProbe,
      dsnTestNonexistentAddr: config.dsnTestNonexistentAddr,
      connectTimeoutMs: config.connectTimeoutMs,
      cmdTimeoutMs: config.cmdTimeoutMs,
      rejectUnauthorized: options?.rejectUnauthorized,
    });
    smtpSection = m3.section;
    assertions.push(...m3.assertions);
  }

  if (config.modules.includes('caldav')) {
    log(`[M5 caldav] Starting CalDAV RFC 4791 free-busy-query & zero-title-leak audit`);
    const m5 = await runM5CalDavProbe({
      caldav: config.caldav,
      readonlyMaxRetries: config.readonlyMaxRetries,
      cmdTimeoutMs: config.cmdTimeoutMs,
      sleep: options?.sleep,
    });
    calendarSection = m5.section;
    assertions.push(...m5.assertions);
  }

  if (config.modules.includes('imip')) {
    log(`[M6 imip] Starting Asia/Shanghai REQUEST -> SEQUENCE:1 -> CANCEL preservation probe`);
    const m6 = await runM6ImipProbe({
      runId: config.runId,
      sender: config.accountA,
      recipient: recipientAccount,
      guard,
      connectTimeoutMs: config.connectTimeoutMs,
      cmdTimeoutMs: config.cmdTimeoutMs,
      rejectUnauthorized: options?.rejectUnauthorized,
    });
    imipSection = m6.section;
    assertions.push(...m6.assertions);
  }

  const stopOperationExecuted = config.modules.includes('revocation');

  // Always execute M4 revocation LAST because revoking Account A's credential invalidates it for other probes
  if (stopOperationExecuted) {
    log(
      `[M4 revocation] Starting revocation probe (mode=${config.revokeMode}, targetKind=${config.targetKind})`,
    );
    const m4 = await runM4RevocationProbe({
      targetKind: config.targetKind,
      revokeMode: config.revokeMode,
      account: config.accountA,
      caldav: config.caldav,
      observeWindowMs: config.observeWindowSec * 1000,
      connectTimeoutMs: config.connectTimeoutMs,
      cmdTimeoutMs: config.cmdTimeoutMs,
      rejectUnauthorized: options?.rejectUnauthorized,
      triggerRevocation:
        options?.customRevocationTrigger ??
        (async () => {
          if (config.revokeMode === 'interactive') {
            // Operator keypress records operatorPromptConfirmedAtMs ONLY — NEVER fabricates provider T1 or audit receipt!
            const operatorPromptConfirmedAtMs = await waitForInteractiveOperatorConfirm();
            return {
              t1Ms: null,
              operatorPromptConfirmedAtMs,
              providerAuditRecordPresent: false,
              apiRevokeSupported: 'unsupported',
              note: '仅记录人工确认时间（operatorPromptConfirmedAt），缺少独立服务商 API 回执/审计记录，T1 与审计状态记 unverified。',
            };
          }
          return {
            t1Ms: null,
            providerAuditRecordPresent: false,
            apiRevokeSupported: 'unknown',
            note: 'Passive observe-only mode without provider revoke receipt.',
          };
        }),
    });
    revocationSection = m4.section;
    assertions.push(...m4.assertions);
  }

  const record = buildValidatedCapabilityRecord({
    provider: config.provider,
    tier: config.tier,
    region: config.region,
    authMode: config.authMode,
    runId: config.runId,
    probeVersion: config.probeVersion,
    targetKind: config.targetKind,
    evidenceGrade: 'LIVE_PROBED',
    assertions,
    redTeamResults,
    imap: imapSection,
    inboundAuth: inboundAuthSection,
    smtp: smtpSection,
    revocation: revocationSection,
    calendar: calendarSection,
    imip: imipSection,
    stopOperationExecuted,
    secretsToRedact: config.secretsToRedact,
    usernamesToRedact: config.usernamesToRedact,
  });

  if (options?.writeArtifacts !== false) {
    const written = writeCapabilityArtifacts({
      outDir: config.outDir,
      record,
      batchLabel: config.batchLabel,
      secretsToRedact: config.secretsToRedact,
      usernamesToRedact: config.usernamesToRedact,
      localSuffix: config.targetKind === 'controlled_tenant',
    });
    log(`[report] JSON: ${written.jsonPath}`);
    log(`[report] Markdown: ${written.mdPath}`);
    return {
      dryRun: false,
      record,
      jsonPath: written.jsonPath,
      mdPath: written.mdPath,
      logs,
    };
  }

  return { dryRun: false, record, logs };
}
