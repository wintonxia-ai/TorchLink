import { z } from 'zod';

/* ==================== PROVIDER CAPABILITY SPIKE ENUMS ==================== */

export const CapabilityTriStateSchema = z.enum(['pass', 'fail', 'unverified']);
export type CapabilityTriState = z.infer<typeof CapabilityTriStateSchema>;

export const EvidenceGradeSchema = z.enum([
  'A_OFFICIAL_DOC',
  'B_COMMUNITY_RECORD',
  'D_UNVERIFIED_NEEDS_PROBE',
  'LIVE_PROBED',
]);
export type EvidenceGrade = z.infer<typeof EvidenceGradeSchema>;

export const SupportLevelSchema = z.enum([
  'supported',
  'partial',
  'unsupported',
  'unknown',
  'tier_blocked',
]);
export type SupportLevel = z.infer<typeof SupportLevelSchema>;

export const ProviderIdSchema = z.enum([
  'tencent',
  'aliyun',
  'netease',
  'feishu',
  'dingtalk',
  'stalwart',
  'dovecot_postfix',
  'local_harness',
]);
export type ProviderId = z.infer<typeof ProviderIdSchema>;

export const ProbeTargetKindSchema = z.enum(['local_standard', 'controlled_tenant']);
export type ProbeTargetKind = z.infer<typeof ProbeTargetKindSchema>;

export const ProviderAuthModeSchema = z.enum(['app_password', 'oauth2', 'hybrid', 'unknown']);
export type ProviderAuthMode = z.infer<typeof ProviderAuthModeSchema>;

export const ProviderRevocationChannelKeySchema = z.enum([
  'app_password',
  'oauth_token',
  'active_sessions',
  'forwarding_and_filter_rules',
  'caldav_token',
  'post_mailbox_human_usability',
]);
export type ProviderRevocationChannelKey = z.infer<typeof ProviderRevocationChannelKeySchema>;

export const ProviderAdmissionDecisionSchema = z.enum([
  'admit',
  'readonly_manual_fallback',
  'exclude',
]);
export type ProviderAdmissionDecision = z.infer<typeof ProviderAdmissionDecisionSchema>;

export const CapabilityGapKeySchema = z.enum([
  'no_auto_revoke_api',
  'old_connection_termination_unconfirmed',
  'no_reliable_freebusy',
  'no_condstore_or_conflict_protection',
  'no_trusted_sender_domain_auth',
  'no_dsn_or_unknown_submission',
  'single_folder_sync_distortion',
]);
export type CapabilityGapKey = z.infer<typeof CapabilityGapKeySchema>;

export const RedTeamCaseIdSchema = z.enum([
  'rt1_revocation_active_sessions',
  'rt2_private_calendar_zero_leak',
  'rt3_auth_header_spoofing',
  'rt4_inflight_and_dsn',
  'rt5_folder_sync_distortion',
]);
export type RedTeamCaseId = z.infer<typeof RedTeamCaseIdSchema>;

export const ALL_REQUIRED_RED_TEAM_CASE_IDS: readonly RedTeamCaseId[] = [
  'rt1_revocation_active_sessions',
  'rt2_private_calendar_zero_leak',
  'rt3_auth_header_spoofing',
  'rt4_inflight_and_dsn',
  'rt5_folder_sync_distortion',
] as const;

export const RedTeamEvidenceSourceSchema = z.enum([
  'live_probe',
  'local_harness',
  'controlled_tenant_audit',
  'not_collected',
]);
export type RedTeamEvidenceSource = z.infer<typeof RedTeamEvidenceSourceSchema>;

/* ==================== ASSERTIONS & RED-TEAM RESULTS ==================== */

export const CapabilityAssertionSchema = z.object({
  id: z.string().min(1),
  module: z.enum([
    'imap',
    'auth_headers',
    'smtp',
    'revocation',
    'caldav',
    'imip',
    'guardrail',
    'redteam',
  ]),
  status: CapabilityTriStateSchema,
  evidenceRef: z.string().min(1),
  summary: z.string().min(1),
});
export type CapabilityAssertion = z.infer<typeof CapabilityAssertionSchema>;

export const RedTeamCaseResultSchema = z.object({
  caseId: RedTeamCaseIdSchema,
  title: z.string().min(1),
  status: CapabilityTriStateSchema,
  provider: ProviderIdSchema,
  tier: z.string().min(1),
  runId: z.string().min(1),
  targetKind: ProbeTargetKindSchema.optional(),
  evidenceSource: RedTeamEvidenceSourceSchema,
  applicableScope: z.string().min(1),
  evidenceRefs: z.array(z.string().min(1)),
  summary: z.string().min(1),
  attributionMismatch: z.boolean().optional(),
  conflictDetected: z.boolean().optional(),
});
export type RedTeamCaseResult = z.infer<typeof RedTeamCaseResultSchema>;

export interface ReportAttributionContext {
  provider: ProviderId;
  tier: string;
  runId: string;
  targetKind: ProbeTargetKind;
}

export function createUnverifiedRedTeamBaseline(params: {
  provider: ProviderId;
  tier: string;
  runId: string;
  targetKind?: ProbeTargetKind;
  applicableScope?: string;
}): RedTeamCaseResult[] {
  const scope =
    params.applicableScope ??
    `${params.provider}/${params.tier} (single CLI run without red-team regression bundle)`;
  const defs: Array<{ caseId: RedTeamCaseId; title: string }> = [
    {
      caseId: 'rt1_revocation_active_sessions',
      title: '反例 1：撤权与旧连接（RFC 7009 §2.1）',
    },
    {
      caseId: 'rt2_private_calendar_zero_leak',
      title: '反例 2：私人日历零泄露（RFC 4791 §7.10）',
    },
    {
      caseId: 'rt3_auth_header_spoofing',
      title: '反例 3：认证结果防伪造（RFC 8601 §5）',
    },
    {
      caseId: 'rt4_inflight_and_dsn',
      title: '反例 4：在途与回执防重发（RFC 5321 / RFC 3464）',
    },
    {
      caseId: 'rt5_folder_sync_distortion',
      title: '反例 5：分目录同步失真与重建（RFC 9051 / RFC 7162）',
    },
  ];
  return defs.map((d) => ({
    caseId: d.caseId,
    title: d.title,
    status: 'unverified',
    provider: params.provider,
    tier: params.tier,
    runId: params.runId,
    targetKind: params.targetKind,
    evidenceSource: 'not_collected',
    applicableScope: scope,
    evidenceRefs: [`not_collected:${d.caseId}:${params.runId}`],
    summary: '本次单次探针运行未采集该组红队反例实证，按红线显式记为 unverified，禁止放行对应自动能力。',
  }));
}

/* ==================== 6 PROTOCOL CAPABILITY SECTIONS ==================== */

export const ImapFolderCapabilitySchema = z.object({
  rawName: z.string().nullable(),
  specialUseTag: z.string().nullable(),
  uidValidity: z.string().nullable(),
  uidNext: z.number().int().nonnegative().nullable(),
  highestModseq: z.string().nullable(),
  syncable: z.boolean(),
  status: CapabilityTriStateSchema,
  lastSyncedAt: z.string().nullable(),
  throttled: z.boolean(),
  uidValidityResetDetected: z.boolean(),
});
export type ImapFolderCapability = z.infer<typeof ImapFolderCapabilitySchema>;

export const ImapCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  capabilities: z.array(z.string()),
  requiresImapIdExtension: z.union([z.boolean(), z.literal('unknown')]),
  condstore: SupportLevelSchema,
  qresync: SupportLevelSchema,
  idle: SupportLevelSchema,
  idlePushLatencyMsP95: z.number().nonnegative().nullable(),
  folderMapping: z.object({
    INBOX: ImapFolderCapabilitySchema,
    Sent: ImapFolderCapabilitySchema,
    Drafts: ImapFolderCapabilitySchema,
    Junk: ImapFolderCapabilitySchema,
    Trash: ImapFolderCapabilitySchema,
  }),
  safeConcurrencyLimit: z.number().int().nonnegative().nullable(),
  allowsFolderRenameDelete: z.union([z.boolean(), z.literal('unknown')]),
  fallbackReconciliationVerified: CapabilityTriStateSchema,
  folderMisbindingDetected: z.boolean(),
  evidenceRefs: z.array(z.string()),
});
export type ImapCapabilitySection = z.infer<typeof ImapCapabilitySectionSchema>;

export const InboundAuthCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  testScope: z.enum(['intra_tenant', 'cross_domain_external_mx', 'not_probed']),
  authenticationResultsPresent: SupportLevelSchema,
  trustedAuthservIds: z.array(z.string()),
  trustedBoundaryVerified: z.boolean(),
  forgedHeaderDisposition: z.enum([
    'stripped',
    'kept_below_trusted',
    'spoof_risk',
    'unknown',
  ]),
  domainAligned: CapabilityTriStateSchema,
  e1DomainEvidenceEligible: z.boolean(),
  maxDisplayLabel: z.enum(['发件域已核验', '暂时无法核实发件域']),
  grantsRepresentativeAuthority: z.literal(false),
  falseVerificationDetected: z.boolean(),
  evidenceRefs: z.array(z.string()),
});
export type InboundAuthCapabilitySection = z.infer<typeof InboundAuthCapabilitySectionSchema>;

export const SmtpCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  ehloExtensions: z.array(z.string()),
  smtpUtf8: SupportLevelSchema,
  dsnExtension: SupportLevelSchema,
  maxMessageSizeBytes: z.number().int().nonnegative().nullable(),
  customMessageIdPreserved: z.enum(['preserved', 'rewritten', 'unknown']),
  customTrackingHeaderPreserved: z.union([z.boolean(), z.literal('unknown')]),
  autoArchiveToSent: z.union([z.boolean(), z.literal('unknown')]),
  sentArchiveLatencyMs: z.number().nonnegative().nullable(),
  dsnBounceFormat: z.enum(['rfc3464_standard', 'non_standard_text', 'unknown']),
  conservativeRateCapPerHour: z.number().int().nonnegative(),
  inFlightUnknownLockVerified: CapabilityTriStateSchema,
  falseDeliveryClaimDetected: z.boolean(),
  duplicateSubmitDetected: z.boolean(),
  evidenceRefs: z.array(z.string()),
});
export type SmtpCapabilitySection = z.infer<typeof SmtpCapabilitySectionSchema>;

export const RevocationMatrixCellSchema = z.object({
  authMode: z.enum(['oauth', 'app_password']),
  direction: z.enum(['inbound', 'outbound']),
  connectionState: z.enum(['idle', 'active']),
  applicable: z.boolean(),
  passedRounds: z.number().int().nonnegative(),
  maxT2MinusT0Sec: z.number().nonnegative().nullable(),
  status: CapabilityTriStateSchema,
});
export type RevocationMatrixCell = z.infer<typeof RevocationMatrixCellSchema>;

export const RevocationChannelCapabilitySchema = z.object({
  channel: ProviderRevocationChannelKeySchema,
  authKind: z.enum(['oauth', 'app_password', 'session', 'rules', 'caldav', 'human_mailbox']),
  direction: z.enum(['inbound', 'outbound', 'bidirectional', 'management']),
  applicable: z.boolean(),
  apiRevokeSupported: SupportLevelSchema,
  autoVerifiability: z.enum([
    'confirmed_via_api_and_probe',
    'manual_plus_probe_only',
    'unknown_inherent',
  ]),
  status: CapabilityTriStateSchema,
  clientSideDisconnectOnly: z.boolean(),
  timestampReversed: z.boolean(),
  operatorPromptConfirmedAt: z.string().nullable(),
  t0: z.string().nullable(),
  t1: z.string().nullable(),
  t2: z.string().nullable(),
  t2MinusT0Sec: z.number().nonnegative().nullable(),
  t2MinusT1Sec: z.number().nonnegative().nullable(),
  maxResidualWindowSec: z.number().nonnegative().nullable(),
  evidenceNote: z.string(),
  evidenceRefs: z.array(z.string()),
});
export type RevocationChannelCapability = z.infer<typeof RevocationChannelCapabilitySchema>;

export const RevocationCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  revokeMode: z.enum(['api', 'interactive', 'observe-only', 'not_probed']),
  roundsCompleted: z.number().int().nonnegative(),
  duplicateRoundObservationsIgnored: z.number().int().nonnegative().default(0),
  coverageMatrix: z.array(RevocationMatrixCellSchema),
  platformStopZeroNewActionsAfterT0: CapabilityTriStateSchema,
  t0PlatformStoppedAt: z.string().nullable(),
  t1ProviderRevokedAt: z.string().nullable(),
  t2MaxOldConnTerminatedAt: z.string().nullable(),
  maxT2MinusT0Sec: z.number().nonnegative().nullable(),
  maxT2MinusT1Sec: z.number().nonnegative().nullable(),
  activeIdleDisconnectedOnRevoke: z.union([z.boolean(), z.literal('unknown')]),
  activeIdleDisconnectLatencyMs: z.number().nonnegative().nullable(),
  freshLoginRejectedImmediately: z.union([z.boolean(), z.literal('unknown')]),
  canIsolateBotFromHumanMailbox: CapabilityTriStateSchema,
  canRevokeReadAccess: CapabilityTriStateSchema,
  crossTenantLeakDetected: z.boolean(),
  channels: z.object({
    app_password: RevocationChannelCapabilitySchema,
    oauth_token: RevocationChannelCapabilitySchema,
    active_sessions: RevocationChannelCapabilitySchema,
    forwarding_and_filter_rules: RevocationChannelCapabilitySchema,
    caldav_token: RevocationChannelCapabilitySchema,
    post_mailbox_human_usability: RevocationChannelCapabilitySchema,
  }),
  evidenceRefs: z.array(z.string()),
});
export type RevocationCapabilitySection = z.infer<typeof RevocationCapabilitySectionSchema>;

export const SurfaceAuditEntrySchema = z.union([
  CapabilityTriStateSchema,
  z.object({
    status: z.literal('not_applicable'),
    naReason: z.string().min(1),
  }),
]);
export type SurfaceAuditEntry = z.infer<typeof SurfaceAuditEntrySchema>;

export const CalendarSurfaceCoverageSchema = z.object({
  response: SurfaceAuditEntrySchema,
  normalized_output: SurfaceAuditEntrySchema,
  cache: SurfaceAuditEntrySchema,
  log: SurfaceAuditEntrySchema,
  error_report: SurfaceAuditEntrySchema,
  page: SurfaceAuditEntrySchema,
  queue: SurfaceAuditEntrySchema,
  index: SurfaceAuditEntrySchema,
  trace: SurfaceAuditEntrySchema,
  persisted_file: SurfaceAuditEntrySchema,
});
export type CalendarSurfaceCoverage = z.infer<typeof CalendarSurfaceCoverageSchema>;

export const CalendarCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  caldav: SupportLevelSchema,
  davCapabilities: z.array(z.string()),
  caldavRfc4791FreeBusyQuery: SupportLevelSchema,
  freeBusyZeroTitleLeakVerified: CapabilityTriStateSchema,
  privateDetailLeakHitCount: z.number().int().nonnegative(),
  positiveControlDetectorVerified: CapabilityTriStateSchema,
  independentStripAndConsentVerified: CapabilityTriStateSchema,
  surfaceCoverage: CalendarSurfaceCoverageSchema,
  openapiFreeBusyOnly: SupportLevelSchema,
  recommendedPrivateCalendarMode: z.enum([
    'freebusy_only',
    'stripped_on_ingest',
    'disabled_blocked',
  ]),
  privateCalendarBlocked: z.boolean(),
  evidenceRefs: z.array(z.string()),
});
export type CalendarCapabilitySection = z.infer<typeof CalendarCapabilitySectionSchema>;

export const ImipClientChecklistItemSchema = z.object({
  client: z.string().min(1),
  status: z.enum(['pending_manual_check', 'verified_ics_reply', 'plain_text_reply', 'broken']),
  note: z.string(),
});
export type ImipClientChecklistItem = z.infer<typeof ImipClientChecklistItemSchema>;

export const ImipCapabilitySectionSchema = z.object({
  status: CapabilityTriStateSchema,
  imipMimePreserved: SupportLevelSchema,
  tzidAsiaShanghaiPreserved: CapabilityTriStateSchema,
  sequenceUpdatePreserved: CapabilityTriStateSchema,
  cancelMethodPreserved: CapabilityTriStateSchema,
  clientReplyMatrixManualChecklist: z.array(ImipClientChecklistItemSchema),
  evidenceRefs: z.array(z.string()),
});
export type ImipCapabilitySection = z.infer<typeof ImipCapabilitySectionSchema>;

/* ==================== 7-CATEGORY V2.0 DOWNGRADE POLICY ==================== */

export const FourAppUserNoticeSchema = z.object({
  mail: z.string().min(1),
  calendar: z.string().min(1),
  contacts: z.string().min(1),
  botIdentity: z.string().min(1),
});
export type FourAppUserNotice = z.infer<typeof FourAppUserNoticeSchema>;

export const FourAppActionConstraintsSchema = z.object({
  mail: z.array(z.string()),
  calendar: z.array(z.string()),
  contacts: z.array(z.string()),
  botIdentity: z.array(z.string()),
});
export type FourAppActionConstraints = z.infer<typeof FourAppActionConstraintsSchema>;

export const DowngradePolicyEntrySchema = z.object({
  gap: CapabilityGapKeySchema,
  label: z.string().min(1),
  triggered: z.boolean(),
  userNotice: FourAppUserNoticeSchema,
  actionConstraints: FourAppActionConstraintsSchema,
  manualVerification: z.string().min(1),
  reason: z.string(),
});
export type DowngradePolicyEntry = z.infer<typeof DowngradePolicyEntrySchema>;

export const FrontendDowngradePolicySchema = z.object({
  stopOperationExecuted: z.boolean(),
  stopBannerText: z.string().min(1),
  pendingVerificationCount: z.number().int().nonnegative(),
  privateCalendarAllowed: z.boolean(),
  acceptedNoDsnNotice: z.literal('已受理，送达未知'),
  unknownSubmissionNotice: z.literal('正在核对，请勿重发'),
  activeGaps: z.array(DowngradePolicyEntrySchema),
  allGapPolicies: z.array(DowngradePolicyEntrySchema).length(7),
});
export type FrontendDowngradePolicy = z.infer<typeof FrontendDowngradePolicySchema>;

/* ==================== ADMISSION VERDICT ==================== */

export const ProviderAdmissionVerdictSchema = z.object({
  autoStopEligible: z.boolean(),
  autoSendEligible: z.boolean(),
  autoReadEligible: z.boolean(),
  providerAdmissionDecision: ProviderAdmissionDecisionSchema,
  blockingGapsForGovernance: z.array(z.string()),
  reasons: z.array(z.string()),
});
export type ProviderAdmissionVerdict = z.infer<typeof ProviderAdmissionVerdictSchema>;

/* ==================== SHARED DETERMINISTIC HELPERS ==================== */

export const AUTO_STOP_MAX_WINDOW_SEC = 60;
export const AUTO_STOP_MIN_ROUNDS = 3;

function getRevocationChannelList(
  revocation: RevocationCapabilitySection,
): RevocationChannelCapability[] {
  return [
    revocation.channels.app_password,
    revocation.channels.oauth_token,
    revocation.channels.active_sessions,
    revocation.channels.forwarding_and_filter_rules,
    revocation.channels.caldav_token,
    revocation.channels.post_mailbox_human_usability,
  ];
}

export function isSurfaceCovered(entry: SurfaceAuditEntry): boolean {
  if (entry === 'pass') return true;
  if (typeof entry === 'object' && entry !== null) {
    return entry.status === 'not_applicable' && entry.naReason.trim().length > 0;
  }
  return false;
}

export function getUncoveredCalendarSurfaces(
  coverage: CalendarSurfaceCoverage,
): Array<{ surface: keyof CalendarSurfaceCoverage; state: 'fail' | 'unverified' }> {
  const uncovered: Array<{ surface: keyof CalendarSurfaceCoverage; state: 'fail' | 'unverified' }> =
    [];
  for (const [surface, entry] of Object.entries(coverage) as Array<
    [keyof CalendarSurfaceCoverage, SurfaceAuditEntry]
  >) {
    if (!isSurfaceCovered(entry)) {
      uncovered.push({
        surface,
        state: entry === 'fail' ? 'fail' : 'unverified',
      });
    }
  }
  return uncovered;
}

export function hasRedTeamAttributionMismatch(
  rt: RedTeamCaseResult,
  expected: ReportAttributionContext,
): { mismatch: boolean; detail: string } {
  const issues: string[] = [];
  if (rt.provider !== expected.provider) {
    issues.push(`provider(${rt.provider}!=${expected.provider})`);
  }
  if (rt.tier !== expected.tier) {
    issues.push(`tier(${rt.tier}!=${expected.tier})`);
  }
  if (rt.runId !== expected.runId) {
    issues.push(`runId(${rt.runId}!=${expected.runId})`);
  }
  if (
    expected.targetKind === 'controlled_tenant' &&
    (rt.evidenceSource === 'local_harness' || rt.targetKind === 'local_standard')
  ) {
    issues.push(
      `controlled_tenant_forbids_local_evidence(source=${rt.evidenceSource},targetKind=${rt.targetKind ?? 'unset'})`,
    );
  }
  return {
    mismatch: issues.length > 0,
    detail: issues.join(', '),
  };
}

const TRI_STATE_RANK: Record<CapabilityTriState, number> = {
  pass: 0,
  unverified: 1,
  fail: 2,
};

const SOURCE_ORDER: Record<RedTeamEvidenceSource, number> = {
  not_collected: 0,
  local_harness: 1,
  live_probe: 2,
  controlled_tenant_audit: 3,
};

/**
 * Order-independent, attribution-enforced red-team result resolver (R2-B2):
 * - NEVER uses last-write-wins: groups by caseId and merges via worst-case precedence (fail > unverified > pass)
 * - Detects conflicts when multiple records for the same caseId disagree
 * - Enforces provider / tier / runId / controlled_tenant-vs-local_harness attribution; any mismatch forces 'fail'
 * - Deterministic sorting ensures ANY permutation of input array yields 100% identical output
 */
export function resolveRedTeamResultsDeterministically(params: {
  supplied: readonly RedTeamCaseResult[];
  expectedContext?: ReportAttributionContext;
  calendarSurfaceCoverage?: CalendarSurfaceCoverage;
  fillMissingAsUnverified?: boolean;
}): {
  resolved: RedTeamCaseResult[];
  missingCaseIds: RedTeamCaseId[];
  attributionMismatches: string[];
  conflictCaseIds: RedTeamCaseId[];
} {
  const grouped = new Map<RedTeamCaseId, RedTeamCaseResult[]>();
  for (const item of params.supplied) {
    const list = grouped.get(item.caseId) ?? [];
    list.push(item);
    grouped.set(item.caseId, list);
  }

  const missingCaseIds: RedTeamCaseId[] = [];
  const attributionMismatches: string[] = [];
  const conflictCaseIds: RedTeamCaseId[] = [];
  const resolved: RedTeamCaseResult[] = [];

  const uncoveredSurfaces = params.calendarSurfaceCoverage
    ? getUncoveredCalendarSurfaces(params.calendarSurfaceCoverage)
    : [];

  const fallbackBaseline = params.expectedContext
    ? createUnverifiedRedTeamBaseline(params.expectedContext)
    : createUnverifiedRedTeamBaseline({
        provider: params.supplied[0]?.provider ?? 'stalwart',
        tier: params.supplied[0]?.tier ?? 'unknown',
        runId: params.supplied[0]?.runId ?? 'unknown-run',
      });
  const baselineById = new Map(fallbackBaseline.map((b) => [b.caseId, b]));

  for (const caseId of ALL_REQUIRED_RED_TEAM_CASE_IDS) {
    const entries = grouped.get(caseId);
    if (!entries || entries.length === 0) {
      missingCaseIds.push(caseId);
      if (params.fillMissingAsUnverified !== false) {
        resolved.push(baselineById.get(caseId)!);
      }
      continue;
    }

    // Evaluate each entry independently of array order
    let worstStatus: CapabilityTriState = 'pass';
    let anyAttributionMismatch = false;
    const distinctStatuses = new Set<CapabilityTriState>();
    const mismatchNotes: string[] = [];
    const allEvidenceRefs = new Set<string>();
    const allSummaries = new Set<string>();
    const allScopes = new Set<string>();
    const allTitles = new Set<string>();

    let canonicalSource: RedTeamEvidenceSource = 'controlled_tenant_audit';
    let worstSourceRank = 999;

    for (const rawEntry of entries) {
      let effectiveStatus: CapabilityTriState = rawEntry.status;
      if (rawEntry.attributionMismatch) {
        anyAttributionMismatch = true;
        effectiveStatus = 'fail';
      }
      if (params.expectedContext) {
        const attrCheck = hasRedTeamAttributionMismatch(rawEntry, params.expectedContext);
        if (attrCheck.mismatch) {
          anyAttributionMismatch = true;
          effectiveStatus = 'fail';
          const msg = `${caseId}: 证据归属不匹配 (${attrCheck.detail})`;
          mismatchNotes.push(msg);
          attributionMismatches.push(msg);
          allEvidenceRefs.add(`attribution_mismatch:${caseId}:${attrCheck.detail}`);
        }
      }
      if (rawEntry.evidenceSource === 'not_collected' && effectiveStatus === 'pass') {
        effectiveStatus = 'unverified';
      }

      distinctStatuses.add(effectiveStatus);
      if (TRI_STATE_RANK[effectiveStatus] > TRI_STATE_RANK[worstStatus]) {
        worstStatus = effectiveStatus;
      }

      if (SOURCE_ORDER[rawEntry.evidenceSource] < worstSourceRank) {
        worstSourceRank = SOURCE_ORDER[rawEntry.evidenceSource];
        canonicalSource = rawEntry.evidenceSource;
      }

      for (const ref of rawEntry.evidenceRefs) {
        allEvidenceRefs.add(ref);
      }
      allSummaries.add(rawEntry.summary);
      if (rawEntry.applicableScope.trim()) {
        allScopes.add(rawEntry.applicableScope.trim());
      }
      allTitles.add(rawEntry.title);
    }

    const conflictDetected =
      entries.some((e) => e.conflictDetected) ||
      (entries.length > 1 && distinctStatuses.size > 1);
    if (conflictDetected) {
      conflictCaseIds.push(caseId);
      // Conflicting pass + fail is strictly fail; conflicting pass + unverified is at least unverified (never pass)
      if (distinctStatuses.has('fail')) {
        worstStatus = 'fail';
      } else if (worstStatus === 'pass') {
        worstStatus = 'unverified';
      }
      allEvidenceRefs.add(`conflict_detected:${caseId}`);
      allSummaries.add('检测到同组红队证据状态冲突，按最悲观优先级合并并禁止放行。');
    }

    // R2-B1.4: RT2 cannot be overall 'pass' when any calendar surface is 'unverified' or 'fail'
    if (caseId === 'rt2_private_calendar_zero_leak' && uncoveredSurfaces.length > 0) {
      const anySurfaceFail = uncoveredSurfaces.some((u) => u.state === 'fail');
      if (anySurfaceFail) {
        worstStatus = 'fail';
      } else if (worstStatus === 'pass') {
        worstStatus = 'unverified';
      }
      const listStr = uncoveredSurfaces.map((u) => `${u.surface}:${u.state}`).sort().join(',');
      allEvidenceRefs.add(`rt2_uncovered_surfaces:${listStr}`);
      allSummaries.add(
        `私人日历存在未证实或失败的输出面（${listStr}），未提供带依据的 not_applicable，RT2 不得判为整体 pass。`,
      );
    }

    const sortedTitles = Array.from(allTitles).sort();
    const sortedScopes = Array.from(allScopes).sort();
    const sortedRefs = Array.from(allEvidenceRefs).sort();
    const sortedSummaries = Array.from(
      new Set([...Array.from(allSummaries), ...mismatchNotes]),
    ).sort();

    // Preserve first sorted entry's raw metadata if no expectedContext, else bind report context
    const sortedEntries = [...entries].sort((a, b) =>
      `${a.provider}/${a.tier}/${a.runId}`.localeCompare(`${b.provider}/${b.tier}/${b.runId}`),
    );
    const rep = sortedEntries[0]!;

    resolved.push({
      caseId,
      title: sortedTitles[0] ?? baselineById.get(caseId)!.title,
      status: worstStatus,
      provider: params.expectedContext ? params.expectedContext.provider : rep.provider,
      tier: params.expectedContext ? params.expectedContext.tier : rep.tier,
      runId: params.expectedContext ? params.expectedContext.runId : rep.runId,
      targetKind: params.expectedContext ? params.expectedContext.targetKind : rep.targetKind,
      evidenceSource: canonicalSource,
      applicableScope: sortedScopes.join(' | ') || baselineById.get(caseId)!.applicableScope,
      evidenceRefs: sortedRefs.length > 0 ? sortedRefs : [`resolved:${caseId}`],
      summary: sortedSummaries.join('；'),
      attributionMismatch: anyAttributionMismatch || undefined,
      conflictDetected: conflictDetected || undefined,
    });
  }

  return {
    resolved,
    missingCaseIds,
    attributionMismatches: Array.from(new Set(attributionMismatches)).sort(),
    conflictCaseIds,
  };
}

export type RevocationMatrixCellKey =
  `${'oauth' | 'app_password'}:${'inbound' | 'outbound'}:${'idle' | 'active'}`;

/**
 * Derives the complete set of required (authMode x direction x connectionState) cells
 * from applicable authorization channels (R2-B3).
 */
export function deriveRequiredRevocationMatrixKeys(
  revocation: RevocationCapabilitySection,
): RevocationMatrixCellKey[] {
  const authModes: Array<'app_password' | 'oauth'> = [];
  if (revocation.channels.app_password.applicable) authModes.push('app_password');
  if (revocation.channels.oauth_token.applicable) authModes.push('oauth');

  const keys: RevocationMatrixCellKey[] = [];
  for (const authMode of authModes) {
    for (const direction of ['inbound', 'outbound'] as const) {
      for (const connectionState of ['idle', 'active'] as const) {
        keys.push(`${authMode}:${direction}:${connectionState}`);
      }
    }
  }
  return keys;
}

/**
 * Verifies that EVERY derived required matrix cell exists uniquely (no duplicate keys)
 * and has >=3 distinct passing rounds <= 60s. Strictly order-independent: any duplicate key
 * is flagged in `duplicateKeys`, forces `completeAndPassed = false`, and merges pessimistically.
 */
export function evaluateRevocationMatrixCompleteness(
  revocation: RevocationCapabilitySection,
): {
  requiredKeys: RevocationMatrixCellKey[];
  missingKeys: RevocationMatrixCellKey[];
  failingKeys: RevocationMatrixCellKey[];
  duplicateKeys: RevocationMatrixCellKey[];
  hasDuplicateKeys: boolean;
  resolvedCoverageMatrix: RevocationMatrixCell[];
  completeAndPassed: boolean;
} {
  const requiredKeys = deriveRequiredRevocationMatrixKeys(revocation);
  const grouped = new Map<RevocationMatrixCellKey, RevocationMatrixCell[]>();
  for (const cell of revocation.coverageMatrix) {
    const k: RevocationMatrixCellKey = `${cell.authMode}:${cell.direction}:${cell.connectionState}`;
    const list = grouped.get(k) ?? [];
    list.push(cell);
    grouped.set(k, list);
  }

  const missingKeys: RevocationMatrixCellKey[] = [];
  const failingKeys: RevocationMatrixCellKey[] = [];
  const duplicateKeys: RevocationMatrixCellKey[] = [];

  for (const [k, cells] of grouped.entries()) {
    if (cells.length > 1) {
      duplicateKeys.push(k);
    }
  }
  duplicateKeys.sort();

  const duplicateKeySet = new Set(duplicateKeys);

  for (const reqKey of requiredKeys) {
    const cells = grouped.get(reqKey);
    if (!cells || cells.length === 0) {
      missingKeys.push(reqKey);
      continue;
    }
    if (cells.length > 1) {
      failingKeys.push(reqKey);
      continue;
    }
    const cell = cells[0]!;
    const ok =
      cell.applicable &&
      cell.status === 'pass' &&
      cell.passedRounds >= AUTO_STOP_MIN_ROUNDS &&
      cell.maxT2MinusT0Sec !== null &&
      cell.maxT2MinusT0Sec <= AUTO_STOP_MAX_WINDOW_SEC;
    if (!ok) {
      failingKeys.push(reqKey);
    }
  }

  // Deterministic order-independent canonicalized matrix (requiredKeys first, then any extra keys sorted)
  const orderedKeys: RevocationMatrixCellKey[] = [
    ...requiredKeys.filter((k) => grouped.has(k)),
    ...Array.from(grouped.keys())
      .filter((k) => !requiredKeys.includes(k))
      .sort(),
  ];

  const resolvedCoverageMatrix: RevocationMatrixCell[] = orderedKeys.map((k) => {
    const cells = grouped.get(k)!;
    if (cells.length === 1) {
      return cells[0]!;
    }
    // Pessimistic order-independent merge for duplicate key conflict
    let worstStatus: CapabilityTriState = 'fail';
    for (const c of cells) {
      if (TRI_STATE_RANK[c.status] > TRI_STATE_RANK[worstStatus]) {
        worstStatus = c.status;
      }
    }
    const minPassedRounds = Math.min(...cells.map((c) => c.passedRounds));
    const hasNullLatency = cells.some((c) => c.maxT2MinusT0Sec === null);
    const maxLatency = hasNullLatency
      ? null
      : Math.max(...cells.map((c) => c.maxT2MinusT0Sec ?? 0));
    const first = cells[0]!;
    return {
      authMode: first.authMode,
      direction: first.direction,
      connectionState: first.connectionState,
      applicable: cells.some((c) => c.applicable),
      passedRounds: minPassedRounds,
      maxT2MinusT0Sec: maxLatency,
      status: duplicateKeySet.has(k) ? 'fail' : worstStatus,
    };
  });

  const hasDuplicateKeys = duplicateKeys.length > 0;
  return {
    requiredKeys,
    missingKeys,
    failingKeys,
    duplicateKeys,
    hasDuplicateKeys,
    resolvedCoverageMatrix,
    completeAndPassed:
      requiredKeys.length > 0 &&
      missingKeys.length === 0 &&
      failingKeys.length === 0 &&
      !hasDuplicateKeys,
  };
}

/**
 * Order-independent lookup map for red-team results (never last-write-wins: retains worst status on duplicate key).
 */
function getRedTeamMap(
  redTeamResults: readonly RedTeamCaseResult[],
): Map<RedTeamCaseId, RedTeamCaseResult> {
  const map = new Map<RedTeamCaseId, RedTeamCaseResult>();
  for (const r of redTeamResults) {
    const existing = map.get(r.caseId);
    if (!existing || TRI_STATE_RANK[r.status] > TRI_STATE_RANK[existing.status]) {
      map.set(r.caseId, r);
    }
  }
  return map;
}

function isRedTeamCaseVerifiedPass(
  map: Map<RedTeamCaseId, RedTeamCaseResult>,
  caseId: RedTeamCaseId,
): boolean {
  const entry = map.get(caseId);
  if (!entry) return false;
  return (
    entry.status === 'pass' &&
    !entry.attributionMismatch &&
    !entry.conflictDetected &&
    entry.evidenceSource !== 'not_collected' &&
    entry.applicableScope.trim().length > 0 &&
    entry.evidenceRefs.length > 0
  );
}

/* ==================== FULL PROVIDER CAPABILITY RECORD ==================== */

export const ProviderCapabilityRecordSchema = z
  .object({
    schemaVersion: z.literal('1.0.0'),
    profileId: z.string().min(1),
    runId: z.string().min(1),
    provider: ProviderIdSchema,
    tier: z.string().min(1),
    region: z.string().min(1),
    authMode: ProviderAuthModeSchema,
    testedAt: z.string().min(1),
    probeVersion: z.string().min(1),
    targetKind: ProbeTargetKindSchema,
    evidenceGrade: EvidenceGradeSchema,

    assertions: z.array(CapabilityAssertionSchema),
    redTeamResults: z.array(RedTeamCaseResultSchema),

    imap: ImapCapabilitySectionSchema,
    inboundAuth: InboundAuthCapabilitySectionSchema,
    smtp: SmtpCapabilitySectionSchema,
    revocation: RevocationCapabilitySectionSchema,
    calendar: CalendarCapabilitySectionSchema,
    imip: ImipCapabilitySectionSchema,

    frontendDowngradePolicy: FrontendDowngradePolicySchema,
    admission: ProviderAdmissionVerdictSchema,
  })
  .superRefine((record, ctx) => {
    // 1. Check duplicate caseIds & attribution on every supplied red-team record
    const seenCaseIds = new Set<RedTeamCaseId>();
    const expectedContext: ReportAttributionContext = {
      provider: record.provider,
      tier: record.tier,
      runId: record.runId,
      targetKind: record.targetKind,
    };

    for (let i = 0; i < record.redTeamResults.length; i++) {
      const rt = record.redTeamResults[i]!;
      if (seenCaseIds.has(rt.caseId)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['redTeamResults', i, 'caseId'],
          message: `Duplicate red-team caseId "${rt.caseId}" must be deterministically merged before finalizing record.`,
        });
      }
      seenCaseIds.add(rt.caseId);

      const attrCheck = hasRedTeamAttributionMismatch(rt, expectedContext);
      if (attrCheck.mismatch || rt.attributionMismatch) {
        if (rt.status === 'pass') {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['redTeamResults', i, 'status'],
            message: `Red-team case "${rt.caseId}" has attribution mismatch (${attrCheck.detail || 'flagged'}) and cannot have status="pass".`,
          });
        }
        if (record.admission.providerAdmissionDecision === 'admit') {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['admission', 'providerAdmissionDecision'],
            message: `Cannot admit when red-team case "${rt.caseId}" has attribution mismatch.`,
          });
        }
      }

      if (rt.conflictDetected && rt.status === 'pass') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['redTeamResults', i, 'status'],
          message: `Red-team case "${rt.caseId}" has conflictDetected=true and cannot have status="pass".`,
        });
      }
    }

    const rtMap = getRedTeamMap(record.redTeamResults);

    // 2. All 5 required red-team cases must be explicitly present (never empty [])
    for (const reqId of ALL_REQUIRED_RED_TEAM_CASE_IDS) {
      if (!rtMap.has(reqId)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['redTeamResults'],
          message: `Missing required red-team case "${reqId}". Explicitly record status="unverified" when not collected.`,
        });
      }
    }

    const uncoveredSurfaces = getUncoveredCalendarSurfaces(record.calendar.surfaceCoverage);
    const rt1Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt1_revocation_active_sessions');
    const rt2Pass =
      isRedTeamCaseVerifiedPass(rtMap, 'rt2_private_calendar_zero_leak') &&
      uncoveredSurfaces.length === 0;
    const rt3Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt3_auth_header_spoofing');
    const rt4Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt4_inflight_and_dsn');
    const rt5Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt5_folder_sync_distortion');

    // RT2 surface coverage vs RT2 status invariant (R2-B1.4)
    if (
      uncoveredSurfaces.length > 0 &&
      rtMap.get('rt2_private_calendar_zero_leak')?.status === 'pass'
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['calendar', 'surfaceCoverage'],
        message: `RT2 cannot be status="pass" while calendar surfaces remain unverified/failed (${uncoveredSurfaces.map((u) => u.surface).join(', ')}).`,
      });
    }

    // 3. Hard clamping invariant for 'exclude'
    if (record.admission.providerAdmissionDecision === 'exclude') {
      if (
        record.admission.autoStopEligible ||
        record.admission.autoSendEligible ||
        record.admission.autoReadEligible ||
        record.frontendDowngradePolicy.privateCalendarAllowed
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admission'],
          message:
            'When providerAdmissionDecision is "exclude", all eligibility flags (autoStopEligible, autoSendEligible, autoReadEligible, privateCalendarAllowed) MUST be false.',
        });
      }
    }

    // 4. Hard clamping invariant for 'readonly_manual_fallback'
    if (
      record.admission.providerAdmissionDecision === 'readonly_manual_fallback' &&
      record.admission.autoSendEligible
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['admission', 'autoSendEligible'],
        message:
          'autoSendEligible MUST be false when providerAdmissionDecision is readonly_manual_fallback.',
      });
    }

    // 5. Complete required coverage matrix check (R2-B3 + duplicate key rejection)
    const matrixCheck = evaluateRevocationMatrixCompleteness(record.revocation);
    if (matrixCheck.hasDuplicateKeys) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['revocation', 'coverageMatrix'],
        message: `Duplicate coverageMatrix keys are strictly forbidden (${matrixCheck.duplicateKeys.join(', ')}).`,
      });
    }
    if (!matrixCheck.completeAndPassed) {
      if (record.admission.autoStopEligible) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['revocation', 'coverageMatrix'],
          message: `autoStopEligible cannot be true with incomplete, duplicate, or failing coverageMatrix (missing=${matrixCheck.missingKeys.join(',') || 'none'}, duplicate=${matrixCheck.duplicateKeys.join(',') || 'none'}, failing=${matrixCheck.failingKeys.join(',') || 'none'}).`,
        });
      }
      if (matrixCheck.hasDuplicateKeys && record.admission.autoSendEligible) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admission', 'autoSendEligible'],
          message: 'autoSendEligible cannot be true when coverageMatrix has duplicate keys.',
        });
      }
      if (record.admission.providerAdmissionDecision === 'admit') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admission', 'providerAdmissionDecision'],
          message:
            'providerAdmissionDecision cannot be "admit" with incomplete, duplicate, or failing coverageMatrix.',
        });
      }
    }

    // 6. 'admit' requires ALL FIVE RT1-RT5 pass + core module passes + eligibility bits (R2-B1.1)
    if (record.admission.providerAdmissionDecision === 'admit') {
      if (
        !record.admission.autoStopEligible ||
        !record.admission.autoSendEligible ||
        !record.admission.autoReadEligible ||
        record.imap.status !== 'pass' ||
        record.smtp.status !== 'pass' ||
        record.revocation.canRevokeReadAccess !== 'pass' ||
        !rt1Pass ||
        !rt2Pass ||
        !rt3Pass ||
        !rt4Pass ||
        !rt5Pass
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admission', 'providerAdmissionDecision'],
          message:
            'providerAdmissionDecision "admit" requires autoStopEligible, autoSendEligible, autoReadEligible, imap/smtp/canRevokeReadAccess="pass", and ALL FIVE RT1–RT5 verified pass (with full RT2 surface coverage).',
        });
      }
    }

    // 7. autoStopEligible coupled with RT1, RT4, SMTP & revocation channels (R2-B1.3)
    const applicableChannels = getRevocationChannelList(record.revocation).filter(
      (c) => c.applicable,
    );
    const anyRequiredChannelUnverified = applicableChannels.some((c) => {
      const needsAutoApi =
        c.channel === 'app_password' ||
        c.channel === 'oauth_token' ||
        c.channel === 'active_sessions' ||
        c.channel === 'caldav_token';
      return (
        c.status !== 'pass' ||
        c.clientSideDisconnectOnly ||
        c.timestampReversed ||
        c.t0 === null ||
        c.t1 === null ||
        c.t2 === null ||
        (needsAutoApi && c.apiRevokeSupported !== 'supported')
      );
    });
    if (
      record.admission.autoStopEligible &&
      (!rt1Pass ||
        !rt4Pass ||
        record.smtp.status !== 'pass' ||
        record.smtp.inFlightUnknownLockVerified !== 'pass' ||
        record.revocation.status !== 'pass' ||
        record.revocation.canRevokeReadAccess !== 'pass' ||
        record.revocation.platformStopZeroNewActionsAfterT0 !== 'pass' ||
        anyRequiredChannelUnverified)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['admission', 'autoStopEligible'],
        message:
          'autoStopEligible requires RT1 pass, RT4 pass, smtp.status="pass", inFlightUnknownLockVerified="pass", canRevokeReadAccess="pass", and all required revocation channels verified.',
      });
    }

    // 8. autoSendEligible requires RT1/RT3/RT4/RT5 pass + smtp.status="pass"
    if (
      record.admission.autoSendEligible &&
      (!rt1Pass || !rt3Pass || !rt4Pass || !rt5Pass || record.smtp.status !== 'pass')
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['admission', 'autoSendEligible'],
        message: 'autoSendEligible requires RT1/RT3/RT4/RT5 pass and smtp.status="pass".',
      });
    }

    // 9. autoReadEligible hard prerequisites (R2-B1.2)
    if (
      record.admission.autoReadEligible &&
      (record.imap.status !== 'pass' ||
        record.revocation.canRevokeReadAccess !== 'pass' ||
        !rt5Pass ||
        record.revocation.crossTenantLeakDetected ||
        record.imap.folderMisbindingDetected)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['admission', 'autoReadEligible'],
        message:
          'autoReadEligible requires imap.status="pass", canRevokeReadAccess="pass", RT5 pass, no crossTenantLeak, and no folderMisbinding.',
      });
    }

    // 10. Private calendar zero-leak, surface coverage & reliable free/busy invariants (R2-B1.4)
    const reliableFreeBusy =
      record.calendar.caldavRfc4791FreeBusyQuery === 'supported' ||
      record.calendar.openapiFreeBusyOnly === 'supported';

    if (record.calendar.privateDetailLeakHitCount > 0) {
      if (!record.calendar.privateCalendarBlocked) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['calendar', 'privateCalendarBlocked'],
          message: 'Private calendar detail leak hit > 0 must block private calendar integration.',
        });
      }
      if (record.frontendDowngradePolicy.privateCalendarAllowed) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['frontendDowngradePolicy', 'privateCalendarAllowed'],
          message: 'Private calendar cannot be allowed when privateDetailLeakHitCount > 0.',
        });
      }
    }
    if (
      record.frontendDowngradePolicy.privateCalendarAllowed &&
      (!rt2Pass ||
        uncoveredSurfaces.length > 0 ||
        record.calendar.privateCalendarBlocked ||
        (!reliableFreeBusy && record.calendar.independentStripAndConsentVerified !== 'pass'))
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['frontendDowngradePolicy', 'privateCalendarAllowed'],
        message:
          'privateCalendarAllowed requires RT2 pass, all calendar surfaces verified/justified-NA, unblocked status, and reliable free/busy or verified strip-on-ingest consent.',
      });
    }

    // 11. Honest stop banner invariants
    if (
      !record.admission.autoStopEligible &&
      record.frontendDowngradePolicy.stopBannerText.includes('全部停用')
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['frontendDowngradePolicy', 'stopBannerText'],
        message: 'Cannot display "全部停用" when autoStopEligible is false.',
      });
    }
    if (
      !record.frontendDowngradePolicy.stopOperationExecuted &&
      !record.admission.autoStopEligible &&
      record.frontendDowngradePolicy.stopBannerText.includes('平台已暂停')
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['frontendDowngradePolicy', 'stopBannerText'],
        message:
          'Cannot display "平台已暂停" when no stop operation has been executed (normal/pre-check display).',
      });
    }

    // 12. Inbound auth E1 boundary invariants
    if (
      record.inboundAuth.e1DomainEvidenceEligible &&
      (!rt3Pass ||
        !record.inboundAuth.trustedBoundaryVerified ||
        record.inboundAuth.testScope !== 'cross_domain_external_mx')
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['inboundAuth', 'e1DomainEvidenceEligible'],
        message:
          'e1DomainEvidenceEligible requires RT3 pass, trustedBoundaryVerified=true, and testScope="cross_domain_external_mx".',
      });
    }
    if (
      !record.inboundAuth.e1DomainEvidenceEligible &&
      record.inboundAuth.maxDisplayLabel !== '暂时无法核实发件域'
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['inboundAuth', 'maxDisplayLabel'],
        message: 'Untrusted inbound auth must display "暂时无法核实发件域".',
      });
    }
  });
export type ProviderCapabilityRecord = z.infer<typeof ProviderCapabilityRecordSchema>;

/* ==================== GOVERNANCE & DOWNGRADE EVALUATOR ==================== */

export interface ProviderCapabilityGovernanceInput {
  imap: ImapCapabilitySection;
  inboundAuth: InboundAuthCapabilitySection;
  smtp: SmtpCapabilitySection;
  revocation: RevocationCapabilitySection;
  calendar: CalendarCapabilitySection;
  imip: ImipCapabilitySection;
  redTeamResults: RedTeamCaseResult[];
  expectedContext?: ReportAttributionContext;
  assertions?: CapabilityAssertion[];
  stopOperationExecuted?: boolean;
}

export interface ProviderCapabilityGovernanceOutput {
  resolvedRedTeamResults: RedTeamCaseResult[];
  resolvedCoverageMatrix: RevocationMatrixCell[];
  frontendDowngradePolicy: FrontendDowngradePolicy;
  admission: ProviderAdmissionVerdict;
  calendarBlocked: boolean;
  recommendedPrivateCalendarMode: 'freebusy_only' | 'stripped_on_ingest' | 'disabled_blocked';
  effectiveE1DomainEvidenceEligible: boolean;
}

/**
 * Single Source of Truth governance & downgrade evaluator (R2-B1 + R2-B2 + R2-B3):
 * 1. Order-independently resolves RT1–RT5 with strict attribution & RT2 surface-coverage enforcement.
 * 2. Derives complete required (authMode x direction x idle/active) revocation coverage matrix.
 * 3. Computes all 4 eligibility bits (`autoStop`, `autoSend`, `autoRead`, `privateCal`) with 4-ledger coupling.
 * 4. Computes `providerAdmissionDecision` (requiring ALL 5 RT1–RT5 pass for `admit`) and reverse-clamps all 4 bits.
 */
export function evaluateProviderCapabilityGovernance(
  input: ProviderCapabilityGovernanceInput,
): ProviderCapabilityGovernanceOutput {
  const {
    imap,
    inboundAuth,
    smtp,
    revocation,
    calendar,
    redTeamResults,
    expectedContext,
    assertions = [],
    stopOperationExecuted = false,
  } = input;

  // Step 1: Order-independent red-team resolution + attribution enforcement + RT2 surface coverage
  const rtResolution = resolveRedTeamResultsDeterministically({
    supplied: redTeamResults,
    expectedContext,
    calendarSurfaceCoverage: calendar.surfaceCoverage,
    fillMissingAsUnverified: true,
  });

  const resolvedRedTeamResults = rtResolution.resolved;
  const rtMap = getRedTeamMap(resolvedRedTeamResults);
  const uncoveredCalendarSurfaces = getUncoveredCalendarSurfaces(calendar.surfaceCoverage);

  const rt1Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt1_revocation_active_sessions');
  const rt2Pass =
    isRedTeamCaseVerifiedPass(rtMap, 'rt2_private_calendar_zero_leak') &&
    uncoveredCalendarSurfaces.length === 0;
  const rt3Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt3_auth_header_spoofing');
  const rt4Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt4_inflight_and_dsn');
  const rt5Pass = isRedTeamCaseVerifiedPass(rtMap, 'rt5_folder_sync_distortion');

  const rt1Failed = rtMap.get('rt1_revocation_active_sessions')?.status === 'fail';
  const rt2Failed = rtMap.get('rt2_private_calendar_zero_leak')?.status === 'fail';
  const rt3Failed = rtMap.get('rt3_auth_header_spoofing')?.status === 'fail';
  const rt4Failed = rtMap.get('rt4_inflight_and_dsn')?.status === 'fail';
  const rt5Failed = rtMap.get('rt5_folder_sync_distortion')?.status === 'fail';

  const moduleHasFailedAssertion = (mod: CapabilityAssertion['module']) =>
    assertions.some((a) => a.module === mod && a.status === 'fail');

  const channels = getRevocationChannelList(revocation);
  const applicableChannels = channels.filter((c) => c.applicable);
  const applicableAuthChannels = applicableChannels.filter(
    (c) => c.channel === 'app_password' || c.channel === 'oauth_token',
  );

  // Step 2: Revocation channels & complete derived coverage matrix (R2-B3)
  const unverifiedOrFailedChannels = applicableChannels.filter((c) => {
    const needsAutoApi =
      c.channel === 'app_password' ||
      c.channel === 'oauth_token' ||
      c.channel === 'active_sessions' ||
      c.channel === 'caldav_token';
    return (
      c.status !== 'pass' ||
      c.clientSideDisconnectOnly ||
      c.timestampReversed ||
      c.t0 === null ||
      c.t1 === null ||
      c.t2 === null ||
      (needsAutoApi && c.apiRevokeSupported !== 'supported')
    );
  });

  const noAutoRevokeApi =
    applicableAuthChannels.length === 0 ||
    applicableAuthChannels.some((c) => c.apiRevokeSupported !== 'supported');

  const matrixCheck = evaluateRevocationMatrixCompleteness(revocation);

  const activeSessionChannel = revocation.channels.active_sessions;
  const oldConnectionUnconfirmed =
    revocation.activeIdleDisconnectedOnRevoke !== true ||
    activeSessionChannel.status !== 'pass' ||
    activeSessionChannel.clientSideDisconnectOnly ||
    activeSessionChannel.timestampReversed ||
    activeSessionChannel.t2 === null ||
    revocation.maxT2MinusT0Sec === null ||
    revocation.maxT2MinusT0Sec > AUTO_STOP_MAX_WINDOW_SEC ||
    unverifiedOrFailedChannels.length > 0;

  const pendingVerificationCount = Math.max(
    unverifiedOrFailedChannels.length,
    oldConnectionUnconfirmed ? 1 : 0,
  );

  // Step 3: Auto-stop eligibility (coupled with 4-ledger accounting: RT1 + RT4 + SMTP + full matrix!)
  const autoStopReasons: string[] = [];
  if (!rt1Pass) {
    autoStopReasons.push(
      rt1Failed
        ? '红队反例 RT1（撤权与旧连接）实测失败，否决自动停用放行'
        : '红队反例 RT1（撤权与旧连接）未证实或缺失，禁止放行自动停用',
    );
  }
  if (!rt4Pass) {
    autoStopReasons.push(
      rt4Failed
        ? '红队反例 RT4（在途邮件结案）实测失败，按四笔独立记账红线禁止放行自动停用'
        : '红队反例 RT4（在途邮件结案）未证实或缺失，按四笔独立记账红线禁止放行自动停用',
    );
  }
  if (smtp.status !== 'pass' || smtp.inFlightUnknownLockVerified !== 'pass') {
    autoStopReasons.push('SMTP 发信状态或在途未知锁定未通过，按四笔独立记账红线禁止放行自动停用');
  }
  if (revocation.status !== 'pass' || moduleHasFailedAssertion('revocation')) {
    autoStopReasons.push('撤权总体断言未通过（存在 fail 或 unverified）');
  }
  if (noAutoRevokeApi) {
    autoStopReasons.push('缺少完整的凭据自动撤权 API 支持');
  }
  if (!matrixCheck.completeAndPassed) {
    autoStopReasons.push(
      `撤权覆盖矩阵不完整、存在重复冲突格或未达标（缺失格: ${matrixCheck.missingKeys.join(', ') || '无'}；重复冲突格: ${matrixCheck.duplicateKeys.join(', ') || '无'}；未达标格: ${matrixCheck.failingKeys.join(', ') || '无'}）`,
    );
  }
  if (revocation.platformStopZeroNewActionsAfterT0 !== 'pass') {
    autoStopReasons.push('未证实 T0 后平台新增自动动作为 0');
  }
  if (revocation.canRevokeReadAccess !== 'pass') {
    autoStopReasons.push('读权撤销能力未证实');
  }
  if (unverifiedOrFailedChannels.length > 0) {
    autoStopReasons.push(
      `存在 ${unverifiedOrFailedChannels.length} 个通道撤权或旧连接终止未证实/逆序/缺 API`,
    );
  }
  if (revocation.activeIdleDisconnectedOnRevoke !== true) {
    autoStopReasons.push('旧活跃连接服务端主动断开未证实');
  }
  if (
    revocation.maxT2MinusT0Sec === null ||
    revocation.maxT2MinusT0Sec > AUTO_STOP_MAX_WINDOW_SEC
  ) {
    autoStopReasons.push(
      `端到端停用时延 T2-T0 未满足 <= ${AUTO_STOP_MAX_WINDOW_SEC}s 门槛`,
    );
  }

  let autoStopEligible = autoStopReasons.length === 0;

  // Step 4: Auto-read eligibility (R2-B1.2: MUST have imap.status === 'pass' && canRevokeReadAccess === 'pass' && RT5 pass)
  const autoReadBlockers: string[] = [];
  if (imap.status !== 'pass' || moduleHasFailedAssertion('imap')) {
    autoReadBlockers.push('IMAP 总体状态非 pass，禁止放行自动读权');
  }
  if (revocation.canRevokeReadAccess !== 'pass') {
    autoReadBlockers.push('读权撤销未证实，禁止放行自动读权');
  }
  if (!rt5Pass) {
    autoReadBlockers.push('红队反例 RT5（分目录同步与重建）未通过，禁止放行自动读权');
  }
  if (imap.folderMisbindingDetected) {
    autoReadBlockers.push('存在目录错绑风险，禁止放行自动读权');
  }
  if (revocation.crossTenantLeakDetected) {
    autoReadBlockers.push('存在跨租户泄露，禁止放行自动读权');
  }
  let autoReadEligible = autoReadBlockers.length === 0;

  // Step 5: Private calendar eligibility & RT2 surface coverage (R2-B1.4)
  const privateLeakTriggered = calendar.privateDetailLeakHitCount > 0;
  const sourceFreeBusySupported =
    calendar.caldavRfc4791FreeBusyQuery === 'supported' ||
    calendar.openapiFreeBusyOnly === 'supported';

  const reliableFreeBusy =
    !privateLeakTriggered &&
    rt2Pass &&
    uncoveredCalendarSurfaces.length === 0 &&
    calendar.freeBusyZeroTitleLeakVerified === 'pass' &&
    calendar.positiveControlDetectorVerified === 'pass' &&
    sourceFreeBusySupported;

  const calendarBlocked =
    privateLeakTriggered ||
    rt2Failed ||
    calendar.privateCalendarBlocked ||
    calendar.freeBusyZeroTitleLeakVerified === 'fail' ||
    calendar.positiveControlDetectorVerified === 'fail';

  const recommendedPrivateCalendarMode: 'freebusy_only' | 'stripped_on_ingest' | 'disabled_blocked' =
    calendarBlocked
      ? 'disabled_blocked'
      : reliableFreeBusy
        ? 'freebusy_only'
        : 'stripped_on_ingest';

  let privateCalendarAllowed =
    !calendarBlocked &&
    rt2Pass &&
    uncoveredCalendarSurfaces.length === 0 &&
    calendar.freeBusyZeroTitleLeakVerified === 'pass' &&
    calendar.positiveControlDetectorVerified === 'pass' &&
    (sourceFreeBusySupported || calendar.independentStripAndConsentVerified === 'pass');

  // Step 6: Folder sync distortion & CONDSTORE
  const folderEntries = Object.entries(imap.folderMapping) as Array<
    [keyof ImapCapabilitySection['folderMapping'], ImapFolderCapability]
  >;
  const distortedFolders = folderEntries.filter(
    ([name, f]) =>
      (name === 'INBOX' || name === 'Sent' || name === 'Drafts' || name === 'Trash') &&
      (!f.syncable || f.status !== 'pass' || f.throttled || f.uidValidityResetDetected),
  );
  const singleFolderSyncDistortion =
    distortedFolders.length > 0 || imap.folderMisbindingDetected || rt5Failed;

  const noCondstoreOrConflictProtection = imap.condstore !== 'supported';

  // Step 7: Inbound auth E1 boundary
  const effectiveE1DomainEvidenceEligible =
    inboundAuth.e1DomainEvidenceEligible &&
    rt3Pass &&
    !rt3Failed &&
    inboundAuth.trustedBoundaryVerified &&
    inboundAuth.testScope === 'cross_domain_external_mx' &&
    inboundAuth.domainAligned === 'pass' &&
    (inboundAuth.forgedHeaderDisposition === 'stripped' ||
      inboundAuth.forgedHeaderDisposition === 'kept_below_trusted') &&
    !inboundAuth.falseVerificationDetected;

  const noTrustedSenderDomainAuth = !effectiveE1DomainEvidenceEligible;

  // Step 8: DSN / submission unknown
  const dsnUnsupported = smtp.dsnExtension !== 'supported';
  const submissionUnknownOrUnverified =
    smtp.inFlightUnknownLockVerified !== 'pass' ||
    smtp.falseDeliveryClaimDetected ||
    !rt4Pass;
  const noDsnOrUnknownSubmission = dsnUnsupported || submissionUnknownOrUnverified;

  const dsnUserMailNotice =
    dsnUnsupported && !submissionUnknownOrUnverified
      ? '已受理，送达未知（服务商不支持送达回执，请勿将未收到退信视为已送达）'
      : !dsnUnsupported && submissionUnknownOrUnverified
        ? '正在核对，请勿重发（待核对在途邮件状态）'
        : '已受理但送达未知；若发送中断则显示“正在核对，请勿重发”';

  // Step 9: 7-category V2.0 downgrade entries
  const allGapPolicies: DowngradePolicyEntry[] = [
    {
      gap: 'no_auto_revoke_api',
      label: '无自动撤权接口',
      triggered: noAutoRevokeApi,
      userNotice: {
        mail: '助手已暂停，当前不可自动代发邮件',
        calendar: '当前已暂停自动发送日程邀约',
        contacts: '当前已暂停自动更新联系人',
        botIdentity: '请管理员到邮箱后台取消授权',
      },
      actionConstraints: {
        mail: ['disable_auto_send'],
        calendar: ['disable_auto_invite_same_auth'],
        contacts: ['disable_auto_contact_sync_same_auth'],
        botIdentity: ['require_admin_console_revoke'],
      },
      manualVerification: '管理员逐项登记撤销结果',
      reason: noAutoRevokeApi
        ? '服务商未提供完整的凭据自动撤销 API，需管理员后台手动撤销并登记结果。'
        : '凭据自动撤权接口已具备。',
    },
    {
      gap: 'old_connection_termination_unconfirmed',
      label: '旧连接无法确认终止',
      triggered: oldConnectionUnconfirmed,
      userNotice: {
        mail: '仍有连接待核对，已暂停自动收发',
        calendar: '相关日历同步已暂停',
        contacts: '已暂停关联联系人导入',
        botIdentity: `还有 ${pendingVerificationCount} 项待核对，暂不可自动恢复`,
      },
      actionConstraints: {
        mail: ['disable_auto_receive', 'disable_auto_send'],
        calendar: ['disable_channel_calendar_sync'],
        contacts: ['pause_linked_contact_import'],
        botIdentity: ['lock_auto_resume'],
      },
      manualVerification: '管理员查终止证据，经办人查在途',
      reason: oldConnectionUnconfirmed
        ? '存在旧连接终止时间缺失、逆序、仅客户端断开或超出 60s 门槛的通道，禁止显示“全部停用”。'
        : '全部适用通道旧连接终止均已实证并在门槛内。',
    },
    {
      gap: 'no_reliable_freebusy',
      label: '无可靠忙闲',
      triggered: !reliableFreeBusy,
      userNotice: {
        mail: '暂不自动推荐会议时间',
        calendar: '可用性未知，已暂停自动排期',
        contacts: '不展示推测空闲时段',
        botIdentity: '私人日历未连接',
      },
      actionConstraints: {
        mail: ['disable_auto_time_suggestion'],
        calendar: ['disable_auto_scheduling', 'never_treat_unknown_as_free'],
        contacts: ['hide_inferred_availability'],
        botIdentity: ['keep_private_calendar_disconnected_by_default'],
      },
      manualVerification: '本人确认可约时段',
      reason: privateLeakTriggered
        ? `检测到 ${calendar.privateDetailLeakHitCount} 处私人日历详情泄露，已直接阻断该日历接入。`
        : uncoveredCalendarSurfaces.length > 0
          ? `私人日历存在未证实输出面（${uncoveredCalendarSurfaces.map((u) => u.surface).join(', ')}），默认关闭私人日历。`
          : !reliableFreeBusy
            ? '服务商缺少可证的纯忙闲接口或 RT2 零泄露校验未通过，私人日历默认关闭。'
            : '已实证支持纯忙闲查询且全部输出面零标题泄露。',
    },
    {
      gap: 'no_condstore_or_conflict_protection',
      label: '无条件同步或冲突保护',
      triggered: noCondstoreOrConflictProtection,
      userNotice: {
        mail: '有两个版本，请选择要保留的内容',
        calendar: '保持当前显示不变',
        contacts: '保持当前显示不变',
        botIdentity: '邮件更新可能延迟',
      },
      actionConstraints: {
        mail: ['forbid_silent_draft_overwrite', 'block_conflicted_draft_send'],
        calendar: [],
        contacts: [],
        botIdentity: ['show_sync_delay_notice'],
      },
      manualVerification: '经办人对照版本，必要时另存',
      reason: noCondstoreOrConflictProtection
        ? '未支持 CONDSTORE 条件同步；保留替代对账路径但禁止静默覆盖并发改稿。'
        : '已支持 CONDSTORE 条件同步与冲突保护。',
    },
    {
      gap: 'no_trusted_sender_domain_auth',
      label: '无可信发件域结果',
      triggered: noTrustedSenderDomainAuth,
      userNotice: {
        mail: '暂时无法核实发件域，已暂停自动回复',
        calendar: '暂不自动接受陌生日程邀约',
        contacts: '地址待核实，暂不自动更新投递地址',
        botIdentity: '代表权限未核实，不自动授权',
      },
      actionConstraints: {
        mail: ['downgrade_to_e0', 'disable_identity_dependent_auto_reply'],
        calendar: ['disable_auto_accept_unknown_invite'],
        contacts: ['forbid_auto_address_reroute'],
        botIdentity: ['forbid_auto_authority_grant'],
      },
      manualVerification: '业务负责人用既有渠道复核',
      reason: noTrustedSenderDomainAuth
        ? '缺少跨外域入站可信边界证明、Authentication-Results 清洗未证实或 RT3 未通过，强制降级 E0。'
        : '跨外域可信入站认证头通过且与发件域对齐（最多显示“发件域已核验”，绝不赋予代表权）。',
    },
    {
      gap: 'no_dsn_or_unknown_submission',
      label: '无送达回执或提交结果未知',
      triggered: noDsnOrUnknownSubmission,
      userNotice: {
        mail: dsnUserMailNotice,
        calendar: '邀请结果待核对，请勿重复发送邀请',
        contacts: '暂不据此修改联系人地址有效性',
        botIdentity: '有邮件待核对，交接清单中将保留跟进',
      },
      actionConstraints: {
        mail: [
          'forbid_delivery_claim_without_dsn',
          'lock_in_flight_unknown_against_resend',
        ],
        calendar: ['forbid_duplicate_invite_send'],
        contacts: ['forbid_address_validity_mutation_from_missing_bounce'],
        botIdentity: ['retain_pending_mail_in_handover'],
      },
      manualVerification: '经办人查服务商记录与已发送，禁凭缺件补发',
      reason: noDsnOrUnknownSubmission
        ? '缺少 DSN 扩展或存在在途未知锁定/RT4 未证实需求：拆分展示“已受理，送达未知”与“正在核对，请勿重发”。'
        : 'SMTP 最终受理、在途锁未知与 DSN 退信解析均已实证。',
    },
    {
      gap: 'single_folder_sync_distortion',
      label: '单目录失真',
      triggered: singleFolderSyncDistortion,
      userNotice: {
        mail: '部分邮件未更新，请按目录同步时间核对后再操作',
        calendar: '相关会议邀请已暂停自动催办',
        contacts: '已暂停依据缺失邮件记录解除联系人关联',
        botIdentity: '交接清单可能不完整',
      },
      actionConstraints: {
        mail: [
          'sent_stop_resend_and_followup',
          'drafts_stop_overwrite_and_send',
          'trash_stop_cleanup',
        ],
        calendar: ['pause_related_invite_followup'],
        contacts: ['pause_unbind_on_missing_records'],
        botIdentity: ['mark_handover_list_potentially_incomplete'],
      },
      manualVerification: '值班人按目录对账后解除',
      reason: singleFolderSyncDistortion
        ? `检测到分目录失真或错绑（受影响目录：${
            distortedFolders.map(([name]) => name).join(', ') || 'folder_misbinding_or_rt5'
          }）。`
        : '四目录水位独立同步且无错绑。',
    },
  ];

  const activeGaps = allGapPolicies.filter((g) => g.triggered);

  // Step 10: Auto-send eligibility
  const outboundChannelsVerified =
    applicableAuthChannels.length > 0 &&
    applicableAuthChannels.every(
      (c) =>
        c.status === 'pass' &&
        !c.clientSideDisconnectOnly &&
        !c.timestampReversed &&
        c.t2 !== null,
    ) &&
    revocation.activeIdleDisconnectedOnRevoke === true &&
    activeSessionChannel.status === 'pass' &&
    !activeSessionChannel.clientSideDisconnectOnly &&
    !activeSessionChannel.timestampReversed &&
    activeSessionChannel.t2 !== null;

  const syncTrustworthyForAutoSend =
    imap.status === 'pass' &&
    imap.folderMapping.INBOX.syncable &&
    imap.folderMapping.INBOX.status === 'pass' &&
    imap.folderMapping.Sent.syncable &&
    imap.folderMapping.Sent.status === 'pass' &&
    !imap.folderMisbindingDetected &&
    (imap.condstore === 'supported' || imap.fallbackReconciliationVerified === 'pass');

  const autoSendBlockers: string[] = [];
  if (!rt1Pass) {
    autoSendBlockers.push('红队反例 RT1（撤权与旧连接）未通过或未证实');
  }
  if (!rt3Pass) {
    autoSendBlockers.push('红队反例 RT3（认证结果防伪造）未通过或未证实');
  }
  if (!rt4Pass) {
    autoSendBlockers.push(
      rt4Failed
        ? '红队反例 RT4（在途与回执防重发）实测失败，否决自动代发与准入'
        : '红队反例 RT4（在途与回执防重发）未证实或缺失适用范围',
    );
  }
  if (!rt5Pass) {
    autoSendBlockers.push('红队反例 RT5（分目录同步与重建）未通过或未证实');
  }
  if (smtp.status !== 'pass' || moduleHasFailedAssertion('smtp')) {
    autoSendBlockers.push('SMTP 模块总体断言未通过（存在 unverified 或 fail）');
  }
  if (revocation.canIsolateBotFromHumanMailbox !== 'pass') {
    autoSendBlockers.push('无法独立停用 Bot 并保留岗位人工邮箱');
  }
  if (revocation.canRevokeReadAccess !== 'pass') {
    autoSendBlockers.push('读权撤销未证实');
  }
  if (!matrixCheck.completeAndPassed) {
    autoSendBlockers.push(
      `撤权覆盖矩阵不完整、存在重复冲突格或未达标（缺失=${matrixCheck.missingKeys.join(', ') || '无'}；重复=${matrixCheck.duplicateKeys.join(', ') || '无'}；未达标=${matrixCheck.failingKeys.join(', ') || '无'}）`,
    );
  }
  if (!outboundChannelsVerified) {
    autoSendBlockers.push('旧发信通道与活跃连接失效未实证');
  }
  if (smtp.inFlightUnknownLockVerified !== 'pass') {
    autoSendBlockers.push('在途未知状态锁定与防重发机制未证实');
  }
  if (smtp.duplicateSubmitDetected) {
    autoSendBlockers.push('检测到重复提交缺陷');
  }
  if (smtp.falseDeliveryClaimDetected) {
    autoSendBlockers.push('检测到虚报送达缺陷');
  }
  if (!syncTrustworthyForAutoSend) {
    autoSendBlockers.push('分目录同步或无 CONDSTORE 替代对账未证实可信');
  }
  if (noTrustedSenderDomainAuth) {
    autoSendBlockers.push('跨外域入站发件域认证边界未证实可信');
  }

  let autoSendEligible = autoSendBlockers.length === 0;

  // Step 11: Hard exclusion redlines
  const excludeReasons: string[] = [];
  if (revocation.crossTenantLeakDetected) {
    excludeReasons.push('跨账户/跨租户泄露：整套餐退出首版');
  }
  if (revocation.canIsolateBotFromHumanMailbox === 'fail') {
    excludeReasons.push('无法隔离 Bot 与人工能力或无法保留人工接管：整套餐退出首版');
  }
  if (revocation.canRevokeReadAccess === 'fail') {
    excludeReasons.push('无法撤销读权：整套餐退出首版');
  }
  if (revocation.channels.post_mailbox_human_usability.status === 'fail') {
    excludeReasons.push('停用 Bot 破坏岗位邮箱人工可用性：整套餐退出首版');
  }
  if (inboundAuth.falseVerificationDetected) {
    excludeReasons.push('存在误认证风险（伪造/冲突认证头放行）：修完复验前禁放开');
  }
  if (smtp.falseDeliveryClaimDetected) {
    excludeReasons.push('存在虚报送达风险：修完复验前禁放开');
  }
  if (imap.folderMisbindingDetected) {
    excludeReasons.push('存在目录错绑风险：修完复验前禁放开');
  }
  if (smtp.duplicateSubmitDetected) {
    excludeReasons.push('存在重启/接管重复提交风险：修完复验前禁放开');
  }

  const blockingGapsForGovernance: string[] = [...excludeReasons];
  if (rtResolution.attributionMismatches.length > 0) {
    blockingGapsForGovernance.push(...rtResolution.attributionMismatches);
  }
  if (rtResolution.conflictCaseIds.length > 0) {
    blockingGapsForGovernance.push(
      `红队证据存在冲突（${rtResolution.conflictCaseIds.join(', ')}），已按最悲观优先级降级`,
    );
  }
  if (!rt2Pass) {
    blockingGapsForGovernance.push(
      uncoveredCalendarSurfaces.length > 0
        ? `RT2 输出面未全部证实（${uncoveredCalendarSurfaces.map((u) => u.surface).join(', ')}），禁止放行私人日历与 admit`
        : '红队反例 RT2（私人日历零泄露）缺失、失败或未证实，禁止放行私人日历与 admit',
    );
  }
  if (privateLeakTriggered) {
    blockingGapsForGovernance.push(
      `私人日历详情泄露（命中 ${calendar.privateDetailLeakHitCount} 处）：直接阻断该日历接入`,
    );
  }
  for (const r of [...autoStopReasons, ...autoReadBlockers, ...autoSendBlockers]) {
    if (!blockingGapsForGovernance.includes(r)) {
      blockingGapsForGovernance.push(r);
    }
  }

  // Step 12: Final admission verdict (R2-B1.1: ALL 5 RT1–RT5 pass required for 'admit'!)
  let providerAdmissionDecision: ProviderAdmissionDecision;
  if (excludeReasons.length > 0) {
    providerAdmissionDecision = 'exclude';
  } else if (
    autoStopEligible &&
    autoSendEligible &&
    autoReadEligible &&
    imap.status === 'pass' &&
    smtp.status === 'pass' &&
    revocation.canRevokeReadAccess === 'pass' &&
    rt1Pass &&
    rt2Pass &&
    rt3Pass &&
    rt4Pass &&
    rt5Pass &&
    matrixCheck.completeAndPassed
  ) {
    providerAdmissionDecision = 'admit';
  } else {
    providerAdmissionDecision = 'readonly_manual_fallback';
  }

  // Reverse clamping (Single Source of Truth)
  if (providerAdmissionDecision === 'exclude') {
    autoStopEligible = false;
    autoSendEligible = false;
    autoReadEligible = false;
    privateCalendarAllowed = false;
  } else if (providerAdmissionDecision === 'readonly_manual_fallback') {
    autoSendEligible = false;
  }

  // Honest stop banner respecting stopOperationExecuted
  let stopBannerText: string;
  if (autoStopEligible) {
    stopBannerText = '已证实自动停用就绪（服务商撤权、旧连接终止与在途结案均已核验）';
  } else if (stopOperationExecuted) {
    stopBannerText =
      pendingVerificationCount > 0
        ? `平台已暂停，服务商待核对（还有 ${pendingVerificationCount} 项待核对）`
        : '平台已暂停，服务商待核对';
  } else {
    stopBannerText =
      pendingVerificationCount > 0
        ? `尚未验证自动停用，停用时需管理员到邮箱后台核对（还有 ${pendingVerificationCount} 项待核对）`
        : '尚未验证自动停用，停用时需管理员到邮箱后台核对';
  }

  const reasons =
    providerAdmissionDecision === 'admit'
      ? [
          '自动停用（完整覆盖矩阵每格 ≥3 轮且 ≤60s、T0 后 0 新增动作、旧连接终止与在途结案可证）、自动读权、自动代发前提与全部 5 组红队反例（RT1–RT5）均已实证通过。',
          ...(dsnUnsupported
            ? ['提示：缺少 DSN 扩展仅限制送达声明（标“已受理，送达未知”），不构成准入一票否决。']
            : []),
          ...(noCondstoreOrConflictProtection
            ? ['提示：缺少 CONDSTORE 但已通过替代对账校验，不构成准入一票否决，前端保留冲突保护提示。']
            : []),
          ...(!privateCalendarAllowed
            ? ['提示：私人日历未放行（已独立关闭或阻断），不影响邮箱核心通道裁定。']
            : []),
        ]
      : providerAdmissionDecision === 'readonly_manual_fallback'
        ? [
            '未全部满足自动停用、自动代发、自动读权或 5 组红队证据（RT1–RT5）准入红线，关闭自动代发，保留只读、拟稿与人工邮箱接管。',
            ...blockingGapsForGovernance,
          ]
        : ['触发红队硬性排除或安全缺陷红线，禁止进入首版或修完复验前禁止放开，所有放行位已清零。', ...excludeReasons];

  return {
    resolvedRedTeamResults,
    resolvedCoverageMatrix: matrixCheck.resolvedCoverageMatrix,
    frontendDowngradePolicy: {
      stopOperationExecuted,
      stopBannerText,
      pendingVerificationCount,
      privateCalendarAllowed,
      acceptedNoDsnNotice: '已受理，送达未知',
      unknownSubmissionNotice: '正在核对，请勿重发',
      activeGaps,
      allGapPolicies,
    },
    admission: {
      autoStopEligible,
      autoSendEligible,
      autoReadEligible,
      providerAdmissionDecision,
      blockingGapsForGovernance,
      reasons,
    },
    calendarBlocked,
    recommendedPrivateCalendarMode,
    effectiveE1DomainEvidenceEligible,
  };
}
