import { describe, expect, it } from 'vitest';
import {
  evaluateProviderCapabilityGovernance,
  ProviderCapabilityRecordSchema,
  type ProviderCapabilityGovernanceInput,
  type ProviderCapabilityRecord,
  type RedTeamCaseResult,
  type RevocationMatrixCell,
} from '@torchlink/core-sdk/provider-capability';
import {
  buildValidatedCapabilityRecord,
  renderCapabilityMarkdownReport,
} from '../src/report-generator';

function makePassingRedTeamResults(): RedTeamCaseResult[] {
  return [
    {
      caseId: 'rt1_revocation_active_sessions',
      title: 'RT1',
      status: 'pass',
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
      evidenceSource: 'local_harness',
      applicableScope: 'stalwart/self_hosted full matrix',
      evidenceRefs: ['rt1:pass'],
      summary: 'Passed 3-round matrix <= 60s',
    },
    {
      caseId: 'rt2_private_calendar_zero_leak',
      title: 'RT2',
      status: 'pass',
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
      evidenceSource: 'local_harness',
      applicableScope: 'stalwart/self_hosted caldav free-busy',
      evidenceRefs: ['rt2:pass'],
      summary: 'Zero title leak + positive controls passed',
    },
    {
      caseId: 'rt3_auth_header_spoofing',
      title: 'RT3',
      status: 'pass',
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
      evidenceSource: 'local_harness',
      applicableScope: 'cross_domain_external_mx boundary verified',
      evidenceRefs: ['rt3:pass'],
      summary: 'All 4 classes passed',
    },
    {
      caseId: 'rt4_inflight_and_dsn',
      title: 'RT4',
      status: 'pass',
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
      evidenceSource: 'local_harness',
      applicableScope: 'disk ledger restart + partial DSN',
      evidenceRefs: ['rt4:pass'],
      summary: 'Zero duplicate submits on crash restart',
    },
    {
      caseId: 'rt5_folder_sync_distortion',
      title: 'RT5',
      status: 'pass',
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
      evidenceSource: 'local_harness',
      applicableScope: 'Sent/Drafts/Trash throttle + UIDVALIDITY 6 cases',
      evidenceRefs: ['rt5:pass'],
      summary: 'Independent manifest 0/0/0 reconciliation passed',
    },
  ];
}

function makePassingMatrix(): RevocationMatrixCell[] {
  const cells: RevocationMatrixCell[] = [];
  for (const authMode of ['app_password', 'oauth'] as const) {
    for (const direction of ['inbound', 'outbound'] as const) {
      for (const connectionState of ['idle', 'active'] as const) {
        cells.push({
          authMode,
          direction,
          connectionState,
          applicable: true,
          passedRounds: 3,
          maxT2MinusT0Sec: 8,
          status: 'pass',
        });
      }
    }
  }
  return cells;
}

function makeFullyPassingInput(): ProviderCapabilityGovernanceInput {
  const okFolder = (rawName: string, tag: string | null) => ({
    rawName,
    specialUseTag: tag,
    uidValidity: '1001',
    uidNext: 10,
    highestModseq: '50',
    syncable: true,
    status: 'pass' as const,
    lastSyncedAt: '2026-12-17T08:00:00Z',
    throttled: false,
    uidValidityResetDetected: false,
  });

  const okChannel = (
    channel:
      | 'app_password'
      | 'oauth_token'
      | 'active_sessions'
      | 'forwarding_and_filter_rules'
      | 'caldav_token'
      | 'post_mailbox_human_usability',
    authKind: 'oauth' | 'app_password' | 'session' | 'rules' | 'caldav' | 'human_mailbox',
    direction: 'inbound' | 'outbound' | 'bidirectional' | 'management',
  ) => ({
    channel,
    authKind,
    direction,
    applicable: true,
    apiRevokeSupported: 'supported' as const,
    autoVerifiability: 'confirmed_via_api_and_probe' as const,
    status: 'pass' as const,
    clientSideDisconnectOnly: false,
    timestampReversed: false,
    operatorPromptConfirmedAt: null,
    t0: '2026-12-17T08:00:00.000Z',
    t1: '2026-12-17T08:00:02.000Z',
    t2: '2026-12-17T08:00:08.000Z',
    t2MinusT0Sec: 8,
    t2MinusT1Sec: 6,
    maxResidualWindowSec: 8,
    evidenceNote: 'Verified across full matrix.',
    evidenceRefs: [`ref:${channel}`],
  });

  return {
    imap: {
      status: 'pass',
      capabilities: ['IMAP4rev1', 'CONDSTORE', 'QRESYNC', 'IDLE', 'SPECIAL-USE'],
      requiresImapIdExtension: false,
      condstore: 'supported',
      qresync: 'supported',
      idle: 'supported',
      idlePushLatencyMsP95: 320,
      folderMapping: {
        INBOX: okFolder('INBOX', null),
        Sent: okFolder('Sent', '\\Sent'),
        Drafts: okFolder('Drafts', '\\Drafts'),
        Junk: okFolder('Junk', '\\Junk'),
        Trash: okFolder('Trash', '\\Trash'),
      },
      safeConcurrencyLimit: 5,
      allowsFolderRenameDelete: true,
      fallbackReconciliationVerified: 'pass',
      folderMisbindingDetected: false,
      evidenceRefs: ['imap:ok'],
    },
    inboundAuth: {
      status: 'pass',
      testScope: 'cross_domain_external_mx',
      authenticationResultsPresent: 'supported',
      trustedAuthservIds: ['mx.provider.example'],
      trustedBoundaryVerified: true,
      forgedHeaderDisposition: 'stripped',
      domainAligned: 'pass',
      e1DomainEvidenceEligible: true,
      maxDisplayLabel: '发件域已核验',
      grantsRepresentativeAuthority: false,
      falseVerificationDetected: false,
      evidenceRefs: ['auth:ok'],
    },
    smtp: {
      status: 'pass',
      ehloExtensions: ['SMTPUTF8', 'DSN', 'SIZE 52428800'],
      smtpUtf8: 'supported',
      dsnExtension: 'supported',
      maxMessageSizeBytes: 52_428_800,
      customMessageIdPreserved: 'preserved',
      customTrackingHeaderPreserved: true,
      autoArchiveToSent: true,
      sentArchiveLatencyMs: 600,
      dsnBounceFormat: 'rfc3464_standard',
      conservativeRateCapPerHour: 100,
      inFlightUnknownLockVerified: 'pass',
      falseDeliveryClaimDetected: false,
      duplicateSubmitDetected: false,
      evidenceRefs: ['smtp:ok'],
    },
    revocation: {
      status: 'pass',
      revokeMode: 'api',
      roundsCompleted: 6,
      duplicateRoundObservationsIgnored: 0,
      coverageMatrix: makePassingMatrix(),
      platformStopZeroNewActionsAfterT0: 'pass',
      t0PlatformStoppedAt: '2026-12-17T08:00:00.000Z',
      t1ProviderRevokedAt: '2026-12-17T08:00:02.000Z',
      t2MaxOldConnTerminatedAt: '2026-12-17T08:00:08.000Z',
      maxT2MinusT0Sec: 8,
      maxT2MinusT1Sec: 6,
      activeIdleDisconnectedOnRevoke: true,
      activeIdleDisconnectLatencyMs: 6000,
      freshLoginRejectedImmediately: true,
      canIsolateBotFromHumanMailbox: 'pass',
      canRevokeReadAccess: 'pass',
      crossTenantLeakDetected: false,
      channels: {
        app_password: okChannel('app_password', 'app_password', 'bidirectional'),
        oauth_token: okChannel('oauth_token', 'oauth', 'bidirectional'),
        active_sessions: okChannel('active_sessions', 'session', 'bidirectional'),
        forwarding_and_filter_rules: okChannel('forwarding_and_filter_rules', 'rules', 'inbound'),
        caldav_token: okChannel('caldav_token', 'caldav', 'bidirectional'),
        post_mailbox_human_usability: okChannel(
          'post_mailbox_human_usability',
          'human_mailbox',
          'management',
        ),
      },
      evidenceRefs: ['rev:ok'],
    },
    calendar: {
      status: 'pass',
      caldav: 'supported',
      davCapabilities: ['calendar-access'],
      caldavRfc4791FreeBusyQuery: 'supported',
      freeBusyZeroTitleLeakVerified: 'pass',
      privateDetailLeakHitCount: 0,
      positiveControlDetectorVerified: 'pass',
      independentStripAndConsentVerified: 'unverified',
      surfaceCoverage: {
        response: 'pass',
        normalized_output: 'pass',
        cache: 'pass',
        log: 'pass',
        error_report: 'pass',
        page: { status: 'not_applicable', naReason: 'Headless protocol harness has no browser DOM surface.' },
        queue: { status: 'not_applicable', naReason: 'Local protocol harness uses synchronous direct pipeline.' },
        index: { status: 'not_applicable', naReason: 'No search index wired in protocol spike harness.' },
        trace: { status: 'not_applicable', naReason: 'No external tracing sink enabled in local harness.' },
        persisted_file: { status: 'not_applicable', naReason: 'Private calendar events are never persisted to disk.' },
      },
      openapiFreeBusyOnly: 'unknown',
      recommendedPrivateCalendarMode: 'freebusy_only',
      privateCalendarBlocked: false,
      evidenceRefs: ['cal:ok'],
    },
    imip: {
      status: 'pass',
      imipMimePreserved: 'supported',
      tzidAsiaShanghaiPreserved: 'pass',
      sequenceUpdatePreserved: 'pass',
      cancelMethodPreserved: 'pass',
      clientReplyMatrixManualChecklist: [],
      evidenceRefs: ['imip:ok'],
    },
    redTeamResults: makePassingRedTeamResults(),
    expectedContext: {
      provider: 'stalwart',
      tier: 'self_hosted',
      runId: 'run-full-01',
      targetKind: 'local_standard',
    },
    stopOperationExecuted: true,
  };
}

function getFourBits(rec: ProviderCapabilityRecord): [boolean, boolean, boolean, boolean] {
  return [
    rec.admission.autoStopEligible,
    rec.admission.autoSendEligible,
    rec.admission.autoReadEligible,
    rec.frontendDowngradePolicy.privateCalendarAllowed,
  ];
}

function buildBaselineRecord(
  mutate?: (input: ProviderCapabilityGovernanceInput) => void,
  overrides?: {
    provider?: 'stalwart' | 'tencent';
    tier?: string;
    runId?: string;
    targetKind?: 'local_standard' | 'controlled_tenant';
  },
): ProviderCapabilityRecord {
  const input = makeFullyPassingInput();
  if (mutate) mutate(input);
  return buildValidatedCapabilityRecord({
    provider: overrides?.provider ?? 'stalwart',
    tier: overrides?.tier ?? 'self_hosted',
    region: 'local',
    authMode: 'hybrid',
    runId: overrides?.runId ?? 'run-full-01',
    testedAt: '2026-12-17T08:00:00.000Z',
    probeVersion: '0.2.0',
    targetKind: overrides?.targetKind ?? 'local_standard',
    evidenceGrade: 'LIVE_PROBED',
    assertions: [],
    ...input,
  });
}

describe('7-Category Downgrade Policy, Report-Level Adversarial Matrix (R2-B1/B2/B3) & Zod Invariants', () => {
  it('admits a fully verified baseline provider (RT1–RT5 pass, full 8-cell matrix, all surfaces covered) with bits [1,1,1,1]', () => {
    const record = buildBaselineRecord();
    expect(record.admission.providerAdmissionDecision).toBe('admit');
    expect(getFourBits(record)).toEqual([true, true, true, true]);
    expect(record.frontendDowngradePolicy.activeGaps).toHaveLength(0);
    expect(record.frontendDowngradePolicy.allGapPolicies).toHaveLength(7);

    const md = renderCapabilityMarkdownReport(record);
    expect(md).toContain('允许放行（admit）');
    expect(md).toContain('自动停用=`true` ｜ 自动代发=`true` ｜ 自动读权=`true` ｜ 私人日历=`true`');
  });

  it('[R2-B1] single-mutation truth table: RT4 fail/unverified/deleted, all RT deleted, only RT2 deleted, T2=null, SMTP unverified, IMAP unverified, RT2 page=unverified', () => {
    // 1. RT4 = fail -> readonly_manual_fallback, [0, 0, 1, 1] (NEVER 1011, NEVER admit!)
    const rt4Fail = buildBaselineRecord((i) => {
      i.redTeamResults = i.redTeamResults.map((r) =>
        r.caseId === 'rt4_inflight_and_dsn' ? { ...r, status: 'fail' } : r,
      );
    });
    expect(rt4Fail.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(rt4Fail)).toEqual([false, false, true, true]);

    // 2. RT4 = unverified -> readonly_manual_fallback, [0, 0, 1, 1]
    const rt4Unv = buildBaselineRecord((i) => {
      i.redTeamResults = i.redTeamResults.map((r) =>
        r.caseId === 'rt4_inflight_and_dsn' ? { ...r, status: 'unverified' } : r,
      );
    });
    expect(rt4Unv.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(rt4Unv)).toEqual([false, false, true, true]);

    // 3. RT4 deleted -> readonly_manual_fallback, [0, 0, 1, 1]
    const rt4Missing = buildBaselineRecord((i) => {
      i.redTeamResults = i.redTeamResults.filter((r) => r.caseId !== 'rt4_inflight_and_dsn');
    });
    expect(rt4Missing.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(rt4Missing)).toEqual([false, false, true, true]);

    // 4. All RT1–RT5 deleted -> readonly_manual_fallback, [0, 0, 0, 0]
    const rtAllMissing = buildBaselineRecord((i) => {
      i.redTeamResults = [];
    });
    expect(rtAllMissing.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(rtAllMissing)).toEqual([false, false, false, false]);
    expect(rtAllMissing.redTeamResults).toHaveLength(5);

    // 5. ONLY RT2 deleted -> NOT admit! readonly_manual_fallback, [1, 0, 1, 0] (autoSend=false, privateCal=false)
    const onlyRt2Deleted = buildBaselineRecord((i) => {
      i.redTeamResults = i.redTeamResults.filter(
        (r) => r.caseId !== 'rt2_private_calendar_zero_leak',
      );
    });
    expect(onlyRt2Deleted.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(onlyRt2Deleted.admission.autoSendEligible).toBe(false);
    expect(onlyRt2Deleted.frontendDowngradePolicy.privateCalendarAllowed).toBe(false);
    expect(getFourBits(onlyRt2Deleted)).toEqual([true, false, true, false]);

    // 6. Old connection T2 = null -> readonly_manual_fallback, [0, 0, 1, 1] (NEVER 1011!)
    const noT2 = buildBaselineRecord((i) => {
      i.revocation.channels.active_sessions.t2 = null;
    });
    expect(noT2.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(noT2)).toEqual([false, false, true, true]);

    // 7. SMTP overall status = unverified -> readonly_manual_fallback, [0, 0, 1, 1] (NEVER 1011!)
    const smtpUnv = buildBaselineRecord((i) => {
      i.smtp.status = 'unverified';
    });
    expect(smtpUnv.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(smtpUnv)).toEqual([false, false, true, true]);

    // 8. IMAP overall status = unverified -> readonly_manual_fallback, [1, 0, 0, 1] (autoRead MUST be false!)
    const imapUnv = buildBaselineRecord((i) => {
      i.imap.status = 'unverified';
    });
    expect(imapUnv.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(imapUnv.admission.autoReadEligible).toBe(false);
    expect(imapUnv.admission.autoSendEligible).toBe(false);
    expect(getFourBits(imapUnv)).toEqual([true, false, false, true]);

    // 9. RT2 surfaceCoverage.page = 'unverified' (without justified not_applicable) -> NOT admit, privateCal=false, RT2 downgraded!
    const rt2PageUnv = buildBaselineRecord((i) => {
      i.calendar.surfaceCoverage.page = 'unverified';
    });
    expect(rt2PageUnv.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(rt2PageUnv.frontendDowngradePolicy.privateCalendarAllowed).toBe(false);
    expect(rt2PageUnv.admission.autoSendEligible).toBe(false);
    const rt2Entry = rt2PageUnv.redTeamResults.find(
      (r) => r.caseId === 'rt2_private_calendar_zero_leak',
    )!;
    expect(rt2Entry.status).toBe('unverified');
  });

  it('[R2-B2] rejects cross-provider / cross-run / local_harness evidence mixed into controlled_tenant report (both governance & Zod)', () => {
    // Mix stalwart/self_hosted/run-full-01/local_harness red-team results into tencent/basic/run-b/controlled_tenant!
    const mixedRec = buildBaselineRecord(undefined, {
      provider: 'tencent',
      tier: 'basic',
      runId: 'run-b',
      targetKind: 'controlled_tenant',
    });

    expect(mixedRec.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(mixedRec)).toEqual([false, false, false, false]);
    expect(mixedRec.redTeamResults.every((r) => r.status === 'fail' && r.attributionMismatch)).toBe(
      true,
    );

    const md = renderCapabilityMarkdownReport(mixedRec);
    expect(md).toContain('ATTRIBUTION_MISMATCH');
    expect(md).toContain('自动停用=`false` ｜ 自动代发=`false` ｜ 自动读权=`false` ｜ 私人日历=`false`');

    // Zod superRefine MUST reject a tampered record keeping foreign evidence with status="pass" or "admit"
    const baseline = buildBaselineRecord();
    expect(
      ProviderCapabilityRecordSchema.safeParse({
        ...baseline,
        provider: 'tencent',
        tier: 'basic',
        runId: 'run-b',
        targetKind: 'controlled_tenant',
      }).success,
    ).toBe(false);
  });

  it('[R2-B2] resolves conflicting duplicate red-team entries strictly order-independently ([RT4 fail, RT4 pass] === [RT4 pass, RT4 fail])', () => {
    const baseRt = makePassingRedTeamResults();
    const rt4Pass = baseRt.find((r) => r.caseId === 'rt4_inflight_and_dsn')!;
    const rt4Fail: RedTeamCaseResult = {
      ...rt4Pass,
      status: 'fail',
      evidenceRefs: ['rt4:duplicate_submit_found'],
      summary: 'RT4 detected duplicate submission on restart',
    };
    const withoutRt4 = baseRt.filter((r) => r.caseId !== 'rt4_inflight_and_dsn');

    const recFailThenPass = buildBaselineRecord((i) => {
      i.redTeamResults = [...withoutRt4, rt4Fail, rt4Pass];
    });
    const recPassThenFail = buildBaselineRecord((i) => {
      i.redTeamResults = [...withoutRt4, rt4Pass, rt4Fail];
    });

    // 100% identical outputs regardless of array order!
    expect(recFailThenPass).toEqual(recPassThenFail);
    expect(renderCapabilityMarkdownReport(recFailThenPass)).toBe(
      renderCapabilityMarkdownReport(recPassThenFail),
    );
    expect(recFailThenPass.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(recFailThenPass)).toEqual([false, false, true, true]);

    const mergedRt4 = recFailThenPass.redTeamResults.find(
      (r) => r.caseId === 'rt4_inflight_and_dsn',
    )!;
    expect(mergedRt4.status).toBe('fail');
    expect(mergedRt4.conflictDetected).toBe(true);
  });

  it('[R2-B3] rejects duplicate conflicting coverageMatrix keys order-independently (prepended vs appended -> identical readonly_manual_fallback [0,0,1,1] + Zod rejects both)', () => {
    const valid = buildBaselineRecord();
    const conflictFailCell: RevocationMatrixCell = {
      ...valid.revocation.coverageMatrix[0]!,
      status: 'fail',
      passedRounds: 0,
    };

    // 1. Insert conflicting failing cell at FRONT of 8-cell matrix
    const recFront = buildBaselineRecord((i) => {
      i.revocation.coverageMatrix = [conflictFailCell, ...i.revocation.coverageMatrix];
    });
    // 2. Insert identical conflicting failing cell at BACK of 8-cell matrix
    const recBack = buildBaselineRecord((i) => {
      i.revocation.coverageMatrix = [...i.revocation.coverageMatrix, conflictFailCell];
    });

    expect(recFront.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(recBack.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(getFourBits(recFront)).toEqual([false, false, true, true]);
    expect(getFourBits(recBack)).toEqual([false, false, true, true]);

    // 100% order-independent JSON & Markdown equality
    expect(recFront).toEqual(recBack);
    expect(renderCapabilityMarkdownReport(recFront)).toBe(renderCapabilityMarkdownReport(recBack));

    // Inserting duplicate failing cell directly into an admitted record MUST fail Zod safeParse in BOTH positions!
    const tamperedFront = {
      ...valid,
      revocation: {
        ...valid.revocation,
        coverageMatrix: [conflictFailCell, ...valid.revocation.coverageMatrix],
      },
    };
    const tamperedBack = {
      ...valid,
      revocation: {
        ...valid.revocation,
        coverageMatrix: [...valid.revocation.coverageMatrix, conflictFailCell],
      },
    };
    expect(ProviderCapabilityRecordSchema.safeParse(tamperedFront).success).toBe(false);
    expect(ProviderCapabilityRecordSchema.safeParse(tamperedBack).success).toBe(false);
  });

  it('[R2-B3] rejects truncated 1-cell coverageMatrix (when 8 cells are required) in BOTH governance AND Zod safeParse', () => {
    const truncated = buildBaselineRecord((i) => {
      i.revocation.coverageMatrix = i.revocation.coverageMatrix.slice(0, 1);
    });

    expect(truncated.admission.providerAdmissionDecision).toBe('readonly_manual_fallback');
    expect(truncated.admission.autoStopEligible).toBe(false);
    expect(truncated.admission.autoSendEligible).toBe(false);

    // Zod superRefine MUST reject a tampered record with 1-cell matrix claiming autoStopEligible=true or admit!
    const valid = buildBaselineRecord();
    const tamperedTruncated = {
      ...valid,
      revocation: {
        ...valid.revocation,
        coverageMatrix: valid.revocation.coverageMatrix.slice(0, 1),
      },
    };
    expect(ProviderCapabilityRecordSchema.safeParse(tamperedTruncated).success).toBe(false);
  });

  it('[R2-P0-2] exclude zeroes ALL 4 bits and Zod superRefine rejects every tampered contradiction', () => {
    const leakRec = buildBaselineRecord((i) => {
      i.revocation.crossTenantLeakDetected = true;
    });
    expect(leakRec.admission.providerAdmissionDecision).toBe('exclude');
    expect(getFourBits(leakRec)).toEqual([false, false, false, false]);

    const valid = buildBaselineRecord();

    // Tampered: exclude with autoSend=true
    expect(
      ProviderCapabilityRecordSchema.safeParse({
        ...valid,
        admission: { ...valid.admission, providerAdmissionDecision: 'exclude', autoSendEligible: true },
      }).success,
    ).toBe(false);

    // Tampered: IMAP unverified with autoRead=true
    expect(
      ProviderCapabilityRecordSchema.safeParse({
        ...valid,
        imap: { ...valid.imap, status: 'unverified' },
        admission: {
          ...valid.admission,
          providerAdmissionDecision: 'readonly_manual_fallback',
          autoSendEligible: false,
          autoReadEligible: true,
        },
      }).success,
    ).toBe(false);

    // Tampered: RT2 surface page=unverified claiming privateCalendarAllowed=true or admit
    expect(
      ProviderCapabilityRecordSchema.safeParse({
        ...valid,
        calendar: {
          ...valid.calendar,
          surfaceCoverage: { ...valid.calendar.surfaceCoverage, page: 'unverified' },
        },
      }).success,
    ).toBe(false);

    // Tampered: RT4 fail claiming autoStopEligible=true
    expect(
      ProviderCapabilityRecordSchema.safeParse({
        ...valid,
        redTeamResults: valid.redTeamResults.map((r) =>
          r.caseId === 'rt4_inflight_and_dsn' ? { ...r, status: 'fail' as const } : r,
        ),
        admission: {
          ...valid.admission,
          providerAdmissionDecision: 'readonly_manual_fallback',
          autoSendEligible: false,
          autoStopEligible: true,
        },
      }).success,
    ).toBe(false);
  });

  it('[R2-P1-3] separates userNotice from actionConstraints and never shows "平台已暂停" when stopOperationExecuted=false', () => {
    const degraded = makeFullyPassingInput();
    degraded.stopOperationExecuted = false;
    degraded.revocation.channels.app_password.apiRevokeSupported = 'unsupported';
    degraded.imap.folderMapping.Sent.throttled = true;
    degraded.smtp.dsnExtension = 'unsupported';

    const gov = evaluateProviderCapabilityGovernance(degraded);
    expect(gov.frontendDowngradePolicy.stopBannerText).not.toContain('平台已暂停');
    expect(gov.frontendDowngradePolicy.stopBannerText).not.toContain('全部停用');
    expect(gov.frontendDowngradePolicy.stopBannerText).toContain('尚未验证自动停用');

    const folderGap = gov.frontendDowngradePolicy.allGapPolicies.find(
      (g) => g.gap === 'single_folder_sync_distortion',
    )!;
    expect(folderGap.userNotice.mail).not.toContain('Sent停');
    expect(folderGap.actionConstraints.mail).toContain('sent_stop_resend_and_followup');
  });

  it('does NOT veto admit/autoSend when DSN is missing or CONDSTORE is missing with verified fallback + RT5 pass', () => {
    const rec = buildBaselineRecord((i) => {
      i.smtp.dsnExtension = 'unsupported';
      i.imap.condstore = 'unsupported';
      i.imap.fallbackReconciliationVerified = 'pass';
    });
    expect(rec.admission.providerAdmissionDecision).toBe('admit');
    expect(getFourBits(rec)).toEqual([true, true, true, true]);
  });
});
